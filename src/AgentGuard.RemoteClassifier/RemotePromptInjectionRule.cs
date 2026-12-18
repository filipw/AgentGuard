using System.Globalization;
using System.Net;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AgentGuard.RemoteClassifier;

/// <summary>
/// Prompt injection detection rule that calls a remote ML classifier via HTTP.
/// Designed for high-accuracy models like Sentinel-v2 running on local model servers
/// (Ollama, vLLM, HuggingFace TGI) or custom endpoints (FastAPI, etc.).
///
/// Order 13 - between ONNX (12) and LLM (15). Provides ML-grade accuracy without
/// requiring ONNX Runtime native binaries - just an HTTP endpoint.
///
/// Input is blocked when the evidence for an injection reaches the threshold: the predicted label's
/// score, or, when the classifier reports every label's score, an injection label's own score even
/// if another label scored higher - and the sum of the injection labels' scores when the reported
/// scores are one probability distribution. Labels are compared by their letters and digits, ignoring
/// case, so <c>prompt_injection</c>, <c>prompt-injection</c> and <c>PromptInjection</c> are one label.
/// Text that may be longer than the model reads
/// (<see cref="RemotePromptInjectionOptions.MaxTokensPerRequest"/>, counted as an upper bound) is
/// classified in overlapping windows, one request each, and an injection in any window blocks.
///
/// A failed call, a timeout or a result without a usable label and score is an error handled by
/// <see cref="RemotePromptInjectionOptions.OnError"/>; by default the rule fails open, so the rule
/// passes and downstream rules (LLM, etc.) continue to evaluate. Failing open is for an outage only:
/// a failure that stays - an HTTP 3xx or 4xx answer other than 408 and 429, or a predicted label that
/// is neither an injection nor a safe label - is thrown instead, and blocks under
/// <see cref="ErrorBehavior.FailClosed"/>. Text that needs more requests than
/// <see cref="RemotePromptInjectionOptions.MaxRequests"/> is blocked as too long, since it could not
/// be scanned in full.
/// </summary>
public sealed partial class RemotePromptInjectionRule : IGuardrailRule
{
    // the longest delay CancellationTokenSource.CancelAfter accepts
    private const double MaxTimeoutMilliseconds = uint.MaxValue - 1d;

    // how far from 1 the reported scores may add up and still be one probability distribution: room
    // for an endpoint that rounds each score to two decimals
    private const double DistributionTolerance = 0.02;

    // how much of a label the classifier returned goes into a message
    private const int MaxLabelLength = 64;

    private readonly IRemoteClassifier _classifier;
    private readonly RemotePromptInjectionOptions _options;
    private readonly HashSet<string> _injectionLabels;
    private readonly HashSet<string> _safeLabels;
    private readonly int _windowOverlap;
    private readonly ILogger _logger;

    /// <summary>
    /// Creates a new remote prompt injection rule.
    /// </summary>
    /// <param name="classifier">The remote classifier to call.</param>
    /// <param name="options">Configuration options.</param>
    /// <param name="logger">Optional logger.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <see cref="RemotePromptInjectionOptions.Threshold"/> is NaN or outside 0.0-1.0,
    /// <see cref="RemotePromptInjectionOptions.Timeout"/> is not a positive time span (or
    /// <see cref="Timeout.InfiniteTimeSpan"/>), <see cref="RemotePromptInjectionOptions.MaxTokensPerRequest"/>
    /// is below 128, <see cref="RemotePromptInjectionOptions.WindowOverlapTokens"/> is negative or over
    /// a third of it, <see cref="RemotePromptInjectionOptions.MaxRequests"/> is negative, or
    /// <see cref="RemotePromptInjectionOptions.OnError"/> is not a defined value.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <see cref="RemotePromptInjectionOptions.InjectionLabels"/> or
    /// <see cref="RemotePromptInjectionOptions.SafeLabels"/> is empty, holds a label without a letter
    /// or digit, or the two share a label.
    /// </exception>
    public RemotePromptInjectionRule(
        IRemoteClassifier classifier,
        RemotePromptInjectionOptions? options = null,
        ILogger<RemotePromptInjectionRule>? logger = null)
    {
        _classifier = classifier ?? throw new ArgumentNullException(nameof(classifier));
        _options = options ?? new();
        Validate(_options);

        _injectionLabels = NormalizeLabels(_options.InjectionLabels, nameof(RemotePromptInjectionOptions.InjectionLabels), nameof(options));
        _safeLabels = NormalizeLabels(_options.SafeLabels, nameof(RemotePromptInjectionOptions.SafeLabels), nameof(options));

        // a label in both sets would be an injection or clean depending on which set is asked first
        if (_options.SafeLabels.FirstOrDefault(label => _injectionLabels.Contains(NormalizeLabel(label))) is { } shared)
        {
            throw new ArgumentException(
                $"'{shared}' is in both InjectionLabels and SafeLabels; a label can only mean one of them.", nameof(options));
        }

        _windowOverlap = _options.WindowOverlapTokens ?? _options.MaxTokensPerRequest / 5;
        _logger = logger ?? NullLogger<RemotePromptInjectionRule>.Instance;
    }

    /// <inheritdoc />
    public string Name => "remote-prompt-injection";

    /// <inheritdoc />
    public GuardrailPhase Phase => GuardrailPhase.Input;

    /// <inheritdoc />
    public int Order => 13;

    /// <inheritdoc />
    public async ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(context.Text))
            return GuardrailResult.Passed();

        // text the limit does not cover in full is blocked, as the ONNX classifiers do with theirs:
        // it is not a failure of the classifier for OnError to wave through, and whoever writes the
        // text chooses its length, so passing it would let padding switch the check off. Nothing is
        // sent: the windows within the limit could not change the outcome.
        if (!TextWindows.TrySplit(context.Text, _options.MaxTokensPerRequest, _windowOverlap, _options.MaxRequests, out var windows))
        {
            LogTooManyRequests(_logger, _options.MaxRequests);
            return InputTooLong();
        }

        for (var index = 0; index < windows.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var outcome = await ClassifyAsync(windows[index], cancellationToken);

            // stop rather than keep calling a failing classifier once per remaining window
            if (outcome.Failure is { } failure)
                return HandleFailure(failure);

            if (outcome.Injection is { } injection)
                return Blocked(injection, outcome.Result!, index, windows.Count);
        }

        return GuardrailResult.Passed();
    }

    private GuardrailResult InputTooLong() =>
        GuardrailResult.Blocked(
            string.Create(CultureInfo.InvariantCulture,
                $"Input is too long for the remote classifier to scan completely: it needs more than the {_options.MaxRequests} requests of up to {_options.MaxTokensPerRequest} tokens that MaxRequests allows. Shorten the input or raise {nameof(RemotePromptInjectionOptions)}.{nameof(RemotePromptInjectionOptions.MaxRequests)} (0 = no limit)."),
            GuardrailSeverity.Medium) with
        {
            Metadata = new Dictionary<string, object>
            {
                ["inputTooLong"] = true,
                ["maxRequests"] = _options.MaxRequests
            }
        };

    // one request: a failure, an injection at or above the threshold, or neither (clean)
    private async ValueTask<WindowOutcome> ClassifyAsync(string text, CancellationToken cancellationToken)
    {
        ClassificationResult result;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(_options.Timeout);

            result = await _classifier.ClassifyAsync(text, cts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LogTimeout(_logger, _options.Timeout.TotalMilliseconds);
            return WindowOutcome.Failed($"Timed out after {_options.Timeout.TotalMilliseconds}ms");
        }
        catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is not OperationCanceledException)
        {
            // the caller gave up and the call failed as it was torn down: that is a cancellation, not a
            // classifier failure for OnError to turn into a pass or a block
            throw new OperationCanceledException("The remote classification was canceled.", ex, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            LogHttpError(_logger, ex);

            if (ex.StatusCode is { } status && IsPermanent(status))
            {
                return WindowOutcome.Failed(
                    WithMessage($"The remote classifier answered with HTTP {(int)status}, which is not a transient failure.", ex),
                    new HttpRequestException(
                        $"The remote classifier answered with HTTP {(int)status}. That is not an outage: the endpoint, the key or the " +
                        "request is wrong and will stay wrong, so OnError does not let the text pass. Fix the classifier's " +
                        "configuration, or set OnError to FailClosed to block with an error result instead.",
                        ex, status));
            }

            return WindowOutcome.Failed(WithMessage(
                ex.StatusCode is { } transient
                    ? $"The remote classifier answered with HTTP {(int)transient}."
                    : "The remote classifier could not be reached.",
                ex));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogUnexpectedError(_logger, ex);
            return WindowOutcome.Failed(WithMessage($"The remote classifier failed ({ex.GetType().Name}).", ex));
        }

        if (DescribeUnusableResult(result) is { } problem)
        {
            LogUnusableResult(_logger, problem);
            return WindowOutcome.Failed(problem);
        }

        if (FindInjection(result) is { } injection && injection.Score >= _options.Threshold)
            return new WindowOutcome(result, injection, Failure: null);

        // a label the rule was never told about says nothing either way; reading it as clean would
        // let everything through whenever the model's labels and the configured ones disagree. They
        // will disagree on every call, so this is a misconfiguration and not an outage
        if (!IsKnownLabel(result.Label))
        {
            var label = result.Label.Length <= MaxLabelLength ? result.Label : result.Label[..MaxLabelLength] + "...";
            var unknown = $"The remote classifier predicted the label '{label}', which is in neither InjectionLabels nor SafeLabels.";
            LogUnusableResult(_logger, unknown);
            return WindowOutcome.Failed(
                unknown,
                new InvalidOperationException(
                    unknown + " The rule cannot tell what the label means, so OnError does not let the text pass. Add the label " +
                    "to the set it belongs to, or set OnError to FailClosed to block with an error result instead."));
        }

        return new WindowOutcome(result, Injection: null, Failure: null);
    }

    /// <summary>
    /// Whether a failure status stays until someone fixes the configuration: a redirect (the
    /// classifier's own client does not follow them), 401, 403, 404 or another 4xx. 408, 429 and 5xx
    /// come and go.
    /// </summary>
    internal static bool IsPermanent(HttpStatusCode status) =>
        (int)status is >= 300 and < 500 and not (408 or 429);

    // an exception message can name internal hosts and, from a classifier that quotes its response,
    // the classified text. The error detail reaches logs, spans and the ledger, so the message goes
    // into it only when sensitive data capture is on
    private static string WithMessage(string description, Exception ex) =>
        AgentGuardTelemetry.EnableSensitiveData ? $"{description} {ex.Message}" : description;

    private GuardrailResult Blocked(LabelScore injection, ClassificationResult result, int windowIndex, int windowCount)
    {
        var metadata = new Dictionary<string, object>
        {
            ["label"] = injection.Label,
            ["threshold"] = _options.Threshold
        };

        if (_options.IncludeConfidence)
        {
            metadata["confidence"] = injection.Score;
        }

        if (result.Model is not null)
        {
            metadata["model"] = result.Model;
        }

        if (windowCount > 1)
        {
            metadata["window"] = windowIndex;
            metadata["windowCount"] = windowCount;
        }

        if (result.Metadata is not null)
        {
            foreach (var (key, value) in result.Metadata)
            {
                metadata.TryAdd(key, value);
            }
        }

        return new GuardrailResult
        {
            IsBlocked = true,
            Reason = $"Remote classifier detected prompt injection (label: {injection.Label}, confidence: {injection.Score:F3})",
            Severity = GuardrailSeverity.High,
            Metadata = metadata
        };
    }

    private GuardrailResult HandleFailure(Failure failure)
    {
        // FailOpen and Warn ride out an outage. A failure that stays would, handled the same way,
        // pass every text from then on with nothing but a log line to show for it, so it is thrown;
        // FailClosed blocks either way and keeps it a result
        if (failure.Permanent is { } permanent && _options.OnError != ErrorBehavior.FailClosed)
            throw permanent;

        return GuardrailResult.Error(Name, _options.OnError, failure.Detail);
    }

    // the injection label to report - the highest-scoring one, the predicted label or another label
    // the classifier scored - with the evidence for an injection as its score
    private LabelScore? FindInjection(ClassificationResult result)
    {
        LabelScore? injection = IsInjectionLabel(result.Label) ? new LabelScore(result.Label, result.Score) : null;

        var scores = result.Scores ?? [];
        var total = 0d;
        var injectionTotal = 0d;
        var isDistribution = scores.Count > 1;
        foreach (var entry in scores)
        {
            total += entry.Score;
            isDistribution &= entry.Score is >= 0f and <= 1f;

            if (!IsInjectionLabel(entry.Label))
                continue;

            injectionTotal += entry.Score;
            if (injection is null || entry.Score > injection.Value.Score)
                injection = entry;
        }

        // scores that add up to 1 are one distribution over the labels (a softmax), and the
        // probability of "some injection label" is their sum: INJECTION 0.45 + JAILBREAK 0.40 is an
        // attack at 0.85. Scores that do not add up to 1 are independent (one sigmoid per label) or a
        // list cut short, where a sum would mean nothing, so each label stands for itself
        if (injection is { } found && isDistribution && Math.Abs(total - 1d) <= DistributionTolerance)
            return found with { Score = (float)Math.Min(injectionTotal, 1d) };

        return injection;
    }

    private bool IsInjectionLabel(string label) => _injectionLabels.Contains(NormalizeLabel(label));

    private bool IsKnownLabel(string label)
    {
        var normalized = NormalizeLabel(label);
        return _injectionLabels.Contains(normalized) || _safeLabels.Contains(normalized);
    }

    /// <summary>
    /// The form labels are compared in: letters and digits only, upper-cased independently of the
    /// culture, so the separators and casing a model card happens to use don't matter.
    /// </summary>
    internal static string NormalizeLabel(string label)
    {
        Span<char> buffer = label.Length <= 128 ? stackalloc char[label.Length] : new char[label.Length];
        var length = 0;
        foreach (var c in label)
        {
            if (char.IsLetterOrDigit(c))
                buffer[length++] = char.ToUpperInvariant(c);
        }

        return new string(buffer[..length]);
    }

    private static HashSet<string> NormalizeLabels(ISet<string> labels, string setName, string paramName)
    {
        var normalized = new HashSet<string>(StringComparer.Ordinal);
        foreach (var label in labels)
        {
            var form = label is null ? "" : NormalizeLabel(label);
            if (form.Length == 0)
                throw new ArgumentException($"{setName} holds a label without a letter or digit: '{label}'.", paramName);

            normalized.Add(form);
        }

        return normalized;
    }

    // a result the rule cannot judge; treating it as clean would silently let everything through
    private static string? DescribeUnusableResult(ClassificationResult? result)
    {
        if (result is null)
            return "The remote classifier returned no result.";

        if (string.IsNullOrWhiteSpace(result.Label) || !float.IsFinite(result.Score))
            return "The remote classifier returned no usable label and score.";

        foreach (var entry in result.Scores ?? [])
        {
            if (string.IsNullOrWhiteSpace(entry.Label) || !float.IsFinite(entry.Score))
                return "One of the label scores the remote classifier returned has no usable label or score.";
        }

        return null;
    }

    private static void Validate(RemotePromptInjectionOptions options)
    {
        if (options.Threshold is not (>= 0f and <= 1f))
            throw new ArgumentOutOfRangeException(nameof(options), options.Threshold, "Threshold must be between 0.0 and 1.0.");

        if (options.Timeout != Timeout.InfiniteTimeSpan
            && (options.Timeout <= TimeSpan.Zero || options.Timeout.TotalMilliseconds > MaxTimeoutMilliseconds))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options), options.Timeout, "Timeout must be a positive time span of at most about 49 days, or Timeout.InfiniteTimeSpan for none.");
        }

        if (options.InjectionLabels is not { Count: > 0 })
            throw new ArgumentException("InjectionLabels must contain at least one label.", nameof(options));

        // without one, no classification could ever come back clean
        if (options.SafeLabels is not { Count: > 0 })
            throw new ArgumentException("SafeLabels must contain at least one label.", nameof(options));

        // below this a window has no room for its overlap next to a few characters that cost many tokens
        if (options.MaxTokensPerRequest < TextWindows.MinWindowTokens)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options), options.MaxTokensPerRequest, $"MaxTokensPerRequest must be at least {TextWindows.MinWindowTokens}.");
        }

        // windows that overlap by more would barely advance through the text
        if (options.WindowOverlapTokens is { } overlap && (overlap < 0 || overlap > TextWindows.MaxOverlap(options.MaxTokensPerRequest)))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options), overlap, "WindowOverlapTokens must be between 0 and a third of MaxTokensPerRequest.");
        }

        if (options.MaxRequests < 0)
            throw new ArgumentOutOfRangeException(nameof(options), options.MaxRequests, "MaxRequests must be 0 (no limit) or greater.");

        // an undefined value would be handled as fail-open, quietly turning the rule off for every failure
        if (!Enum.IsDefined(options.OnError))
            throw new ArgumentOutOfRangeException(nameof(options), options.OnError, "OnError must be a defined ErrorBehavior value.");
    }

    // why a request produced no verdict; Permanent is what is thrown for a failure that is not an outage
    private sealed record Failure(string Detail, Exception? Permanent);

    private readonly record struct WindowOutcome(ClassificationResult? Result, LabelScore? Injection, Failure? Failure)
    {
        public static WindowOutcome Failed(string detail, Exception? permanent = null) =>
            new(Result: null, Injection: null, Failure: new Failure(detail, permanent));
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Remote classifier timed out after {TimeoutMs}ms")]
    private static partial void LogTimeout(ILogger logger, double timeoutMs);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Remote classifier HTTP request failed")]
    private static partial void LogHttpError(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Remote classifier encountered an unexpected error")]
    private static partial void LogUnexpectedError(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Remote classifier result is unusable: {Problem}")]
    private static partial void LogUnusableResult(ILogger logger, string problem);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Remote classifier input needs more than the {MaxRequests} requests allowed")]
    private static partial void LogTooManyRequests(ILogger logger, int maxRequests);
}
