using System.Globalization;
using AgentGuard.Core.Abstractions;

namespace AgentGuard.Azure.ProtectedMaterial;

/// <summary>
/// Options for the Azure Protected Material rule.
/// </summary>
public sealed class AzureProtectedMaterialOptions
{
    /// <summary>
    /// When true, also analyzes code content. Code is taken from
    /// <see cref="GuardrailContext.Properties"/> under the key "Code" (string),
    /// or falls back to analyzing <see cref="GuardrailContext.Text"/> as code.
    /// Default: false (text analysis only).
    /// </summary>
    public bool AnalyzeCode { get; init; }

    /// <summary>
    /// Action to take when protected material is detected.
    /// Defaults to <see cref="ProtectedMaterialAction.Block"/>.
    /// </summary>
    public ProtectedMaterialAction Action { get; init; } = ProtectedMaterialAction.Block;

    /// <summary>
    /// What to do when the analysis could not be done: the service is unreachable, throttles (429
    /// after the retries), answers 408 or 5xx, the evaluation runs out of
    /// <see cref="AzureAnalysisLimits.Timeout"/>, or a success response lacks the analysis.
    /// Default: <see cref="ErrorBehavior.FailOpen"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="ErrorBehavior.FailOpen"/> and <see cref="ErrorBehavior.Warn"/> let an outage
    /// through, and nothing else. An answer that will not change by itself - a redirect, or a 4xx
    /// status other than 408 and 429, such as the 401 of a wrong key or the 404 of a wrong endpoint -
    /// is thrown to the caller as <see cref="HttpRequestException"/> under them, since passing it
    /// would switch the check off for good without anyone noticing. Under
    /// <see cref="ErrorBehavior.FailClosed"/> every failure, of either kind, is a blocking error
    /// result. Output over <see cref="AzureAnalysisLimits.MaxRequests"/> is reported as too long
    /// whatever this is.
    /// </remarks>
    public ErrorBehavior OnError { get; init; } = ErrorBehavior.FailOpen;
}

/// <summary>
/// What to do when protected material is detected.
/// </summary>
public enum ProtectedMaterialAction
{
    /// <summary>Block the response entirely.</summary>
    Block,
    /// <summary>Allow the response but attach detection metadata (citations, license info) for downstream handling.</summary>
    Warn
}

/// <summary>
/// Guardrail rule that uses Azure Content Safety's Protected Material APIs to detect
/// copyrighted text (lyrics, articles, recipes) and code from GitHub repositories
/// in LLM-generated output.
/// Order 76 - runs after LLM copyright rule (75) as a complementary cloud-based check.
/// Fails open on an outage by default (<see cref="AzureProtectedMaterialOptions.OnError"/>); a
/// rejected key, a wrong endpoint or another answer that is not an outage is thrown instead. Output
/// that needs more requests than the client's <see cref="AzureAnalysisLimits.MaxRequests"/> was not
/// scanned and is handled like a match: blocked (Medium severity, <c>inputTooLong</c> metadata), or
/// let through with a warning when <see cref="AzureProtectedMaterialOptions.Action"/> is
/// <see cref="ProtectedMaterialAction.Warn"/>. One evaluation - the text analysis and, when
/// <see cref="AzureProtectedMaterialOptions.AnalyzeCode"/> is on, the code analysis - shares one
/// <see cref="AzureAnalysisLimits.Timeout"/>; the request limit applies to each of the two.
/// </summary>
public sealed class AzureProtectedMaterialRule : IGuardrailRule
{
    private readonly AzureProtectedMaterialClient _client;
    private readonly AzureProtectedMaterialOptions _options;

    /// <summary>Initializes a new instance of the <see cref="AzureProtectedMaterialRule"/> class.</summary>
    /// <param name="client">The configured Azure client.</param>
    /// <param name="options">Rule options. Defaults when null.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <see cref="AzureProtectedMaterialOptions.OnError"/> or
    /// <see cref="AzureProtectedMaterialOptions.Action"/> is not a defined value.
    /// </exception>
    public AzureProtectedMaterialRule(
        AzureProtectedMaterialClient client,
        AzureProtectedMaterialOptions? options = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? new();

        // an undefined value would be handled as fail-open, quietly turning the rule off for every failure
        if (!Enum.IsDefined(_options.OnError))
            throw new ArgumentOutOfRangeException(nameof(options), _options.OnError, "OnError must be a defined ErrorBehavior value.");

        // an undefined action would be handled as Block; it is a mistake all the same
        if (!Enum.IsDefined(_options.Action))
            throw new ArgumentOutOfRangeException(nameof(options), _options.Action, "Action must be a defined ProtectedMaterialAction value.");
    }

    /// <inheritdoc />
    public string Name => "azure-protected-material";
    /// <inheritdoc />
    public GuardrailPhase Phase => GuardrailPhase.Output;
    /// <inheritdoc />
    public int Order => 76;

    /// <inheritdoc />
    /// <exception cref="HttpRequestException">
    /// Thrown when the service answers with a redirect or a 4xx status other than 408 and 429, unless
    /// <see cref="AzureProtectedMaterialOptions.OnError"/> is <see cref="ErrorBehavior.FailClosed"/>.
    /// </exception>
    public async ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context, CancellationToken cancellationToken = default)
    {
        // every other rule short-circuits here; without it an empty turn costs a billable call and
        // usually comes back 400.
        if (string.IsNullOrWhiteSpace(context.Text))
            return GuardrailResult.Passed();

        try
        {
            // one deadline for the evaluation, however many analyses it runs
            using var deadline = _client.Limits.StartDeadline(cancellationToken);
            return await EvaluateAsync(context, deadline.Token, cancellationToken);
        }
        catch (HttpRequestException ex) when (_options.OnError == ErrorBehavior.FailClosed && AzureHttp.IsPermanentFailure(ex))
        {
            // failing closed blocks on every failure; under FailOpen and Warn the exception goes on
            // to the caller, as an answer that will not change is not an outage to ride out
            return GuardrailResult.Error(
                Name, ErrorBehavior.FailClosed, string.Create(CultureInfo.InvariantCulture, $"Azure Protected Material answered with HTTP {(int)ex.StatusCode!.Value}, which is not a transient failure."));
        }
    }

    private async ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context, CancellationToken deadline, CancellationToken cancellationToken)
    {
        // Always check text
        var textResult = await _client.AnalyzeTextAsync(context.Text, deadline, cancellationToken);
        if (textResult.InputTooLong)
            return InputTooLong(ProtectedMaterialType.Text);
        if (textResult.IsError)
            return Failed();
        if (textResult.Detected)
        {
            return BuildResult(
                "Azure Protected Material detected copyrighted text content (e.g. song lyrics, articles, recipes).",
                ProtectedMaterialType.Text);
        }

        // Optionally check code
        if (_options.AnalyzeCode)
        {
            var code = context.Properties.TryGetValue("Code", out var codeObj) && codeObj is string codeStr
                ? codeStr
                : context.Text;

            var codeResult = await _client.AnalyzeCodeAsync(code, deadline, cancellationToken);
            if (codeResult.InputTooLong)
                return InputTooLong(ProtectedMaterialType.Code);
            if (codeResult.IsError)
                return Failed();
            if (codeResult.Detected)
            {
                var metadata = new Dictionary<string, object>
                {
                    ["materialType"] = "code"
                };

                if (codeResult.CodeCitations.Count > 0)
                {
                    metadata["codeCitations"] = codeResult.CodeCitations.Select(c => new Dictionary<string, object>
                    {
                        ["license"] = c.License,
                        ["sourceUrls"] = c.SourceUrls
                    }).ToList();

                    var licenses = string.Join(", ",
                        codeResult.CodeCitations.Select(c => c.License).Distinct());
                    var reason = $"Azure Protected Material detected code from GitHub repositories (licenses: {licenses}).";

                    return BuildResult(reason, ProtectedMaterialType.Code, metadata);
                }

                return BuildResult(
                    "Azure Protected Material detected code from GitHub repositories.",
                    ProtectedMaterialType.Code, metadata);
            }
        }

        return GuardrailResult.Passed();
    }

    private GuardrailResult Failed() =>
        GuardrailResult.Error(Name, _options.OnError, "Azure Protected Material could not analyze the output (see the client's log for the failure).");

    // output the request limit does not cover was not scanned, and not because anything failed, so
    // OnError has no say. It is handled like the match it may contain: blocked, or - when the host
    // chose to let matches through with a warning - let through with one
    private GuardrailResult InputTooLong(ProtectedMaterialType materialType)
    {
        var maxRequests = _client.Limits.MaxRequests;
        var kind = materialType.ToString().ToLowerInvariant();
        var reason = string.Create(CultureInfo.InvariantCulture,
            $"Output is too long for Azure Protected Material to scan completely: its {kind} needs more than the {maxRequests} requests that MaxRequests allows. Shorten it or raise {nameof(AzureAnalysisLimits)}.{nameof(AzureAnalysisLimits.MaxRequests)} on the client (0 = no limit).");
        var metadata = new Dictionary<string, object>
        {
            ["materialType"] = kind,
            ["inputTooLong"] = true,
            ["maxRequests"] = maxRequests
        };

        if (_options.Action == ProtectedMaterialAction.Warn)
            return new GuardrailResult { IsBlocked = false, IsWarning = true, Reason = reason + " It was not scanned (warn only).", Metadata = metadata };

        return GuardrailResult.Blocked(reason, GuardrailSeverity.Medium) with { Metadata = metadata };
    }

    private GuardrailResult BuildResult(
        string reason, ProtectedMaterialType materialType,
        Dictionary<string, object>? metadata = null)
    {
        metadata ??= new Dictionary<string, object>
        {
            ["materialType"] = materialType.ToString().ToLowerInvariant()
        };

        if (!metadata.ContainsKey("materialType"))
            metadata["materialType"] = materialType.ToString().ToLowerInvariant();

        if (_options.Action == ProtectedMaterialAction.Warn)
        {
            // let through, but surfaced: logged at Warning and listed in the pipeline result's Warnings
            return new GuardrailResult
            {
                IsBlocked = false,
                IsWarning = true,
                Reason = $"Azure Protected Material detection found protected {materialType.ToString().ToLowerInvariant()} in the response (warn only).",
                Metadata = metadata
            };
        }

        return new GuardrailResult
        {
            IsBlocked = true,
            Reason = reason,
            Severity = GuardrailSeverity.High,
            Metadata = metadata
        };
    }
}
