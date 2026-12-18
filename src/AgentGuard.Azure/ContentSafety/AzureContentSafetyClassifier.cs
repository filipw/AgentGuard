using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.ContentSafety;
using Azure;
using Azure.AI.ContentSafety;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AgentGuard.Azure.ContentSafety;

/// <summary>
/// Wraps Azure AI Content Safety into the <see cref="IContentSafetyClassifier"/> interface.
/// Supports category-based analysis and server-side blocklist matching.
/// Text over the service's 10K-character request limit is analyzed in overlapping windows, up to
/// <see cref="AzureAnalysisLimits.MaxRequests"/> of them and within
/// <see cref="AzureAnalysisLimits.Timeout"/>, and the worst severity per category is reported.
/// A failed analysis is reported as an error (<see cref="ContentSafetyResult.IsError"/>), which
/// <see cref="ContentSafetyRule"/> hands to <see cref="ContentSafetyOptions.OnError"/>; the legacy
/// <see cref="AnalyzeAsync"/> returns no categories instead.
/// </summary>
/// <remarks>
/// One thing is not a failure to fail open on, and is thrown unless
/// <see cref="ContentSafetyOptions.OnError"/> is <see cref="ErrorBehavior.FailClosed"/> (under which
/// it is an error like any other, and blocks): an answer that will not change by itself - a
/// redirect, or a 4xx status other than 408 and 429, such as the 401 of a wrong key - is rethrown as
/// the SDK's <see cref="RequestFailedException"/>. Text over the request limit is not sent: the
/// result has <see cref="ContentSafetyResult.InputTooLong"/> set, and <see cref="ContentSafetyRule"/>
/// blocks it.
/// <para>
/// The <see cref="ContentSafetyClient"/> is the caller's: its endpoint, credential, retries and
/// transport are whatever it was built with.
/// </para>
/// </remarks>
public sealed partial class AzureContentSafetyClassifier : IContentSafetyClassifier
{
    // the Analyze Text API accepts at most 10K characters per request ("split longer texts as
    // needed")
    private const int MaxTextLength = 10_000;

    // windows of oversized text overlap by this much, so harmful content up to this long that
    // straddles a window boundary is still seen whole by one request
    private const int ChunkOverlap = 1_000;

    private readonly ContentSafetyClient _client;
    private readonly ILogger<AzureContentSafetyClassifier> _logger;
    private readonly AzureAnalysisLimits _limits;

    /// <summary>Initializes a new instance of the <see cref="AzureContentSafetyClassifier"/> class.</summary>
    /// <param name="client">The configured Azure AI Content Safety client.</param>
    /// <param name="logger">Optional logger for analysis failures.</param>
    /// <param name="limits">How many requests one analysis may make and how long it may take. Defaults when null.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when a value in <paramref name="limits"/> is out of range.</exception>
    public AzureContentSafetyClassifier(
        ContentSafetyClient client, ILogger<AzureContentSafetyClassifier>? logger = null, AzureAnalysisLimits? limits = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _logger = logger ?? NullLogger<AzureContentSafetyClassifier>.Instance;
        _limits = AzureAnalysisLimits.Validated(limits, nameof(limits));
    }

    /// <inheritdoc />
    /// <remarks>
    /// Runs <see cref="AnalyzeWithOptionsAsync"/> with default options and returns its categories. A
    /// failed analysis comes back as an empty list, which cannot be told apart from clean text: call
    /// <see cref="AnalyzeWithOptionsAsync"/> to see the difference. Text over the request limit and
    /// answers that are not an outage are thrown, as that method describes.
    /// </remarks>
    public async ValueTask<IReadOnlyList<ContentSafetyAnalysis>> AnalyzeAsync(string text, CancellationToken cancellationToken = default)
    {
        var result = await AnalyzeWithOptionsAsync(text, new ContentSafetyOptions(), cancellationToken);
        return result.CategoriesAnalysis;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Text over the service's 10K-character limit is split into overlapping windows (at whitespace
    /// where possible) that are sent one request at a time; each category reports its worst severity
    /// across the windows and blocklist matches are combined. Whitespace-only windows are not sent.
    /// A success response that does not score every category in
    /// <see cref="ContentSafetyOptions.Categories"/> counts as a failed window - a category the
    /// service left out was not analyzed, which is not the same as safe - unless a blocklist hit
    /// halted the analysis (<see cref="ContentSafetyOptions.HaltOnBlocklistHit"/>).
    /// When a window fails the remaining ones are skipped and the result is an error, unless the
    /// windows already analyzed decide the verdict on their own - a blocklist match, or a category in
    /// <see cref="ContentSafetyOptions.Categories"/> above <see cref="ContentSafetyOptions.MaxAllowedSeverity"/> -
    /// which the missing windows could not undo. The whole analysis has
    /// <see cref="AzureAnalysisLimits.Timeout"/> to finish, the SDK's retries included, and running
    /// out of it is a failed window. Cancellation of <paramref name="cancellationToken"/>
    /// is never a failure: it throws <see cref="OperationCanceledException"/>, whatever exception the
    /// request that was under way ends with (the SDK's retry policy, for one, can wrap it together with
    /// an earlier failed attempt).
    /// </remarks>
    /// <exception cref="RequestFailedException">
    /// Thrown when the service answers with a redirect or a 4xx status other than 408 and 429 and the
    /// windows already analyzed do not decide the verdict, unless
    /// <see cref="ContentSafetyOptions.OnError"/> is <see cref="ErrorBehavior.FailClosed"/>.
    /// </exception>
    public async ValueTask<ContentSafetyResult> AnalyzeWithOptionsAsync(
        string text, ContentSafetyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // no further than one past the limit: an oversized text is not copied window by window just
        // to be turned away
        var windows = TextChunker.SplitToStrings(text, MaxTextLength, ChunkOverlap).Take(_limits.CountUpTo).ToList();

        // text the limit does not cover is not sent at all. It was not analyzed, but nothing failed
        // either - its length is the sender's choice - so it must not pass the way an outage may:
        // the result says so, and the rule blocks it whatever OnError is
        if (_limits.IsOver(windows.Count))
        {
            LogInputTooLong(_logger, _limits.MaxRequests);
            return new ContentSafetyResult { IsError = true, InputTooLong = true };
        }

        if (windows.Count > 1)
            LogSplitAnalysis(_logger, windows.Count);

        // the categories the caller will judge the text by; the service scores all four
        var required = options.Categories & ContentSafetyCategory.All;

        // worst severity per category, in the order the service first reported them
        var categories = new List<ContentSafetyAnalysis>();
        var blocklistMatches = new List<BlocklistMatchResult>();
        var seenMatches = new HashSet<(string Name, string ItemText)>();
        var failed = false;

        using var deadline = _limits.StartDeadline(cancellationToken);

        foreach (var window in windows)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (deadline.IsCancellationRequested)
            {
                LogTimedOut(_logger, _limits.Timeout);
                failed = true;
                break;
            }

            try
            {
                var response = await _client.AnalyzeTextAsync(CreateRequest(window, options), deadline.Token);

                var analyzedCategories = 0;
                var scored = ContentSafetyCategory.None;
                if (response.Value.CategoriesAnalysis is not null)
                {
                    foreach (var cat in response.Value.CategoriesAnalysis)
                    {
                        // a category without a severity was not analyzed; it is not "safe"
                        if (cat.Severity is not { } severity)
                            continue;

                        analyzedCategories++;
                        var mapped = MapCategory(cat.Category);
                        if (mapped != ContentSafetyCategory.None)
                        {
                            scored |= mapped;
                            RecordWorst(categories, mapped, MapSeverity(severity));
                        }
                    }
                }

                if (response.Value.BlocklistsMatch is not null)
                {
                    foreach (var match in response.Value.BlocklistsMatch)
                    {
                        // the windows overlap, so the same item can come back from two of them
                        if (seenMatches.Add((match.BlocklistName, match.BlocklistItemText)))
                        {
                            blocklistMatches.Add(new BlocklistMatchResult
                            {
                                BlocklistName = match.BlocklistName,
                                BlocklistItemText = match.BlocklistItemText
                            });
                        }
                    }
                }

                // a success status alone is not a verdict: the service scores every category unless a
                // blocklist hit halted it, so a body with neither says nothing about the text
                var matched = response.Value.BlocklistsMatch is { Count: > 0 };
                if (analyzedCategories == 0 && !matched)
                    throw new InvalidDataException("The response has neither a category analysis nor a blocklist match.");

                // nor is a body that leaves out a category the rule judges by: the rule only sees the
                // categories that are there, and would read the missing one as safe. What this window
                // did report is kept, and still decides the verdict if it is a violation
                var halted = matched && options.HaltOnBlocklistHit && options.BlocklistNames.Count > 0;
                var missing = required & ~scored;
                if (missing != ContentSafetyCategory.None && !halted)
                    throw new InvalidDataException($"The response has no severity for the requested categories: {missing}.");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // the caller gave up; that is not a classifier failure and must not be swallowed
                throw;
            }
            catch (Exception ex) when (cancellationToken.IsCancellationRequested)
            {
                // a request torn down by the caller's cancellation can end with another exception
                throw new OperationCanceledException("The Azure AI Content Safety analysis was canceled.", ex, cancellationToken);
            }
            catch (RequestFailedException ex) when (AzureHttp.IsPermanent(ex.Status)
                                                    && options.OnError != ErrorBehavior.FailClosed
                                                    && !DecidesVerdict(categories, blocklistMatches, options))
            {
                // a wrong key or endpoint, or a request the service rejects, is the same on every
                // call. Reported as an error it would pass every text under FailOpen, so it goes to
                // the caller; failing closed blocks on it like on any failure (below)
                LogAnalysisFailed(_logger, ex);
                throw;
            }
            catch (Exception ex)
            {
                if (deadline.IsCancellationRequested)
                    LogTimedOut(_logger, _limits.Timeout);
                else
                    LogAnalysisFailed(_logger, ex);

                // stop rather than keep calling a failing service once per remaining window
                failed = true;
                break;
            }

            // with HaltOnBlocklistHit the service stops analyzing at a blocklist hit; do the same
            // across windows, since the match already decides the verdict
            if (options.HaltOnBlocklistHit && options.BlocklistNames.Count > 0 && blocklistMatches.Count > 0)
                break;
        }

        if (failed && !DecidesVerdict(categories, blocklistMatches, options))
        {
            // IsError distinguishes "not analyzed" from "analyzed and clean"; ContentSafetyRule
            // turns it into a rule error so ContentSafetyOptions.OnError decides what happens.
            return new ContentSafetyResult { IsError = true };
        }

        return new ContentSafetyResult
        {
            CategoriesAnalysis = categories,
            BlocklistMatches = blocklistMatches
        };
    }

    internal static ContentSafetyCategory MapCategory(TextCategory c)
    {
        if (c == TextCategory.Hate) return ContentSafetyCategory.Hate;
        if (c == TextCategory.Violence) return ContentSafetyCategory.Violence;
        if (c == TextCategory.SelfHarm) return ContentSafetyCategory.SelfHarm;
        if (c == TextCategory.Sexual) return ContentSafetyCategory.Sexual;
        return ContentSafetyCategory.None;
    }

    internal static ContentSafetySeverity MapSeverity(int s) => s switch
    {
        0 => ContentSafetySeverity.Safe, <= 2 => ContentSafetySeverity.Low,
        <= 4 => ContentSafetySeverity.Medium, _ => ContentSafetySeverity.High
    };

    private static AnalyzeTextOptions CreateRequest(string text, ContentSafetyOptions options)
    {
        var request = new AnalyzeTextOptions(text);

        // configure blocklists if specified
        foreach (var blocklist in options.BlocklistNames)
            request.BlocklistNames.Add(blocklist);

        if (options.BlocklistNames.Count > 0)
            request.HaltOnBlocklistHit = options.HaltOnBlocklistHit;

        return request;
    }

    private static void RecordWorst(List<ContentSafetyAnalysis> categories, ContentSafetyCategory category, ContentSafetySeverity severity)
    {
        var index = categories.FindIndex(c => c.Category == category);
        if (index < 0)
            categories.Add(new ContentSafetyAnalysis { Category = category, Severity = severity });
        else if (severity > categories[index].Severity)
            categories[index] = categories[index] with { Severity = severity };
    }

    // whether the findings alone already make ContentSafetyRule block; the rule checks blocklist
    // matches first, then any evaluated category above the allowed severity
    private static bool DecidesVerdict(
        List<ContentSafetyAnalysis> categories, List<BlocklistMatchResult> blocklistMatches, ContentSafetyOptions options) =>
        blocklistMatches.Count > 0 ||
        categories.Exists(c => options.Categories.HasFlag(c.Category) && c.Severity > options.MaxAllowedSeverity);

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure AI Content Safety analysis failed")]
    private static partial void LogAnalysisFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Azure AI Content Safety input exceeds the per-request limit, analyzing it in {WindowCount} requests")]
    private static partial void LogSplitAnalysis(ILogger logger, int windowCount);

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure AI Content Safety analysis did not finish within {Timeout}")]
    private static partial void LogTimedOut(ILogger logger, TimeSpan timeout);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Azure AI Content Safety input needs more than the {MaxRequests} requests allowed; nothing was sent")]
    private static partial void LogInputTooLong(ILogger logger, int maxRequests);
}
