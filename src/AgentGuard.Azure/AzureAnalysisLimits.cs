namespace AgentGuard.Azure;

/// <summary>
/// What one analysis by an Azure AI Content Safety client may cost: how many requests it may make
/// and how long it may take. Shared by <see cref="PromptShield.AzurePromptShieldClient"/>,
/// <see cref="ProtectedMaterial.AzureProtectedMaterialClient"/> and
/// <see cref="ContentSafety.AzureContentSafetyClassifier"/>.
/// </summary>
/// <remarks>
/// The services take at most 10,000 characters per request, so longer input is analyzed in several
/// requests, each a billable call. Without a limit the number of calls is whatever the length of the
/// input makes it - and whoever writes the input chooses its length - so one very long prompt could
/// spend the resource's rate limit, after which every other evaluation fails until it recovers.
/// </remarks>
public sealed class AzureAnalysisLimits
{
    // the longest delay CancellationTokenSource.CancelAfter accepts
    private const double MaxTimeoutMilliseconds = uint.MaxValue - 1d;

    /// <summary>
    /// The most requests one analysis may make; 0 removes the limit. Input that needs more is not
    /// sent at all and is reported as too long, which the rules block (Medium severity,
    /// <c>inputTooLong</c> metadata) whatever their <c>OnError</c> is: it could not be scanned in
    /// full, and passing it would let padding switch the check off. Default: 16, which covers about
    /// 130,000 characters of prose in a prompt (Prompt Shields, whose windows overlap by 2,000; at
    /// least 99,000 characters however the text is laid out), 160,000 characters of documents, or
    /// about 145,000 characters of text (Content Safety and Protected Material; at least 129,000).
    /// </summary>
    /// <remarks>
    /// A request the service throttles (HTTP 429) is sent again, up to three times by the Prompt
    /// Shields and Protected Material clients and as often as the SDK's retry policy says for
    /// Content Safety. Those attempts are not counted here; <see cref="Timeout"/> bounds them.
    /// </remarks>
    public int MaxRequests { get; init; } = 16;

    /// <summary>
    /// How long one analysis may take, every request, retry and rate-limit wait included: a positive
    /// time span, or <see cref="System.Threading.Timeout.InfiniteTimeSpan"/> for no deadline. An
    /// analysis that runs out of time is a failed one, handled by the rule's <c>OnError</c> like an
    /// unreachable service. Default: 30 seconds.
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The limits to use: <paramref name="limits"/> once checked, or the defaults when it is null.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when a limit is out of range.</exception>
    internal static AzureAnalysisLimits Validated(AzureAnalysisLimits? limits, string paramName)
    {
        limits ??= new AzureAnalysisLimits();

        if (limits.MaxRequests < 0)
            throw new ArgumentOutOfRangeException(paramName, limits.MaxRequests, "MaxRequests must be 0 (no limit) or greater.");

        if (limits.Timeout != System.Threading.Timeout.InfiniteTimeSpan
            && (limits.Timeout <= TimeSpan.Zero || limits.Timeout.TotalMilliseconds > MaxTimeoutMilliseconds))
        {
            throw new ArgumentOutOfRangeException(
                paramName, limits.Timeout, "Timeout must be a positive time span of at most about 49 days, or Timeout.InfiniteTimeSpan for none.");
        }

        return limits;
    }

    /// <summary>Whether an analysis that needs <paramref name="requestCount"/> requests is over the limit.</summary>
    internal bool IsOver(int requestCount) => MaxRequests > 0 && requestCount > MaxRequests;

    /// <summary>How many items to enumerate at most to learn whether the limit is passed: one more than it.</summary>
    internal int CountUpTo => MaxRequests > 0 ? MaxRequests + 1 : int.MaxValue;

    /// <summary>
    /// A token source that is canceled when the caller cancels or the analysis runs out of time. The
    /// caller's own token tells the two apart.
    /// </summary>
    internal CancellationTokenSource StartDeadline(CancellationToken cancellationToken)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (Timeout != System.Threading.Timeout.InfiniteTimeSpan)
            deadline.CancelAfter(Timeout);

        return deadline;
    }
}
