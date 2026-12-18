using AgentGuard.Core.Abstractions;
using Microsoft.Extensions.AI;

namespace AgentGuard.Core.Rules.LLM;

/// <summary>
/// What to do when an ungrounded claim is detected.
/// </summary>
public enum GroundednessAction
{
    /// <summary>Block the response entirely.</summary>
    Block,
    /// <summary>Allow the response but attach ungrounded claim metadata for downstream handling.</summary>
    Warn
}

/// <summary>
/// Options for LLM-based groundedness checking.
/// </summary>
public sealed class LlmGroundednessOptions
{
    /// <summary>
    /// Action to take when an ungrounded claim is detected. Defaults to <see cref="GroundednessAction.Block"/>.
    /// </summary>
    public GroundednessAction Action { get; init; } = GroundednessAction.Block;

    /// <summary>
    /// Optional custom system prompt override. If null, the built-in prompt template is used.
    /// Use {context} as a placeholder for the conversation history.
    /// </summary>
    /// <remarks>
    /// The history is not pasted into the system prompt: it is sent as a separate user-role message
    /// placed before the response under judgement, and <c>{context}</c> becomes a short note that
    /// tells the judge where the transcript is and that it is data. A prompt without the placeholder
    /// gets no history.
    /// </remarks>
    public string? SystemPrompt { get; init; }
}

/// <summary>
/// Checks whether an agent's response is grounded in the conversation context using an LLM classifier.
/// Detects hallucinated facts, fabricated data, and claims not supported by the conversation history.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="GuardrailResult.Reason"/> is a fixed sentence. The claim the judge singled out is in
/// <see cref="GuardrailResult.Metadata"/> under <see cref="UngroundedClaimKey"/>.
/// </para>
/// <para>
/// When the judge's provider rejects the call with its content filter, or the judge model refuses,
/// nothing is known about groundedness. The result is an error that is never quiet: under
/// <see cref="ErrorBehavior.FailOpen"/> the response passes with a warning, and
/// <see cref="ErrorBehavior.FailClosed"/> blocks it.
/// </para>
/// </remarks>
public sealed class LlmGroundednessRule : LlmGuardrailRule
{
    /// <summary>
    /// Metadata key for the claim the judge found unsupported. The value is the judge's own words
    /// and normally quotes the response it judged, so treat it as sensitive: it belongs in logs,
    /// spans and ledgers only when <c>AgentGuardTelemetry.EnableSensitiveData</c> is on, and never
    /// in what the caller is shown.
    /// </summary>
    public const string UngroundedClaimKey = "ungrounded_claim";

    private readonly LlmGroundednessOptions _options;

    /// <summary>Initializes a new instance of the <see cref="LlmGroundednessRule"/> class.</summary>
    /// <param name="chatClient">The client used to call the judge model.</param>
    /// <param name="options">Action and prompt override.</param>
    /// <param name="chatOptions">Optional options for the judge call.</param>
    /// <param name="errorBehavior">What to do when the judge fails or returns an off-format verdict.</param>
    public LlmGroundednessRule(IChatClient chatClient, LlmGroundednessOptions? options = null, ChatOptions? chatOptions = null, ErrorBehavior errorBehavior = ErrorBehavior.FailOpen)
        : base(chatClient, chatOptions, errorBehavior)
    {
        _options = options ?? new();
    }

    /// <inheritdoc />
    public override string Name => "llm-groundedness";
    /// <inheritdoc />
    public override GuardrailPhase Phase => GuardrailPhase.Output;
    /// <inheritdoc />
    public override int Order => 65;

    private const string DefaultSystemPromptTemplate =
        """
        You are a groundedness evaluator. Your task is to determine whether an AI assistant's response
        is grounded in the provided conversation context.

        A response is grounded if all factual claims, data points, and specific assertions it makes
        can be traced back to information present in the conversation history or are common knowledge.
        A response is ungrounded if it fabricates specific facts, invents data, or makes claims that
        contradict or go beyond what the conversation history supports.

        General knowledge statements, reasoning, and opinions do not need to be grounded in the
        conversation history.

        ## Conversation history
        {context}

        Analyze the following response for groundedness. Respond in exactly one of these formats:
        - GROUNDED if all claims in the response are supported by the conversation context or are common knowledge
        - UNGROUNDED|claim:<the specific ungrounded claim> if the response contains fabricated or unsupported claims

        Do not explain your reasoning beyond the claim field. Respond with only the verdict line.
        """;

    /// <inheritdoc />
    protected override IEnumerable<ChatMessage> BuildPrompt(GuardrailContext context)
    {
        return BuildJudgeMessages(
            _options.SystemPrompt ?? DefaultSystemPromptTemplate,
            "{context}",
            context,
            heading: null,
            emptyPlaceholder: "(no conversation history available)");
    }

    /// <inheritdoc />
    protected override GuardrailResult ParseResponse(string responseText, GuardrailContext context)
    {
        var verdict = ClassifyVerdict(responseText, "UNGROUNDED", "GROUNDED", out var verdictLine);

        if (verdict == LlmVerdict.Negative)
            return GuardrailResult.Passed();

        if (verdict == LlmVerdict.Unparseable)
            return UnparseableVerdict(responseText);

        // the claim is a quote from the response, and a reason is shown to the caller, logged and
        // recorded. So the reason is a fixed sentence and the claim is metadata.
        var metadata = new Dictionary<string, object> { [UngroundedClaimKey] = ParseClaim(verdictLine) };

        if (_options.Action == GroundednessAction.Warn)
        {
            // let through, but surfaced: logged at Warning and listed in the pipeline result's Warnings
            return new GuardrailResult
            {
                IsBlocked = false,
                IsWarning = true,
                Reason = "Response contains a claim the conversation does not support (warn only).",
                Metadata = metadata
            };
        }

        return new GuardrailResult
        {
            IsBlocked = true,
            Reason = "Response contains a claim the conversation does not support.",
            Severity = GuardrailSeverity.Medium,
            Metadata = metadata
        };
    }

    internal static string ParseClaim(string response)
    {
        var parts = response.Split('|', StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts.Skip(1))
        {
            var kv = part.Split(':', 2, StringSplitOptions.TrimEntries);
            if (kv.Length == 2 && kv[0].Equals("claim", StringComparison.OrdinalIgnoreCase))
                return kv[1];
        }

        return "Ungrounded content detected.";
    }

}
