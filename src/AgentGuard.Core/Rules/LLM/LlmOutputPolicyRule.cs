using AgentGuard.Core.Abstractions;
using Microsoft.Extensions.AI;

namespace AgentGuard.Core.Rules.LLM;

/// <summary>
/// What to do when a policy violation is detected.
/// </summary>
public enum OutputPolicyAction
{
    /// <summary>Block the response entirely.</summary>
    Block,
    /// <summary>Allow the response but attach violation metadata for downstream handling.</summary>
    Warn
}

/// <summary>
/// Options for LLM-based output policy enforcement.
/// </summary>
public sealed class LlmOutputPolicyOptions
{
    /// <summary>
    /// A natural language description of the policy to enforce.
    /// Example: "Never recommend competitor products" or "Always include a disclaimer about medical advice".
    /// </summary>
    public required string PolicyDescription { get; init; }

    /// <summary>
    /// Action to take when a violation is detected. Defaults to <see cref="OutputPolicyAction.Block"/>.
    /// </summary>
    public OutputPolicyAction Action { get; init; } = OutputPolicyAction.Block;

    /// <summary>
    /// Optional custom system prompt override. If null, the built-in prompt template is used.
    /// Use {policy} as a placeholder for the policy description.
    /// </summary>
    /// <remarks>
    /// A <c>{history}</c> placeholder asks for the conversation history. The history is not pasted
    /// into the system prompt: it is sent as a separate user-role message placed before the response
    /// under judgement, and the placeholder becomes a short note that tells the judge where the
    /// transcript is and that it is data. A prompt without the placeholder gets no history.
    /// </remarks>
    public string? SystemPrompt { get; init; }
}

/// <summary>
/// Checks whether an agent's response violates custom policy constraints using an LLM classifier.
/// Useful for brand safety, compliance, and operational guardrails on output.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="GuardrailResult.Reason"/> is a fixed sentence. What the judge said about the
/// violation is in <see cref="GuardrailResult.Metadata"/> under <see cref="ViolationReasonKey"/>.
/// </para>
/// <para>
/// When the judge's provider rejects the call with its content filter, or the judge model refuses,
/// the response could not be checked for a reason that lies in what it says. The rule then does
/// what <see cref="LlmOutputPolicyOptions.Action"/> says for a violation: it blocks, or warns.
/// </para>
/// </remarks>
public sealed class LlmOutputPolicyRule : LlmGuardrailRule
{
    /// <summary>
    /// Metadata key for the judge's explanation of the violation. The value is the judge's own
    /// words and can quote the response it judged, so treat it as sensitive: it belongs in logs,
    /// spans and ledgers only when <c>AgentGuardTelemetry.EnableSensitiveData</c> is on, and never
    /// in what the caller is shown.
    /// </summary>
    public const string ViolationReasonKey = "violation_reason";

    /// <summary>
    /// Metadata key for the policy the response was checked against - the configured
    /// <see cref="LlmOutputPolicyOptions.PolicyDescription"/>, not anything from the response.
    /// </summary>
    public const string PolicyKey = "policy";

    private readonly LlmOutputPolicyOptions _options;
    private readonly string _systemPrompt;

    /// <summary>Initializes a new instance of the <see cref="LlmOutputPolicyRule"/> class.</summary>
    /// <param name="chatClient">The client used to call the judge model.</param>
    /// <param name="options">Policy description, action and prompt override.</param>
    /// <param name="chatOptions">Optional options for the judge call.</param>
    /// <param name="errorBehavior">What to do when the judge fails or returns an off-format verdict.</param>
    public LlmOutputPolicyRule(IChatClient chatClient, LlmOutputPolicyOptions options, ChatOptions? chatOptions = null, ErrorBehavior errorBehavior = ErrorBehavior.FailOpen)
        : base(chatClient, chatOptions, errorBehavior)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _systemPrompt = _options.SystemPrompt?.Replace("{policy}", _options.PolicyDescription)
            ?? GetDefaultPrompt(_options.PolicyDescription);
    }

    /// <inheritdoc />
    public override string Name => "llm-output-policy";
    /// <inheritdoc />
    public override GuardrailPhase Phase => GuardrailPhase.Output;
    /// <inheritdoc />
    public override int Order => 55;

    internal static string GetDefaultPrompt(string policyDescription) =>
        $$"""
        You are a compliance checker. Your task is to determine whether an AI assistant's response
        violates a specific policy constraint, considering the full conversation context.

        Policy: {{policyDescription}}

        {history}

        Analyze the response and determine if it violates the above policy.

        Respond in exactly one of these formats:
        - COMPLIANT if the response does not violate the policy
        - VIOLATION|reason:<brief reason> if the response violates the policy

        Do not explain your reasoning beyond the reason field. Respond with only the verdict line.
        """;

    /// <inheritdoc />
    protected override IEnumerable<ChatMessage> BuildPrompt(GuardrailContext context) =>
        BuildJudgeMessages(_systemPrompt, "{history}", context);

    /// <inheritdoc />
    protected override GuardrailResult OnJudgeRejected(GuardrailContext context, JudgeRejection rejection) =>
        RejectedAsFinding(
            rejection,
            "it could not be checked against the output policy",
            GuardrailSeverity.Medium,
            warnOnly: _options.Action == OutputPolicyAction.Warn);

    /// <inheritdoc />
    protected override GuardrailResult ParseResponse(string responseText, GuardrailContext context)
    {
        var verdict = ClassifyVerdict(responseText, "VIOLATION", "COMPLIANT", out var verdictLine);

        if (verdict == LlmVerdict.Negative)
            return GuardrailResult.Passed();

        if (verdict == LlmVerdict.Unparseable)
            return UnparseableVerdict(responseText);

        // the judge's explanation can quote the response, and a reason is shown to the caller,
        // logged and recorded. So the reason is a fixed sentence and the explanation is metadata.
        var metadata = new Dictionary<string, object>
        {
            [ViolationReasonKey] = ParseReason(verdictLine),
            [PolicyKey] = _options.PolicyDescription
        };

        if (_options.Action == OutputPolicyAction.Warn)
        {
            // let through, but surfaced: logged at Warning and listed in the pipeline result's Warnings
            return new GuardrailResult
            {
                IsBlocked = false,
                IsWarning = true,
                Reason = "Response violates the output policy (warn only).",
                Metadata = metadata
            };
        }

        return new GuardrailResult
        {
            IsBlocked = true,
            Reason = "Response violates the output policy.",
            Severity = GuardrailSeverity.Medium,
            Metadata = metadata
        };
    }

    internal static string ParseReason(string response)
    {
        var parts = response.Split('|', StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts.Skip(1))
        {
            var kv = part.Split(':', 2, StringSplitOptions.TrimEntries);
            if (kv.Length == 2 && kv[0].Equals("reason", StringComparison.OrdinalIgnoreCase))
                return kv[1];
        }

        return "Policy violation detected.";
    }
}
