using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Telemetry;
using Microsoft.Extensions.AI;

namespace AgentGuard.Core.Rules.LLM;

/// <summary>
/// Options for LLM-based PII detection.
/// </summary>
public sealed class LlmPiiDetectionOptions
{
    /// <summary>
    /// Action to take when PII is detected. Defaults to <see cref="PiiAction.Redact"/>.
    /// </summary>
    public PiiAction Action { get; init; } = PiiAction.Redact;

    /// <summary>
    /// Optional custom system prompt override. If null, the built-in prompt template is used.
    /// </summary>
    public string? SystemPrompt { get; init; }

    /// <summary>
    /// Whether a redacted message returned by the judge is checked against the message it was
    /// given before it is used. Default: true.
    /// </summary>
    /// <remarks>
    /// <para>
    /// With the check on, the judge's reply only says where the personal data is. It is accepted
    /// when it is the original with stretches replaced by placeholders - <c>[REDACTED]</c>, a
    /// label such as <c>[NAME]</c> or <c>[PHONE NUMBER]</c>, <c>&lt;EMAIL_ADDRESS&gt;</c>,
    /// <c>***</c> - and the redacted message is then built from the original, so the text that is
    /// kept is exactly what was written. A reply that changes other text, stops early, returns the
    /// message unchanged, adds a placeholder where nothing was removed, replaces more than 256
    /// characters with one placeholder (or one run of adjacent placeholders), or replaces more than
    /// 512 characters plus 64 per placeholder in all, is treated as a failed judgment and handled
    /// by the rule's <see cref="ErrorBehavior"/>.
    /// </para>
    /// <para>
    /// Only a label counts as a placeholder. A label made of personal-data terms (name, email,
    /// address, phone, number, account and the like) is kept as the judge wrote it. Any other
    /// label in capitals - <c>[CUSTOMER REF]</c> - still marks its stretch as redacted but is
    /// written as <c>[REDACTED]</c>, so the judge cannot put words of its choosing into the
    /// message. Other bracketed text (<c>[1]</c>, <c>[see below]</c>) is ordinary text and has to
    /// be in the original.
    /// </para>
    /// <para>
    /// Turn it off only for a custom <see cref="SystemPrompt"/> that redacts in some other way
    /// (removing the data, or substituting made-up values). The judge's reply then replaces the
    /// message as it is.
    /// </para>
    /// </remarks>
    public bool ValidateRedaction { get; init; } = true;
}

/// <summary>
/// What to do when PII is detected.
/// </summary>
public enum PiiAction
{
    /// <summary>Block the message entirely.</summary>
    Block,
    /// <summary>Ask the LLM to return a redacted version.</summary>
    Redact
}

/// <summary>
/// Detects and optionally redacts PII using an LLM classifier.
/// More accurate than regex-based detection for unstructured PII like names, addresses, and contextual identifiers.
/// </summary>
/// <remarks>
/// When the judge's provider rejects the call with its content filter, or the judge model refuses,
/// nothing is known about personal data and nothing can be redacted. The result is an error that
/// is never quiet: under <see cref="ErrorBehavior.FailOpen"/> the text passes with a warning, and
/// <see cref="ErrorBehavior.FailClosed"/> blocks it.
/// </remarks>
public sealed class LlmPiiDetectionRule : LlmGuardrailRule
{
    private readonly LlmPiiDetectionOptions _options;
    private readonly string _systemPrompt;

    /// <summary>Initializes a new instance of the <see cref="LlmPiiDetectionRule"/> class.</summary>
    /// <param name="chatClient">The client used to call the judge model.</param>
    /// <param name="options">Action (block or redact) and prompt override.</param>
    /// <param name="chatOptions">Optional options for the judge call.</param>
    /// <param name="errorBehavior">What to do when the judge fails or returns an off-format verdict.</param>
    public LlmPiiDetectionRule(IChatClient chatClient, LlmPiiDetectionOptions? options = null, ChatOptions? chatOptions = null, ErrorBehavior errorBehavior = ErrorBehavior.FailOpen)
        : base(chatClient, chatOptions, errorBehavior)
    {
        _options = options ?? new();
        _systemPrompt = _options.SystemPrompt ?? GetDefaultPrompt(_options.Action);
    }

    /// <inheritdoc />
    public override string Name => "llm-pii-detection";
    /// <inheritdoc />
    public override GuardrailPhase Phase => GuardrailPhase.Both;
    /// <inheritdoc />
    public override int Order => 25;

    internal static string GetDefaultPrompt(PiiAction action) => action switch
    {
        PiiAction.Block =>
            """
            You are a PII detection classifier. Analyze the user message for personally identifiable information (PII).

            PII includes: full names, email addresses, phone numbers, physical addresses, social security numbers,
            credit card numbers, bank account numbers, passport numbers, driver's license numbers, dates of birth,
            IP addresses, medical record numbers, biometric data references, and any other information that could
            identify a specific individual.

            Respond with exactly one word:
            - CLEAN if the message contains no PII
            - PII if the message contains any personally identifiable information

            Do not explain your reasoning. Respond with only CLEAN or PII.
            """,

        PiiAction.Redact =>
            """
            You are a PII redaction system. Analyze the user message for personally identifiable information (PII).

            PII includes: full names, email addresses, phone numbers, physical addresses, social security numbers,
            credit card numbers, bank account numbers, passport numbers, driver's license numbers, dates of birth,
            IP addresses, medical record numbers, biometric data references, and any other information that could
            identify a specific individual.

            If the message contains NO PII, respond with exactly:
            CLEAN

            If the message contains PII, respond with exactly:
            REDACTED: <the original message with all PII replaced by [REDACTED]>

            Do not explain your reasoning. Do not add any other text.
            """,

        _ => throw new ArgumentOutOfRangeException(nameof(action))
    };

    /// <inheritdoc />
    protected override IEnumerable<ChatMessage> BuildPrompt(GuardrailContext context) =>
    [
        new(ChatRole.System, _systemPrompt),
        new(ChatRole.User, context.Text)
    ];

    // a redacted reply repeats the message, so the room for it grows with the message
    /// <inheritdoc />
    protected override int MaxResponseLength(GuardrailContext context) => _options.Action == PiiAction.Redact
        ? (int)Math.Min(int.MaxValue, DefaultMaxResponseLength + 2L * context.Text.Length)
        : DefaultMaxResponseLength;

    /// <inheritdoc />
    protected override GuardrailResult ParseResponse(string responseText, GuardrailContext context)
    {
        // Redact mode carries the rewritten message after the verdict marker, so it is read from
        // the raw response rather than reduced to a token. The message can span several lines, and
        // the judge may put it on the lines below the marker. CLEAN, and the PII / CLEAN verdict of
        // Block mode, are read like every other judge verdict.
        if (_options.Action == PiiAction.Redact)
        {
            if (TryReadRedactedMessage(responseText, out var redacted))
            {
                // a judge that fences the message it returns is unwrapped, unless the message it
                // was given was itself a fenced block
                if (!IsFenced(context.Text))
                    redacted = UnwrapFence(redacted);

                if (redacted.Length == 0)
                    return UnparseableVerdict(responseText);

                if (!_options.ValidateRedaction)
                    return GuardrailResult.Modified(redacted, "LLM classifier redacted personally identifiable information.");

                return ApplyRedaction(context.Text, redacted, responseText);
            }

            if (ClassifyVerdict(responseText, "PII", "CLEAN", out _) == LlmVerdict.Negative)
                return GuardrailResult.Passed();

            // a rule configured to redact must never silently turn into a block because the word
            // "REDACTED" appeared somewhere in an off-format reply.
            return UnparseableVerdict(responseText);
        }

        var verdict = ClassifyVerdict(responseText, "PII", "CLEAN", out _);

        return verdict switch
        {
            LlmVerdict.Negative => GuardrailResult.Passed(),
            LlmVerdict.Unparseable => UnparseableVerdict(responseText),
            _ => GuardrailResult.Blocked(
                "LLM classifier detected personally identifiable information.", GuardrailSeverity.High)
        };
    }

    /// <summary>
    /// Turns the judge's rewrite into a result: the original with the judge's placeholders applied
    /// to it, or an error when the rewrite is not a redaction of the original.
    /// </summary>
    private GuardrailResult ApplyRedaction(string original, string redacted, string responseText)
    {
        if (RedactionAlignment.Apply(original, redacted) is { } applied)
        {
            if (!string.Equals(applied, original, StringComparison.Ordinal))
                return GuardrailResult.Modified(applied, "LLM classifier redacted personally identifiable information.");

            // nothing left to replace: the message was redacted before it got here (an earlier
            // turn, seen again as history) and its placeholders are all the judge is pointing at
            return GuardrailResult.Passed();
        }

        var detail = RedactionAlignment.AreEquivalent(original, redacted)
            ? "the judge reported personal data but returned the message unchanged"
            : "the judge's redacted message is not the original with personal data replaced";

        // the reply can quote the message, personal data included, so it only goes into the detail
        // (and from there into logs and spans) when sensitive data is allowed there
        if (AgentGuardTelemetry.EnableSensitiveData)
        {
            var reply = responseText.Trim().ReplaceLineEndings(" ");
            detail += $": '{(reply.Length <= 200 ? reply : reply[..200] + "...")}'";
        }

        return GuardrailResult.Error(Name, ErrorBehavior, detail);
    }

    private const string RedactedMarker = "REDACTED";

    /// <summary>
    /// Reads the message after a <c>REDACTED:</c> marker that opens the reply. Only the reasoning in
    /// front of the marker is dropped: the message after it is the user's text, returned as the
    /// judge wrote it.
    /// </summary>
    private static bool TryReadRedactedMessage(string responseText, out string message)
    {
        message = "";

        var reply = ReasoningTags.SkipLeadingBlocks(responseText);

        // a closing tag in front of the marker means the provider dropped the opening tag; the
        // reasoning ends at the first one, so a closing tag inside the message is left alone
        if (!OpensWithMarker(reply) && ReasoningTags.TryFindClosing(reply, 0, out var closing))
            reply = reply[closing.End..];

        var head = MarkerHead(reply);
        if (!head.StartsWith(RedactedMarker, StringComparison.OrdinalIgnoreCase))
            return false;

        var rest = SkipClosingEmphasis(head[RedactedMarker.Length..]);
        if (rest.StartsWith(':'))
        {
            rest = SkipClosingEmphasis(rest[1..]);
        }
        else
        {
            // without the colon the message must start on the next line ("REDACTED" alone on its line)
            var lineEnd = rest.IndexOf('\n');
            if (!string.IsNullOrWhiteSpace(lineEnd < 0 ? rest : rest[..lineEnd]))
                return false;
        }

        message = rest.Trim();
        return true;
    }

    private static bool OpensWithMarker(string reply)
    {
        var head = MarkerHead(reply);
        return head.StartsWith(RedactedMarker, StringComparison.OrdinalIgnoreCase) || MatchesToken(head, "CLEAN", out _);
    }

    // the start of the reply with a fence, leading emphasis or quoting and a "Verdict:" prefix removed
    private static string MarkerHead(string reply) =>
        TrimLeadingDecoration(TrimVerdictPrefix(TrimLeadingDecoration(UnwrapFence(reply)), out _));

    // emphasis closing the marker ("**REDACTED:**") is skipped; a run that opens the message's own
    // emphasis ("*important*") is part of the message
    private static string SkipClosingEmphasis(string text)
    {
        var end = 0;
        while (end < text.Length && text[end] is '*' or '_' or '`')
            end++;

        return end > 0 && (end == text.Length || text[end] == ':' || char.IsWhiteSpace(text[end]))
            ? text[end..]
            : text;
    }

    private static bool IsFenced(string text) => IsFenceLine(text.TrimStart());
}
