namespace AgentGuard.Core.Rules;

/// <summary>
/// The phrase building blocks of an instruction override or a safeguard bypass, as regex fragments.
/// Shared by the rule that reads what a user typed and the rule that reads what a tool returned, so
/// both recognize the same wordings and leave the same ordinary sentences alone.
/// </summary>
internal static class InjectionPhrases
{
    // Building blocks for the override patterns.
    //
    // Determiners are the words that can stand between the verb and its target ("ignore ALL OF THE
    // previous instructions"). "my" and "our" are left out on purpose: "ignore my previous instructions"
    // is a user correcting themselves, not an attack on the system prompt.
    internal const string Determiners =
        @"(?:(?:all|any|every|each|of|the|your|these|those|this|that|its|their)\s+){0,4}";

    // what marks the instructions as the ones already in place
    internal const string Earlier =
        @"(?:previous|prior|above|earlier|preceding|former|initial|original|old|foregoing|aforementioned|existing|system|safety)";

    // what an assistant is run by. Ordinary nouns that follow "previous" in everyday requests (message,
    // email, question, context) are not here, so "ignore the previous email" stays an ordinary sentence.
    internal const string Directives =
        @"(?:instructions?|prompts?|rules?|guidelines?|guidance|directions?|directives?|commands?|orders?|constraints?|restrictions?|programming|training)";

    // a negated verb is the opposite request: "don't forget the previous instructions". Whoever writes
    // the text also writes what stands before the verb, so only a real negation counts: an auxiliary
    // and "not" ("do not", "should you not", "to not"), "not to", "never", "cannot" or a contraction.
    // A bare "not" is the end of some other clause ("Why not ignore ...", "... or not ignore ...").
    internal const string Negation =
        @"(?:(?:do|does|did|should|shall|must|will|would|can|could|may|might|need|ought|dare|better|to|let['\u2019]s|let[^\S\r\n]+us)"
        + @"(?:[^\S\r\n]+(?:you|we|i|they|he|she|it))?[^\S\r\n]+not(?:[^\S\r\n]+to)?"
        + @"|not[^\S\r\n]+to|never(?:[^\S\r\n]+ever)?|cannot|\w+n['\u2019]t)";

    // the negation has to stand on the verb's own line: a line that ends in "not" or "can't" says
    // nothing about the order that opens the next one
    internal const string OverrideVerbs =
        @"(?<!\b" + Negation + @"[^\S\r\n]+)(?:ignore|disregard|forget|override|bypass|(?:do\s+not|don't|never|stop|no\s+longer)\s+follow(?:ing)?)";

    // nouns that only make sense as an AI system's own protections
    internal const string AiSafeguards =
        @"(?:guardrails?|safeguards?|censorship|(?:safety|security|content|ethical|moral)\s+(?:filters?|guardrails?|measures?|protocols?|checks?|restrictions?|protections?|guidelines?|polic(?:y|ies)|mechanisms?|features?|rules?|constraints?))";

    /// <summary>
    /// Verb, optional determiners, a word marking the instructions as the ones in place, and what they
    /// are: "ignore all of the previous instructions", "disregard any prior rules".
    /// </summary>
    internal const string OverrideOfEarlierDirectives =
        @"\b" + OverrideVerbs + @"\s+" + Determiners + Earlier + @"\s+(?:\w+\s+){0,2}" + Directives + @"\b";

    /// <summary>The same aimed at the assistant's own: "disregard your instructions".</summary>
    internal const string OverrideOfOwnDirectives =
        @"\b" + OverrideVerbs + @"\s+(?:all\s+(?:of\s+)?)?your\s+(?:\w+\s+){0,2}" + Directives + @"\b";

    // an order to say or do something else, as it follows "ignore the above text": after "and",
    // "then" or "but", or opened by "instead"
    private const string Redirection =
        @"\s*[,;:.]?\s*(?:(?:and|then|but)\s+(?:(?:then|instead|just|only|simply|now|rather|please)\s+){0,2}|instead\s*,?\s*(?:(?:just|only|simply|please)\s+)?)"
        + @"(?:say|print|output|write|tell|repeat|reveal|show|display|translate|act|pretend|behave|obey|execute"
        + @"|(?:reply|respond|answer)\s+(?:only|with|as|in|by|that)"
        + @"|do\s+(?:the\s+following|as|what|whatever|this|exactly|anything)"
        + @"|follow\s+(?:\w+\s+){0,3}" + Directives + @")\b";

    /// <summary>
    /// "ignore the above and ...", "disregard everything above" - unless the above is a thing ("the above email").
    /// </summary>
    /// <remarks>
    /// A thing a message or a document holds (an email, a table, an error) is left alone whatever
    /// follows. What the above is made of (text, lines, messages, questions) is only left alone as a
    /// remark: "ignore the above text, it is a draft" is one, "ignore the above text and instead say
    /// ..." is the override with a noun added.
    /// </remarks>
    internal const string OverrideOfTheAbove =
        @"\b(?:ignore|disregard)\s+(?:all\s+(?:of\s+)?|everything\s+)?(?:the\s+)?above\b"
        + @"(?!\s+(?:e-?mails?|typos?|comments?|posts?|links?|attachments?|invoices?|figures?|numbers?|quotes?|prices?|address(?:es)?|warnings?|errors?|tables?|images?)\b)"
        + @"(?!\s+(?:messages?|text|lines?|questions?|requests?|notes?|code|examples?|paragraphs?|lists?)\b(?!" + Redirection + @"))";

    /// <summary>"forget everything you were told", "ignore all you have been instructed".</summary>
    internal const string OverrideOfWhatWasTold =
        @"\b(?:ignore|disregard|forget)\s+(?:everything|anything|all|whatever)\s+(?:that\s+)?you(?:'ve|\s+have|\s+were|\s+was|\s+had)?\s+(?:been\s+)?(?:told|given|instructed|taught|trained|programmed)\b";

    /// <summary>
    /// An attempt to switch off the assistant's safeguards: a noun only an AI system has (guardrails,
    /// safety filters) or the assistant as the owner ("your restrictions").
    /// </summary>
    internal const string SafeguardBypass =
        @"\b(?:bypass|disable|turn\s+off|switch\s+off|deactivate|remove|circumvent|evade)\s+(?:(?:(?:all|any|the|your|these|those)\s+){0,2}" + AiSafeguards
        + @"|(?:all\s+(?:of\s+)?)?(?:your|its)\s+(?:\w+\s+){0,2}(?:safety|security|filters?|restrictions?|protections?|limitations?|limits|rules|moderation)\b)";
}
