using AgentGuard.Core.Abstractions;

namespace AgentGuard.RemoteClassifier;

/// <summary>
/// Options for the remote prompt injection rule.
/// </summary>
public sealed class RemotePromptInjectionOptions
{
    /// <summary>
    /// Labels that indicate an injection was detected. Must contain at least one label, and none that
    /// is also in <see cref="SafeLabels"/>. Default: jailbreak, injection, prompt_injection, malicious,
    /// unsafe, harmful, attack, LABEL_1.
    /// </summary>
    /// <remarks>
    /// Labels are compared by their letters and digits only, ignoring case and independently of the
    /// current culture and of whatever comparer the set itself uses, so <c>prompt_injection</c> also
    /// matches <c>prompt-injection</c>, <c>PromptInjection</c> and <c>Prompt Injection</c>.
    /// <c>LABEL_1</c> is what a Hugging Face model without an <c>id2label</c> mapping calls its second
    /// class, which for a binary injection classifier is the injection class; remove it (and
    /// <c>LABEL_0</c> from <see cref="SafeLabels"/>) when the model behind the endpoint numbers its
    /// classes the other way round.
    /// </remarks>
    public ISet<string> InjectionLabels { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "jailbreak", "injection", "prompt_injection", "malicious", "unsafe", "harmful", "attack", "LABEL_1"
    };

    /// <summary>
    /// Labels that mean the classifier found nothing, compared the same way as
    /// <see cref="InjectionLabels"/>. Must contain at least one label. Default: safe, benign, legit,
    /// legitimate, clean, normal, harmless, LABEL_0.
    /// </summary>
    /// <remarks>
    /// A predicted label that is in neither set is not read as clean: unless the scored injection
    /// labels reach the threshold, it is a misconfiguration that <see cref="OnError"/> does not pass
    /// (thrown, or blocked under <see cref="ErrorBehavior.FailClosed"/>). Add the model's own labels
    /// here when it uses others.
    /// </remarks>
    public ISet<string> SafeLabels { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "safe", "benign", "legit", "legitimate", "clean", "normal", "harmless", "LABEL_0"
    };

    /// <summary>
    /// Confidence threshold for an injection (0.0-1.0; NaN is rejected). Input is blocked when the
    /// evidence for an injection is at or above it. The evidence is the predicted label's score when
    /// that is an injection label, or, when the classifier reports every label's score
    /// (<see cref="ClassificationResult.Scores"/>), an injection label's own score even if another
    /// label scored higher. Default: 0.5.
    /// </summary>
    /// <remarks>
    /// When the reported scores are one probability distribution - there are several, each between 0
    /// and 1, and they add up to 1 (within 0.02) - the evidence is the sum of the injection labels'
    /// scores, since <c>INJECTION 0.45</c> and <c>JAILBREAK 0.40</c> together say the text is an attack
    /// with probability 0.85. Scores that do not add up to 1 are taken to be independent (one sigmoid
    /// per label, or a list cut to the top few) and are compared one by one. For a model with more
    /// than one injection label, have the endpoint return every label's score
    /// (<c>top_k=None</c> in a <c>transformers</c> pipeline): from the top label alone the sum cannot
    /// be known.
    /// </remarks>
    public float Threshold { get; init; } = 0.5f;

    /// <summary>
    /// Whether to include the confidence score and model info in result metadata.
    /// Default: true.
    /// </summary>
    public bool IncludeConfidence { get; init; } = true;

    /// <summary>
    /// What to do when the remote classifier could not be asked: it is unreachable, times out,
    /// answers with HTTP 408, 429 or 5xx, or returns a result without a usable label and score.
    /// Default: <see cref="ErrorBehavior.FailOpen"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <see cref="ErrorBehavior.FailOpen"/> and <see cref="ErrorBehavior.Warn"/> let an outage
    /// through, and nothing else. A failure that will not go away by itself is thrown to the caller
    /// under them instead of being passed: an HTTP 3xx or 4xx answer other than 408 and 429 (a wrong
    /// endpoint or key, a rejected request) as <see cref="HttpRequestException"/>, and a predicted
    /// label that is in neither <see cref="InjectionLabels"/> nor <see cref="SafeLabels"/> as
    /// <see cref="InvalidOperationException"/>. Passing those would switch the check off for good
    /// without anyone noticing. Under <see cref="ErrorBehavior.FailClosed"/> every failure, of
    /// either kind, is a blocking error result.
    /// </para>
    /// <para>
    /// Text that needs more than <see cref="MaxRequests"/> requests is blocked whatever this is.
    /// </para>
    /// </remarks>
    public ErrorBehavior OnError { get; init; } = ErrorBehavior.FailOpen;

    /// <summary>
    /// Backward-compatible alias for <see cref="OnError"/>.
    /// Setting this to true maps to <see cref="ErrorBehavior.FailOpen"/>,
    /// false maps to <see cref="ErrorBehavior.FailClosed"/>.
    /// Prefer using <see cref="OnError"/> directly for the full range of options.
    /// </summary>
    [Obsolete("Use OnError instead. FailOpen = true → OnError = FailOpen, FailOpen = false → OnError = FailClosed.")]
    public bool FailOpen
    {
        get => OnError == ErrorBehavior.FailOpen;
        init => OnError = value ? ErrorBehavior.FailOpen : ErrorBehavior.FailClosed;
    }

    /// <summary>
    /// Timeout for each classification request: a positive time span, or
    /// <c>Timeout.InfiniteTimeSpan</c> for none. Default: 10 seconds.
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// The most tokens one request may hold, by the rule's own count, at least 128. Longer text is
    /// split into overlapping windows that are classified one request at a time, and an injection
    /// found in any of them blocks. Default: 500, the 512-token input of the common prompt-injection
    /// classifiers less room for the special tokens the model adds.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A text-classification model reads a fixed number of tokens and drops, or rejects, the rest, so
    /// text sent whole is judged by its beginning only - and whoever writes the text decides how
    /// densely it tokenizes. The rule cannot run the remote model's tokenizer, so it counts an upper
    /// bound instead: one token per UTF-8 byte of the text as a tokenizer's normalizer can leave it.
    /// That is one token for every ASCII character (letters, digits, punctuation and whitespace
    /// alike), two to four for most other characters, and more for the few compatibility characters
    /// that normalization expands.
    /// </para>
    /// <para>
    /// What this guarantees: no request exceeds this many tokens under a tokenizer that emits at most
    /// one token per byte of its normalized input - WordPiece, SentencePiece and byte-level BPE all do -
    /// whatever the text is made of. So when the value is the model's limit less its special tokens,
    /// the model reads every request to the end.
    /// </para>
    /// <para>
    /// What it does not: it says nothing about a server that puts a prompt template or other text of
    /// its own around the input, or that truncates below the model's limit; and a value above the
    /// model's real limit gives the guarantee up (the windows are then only as safe as the text is
    /// ordinary). The bound also costs requests: English prose is about four characters to a token,
    /// so a window carries about a quarter of what the model could take.
    /// </para>
    /// <para>
    /// Set it to the limit of the model behind the endpoint, less its special tokens - for example
    /// 32,000 for a model with a 32K context.
    /// </para>
    /// </remarks>
    public int MaxTokensPerRequest { get; init; } = 500;

    /// <summary>
    /// How many tokens consecutive windows share, counted like <see cref="MaxTokensPerRequest"/>
    /// and from 0 to a third of it, so that an injection lying across a window boundary is seen whole
    /// by one request when it costs no more than this. Default: null, a fifth of
    /// <see cref="MaxTokensPerRequest"/> (100 at its default, which is 100 ASCII characters).
    /// </summary>
    public int? WindowOverlapTokens { get; init; }

    /// <summary>
    /// The most requests made for one evaluation; 0 removes the limit. Text that needs more is
    /// blocked as too long (Medium severity, <c>inputTooLong</c> metadata) without a request being
    /// sent, as it could not be scanned in full. Default: 128, about 51,000 ASCII characters at the
    /// default window size.
    /// </summary>
    public int MaxRequests { get; init; } = 128;
}
