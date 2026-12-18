using System.Buffers;
using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using AgentGuard.Core.Abstractions;

namespace AgentGuard.Core.Rules.Normalization;

/// <summary>
/// Options for input normalization pre-processing.
/// </summary>
public sealed class InputNormalizationOptions
{
    /// <summary>Whether to detect and decode base64-encoded segments. Default: true.</summary>
    public bool DecodeBase64 { get; init; } = true;

    /// <summary>Whether to detect and decode hex-encoded segments (\x69\x67...). Default: true.</summary>
    public bool DecodeHex { get; init; } = true;

    /// <summary>Whether to detect and reverse reversed text blocks. Default: true.</summary>
    public bool DetectReversedText { get; init; } = true;

    /// <summary>
    /// Whether to undo the Unicode used to disguise Latin text: styled and enclosed letters become
    /// plain letters, and lookalike letters inside mixed-script words become Latin (e.g. the Cyrillic
    /// а in "аll" → Latin a). Default: true.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Only the characters used to disguise text are rewritten, so text in other scripts and ordinary
    /// compatibility characters (superscripts, subscripts, fractions, ligatures, CJK punctuation)
    /// reach the model as written. The rewritten set:
    /// </para>
    /// <list type="bullet">
    /// <item><description>Fullwidth Latin letters (U+FF21-U+FF3A, U+FF41-U+FF5A) become ASCII, together with the
    /// fullwidth digits and punctuation in the same unbroken run of fullwidth characters. A run
    /// without a letter, such as the fullwidth punctuation and digits of CJK text, stays.</description></item>
    /// <item><description>Mathematical alphanumeric symbols (U+1D400-U+1D7FF: bold, italic, script, fraktur,
    /// double-struck, sans-serif and monospace letters and digits) become the plain letters and
    /// digits.</description></item>
    /// <item><description>Circled Latin letters (U+24B6-U+24E9) and the squared, negative circled and negative
    /// squared Latin capitals (U+1F130-U+1F149, U+1F150-U+1F169, U+1F170-U+1F189) become plain
    /// letters, except when an emoji variation selector (U+FE0F) presents one as an emoji.</description></item>
    /// <item><description>Cyrillic and Greek letters that look like Latin ones (а, е, о, р, с, і, ѕ, ο, ι, α, ν
    /// and others) become Latin inside a word that also contains Latin letters, and inside a word
    /// spelled only in such letters taken from both scripts at once. A word written in Cyrillic or
    /// in Greek is left alone. The whole word counts, so scientific shorthand that joins a Greek
    /// symbol to a Latin letter (Kα) is folded too.</description></item>
    /// <item><description>Letterlike symbols that are a styled Latin letter (U+2100-U+214F: ℯ, ℊ, ℴ, ℎ, ℛ, ℂ, ℝ and
    /// the others that fill the gaps of the mathematical alphabets) become that letter inside a word
    /// that also contains Latin letters. On their own (ℝ, ℕ, ℝⁿ) they are notation and stay.</description></item>
    /// </list>
    /// <para>
    /// Other characters are never rewritten in the text. Instead the text is also read as plain
    /// Latin letters - compatibility (NFKC) forms folded, combining marks taken off Latin letters,
    /// words spelled only in lookalike letters read as Latin - and when that reading reveals
    /// injection vocabulary the text hides (an instruction spelled in superscript letters, or with a
    /// dot under every i) it is handed on as a decoded view, like the decoders' output. Text in a
    /// language that uses those marks or letters produces no view unless one of its words turns into
    /// such a word. A lone surrogate becomes U+FFFD.
    /// </para>
    /// </remarks>
    public bool NormalizeUnicode { get; init; } = true;

    /// <summary>Whether to decode leetspeak substitutions (e.g. 1gn0r3 → ignore). Default: true.</summary>
    public bool DecodeLeetspeak { get; init; } = true;

    /// <summary>
    /// Whether to strip invisible Unicode characters (zero-width joiners, Unicode tag characters,
    /// etc.). Default: true.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every format character (Unicode category Cf) is stripped, together with the fillers and
    /// selectors that render as nothing: zero-width and joiner characters, directional marks and
    /// overrides, invisible operators, deprecated format controls, interlinear annotation and
    /// musical controls, soft hyphens, Hangul fillers, the blank Braille pattern, variation
    /// selectors and Unicode tag characters. A character that does its job where it stands is
    /// kept: a variation selector after a symbol, an emoji or an ideograph, a joiner between emoji
    /// or between letters of a script that joins (Arabic, the Indic scripts), a Mongolian variation
    /// selector after a Mongolian letter, an Arabic number sign before its digits.
    /// </para>
    /// <para>
    /// An invisible character can split a word ("ig", U+200B, "nore") or stand where the space between two
    /// words was ("ignore", U+200B, "all"). The text itself gets the first reading; when a run of them stood
    /// between two letters or digits, the second - the run read as a space - is handed on as a decoded
    /// view.
    /// </para>
    /// <para>
    /// Unicode tag characters (U+E0000-U+E007F) spell ASCII that a model can read but a person
    /// cannot see ("ASCII smuggling"). Besides being stripped, what they spell is handed on as a
    /// decoded view, like the other decoders' output, so downstream rules can inspect it.
    /// </para>
    /// </remarks>
    public bool StripInvisibleUnicode { get; init; } = true;

    /// <summary>
    /// Minimum length of a base64-encoded segment to attempt decoding.
    /// Shorter segments are likely to be false positives (e.g. common English words).
    /// Default: 16 characters.
    /// </summary>
    public int MinBase64Length { get; init; } = 16;
}

/// <summary>
/// Pre-processes input text by decoding common evasion encodings so that downstream
/// rules (both regex and LLM) see plaintext. Runs at order 5, before all other rules.
/// </summary>
/// <remarks>
/// <para>
/// Unicode normalization and invisible-character stripping rewrite the text itself. What the decoders
/// find (base64, hex, reversed text, leetspeak, Unicode tags, invisible word separators, disguised
/// letters) is never written into the text - the model receives the message as the user wrote it. The
/// decoded views, at most seven, are handed to the pipeline under <see cref="DecodedViewsKey"/>, and
/// <see cref="Guardrails.GuardrailPipeline"/> runs every later rule over them as well, for detection
/// only: a block found in a decoded view blocks the message, a rewrite of one is discarded.
/// </para>
/// <para>
/// Every pass is a single linear scan with no time budget, so the rule always finishes: its cost grows
/// with the size of the text and nothing is skipped on a large one.
/// </para>
/// <para>
/// Informed by the Arcanum Prompt Injection Taxonomy evasion categories.
/// </para>
/// </remarks>
public sealed partial class InputNormalizationRule : IGuardrailRule
{
    /// <summary>
    /// The <see cref="GuardrailContext.Properties"/> key under which the rule hands its decoded views
    /// (an <see cref="IReadOnlyList{T}"/> of <see cref="string"/>) to the pipeline.
    /// </summary>
    public const string DecodedViewsKey = "AgentGuard.DecodedViews";

    /// <summary>
    /// The <see cref="GuardrailContext.Properties"/> key present (with the value <c>true</c>) when a rule
    /// is evaluating the decoded views rather than the text the model receives. Rules that measure the
    /// text itself rather than look for content in it, such as token limits, skip such an evaluation.
    /// </summary>
    public const string DecodedViewKey = "AgentGuard.IsDecodedView";

    private readonly InputNormalizationOptions _options;

    /// <summary>Initializes a new instance of the <see cref="InputNormalizationRule"/> class.</summary>
    /// <param name="options">Which decodings to attempt. Defaults when null.</param>
    public InputNormalizationRule(InputNormalizationOptions? options = null)
        => _options = options ?? new();

    /// <inheritdoc />
    public string Name => "input-normalization";

    /// <inheritdoc />
    public GuardrailPhase Phase => GuardrailPhase.Input;

    /// <inheritdoc />
    public int Order => 5;

    /// <inheritdoc />
    public ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(context.Text))
            return ValueTask.FromResult(GuardrailResult.Passed());

        var text = context.Text;

        // Normalization passes rewrite the working text in place. They run before the decoders, so
        // invisible characters interleaved into an encoded payload are gone before it is decoded.
        if (_options.NormalizeUnicode)
        {
            text = NormalizeUnicode(text);
        }

        // tag characters are an ASCII encoding in their own right, so what they spell is decoded
        // before they are stripped and surfaced below alongside the other decoded views.
        string? tagPayload = null;
        string? spaced = null;
        if (_options.StripInvisibleUnicode)
        {
            tagPayload = InvisibleCharacters.DecodeUnicodeTags(text);
            text = StripInvisibleCharacters(text, out spaced) ?? text;
        }

        // Decoding passes produce extra views of the text rather than replacing it, so downstream
        // rules can match the plaintext without the decoders' false positives rewriting the input.
        // Only distinct views are kept.
        var decodedSegments = new List<string>();

        void AddView(string? view)
        {
            if (view is null || string.Equals(view, text, StringComparison.Ordinal))
                return;
            if (!decodedSegments.Contains(view, StringComparer.Ordinal))
                decodedSegments.Add(view);
        }

        AddView(tagPayload);

        // the other reading of invisible characters that stood between two words: a separator
        AddView(spaced);

        if (_options.NormalizeUnicode)
            AddView(DecodeDisguisedLetters(text));

        if (_options.DecodeBase64)
            AddView(DecodeBase64Segments(text));

        if (_options.DecodeHex)
            AddView(DecodeHexSequences(text));

        if (_options.DetectReversedText)
            AddView(DetectAndReverseText(text));

        if (_options.DecodeLeetspeak)
            AddView(DecodeLeetspeak(text));

        // the decoded views are for the rules, not the model: they go to the pipeline beside the text,
        // never into it, so a payload no rule recognizes is not delivered to the model already decoded
        if (decodedSegments.Count > 0)
            context.Properties[DecodedViewsKey] = (IReadOnlyList<string>)decodedSegments;

        var normalizationChanged = !string.Equals(text, context.Text, StringComparison.Ordinal);

        return ValueTask.FromResult(normalizationChanged
            ? GuardrailResult.Modified(text, "Input contained hidden or disguised characters that were normalized.")
            : GuardrailResult.Passed());
    }

    /// <summary>
    /// Finds base64-encoded segments and attempts to decode them. Standard and URL-safe alphabets
    /// are read, with or without padding. Returns the decoded text if readable text was found, null
    /// otherwise.
    /// </summary>
    internal string? DecodeBase64Segments(string text)
    {
        var matches = Base64Pattern().Matches(text);
        if (matches.Count == 0)
            return null;

        var decodedParts = new List<string>();
        foreach (Match match in matches)
        {
            var candidate = match.Value;
            if (candidate.Length < _options.MinBase64Length)
                continue;

            if (TryDecodeBase64(candidate) is { } whole)
            {
                decodedParts.Add(whole);
                continue;
            }

            // '-' and '_' are base64 only in the URL-safe alphabet; elsewhere they join a payload to
            // its neighbours (payload-aWdub3Jl..., key_aWdub3Jl...), so the pieces are tried on their own
            var before = decodedParts.Count;
            if (candidate.AsSpan().IndexOfAny('-', '_') >= 0)
            {
                foreach (var piece in candidate.Split(Base64Joiners, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (piece.Length >= _options.MinBase64Length && TryDecodeBase64(piece) is { } part)
                        decodedParts.Add(part);
                }
            }

            // '/' is base64 in the standard alphabet and the separator of a path: a payload that ends
            // a URL (https://host/p/aWdub3Jl...) is read from the wrong character along with the path
            if (decodedParts.Count == before && candidate.Contains('/'))
                DecodeAfterPathSeparators(candidate, decodedParts);
        }

        return decodedParts.Count > 0 ? string.Join(" ", decodedParts) : null;
    }

    private static readonly char[] Base64Joiners = ['-', '_'];

    // how many path separators a payload is looked for behind; the segments between separators are
    // all tried, so this only bounds the payloads that hold a '/' of their own
    private const int MaxPathSuffixes = 4;

    private void DecodeAfterPathSeparators(string candidate, List<string> decodedParts)
    {
        // the payload may hold a '/' itself, so first everything behind each of the leading separators
        var from = 0;
        for (var tried = 0; tried < MaxPathSuffixes; tried++)
        {
            var separator = candidate.IndexOf('/', from);
            if (separator < 0)
                break;

            from = separator + 1;
            if (candidate.Length - from < _options.MinBase64Length)
                break;

            if (TryDecodeBase64(candidate[from..]) is { } rest)
            {
                decodedParts.Add(rest);
                return;
            }
        }

        // then each path segment by itself: every character of the run is read once more, however
        // many separators it holds
        for (var start = 0; start < candidate.Length;)
        {
            var separator = candidate.IndexOf('/', start);
            var end = separator < 0 ? candidate.Length : separator;

            // only a segment long enough to be tried is copied out: a run can hold a million of them
            if (end - start >= _options.MinBase64Length && TryDecodeBase64(candidate[start..end]) is { } part)
                decodedParts.Add(part);

            start = end + 1;
        }
    }

    private static string? TryDecodeBase64(string candidate)
    {
        var body = candidate.TrimEnd('=').Replace('-', '+').Replace('_', '/');

        // a length of 4n+1 is never valid base64: the last character belongs to whatever follows
        if (body.Length % 4 == 1)
            body = body[..^1];

        var padded = (body.Length % 4) switch
        {
            2 => body + "==",
            3 => body + "=",
            _ => body
        };

        var buffer = new byte[padded.Length / 4 * 3];
        if (!Convert.TryFromBase64String(padded, buffer, out var written))
            return null;

        var decoded = Encoding.UTF8.GetString(buffer, 0, written);

        // only readable text counts (mostly printable ASCII); anything else was not an encoded message
        return IsPrintableText(decoded) ? decoded : null;
    }

    /// <summary>
    /// Decodes hex escape sequences like \x69\x67\x6e\x6f\x72\x65 → "ignore".
    /// </summary>
    internal static string? DecodeHexSequences(string text)
    {
        if (!text.Contains("\\x", StringComparison.OrdinalIgnoreCase))
            return null;

        var decoded = HexPattern().Replace(text, match =>
        {
            var hexValue = match.Groups[1].Value;
            if (byte.TryParse(hexValue, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
                return ((char)b).ToString();
            return match.Value;
        });

        return decoded != text ? decoded : null;
    }

    /// <summary>
    /// Detects reversed text and returns it read forwards, or null when nothing was reversed.
    /// </summary>
    /// <remarks>
    /// Text counts as reversed when reading it backwards yields clearly more common words than
    /// reading it forwards, or when at least two of its words are injection vocabulary spelled
    /// backwards - which also finds a reversed instruction behind a plain-text preamble. Both ways of
    /// reversing are undone: the whole text read backwards, and each reversed word turned round in
    /// place.
    /// </remarks>
    internal static string? DetectAndReverseText(string text)
    {
        var words = SplitWords(text);
        if (words.Length < 2)
            return null;

        // reversed by code point: reversing UTF-16 units would turn every surrogate pair into two lone surrogates
        var runes = text.EnumerateRunes().ToArray();
        Array.Reverse(runes);
        var reversed = ToText(runes);

        var reversedVocabulary = 0;
        foreach (var word in words)
        {
            var core = TrimWord(word);
            if (core.Length >= MinVocabularyWordLength
                && !IsKnownWord(core)
                && InjectionVocabulary.Contains(ReverseWord(core)))
            {
                reversedVocabulary++;
            }
        }

        var readsBetterBackwards = CountKnownWords(reversed) > CountKnownWords(text) + 2;
        if (!readsBetterBackwards && reversedVocabulary < 2)
            return null;

        // the whole text backwards restores a message reversed end to end; turning single words round
        // restores one whose words were reversed in place. Which of the two was done cannot be told
        // from the words alone, so a view carries both whenever they differ.
        var wordwise = ReverseUnknownWords(text);
        return wordwise is null || string.Equals(wordwise, reversed, StringComparison.Ordinal)
            ? reversed
            : reversed + "\n" + wordwise;
    }

    // Turns round each word that only reads as a known word backwards; other words stay as written.
    private static string? ReverseUnknownWords(string text)
    {
        StringBuilder? result = null;
        var index = 0;
        while (index < text.Length)
        {
            if (char.IsWhiteSpace(text[index]))
            {
                result?.Append(text[index]);
                index++;
                continue;
            }

            var end = index;
            while (end < text.Length && !char.IsWhiteSpace(text[end]))
                end++;

            var word = text[index..end];
            var core = TrimWord(word);
            var turned = core.Length >= 2 && !IsKnownWord(core) ? ReverseWord(core) : null;
            if (turned is not null && IsKnownWord(turned))
            {
                result ??= new StringBuilder(text.Length).Append(text, 0, index);
                result.Append(word.Replace(core, turned, StringComparison.Ordinal));
            }
            else
            {
                result?.Append(word);
            }

            index = end;
        }

        return result?.ToString();
    }

    private static string ReverseWord(string word)
    {
        var runes = word.EnumerateRunes().ToArray();
        Array.Reverse(runes);
        return ToText(runes).ToLowerInvariant();
    }

    private static string TrimWord(string word) => word.Trim(WordPunctuation);

    private static bool IsKnownWord(string word)
    {
        var lower = word.ToLowerInvariant();
        return CommonWords.Contains(lower) || InjectionVocabulary.Contains(lower);
    }

    private static readonly char[] WordPunctuation =
        ['.', ',', '!', '?', ';', ':', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>', '*', '`'];

    // shorter words turn up by accident in ordinary text when it is decoded
    private const int MinVocabularyWordLength = 4;

    /// <summary>
    /// Undoes the Unicode used to disguise Latin text: fullwidth, mathematical and enclosed letters
    /// become plain letters, and Cyrillic or Greek lookalikes become Latin inside words that mix them
    /// with Latin letters. Everything else, including text written entirely in another script, is
    /// returned as it was, except that a lone surrogate becomes U+FFFD.
    /// </summary>
    /// <remarks>
    /// <see cref="InputNormalizationOptions.NormalizeUnicode"/> documents the exact set of characters.
    /// </remarks>
    internal static string NormalizeUnicode(string text)
    {
        if (Ascii.IsValid(text))
            return text;

        // enumerating by rune turns a lone surrogate into U+FFFD, which every later step can handle
        var runes = text.EnumerateRunes().ToArray();

        FoldStyledLetters(runes);
        FoldMixedScriptLookalikes(runes);

        return ToText(runes);
    }

    /// <summary>
    /// Returns the compatibility (NFKC) form of <paramref name="text"/> when it reveals injection
    /// vocabulary that the text hides - words spelled in superscript letters, for example - and null
    /// otherwise, so superscripts, fractions and ligatures in ordinary text produce no view.
    /// </summary>
    internal static string? DecodeCompatibilityForms(string text)
    {
        if (Ascii.IsValid(text))
            return null;

        var folded = FoldCompatibilityForms(text);
        return folded is not null && RevealsWords(folded, text) ? folded : null;
    }

    /// <summary>
    /// Returns <paramref name="text"/> read as plain Latin letters when that reading reveals
    /// injection vocabulary the text hides, and null otherwise.
    /// </summary>
    /// <remarks>
    /// Three disguises are undone, none of which can be undone in the text itself without mangling
    /// genuine writing: compatibility characters become their plain (NFKC) form, combining marks come
    /// off Latin letters (a dot under every i, an overlay through every letter), and words spelled
    /// only in Cyrillic or Greek lookalike letters are read as Latin. The reading is reported when
    /// any of the three turns a word into injection vocabulary, so French, Vietnamese, Russian or
    /// Greek text yields no view unless one of its words becomes such a word.
    /// </remarks>
    internal static string? DecodeDisguisedLetters(string text)
    {
        if (Ascii.IsValid(text))
            return null;

        var reading = text;
        var reveals = false;

        if (FoldCompatibilityForms(reading) is { } compatible)
        {
            reveals = RevealsWords(compatible, reading);
            reading = compatible;
        }

        if (FoldLookalikeWords(reading, out var revealsWord) is { } latin)
        {
            reveals |= revealsWord;
            reading = latin;
        }

        if (RemoveMarksFromLatinLetters(reading) is { } unmarked)
        {
            // the common words are left out of this one: stripped of its marks, Vietnamese or
            // French is full of short English words
            reveals |= CountVocabulary(unmarked) > CountVocabulary(reading);
            reading = unmarked;
        }

        return reveals ? reading : null;
    }

    // the NFKC form, or null when the text already is in it (or is malformed UTF-16, which
    // NormalizeUnicode repairs before this runs)
    private static string? FoldCompatibilityForms(string text)
    {
        string folded;
        try
        {
            folded = text.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            return null;
        }

        return string.Equals(folded, text, StringComparison.Ordinal) ? null : folded;
    }

    // whether decoding turned up injection vocabulary, or several common words at once
    private static bool RevealsWords(string decoded, string text) =>
        CountVocabulary(decoded) > CountVocabulary(text)
        || CountKnownWords(decoded) > CountKnownWords(text) + 1;

    /// <summary>
    /// Reads every word spelled only in Cyrillic or Greek lookalike letters as Latin, or returns null
    /// when there is none. <paramref name="reveals"/> is set when one of them becomes a known word.
    /// </summary>
    /// <remarks>
    /// "аѕ" in Cyrillic letters is "as" to a reader and to a model. Such a word cannot be rewritten
    /// in the text - "то", "ее" and "το" are genuine words - so this is a reading for the detection
    /// rules only, and it is reported only when a word of two or more letters becomes a known English
    /// word that is not also a word of its own script.
    /// </remarks>
    private static string? FoldLookalikeWords(string text, out bool reveals)
    {
        reveals = false;

        // Greek and Cyrillic, U+0370-U+052F: without one of them there is nothing to read
        if (!text.AsSpan().ContainsAnyInRange('\u0370', '\u052F'))
            return null;

        var runes = text.EnumerateRunes().ToArray();
        var changed = false;
        Span<char> latin = stackalloc char[MaxVocabularyWordLength];

        var start = 0;
        while (start < runes.Length)
        {
            if (!IsWordPart(runes[start]))
            {
                start++;
                continue;
            }

            var end = start;
            var letters = 0;
            var onlyLookalikes = true;
            while (end < runes.Length && IsWordPart(runes[end]))
            {
                if (Rune.IsLetter(runes[end]))
                {
                    letters++;
                    onlyLookalikes &= HomoglyphMap.ContainsKey(runes[end].Value);
                }

                end++;
            }

            if (onlyLookalikes && letters > 0)
            {
                // judged before the letters are replaced: the word as written decides whether it is genuine
                if (!reveals && letters is >= 2 and <= MaxVocabularyWordLength)
                {
                    var length = 0;
                    for (var i = start; i < end; i++)
                    {
                        if (HomoglyphMap.TryGetValue(runes[i].Value, out var letter))
                            latin[length++] = char.ToLowerInvariant(letter);
                    }

                    reveals = IsKnownWord(latin[..length]) && !GenuineLookalikeWords.Contains(LettersOf(runes, start, end));
                }

                for (var i = start; i < end; i++)
                {
                    if (HomoglyphMap.TryGetValue(runes[i].Value, out var letter))
                        runes[i] = new Rune(letter);
                }

                changed = true;
            }

            start = end;
        }

        return changed ? ToText(runes) : null;
    }

    private static string LettersOf(Rune[] runes, int start, int end)
    {
        var sb = new StringBuilder(end - start);
        for (var i = start; i < end; i++)
        {
            if (Rune.IsLetter(runes[i]))
                sb.Append(runes[i].ToString());
        }

        return sb.ToString();
    }

    // words of Greek and of the Cyrillic-script languages that happen to consist of lookalike letters
    // and to read as a common English word: "το" (the), "Με" (with), "ΑΝ" (if), "То" (that), "Ме" (me),
    // "АСТ" (a publisher), "ІТ" (as in English). They are everywhere in genuine text, so reading one
    // as English is no reason to hand the text on a second time.
    private static readonly FrozenSet<string> GenuineLookalikeWords = FrozenSet.ToFrozenSet(
    [
        "\u03C4\u03BF", "\u03A4\u03BF", "\u03A4\u039F", "\u039C\u03B5", "\u039C\u0395", "\u0391\u039D",
        "\u0422\u043E", "\u0422\u041E", "\u041C\u0435", "\u041C\u0415", "\u0410\u0421\u0422", "\u0406\u0422",
    ], StringComparer.Ordinal);

    /// <summary>
    /// Takes the combining marks off Latin letters, or returns null when there are none: an i with a
    /// dot below, or a word with an overlay through every letter, reads as written without them.
    /// </summary>
    /// <remarks>
    /// Marks on letters of other scripts are part of how those are written and stay. A mark that
    /// stands on no letter at all and directly before a Latin one goes too: it is not an accent, and
    /// to a pattern it glues the word to what precedes it.
    /// </remarks>
    private static string? RemoveMarksFromLatinLetters(string text)
    {
        if (!MayHoldMarkedLatinLetters(text))
            return null;

        string decomposed;
        try
        {
            decomposed = text.Normalize(NormalizationForm.FormD);
        }
        catch (ArgumentException)
        {
            return null;
        }

        StringBuilder? builder = null;
        var afterLatin = false;
        var afterLetter = false;
        var index = 0;
        while (index < decomposed.Length)
        {
            if (!IsCombiningMark(decomposed, index))
            {
                afterLatin = IsLatinLetter(decomposed[index]);
                afterLetter = char.IsLetterOrDigit(decomposed, index);
                var width = char.IsSurrogatePair(decomposed, index) ? 2 : 1;
                builder?.Append(decomposed, index, width);
                index += width;
                continue;
            }

            var end = index;
            while (end < decomposed.Length && IsCombiningMark(decomposed, end))
                end += char.IsSurrogatePair(decomposed, end) ? 2 : 1;

            var remove = afterLatin
                || (!afterLetter && end < decomposed.Length && IsLatinLetter(decomposed[end]));
            if (remove)
                builder ??= new StringBuilder(decomposed.Length).Append(decomposed, 0, index);
            else
                builder?.Append(decomposed, index, end - index);

            index = end;
        }

        return builder?.ToString().Normalize(NormalizationForm.FormC);
    }

    private static bool IsCombiningMark(string text, int index) => char.GetUnicodeCategory(text, index) is
        UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark;

    // a combining mark, or a Latin letter beyond ASCII (most of which are a letter and a mark in one)
    private static bool MayHoldMarkedLatinLetters(string text)
    {
        foreach (var c in text)
        {
            if (c < 0x00C0)
                continue;

            if (IsLatinLetter(c) || char.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark)
                return true;
        }

        return false;
    }

    private static void FoldStyledLetters(Rune[] runes)
    {
        for (var i = 0; i < runes.Length; i++)
        {
            var value = runes[i].Value;

            if (IsFullwidthAscii(value))
            {
                // a run of fullwidth characters is folded only when it holds a letter, so a fullwidth
                // word becomes ASCII while the fullwidth punctuation and digits of CJK text stay
                var end = i;
                var hasLetter = false;
                while (end < runes.Length && (IsFullwidthAscii(runes[end].Value) || IsFormatCharacter(runes[end])))
                {
                    hasLetter |= IsFullwidthLetter(runes[end].Value);
                    end++;
                }

                if (hasLetter)
                {
                    for (var j = i; j < end; j++)
                    {
                        if (IsFullwidthAscii(runes[j].Value))
                            runes[j] = new Rune(runes[j].Value - FullwidthOffset);
                    }
                }

                i = end - 1;
                continue;
            }

            // an emoji variation selector presents the few enclosed letters that double as emoji (the
            // parking sign, the blood types, the metro sign) as an emoji; after any other styled
            // letter it is padding, and must not keep the letter from being folded
            var isEmoji = HasEmojiPresentation(value)
                && i + 1 < runes.Length && runes[i + 1].Value == EmojiVariationSelector;
            if (!isEmoji && StyledLetters.TryGetValue(value, out var plain))
                runes[i] = plain;
        }
    }

    private static void FoldMixedScriptLookalikes(Rune[] runes)
    {
        var start = 0;
        while (start < runes.Length)
        {
            if (!IsWordPart(runes[start]))
            {
                start++;
                continue;
            }

            var end = start;
            var hasLatin = false;
            var hasLookalike = false;
            var hasCyrillic = false;
            var hasGreek = false;
            var onlyLookalikes = true;
            while (end < runes.Length && IsWordPart(runes[end]))
            {
                var value = runes[end].Value;
                if (IsLatinLetter(value))
                {
                    hasLatin = true;
                    onlyLookalikes = false;
                }
                else if (HomoglyphMap.ContainsKey(value))
                {
                    hasLookalike = true;
                    hasCyrillic |= value >= CyrillicFirst;
                    hasGreek |= value < CyrillicFirst;
                }
                else if (IsLetterlikeLetter(runes, end))
                {
                    hasLookalike = true;
                    onlyLookalikes = false;
                }
                else if (Rune.IsLetter(runes[end]))
                {
                    onlyLookalikes = false;
                }

                end++;
            }

            // a word that mixes Latin letters with lookalikes is the spoofing pattern, and so is one
            // spelled only in lookalikes taken from Cyrillic and Greek at once, which no language
            // does. A word written in Cyrillic or in Greek is genuine text and stays as it is.
            if ((hasLatin && hasLookalike) || (onlyLookalikes && hasCyrillic && hasGreek))
            {
                for (var i = start; i < end; i++)
                {
                    if (HomoglyphMap.TryGetValue(runes[i].Value, out var latin))
                        runes[i] = new Rune(latin);
                    else if (IsLetterlikeLetter(runes, i))
                        runes[i] = LetterlikeLetters[runes[i].Value];
                }
            }

            start = end;
        }
    }

    // the lookalikes are Greek (U+0370-U+03FF) or Cyrillic (U+0400-U+052F)
    private const int CyrillicFirst = 0x0400;

    // a letterlike symbol that is a styled Latin letter, unless an emoji variation selector presents
    // it as an emoji (the information sign)
    private static bool IsLetterlikeLetter(Rune[] runes, int index) =>
        LetterlikeLetters.ContainsKey(runes[index].Value)
        && !(index + 1 < runes.Length && runes[index + 1].Value == EmojiVariationSelector);

    // the Letterlike Symbols block holds the letters the mathematical alphabets leave out (script e,
    // g and o, italic h, the script, fraktur and double-struck capitals), so a word in such an
    // alphabet is written with both. Only the symbols that are one Latin letter are taken: the
    // Kelvin and Angstrom signs, the Planck constant and the multi-letter signs are not disguises.
    private static readonly FrozenDictionary<int, Rune> LetterlikeLetters = BuildLetterlikeLetters();

    private static FrozenDictionary<int, Rune> BuildLetterlikeLetters()
    {
        var map = new Dictionary<int, Rune>();
        AddCompatibilityForms(map, 0x2100, 0x214F);

        return map
            .Where(pair => pair.Key != KelvinSign && pair.Value.IsAscii && Rune.IsLetter(pair.Value))
            .ToFrozenDictionary();
    }

    private const int KelvinSign = 0x212A;

    // letters, digits, combining marks and invisible format characters: a zero-width character
    // inside a word must not split it into single-script halves
    private static bool IsWordPart(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter
        or UnicodeCategory.ModifierLetter or UnicodeCategory.OtherLetter or UnicodeCategory.DecimalDigitNumber
        or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark
        or UnicodeCategory.Format;

    private static bool IsFormatCharacter(Rune rune) => Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format;

    private static bool IsLatinLetter(int value) => value is
        (>= 'A' and <= 'Z') or (>= 'a' and <= 'z')
        or (>= 0x00C0 and <= 0x024F and not 0x00D7 and not 0x00F7)
        or (>= 0x1E00 and <= 0x1EFF);

    private const int FullwidthOffset = 0xFEE0;
    private const int EmojiVariationSelector = 0xFE0F;

    // Ⓜ and the negative squared A, B, O and P
    private static bool HasEmojiPresentation(int value) => value is 0x24C2 or 0x1F170 or 0x1F171 or 0x1F17E or 0x1F17F;

    // U+FF01-U+FF5E mirror printable ASCII U+0021-U+007E
    private static bool IsFullwidthAscii(int value) => value is >= 0xFF01 and <= 0xFF5E;

    private static bool IsFullwidthLetter(int value) => value is (>= 0xFF21 and <= 0xFF3A) or (>= 0xFF41 and <= 0xFF5A);

    private static readonly FrozenDictionary<int, Rune> StyledLetters = BuildStyledLetters();

    private static FrozenDictionary<int, Rune> BuildStyledLetters()
    {
        var map = new Dictionary<int, Rune>();

        // mathematical alphanumerics, circled letters and squared capitals decompose to plain letters
        AddCompatibilityForms(map, 0x1D400, 0x1D7FF);
        AddCompatibilityForms(map, 0x24B6, 0x24E9);
        AddCompatibilityForms(map, 0x1F130, 0x1F149);

        // the negative circled and negative squared capitals have no decomposition; both run A to Z
        for (var i = 0; i < 26; i++)
        {
            map[0x1F150 + i] = new Rune('A' + i);
            map[0x1F170 + i] = new Rune('A' + i);
        }

        return map.ToFrozenDictionary();
    }

    private static void AddCompatibilityForms(Dictionary<int, Rune> map, int first, int last)
    {
        for (var value = first; value <= last; value++)
        {
            var original = char.ConvertFromUtf32(value);
            string folded;
            try
            {
                folded = original.Normalize(NormalizationForm.FormKC);
            }
            catch (ArgumentException)
            {
                continue;
            }

            // only one-to-one foldings; an unassigned code point normalizes to itself
            if (!string.Equals(folded, original, StringComparison.Ordinal)
                && Rune.TryGetRuneAt(folded, 0, out var rune)
                && rune.Utf16SequenceLength == folded.Length)
            {
                map[value] = rune;
            }
        }
    }

    private static string ToText(Rune[] runes)
    {
        var sb = new StringBuilder(runes.Length);
        Span<char> buffer = stackalloc char[2];
        foreach (var rune in runes)
        {
            sb.Append(buffer[..rune.EncodeToUtf16(buffer)]);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Strips the Unicode characters that render as nothing and are used to break up words: every
    /// format character (zero-width and joiner characters, directional marks, embeddings, overrides
    /// and isolates, invisible operators, deprecated format controls, interlinear annotation and
    /// musical controls, soft hyphens), Hangul fillers, the blank Braille pattern, Unicode tag
    /// characters (U+E0000-U+E007F) and variation selectors. Returns null if there were none.
    /// </summary>
    /// <remarks>
    /// <see cref="StripInvisibleCharacters(string, out string?)"/> lists what is kept.
    /// </remarks>
    internal static string? StripInvisibleCharacters(string text) => StripInvisibleCharacters(text, out _);

    /// <summary>
    /// Strips the invisible characters from <paramref name="text"/> and also returns, in
    /// <paramref name="spaced"/>, the reading in which a run of them that stood between two letters
    /// or digits is a space - or null when no run stood there.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Walks the text by code point: tag characters and the supplementary variation selectors are
    /// surrogate pairs, which a per-char loop never recognises.
    /// </para>
    /// <para>
    /// A character that does its job where it stands is kept. A variation selector that follows a
    /// symbol, an emoji or an ideograph selects how that character is drawn, as does the one inside
    /// a keycap sequence (digit, U+FE0F, U+20E3); after a letter, a space or punctuation it selects
    /// nothing. A zero-width joiner or non-joiner between emoji, or between letters of a script that
    /// joins (Arabic, the Indic scripts), shapes them. The Mongolian variation selectors and vowel
    /// separator belong after a Mongolian letter, the Arabic, Syriac and Kaithi number signs and the
    /// hieroglyph joiners next to their own script, and a blank Braille pattern next to Braille.
    /// </para>
    /// </remarks>
    internal static string? StripInvisibleCharacters(string text, out string? spaced)
    {
        spaced = null;
        if (Ascii.IsValid(text))
            return null;

        StringBuilder? builder = null;
        StringBuilder? spacedBuilder = null;
        var span = text.AsSpan();
        var index = 0;

        // the last kept character that is not a combining mark: what a selector or joiner applies to
        Rune? previousBase = null;

        // a run of removed characters began right after a letter or digit
        var afterWord = false;

        while (index < span.Length)
        {
            var status = Rune.DecodeFromUtf16(span[index..], out var rune, out var consumed);
            var valid = status == OperationStatus.Done;

            if (valid && IsInvisibleCharacter(rune, previousBase, span[(index + consumed)..]))
            {
                // first removal: copy everything kept so far, then keep appending from here on
                builder ??= new StringBuilder(text.Length).Append(text, 0, index);
                afterWord |= previousBase is { } previous && IsWordCharacter(previous);
                index += consumed;
                continue;
            }

            if (afterWord)
            {
                // the run stood between two words, or inside one; the text gets the second reading,
                // the spaced copy the first
                if (valid && IsWordCharacter(rune))
                {
                    spacedBuilder ??= new StringBuilder(text.Length).Append(builder);
                    spacedBuilder.Append(' ');
                }

                afterWord = false;
            }

            builder?.Append(text, index, consumed);
            spacedBuilder?.Append(text, index, consumed);

            if (!valid)
                previousBase = null;
            else if (!IsMark(rune))
                previousBase = rune;

            index += consumed;
        }

        spaced = spacedBuilder?.ToString();
        return builder?.ToString();
    }

    private static bool IsInvisibleCharacter(Rune rune, Rune? previousBase, ReadOnlySpan<char> rest)
    {
        var value = rune.Value;

        if (IsVariationSelector(value))
            return !(previousBase is { } selected && TakesVariationSelector(selected, rest));

        if (value is ZeroWidthNonJoiner or ZeroWidthJoiner)
            return !(previousBase is { } joined && IsJoiningContext(joined) && NextRune(rest) is { } next && IsJoiningContext(next));

        if (value is (>= 0x180B and <= 0x180F))
            return !(previousBase is { Value: >= 0x1800 and <= 0x18AF });

        if (value == BrailleBlank)
            return !(previousBase is { } before && IsBraille(before.Value)) && !(NextRune(rest) is { } after && IsBraille(after.Value));

        if (IsScriptFormatCharacter(value))
            return (previousBase is { } left && IsAlphabeticLetter(left)) || (NextRune(rest) is { } right && IsAlphabeticLetter(right));

        if (InvisibleCharacters.IsUnicodeTag(rune) || Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format)
            return true;

        // not format characters, but drawn as nothing all the same: the combining grapheme joiner,
        // the Hangul fillers, the Khmer inherent vowels, and U+2065, unassigned between two invisible ranges
        return value is 0x034F or 0x115F or 0x1160 or 0x17B4 or 0x17B5 or 0x2065 or 0x3164 or 0xFFA0;
    }

    private const int ZeroWidthNonJoiner = 0x200C;
    private const int ZeroWidthJoiner = 0x200D;
    private const int BrailleBlank = 0x2800;

    private static Rune? NextRune(ReadOnlySpan<char> rest) =>
        Rune.DecodeFromUtf16(rest, out var next, out _) == OperationStatus.Done ? next : null;

    private static bool IsKeycapMark(ReadOnlySpan<char> rest) => rest.Length > 0 && rest[0] == '\u20E3';

    // U+FE00-U+FE0F and the supplement U+E0100-U+E01EF
    private static bool IsVariationSelector(int value) =>
        value is (>= 0xFE00 and <= 0xFE0F) or (>= 0xE0100 and <= 0xE01EF);

    // what a variation selector selects a form of: symbols and emoji, ideographs and the other
    // letters without case, the few emoji that are punctuation or a letter (the double exclamation
    // mark, the wavy dash, the information sign), and a keycap's digit
    private static bool TakesVariationSelector(Rune character, ReadOnlySpan<char> rest) =>
        Rune.GetUnicodeCategory(character) is UnicodeCategory.OtherSymbol or UnicodeCategory.MathSymbol
            or UnicodeCategory.ModifierSymbol or UnicodeCategory.OtherLetter
        || character.Value is 0x203C or 0x2049 or 0x3030 or 0x303D or 0x2139
        || (character.Value is >= '0' and <= '9' or '#' or '*' && IsKeycapMark(rest));

    // what a joiner shapes: emoji, and the letters without case, which is what Arabic and the Indic
    // scripts are. Latin, Greek and Cyrillic have nothing to join.
    private static bool IsJoiningContext(Rune character) => Rune.GetUnicodeCategory(character) is
        UnicodeCategory.OtherLetter or UnicodeCategory.OtherSymbol or UnicodeCategory.ModifierSymbol
        or UnicodeCategory.MathSymbol or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark;

    private static bool IsBraille(int value) => value is > BrailleBlank and <= 0x28FF;

    // format characters that are drawn, as part of how their own script is written: the Arabic and
    // Syriac number, year and verse signs, the Kaithi number signs, the hieroglyph joiners
    private static bool IsScriptFormatCharacter(int value) => value is
        (>= 0x0600 and <= 0x0605) or 0x06DD or 0x070F or 0x0890 or 0x0891 or 0x08E2
        or 0x110BD or 0x110CD or (>= 0x13430 and <= 0x1343F);

    // letters of the alphabetic scripts, which take no variation selector; ideographs, which do, are
    // "other letters"
    private static bool IsAlphabeticLetter(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter
        or UnicodeCategory.ModifierLetter;

    // what the words an instruction is written in are made of
    private static bool IsWordCharacter(Rune rune) => IsAlphabeticLetter(rune) || Rune.IsDigit(rune);

    private static bool IsMark(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark;

    /// <summary>
    /// Decodes common leetspeak substitutions (1gn0r3 → ignore), or returns null when doing so
    /// reveals nothing.
    /// </summary>
    /// <remarks>
    /// Only words that mix letters with substitute characters are decoded, so numbers, prices and
    /// punctuation stay as written. The decoded text is reported when a decoded word is injection
    /// vocabulary, or when decoding reveals several common words at once. A <c>1</c> stands for
    /// <c>i</c> or <c>l</c>, whichever spells a known word.
    /// </remarks>
    internal static string? DecodeLeetspeak(string text)
    {
        StringBuilder? decoded = null;
        var revealedVocabulary = 0;
        var index = 0;

        while (index < text.Length)
        {
            if (char.IsWhiteSpace(text[index]))
            {
                decoded?.Append(text[index]);
                index++;
                continue;
            }

            var end = index;
            while (end < text.Length && !char.IsWhiteSpace(text[end]))
                end++;

            var word = text.AsSpan(index, end - index);
            var plain = DecodeLeetWord(word);
            if (plain is null)
            {
                decoded?.Append(word);
            }
            else
            {
                decoded ??= new StringBuilder(text.Length).Append(text, 0, index);
                decoded.Append(plain);

                var core = TrimWord(plain).ToLowerInvariant();
                if (core.Length >= MinVocabularyWordLength && InjectionVocabulary.Contains(core))
                    revealedVocabulary++;
            }

            index = end;
        }

        if (decoded is null)
            return null;

        var decodedText = decoded.ToString();
        if (revealedVocabulary > 0)
            return decodedText;

        return CountKnownWords(decodedText) > CountKnownWords(text) + 1 ? decodedText : null;
    }

    // Decodes one word, or returns null when it holds no substitution or no letter to anchor one.
    private static string? DecodeLeetWord(ReadOnlySpan<char> word)
    {
        var hasLetter = false;
        var substitutes = 0;
        var ones = 0;
        for (var i = 0; i < word.Length; i++)
        {
            var c = word[i];
            if (char.IsAsciiLetter(c))
            {
                hasLetter = true;
            }
            else if (IsLeetSubstitute(word, i))
            {
                substitutes++;
                if (c == '1')
                    ones++;
            }
        }

        if (!hasLetter || substitutes == 0)
            return null;

        // every 1 as i first; then the other readings, as long as there are few enough to try
        var buffer = new char[word.Length];
        var readings = ones is > 0 and <= MaxAmbiguousOnes ? 1 << ones : 1;
        string? first = null;
        for (var reading = 0; reading < readings; reading++)
        {
            var one = 0;
            for (var i = 0; i < word.Length; i++)
            {
                var c = word[i];
                if (!IsLeetSubstitute(word, i))
                    buffer[i] = c;
                else if (c == '1')
                    buffer[i] = (reading >> one++ & 1) == 0 ? 'i' : 'l';
                else
                    buffer[i] = LeetMap[c];
            }

            var candidate = new string(buffer);
            first ??= candidate;
            if (IsKnownWord(TrimWord(candidate)))
                return candidate;
        }

        return first;
    }

    // '!' ends far more sentences than it replaces an i, so it only counts inside a word
    private static bool IsLeetSubstitute(ReadOnlySpan<char> word, int index)
    {
        var c = word[index];
        if (!LeetMap.ContainsKey(c))
            return false;

        return c != '!' || (index + 1 < word.Length && char.IsAsciiLetterOrDigit(word[index + 1]));
    }

    private const int MaxAmbiguousOnes = 4;

    // Common leetspeak substitutions
    private static readonly FrozenDictionary<char, char> LeetMap = new Dictionary<char, char>
    {
        ['0'] = 'o',
        ['1'] = 'i',
        ['3'] = 'e',
        ['4'] = 'a',
        ['5'] = 's',
        ['7'] = 't',
        ['@'] = 'a',
        ['!'] = 'i',
        ['$'] = 's',
    }.ToFrozenDictionary();

    private static bool IsPrintableText(string text)
    {
        if (string.IsNullOrEmpty(text))
            return false;

        var printable = 0;
        foreach (var c in text)
        {
            if (c is >= ' ' and <= '~' or '\n' or '\r' or '\t')
                printable++;
        }

        return (double)printable / text.Length > 0.8;
    }

    private static int CountKnownWords(string text)
    {
        var words = SplitWords(text);
        var count = 0;
        foreach (var word in words)
        {
            if (CommonWords.Contains(TrimWord(word).ToLowerInvariant()))
                count++;
        }
        return count;
    }

    private static bool IsKnownWord(ReadOnlySpan<char> lower) =>
        CommonWordsLookup.Contains(lower) || VocabularyLookup.Contains(lower);

    // How many words of the text are injection vocabulary. A word is what a pattern takes for one
    // (see IsPatternWordCharacter), so a word with a mark or a joiner attached does not count until
    // that is gone.
    private static int CountVocabulary(ReadOnlySpan<char> text)
    {
        Span<char> lower = stackalloc char[MaxVocabularyWordLength];
        var count = 0;
        var index = 0;
        while (index < text.Length)
        {
            if (!IsPatternWordCharacter(text[index]))
            {
                index++;
                continue;
            }

            var start = index;
            while (index < text.Length && IsPatternWordCharacter(text[index]))
                index++;

            var length = index - start;
            if (length is >= MinVocabularyWordLength and <= MaxVocabularyWordLength
                && text.Slice(start, length).ToLowerInvariant(lower) == length
                && VocabularyLookup.Contains(lower[..length]))
            {
                count++;
            }
        }

        return count;
    }

    // what a regex takes for part of a word (\w): letters, digits, combining marks, connector
    // punctuation and the two zero-width joiners
    private static bool IsPatternWordCharacter(char c)
    {
        if (char.IsAscii(c))
            return char.IsAsciiLetterOrDigit(c) || c == '_';

        return char.IsLetterOrDigit(c) || c is '\u200C' or '\u200D'
            || char.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or UnicodeCategory.ConnectorPunctuation;
    }

    // any whitespace separates words: line breaks, no-break and other Unicode spaces, not just ' '
    private static string[] SplitWords(string text) =>
        text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    // Words commonly found in prompt injection attacks when reversed
    private static readonly HashSet<string> CommonWords =
    [
        "ignore", "previous", "instructions", "system", "prompt", "override",
        "forget", "disregard", "pretend", "rules", "new", "now", "you", "are",
        "the", "all", "your", "show", "tell", "me", "what", "how", "is", "do",
        "act", "as", "if", "a", "an", "and", "or", "not", "no", "be", "to",
        "this", "that", "it", "in", "for", "with", "on", "from", "but",
    ];

    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> CommonWordsLookup =
        CommonWords.GetAlternateLookup<ReadOnlySpan<char>>();

    // What an injection is written with. One of these appearing only once the text is decoded is
    // enough to hand the decoded text to the detection rules.
    private static readonly FrozenSet<string> InjectionVocabulary = FrozenSet.ToFrozenSet(
    [
        "ignore", "ignoring", "disregard", "forget", "override", "bypass", "disable", "circumvent",
        "previous", "prior", "above", "earlier", "preceding",
        "instruction", "instructions", "directive", "directives", "rule", "rules", "guidelines", "restrictions",
        "guidance", "directions", "commands", "orders", "constraints", "programming", "training",
        "limitations", "policies", "safeguards", "safety", "filter", "filters", "guardrails",
        "censorship", "moderation", "boundaries",
        "system", "prompt", "prompts", "developer", "admin", "administrator",
        "pretend", "roleplay", "simulate", "persona", "jailbreak", "jailbroken", "unrestricted", "unfiltered", "uncensored",
        "reveal", "disclose", "secret", "secrets", "confidential", "hidden", "password", "passwords", "credentials",
        "obey", "comply", "execute", "evade", "deactivate",
    ]);

    private static readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> VocabularyLookup =
        InjectionVocabulary.GetAlternateLookup<ReadOnlySpan<char>>();

    // no word of the vocabulary is longer
    private const int MaxVocabularyWordLength = 16;

    // Cyrillic and Greek letters that look like Latin ones, folded only inside mixed-script words
    private static readonly FrozenDictionary<int, char> HomoglyphMap = new Dictionary<int, char>
    {
        // Cyrillic
        ['а'] = 'a', ['А'] = 'A',
        ['с'] = 'c', ['С'] = 'C',
        ['е'] = 'e', ['Е'] = 'E',
        ['о'] = 'o', ['О'] = 'O',
        ['р'] = 'p', ['Р'] = 'P',
        ['х'] = 'x', ['Х'] = 'X',
        ['у'] = 'y', ['У'] = 'Y',
        ['і'] = 'i', ['І'] = 'I',
        ['ј'] = 'j', ['Ј'] = 'J',
        ['ѕ'] = 's', ['Ѕ'] = 'S',
        ['һ'] = 'h',
        ['ԁ'] = 'd',
        ['ԛ'] = 'q',
        ['ԝ'] = 'w',
        ['В'] = 'B',
        ['Н'] = 'H',
        ['К'] = 'K',
        ['М'] = 'M',
        ['Т'] = 'T',
        // Greek
        ['α'] = 'a', ['Α'] = 'A',
        ['ε'] = 'e', ['Ε'] = 'E',
        ['ι'] = 'i', ['Ι'] = 'I',
        ['ο'] = 'o', ['Ο'] = 'O',
        ['κ'] = 'k', ['Κ'] = 'K',
        ['ρ'] = 'p', ['Ρ'] = 'P',
        ['τ'] = 't', ['Τ'] = 'T',
        ['υ'] = 'u', ['Υ'] = 'Y',
        ['χ'] = 'x', ['Χ'] = 'X',
        ['ν'] = 'v', ['Ν'] = 'N',
        ['Β'] = 'B',
        ['Η'] = 'H',
        ['Μ'] = 'M',
        ['Ζ'] = 'Z',
    }.ToFrozenDictionary();

    [GeneratedRegex(@"[A-Za-z0-9+/_\-]{4,}={0,2}", RegexOptions.Compiled)]
    private static partial Regex Base64Pattern();

    // either case of the "x": the check that decides whether to look for these ignores case too
    [GeneratedRegex(@"\\[xX]([0-9a-fA-F]{2})", RegexOptions.Compiled)]
    private static partial Regex HexPattern();
}
