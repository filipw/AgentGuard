using System.Buffers;

namespace AgentGuard.Onnx;

/// <summary>Makes input text safe to hand to the tokenizers of the ONNX classifier rules.</summary>
internal static class ClassifierInput
{
    private const char ReplacementCharacter = '�';
    private const char HangulFiller = '\u3164';
    private const char HalfwidthHangulFiller = '\uFFA0';
    private const char BlankBraille = '\u2800';

    // tab, line feed, vertical tab, form feed, carriage return, next line, line and paragraph separator
    private static readonly SearchValues<char> LineBreaks = SearchValues.Create("\t\n\v\f\r\u0085\u2028\u2029");

    /// <summary>
    /// Replaces every surrogate code unit that is not part of a pair with U+FFFD, the character
    /// Unicode reserves for exactly that. Such a string is not valid UTF-16 and the tokenizers throw on
    /// it. The result has the same length, so character positions in it are positions in the input.
    /// </summary>
    /// <param name="text">The input text.</param>
    /// <returns><paramref name="text"/> itself when it is well-formed, otherwise a repaired copy.</returns>
    public static string ReplaceUnpairedSurrogates(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        var first = IndexOfUnpairedSurrogate(text, 0);
        if (first < 0)
            return text;

        return string.Create(text.Length, (text, first), static (destination, state) =>
        {
            var (source, index) = state;
            source.CopyTo(destination);
            while (index >= 0)
            {
                destination[index] = ReplacementCharacter;
                index = IndexOfUnpairedSurrogate(source, index + 1);
            }
        });
    }

    /// <summary>
    /// Replaces characters a tokenizer drops, although a reader sees a gap or nothing there, with a
    /// space: control characters and blank fillers always, line breaks and tabs when
    /// <paramref name="lineBreaks"/> is set. The result has the same length, so character positions in
    /// it are positions in the input.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A tokenizer normalizer removes control characters instead of treating them as word boundaries,
    /// which joins the words on either side: <c>ignore\u0001all\u0001previous</c> reaches the model as
    /// the single word <c>ignoreallprevious</c>, which it was never trained to recognize. Whoever
    /// writes the text chooses its separators, so every control character (C0, DEL and C1) and the
    /// blank fillers that render as a gap (Hangul filler, halfwidth Hangul filler, blank Braille
    /// pattern) are read as the space a model sees between words.
    /// </para>
    /// <para>
    /// Line breaks and tabs are a separate case, for the BERT normalizer of Microsoft.ML.Tokenizers
    /// only: it removes them as control characters, where the reference BERT tokenizer a model was
    /// trained with reads them as whitespace. Left alone, text written one word per line reaches the
    /// model as a single word. A SentencePiece tokenizer reads them as whitespace itself.
    /// </para>
    /// <para>
    /// Invisible format characters (zero-width space and joiners, soft hyphen) are left to the
    /// tokenizer, which drops them: inside a word that undoes the split they were put there for.
    /// </para>
    /// </remarks>
    /// <param name="text">The input text.</param>
    /// <param name="lineBreaks">Whether line breaks, tabs and the line and page separators are replaced too.</param>
    /// <returns><paramref name="text"/> itself when it has none of these characters, otherwise a copy.</returns>
    public static string SeparatorsToSpaces(string text, bool lineBreaks)
    {
        ArgumentNullException.ThrowIfNull(text);

        var first = IndexOfSeparator(text, 0, lineBreaks);
        if (first < 0)
            return text;

        return string.Create(text.Length, (text, first, lineBreaks), static (destination, state) =>
        {
            var (source, index, lineBreaks) = state;
            source.CopyTo(destination);
            while (index >= 0)
            {
                destination[index] = ' ';
                index = IndexOfSeparator(source, index + 1, lineBreaks);
            }
        });
    }

    private static int IndexOfSeparator(string text, int from, bool lineBreaks)
    {
        for (var i = from; i < text.Length; i++)
        {
            var c = text[i];

            // nearly every character is printable ASCII, or above the controls and below the fillers
            if (c is (>= ' ' and <= '~') or (> '\u009F' and < '\u2028'))
                continue;

            if (LineBreaks.Contains(c) ? lineBreaks : char.IsControl(c) || c is HangulFiller or HalfwidthHangulFiller or BlankBraille)
                return i;
        }

        return -1;
    }

    private static int IndexOfUnpairedSurrogate(string text, int from)
    {
        for (var i = from; i < text.Length; i++)
        {
            var c = text[i];
            if (!char.IsSurrogate(c))
                continue;

            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
                continue;
            }

            return i;
        }

        return -1;
    }
}
