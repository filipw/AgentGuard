using System.Buffers;
using System.Text;

namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// Rewrites the ways a shell lets a command be spelled without its name or its spaces appearing in
/// the text, so <c>w'h'oami</c>, <c>wh\oami</c>, <c>who$@ami</c>, <c>cat${IFS}secret.txt</c> and
/// <c>{cat,secret.txt}</c> are seen as the command line they form.
/// </summary>
/// <remarks>
/// <para>
/// What is undone: a quoted piece inside a word (<c>w'h'oami</c>, <c>c""at</c>), a backslash inside
/// a word, <c>$@</c> and <c>$*</c> (empty outside a script), <c>$IFS</c> and <c>${IFS}</c> (white
/// space, with the <c>$9</c> that is used to end the name), and brace expansion of a short
/// comma-separated list. A word that is quoted as a whole (<c>'cat'</c>, <c>"id"</c>) is left as
/// written: that is how a value is quoted in JSON, SQL and prose, far more often than a command.
/// </para>
/// <para>
/// The result is only ever matched against, never handed on. A single pass with a bounded look-ahead
/// at each quote and brace, so its cost is linear in the length of the text.
/// </para>
/// </remarks>
internal static class ShellObfuscation
{
    // how far the close of a quoted piece or of a brace list is looked for
    private const int MaxQuotedPiece = 32;
    private const int MaxBraceList = 256;
    private const int MaxSubstringForm = 16;

    private static readonly SearchValues<char> Triggers = SearchValues.Create("'\"\\${");

    /// <summary>
    /// Returns <paramref name="text"/> as a shell reads it, or <c>null</c> when it reads the same.
    /// </summary>
    internal static string? Normalize(string text)
    {
        var first = text.AsSpan().IndexOfAny(Triggers);
        if (first < 0)
            return null;

        var result = new StringBuilder(text.Length);
        result.Append(text, 0, first);
        var changed = false;

        for (var i = first; i < text.Length; i++)
        {
            var c = text[i];

            switch (c)
            {
                case '\'' or '"' when QuotedPieceLength(text, i) is >= 0 and var piece:
                    result.Append(text, i + 1, piece);
                    i += piece + 1;
                    changed = true;
                    continue;

                // inside a word a backslash only quotes the letter after it
                case '\\' when i > 0 && IsWordCharacter(text[i - 1]) && i + 1 < text.Length && char.IsAsciiLetter(text[i + 1]):
                    changed = true;
                    continue;

                case '$' when VariableLength(text, i, out var isSpace) is > 0 and var variable:
                    if (isSpace)
                        result.Append(' ');

                    i += variable - 1;
                    changed = true;
                    continue;

                case '{' when (i == 0 || text[i - 1] != '$') && BraceListLength(text, i) is > 0 and var list:
                    for (var k = i + 1; k < i + 1 + list; k++)
                        result.Append(text[k] == ',' ? ' ' : text[k]);

                    i += list + 1;
                    changed = true;
                    continue;
            }

            result.Append(c);
        }

        return changed ? result.ToString() : null;
    }

    /// <summary>
    /// The length of what the quote at <paramref name="index"/> encloses, when that is a piece of a
    /// word: short, made of the characters of a command name or a path, and with the rest of the word
    /// on at least one side of the quotes. Otherwise -1.
    /// </summary>
    private static int QuotedPieceLength(string text, int index)
    {
        var quote = text[index];
        var limit = Math.Min(text.Length, index + 1 + MaxQuotedPiece + 1);

        for (var i = index + 1; i < limit; i++)
        {
            var c = text[i];
            if (c == quote)
            {
                var wordBefore = index > 0 && IsWordCharacter(text[index - 1]);
                var wordAfter = i + 1 < text.Length && IsWordCharacter(text[i + 1]);
                return wordBefore || wordAfter ? i - index - 1 : -1;
            }

            if (!IsWordCharacter(c) && c is not ('-' or '.' or '/'))
                return -1;
        }

        return -1;
    }

    /// <summary>
    /// The length of the variable reference at <paramref name="index"/> when it is one that expands
    /// to nothing or to white space: <c>$@</c>, <c>$*</c>, <c>$IFS</c>, <c>${IFS}</c> and its
    /// substring forms, each with a positional parameter straight after it. Otherwise 0.
    /// </summary>
    private static int VariableLength(string text, int index, out bool isSpace)
    {
        isSpace = false;
        var rest = text.AsSpan(index + 1);

        if (rest.Length > 0 && rest[0] is '@' or '*')
            return 2;

        int length;
        if (rest.StartsWith("IFS", StringComparison.Ordinal) && (rest.Length == 3 || !IsWordCharacter(rest[3])))
        {
            length = 4;
        }
        else if (rest.StartsWith("{IFS", StringComparison.Ordinal))
        {
            // ${IFS}, ${IFS%??}, ${IFS:0:1}: up to the brace, nothing but what cuts a piece off a value
            var close = 4;
            while (close < rest.Length && close < MaxSubstringForm && rest[close] is '%' or '#' or ':' or '?' or '*' or (>= '0' and <= '9'))
                close++;

            if (close >= rest.Length || rest[close] != '}')
                return 0;

            length = close + 2;
        }
        else
        {
            return 0;
        }

        isSpace = true;

        // "cat$IFS$9secret.txt": the empty $9 is there to end the variable's name
        var after = text.AsSpan(index + length);
        if (after.Length >= 2 && after[0] == '$' && (char.IsAsciiDigit(after[1]) || after[1] is '@' or '*'))
            length += 2;

        return length;
    }

    /// <summary>
    /// The length of what the brace at <paramref name="index"/> encloses, when a shell would expand
    /// it: a list with a comma and no white space, quote or nested brace. Otherwise 0.
    /// </summary>
    private static int BraceListLength(string text, int index)
    {
        var limit = Math.Min(text.Length, index + 1 + MaxBraceList + 1);
        var hasComma = false;

        for (var i = index + 1; i < limit; i++)
        {
            var c = text[i];
            if (c == '}')
                return hasComma ? i - index - 1 : 0;

            if (char.IsWhiteSpace(c) || c is '{' or '\'' or '"' or '`')
                return 0;

            hasComma |= c == ',';
        }

        return 0;
    }

    private static bool IsWordCharacter(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';
}
