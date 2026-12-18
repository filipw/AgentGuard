using System.Buffers;
using System.Text;

namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// Rewrites SQL comments the way the database reads them, so keywords separated by a comment
/// instead of a space (<c>UNION/**/SELECT</c>, <c>UNION -- x</c> and a line break, <c>UNION#x</c>
/// and a line break) or wrapped in an executable one (<c>/*!50000 UNION*/</c>) are seen as the
/// statement they form.
/// </summary>
/// <remarks>
/// A single pass over the text with no pattern behind it, so its cost is linear in the length of the
/// text whatever the text holds, and it cannot run out of a time budget and leave the comments in.
/// </remarks>
internal static class SqlComments
{
    private const int MaxVersionDigits = 6;

    private static readonly SearchValues<char> MarkerStarts = SearchValues.Create("/*-#");

    /// <summary>
    /// Returns <paramref name="text"/> with its comments replaced by a space, or <c>null</c> when it
    /// holds neither a block comment opener nor a line comment with a line after it.
    /// </summary>
    /// <remarks>
    /// MySQL runs the body of <c>/*! ... */</c> and <c>/*!50000 ... */</c>, so only the markers go.
    /// Any other block comment becomes the white space it stands for, from its opener to the first
    /// close after it, as a database reads it (comments do not nest). An opener with no close is left
    /// as written. A line comment - <c>--</c>, or MySQL's <c>#</c> - runs to the end of its line and
    /// is replaced when another line follows it; one that ends the text separates nothing and stays.
    /// </remarks>
    internal static string? Strip(string text)
    {
        var hasBlockOpener = text.Contains("/*", StringComparison.Ordinal);
        if (!hasBlockOpener && !HasLineCommentBeforeALineBreak(text))
            return null;

        var result = new StringBuilder(text.Length);
        var position = 0;

        // once no close is left in the text, no later opener can be a comment either; the same goes
        // for a line comment once no line break is left
        var closeMayFollow = true;
        var lineBreakMayFollow = true;

        while (position < text.Length)
        {
            var next = NextMarker(text, position);
            if (next < 0)
                break;

            result.Append(text, position, next - position);

            if (text[next] == '#' || text[next] == '-')
            {
                var lineEnd = lineBreakMayFollow ? text.AsSpan(next).IndexOfAny('\r', '\n') : -1;
                if (lineEnd < 0)
                {
                    lineBreakMayFollow = false;
                    var marker = text[next] == '#' ? 1 : 2;
                    result.Append(text, next, marker);
                    position = next + marker;
                    continue;
                }

                // the line break itself stays: it is white space, and other checks read lines
                result.Append(' ');
                position = next + lineEnd;
                continue;
            }

            if (text[next] == '*')
            {
                // a close with no opener: what is left of an executable comment
                result.Append(' ');
                position = next + 2;
                continue;
            }

            var body = next + 2;
            if (body < text.Length && text[body] == '!')
            {
                body++;
                for (var digits = 0; digits < MaxVersionDigits && body < text.Length && char.IsAsciiDigit(text[body]); digits++)
                    body++;

                result.Append(' ');
                position = body;
                continue;
            }

            var close = closeMayFollow ? text.IndexOf("*/", body, StringComparison.Ordinal) : -1;
            if (close < 0)
            {
                closeMayFollow = false;
                result.Append("/*");
                position = body;
                continue;
            }

            result.Append(' ');
            position = close + 2;
        }

        result.Append(text, position, text.Length - position);
        return result.ToString();
    }

    private static bool HasLineCommentBeforeALineBreak(string text)
    {
        var lastLineBreak = text.AsSpan().LastIndexOfAny('\r', '\n');
        if (lastLineBreak <= 0)
            return false;

        var before = text.AsSpan(0, lastLineBreak);
        return before.Contains('#') || before.Contains("--", StringComparison.Ordinal);
    }

    // the next "/*", "*/", "--" or "#" at or after position
    private static int NextMarker(string text, int position)
    {
        var span = text.AsSpan();

        for (var i = position; i < span.Length; i++)
        {
            var found = span[i..].IndexOfAny(MarkerStarts);
            if (found < 0)
                return -1;

            i += found;
            if (span[i] == '#')
                return i;

            if (i >= span.Length - 1)
                return -1;

            if ((span[i] == '/' && span[i + 1] == '*') || (span[i] == '*' && span[i + 1] == '/') || (span[i] == '-' && span[i + 1] == '-'))
                return i;
        }

        return -1;
    }
}
