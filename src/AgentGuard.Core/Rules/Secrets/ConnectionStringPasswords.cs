using System.Text.RegularExpressions;

namespace AgentGuard.Core.Rules.Secrets;

/// <summary>
/// Finds the password values of key=value connection strings (SQL Server, PostgreSQL, MySQL, ODBC):
/// a <c>Password</c> or <c>Pwd</c> key that belongs to a string with a host key (<c>Server</c>,
/// <c>Data Source</c>, <c>Host</c>, <c>Hostname</c>).
/// </summary>
/// <remarks>
/// <para>
/// A password key belongs to a connection string in one of two ways. The host key comes first: the
/// password key then opens one of the up to twenty-one <c>;</c>-terminated segments after it, on the
/// same line or one segment per line. Or the password comes first: its value is closed by a
/// <c>;</c> and a host key follows within 512 characters on the same line.
/// </para>
/// <para>
/// This is a scan written by hand rather than a pattern because the two forms need what a regex
/// does badly: looking a bounded distance in both directions from every key. One linear pattern
/// finds the keys; each password key is then judged by reading a bounded stretch of text around it,
/// so the cost is linear in the text however many keys a line holds, and every password of a string
/// is found, not only the first.
/// </para>
/// </remarks>
internal static class ConnectionStringPasswords
{
    /// <summary>
    /// A host or password key with its <c>=</c>. The <c>password</c> group tells the two apart.
    /// </summary>
    internal const string KeyPattern =
        @"(?<![A-Za-z0-9])(?:(?<password>Password|Pwd)|Server|Data[^\S\r\n]+Source|Host|Hostname)[^\S\r\n]*=";

    // a segment (what stands between two ';') and a value are at most this long
    private const int MaxSegmentLength = 512;

    // how many segments may stand between the host key's own and the password's
    private const int MaxSegmentsBetween = 20;

    // how far behind the ';' that closes a password the host key may start
    private const int MaxDistanceToHost = 512;

    /// <summary>
    /// The password values in <paramref name="text"/> that <paramref name="accept"/> lets through,
    /// in the order they appear.
    /// </summary>
    /// <param name="text">The text to scan.</param>
    /// <param name="keys"><see cref="KeyPattern"/>, compiled case-insensitively with a match timeout.</param>
    /// <param name="accept">Whether a value found in the password's position is a credential.</param>
    /// <exception cref="RegexMatchTimeoutException"><paramref name="keys"/> ran out of time.</exception>
    internal static List<(int Start, int Length)> Find(string text, Regex keys, Func<ReadOnlySpan<char>, bool> accept)
    {
        var found = new List<(int Start, int Length)>();

        // where each host key starts and where its value does, and the same for the password keys
        List<(int Index, int Value)>? hosts = null;
        List<(int Index, int Value)>? passwords = null;
        for (var match = keys.Match(text); match.Success; match = match.NextMatch())
        {
            var key = (match.Index, match.Index + match.Length);
            if (match.Groups["password"].Success)
                (passwords ??= []).Add(key);
            else
                (hosts ??= []).Add(key);
        }

        if (hosts is null || passwords is null)
            return found;

        foreach (var (index, valueStart) in passwords)
        {
            if (!TryReadValue(text, valueStart, out var start, out var length, out var end))
                continue;

            if ((FollowsHostKey(text, index, hosts) || PrecedesHostKey(text, end, hosts))
                && accept(text.AsSpan(start, length)))
            {
                found.Add((start, length));
            }
        }

        return found;
    }

    /// <summary>
    /// Reads the value that starts at <paramref name="position"/>: quoted (which is how a value
    /// holding a <c>;</c> has to be written) or bare up to the next <c>;</c>, quote or line break.
    /// <paramref name="end"/> is the position behind the value and its closing quote.
    /// </summary>
    private static bool TryReadValue(string text, int position, out int start, out int length, out int end)
    {
        start = length = end = 0;

        while (position < text.Length && IsInlineWhitespace(text[position]))
            position++;

        if (position >= text.Length)
            return false;

        var quote = text[position];
        if (quote is '"' or '\'')
        {
            var body = text.AsSpan(position + 1, Math.Min(MaxSegmentLength + 1, text.Length - position - 1));
            var close = body.IndexOfAny(quote, '\r', '\n');
            if (close < 1 || body[close] != quote)
                return false;

            (start, length, end) = (position + 1, close, position + close + 2);
            return true;
        }

        var run = text.AsSpan(position, Math.Min(MaxSegmentLength, text.Length - position));
        var stop = run.IndexOfAny([';', '\r', '\n', '"', '\'']);
        var valueLength = run[..(stop < 0 ? run.Length : stop)].TrimEnd().Length;
        if (valueLength == 0)
            return false;

        (start, length, end) = (position, valueLength, position + valueLength);
        return true;
    }

    /// <summary>
    /// Whether the password key at <paramref name="keyIndex"/> opens a segment that follows a host
    /// key's: walks back over at most <see cref="MaxSegmentsBetween"/> segments, each closed by a
    /// <c>;</c> and at most one line break, until one holds a host key.
    /// </summary>
    private static bool FollowsHostKey(string text, int keyIndex, List<(int Index, int Value)> hosts)
    {
        // the ';' that closes the segment before the password's, past the indent and one line break
        var position = keyIndex;
        while (position > 0 && IsInlineWhitespace(text[position - 1]))
            position--;

        if (!TryStepOverSegmentEnd(text, ref position))
            return false;

        for (var between = 0; ; between++)
        {
            // position is at a ';'. The segment it closes starts behind the nearest ';' or line break
            // before it, which has to be within reach for the segment to count
            var reach = Math.Min(MaxSegmentLength + 1, position);
            var boundary = text.AsSpan(position - reach, reach).LastIndexOfAny(';', '\r', '\n');
            var segmentStart = boundary < 0 ? position - reach : position - reach + boundary + 1;
            var isWhole = boundary >= 0 || position <= MaxSegmentLength;

            // a host key whose value runs up to this ';' - the key itself may stand anywhere before
            // it, so a segment longer than the reach still counts when its value is within it
            var host = LastAtOrBefore(hosts, position);
            if (host >= 0 && hosts[host].Value >= Math.Max(segmentStart, position - MaxSegmentLength))
                return true;

            if (!isWhole || boundary < 0 || between >= MaxSegmentsBetween)
                return false;

            position = segmentStart;
            if (!TryStepOverSegmentEnd(text, ref position))
                return false;
        }
    }

    // moves position from the start of a segment back onto the ';' that closes the one before,
    // stepping over one line break; false when the segments are not joined that way
    private static bool TryStepOverSegmentEnd(string text, ref int position)
    {
        if (position > 0 && text[position - 1] == '\n')
        {
            position--;
            if (position > 0 && text[position - 1] == '\r')
                position--;
        }

        if (position == 0 || text[position - 1] != ';')
            return false;

        position--;
        return true;
    }

    // the last key whose value starts at or before position, or -1
    private static int LastAtOrBefore(List<(int Index, int Value)> keys, int position)
    {
        var low = 0;
        var high = keys.Count - 1;
        var result = -1;
        while (low <= high)
        {
            var middle = (low + high) / 2;
            if (keys[middle].Value <= position)
            {
                result = middle;
                low = middle + 1;
            }
            else
            {
                high = middle - 1;
            }
        }

        return result;
    }

    /// <summary>
    /// Whether the value that ends at <paramref name="valueEnd"/> is closed by a <c>;</c> with a
    /// host key starting within <see cref="MaxDistanceToHost"/> characters behind it on the same line.
    /// </summary>
    private static bool PrecedesHostKey(string text, int valueEnd, List<(int Index, int Value)> hosts)
    {
        var position = valueEnd;
        if (position < text.Length && text[position] is '"' or '\'')
            position++;

        while (position < text.Length && IsInlineWhitespace(text[position]))
            position++;

        if (position >= text.Length || text[position] != ';')
            return false;

        // the first host key behind the ';': if that one is out of reach, so is every later one
        var after = position + 1;
        var low = 0;
        var high = hosts.Count - 1;
        var next = -1;
        while (low <= high)
        {
            var middle = (low + high) / 2;
            if (hosts[middle].Index >= after)
            {
                next = middle;
                high = middle - 1;
            }
            else
            {
                low = middle + 1;
            }
        }

        if (next < 0)
            return false;

        var gap = hosts[next].Index - after;
        return gap <= MaxDistanceToHost && text.AsSpan(after, gap).IndexOfAny('\r', '\n') < 0;
    }

    private static bool IsInlineWhitespace(char c) => c is not ('\r' or '\n') && char.IsWhiteSpace(c);
}
