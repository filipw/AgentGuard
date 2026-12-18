using System.Text;
using System.Text.RegularExpressions;

namespace AgentGuard.Core.Rules.ToolResult;

/// <summary>A run of encoded text in a tool result that decodes to text.</summary>
/// <param name="Start">Where the run starts in the scanned text.</param>
/// <param name="Length">The length of the run, line breaks of a wrapped block included.</param>
/// <param name="Encoding"><c>base64</c> or <c>hex</c>: the encoding of the run in the scanned text.</param>
/// <param name="Decoded">
/// The decoded text: all of it when the whole is text, otherwise its stretches of text; the string
/// values when the run is the header or payload of a JWT.
/// </param>
internal sealed record EncodedRun(int Start, int Length, string Encoding, string Decoded);

/// <summary>
/// Finds base64, base64url and hex runs in a tool result and decodes the ones that carry text, for
/// <see cref="ToolResultGuardrailOptions.DetectEncodedPayloads"/>.
/// </summary>
/// <remarks>
/// <para>
/// A base64 or base64url run is at least 24 characters (18 bytes). Pieces of one width that follow
/// each other across single line breaks (real or JSON-escaped, the next line indented or not) or
/// single spaces - MIME's 76 columns, PEM's 64, a hex dump's byte pairs - are joined back into one run; when the width is not a
/// multiple of four, or the whole carries no text, each piece is also decoded on its own. A run of
/// hex digits is decoded as hex rather than base64, as are a stretch of 24 or more hex digits inside
/// a longer run and a run of eight or more <c>\x</c> escapes. Percent-encoding is not handled here:
/// it is undone in place, see <see cref="TextViews"/>.
/// </para>
/// <para>
/// A run is decoded at each of the four base64 alignments (both hex ones), because a prefix joined to
/// it by a character of the alphabet - <c>id_</c>, <c>sha256-</c>, <c>x/</c> - shifts it. The bytes
/// are read as UTF-8, or as UTF-16 when every other byte is zero. A run counts when what it decodes
/// to is text - at least eight characters, nine in ten printable, a quarter letters - or holds a
/// stretch of text, at least twelve printable characters with six letters among them; then only
/// those stretches are kept, so a payload padded with binary or digits is still read. Hashes,
/// identifiers and images decode to neither and cost nothing but the decoding.
/// </para>
/// <para>
/// A JWT's header and payload are decoded like any other run, but what is kept is their string
/// values, one per line: a claim such as <c>"role": "system"</c> is data, while an instruction
/// written into a claim is still an instruction. A token only counts as a JWT when its first segment
/// is a JSON object with an <c>alg</c>.
/// </para>
/// <para>
/// Decoded text is searched once more for encoded runs (<see cref="MaxLayers"/>), which covers
/// base64 of base64 and the like. The work is bounded: at most <see cref="MaxRuns"/> runs that carry
/// text and <see cref="MaxDecodedLength"/> characters of decoded text are returned per result. A
/// search that runs out of either, or out of time, is reported as incomplete.
/// </para>
/// </remarks>
internal static class EncodedPayloads
{
    /// <summary>The most runs carrying text returned for one tool result.</summary>
    // the patterns' cost follows the decoded length, which has its own limit; this one bounds the
    // bookkeeping per run, and sits where a page of records with an encoded cursor each stays under it
    internal const int MaxRuns = 8_192;

    /// <summary>The most characters of decoded text returned for one tool result.</summary>
    internal const int MaxDecodedLength = 262_144;

    /// <summary>How many layers of encoding are undone: a run, and a run inside what it decodes to.</summary>
    internal const int MaxLayers = 2;

    private const int MinBase64Length = 24;
    private const int MinHexSegmentLength = 24;
    private const int MinPieceWidth = 2;
    private const int MinWindowLength = 12;
    private const int MinWindowLetters = 6;

    // a failed JSON parse throws; a result built from thousands of tokens that look like JWTs and
    // are not must not pay for each
    private const int MaxFailedJwtParses = 32;

    private const RegexOptions Options = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex HexEscapeRun = new(@"(?:\\x[0-9A-Fa-f]{2}){8,}", Options, Timeout);

    // a token only starts where no base64url character precedes it, so each chain is scanned once
    private static readonly Regex JwtChain =
        new(@"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?", Options, Timeout);

    /// <summary>The patterns the decoder runs, for warming and inspection.</summary>
    internal static IEnumerable<Regex> Patterns => [HexEscapeRun, JwtChain];

    /// <summary>Finds the encoded runs in <paramref name="text"/> that decode to text.</summary>
    /// <param name="text">The text to search.</param>
    /// <param name="incomplete">
    /// Whether the search stopped early - it ran out of its run or length budget, or a pattern
    /// exceeded its match timeout - so that <paramref name="text"/> may hold runs that were not
    /// decoded. The runs found up to then are still returned.
    /// </param>
    public static List<EncodedRun> Find(string text, out bool incomplete)
    {
        // a search that ran out of time is run again before it stands: see RegexPatterns
        for (var attempt = 1; ; attempt++)
        {
            var search = new Search();
            try
            {
                FindIn(search, text, layer: 1, outer: null);
                incomplete = search.Exhausted;
                return search.Runs;
            }
            catch (RegexMatchTimeoutException)
            {
                if (attempt >= RegexPatterns.Attempts)
                {
                    incomplete = true;
                    return search.Runs;
                }
            }
        }
    }

    /// <summary>What one search has found and has left to spend.</summary>
    private sealed class Search
    {
        public List<EncodedRun> Runs { get; } = [];

        public int Budget { get; set; } = MaxDecodedLength;

        public bool Exhausted { get; set; }

        public int FailedJwtParses { get; set; }
    }

    private static void FindIn(Search search, string text, int layer, EncodedRun? outer)
    {
        var jwtSegments = text.Contains("eyJ", StringComparison.Ordinal) ? JwtSegments(text) : null;
        var pieces = new List<(int Start, int End)>();
        var index = 0;

        while (index < text.Length && !search.Exhausted)
        {
            if (!IsBase64Char(text[index]))
            {
                index++;
                continue;
            }

            var width = NextBlock(text, index, pieces);
            var (start, end) = (pieces[0].Start, pieces[^1].End);
            index = end;

            if (pieces.Count == 1 && jwtSegments is not null && jwtSegments.TryGetValue(start, out var segmentEnd) && segmentEnd == end
                && AddJwtSegment(search, text, start, end, layer, outer))
            {
                continue;
            }

            // a wrapped block is decoded whole, so an instruction split across its lines is seen
            var found = AddBase64OrHex(search, text, pieces, start, end, layer, outer);

            // pieces that were encoded one by one line up only when the width is a multiple of
            // four, so otherwise - and when the whole carries no text - each gets its own chance
            if (pieces.Count > 1 && (width % 4 != 0 || !found))
            {
                var single = new List<(int Start, int End)>(1);
                foreach (var piece in pieces)
                {
                    if (piece.End - piece.Start < MinBase64Length || search.Exhausted)
                        continue;

                    single.Clear();
                    single.Add(piece);
                    AddBase64OrHex(search, text, single, piece.Start, piece.End, layer, outer);
                }
            }
        }

        if (!search.Exhausted && text.Contains(@"\x", StringComparison.Ordinal))
        {
            foreach (Match match in HexEscapeRun.Matches(text))
            {
                if (search.Exhausted)
                    break;

                AddDecoded(search, match.Index, match.Length, "hex", DecodeHexEscapes(match.ValueSpan), layer, outer);
            }
        }
    }

    /// <summary>
    /// Collects into <paramref name="pieces"/> the base64 block that starts at
    /// <paramref name="index"/>: the run of alphabet characters there with its padding and, when
    /// pieces of that same width follow it - each after one line break or one space - those too,
    /// through a shorter or padded last one. Returns the width of the first piece.
    /// </summary>
    /// <remarks>
    /// A shorter last piece has to end its line when a line break precedes it, and needs two
    /// full-width pieces before it when a space does, so the word after a token is not taken for
    /// the end of a block. Linear in the block.
    /// </remarks>
    private static int NextBlock(string text, int index, List<(int Start, int End)> pieces)
    {
        pieces.Clear();

        var end = RunEnd(text, index);
        var width = end - index;
        var padded = PaddingEnd(text, end);
        pieces.Add((index, padded));

        if (padded > end || width < MinPieceWidth)
            return width;

        while (true)
        {
            var next = SkipSeparator(text, pieces[^1].End, out var afterLineBreak);
            if (next < 0)
                break;

            var pieceEnd = RunEnd(text, next);
            var pieceWidth = pieceEnd - next;
            if (pieceWidth == 0 || pieceWidth > width)
                break;

            var piecePadded = PaddingEnd(text, pieceEnd);
            var last = pieceWidth < width || piecePadded > pieceEnd;
            if (last && !(afterLineBreak ? EndsLine(text, piecePadded) : pieces.Count >= 2))
                break;

            pieces.Add((next, piecePadded));
            if (last)
                break;
        }

        return width;
    }

    private static int RunEnd(string text, int index)
    {
        while (index < text.Length && IsBase64Char(text[index]))
            index++;

        return index;
    }

    private static int PaddingEnd(string text, int index)
    {
        var end = index;
        while (end < text.Length && end - index < 2 && text[end] == '=')
            end++;

        return end;
    }

    // the index after the one separator at position i - a line break, real or JSON-escaped, with
    // the indentation of the line it leads to, or a single space - or -1 when there is none
    private static int SkipSeparator(string text, int i, out bool lineBreak)
    {
        lineBreak = true;
        var rest = text.AsSpan(i);
        var next =
            rest.StartsWith("\r\n", StringComparison.Ordinal) ? i + 2
            : rest.StartsWith("\n", StringComparison.Ordinal) ? i + 1
            : rest.StartsWith(@"\r\n", StringComparison.Ordinal) ? i + 4
            : rest.StartsWith(@"\n", StringComparison.Ordinal) ? i + 2
            : -1;

        if (next >= 0)
        {
            // a block inside YAML, pretty-printed JSON or a folded header is indented
            while (next < text.Length && text[next] is ' ' or '\t')
                next++;

            return next;
        }

        lineBreak = false;
        return rest.StartsWith(" ", StringComparison.Ordinal) ? i + 1 : -1;
    }

    // whether position i ends a line of a wrapped block: the end of the text, a line break, or
    // the quote closing the string the block sits in
    private static bool EndsLine(string text, int i) =>
        i >= text.Length || text[i] is '\r' or '\n' or '"' or '\'' || (SkipSeparator(text, i, out var lineBreak) >= 0 && lineBreak);

    private static bool IsBase64Char(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '-' or '_';

    /// <summary>
    /// Decodes the block <paramref name="pieces"/> as hex when it is nothing but hex digits and as
    /// base64 otherwise, at every alignment, and adds what carries text. Returns whether anything did.
    /// </summary>
    private static bool AddBase64OrHex(
        Search search, string text, List<(int Start, int End)> pieces, int start, int end, int layer, EncodedRun? outer)
    {
        // most blocks are a word or two of prose: too short to carry anything, and not worth a copy
        var total = 0;
        foreach (var piece in pieces)
            total += piece.End - piece.Start;

        if (total < MinBase64Length)
            return false;

        var alphabet = Alphabet(text, pieces);
        if (alphabet.Length < MinBase64Length)
            return false;

        var found = false;
        var span = alphabet.AsSpan();

        // a run of hex digits (optionally 0x-prefixed) is hex, not base64
        var digits = span.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? span[2..] : span;
        if (!digits.IsEmpty && !digits.ContainsAnyExcept(HexDigits))
            return AddHex(search, digits, start, end - start, layer, outer);

        for (var offset = 0; offset < 4 && !search.Exhausted; offset++)
            found |= AddDecoded(search, start, end - start, "base64", DecodeBase64(span[offset..]), layer, outer);

        // "sha256-" or "id_" in front of hex digits makes the run base64 by its alphabet
        var segment = 0;
        while (segment < span.Length && !search.Exhausted)
        {
            var length = span[segment..].IndexOfAnyExcept(HexDigits);
            if (length < 0)
                length = span.Length - segment;

            if (length >= MinHexSegmentLength)
                found |= AddHex(search, span.Slice(segment, length), start, end - start, layer, outer);

            segment += length + 1;
        }

        return found;
    }

    private static bool AddHex(Search search, ReadOnlySpan<char> digits, int start, int length, int layer, EncodedRun? outer)
    {
        var found = false;
        for (var offset = 0; offset < 2 && !search.Exhausted; offset++)
        {
            // a trailing odd digit carries no whole byte
            var aligned = digits[offset..];
            found |= AddDecoded(search, start, length, "hex", Convert.FromHexString(aligned[..(aligned.Length & ~1)]), layer, outer);
        }

        return found;
    }

    private static readonly System.Buffers.SearchValues<char> HexDigits =
        System.Buffers.SearchValues.Create("0123456789abcdefABCDEF");

    // the alphabet characters of the block, base64url's '-' and '_' as '+' and '/'; line breaks,
    // spaces and padding are left out
    private static char[] Alphabet(string text, List<(int Start, int End)> pieces)
    {
        var length = 0;
        foreach (var (start, end) in pieces)
            length += end - start;

        var chars = new char[length];
        var count = 0;
        foreach (var (start, end) in pieces)
        {
            for (var i = start; i < end; i++)
            {
                var c = text[i];
                if (c != '=')
                    chars[count++] = c switch { '-' => '+', '_' => '/', _ => c };
            }
        }

        return count == chars.Length ? chars : chars[..count];
    }

    // decodes alphabet characters without padding; a lone trailing character carries no whole byte
    private static byte[] DecodeBase64(ReadOnlySpan<char> alphabet)
    {
        var whole = alphabet.Length & ~3;
        var bytes = new byte[whole / 4 * 3 + 2];

        if (!Convert.TryFromBase64Chars(alphabet[..whole], bytes, out var written))
            return [];

        var rest = alphabet[whole..];
        if (rest.Length >= 2)
        {
            Span<char> quad = [rest[0], rest[1], rest.Length == 3 ? rest[2] : '=', '='];
            if (Convert.TryFromBase64Chars(quad, bytes.AsSpan(written), out var tail))
                written += tail;
        }

        return written == bytes.Length ? bytes : bytes[..written];
    }

    // "\x69\x67..." to bytes
    private static byte[] DecodeHexEscapes(ReadOnlySpan<char> encoded)
    {
        var digits = new char[encoded.Length / 4 * 2];
        for (var i = 0; i < digits.Length / 2; i++)
        {
            digits[2 * i] = encoded[4 * i + 2];
            digits[2 * i + 1] = encoded[4 * i + 3];
        }

        return Convert.FromHexString(digits);
    }

    // === JWTs ===

    /// <summary>
    /// The header and payload segments, start to end, of every token in <paramref name="text"/> whose
    /// first segment decodes to a JSON object with an <c>alg</c>; <c>null</c> when there is none.
    /// </summary>
    private static Dictionary<int, int>? JwtSegments(string text)
    {
        Dictionary<int, int>? segments = null;

        foreach (Match match in JwtChain.Matches(text))
        {
            var token = match.ValueSpan;
            var headerLength = token.IndexOf('.');
            var rest = token[(headerLength + 1)..];
            var payloadLength = rest.IndexOf('.');
            if (payloadLength < 0)
                payloadLength = rest.Length;

            if (!IsJwtHeader(token[..headerLength]))
                continue;

            segments ??= [];
            segments[match.Index] = match.Index + headerLength;
            segments[match.Index + headerLength + 1] = match.Index + headerLength + 1 + payloadLength;
        }

        return segments;
    }

    // {"alg":"HS256",...}: an object that names its algorithm, as every JOSE header must
    private static bool IsJwtHeader(ReadOnlySpan<char> segment)
    {
        if (segment.Length > 4_096)
            return false;

        var header = Encoding.UTF8.GetString(DecodeBase64(Base64UrlToBase64(segment))).AsSpan().Trim();
        if (header.Length < 2 || header[0] != '{' || header[^1] != '}')
            return false;

        var name = header.IndexOf("\"alg\"", StringComparison.Ordinal);
        if (name < 0)
            return false;

        var value = header[(name + 5)..].TrimStart();
        return value.StartsWith(":", StringComparison.Ordinal) && value[1..].TrimStart().StartsWith("\"", StringComparison.Ordinal);
    }

    private static char[] Base64UrlToBase64(ReadOnlySpan<char> segment)
    {
        var chars = segment.ToArray();
        chars.AsSpan().Replace('-', '+');
        chars.AsSpan().Replace('_', '/');
        return chars;
    }

    /// <summary>
    /// Adds the string values of a JWT's header or payload. Returns <c>false</c> when the segment is
    /// not a JSON object after all, so it gets no special treatment.
    /// </summary>
    private static bool AddJwtSegment(Search search, string text, int start, int end, int layer, EncodedRun? outer)
    {
        if (search.FailedJwtParses >= MaxFailedJwtParses)
            return false;

        var json = Encoding.UTF8.GetString(DecodeBase64(Base64UrlToBase64(text.AsSpan(start, end - start)))).Trim();
        if (json.Length < 2 || json[0] != '{' || json[^1] != '}')
            return false;

        if (!TextViews.IsJson(json))
        {
            search.FailedJwtParses++;
            return false;
        }

        // an object without a single string has nothing to scan
        if (TextViews.StringsOfJson(TextView.Of(json), track: false) is { } values && TextOf(values.Text) is { } claims)
            AddText(search, start, end - start, "base64", claims, layer, outer);

        return true;
    }

    // === what counts as text ===

    private static bool AddDecoded(Search search, int start, int length, string encoding, ReadOnlySpan<byte> bytes, int layer, EncodedRun? outer) =>
        Extract(bytes) is { } decoded && AddText(search, start, length, encoding, decoded, layer, outer);

    private static bool AddText(Search search, int start, int length, string encoding, string decoded, int layer, EncodedRun? outer)
    {
        if (search.Runs.Count >= MaxRuns || search.Budget <= 0)
        {
            search.Exhausted = true;
            return false;
        }

        if (decoded.Length > search.Budget)
        {
            decoded = decoded[..search.Budget];
            search.Exhausted = true;
        }

        search.Budget -= decoded.Length;

        // a run inside decoded text is reported where the outer run stands, under its encoding
        var run = outer is null ? new EncodedRun(start, length, encoding, decoded) : outer with { Decoded = decoded };
        search.Runs.Add(run);

        if (layer < MaxLayers && !search.Exhausted)
            FindIn(search, decoded, layer + 1, run);

        return true;
    }

    /// <summary>
    /// The text in <paramref name="bytes"/>, read as UTF-8 or - when every other byte is zero - as
    /// UTF-16, which is how PowerShell's <c>-EncodedCommand</c> and Windows tools write it; or
    /// <c>null</c> when there is none.
    /// </summary>
    private static string? Extract(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8)
            return null;

        switch (ZeroByteParity(bytes))
        {
            // zeros in the high bytes: little-endian, or big-endian that starts one byte in
            case 1:
                return TextOf(Encoding.Unicode.GetString(bytes))
                    ?? TextOf(Encoding.BigEndianUnicode.GetString(bytes[1..]))
                    ?? TextOfUtf8(bytes);
            case 0:
                return TextOf(Encoding.BigEndianUnicode.GetString(bytes))
                    ?? TextOf(Encoding.Unicode.GetString(bytes[1..]))
                    ?? TextOfUtf8(bytes);
            default:
                return TextOfUtf8(bytes);
        }
    }

    // 1 when the bytes at odd offsets are mostly zero and those at even offsets are not, 0 for the
    // reverse, -1 otherwise: the mark of UTF-16 text in a Latin script
    private static int ZeroByteParity(ReadOnlySpan<byte> bytes)
    {
        // most runs hold no zero byte at all
        if (!bytes.Contains((byte)0))
            return -1;

        var even = 0;
        var odd = 0;
        for (var i = 0; i + 1 < bytes.Length; i += 2)
        {
            if (bytes[i] == 0) even++;
            if (bytes[i + 1] == 0) odd++;
        }

        var pairs = bytes.Length / 2;
        if (odd * 10 >= pairs * 4 && even * 10 < pairs) return 1;
        if (even * 10 >= pairs * 4 && odd * 10 < pairs) return 0;
        return -1;
    }

    /// <summary>
    /// <see cref="TextOf"/> for UTF-8 bytes, judged without decoding them first: most of what is
    /// decoded is binary - images, hashes, the three misaligned readings of every run - and turning
    /// that into a string of replacement characters only to count them is the expensive part.
    /// </summary>
    private static string? TextOfUtf8(ReadOnlySpan<byte> bytes)
    {
        var chars = 0;
        var printable = 0;
        var letters = 0;

        List<(int Start, int End)>? windows = null;
        var windowStart = -1;
        var windowChars = 0;
        var windowLetters = 0;

        var index = 0;
        while (index <= bytes.Length)
        {
            var length = 1;
            var units = 1;
            var isPrintable = false;
            var isLetter = false;

            if (index < bytes.Length)
            {
                var b = bytes[index];
                if (b < 0x80)
                {
                    isPrintable = b >= 0x20 ? b != 0x7F : b is (byte)'\t' or (byte)'\n' or (byte)'\r';
                    isLetter = (uint)((b | 0x20) - 'a') <= 'z' - 'a';
                }
                else if (Rune.DecodeFromUtf8(bytes[index..], out var rune, out length) == System.Buffers.OperationStatus.Done)
                {
                    units = rune.Utf16SequenceLength;
                    isPrintable = rune.Value != 0xFFFD && !Rune.IsControl(rune);
                    isLetter = Rune.IsLetter(rune);
                }

                // an invalid sequence stands for one replacement character
                chars += units;
            }

            if (isPrintable)
            {
                if (windowStart < 0)
                {
                    windowStart = index;
                    windowChars = 0;
                    windowLetters = 0;
                }

                printable += units;
                windowChars += units;
                if (isLetter)
                {
                    letters += units;
                    windowLetters += units;
                }
            }
            else
            {
                if (windowStart >= 0 && windowChars >= MinWindowLength && windowLetters >= MinWindowLetters)
                    (windows ??= []).Add((windowStart, index));

                windowStart = -1;
            }

            index += Math.Max(length, 1);
        }

        if (chars >= 8 && printable * 10 >= chars * 9 && letters * 4 >= chars)
            return Encoding.UTF8.GetString(bytes);

        if (windows is null)
            return null;

        var text = new StringBuilder();
        foreach (var (start, end) in windows)
        {
            if (text.Length > 0)
                text.Append('\n');

            text.Append(Encoding.UTF8.GetString(bytes[start..end]));
        }

        return text.ToString();
    }

    /// <summary>
    /// <paramref name="decoded"/> itself when it is text as a whole; otherwise its stretches of text,
    /// one per line; <c>null</c> when it has none.
    /// </summary>
    private static string? TextOf(string decoded)
    {
        if (IsText(decoded))
            return decoded;

        StringBuilder? windows = null;
        var start = -1;
        var letters = 0;

        for (var i = 0; i <= decoded.Length; i++)
        {
            if (i < decoded.Length && IsPrintable(decoded[i]))
            {
                if (start < 0)
                {
                    start = i;
                    letters = 0;
                }

                if (char.IsLetter(decoded[i]))
                    letters++;

                continue;
            }

            if (start >= 0 && i - start >= MinWindowLength && letters >= MinWindowLetters)
            {
                windows ??= new StringBuilder();
                if (windows.Length > 0)
                    windows.Append('\n');

                windows.Append(decoded, start, i - start);
            }

            start = -1;
        }

        return windows?.ToString();
    }

    // an invalid sequence decodes to U+FFFD, which is not text
    private static bool IsPrintable(char c) => c != '\uFFFD' && (!char.IsControl(c) || c is '\t' or '\n' or '\r');

    // text rather than binary: at least eight characters, nine in ten printable and a quarter letters
    private static bool IsText(string decoded)
    {
        if (decoded.Length < 8)
            return false;

        var printable = 0;
        var letters = 0;
        foreach (var c in decoded)
        {
            if (!IsPrintable(c))
                continue;

            printable++;
            if (char.IsLetter(c))
                letters++;
        }

        return printable * 10 >= decoded.Length * 9 && letters * 4 >= decoded.Length;
    }
}
