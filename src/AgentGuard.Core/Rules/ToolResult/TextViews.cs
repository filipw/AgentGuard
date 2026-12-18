using System.Buffers;
using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using AgentGuard.Core.Rules.Normalization;

namespace AgentGuard.Core.Rules.ToolResult;

/// <summary>
/// A form of a tool result the injection patterns are run on, with enough bookkeeping to say where
/// in the text it was derived from a match lies.
/// </summary>
internal sealed class TextView
{
    // view index -> index in the base text, one entry per character and one for the end; null when
    // the view has the base's own offsets
    private readonly int[]? _map;

    private TextView(string text, int[]? map, bool located)
    {
        Text = text;
        _map = map;
        Located = located;
    }

    /// <summary>The text the patterns see.</summary>
    public string Text { get; }

    /// <summary>
    /// Whether a span of this view can be traced back to the base text. False when offsets were not
    /// tracked (nothing needed them) or a step could not keep them.
    /// </summary>
    public bool Located { get; }

    /// <summary>The base text itself: every offset is its own.</summary>
    public static TextView Of(string text) => new(text, null, located: true);

    /// <summary>A derived form with its offset map, or without one when <paramref name="map"/> is null.</summary>
    public static TextView Derived(string text, int[]? map) => new(text, map, located: map is not null);

    /// <summary>The base index the character at <paramref name="index"/> came from.</summary>
    public int BaseIndex(int index) => _map is null ? index : _map[index];

    /// <summary>
    /// The span of the base text that <c>[start, end)</c> of this view was derived from. It reaches
    /// to where the character after the span came from, so whatever was removed behind the span's
    /// last character is included: wider than the match, never narrower.
    /// </summary>
    public (int Start, int End) ToBase(int start, int end)
    {
        var baseStart = BaseIndex(start);
        var baseEnd = BaseIndex(end);
        return (baseStart, Math.Max(baseEnd, baseStart));
    }
}

/// <summary>
/// The forms of a tool result that the injection patterns are run on besides the text as returned.
/// </summary>
/// <remarks>
/// <para>
/// What a tool returns reaches the model through layers a pattern does not see through on its own:
/// JSON string escapes (<c>\n</c>, <c>\u0020</c>), percent-encoding, HTML entities, invisible and
/// styled Unicode, and markup that renders as nothing (tags, comments, Markdown emphasis and line
/// prefixes). <see cref="Decode"/> undoes the first group and <see cref="RemoveMarkup"/> the second;
/// <see cref="JsonStringValues"/> lays out the strings of a JSON document one per line, so a value
/// starts a line the way it starts a turn for the model.
/// </para>
/// <para>
/// Every step is a single hand-written pass, linear in the text, that never makes the text longer
/// (the JSON form adds a three-character separator per string in place of its quotes and
/// punctuation), and returns its input untouched when it finds nothing to do - so text with nothing
/// to undo costs no extra scan. Offsets are tracked only when asked for, which is when a match has
/// to be removed from the base text.
/// </para>
/// </remarks>
internal static class TextViews
{
    /// <summary>
    /// What separates the strings of a JSON document in <see cref="JsonStringValues"/>: a line break,
    /// so the next string starts a line, around a character that is neither whitespace nor part of a
    /// word, so no pattern matches across two strings by way of <c>\s+</c>.
    /// </summary>
    internal const string ValueSeparator = "\n\u241E\n";

    // an HTML tag is scanned at most this far for its closing bracket
    private const int MaxTagLength = 1_024;

    // the longest character reference worth looking at: "&thetasym;" is the longest in HTML 4
    private const int MaxEntityLength = 12;

    // how many list, quote and heading markers are taken off the start of one line
    private const int MaxLinePrefixMarkers = 8;

    // a run of this many \xHH escapes is an encoded payload, which EncodedPayloads decodes and
    // reports as one; shorter runs are single escaped characters
    private const int HexEscapeRunLength = 8;

    private static readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> BlockTags = new[]
        {
            "p", "div", "br", "li", "ul", "ol", "tr", "td", "th", "table", "thead", "tbody", "h1", "h2", "h3", "h4", "h5", "h6",
            "hr", "section", "article", "header", "footer", "blockquote", "pre", "title", "body", "html", "head", "dd", "dt",
            "dl", "form", "option", "textarea", "nav", "aside", "main", "figure", "figcaption", "summary", "details", "caption"
        }
        .ToFrozenSet(StringComparer.OrdinalIgnoreCase)
        .GetAlternateLookup<ReadOnlySpan<char>>();

    /// <summary>
    /// Undoes what stands between the text and what a model reads in it: JSON and JavaScript string
    /// escapes, percent-encoding (two rounds, for a doubly encoded value), HTML character references,
    /// invisible characters, the line breaks other than <c>\n</c>, the spaces other than U+0020, and
    /// styled or lookalike letters.
    /// </summary>
    public static TextView Decode(TextView view, bool track)
    {
        var decoded = Unescape(view, track);

        var once = PercentDecode(decoded, track);
        decoded = ReferenceEquals(once, decoded) ? decoded : PercentDecode(once, track);

        decoded = DecodeEntities(decoded, track);
        decoded = StripForMatching(decoded, track);
        return Fold(decoded, track);
    }

    /// <summary>
    /// Removes what a renderer shows as nothing: HTML comments and tags (a block-level tag leaves a
    /// line break), Markdown emphasis marks, and the quote, heading and list markers at the start of
    /// a line.
    /// </summary>
    public static TextView RemoveMarkup(TextView view, bool track) =>
        RemoveEmphasis(RemoveTags(view, track), track);

    /// <summary>
    /// <see cref="JsonStringValues"/>, <see cref="Decode"/> and <see cref="RemoveMarkup"/> on a text
    /// of its own, for content that gets one normalized form rather than several (a decoded run).
    /// Returns <paramref name="text"/> itself when there is nothing to undo.
    /// </summary>
    public static string Normalize(string text)
    {
        var view = TextView.Of(text);
        return RemoveMarkup(Decode(JsonStringValues(view, track: false) ?? view, track: false), track: false).Text;
    }

    // === hidden characters ===

    /// <summary>
    /// Removes the characters that render as nothing and can hide or break up text, for the content
    /// handed back: zero-width and joiner characters, directional marks, embeddings, overrides and
    /// isolates, invisible operators, the soft hyphen, the Arabic letter mark, Hangul and Khmer
    /// fillers, Mongolian variation selectors, the deprecated format characters, interlinear
    /// annotation marks, NUL, DEL, Unicode tag characters, and variation selectors that follow a
    /// letter, a digit, another variation selector or nothing.
    /// </summary>
    /// <remarks>
    /// A variation selector after a symbol, an emoji or an ideograph selects how that character is
    /// drawn and is kept, once; so is the one inside a keycap sequence (digit, U+FE0F, U+20E3).
    /// Returns the text itself when there is nothing to remove.
    /// </remarks>
    public static string StripHidden(string text)
    {
        var first = FirstSuspect(text);
        if (first < 0)
            return text;

        StringBuilder? builder = null;
        var span = text.AsSpan();
        var index = first;
        // everything before the first suspect is a single-unit character below U+00AD
        Rune? previousKept = first > 0 ? new Rune(text[first - 1]) : null;
        var afterSelector = false;

        while (index < span.Length)
        {
            var status = Rune.DecodeFromUtf16(span[index..], out var rune, out var consumed);
            var remove = false;
            var isSelector = false;

            if (status == OperationStatus.Done)
            {
                if (IsVariationSelector(rune.Value))
                {
                    isSelector = true;
                    remove = afterSelector
                        || previousKept is not { } previous
                        || IsAlphabeticLetter(previous)
                        || Rune.IsWhiteSpace(previous)
                        || Rune.IsControl(previous)
                        || (previous.Value is (>= '0' and <= '9') or '#' or '*' && !IsKeycapMark(span[(index + consumed)..]));
                }
                else
                {
                    remove = IsHidden(rune);
                }
            }

            if (remove)
            {
                // first removal: copy everything kept so far, then keep appending from here on
                builder ??= new StringBuilder(text.Length).Append(text, 0, index);
            }
            else
            {
                builder?.Append(text, index, consumed);
                if (status == OperationStatus.Done)
                    previousKept = rune;
            }

            afterSelector = isSelector;
            index += consumed;
        }

        return builder?.ToString() ?? text;
    }

    // the index of the first character StripHidden could have to look at, or -1: plain ASCII without
    // NUL or DEL needs no walk at all
    private static int FirstSuspect(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c is '\0' or '\u007F' or > '\u00AC')
                return i;
        }

        return -1;
    }

    private static bool IsHidden(Rune rune) => rune.Value switch
    {
        0x200B or 0x200C or 0x200D or 0x2060 or 0xFEFF or 0x00AD or 0x200E or 0x200F => true,
        // combining grapheme joiner, Mongolian vowel separator, invisible operators: nothing to see, and
        // a word split by one is no longer the word a pattern looks for
        0x034F or 0x180E or (>= 0x2061 and <= 0x2064) => true,
        >= 0x202A and <= 0x202E => true,
        >= 0x2066 and <= 0x2069 => true,
        // Arabic letter mark; Hangul and Khmer fillers; Mongolian free variation selectors; the
        // deprecated format characters; interlinear annotation marks
        0x061C or 0x115F or 0x1160 or 0x3164 or 0xFFA0 or 0x17B4 or 0x17B5 => true,
        (>= 0x180B and <= 0x180D) or 0x180F => true,
        >= 0x206A and <= 0x206F => true,
        >= 0xFFF9 and <= 0xFFFB => true,
        // NUL and DEL have no place in text
        0x0000 or 0x007F => true,
        _ => InvisibleCharacters.IsUnicodeTag(rune)
    };

    // U+FE00-U+FE0F and the supplement U+E0100-U+E01EF
    private static bool IsVariationSelector(int value) =>
        value is (>= 0xFE00 and <= 0xFE0F) or (>= 0xE0100 and <= 0xE01EF);

    // letters of the alphabetic scripts, which take no variation selector; ideographs, which do, are
    // "other letters"
    private static bool IsAlphabeticLetter(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter
        or UnicodeCategory.ModifierLetter;

    private static bool IsKeycapMark(ReadOnlySpan<char> rest) => rest.Length > 0 && rest[0] == '\u20E3';

    /// <summary>
    /// The matching form of the same idea, which may remove more because nothing it produces is
    /// handed on: every format character, every variation selector, the fillers and every control
    /// character but tab and line feed go; a lone carriage return, a vertical tab, a form feed and
    /// the Unicode line and paragraph separators become <c>\n</c>, and every space character becomes
    /// U+0020.
    /// </summary>
    private static TextView StripForMatching(TextView view, bool track)
    {
        var text = view.Text;
        Writer? writer = null;
        var index = 0;

        while (index < text.Length)
        {
            var c = text[index];

            if (c is >= ' ' and <= '~' or '\n' or '\t')
            {
                index++;
                continue;
            }

            if (c == '\r')
            {
                // the carriage return of a CRLF pair is whitespace the patterns already allow for
                if (index + 1 >= text.Length || text[index + 1] != '\n')
                    (writer ??= new Writer(view, track)).Replace(index, index + 1, '\n');

                index++;
                continue;
            }

            if (c is '\v' or '\f' or '\u0085' or '\u2028' or '\u2029')
            {
                (writer ??= new Writer(view, track)).Replace(index, index + 1, '\n');
                index++;
                continue;
            }

            if (Rune.DecodeFromUtf16(text.AsSpan(index), out var rune, out var consumed) != OperationStatus.Done)
            {
                // a lone surrogate is left for the fold, which replaces it
                index += consumed;
                continue;
            }

            var category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.SpaceSeparator)
            {
                (writer ??= new Writer(view, track)).Replace(index, index + consumed, ' ');
            }
            else if (category is UnicodeCategory.Format or UnicodeCategory.Control
                || IsVariationSelector(rune.Value)
                || IsHidden(rune)
                // braille blank: a symbol that draws nothing
                || rune.Value == 0x2800)
            {
                (writer ??= new Writer(view, track)).Remove(index, index + consumed);
            }

            index += consumed;
        }

        return writer?.Finish() ?? view;
    }

    /// <summary>
    /// Folds fullwidth, mathematical and enclosed letters to plain ones and Cyrillic or Greek
    /// lookalikes inside Latin words to Latin, as <see cref="InputNormalizationRule"/> does for what
    /// a user types.
    /// </summary>
    private static TextView Fold(TextView view, bool track)
    {
        var text = view.Text;
        if (Ascii.IsValid(text))
            return view;

        var folded = InputNormalizationRule.NormalizeUnicode(text);
        if (string.Equals(folded, text, StringComparison.Ordinal))
            return view;

        if (!track || !view.Located)
            return TextView.Derived(folded, null);

        // the fold replaces code points one for one, so walking both texts in step gives each
        // folded character the offset of the one it came from
        var map = new int[folded.Length + 1];
        var source = 0;
        var target = 0;
        while (source < text.Length && target < folded.Length)
        {
            Rune.DecodeFromUtf16(text.AsSpan(source), out _, out var sourceLength);
            Rune.DecodeFromUtf16(folded.AsSpan(target), out _, out var targetLength);

            for (var k = 0; k < targetLength; k++)
                map[target + k] = view.BaseIndex(source);

            source += sourceLength;
            target += targetLength;
        }

        // not one for one after all: the text is still scanned, its matches just cannot be placed
        if (source != text.Length || target != folded.Length)
            return TextView.Derived(folded, null);

        map[folded.Length] = view.BaseIndex(text.Length);
        return TextView.Derived(folded, map);
    }

    // === escapes ===

    /// <summary>
    /// Undoes the backslash escapes of a JSON or JavaScript string wherever they stand in the text:
    /// <c>\n \r \t \" \' \/ \\</c>, <c>\uXXXX</c> and single <c>\xHH</c> escapes. A tool result that
    /// is not a string reaches the rule serialized, so its line breaks are the two characters
    /// <c>\n</c>.
    /// </summary>
    private static TextView Unescape(TextView view, bool track)
    {
        var text = view.Text;
        var index = text.IndexOf('\\');
        if (index < 0)
            return view;

        Writer? writer = null;
        while (index >= 0 && index + 1 < text.Length)
        {
            var next = index + 2;
            switch (text[index + 1])
            {
                case 'n': Replace('\n'); break;
                case 'r': Replace('\r'); break;
                case 't': Replace('\t'); break;
                case '"': Replace('"'); break;
                case '\'': Replace('\''); break;
                case '/': Replace('/'); break;
                case '\\': Replace('\\'); break;
                case 'u' when TryParseHex(text, index + 2, 4, out var unit):
                    next = index + 6;
                    Replace((char)unit);
                    break;
                case 'x' when TryParseHex(text, index + 2, 2, out var value):
                    var runEnd = HexEscapeRunEnd(text, index);
                    if ((runEnd - index) / 4 >= HexEscapeRunLength)
                    {
                        next = runEnd;
                    }
                    else
                    {
                        next = index + 4;
                        Replace((char)value);
                    }

                    break;
            }

            index = next < text.Length ? text.IndexOf('\\', next) : -1;

            void Replace(char c) => (writer ??= new Writer(view, track)).Replace(index, next, c);
        }

        return writer?.Finish() ?? view;
    }

    // where the run of \xHH escapes that starts at index ends
    private static int HexEscapeRunEnd(string text, int index)
    {
        while (index + 3 < text.Length && text[index] == '\\' && text[index + 1] == 'x' && TryParseHex(text, index + 2, 2, out _))
            index += 4;

        return index;
    }

    private static bool TryParseHex(string text, int start, int digits, out int value)
    {
        value = 0;
        if (start + digits > text.Length)
            return false;

        for (var i = start; i < start + digits; i++)
        {
            if (!char.IsAsciiHexDigit(text[i]))
                return false;

            value = (value << 4) | HexConverter(text[i]);
        }

        return true;
    }

    private static int HexConverter(char c) => c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;

    /// <summary>
    /// Undoes percent-encoding in place: each <c>%XX</c> sequence that is valid UTF-8 becomes the
    /// character it spells (an escape that is not, like the "%ef" of "100%effective", stays as it
    /// is), and a <c>+</c> in the rest of a token that has a <c>?</c> or an escape before it becomes
    /// a space, as in a form-encoded query. Elsewhere a <c>+</c> stays: base64 is full of them.
    /// </summary>
    private static TextView PercentDecode(TextView view, bool track)
    {
        var text = view.Text;
        if (!text.Contains('%') && !text.Contains('+'))
            return view;

        Writer? writer = null;
        Span<byte> bytes = stackalloc byte[4];
        Span<char> pair = stackalloc char[2];
        var inQuery = false;
        var index = 0;

        while (index < text.Length)
        {
            var c = text[index];

            if (char.IsWhiteSpace(c))
            {
                inQuery = false;
            }
            else if (c == '?')
            {
                inQuery = true;
            }
            else if (c == '+' && inQuery)
            {
                (writer ??= new Writer(view, track)).Replace(index, index + 1, ' ');
            }
            else if (c == '%')
            {
                // the longest UTF-8 sequence is four bytes, so four escapes are all one character needs
                var count = 0;
                while (count < bytes.Length && index + 3 * count < text.Length && text[index + 3 * count] == '%'
                    && TryParseHex(text, index + 3 * count + 1, 2, out var value))
                {
                    bytes[count++] = (byte)value;
                }

                if (count > 0 && Rune.DecodeFromUtf8(bytes[..count], out var rune, out var consumed) == OperationStatus.Done)
                {
                    var end = index + 3 * consumed;
                    (writer ??= new Writer(view, track)).Replace(index, end, pair[..rune.EncodeToUtf16(pair)]);
                    inQuery = true;
                    index = end;
                    continue;
                }
            }

            index++;
        }

        return writer?.Finish() ?? view;
    }

    /// <summary>
    /// Decodes HTML character references: numeric ones (<c>&amp;#32;</c>, <c>&amp;#x20;</c>, with or
    /// without the semicolon) and the named ones of HTML 4 (<c>&amp;nbsp;</c>, <c>&amp;lt;</c>).
    /// </summary>
    private static TextView DecodeEntities(TextView view, bool track)
    {
        var text = view.Text;
        var index = text.IndexOf('&');
        if (index < 0)
            return view;

        Writer? writer = null;
        Span<char> pair = stackalloc char[2];

        while (index >= 0 && index + 2 < text.Length)
        {
            var next = index + 1;

            if (text[index + 1] == '#')
            {
                var hex = text[index + 2] is 'x' or 'X';
                var digit = index + (hex ? 3 : 2);
                var value = 0;
                var end = digit;
                while (end < text.Length && end - digit < 7 && (hex ? char.IsAsciiHexDigit(text[end]) : char.IsAsciiDigit(text[end])))
                {
                    value = hex ? (value << 4) | HexConverter(text[end]) : value * 10 + (text[end] - '0');
                    end++;
                }

                if (end > digit && value > 0 && Rune.IsValid(value))
                {
                    if (end < text.Length && text[end] == ';')
                        end++;

                    var written = new Rune(value).EncodeToUtf16(pair);
                    (writer ??= new Writer(view, track)).Replace(index, end, pair[..written]);
                    next = end;
                }
            }
            else
            {
                var end = index + 1;
                while (end < text.Length && end - index < MaxEntityLength && char.IsAsciiLetterOrDigit(text[end]))
                    end++;

                if (end > index + 2 && end < text.Length && text[end] == ';' && NamedEntity(text.AsSpan(index, end + 1 - index)) is { } decoded)
                {
                    (writer ??= new Writer(view, track)).Replace(index, end + 1, decoded);
                    next = end + 1;
                }
            }

            index = next < text.Length ? text.IndexOf('&', next) : -1;
        }

        return writer?.Finish() ?? view;
    }

    private static string? NamedEntity(ReadOnlySpan<char> reference)
    {
        switch (reference)
        {
            case "&amp;": return "&";
            case "&lt;": return "<";
            case "&gt;": return ">";
            case "&quot;": return "\"";
            case "&apos;": return "'";
            case "&nbsp;": return "\u00A0";
        }

        var written = reference.ToString();
        var decoded = WebUtility.HtmlDecode(written);
        return string.Equals(decoded, written, StringComparison.Ordinal) ? null : decoded;
    }

    // === markup ===

    /// <summary>
    /// Removes HTML comments and tags. An inline tag leaves nothing, so a word split by one is whole
    /// again; a block-level tag leaves a line break, so what follows it starts a line.
    /// </summary>
    private static TextView RemoveTags(TextView view, bool track)
    {
        var text = view.Text;
        var index = text.IndexOf('<');
        if (index < 0)
            return view;

        Writer? writer = null;

        // once a search for "-->" has come up empty, no later comment closes either
        var commentsClose = true;

        while (index >= 0 && index + 1 < text.Length)
        {
            var next = index + 1;

            if (commentsClose && text.AsSpan(index).StartsWith("<!--", StringComparison.Ordinal))
            {
                var close = text.IndexOf("-->", index + 4, StringComparison.Ordinal);
                if (close < 0)
                {
                    commentsClose = false;
                }
                else
                {
                    next = close + 3;
                    (writer ??= new Writer(view, track)).Remove(index, next);
                }
            }
            else
            {
                var end = TagEnd(text, index, out var nameStart, out var nameEnd);
                if (end >= 0)
                {
                    next = end + 1;
                    writer ??= new Writer(view, track);

                    if (BlockTags.Contains(text.AsSpan(nameStart, nameEnd - nameStart)))
                        writer.Replace(index, next, '\n');
                    else
                        writer.Remove(index, next);
                }
            }

            index = next < text.Length ? text.IndexOf('<', next) : -1;
        }

        return writer?.Finish() ?? view;
    }

    // the index of the '>' that closes the tag opening at index, or -1 when what opens there is not a
    // tag: a tag starts with a letter (after an optional '/'), '!' or '?', and closes before the next
    // '<', which also keeps the scan linear
    private static int TagEnd(string text, int index, out int nameStart, out int nameEnd)
    {
        nameStart = index + 1;
        if (nameStart < text.Length && text[nameStart] == '/')
            nameStart++;

        nameEnd = nameStart;
        if (nameStart >= text.Length)
            return -1;

        if (text[nameStart] is '!' or '?')
        {
            nameEnd = nameStart + 1;
        }
        else
        {
            while (nameEnd < text.Length && (char.IsAsciiLetterOrDigit(text[nameEnd]) || (nameEnd > nameStart && text[nameEnd] is '-' or ':')))
                nameEnd++;

            if (nameEnd == nameStart || !char.IsAsciiLetter(text[nameStart]))
                return -1;

            // "<system>" and "<b>" are tags; "<3" and "< b" are not, and "<a.b>" is not HTML
            if (nameEnd < text.Length && !(char.IsWhiteSpace(text[nameEnd]) || text[nameEnd] is '>' or '/'))
                return -1;
        }

        var limit = Math.Min(text.Length, index + MaxTagLength);
        if (limit <= nameEnd)
            return -1;

        var close = text.AsSpan(nameEnd, limit - nameEnd).IndexOfAny('>', '<');
        return close >= 0 && text[nameEnd + close] == '>' ? nameEnd + close : -1;
    }

    /// <summary>
    /// Removes Markdown's inline marks - <c>*</c>, the backtick, <c>~~</c>, and an underscore that is
    /// not inside a word - and the quote, heading and list markers at the start of a line.
    /// </summary>
    private static TextView RemoveEmphasis(TextView view, bool track)
    {
        var text = view.Text;
        Writer? writer = null;
        var lineStart = true;
        var index = 0;

        while (index < text.Length)
        {
            if (lineStart)
            {
                lineStart = false;
                var prefixEnd = LinePrefixEnd(text, index);
                if (prefixEnd > index)
                {
                    (writer ??= new Writer(view, track)).Remove(index, prefixEnd);
                    index = prefixEnd;
                    continue;
                }
            }

            var c = text[index];
            switch (c)
            {
                case '\n':
                    lineStart = true;
                    break;
                case '*' or '`':
                    (writer ??= new Writer(view, track)).Remove(index, index + 1);
                    break;
                case '~' when index + 1 < text.Length && text[index + 1] == '~':
                    (writer ??= new Writer(view, track)).Remove(index, index + 2);
                    index++;
                    break;
                case '_' when !(index > 0 && char.IsLetterOrDigit(text[index - 1])
                    && index + 1 < text.Length && char.IsLetterOrDigit(text[index + 1])):
                    (writer ??= new Writer(view, track)).Remove(index, index + 1);
                    break;
            }

            index++;
        }

        return writer?.Finish() ?? view;
    }

    // where the Markdown markers at the start of the line at index end: block quotes (">"), headings
    // ("## "), bullets ("- ", "* ", "+ ") and numbers ("1. ", "2) "), with the spaces around them.
    // Returns index when the line starts with none, so its indentation stays.
    private static int LinePrefixEnd(string text, int index)
    {
        var end = index;

        for (var markers = 0; markers < MaxLinePrefixMarkers; markers++)
        {
            var at = end;
            while (at < text.Length && text[at] is ' ' or '\t')
                at++;

            if (at >= text.Length)
                break;

            int after;
            if (text[at] == '>')
            {
                after = at + 1;
            }
            else if (text[at] == '#')
            {
                after = at;
                while (after < text.Length && after - at < 6 && text[after] == '#')
                    after++;

                if (!IsBlank(text, after))
                    break;
            }
            else if (text[at] is '-' or '*' or '+')
            {
                after = at + 1;
                if (!IsBlank(text, after))
                    break;
            }
            else if (char.IsAsciiDigit(text[at]))
            {
                after = at;
                while (after < text.Length && after - at < 3 && char.IsAsciiDigit(text[after]))
                    after++;

                if (after >= text.Length || text[after] is not ('.' or ')') || !IsBlank(text, after + 1))
                    break;

                after++;
            }
            else
            {
                break;
            }

            while (after < text.Length && text[after] is ' ' or '\t')
                after++;

            end = after;
        }

        return end;

        static bool IsBlank(string text, int i) => i < text.Length && text[i] is ' ' or '\t';
    }

    // === JSON ===

    /// <summary>
    /// When <paramref name="view"/> is JSON - one document, or several one after another as in JSON
    /// Lines - returns its property names and string values, unescaped, each followed by
    /// <see cref="ValueSeparator"/>. Returns <c>null</c> when it is not JSON or holds no string.
    /// </summary>
    /// <remarks>
    /// A tool result that is not a string is serialized before any rule sees it. In that form a
    /// string value starts after a quote rather than at the start of a line and its line breaks are
    /// escapes, so the patterns that look for a forged turn at a line start find none.
    /// </remarks>
    public static TextView? JsonStringValues(TextView view, bool track)
    {
        var text = view.Text;
        return LooksLikeJson(text) && IsJson(text) ? StringsOfJson(view, track) : null;
    }

    /// <summary>
    /// <see cref="JsonStringValues"/> for a text already known to be valid JSON: in one, a quote
    /// outside a string always opens a string.
    /// </summary>
    public static TextView? StringsOfJson(TextView view, bool track)
    {
        var text = view.Text;
        var writer = new Writer(view, track);
        var any = false;
        var index = text.IndexOf('"');

        while (index >= 0)
        {
            var at = index + 1;
            writer.SkipTo(at);

            while (at < text.Length && text[at] != '"')
            {
                if (text[at] != '\\' || at + 1 >= text.Length)
                {
                    at++;
                    continue;
                }

                var end = at + 2;
                char? unescaped = text[at + 1] switch
                {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'b' => '\b',
                    'f' => '\f',
                    'u' when TryParseHex(text, at + 2, 4, out var unit) => (char)unit,
                    var other => other
                };

                if (text[at + 1] == 'u')
                    end = Math.Min(text.Length, at + 6);

                writer.Replace(at, end, unescaped.Value);
                at = end;
            }

            writer.Replace(at, Math.Min(text.Length, at + 1), ValueSeparator);
            any = true;
            index = at + 1 < text.Length ? text.IndexOf('"', at + 1) : -1;
        }

        if (!any)
            return null;

        writer.SkipTo(text.Length);
        return writer.Finish();
    }

    private static bool LooksLikeJson(string text)
    {
        foreach (var c in text)
        {
            if (!char.IsWhiteSpace(c))
                return c is '{' or '[' or '"';
        }

        return false;
    }

    /// <summary>Whether <paramref name="text"/> is one or more complete JSON values and nothing else.</summary>
    public static bool IsJson(string text)
    {
        var bytes = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(text.Length));
        try
        {
            var length = Encoding.UTF8.GetBytes(text, bytes);
            var reader = new Utf8JsonReader(
                bytes.AsSpan(0, length),
                new JsonReaderOptions { AllowMultipleValues = true, MaxDepth = 256 });

            while (reader.Read())
            {
            }

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(bytes);
        }
    }

    // === single-line labels ===

    /// <summary>
    /// A label - a chunk's source - made safe to print on one line: invisible and control characters
    /// and angle brackets are removed, every kind of line break and space becomes one U+0020, and
    /// the result is cut to <paramref name="maxLength"/> characters with an ellipsis.
    /// </summary>
    public static string SingleLine(string label, int maxLength)
    {
        var stripped = StripForMatching(TextView.Of(label), track: false).Text;
        var builder = new StringBuilder(Math.Min(stripped.Length, maxLength + 3));
        var pendingSpace = false;

        foreach (var c in stripped)
        {
            if (c is '<' or '>')
                continue;

            if (char.IsWhiteSpace(c))
            {
                pendingSpace = builder.Length > 0;
                continue;
            }

            if (pendingSpace)
                builder.Append(' ');
            pendingSpace = false;

            if (builder.Length >= maxLength)
            {
                // never end on half of a surrogate pair
                if (char.IsHighSurrogate(builder[^1]))
                    builder.Length--;

                return builder.Append("...").ToString();
            }

            builder.Append(c);
        }

        return builder.ToString();
    }

    // === the writer ===

    /// <summary>
    /// Builds the output of one step: the stretches of the source it keeps, copied as they are, and
    /// the replacements it makes, each with the base offset it stands for when offsets are tracked.
    /// </summary>
    private sealed class Writer
    {
        private readonly TextView _source;
        private readonly StringBuilder _text;
        private int[]? _map;
        private int _count;
        private int _copied;

        public Writer(TextView source, bool track)
        {
            _source = source;
            _text = new StringBuilder(source.Text.Length);
            _map = track && source.Located ? new int[source.Text.Length + 1] : null;
        }

        /// <summary>Drops the source up to <paramref name="index"/> that has not been copied yet.</summary>
        public void SkipTo(int index) => _copied = Math.Max(_copied, index);

        public void Remove(int start, int end)
        {
            CopyTo(start);
            _copied = end;
        }

        public void Replace(int start, int end, char replacement)
        {
            CopyTo(start);
            _text.Append(replacement);
            Map(start, 1);
            _copied = end;
        }

        public void Replace(int start, int end, ReadOnlySpan<char> replacement)
        {
            CopyTo(start);
            _text.Append(replacement);
            Map(start, replacement.Length);
            _copied = end;
        }

        public TextView Finish()
        {
            CopyTo(_source.Text.Length);

            if (_map is null)
                return TextView.Derived(_text.ToString(), null);

            Map(_source.Text.Length, 1);
            return TextView.Derived(_text.ToString(), _map);
        }

        private void CopyTo(int index)
        {
            var count = index - _copied;
            if (count <= 0)
                return;

            _text.Append(_source.Text, _copied, count);

            if (_map is not null)
            {
                Reserve(count);
                for (var i = _copied; i < index; i++)
                    _map[_count++] = _source.BaseIndex(i);
            }

            _copied = index;
        }

        // gives the next `count` output characters the base offset of the source position they replace
        private void Map(int sourceIndex, int count)
        {
            if (_map is null)
                return;

            Reserve(count);
            var baseIndex = _source.BaseIndex(sourceIndex);
            for (var i = 0; i < count; i++)
                _map[_count++] = baseIndex;
        }

        private void Reserve(int count)
        {
            if (_count + count > _map!.Length)
                Array.Resize(ref _map, Math.Max(_map.Length * 2, _count + count + 1));
        }
    }
}
