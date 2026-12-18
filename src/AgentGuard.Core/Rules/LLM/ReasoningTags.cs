using System.Text;

namespace AgentGuard.Core.Rules.LLM;

/// <summary>
/// Finds the tags a judge model wraps its deliberation in - <c>&lt;think&gt;</c>,
/// <c>&lt;thinking&gt;</c>, <c>&lt;reasoning&gt;</c> - and removes what they enclose.
/// </summary>
/// <remarks>
/// A hand-written scan rather than regular expressions. The patterns it replaces looked ahead to
/// the end of the reply from every opening tag, so a reply made of thousands of tags that never
/// close cost time quadratic in its length. Here each character is read a bounded number of times,
/// whatever the reply holds.
/// </remarks>
internal static class ReasoningTags
{
    // "thinking" comes before "think" so that the longer name is tried first
    private static readonly string[] Names = ["thinking", "think", "reasoning"];

    /// <summary>One opening or closing reasoning tag.</summary>
    /// <param name="Index">Where the tag starts.</param>
    /// <param name="Length">The tag's length, brackets included.</param>
    /// <param name="IsClosing">Whether it is a closing tag.</param>
    /// <param name="Name">Which tag name it carries; a block is closed by a tag of the same name.</param>
    internal readonly record struct Tag(int Index, int Length, bool IsClosing, int Name)
    {
        /// <summary>The position right after the tag.</summary>
        public int End => Index + Length;
    }

    /// <summary>Finds the first reasoning tag that starts at or after <paramref name="start"/>.</summary>
    internal static bool TryFind(ReadOnlySpan<char> text, int start, out Tag tag)
    {
        var position = start;
        while (position < text.Length)
        {
            var offset = text[position..].IndexOf('<');
            if (offset < 0)
                break;

            position += offset;
            if (TryReadAt(text, position, out tag))
                return true;

            position++;
        }

        tag = default;
        return false;
    }

    /// <summary>Finds the first closing tag that starts at or after <paramref name="start"/>.</summary>
    internal static bool TryFindClosing(ReadOnlySpan<char> text, int start, out Tag tag)
    {
        var position = start;
        while (TryFind(text, position, out tag))
        {
            if (tag.IsClosing)
                return true;

            position = tag.End;
        }

        return false;
    }

    /// <summary>Whether <paramref name="text"/> holds a closing tag.</summary>
    internal static bool ContainsClosing(ReadOnlySpan<char> text) => TryFindClosing(text, 0, out _);

    /// <summary>Whether <paramref name="text"/> holds an opening tag.</summary>
    internal static bool ContainsOpening(ReadOnlySpan<char> text) => IndexOfOpening(text) >= 0;

    /// <summary>The position of the first opening tag, or -1.</summary>
    internal static int IndexOfOpening(ReadOnlySpan<char> text)
    {
        var position = 0;
        while (TryFind(text, position, out var tag))
        {
            if (!tag.IsClosing)
                return tag.Index;

            position = tag.End;
        }

        return -1;
    }

    /// <summary>The position right after the last closing tag, or -1 when there is none.</summary>
    internal static int EndOfLastClosing(ReadOnlySpan<char> text)
    {
        var end = -1;
        var position = 0;
        while (TryFind(text, position, out var tag))
        {
            if (tag.IsClosing)
                end = tag.End;

            position = tag.End;
        }

        return end;
    }

    /// <summary>
    /// Removes every complete block: an opening tag, the nearest closing tag of the same name after
    /// it, and everything in between. An opening tag that is never closed is left where it is.
    /// </summary>
    internal static string RemoveBlocks(string text)
    {
        var tags = new List<Tag>();
        var position = 0;
        while (TryFind(text, position, out var tag))
        {
            tags.Add(tag);
            position = tag.End;
        }

        if (tags.Count < 2)
            return text;

        // per name, the closing tags in order; a block's closer is only ever looked for forwards
        var closers = new List<int>[Names.Length];
        var next = new int[Names.Length];
        for (var name = 0; name < Names.Length; name++)
            closers[name] = [];

        for (var i = 0; i < tags.Count; i++)
        {
            if (tags[i].IsClosing)
                closers[tags[i].Name].Add(i);
        }

        StringBuilder? kept = null;
        var copiedTo = 0;
        for (var i = 0; i < tags.Count; i++)
        {
            var opening = tags[i];
            if (opening.IsClosing || opening.Index < copiedTo)
                continue;

            var candidates = closers[opening.Name];
            ref var cursor = ref next[opening.Name];
            while (cursor < candidates.Count && candidates[cursor] < i)
                cursor++;

            if (cursor == candidates.Count)
                continue;

            var closing = tags[candidates[cursor]];
            kept ??= new StringBuilder(text.Length);
            kept.Append(text, copiedTo, opening.Index - copiedTo);
            copiedTo = closing.End;
        }

        return kept is null ? text : kept.Append(text, copiedTo, text.Length - copiedTo).ToString();
    }

    /// <summary>
    /// Returns <paramref name="text"/> without the complete blocks it opens with (white space
    /// around them included), or unchanged when it does not open with one.
    /// </summary>
    internal static string SkipLeadingBlocks(string text)
    {
        var span = text.AsSpan();
        var position = SkipWhiteSpace(span, 0);
        var skipped = false;

        while (TryReadAt(span, position, out var opening) && !opening.IsClosing)
        {
            // the block ends at the nearest closing tag of the same name
            var search = opening.End;
            Tag closing;
            while (TryFindClosing(span, search, out closing) && closing.Name != opening.Name)
                search = closing.End;

            if (closing.Length == 0)
                break;

            position = SkipWhiteSpace(span, closing.End);
            skipped = true;
        }

        return skipped ? text[position..] : text;
    }

    private static int SkipWhiteSpace(ReadOnlySpan<char> text, int position)
    {
        while (position < text.Length && char.IsWhiteSpace(text[position]))
            position++;

        return position;
    }

    private static bool TryReadAt(ReadOnlySpan<char> text, int index, out Tag tag)
    {
        tag = default;
        if (index >= text.Length || text[index] != '<')
            return false;

        var nameStart = index + 1;
        var isClosing = nameStart < text.Length && text[nameStart] == '/';
        if (isClosing)
            nameStart++;

        // most '<' are not tags at all; the names start with 't' or 'r'
        if (nameStart >= text.Length || (text[nameStart] | 0x20) is not ('t' or 'r'))
            return false;

        for (var name = 0; name < Names.Length; name++)
        {
            if (!text[nameStart..].StartsWith(Names[name], StringComparison.OrdinalIgnoreCase))
                continue;

            var end = nameStart + Names[name].Length;
            if (isClosing)
            {
                end = SkipWhiteSpace(text, end);
            }
            else
            {
                // the name must end here: "<thinker>" is not a reasoning tag
                if (end < text.Length && (char.IsLetterOrDigit(text[end]) || text[end] == '_'))
                    continue;

                // attributes run up to the closing bracket. Stopping at another '<' is what keeps the
                // scan linear: "<think<think<think..." would otherwise be read to the end from each one
                while (end < text.Length && text[end] is not ('>' or '<'))
                    end++;
            }

            if (end < text.Length && text[end] == '>')
            {
                tag = new Tag(index, end + 1 - index, isClosing, name);
                return true;
            }
        }

        return false;
    }
}
