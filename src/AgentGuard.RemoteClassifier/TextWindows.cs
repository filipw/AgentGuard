namespace AgentGuard.RemoteClassifier;

/// <summary>
/// Splits text that is longer than a classifier takes in one request into overlapping windows that
/// each fit, so the whole text is classified instead of only the part the model reads.
/// </summary>
/// <remarks>
/// A window is sized in estimated tokens (see <see cref="TokenEstimate"/>), not in characters: the
/// estimate is an upper bound, so a window that fits by it fits the model whatever the text is made
/// of. A window ends at whitespace when there is some shortly before the limit, otherwise at the
/// limit itself, and never inside a surrogate pair. Consecutive windows share at least the requested
/// overlap, so a span that costs up to that much lies whole inside at least one window.
/// </remarks>
internal static class TextWindows
{
    /// <summary>The lowest window limit: room for the overlap and the costliest code points together.</summary>
    public const int MinWindowTokens = 128;

    /// <summary>The largest overlap a window limit allows: a third of it, so every window still advances.</summary>
    public static int MaxOverlap(int maxTokens) => maxTokens / 3;

    /// <summary>
    /// Splits <paramref name="text"/> into windows of at most <paramref name="maxTokens"/> estimated
    /// tokens that overlap the previous one by at least <paramref name="overlapTokens"/>, leaving out
    /// those that are only whitespace. Text that already fits comes back unchanged as the only window.
    /// </summary>
    /// <param name="text">The text to split.</param>
    /// <param name="maxTokens">The most estimated tokens in a window, at least <see cref="MinWindowTokens"/>.</param>
    /// <param name="overlapTokens">Estimated tokens consecutive windows share, at most <see cref="MaxOverlap"/>.</param>
    /// <param name="maxWindows">The most windows to produce; 0 for no limit.</param>
    /// <param name="windows">The windows, or as many as were produced before the limit was passed.</param>
    /// <returns>
    /// False when the text needs more than <paramref name="maxWindows"/> windows. The split stops
    /// there, so the work done for an oversized text is bounded by the limit and not by its length.
    /// </returns>
    public static bool TrySplit(string text, int maxTokens, int overlapTokens, int maxWindows, out List<string> windows)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokens, MinWindowTokens);
        ArgumentOutOfRangeException.ThrowIfNegative(overlapTokens);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(overlapTokens, MaxOverlap(maxTokens));
        ArgumentOutOfRangeException.ThrowIfNegative(maxWindows);

        windows = [];

        // how many estimated tokens a window may give back to end at whitespace
        var slack = Math.Min(overlapTokens / 2, maxTokens / 8);

        var start = 0;
        while (true)
        {
            var end = FindLimit(text, start, maxTokens);
            var last = end == text.Length;
            if (!last)
                end = BackToWhitespace(text, start, end, slack);

            if (!text.AsSpan(start, end - start).IsWhiteSpace())
            {
                if (maxWindows > 0 && windows.Count == maxWindows)
                    return false;

                windows.Add(start == 0 && last ? text : text.Substring(start, end - start));
            }

            if (last)
                return true;

            // the next window starts inside this one. The limits on the window size and the overlap
            // leave every window longer than its overlap; should one not be, it starts where this ended
            var next = BackByOverlap(text, start, end, overlapTokens);
            start = next > start ? next : end;
        }
    }

    // the furthest end at which the window from start costs no more than maxTokens; always past start
    private static int FindLimit(string text, int start, int maxTokens)
    {
        var end = start;
        var cost = 0;
        while (end < text.Length)
        {
            cost += TokenEstimate.CostAt(text, end, out var length);
            if (cost > maxTokens && end > start)
                break;

            end += length;
        }

        return end;
    }

    // the latest cut at or before end that falls right after whitespace and gives back no more than
    // slack estimated tokens; without one, end itself
    private static int BackToWhitespace(string text, int start, int end, int slack)
    {
        var givenBack = 0;
        for (var cut = end; cut > start;)
        {
            if (char.IsWhiteSpace(text[cut - 1]))
                return cut;

            var previous = PreviousCodePoint(text, cut);
            givenBack += TokenEstimate.CostAt(text, previous, out _);
            if (givenBack > slack)
                break;

            cut = previous;
        }

        return end;
    }

    // the latest start at which the text up to end costs at least the overlap; never before start
    private static int BackByOverlap(string text, int start, int end, int overlapTokens)
    {
        var next = end;
        var shared = 0;
        while (next > start && shared < overlapTokens)
        {
            next = PreviousCodePoint(text, next);
            shared += TokenEstimate.CostAt(text, next, out _);
        }

        return next;
    }

    // the index of the code point that ends at index: two back for a surrogate pair
    private static int PreviousCodePoint(string text, int index) =>
        index >= 2 && char.IsLowSurrogate(text[index - 1]) && char.IsHighSurrogate(text[index - 2])
            ? index - 2
            : index - 1;
}
