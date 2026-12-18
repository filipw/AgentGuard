using System.Text;
using AgentGuard.RemoteClassifier;
using FluentAssertions;
using Xunit;

namespace AgentGuard.RemoteClassifier.Tests;

public class TextWindowsTests
{
    private static readonly (int Low, int High)[] Ranges =
    [
        (0x20, 0x7E), (0x20, 0x7E), (0xA0, 0x24F), (0x400, 0x4FF), (0x600, 0x6FF), (0x3040, 0x30FF),
        (0x3300, 0x33FF), (0x4E00, 0x9FFF), (0xAC00, 0xD7A3), (0xFB00, 0xFDFF), (0xFF00, 0xFFEF), (0x1F300, 0x1F6FF)
    ];

    private static string RandomText(Random random, int codePoints)
    {
        var builder = new StringBuilder();
        for (var i = 0; i < codePoints; i++)
        {
            var (low, high) = Ranges[random.Next(Ranges.Length)];
            builder.Append(new Rune(random.Next(low, high + 1)).ToString());
            if (random.Next(6) == 0)
                builder.Append(' ');
        }

        return builder.ToString();
    }

    [Fact]
    public void ShouldKeepEveryWindowWithinTheLimit_WhateverTheTextIsMadeOf()
    {
        var random = new Random(8675309);
        for (var i = 0; i < 200; i++)
        {
            var maxTokens = random.Next(TextWindows.MinWindowTokens, 700);
            var overlap = random.Next(0, TextWindows.MaxOverlap(maxTokens) + 1);
            var text = RandomText(random, random.Next(1, 1_500));

            TextWindows.TrySplit(text, maxTokens, overlap, maxWindows: 0, out var windows).Should().BeTrue();

            windows.Should().OnlyContain(window => TokenEstimate.Cost(window) <= maxTokens);
            windows.Should().OnlyContain(window => !char.IsLowSurrogate(window[0]) && !char.IsHighSurrogate(window[window.Length - 1]));
        }
    }

    [Fact]
    public void ShouldLeaveNothingOut_WhenTheTextIsSplit()
    {
        var random = new Random(424242);
        for (var i = 0; i < 100; i++)
        {
            var maxTokens = random.Next(TextWindows.MinWindowTokens, 700);
            var overlap = random.Next(0, TextWindows.MaxOverlap(maxTokens) + 1);
            var text = RandomText(random, random.Next(200, 1_500)).Trim();

            TextWindows.TrySplit(text, maxTokens, overlap, maxWindows: 0, out var windows).Should().BeTrue();

            // every window continues from inside the previous one, so laying them over the text in
            // order reaches its end without a gap
            var covered = 0;
            foreach (var window in windows)
            {
                var start = FindStart(text, window, covered);
                start.Should().BeGreaterThanOrEqualTo(0, "window {0} must lie in the text at or before offset {1}", window, covered);
                covered = Math.Max(covered, start + window.Length);
            }

            text[covered..].Should().BeNullOrWhiteSpace();
        }
    }

    // the latest occurrence of the window that starts at or before what is covered so far, allowing
    // for the whitespace-only stretches the splitter leaves out
    private static int FindStart(string text, string window, int covered)
    {
        var limit = covered;
        while (limit < text.Length && char.IsWhiteSpace(text[limit]))
            limit++;

        for (var start = Math.Min(limit, text.Length - window.Length); start >= 0; start--)
        {
            if (string.CompareOrdinal(text, start, window, 0, window.Length) == 0)
                return start;
        }

        return -1;
    }

    [Fact]
    public void ShouldShareAtLeastTheOverlap_BetweenConsecutiveWindows()
    {
        var random = new Random(1337);
        for (var i = 0; i < 100; i++)
        {
            var maxTokens = random.Next(TextWindows.MinWindowTokens, 700);
            var overlap = TextWindows.MaxOverlap(maxTokens);

            // no whitespace, so every window is found again exactly where it was cut
            var text = RandomText(random, random.Next(300, 1_200)).Replace(" ", "", StringComparison.Ordinal);

            TextWindows.TrySplit(text, maxTokens, overlap, maxWindows: 0, out var windows).Should().BeTrue();

            var previousEnd = 0;
            var searchFrom = 0;
            foreach (var window in windows)
            {
                var start = text.IndexOf(window, searchFrom, StringComparison.Ordinal);
                start.Should().BeGreaterThanOrEqualTo(0);

                if (previousEnd > 0)
                {
                    start.Should().BeLessThan(previousEnd);
                    TokenEstimate.Cost(text[start..previousEnd]).Should().BeGreaterThanOrEqualTo(overlap);
                }

                previousEnd = start + window.Length;
                searchFrom = start + 1;
            }

            previousEnd.Should().Be(text.Length);
        }
    }

    [Fact]
    public void ShouldReturnTheTextItself_WhenItFitsInOneWindow()
    {
        var text = new string('a', 500);

        TextWindows.TrySplit(text, 500, 100, maxWindows: 1, out var windows).Should().BeTrue();

        windows.Should().ContainSingle().Which.Should().BeSameAs(text);
    }

    [Fact]
    public void ShouldEndAWindowAtWhitespace_WhenThereIsSomeShortlyBeforeTheLimit()
    {
        var text = new string('a', 480) + " " + new string('b', 400);

        TextWindows.TrySplit(text, 500, 100, maxWindows: 0, out var windows).Should().BeTrue();

        windows[0].Should().Be(new string('a', 480) + " ");
    }

    [Fact]
    public void ShouldLeaveOutWindowsThatAreOnlyWhitespace()
    {
        var text = new string('a', 300) + new string(' ', 2_000) + new string('b', 300);

        TextWindows.TrySplit(text, 500, 0, maxWindows: 0, out var windows).Should().BeTrue();

        windows.Should().OnlyContain(window => !string.IsNullOrWhiteSpace(window));
        string.Concat(windows).Should().Contain(new string('a', 300)).And.Contain(new string('b', 300));
    }

    [Fact]
    public void ShouldStopSplitting_WhenTheTextNeedsMoreWindowsThanAllowed()
    {
        // the split ends at the limit instead of working through the rest of the text
        var text = new string('\u00E9', 2_000_000);

        var fits = TextWindows.TrySplit(text, 500, 100, maxWindows: 8, out var windows);

        fits.Should().BeFalse();
        windows.Should().HaveCount(8);
    }

    [Theory]
    [InlineData(127, 0)]
    [InlineData(500, -1)]
    [InlineData(500, 167)]
    public void ShouldThrow_WhenTheWindowSettingsAreOutOfRange(int maxTokens, int overlap)
    {
        var act = () => TextWindows.TrySplit("text", maxTokens, overlap, maxWindows: 0, out _);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }
}
