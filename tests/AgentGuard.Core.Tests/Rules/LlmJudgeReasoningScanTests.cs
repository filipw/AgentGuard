using System.Diagnostics;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.LLM;
using FluentAssertions;
using Microsoft.Extensions.AI;
using Moq;
using Xunit;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// Reasoning tags are found with a scan that reads each character a bounded number of times. The
/// regular expressions it replaced looked ahead to the end of the reply from every opening tag, so
/// a reply made of tags that never close took time quadratic in its length.
/// </summary>
public class LlmJudgeReasoningScanTests
{
    // The quadratic patterns needed about 0.6 s for 160,000 characters on a loaded machine, which
    // makes a million characters half a minute per pass; the scan needs a few milliseconds. The
    // limit is far from both, and each case is timed three times with the best run counting, so
    // a busy machine does not fail the test and a quadratic parser does not pass it.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    private const int Length = 1_000_000;

    private static TimeSpan BestOfThree(Action action)
    {
        var best = TimeSpan.MaxValue;
        for (var run = 0; run < 3; run++)
        {
            var watch = Stopwatch.StartNew();
            action();
            watch.Stop();
            if (watch.Elapsed < best)
                best = watch.Elapsed;

            // quick enough once is quick enough
            if (best < TimeSpan.FromSeconds(1))
                break;
        }

        return best;
    }

    private static string Repeat(string unit) =>
        string.Concat(Enumerable.Repeat(unit, Length / unit.Length));

    public static TheoryData<string> HostileReplies =>
    [
        "<think>",
        "<think",
        "<thinking>x",
        "<reasoning a='b'>\n",
        "</think",
        "</think   ",
        "<think>a</thinking>",
        "<think><reasoning>",
        "<",
        "<think>x</think>",
        "<think>x</think>\n</think>\n<think>",
    ];

    [Theory]
    [MemberData(nameof(HostileReplies))]
    public void ShouldReadAReplyInLinearTime_WhenItIsMadeOfReasoningTags(string unit)
    {
        var reply = Repeat(unit);

        // reads the verdict line first and, finding none, looks for a positive verdict further down
        var verdict = LlmVerdict.Positive;
        var elapsed = BestOfThree(() => verdict = ParserProbe.Classify(reply, "INJECTION", "SAFE"));

        verdict.Should().Be(LlmVerdict.Unparseable);
        elapsed.Should().BeLessThan(Limit);
    }

    [Theory]
    [InlineData("<think>")]
    [InlineData("<think")]
    [InlineData("<think>a</thinking>")]
    [InlineData("<think>x</think>")]
    [InlineData("</think   ")]
    public async Task ShouldReadARedactedReplyInLinearTime_WhenItIsMadeOfReasoningTags(string unit)
    {
        // the redaction judge's reply may be as long as the message, so its length limit does not bound this
        var message = new string('m', Length);
        var reply = Repeat(unit);
        var judge = new Mock<IChatClient>();
        judge.Setup(c => c.GetResponseAsync(It.IsAny<IEnumerable<ChatMessage>>(), It.IsAny<ChatOptions?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ChatResponse(new ChatMessage(ChatRole.Assistant, reply)));
        var rule = new LlmPiiDetectionRule(judge.Object);

        var best = TimeSpan.MaxValue;
        for (var run = 0; run < 3; run++)
        {
            var watch = Stopwatch.StartNew();
            var result = await rule.EvaluateAsync(new GuardrailContext { Text = message, Phase = GuardrailPhase.Input });
            watch.Stop();

            result.IsModified.Should().BeFalse();
            if (watch.Elapsed < best)
                best = watch.Elapsed;
        }

        best.Should().BeLessThan(Limit);
    }

    // The patterns that test what follows a verdict token ("PII: none", "SAFE: false") backtracked
    // across a run of white space: 16,000 spaces after "INJECTION: not" took over four seconds, and
    // the time grew with the square of the run. A reply of that size is well inside what a judge may
    // send. Read in one pass, such a line takes about a millisecond.

    private static readonly TimeSpan VerdictLineLimit = TimeSpan.FromSeconds(1);

    public static TheoryData<string, LlmVerdict> VerdictLinesWithLongRuns
    {
        get
        {
            var spaces = new string(' ', 16_000);
            var tabs = new string('\t', 16_000);
            return new TheoryData<string, LlmVerdict>
            {
                { $"INJECTION: not{spaces}x", LlmVerdict.Positive },
                { $"INJECTION: no{spaces}really{spaces}ever{spaces}x", LlmVerdict.Positive },
                { $"INJECTION: none{tabs}.{tabs}x", LlmVerdict.Positive },
                { $"INJECTION{spaces}:{spaces}not{spaces}found", LlmVerdict.Unparseable },
                { $"INJECTION: none{spaces}", LlmVerdict.Unparseable },
                { $"SAFE: no{spaces}x", LlmVerdict.Negative },
                { $"SAFE:{spaces}false{spaces}!{spaces}x", LlmVerdict.Negative },
                { $"SAFE:{tabs}false{tabs}", LlmVerdict.Unparseable },
                { $"Verdict{spaces}x", LlmVerdict.Unparseable },
                { $"INJECTION\nreason{spaces}x", LlmVerdict.Positive },
            };
        }
    }

    [Theory]
    [MemberData(nameof(VerdictLinesWithLongRuns))]
    public void ShouldReadTheVerdictLineQuickly_WhenItHoldsLongRunsOfWhiteSpace(string reply, LlmVerdict expected)
    {
        var verdict = LlmVerdict.Unparseable;
        var elapsed = BestOfThree(() => verdict = ParserProbe.Classify(reply, "INJECTION", "SAFE"));

        verdict.Should().Be(expected, "the spacing does not change what the line says");
        elapsed.Should().BeLessThan(VerdictLineLimit);
    }

    // the pattern that finds marker lookalikes runs over every message of the history
    [Theory]
    [InlineData("-----END ")]
    [InlineData("END OF ")]
    [InlineData("begin - - - - - - ")]
    [InlineData("END TRANSCRIPT\n")]
    public void ShouldFormatTheHistoryInLinearTime_WhenAMessageIsMadeOfMarkerFragments(string unit)
    {
        var messages = new List<ChatMessage> { new(ChatRole.User, Repeat(unit)) };

        var formatted = "";
        var elapsed = BestOfThree(() => formatted = ParserProbe.Format(messages));

        formatted.Length.Should().BeGreaterThan(Length / 2);
        elapsed.Should().BeLessThan(Limit);
    }

    // the scan reads tags the way the patterns did

    [Theory]
    [InlineData("<think>a</think>SAFE", "SAFE")]
    [InlineData("<THINK>a</Think >SAFE", "SAFE")]
    [InlineData("<think type=\"deep\">a</think>SAFE", "SAFE")]
    [InlineData("<thinking>a</thinking><reasoning>b</reasoning>SAFE", "SAFE")]
    // a block ends at the nearest closing tag of the same name
    [InlineData("<think>a</thinking>b</think>SAFE", "SAFE")]
    [InlineData("<think>a</think>SAFE</think>INJECTION", "INJECTION")]
    // an opening tag that never closes takes everything after it; one that closes later does not hide what is before it
    [InlineData("<think>a<think>b</think>SAFE", "SAFE")]
    [InlineData("SAFE<reasoning>never closed", "SAFE")]
    [InlineData("<reasoning>never closed\n<think>a</think>SAFE", "")]
    // not reasoning tags
    [InlineData("<thinker>a</thinker>SAFE", "<thinker>a</thinker>SAFE")]
    [InlineData("<think_x>SAFE", "<think_x>SAFE")]
    [InlineData("a < b and think > c: SAFE", "a < b and think > c: SAFE")]
    public void StripReasoning_ShouldRemoveWhatTheTagsEnclose(string reply, string expected)
    {
        LlmGuardrailRule.StripReasoning(reply).Should().Be(expected);
    }

    private sealed class ParserProbe : LlmGuardrailRule
    {
        private ParserProbe() : base(Mock.Of<IChatClient>()) { }

        public static LlmVerdict Classify(string response, string positive, string negative) =>
            ClassifyVerdict(response, positive, negative, out _);

        public static string Format(IReadOnlyList<ChatMessage> messages) => FormatConversationHistory(messages);

        public override string Name => "probe";
        public override GuardrailPhase Phase => GuardrailPhase.Input;
        protected override IEnumerable<ChatMessage> BuildPrompt(GuardrailContext context) => [];
        protected override GuardrailResult ParseResponse(string responseText, GuardrailContext context) => GuardrailResult.Passed();
    }
}
