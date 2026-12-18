using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Guardrails;
using AgentGuard.Core.Rules.Normalization;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AgentGuard.Core.Tests.Guardrails;

public class GuardrailPipelineTests
{
    private static GuardrailContext Ctx(string text, GuardrailPhase phase = GuardrailPhase.Input) => new() { Text = text, Phase = phase };

    [Fact]
    public async Task ShouldPass_WhenNoRules()
    {
        var p = new GuardrailPipeline(new GuardrailPolicy("t", []), NullLogger<GuardrailPipeline>.Instance);
        var r = await p.RunAsync(Ctx("hello"));
        r.IsBlocked.Should().BeFalse();
        r.FinalText.Should().Be("hello");
    }

    [Fact]
    public async Task ShouldBlock_WhenRuleBlocks()
    {
        var rule = new TestRule("b", GuardrailPhase.Input, _ => ValueTask.FromResult(GuardrailResult.Blocked("no")));
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [rule]), NullLogger<GuardrailPipeline>.Instance);
        var r = await p.RunAsync(Ctx("hello"));
        r.IsBlocked.Should().BeTrue();
        r.BlockingResult!.Reason.Should().Be("no");
    }

    [Fact]
    public async Task ShouldModifyText_WhenRuleModifies()
    {
        var rule = new TestRule("m", GuardrailPhase.Input, _ => ValueTask.FromResult(GuardrailResult.Modified("goodbye", "replaced")));
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [rule]), NullLogger<GuardrailPipeline>.Instance);
        var r = await p.RunAsync(Ctx("hello"));
        r.IsBlocked.Should().BeFalse();
        r.WasModified.Should().BeTrue();
        r.FinalText.Should().Be("goodbye");
    }

    [Fact]
    public async Task ShouldChainModifications()
    {
        var r1 = new TestRule("r1", GuardrailPhase.Input, 1, c => ValueTask.FromResult(GuardrailResult.Modified(c.Text.Replace("hello", "hi"), "s1")));
        var r2 = new TestRule("r2", GuardrailPhase.Input, 2, c => ValueTask.FromResult(GuardrailResult.Modified(c.Text + " world", "s2")));
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [r2, r1]), NullLogger<GuardrailPipeline>.Instance);
        var r = await p.RunAsync(Ctx("hello"));
        r.FinalText.Should().Be("hi world");
    }

    [Fact]
    public async Task ShouldStopAtFirstBlock()
    {
        var called = false;
        var r1 = new TestRule("b", GuardrailPhase.Input, 1, _ => ValueTask.FromResult(GuardrailResult.Blocked("stop")));
        var r2 = new TestRule("a", GuardrailPhase.Input, 2, _ => { called = true; return ValueTask.FromResult(GuardrailResult.Passed()); });
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [r1, r2]), NullLogger<GuardrailPipeline>.Instance);
        await p.RunAsync(Ctx("hello"));
        called.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldOnlyRunRulesMatchingPhase()
    {
        var inCalled = false; var outCalled = false;
        var ri = new TestRule("i", GuardrailPhase.Input, c => { inCalled = true; return ValueTask.FromResult(GuardrailResult.Passed()); });
        var ro = new TestRule("o", GuardrailPhase.Output, c => { outCalled = true; return ValueTask.FromResult(GuardrailResult.Passed()); });
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [ri, ro]), NullLogger<GuardrailPipeline>.Instance);
        await p.RunAsync(Ctx("hello", GuardrailPhase.Input));
        inCalled.Should().BeTrue();
        outCalled.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldCollectAllResults()
    {
        var r1 = new TestRule("r1", GuardrailPhase.Input, _ => ValueTask.FromResult(GuardrailResult.Passed()));
        var r2 = new TestRule("r2", GuardrailPhase.Input, _ => ValueTask.FromResult(GuardrailResult.Passed()));
        var p = new GuardrailPipeline(new GuardrailPolicy("t", [r1, r2]), NullLogger<GuardrailPipeline>.Instance);
        var r = await p.RunAsync(Ctx("hello"));
        r.AllResults.Should().HaveCount(2);
    }

    private class TestRule(string name, GuardrailPhase phase, Func<GuardrailContext, ValueTask<GuardrailResult>> eval) : IGuardrailRule
    {
        public TestRule(string name, GuardrailPhase phase, int order, Func<GuardrailContext, ValueTask<GuardrailResult>> eval) : this(name, phase, eval) => Order = order;
        public string Name => name;
        public GuardrailPhase Phase => phase;
        public int Order { get; } = 100;
        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken ct = default) => eval(context);
    }

    // a rule set to warn lets the text through, and the pipeline has to say so
    [Fact]
    public async Task ShouldListAWarnOnlyFinding_InWarnings()
    {
        var policy = new GuardrailPolicy("test",
        [
            new AgentGuard.Core.Rules.TokenLimits.TokenLimitRule(new()
            {
                MaxTokens = 2,
                OverflowStrategy = AgentGuard.Core.Rules.TokenLimits.TokenOverflowStrategy.Warn
            })
        ]);
        var pipeline = new GuardrailPipeline(policy, NullLogger<GuardrailPipeline>.Instance);

        var result = await pipeline.RunAsync(new GuardrailContext { Text = "one two three four five six", Phase = GuardrailPhase.Input });

        result.IsBlocked.Should().BeFalse();
        result.Warnings.Should().ContainSingle().Which.Reason.Should().Contain("Token limit exceeded");
    }

    // hands the pipeline a decoded view of the text, the way the normalization rule does
    private static TestRule Decoder(string view) => new("decoder", GuardrailPhase.Input, 5, context =>
    {
        context.Properties[InputNormalizationRule.DecodedViewsKey] = (IReadOnlyList<string>)[view];
        return ValueTask.FromResult(GuardrailResult.Passed());
    });

    private static bool IsDecodedView(GuardrailContext context) =>
        context.Properties.ContainsKey(InputNormalizationRule.DecodedViewKey);

    [Theory]
    [InlineData(ErrorBehavior.FailOpen)]
    [InlineData(ErrorBehavior.Warn)]
    public async Task ShouldReportTheError_WhenARuleCouldNotFinishOnADecodedView(ErrorBehavior behavior)
    {
        var judge = new TestRule("judge", GuardrailPhase.Input, 50, context => ValueTask.FromResult(
            IsDecodedView(context) ? GuardrailResult.Error("judge", behavior, "timed out") : GuardrailResult.Passed()));
        var pipeline = new GuardrailPipeline(
            new GuardrailPolicy("t", [Decoder("decoded payload"), judge]), NullLogger<GuardrailPipeline>.Instance);

        var result = await pipeline.RunAsync(Ctx("aGVsbG8="));

        result.IsBlocked.Should().BeFalse();
        result.AllResults.Should().ContainSingle(r => r.IsError).Which.RuleName.Should().Be("judge");
        result.Warnings.Should().HaveCount(behavior == ErrorBehavior.Warn ? 1 : 0);
    }

    [Fact]
    public async Task ShouldHandLaterRulesTheRedactedViews_WhenARuleRewritesThem()
    {
        var seenByLaterRule = new List<string>();
        var redactor = new TestRule("redactor", GuardrailPhase.Input, 20, context => ValueTask.FromResult(
            context.Text.Contains("123-45-6789", StringComparison.Ordinal)
                ? GuardrailResult.Modified(context.Text.Replace("123-45-6789", "<SSN>", StringComparison.Ordinal), "redacted")
                : GuardrailResult.Passed()));
        var remote = new TestRule("remote", GuardrailPhase.Input, 50, context =>
        {
            seenByLaterRule.Add(context.Text);
            return ValueTask.FromResult(GuardrailResult.Passed());
        });
        var pipeline = new GuardrailPipeline(
            new GuardrailPolicy("t", [Decoder("my ssn is 123-45-6789"), redactor, remote]), NullLogger<GuardrailPipeline>.Instance);

        var result = await pipeline.RunAsync(Ctx("my 55n is 123-45-6789"));

        result.FinalText.Should().Be("my 55n is <SSN>");
        seenByLaterRule.Should().Equal("my 55n is <SSN>", "my ssn is <SSN>");
    }
}
