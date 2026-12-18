using System.Text;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Builders;
using AgentGuard.Core.Guardrails;
using AgentGuard.Core.Ledger;
using AgentGuard.Core.Streaming;
using FluentAssertions;
using Xunit;

namespace AgentGuard.Core.Tests.Streaming;

public class StreamingGuardrailPipelineTests
{
    private static GuardrailContext CreateOutputContext() =>
        new() { Text = "", Phase = GuardrailPhase.Output };

    private static async IAsyncEnumerable<string> ToAsyncEnumerable(params string[] chunks)
    {
        foreach (var chunk in chunks)
        {
            await Task.Yield();
            yield return chunk;
        }
    }

    private static GuardrailPolicy CreatePolicy(params IGuardrailRule[] rules) =>
        new("test", rules);

    private static GuardrailPolicy CreatePolicyWithProgressive(
        ProgressiveStreamingOptions options, params IGuardrailRule[] rules) =>
        new("test", rules, progressiveStreaming: options);

    // ── Clean stream pass-through ────────────────────────────

    [Fact]
    public async Task ShouldYieldAllChunks_WhenNoOutputRulesExist()
    {
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy());
        var chunks = ToAsyncEnumerable("Hello", " world", "!");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var textOutputs = outputs.Where(o => o.Type == StreamingOutputType.TextChunk).ToList();
        textOutputs.Should().HaveCount(3);
        textOutputs[0].Text.Should().Be("Hello");
        textOutputs[1].Text.Should().Be(" world");
        textOutputs[2].Text.Should().Be("!");

        outputs.Last().Type.Should().Be(StreamingOutputType.Completed);
        outputs.Last().FinalResult!.Passed.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldYieldAllChunks_WhenOutputRulesPass()
    {
        var passingRule = new TestOutputRule("pass-rule", _ => GuardrailResult.Passed());
        var policy = CreatePolicy(passingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("Hello", " world");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var textOutputs = outputs.Where(o => o.Type == StreamingOutputType.TextChunk).ToList();
        textOutputs.Should().HaveCount(2);
        outputs.Last().FinalResult!.Passed.Should().BeTrue();
    }

    // ── Progressive blocking ─────────────────────────────────

    [Fact]
    public async Task ShouldEmitRetractionAndReplacement_WhenRuleBlocksMidStream()
    {
        var blockingRule = new TestOutputRule("blocker", ctx =>
            ctx.Text.Contains("bad") ? GuardrailResult.Blocked("Contains bad content") : GuardrailResult.Passed());

        var policy = CreatePolicy(blockingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("Hello ", "this is bad", " content");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        // Should have yielded text chunks before the violation was detected
        outputs.Where(o => o.Type == StreamingOutputType.TextChunk).Should().NotBeEmpty();

        // Should have retraction and replacement events
        var events = outputs.Where(o => o.Type == StreamingOutputType.GuardrailEvent).ToList();
        events.Should().HaveCount(2);
        events[0].GuardrailEvent!.Type.Should().Be(StreamingGuardrailEventType.Retraction);
        events[1].GuardrailEvent!.Type.Should().Be(StreamingGuardrailEventType.Replacement);
        events[1].GuardrailEvent!.ReplacementText.Should().Contain("bad content");

        // Should end with a blocked completion
        var completion = outputs.Last();
        completion.Type.Should().Be(StreamingOutputType.Completed);
        completion.FinalResult!.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldTrackAccumulatedTextLength_InRetractionEvent()
    {
        var blockingRule = new TestOutputRule("blocker", ctx =>
            ctx.Text.Contains("bad") ? GuardrailResult.Blocked("Blocked") : GuardrailResult.Passed());

        var policy = CreatePolicy(blockingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("Hello", " bad");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var retraction = outputs.First(o =>
            o.Type == StreamingOutputType.GuardrailEvent &&
            o.GuardrailEvent!.Type == StreamingGuardrailEventType.Retraction);

        retraction.GuardrailEvent!.AccumulatedTextLength.Should().Be(9); // "Hello" + " bad" = 9
    }

    // ── Progressive modification ─────────────────────────────

    [Fact]
    public async Task ShouldEmitRetractionAndReplacement_WhenRuleModifiesMidStream()
    {
        var redactingRule = new TestOutputRule("redactor", ctx =>
            ctx.Text.Contains("secret")
                ? GuardrailResult.Modified(ctx.Text.Replace("secret", "[REDACTED]"), "PII redacted")
                : GuardrailResult.Passed());

        var policy = CreatePolicy(redactingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("My secret is hidden");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var events = outputs.Where(o => o.Type == StreamingOutputType.GuardrailEvent).ToList();
        events.Should().HaveCount(2);
        events[0].GuardrailEvent!.Type.Should().Be(StreamingGuardrailEventType.Retraction);
        events[1].GuardrailEvent!.Type.Should().Be(StreamingGuardrailEventType.Replacement);
        events[1].GuardrailEvent!.ReplacementText.Should().Contain("[REDACTED]");

        outputs.Last().FinalResult!.WasModified.Should().BeTrue();
    }

    // ── Final check catches FinalOnly rules ──────────────────

    [Fact]
    public async Task ShouldRunFinalOnlyRules_AfterStreamCompletes()
    {
        var finalOnlyRule = new TestFinalOnlyOutputRule("final-blocker", ctx =>
            ctx.Text.Contains("hallucination") ? GuardrailResult.Blocked("Ungrounded") : GuardrailResult.Passed());

        var policy = CreatePolicy(finalOnlyRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("This is a ", "hallucination");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        // Text chunks should have been yielded (FinalOnly doesn't run progressively)
        outputs.Where(o => o.Type == StreamingOutputType.TextChunk).Should().HaveCount(2);

        // But final check should catch it
        var events = outputs.Where(o => o.Type == StreamingOutputType.GuardrailEvent).ToList();
        events.Should().HaveCount(2); // retraction + replacement
        events[0].GuardrailEvent!.Type.Should().Be(StreamingGuardrailEventType.Retraction);

        outputs.Last().FinalResult!.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldNotRunFinalOnlyRulesProgressively()
    {
        var evaluationCount = 0;
        var finalOnlyRule = new TestFinalOnlyOutputRule("final-counter", ctx =>
        {
            Interlocked.Increment(ref evaluationCount);
            return GuardrailResult.Passed();
        });

        var policy = CreatePolicy(finalOnlyRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        // Generate many chunks to trigger multiple progressive checks
        var chunks = ToAsyncEnumerable("a", "b", "c", "d", "e", "f", "g", "h");

        await foreach (var _ in pipeline.ProcessStreamAsync(chunks, CreateOutputContext())) { }

        // FinalOnly rule should only be evaluated once (during the final check)
        evaluationCount.Should().Be(1);
    }

    // ── MinCharsBeforeFirstCheck ─────────────────────────────

    [Fact]
    public async Task ShouldRespectMinCharsBeforeFirstCheck()
    {
        var evaluationCount = 0;
        var rule = new TestOutputRule("counter", ctx =>
        {
            Interlocked.Increment(ref evaluationCount);
            return GuardrailResult.Passed();
        });

        var policy = CreatePolicy(rule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 100,
            EvaluationIntervalChars = 1
        });

        // These chunks total < 100 chars, so no progressive check should fire
        var chunks = ToAsyncEnumerable("Hello", " world"); // 11 chars

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        // All chunks should have been yielded
        outputs.Where(o => o.Type == StreamingOutputType.TextChunk).Should().HaveCount(2);

        // Rule should only run during final check (1 time), not progressively
        evaluationCount.Should().Be(1);
    }

    // ── EvaluationIntervalChars ──────────────────────────────

    [Fact]
    public async Task ShouldEvaluateAtConfiguredIntervals()
    {
        var evaluationCount = 0;
        var rule = new TestOutputRule("interval-counter", ctx =>
        {
            Interlocked.Increment(ref evaluationCount);
            return GuardrailResult.Passed();
        });

        var policy = CreatePolicy(rule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 50
        });

        // 5 chunks of 20 chars each = 100 chars total
        var chunks = ToAsyncEnumerable(
            new string('a', 20),
            new string('b', 20),
            new string('c', 20),
            new string('d', 20),
            new string('e', 20));

        await foreach (var _ in pipeline.ProcessStreamAsync(chunks, CreateOutputContext())) { }

        // Should have ~2 progressive evaluations (at 40, 80 chars) + 1 final = 3 total
        // The exact count depends on evaluation timing, but should be between 2 and 4
        evaluationCount.Should().BeGreaterThanOrEqualTo(2);
        evaluationCount.Should().BeLessThanOrEqualTo(4);
    }

    // ── Empty stream ─────────────────────────────────────────

    [Fact]
    public async Task ShouldHandleEmptyStream()
    {
        var rule = new TestOutputRule("rule", _ => GuardrailResult.Blocked("Should not run"));
        var policy = CreatePolicy(rule);
        var pipeline = new StreamingGuardrailPipeline(policy);

        var chunks = ToAsyncEnumerable();

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        outputs.Should().HaveCount(1);
        outputs[0].Type.Should().Be(StreamingOutputType.Completed);
        outputs[0].FinalResult!.Passed.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldSkipEmptyChunks()
    {
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy());
        var chunks = ToAsyncEnumerable("Hello", "", " world", "");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var textOutputs = outputs.Where(o => o.Type == StreamingOutputType.TextChunk).ToList();
        textOutputs.Should().HaveCount(2);
        textOutputs[0].Text.Should().Be("Hello");
        textOutputs[1].Text.Should().Be(" world");
    }

    // ── RunFinalCheck = false ────────────────────────────────

    [Fact]
    public async Task ShouldSkipFinalCheck_WhenDisabled()
    {
        var finalOnlyRule = new TestFinalOnlyOutputRule("final-blocker",
            _ => GuardrailResult.Blocked("Would block at final"));

        var policy = CreatePolicy(finalOnlyRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            RunFinalCheck = false
        });

        var chunks = ToAsyncEnumerable("Hello world");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        // Should pass since final check is disabled
        outputs.Last().FinalResult!.Passed.Should().BeTrue();
    }

    // ── Violation handler integration ────────────────────────

    [Fact]
    public async Task ShouldUseViolationHandler_ForReplacementText()
    {
        var blockingRule = new TestOutputRule("blocker",
            ctx => ctx.Text.Contains("bad") ? GuardrailResult.Blocked("Bad!") : GuardrailResult.Passed());

        var handler = new MessageViolationHandler("Custom violation message");
        var policy = new GuardrailPolicy("test", [blockingRule], handler);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("This is bad");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        var replacement = outputs.First(o =>
            o.Type == StreamingOutputType.GuardrailEvent &&
            o.GuardrailEvent!.Type == StreamingGuardrailEventType.Replacement);

        replacement.GuardrailEvent!.ReplacementText.Should().Be("Custom violation message");
    }

    // ── Cancellation ─────────────────────────────────────────

    [Fact]
    public async Task ShouldRespectCancellation()
    {
        var cts = new CancellationTokenSource();
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy());

        async IAsyncEnumerable<string> InfiniteStream(
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
        {
            var i = 0;
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                await Task.Yield();
                yield return $"chunk{i++}";
                if (i == 3) cts.Cancel();
            }
        }

        var outputs = new List<StreamingPipelineOutput>();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var output in pipeline.ProcessStreamAsync(InfiniteStream(cts.Token), CreateOutputContext(), cancellationToken: cts.Token))
                outputs.Add(output);
        });

        outputs.Where(o => o.Type == StreamingOutputType.TextChunk).Should().HaveCountLessThan(10);
    }

    // ── Input-only rules are ignored ─────────────────────────

    [Fact]
    public async Task ShouldIgnoreInputOnlyRules()
    {
        var inputRule = new TestRule("input-rule", GuardrailPhase.Input,
            _ => GuardrailResult.Blocked("Should not block streaming output"));

        var policy = CreatePolicy(inputRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        });

        var chunks = ToAsyncEnumerable("Hello world");

        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(chunks, CreateOutputContext()))
            outputs.Add(output);

        outputs.Last().FinalResult!.Passed.Should().BeTrue();
    }

    // ── Adaptive rules ───────────────────────────────────────

    [Fact]
    public async Task ShouldEvaluateAdaptiveRules_AtLargerIntervals()
    {
        var adaptiveCount = 0;
        var everyCheckCount = 0;

        var everyCheckRule = new TestOutputRule("every-check", ctx =>
        {
            Interlocked.Increment(ref everyCheckCount);
            return GuardrailResult.Passed();
        });

        var adaptiveRule = new TestAdaptiveOutputRule("adaptive", ctx =>
        {
            Interlocked.Increment(ref adaptiveCount);
            return GuardrailResult.Passed();
        });

        var policy = CreatePolicy(everyCheckRule, adaptiveRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 10,
            AdaptiveRuleMinCharInterval = 100
        });

        // 10 chunks of 20 chars = 200 chars total
        var chunks = Enumerable.Range(0, 10).Select(_ => new string('x', 20)).ToArray();

        await foreach (var _ in pipeline.ProcessStreamAsync(ToAsyncEnumerable(chunks), CreateOutputContext())) { }

        // EveryCheck should run more frequently than Adaptive
        everyCheckCount.Should().BeGreaterThan(adaptiveCount);
    }

    // ── Decision ledger ──────────────────────────────────────

    [Fact]
    public async Task ShouldRecordPassedDecision_WhenStreamPasses()
    {
        var ledger = new HashChainLedger();
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy(), ledger: ledger);
        var chunks = ToAsyncEnumerable("Hello", " world");

        await foreach (var _ in pipeline.ProcessStreamAsync(chunks, CreateOutputContext())) { }

        ledger.Entries.Should().ContainSingle();
        ledger.Entries[0].Decision.Outcome.Should().Be("passed");
        ledger.Verify().Should().BeTrue();
    }

    [Fact]
    public async Task ShouldRecordBlockedDecision_WhenRuleBlocksMidStream()
    {
        var ledger = new HashChainLedger();
        var blockingRule = new TestOutputRule("blocker", ctx =>
            ctx.Text.Contains("bad") ? GuardrailResult.Blocked("nope") : GuardrailResult.Passed());
        var policy = CreatePolicy(blockingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        }, ledger: ledger);

        var chunks = ToAsyncEnumerable("Hello ", "this is bad");

        await foreach (var _ in pipeline.ProcessStreamAsync(chunks, CreateOutputContext())) { }

        ledger.Entries.Should().ContainSingle();
        ledger.Entries[0].Decision.Outcome.Should().Be("blocked");
        ledger.Entries[0].Decision.BlockingRuleName.Should().Be("blocker");
        ledger.Verify().Should().BeTrue();
    }

    [Fact]
    public async Task ShouldRecordRuleOutcomes_WhenStreamPasses()
    {
        var ledger = new HashChainLedger();
        var passingRule = new TestOutputRule("pass-rule", _ => GuardrailResult.Passed());
        var policy = CreatePolicy(passingRule);
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 0,
            EvaluationIntervalChars = 1
        }, ledger: ledger);

        var chunks = ToAsyncEnumerable("Hello", " world");

        await foreach (var _ in pipeline.ProcessStreamAsync(chunks, CreateOutputContext())) { }

        ledger.Entries.Should().ContainSingle();
        var decision = ledger.Entries[0].Decision;
        decision.Outcome.Should().Be("passed");
        decision.RuleOutcomes.Should().Contain(r => r.RuleName == "pass-rule" && r.Outcome == "passed");
    }

    // ── Test helpers ─────────────────────────────────────────

    [Fact]
    public async Task ShouldRecordAnAbortedDecision_WhenTheConsumerLeavesTheStreamEarly()
    {
        var ledger = new HashChainLedger();
        var pipeline = new StreamingGuardrailPipeline(
            CreatePolicy(new TestOutputRule("pass", _ => GuardrailResult.Passed())), ledger: ledger);

        await foreach (var output in pipeline.ProcessStreamAsync(ToAsyncEnumerable("one ", "two ", "three"), CreateOutputContext()))
        {
            if (output.Text == "two ")
                break;
        }

        var decision = ledger.Entries.Should().ContainSingle().Which.Decision;
        decision.Outcome.Should().Be("aborted");
        decision.OutputHash.Should().Be(HashChainLedger.HashText("one two "));
    }

    [Fact]
    public async Task ShouldRecordAnAbortedDecision_WhenTheModelStreamFails()
    {
        static async IAsyncEnumerable<string> Failing()
        {
            yield return "partial answer";
            await Task.Yield();
            throw new InvalidOperationException("upstream failed");
        }

        var ledger = new HashChainLedger();
        var pipeline = new StreamingGuardrailPipeline(
            CreatePolicy(new TestOutputRule("pass", _ => GuardrailResult.Passed())), ledger: ledger);

        var read = async () =>
        {
            await foreach (var _ in pipeline.ProcessStreamAsync(Failing(), CreateOutputContext())) { }
        };

        await read.Should().ThrowAsync<InvalidOperationException>();
        ledger.Entries.Should().ContainSingle().Which.Decision.Outcome.Should().Be("aborted");
    }

    // each check reads the whole text so far: a fixed distance between checks makes a long response
    // cost the square of its length, and one call per check to every remote rule
    [Fact]
    public async Task ShouldSpaceChecksFurtherApart_AsTheResponseGrows()
    {
        var checks = 0;
        long charactersRead = 0;
        var rule = new TestOutputRule("count", context =>
        {
            checks++;
            charactersRead += context.Text.Length;
            return GuardrailResult.Passed();
        });
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy(rule), new ProgressiveStreamingOptions());

        // 400,000 characters in chunks of 50
        var chunks = Enumerable.Repeat(new string('a', 49) + " ", 8_000).ToArray();
        await foreach (var _ in pipeline.ProcessStreamAsync(ToAsyncEnumerable(chunks), CreateOutputContext())) { }

        // on the fixed 200-character interval this is 2,000 checks reading 400 million characters
        checks.Should().BeLessThan(150);
        charactersRead.Should().BeLessThan(20_000_000);
    }

    [Fact]
    public async Task ShouldKeepTheFixedInterval_WhenGrowthIsOff()
    {
        var checks = 0;
        var rule = new TestOutputRule("count", _ =>
        {
            checks++;
            return GuardrailResult.Passed();
        });
        var pipeline = new StreamingGuardrailPipeline(
            CreatePolicy(rule), new ProgressiveStreamingOptions { IntervalGrowth = 0, RunFinalCheck = false });

        var chunks = Enumerable.Repeat(new string('a', 49) + " ", 400).ToArray();
        await foreach (var _ in pipeline.ProcessStreamAsync(ToAsyncEnumerable(chunks), CreateOutputContext())) { }

        checks.Should().Be(100);
    }

    [Fact]
    public async Task ShouldStillRetractALateViolation_InALongResponse()
    {
        var rule = new TestOutputRule("block", context =>
            context.Text.Contains("forbidden", StringComparison.Ordinal) ? GuardrailResult.Blocked("found") : GuardrailResult.Passed());
        var pipeline = new StreamingGuardrailPipeline(CreatePolicy(rule), new ProgressiveStreamingOptions());

        var chunks = Enumerable.Repeat(new string('a', 49) + " ", 2_000).Append("forbidden").ToArray();
        var outputs = new List<StreamingPipelineOutput>();
        await foreach (var output in pipeline.ProcessStreamAsync(ToAsyncEnumerable(chunks), CreateOutputContext()))
            outputs.Add(output);

        outputs.Last().FinalResult!.Passed.Should().BeFalse();
    }

    private sealed class TestRule(string name, GuardrailPhase phase, Func<GuardrailContext, GuardrailResult> evaluate) : IGuardrailRule
    {
        public string Name => name;
        public GuardrailPhase Phase => phase;
        public int Order => 50;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(evaluate(context));
    }

    private sealed class TestOutputRule(string name, Func<GuardrailContext, GuardrailResult> evaluate) : IGuardrailRule
    {
        public string Name => name;
        public GuardrailPhase Phase => GuardrailPhase.Output;
        public int Order => 50;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(evaluate(context));
    }

    private sealed class TestFinalOnlyOutputRule(string name, Func<GuardrailContext, GuardrailResult> evaluate) : IGuardrailRule, IStreamingGuardrailRule
    {
        public string Name => name;
        public GuardrailPhase Phase => GuardrailPhase.Output;
        public int Order => 50;
        public StreamingEvaluationMode StreamingMode => StreamingEvaluationMode.FinalOnly;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(evaluate(context));
    }

    private sealed class TestAdaptiveOutputRule(string name, Func<GuardrailContext, GuardrailResult> evaluate) : IGuardrailRule, IStreamingGuardrailRule
    {
        public string Name => name;
        public GuardrailPhase Phase => GuardrailPhase.Output;
        public int Order => 60;
        public StreamingEvaluationMode StreamingMode => StreamingEvaluationMode.Adaptive;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(evaluate(context));
    }

    // a mid-stream modification rewrites the buffer and keeps streaming

    [Fact]
    public async Task ShouldKeepStreaming_AfterAMidStreamModification()
    {
        var policy = new GuardrailPolicyBuilder("p")
            .AddRule(new RedactWordRule("SECRET", "[X]"))
            .Build();
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 10,
            EvaluationIntervalChars = 10,
            RunFinalCheck = true
        });

        var chunks = Chunks("the SECRET is here. ", "more text follows. ", "and the tail survives.");
        var shown = new StringBuilder();
        string? finalText = null;
        var wasModified = false;

        await foreach (var output in pipeline.ProcessStreamAsync(chunks, OutputContext()))
        {
            switch (output.Type)
            {
                case StreamingOutputType.TextChunk:
                    shown.Append(output.Text);
                    break;
                case StreamingOutputType.GuardrailEvent when output.GuardrailEvent!.Type == StreamingGuardrailEventType.Retraction:
                    shown.Clear();
                    break;
                case StreamingOutputType.GuardrailEvent:
                    shown.Append(output.GuardrailEvent!.ReplacementText);
                    break;
                case StreamingOutputType.Completed:
                    wasModified = output.FinalResult!.WasModified;
                    finalText = output.FinalResult.ReplacementText;
                    break;
            }
        }

        wasModified.Should().BeTrue();
        finalText.Should().Be("the [X] is here. more text follows. and the tail survives.");
        finalText.Should().Contain("and the tail survives.", "the rest of the response must not be discarded");
        shown.ToString().Should().Be(finalText, "replaying the event stream must reproduce the final text");
    }

    [Fact]
    public async Task ShouldStillEndTheStream_WhenAMidStreamRuleBlocks()
    {
        var policy = new GuardrailPolicyBuilder("p")
            .AddRule(new BlockWordRule("FORBIDDEN"))
            .Build();
        var pipeline = new StreamingGuardrailPipeline(policy, new ProgressiveStreamingOptions
        {
            MinCharsBeforeFirstCheck = 10,
            EvaluationIntervalChars = 10
        });

        var chunks = Chunks("this is FORBIDDEN. ", "never reached.");
        var isBlocked = false;

        await foreach (var output in pipeline.ProcessStreamAsync(chunks, OutputContext()))
        {
            if (output.Type == StreamingOutputType.Completed)
                isBlocked = output.FinalResult!.IsBlocked;
        }

        isBlocked.Should().BeTrue();
    }

    private static GuardrailContext OutputContext() =>
        new() { Text = "", Phase = GuardrailPhase.Output };

    private static async IAsyncEnumerable<string> Chunks(params string[] parts)
    {
        foreach (var part in parts)
            yield return part;
        await Task.CompletedTask;
    }

    private sealed class RedactWordRule(string word, string replacement) : IGuardrailRule
    {
        public string Name => "redact-word";
        public GuardrailPhase Phase => GuardrailPhase.Output;
        public int Order => 20;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(context.Text.Contains(word, StringComparison.Ordinal)
                ? GuardrailResult.Modified(context.Text.Replace(word, replacement, StringComparison.Ordinal), "redacted")
                : GuardrailResult.Passed());
    }

    private sealed class BlockWordRule(string word) : IGuardrailRule
    {
        public string Name => "block-word";
        public GuardrailPhase Phase => GuardrailPhase.Output;
        public int Order => 20;

        public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(context.Text.Contains(word, StringComparison.Ordinal)
                ? GuardrailResult.Blocked("forbidden word")
                : GuardrailResult.Passed());
    }
}
