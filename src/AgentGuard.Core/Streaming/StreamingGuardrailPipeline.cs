using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Guardrails;
using AgentGuard.Core.Ledger;
using AgentGuard.Core.Rules;
using AgentGuard.Core.Rules.LLM;
using AgentGuard.Core.Telemetry;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AgentGuard.Core.Streaming;

/// <summary>
/// A streaming guardrail pipeline that evaluates text chunks progressively as they arrive.
/// Yields chunks immediately to the consumer while periodically running output guardrails
/// on the accumulated text. If a violation is detected mid-stream, emits retraction and
/// replacement events so the UI can hide/replace content already shown.
/// </summary>
/// <remarks>
/// This follows the pattern used by Azure OpenAI content filters: tokens stream through
/// to the user, and if a violation is detected mid-stream, a retraction/replacement event
/// signals the UI to remove partial output.
/// </remarks>
public sealed partial class StreamingGuardrailPipeline
{
    private readonly IGuardrailPolicy _policy;
    private readonly ProgressiveStreamingOptions _options;
    private readonly ILogger _logger;
    private readonly IGuardrailLedger? _ledger;

    /// <summary>
    /// Creates a new streaming guardrail pipeline.
    /// </summary>
    /// <param name="policy">The guardrail policy containing output rules to evaluate.</param>
    /// <param name="options">Configuration for progressive evaluation intervals.</param>
    /// <param name="logger">Logger instance.</param>
    /// <param name="ledger">Optional decision ledger to record the streaming outcome to.</param>
    public StreamingGuardrailPipeline(
        IGuardrailPolicy policy,
        ProgressiveStreamingOptions? options = null,
        ILogger<StreamingGuardrailPipeline>? logger = null,
        IGuardrailLedger? ledger = null)
    {
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _options = options ?? new ProgressiveStreamingOptions();
        _logger = logger ?? NullLogger<StreamingGuardrailPipeline>.Instance;
        _ledger = ledger;
    }

    /// <summary>
    /// Processes a stream of text chunks, yielding them immediately while running progressive
    /// guardrail evaluations. Emits guardrail events on violations.
    /// </summary>
    /// <param name="textChunks">The incoming stream of text chunks from the LLM.</param>
    /// <param name="baseContext">Base context for guardrail evaluation (phase should be Output).</param>
    /// <param name="violationHandler">Handler to produce replacement text on violations.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A stream of outputs: text chunks, guardrail events, and a completion signal.</returns>
    public async IAsyncEnumerable<StreamingPipelineOutput> ProcessStreamAsync(
        IAsyncEnumerable<string> textChunks,
        GuardrailContext baseContext,
        IViolationHandler? violationHandler = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        using var streamingActivity = AgentGuardTelemetry.ActivitySource.StartActivity(
            AgentGuardTelemetry.Spans.StreamingPipeline);

        streamingActivity?.SetTag(AgentGuardTelemetry.Tags.PolicyName, _policy.Name);

        // an exception from anywhere in the stream - the incoming chunks, a rule, the violation
        // handler - marks the span as failed; blocks and rewrites are outcomes and only tag it
        var outputs = ProcessStreamCoreAsync(textChunks, baseContext, violationHandler, streamingActivity, cancellationToken)
            .GetAsyncEnumerator(cancellationToken);
        try
        {
            while (await MoveNextRecordingFailureAsync(outputs, streamingActivity, cancellationToken))
                yield return outputs.Current;
        }
        finally
        {
            await outputs.DisposeAsync();
        }
    }

    private static async ValueTask<bool> MoveNextRecordingFailureAsync(
        IAsyncEnumerator<StreamingPipelineOutput> outputs, Activity? streamingActivity, CancellationToken cancellationToken)
    {
        try
        {
            return await outputs.MoveNextAsync();
        }
        catch (Exception ex)
        {
            AgentGuardTelemetry.RecordException(streamingActivity, ex, cancellationToken);
            throw;
        }
    }

    private async IAsyncEnumerable<StreamingPipelineOutput> ProcessStreamCoreAsync(
        IAsyncEnumerable<string> textChunks,
        GuardrailContext baseContext,
        IViolationHandler? violationHandler,
        Activity? streamingActivity,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var handler = violationHandler ?? _policy.ViolationHandler;
        var accumulatedText = new StringBuilder();
        var charsSinceLastCheck = 0;
        var lastCheckTime = DateTime.UtcNow;
        var adaptiveRuleLastCheckChars = new Dictionary<string, int>();
        var firstCheckDone = false;
        var totalYieldedChars = 0;
        var modifiedMidStream = false;

        // the most recent set of rule results, recorded on the end-of-stream pass entry
        IReadOnlyList<GuardrailResult> lastEvaluatedResults = [];

        // a stream that ends without a verdict - the consumer left, the model failed, a rule threw -
        // has still shown text that no end-of-stream check covered, and the ledger has to say so
        using var record = new UndecidedStreamRecord(
            () => EmitDecision(baseContext, accumulatedText.ToString(), lastEvaluatedResults,
                AgentGuardTelemetry.Outcomes.Aborted, blockingResult: null, wasModified: modifiedMidStream));

        // classify rules into progressive and final-only. finalOnlyRules is not run here by
        // design - the end-of-stream pass below re-derives the full output rule set - but the
        // count is worth reporting so the chosen strategy is visible in traces.
        var (progressiveRules, finalOnlyRules, adaptiveRules) = ClassifyOutputRules();

        LogProgressiveStart(_logger, progressiveRules.Count, finalOnlyRules.Count, adaptiveRules.Count);
        streamingActivity?.SetTag("agentguard.streaming.progressive_rules", progressiveRules.Count);
        streamingActivity?.SetTag("agentguard.streaming.final_only_rules", finalOnlyRules.Count);
        streamingActivity?.SetTag("agentguard.streaming.adaptive_rules", adaptiveRules.Count);

        await foreach (var chunk in textChunks.WithCancellation(cancellationToken))
        {
            if (string.IsNullOrEmpty(chunk))
                continue;

            accumulatedText.Append(chunk);
            charsSinceLastCheck += chunk.Length;
            totalYieldedChars += chunk.Length;

            // yield the chunk immediately
            yield return StreamingPipelineOutput.Chunk(chunk);

            // check if progressive evaluation is due
            if (ShouldEvaluate(accumulatedText.Length, charsSinceLastCheck, lastCheckTime, firstCheckDone))
            {
                var currentText = accumulatedText.ToString();

                // build the set of rules to evaluate this cycle
                var rulesToRun = GetRulesForThisCycle(
                    progressiveRules, adaptiveRules, adaptiveRuleLastCheckChars, accumulatedText.Length);

                if (rulesToRun.Count > 0)
                {
                    var result = await EvaluateRules(rulesToRun, currentText, baseContext, cancellationToken);
                    lastEvaluatedResults = result.AllResults;

                    if (result.IsBlocked)
                    {
                        LogProgressiveViolation(_logger, result.BlockingResult!.RuleName, totalYieldedChars);

                        AgentGuardTelemetry.StreamingRetractions.Add(1,
                            new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));

                        var replacementText = await handler.HandleViolationAsync(
                            result.BlockingResult!, baseContext, cancellationToken);

                        streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Blocked);
                        AgentGuardTelemetry.RecordBlock(streamingActivity, result.BlockingResult!);

                        yield return StreamingPipelineOutput.Event(
                            StreamingGuardrailEvent.Retract(result.BlockingResult!, totalYieldedChars));
                        yield return StreamingPipelineOutput.Event(
                            StreamingGuardrailEvent.Replace(replacementText, result.BlockingResult!, totalYieldedChars));
                        record.Decided = true;
                        EmitDecision(baseContext, replacementText, result.AllResults,
                            AgentGuardTelemetry.Outcomes.Blocked, result.BlockingResult!, wasModified: false);
                        yield return StreamingPipelineOutput.Complete(
                            StreamingFinalResult.Blocked(replacementText, result.BlockingResult!));
                        yield break;
                    }

                    // handle modifications mid-stream: retract what was shown, hand the consumer
                    // the rewritten text, and carry on streaming. Ending the stream here would
                    // throw away the rest of the model's response - with a redaction rule in the
                    // policy (PiiRule is Phase.Both and part of UseDefaults) the first check that
                    // redacted anything would truncate the answer.
                    if (result.WasModified)
                    {
                        var modifyingResult = result.AllResults.FirstOrDefault(r => r.IsModified)
                            ?? GuardrailResult.Passed();

                        LogProgressiveModification(_logger, totalYieldedChars);

                        AgentGuardTelemetry.StreamingRetractions.Add(1,
                            new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));
                        AgentGuardTelemetry.Modifications.Add(1,
                            new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));

                        streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Modified);

                        yield return StreamingPipelineOutput.Event(
                            StreamingGuardrailEvent.Retract(modifyingResult, totalYieldedChars));
                        yield return StreamingPipelineOutput.Event(
                            StreamingGuardrailEvent.Replace(result.FinalText, modifyingResult, totalYieldedChars));

                        // the consumer's view is now exactly the rewritten text, so the buffer and
                        // the yielded-char count have to follow it; later chunks append to that.
                        accumulatedText.Clear().Append(result.FinalText);
                        totalYieldedChars = result.FinalText.Length;
                        modifiedMidStream = true;
                    }
                }

                charsSinceLastCheck = 0;
                lastCheckTime = DateTime.UtcNow;
                firstCheckDone = true;
            }
        }

        // final check: run ALL output rules (including FinalOnly) on the complete text
        if (_options.RunFinalCheck && accumulatedText.Length > 0)
        {
            var fullText = accumulatedText.ToString();
            var allOutputRules = _policy.Rules
                .Where(r => r.Phase.HasFlag(GuardrailPhase.Output))
                .OrderBy(r => r.Order)
                .ToList();

            var finalResult = await EvaluateRules(allOutputRules, fullText, baseContext, cancellationToken);
            lastEvaluatedResults = finalResult.AllResults;

            if (finalResult.IsBlocked)
            {
                LogFinalViolation(_logger, finalResult.BlockingResult!.RuleName);

                AgentGuardTelemetry.StreamingRetractions.Add(1,
                    new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));

                var replacementText = await handler.HandleViolationAsync(
                    finalResult.BlockingResult!, baseContext, cancellationToken);

                streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Blocked);
                AgentGuardTelemetry.RecordBlock(streamingActivity, finalResult.BlockingResult!);

                yield return StreamingPipelineOutput.Event(
                    StreamingGuardrailEvent.Retract(finalResult.BlockingResult!, totalYieldedChars));
                yield return StreamingPipelineOutput.Event(
                    StreamingGuardrailEvent.Replace(replacementText, finalResult.BlockingResult!, totalYieldedChars));
                record.Decided = true;
                EmitDecision(baseContext, replacementText, finalResult.AllResults,
                    AgentGuardTelemetry.Outcomes.Blocked, finalResult.BlockingResult!, wasModified: false);
                yield return StreamingPipelineOutput.Complete(
                    StreamingFinalResult.Blocked(replacementText, finalResult.BlockingResult!));
                yield break;
            }

            if (finalResult.WasModified)
            {
                LogFinalModification(_logger);

                AgentGuardTelemetry.StreamingRetractions.Add(1,
                    new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));
                AgentGuardTelemetry.Modifications.Add(1,
                    new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.PolicyName, _policy.Name));

                streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Modified);

                yield return StreamingPipelineOutput.Event(
                    StreamingGuardrailEvent.Retract(
                        finalResult.AllResults.FirstOrDefault(r => r.IsModified) ?? GuardrailResult.Passed(),
                        totalYieldedChars));
                yield return StreamingPipelineOutput.Event(
                    StreamingGuardrailEvent.Replace(
                        finalResult.FinalText,
                        finalResult.AllResults.FirstOrDefault(r => r.IsModified) ?? GuardrailResult.Passed(),
                        totalYieldedChars));
                record.Decided = true;
                EmitDecision(baseContext, finalResult.FinalText, finalResult.AllResults,
                    AgentGuardTelemetry.Outcomes.Modified, blockingResult: null, wasModified: true);
                yield return StreamingPipelineOutput.Complete(
                    StreamingFinalResult.Modified(finalResult.FinalText));
                yield break;
            }
        }

        // a stream rewritten mid-stream already handed the consumer the replacement text via the
        // retract/replace events, so no further events are needed - but the terminal result has to
        // say Modified, or the caller concludes nothing was changed.
        if (modifiedMidStream)
        {
            var finalText = accumulatedText.ToString();
            streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Modified);
            record.Decided = true;
            EmitDecision(baseContext, finalText, lastEvaluatedResults,
                AgentGuardTelemetry.Outcomes.Modified, blockingResult: null, wasModified: true);
            yield return StreamingPipelineOutput.Complete(StreamingFinalResult.Modified(finalText));
            yield break;
        }

        streamingActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, AgentGuardTelemetry.Outcomes.Passed);
        record.Decided = true;
        EmitDecision(baseContext, accumulatedText.ToString(), lastEvaluatedResults,
            AgentGuardTelemetry.Outcomes.Passed, blockingResult: null, wasModified: false);
        yield return StreamingPipelineOutput.Complete(StreamingFinalResult.Pass());
    }

    // runs its action when the stream is left before a decision was recorded for it
    private sealed class UndecidedStreamRecord(Action onUndecided) : IDisposable
    {
        public bool Decided { get; set; }

        public void Dispose()
        {
            if (!Decided)
                onUndecided();
        }
    }

    private bool ShouldEvaluate(int totalChars, int charsSinceLastCheck, DateTime lastCheckTime, bool firstCheckDone)
    {
        // haven't accumulated enough for the first check
        if (!firstCheckDone && totalChars < _options.MinCharsBeforeFirstCheck)
            return false;

        // every check reads the whole text so far, so checks a fixed distance apart cost the square of
        // the response's length - and one call to every remote rule each. Past the first few checks
        // the distance grows with the text, which keeps the total work in proportion to its length.
        var grown = (int)Math.Min(int.MaxValue, totalChars * _options.IntervalGrowth);
        var interval = Math.Max(_options.EvaluationIntervalChars, grown);

        // character interval
        if (charsSinceLastCheck >= interval)
            return true;

        // time interval; never sooner than the growing distance allows, or a slow stream would bring
        // the cost back
        if (_options.EvaluationIntervalTime.HasValue &&
            DateTime.UtcNow - lastCheckTime >= _options.EvaluationIntervalTime.Value &&
            charsSinceLastCheck >= grown)
            return true;

        return false;
    }

    private (List<IGuardrailRule> progressive, List<IGuardrailRule> finalOnly, List<IGuardrailRule> adaptive) ClassifyOutputRules()
    {
        var progressive = new List<IGuardrailRule>();
        var finalOnly = new List<IGuardrailRule>();
        var adaptive = new List<IGuardrailRule>();

        foreach (var rule in _policy.Rules.Where(r => r.Phase.HasFlag(GuardrailPhase.Output)).OrderBy(r => r.Order))
        {
            var mode = GetStreamingMode(rule);
            switch (mode)
            {
                case StreamingEvaluationMode.EveryCheck:
                    progressive.Add(rule);
                    break;
                case StreamingEvaluationMode.FinalOnly:
                    finalOnly.Add(rule);
                    break;
                case StreamingEvaluationMode.Adaptive:
                    adaptive.Add(rule);
                    break;
            }
        }

        return (progressive, finalOnly, adaptive);
    }

    private static StreamingEvaluationMode GetStreamingMode(IGuardrailRule rule)
    {
        // unwrap .When()/.Unless() gates so a gated rule keeps its streaming mode
        var inner = rule.Unwrap();

        // if the rule explicitly declares its streaming mode, use it
        if (inner is IStreamingGuardrailRule streamingRule)
            return streamingRule.StreamingMode;

        // default heuristic: LLM rules are FinalOnly, all others are EveryCheck
        if (inner is LlmGuardrailRule)
            return StreamingEvaluationMode.FinalOnly;

        return StreamingEvaluationMode.EveryCheck;
    }

    private List<IGuardrailRule> GetRulesForThisCycle(
        List<IGuardrailRule> progressiveRules,
        List<IGuardrailRule> adaptiveRules,
        Dictionary<string, int> adaptiveLastCheck,
        int currentTotalChars)
    {
        var rules = new List<IGuardrailRule>(progressiveRules);

        foreach (var rule in adaptiveRules)
        {
            if (!adaptiveLastCheck.TryGetValue(rule.Name, out var lastCheck))
                lastCheck = 0;

            // check MinTokensBeforeFirstCheck
            if (rule.Unwrap() is IStreamingGuardrailRule streamingRule &&
                currentTotalChars < streamingRule.MinTokensBeforeFirstCheck * 4) // rough char-to-token heuristic
                continue;

            if (currentTotalChars - lastCheck >= _options.AdaptiveRuleMinCharInterval)
            {
                rules.Add(rule);
                adaptiveLastCheck[rule.Name] = currentTotalChars;
            }
        }

        return rules.OrderBy(r => r.Order).ToList();
    }

    private async ValueTask<GuardrailPipelineResult> EvaluateRules(
        List<IGuardrailRule> rules,
        string text,
        GuardrailContext baseContext,
        CancellationToken cancellationToken)
    {
        var results = new List<GuardrailResult>();
        var currentText = text;

        foreach (var rule in rules)
        {
            cancellationToken.ThrowIfCancellationRequested();

            LogRunningRule(_logger, rule.Name, "progressive");

            var context = baseContext with { Text = currentText };

            using var ruleActivity = AgentGuardTelemetry.ActivitySource.StartActivity(
                $"{AgentGuardTelemetry.Spans.RuleEvaluate} {rule.Name}");

            ruleActivity?.SetTag(AgentGuardTelemetry.Tags.RuleName, rule.Name);
            ruleActivity?.SetTag(AgentGuardTelemetry.Tags.Phase, "output");
            ruleActivity?.SetTag(AgentGuardTelemetry.Tags.RuleOrder, rule.Order);
            ruleActivity?.SetTag(AgentGuardTelemetry.Tags.StreamingStrategy, "progressive");

            var stopwatch = ValueStopwatch.StartNew();
            GuardrailResult result;
            try
            {
                result = await rule.EvaluateAsync(context, cancellationToken);
            }
            catch (Exception ex)
            {
                AgentGuardTelemetry.RecordException(ruleActivity, ex, cancellationToken);
                throw;
            }

            var elapsed = stopwatch.GetElapsedMilliseconds();

            var outcome = AgentGuardTelemetry.OutcomeOf(result);
            ruleActivity?.SetTag(AgentGuardTelemetry.Tags.Outcome, outcome);

            AgentGuardTelemetry.RuleEvaluations.Add(1,
                new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.RuleName, rule.Name),
                new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.Phase, "output"),
                new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.Outcome, outcome));

            AgentGuardTelemetry.RuleDuration.Record(elapsed,
                new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.RuleName, rule.Name),
                new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.Phase, "output"));

            var taggedResult = result with { RuleName = rule.Name };
            results.Add(taggedResult);

            // an error under FailOpen is logged at Debug; one that blocks (FailClosed) or asked to be
            // surfaced (Warn) is logged at Warning, as is any other result that passed with a warning
            if (result.IsError)
            {
                AgentGuardTelemetry.RecordRuleError(ruleActivity, result);

                var errorDetail = AgentGuardTelemetry.ErrorDetail(result);
                if (result.IsBlocked || result.IsWarning)
                    LogRuleError(_logger, rule.Name, errorDetail, result.IsBlocked);
                else
                    LogRuleErrorFailedOpen(_logger, rule.Name, errorDetail);
            }
            else if (result.IsWarning && !result.IsBlocked)
            {
                LogRuleWarning(_logger, rule.Name, result.Reason);
            }

            if (result.IsBlocked)
            {
                AgentGuardTelemetry.RecordBlock(ruleActivity, result);

                AgentGuardTelemetry.RuleBlocks.Add(1,
                    new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.RuleName, rule.Name),
                    new KeyValuePair<string, object?>(AgentGuardTelemetry.Tags.Severity, AgentGuardTelemetry.SeverityTag(result.Severity)));

                return new GuardrailPipelineResult
                {
                    IsBlocked = true,
                    BlockingResult = taggedResult,
                    AllResults = results,
                    FinalText = currentText
                };
            }

            if (result.IsModified && result.ModifiedText is not null)
            {
                currentText = result.ModifiedText;
            }

            if (!result.IsBlocked && !result.IsModified && !result.IsError && !result.IsWarning)
            {
                LogRulePassed(_logger, rule.Name);
            }
        }

        return new GuardrailPipelineResult
        {
            IsBlocked = false,
            AllResults = results,
            FinalText = currentText,
            WasModified = currentText != text
        };
    }

    private void EmitDecision(
        GuardrailContext baseContext,
        string outputText,
        IReadOnlyList<GuardrailResult> results,
        string outcome,
        GuardrailResult? blockingResult,
        bool wasModified)
    {
        if (_ledger is null)
            return;

        // the ledger is an audit side-channel: recording must never break streaming
        try
        {
            var decision = GuardrailDecisionFactory.Create(
                _policy.Name, baseContext, outputText, results, outcome, blockingResult, wasModified);
            _ledger.Append(decision);
        }
        catch (Exception ex)
        {
            LogLedgerError(_logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Progressive streaming started: {ProgressiveCount} progressive rules, {FinalOnlyCount} final-only rules, {AdaptiveCount} adaptive rules")]
    private static partial void LogProgressiveStart(ILogger logger, int progressiveCount, int finalOnlyCount, int adaptiveCount);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Progressive guardrail violation by '{RuleName}' after {YieldedChars} chars yielded - retracting")]
    private static partial void LogProgressiveViolation(ILogger logger, string ruleName, int yieldedChars);

    [LoggerMessage(Level = LogLevel.Information, Message = "Progressive guardrail modification after {YieldedChars} chars yielded - retracting and replacing")]
    private static partial void LogProgressiveModification(ILogger logger, int yieldedChars);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Final guardrail check violation by '{RuleName}' - retracting all yielded content")]
    private static partial void LogFinalViolation(ILogger logger, string ruleName);

    [LoggerMessage(Level = LogLevel.Information, Message = "Final guardrail check modified content - retracting and replacing")]
    private static partial void LogFinalModification(ILogger logger);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Running streaming guardrail rule '{RuleName}' ({Mode})")]
    private static partial void LogRunningRule(ILogger logger, string ruleName, string mode);

    [LoggerMessage(Level = LogLevel.Trace, Message = "Streaming guardrail rule '{RuleName}' PASSED")]
    private static partial void LogRulePassed(ILogger logger, string ruleName);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Streaming guardrail rule '{RuleName}' encountered an error: {ErrorDetail} (blocked={IsBlocked})")]
    private static partial void LogRuleError(ILogger logger, string ruleName, string? errorDetail, bool isBlocked);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Streaming guardrail rule '{RuleName}' encountered an error and failed open: {ErrorDetail}")]
    private static partial void LogRuleErrorFailedOpen(ILogger logger, string ruleName, string? errorDetail);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Streaming guardrail rule '{RuleName}' passed with a warning: {Reason}")]
    private static partial void LogRuleWarning(ILogger logger, string ruleName, string? reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to record streaming guardrail decision to the ledger; continuing (audit side-channel)")]
    private static partial void LogLedgerError(ILogger logger, Exception exception);
}
