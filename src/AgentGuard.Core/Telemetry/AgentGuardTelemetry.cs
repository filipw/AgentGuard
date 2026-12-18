using System.Diagnostics;
using System.Diagnostics.Metrics;
using AgentGuard.Core.Abstractions;

namespace AgentGuard.Core.Telemetry;

/// <summary>
/// Central telemetry definitions for AgentGuard. All spans originate from
/// <see cref="ActivitySource"/> and all metrics from <see cref="Meter"/>.
/// Consumers opt in via <c>.AddSource("AgentGuard")</c> and <c>.AddMeter("AgentGuard")</c>.
/// </summary>
public static class AgentGuardTelemetry
{
    /// <summary>
    /// The name used for both the <see cref="ActivitySource"/> and <see cref="Meter"/>.
    /// </summary>
    public const string SourceName = "AgentGuard";

    /// <summary>
    /// The <see cref="System.Diagnostics.ActivitySource"/> used by all AgentGuard instrumentation.
    /// </summary>
    public static ActivitySource ActivitySource { get; } = new(SourceName);

    /// <summary>
    /// The <see cref="System.Diagnostics.Metrics.Meter"/> used by all AgentGuard metrics.
    /// </summary>
    public static Meter Meter { get; } = new(SourceName);

    /// <summary>
    /// When true, input/output text is captured as span events. Default is false.
    /// Can also be enabled via the <c>AGENTGUARD_CAPTURE_CONTENT</c> environment variable.
    /// </summary>
    public static bool EnableSensitiveData
    {
        get => _enableSensitiveData ?? IsSensitiveDataEnabledViaEnvironment();
        set => _enableSensitiveData = value;
    }

    private static bool? _enableSensitiveData;

    private static bool IsSensitiveDataEnabledViaEnvironment() =>
        string.Equals(
            Environment.GetEnvironmentVariable("AGENTGUARD_CAPTURE_CONTENT"),
            "true",
            StringComparison.OrdinalIgnoreCase);

    /// <summary>The <see cref="Outcomes"/> value for a single rule result.</summary>
    internal static string OutcomeOf(GuardrailResult result) =>
        result.IsBlocked ? Outcomes.Blocked
        : result.IsModified ? Outcomes.Modified
        : result.IsError ? Outcomes.Error
        : Outcomes.Passed;

    /// <summary>The <c>errorDetail</c> an error result carries in its metadata, if any.</summary>
    internal static string? ErrorDetail(GuardrailResult result) =>
        result.Metadata?.TryGetValue("errorDetail", out var detail) == true ? detail?.ToString() : null;

    /// <summary>The value of the <see cref="Tags.Severity"/> tag.</summary>
    internal static string SeverityTag(GuardrailSeverity severity) => severity.ToString().ToLowerInvariant();

    /// <summary>
    /// Records a block on a span through its reason and severity tags. A block is an expected outcome
    /// of a policy rather than a failure, so the span status is left unset.
    /// </summary>
    internal static void RecordBlock(Activity? activity, GuardrailResult blockingResult)
    {
        activity?.SetTag(Tags.BlockedReason, blockingResult.Reason);
        activity?.SetTag(Tags.Severity, SeverityTag(blockingResult.Severity));
    }

    /// <summary>Marks a rule span as failed because the rule could not reach a verdict.</summary>
    internal static void RecordRuleError(Activity? activity, GuardrailResult result)
    {
        var detail = ErrorDetail(result);
        activity?.SetTag(Tags.ErrorType, detail ?? "unknown");
        activity?.SetStatus(ActivityStatusCode.Error, detail);
    }

    /// <summary>
    /// Marks a span as failed because <paramref name="exception"/> escaped it. Cancellation requested
    /// through <paramref name="cancellationToken"/> is the caller's decision, not a failure, and is not recorded.
    /// </summary>
    internal static void RecordException(Activity? activity, Exception exception, CancellationToken cancellationToken)
    {
        if (activity is null || (exception is OperationCanceledException && cancellationToken.IsCancellationRequested))
            return;

        activity.SetTag(Tags.ErrorType, exception.GetType().FullName);
        activity.SetStatus(ActivityStatusCode.Error, exception.Message);
    }

    // metric instruments

    internal static readonly Counter<long> PipelineEvaluations =
        Meter.CreateCounter<long>(
            "agentguard.pipeline.evaluations",
            description: "Total guardrail pipeline evaluations");

    internal static readonly Counter<long> RuleEvaluations =
        Meter.CreateCounter<long>(
            "agentguard.rule.evaluations",
            description: "Total individual rule evaluations");

    internal static readonly Counter<long> RuleBlocks =
        Meter.CreateCounter<long>(
            "agentguard.rule.blocks",
            description: "Total rule evaluations that resulted in a block");

    internal static readonly Histogram<double> PipelineDuration =
        Meter.CreateHistogram<double>(
            "agentguard.pipeline.duration",
            unit: "ms",
            description: "Guardrail pipeline execution duration in milliseconds");

    internal static readonly Histogram<double> RuleDuration =
        Meter.CreateHistogram<double>(
            "agentguard.rule.duration",
            unit: "ms",
            description: "Individual rule evaluation duration in milliseconds");

    internal static readonly Counter<long> ReaskAttempts =
        Meter.CreateCounter<long>(
            "agentguard.pipeline.reask.attempts",
            description: "Total re-ask attempts");

    internal static readonly Counter<long> Modifications =
        Meter.CreateCounter<long>(
            "agentguard.pipeline.modifications",
            description: "Total text modifications");

    internal static readonly Counter<long> StreamingRetractions =
        Meter.CreateCounter<long>(
            "agentguard.streaming.retractions",
            description: "Total streaming retractions");

    /// <summary>
    /// Well-known tag keys for AgentGuard telemetry.
    /// </summary>
    public static class Tags
    {
        /// <summary>The policy that produced the decision.</summary>
        public const string PolicyName = "agentguard.policy.name";
        /// <summary>The rule being evaluated.</summary>
        public const string RuleName = "agentguard.rule.name";
        /// <summary>The guardrail phase: input or output.</summary>
        public const string Phase = "agentguard.phase";
        /// <summary>passed / blocked / modified / error.</summary>
        public const string Outcome = "agentguard.outcome";
        /// <summary>Severity of a blocked result.</summary>
        public const string Severity = "agentguard.severity";
        /// <summary>The agent the evaluation belongs to.</summary>
        public const string AgentName = "agentguard.agent.name";
        /// <summary>Why a rule blocked.</summary>
        public const string BlockedReason = "agentguard.blocked.reason";
        /// <summary>The execution order of the rule.</summary>
        public const string RuleOrder = "agentguard.rule.order";
        /// <summary>The workflow executor being guarded.</summary>
        public const string ExecutorId = "agentguard.executor.id";
        /// <summary>The Agent-Hooks interception point being evaluated, for example <c>pre_tool_call</c>.</summary>
        public const string InterceptionPoint = "agentguard.hooks.point";
        /// <summary>CLR type name of the workflow message.</summary>
        public const string MessageType = "agentguard.message.type";
        /// <summary>buffered or progressive.</summary>
        public const string StreamingStrategy = "agentguard.streaming.strategy";
        /// <summary>Number of tool calls extracted from a response.</summary>
        public const string ToolCallCount = "agentguard.tool_call.count";
        /// <summary>Configured maximum re-ask attempts.</summary>
        public const string ReaskMaxAttempts = "agentguard.reask.max_attempts";
        /// <summary>Re-ask attempts actually made.</summary>
        public const string ReaskAttemptsUsed = "agentguard.reask.attempts_used";
        /// <summary>Error detail for a rule that could not reach a verdict.</summary>
        public const string ErrorType = "error.type";
    }

    /// <summary>
    /// Well-known span names for AgentGuard telemetry.
    /// </summary>
    public static class Spans
    {
        /// <summary>A full pipeline evaluation.</summary>
        public const string PipelineRun = "agentguard.pipeline.run";
        /// <summary>A single rule evaluation; the rule name is appended.</summary>
        public const string RuleEvaluate = "agentguard.rule.evaluate";
        /// <summary>The re-ask loop.</summary>
        public const string PipelineReask = "agentguard.pipeline.reask";
        /// <summary>A progressive streaming evaluation.</summary>
        public const string StreamingPipeline = "agentguard.streaming.pipeline";
        /// <summary>MAF input guardrails.</summary>
        public const string MiddlewareInput = "agentguard.middleware.input";
        /// <summary>MAF output guardrails.</summary>
        public const string MiddlewareOutput = "agentguard.middleware.output";
        /// <summary>MAF streaming guardrails.</summary>
        public const string MiddlewareStreaming = "agentguard.middleware.streaming";
        /// <summary>Workflow executor guardrails.</summary>
        public const string ExecutorGuard = "agentguard.executor.guard";
        /// <summary>
        /// Prefix of the Agent-Hooks interception spans; each span is named after its interception point,
        /// for example <c>agentguard.hooks.input</c>.
        /// </summary>
        public const string Hooks = "agentguard.hooks";
    }

    /// <summary>
    /// Well-known outcome values.
    /// </summary>
    public static class Outcomes
    {
        /// <summary>Checked and acceptable.</summary>
        public const string Passed = "passed";
        /// <summary>Rejected.</summary>
        public const string Blocked = "blocked";
        /// <summary>Rewritten.</summary>
        public const string Modified = "modified";
        /// <summary>Could not be checked.</summary>
        public const string Error = "error";

        /// <summary>
        /// A streamed response ended before the policy reached a verdict on it: the consumer stopped
        /// reading, the model's stream failed, or a rule threw. What was streamed until then was
        /// shown without the end-of-stream check.
        /// </summary>
        public const string Aborted = "aborted";
    }
}
