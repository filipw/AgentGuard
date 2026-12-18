using AgentGuard.Core.Abstractions;

namespace AgentGuard.Core.Streaming;

/// <summary>
/// Configuration for progressive streaming guardrail evaluation.
/// Controls how frequently rules are evaluated as text accumulates during streaming.
/// Set it with an object initializer or through the
/// <c>UseProgressiveStreaming(o =&gt; ...)</c> callback on the policy builder.
/// </summary>
public sealed class ProgressiveStreamingOptions
{
    /// <summary>
    /// Approximate number of characters between progressive evaluation checks.
    /// Uses a character-count heuristic (not exact tokenization) for efficiency.
    /// Default: 200 characters (~50 tokens).
    /// </summary>
    public int EvaluationIntervalChars { get; set; } = 200;

    /// <summary>
    /// How the distance between checks grows with the response: a check runs only once the text has
    /// grown by at least this fraction of its length (and by <see cref="EvaluationIntervalChars"/>).
    /// Default: 0.0625 (one sixteenth), which leaves the first 3,200 characters on the fixed interval.
    /// </summary>
    /// <remarks>
    /// Each check evaluates the whole text streamed so far, so with a fixed interval the work - and
    /// the number of calls to a remote rule - grows with the square of the response's length. With the
    /// default a 400,000-character response gets about 90 checks instead of 2,000. The price is that a
    /// violation late in a long response is retracted after up to this fraction of the text has been
    /// shown; the end-of-stream check still covers all of it. Set 0 for a fixed interval.
    /// </remarks>
    public double IntervalGrowth
    {
        get => _intervalGrowth;
        set
        {
            if (double.IsNaN(value) || value is < 0 or > 1)
                throw new ArgumentOutOfRangeException(nameof(value), value, "The growth must be between 0 and 1.");

            _intervalGrowth = value;
        }
    }

    private double _intervalGrowth = 0.0625;

    /// <summary>
    /// Optional time-based evaluation interval. If set, progressive evaluation also triggers
    /// when this duration has elapsed since the last check, regardless of character count.
    /// </summary>
    public TimeSpan? EvaluationIntervalTime { get; set; }

    /// <summary>
    /// Minimum number of characters accumulated before the first progressive evaluation.
    /// Prevents false positives from evaluating very short partial text.
    /// Default: 80 characters (~20 tokens).
    /// </summary>
    public int MinCharsBeforeFirstCheck { get; set; } = 80;

    /// <summary>
    /// Minimum character interval between evaluations for rules using
    /// <see cref="StreamingEvaluationMode.Adaptive"/> mode.
    /// Default: 800 characters (~200 tokens).
    /// </summary>
    public int AdaptiveRuleMinCharInterval { get; set; } = 800;

    /// <summary>
    /// Whether to run all output rules (including <see cref="StreamingEvaluationMode.FinalOnly"/>)
    /// on the complete accumulated text after the stream ends.
    /// Default: true.
    /// </summary>
    public bool RunFinalCheck { get; set; } = true;
}
