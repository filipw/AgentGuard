using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.ToolCall;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>Runs the tool call rule on one argument value and hands back what it found.</summary>
internal static class ToolCallTestHarness
{
    private static readonly ToolCallGuardrailRule DefaultRule = new();

    private static readonly ToolCallGuardrailRule AllCategoriesRule =
        new(new ToolCallGuardrailOptions { Categories = ToolCallInjectionCategory.All });

    /// <summary>Evaluates <paramref name="value"/> as the only argument of one call, with the default options.</summary>
    internal static Task<(GuardrailResult Result, ToolCallViolation? Violation)> EvaluateAsync(string value) =>
        EvaluateAsync(DefaultRule, value);

    /// <summary>Evaluates <paramref name="value"/> with every category on, template injection and XSS included.</summary>
    internal static Task<(GuardrailResult Result, ToolCallViolation? Violation)> EvaluateAllCategoriesAsync(string value) =>
        EvaluateAsync(AllCategoriesRule, value);

    internal static async Task<(GuardrailResult Result, ToolCallViolation? Violation)> EvaluateAsync(
        ToolCallGuardrailRule rule, string value)
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = new List<AgentToolCall>
        {
            new() { ToolName = "tool", Arguments = new Dictionary<string, string> { ["value"] = value } }
        };

        var result = await rule.EvaluateAsync(context);
        var violation = context.Properties.TryGetValue(ToolCallGuardrailRule.ViolationsKey, out var found)
            ? ((List<ToolCallViolation>)found).Single()
            : null;
        return (result, violation);
    }
}
