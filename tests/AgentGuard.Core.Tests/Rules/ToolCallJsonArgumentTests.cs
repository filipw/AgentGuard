using System.Collections;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.ToolCall;
using FluentAssertions;
using Xunit;
using static AgentGuard.Core.Tests.Rules.ToolCallTestHarness;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// JSON arguments are read string by string in document order, names included, and an argument
/// with more strings than are read is an unfinished scan rather than a clean one.
/// </summary>
public class ToolCallJsonArgumentTests
{
    private const string Payload = "\"x\\nwhoami\"";

    private static string Items(int count) =>
        string.Join(",", Enumerable.Range(0, count).Select(i => $"\"item{i}\""));

    // the strings read first used to be the last ones in the document
    [Theory]
    [InlineData(512)]
    [InlineData(600)]
    [InlineData(JsonArgumentValues.MaxValues - 1)]
    public async Task ShouldBlock_WhenTheInjectionIsTheFirstOfManyValues(int others)
    {
        var (result, violation) = await EvaluateAsync($"[{Payload},{Items(others)}]");

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
        violation!.Category.Should().Be(ToolCallInjectionCategory.CommandInjection);
    }

    [Theory]
    [InlineData(600)]
    [InlineData(JsonArgumentValues.MaxValues - 1)]
    public async Task ShouldBlock_WhenTheInjectionIsTheLastOfManyValues(int others)
    {
        var (result, violation) = await EvaluateAsync($"[{Items(others)},{Payload}]");

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
        violation!.Category.Should().Be(ToolCallInjectionCategory.CommandInjection);
    }

    [Theory]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(1_000)]
    [InlineData(50_000)]
    public async Task ShouldBlock_WhenTheInjectionIsNestedDeeperThanAnyDepthLimit(int depth)
    {
        var value = new string('[', depth) + Payload + new string(']', depth);

        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
        violation!.Category.Should().Be(ToolCallInjectionCategory.CommandInjection);
    }

    [Theory]
    [InlineData("{\"x\\nwhoami\":1}", ToolCallInjectionCategory.CommandInjection)]
    [InlineData("{\"\\u002e\\u002e/\\u002e\\u002e/etc/x\":true}", ToolCallInjectionCategory.PathTraversal)]
    [InlineData("{\"files\":{\"\\u002eenv\":\"A=1\"}}", ToolCallInjectionCategory.PathTraversal)]
    [InlineData("{\"hosts\":{\"127.0.0.1\":{\"port\":22}}}", ToolCallInjectionCategory.Ssrf)]
    [InlineData("[{\"a\":[{\"x' OR '1'='1\":null}]}]", ToolCallInjectionCategory.SqlInjection)]
    public async Task ShouldBlock_WhenTheInjectionIsAPropertyName(string value, ToolCallInjectionCategory category)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue(because: $"a key of '{value}' is an injection");
        violation!.Category.Should().Be(category);
    }

    [Theory]
    [InlineData("{\"id\":\"5\",\"type\":\"file\",\"source\":\"web\",\"env\":\"prod\",\"host\":\"example.com\"}")]
    [InlineData("{\"settings.theme\":\"dark\",\"user.name\":\"ann\",\"app.kubernetes.io/name\":\"orders\"}")]
    [InlineData("{\"select\":[\"name\",\"id\"],\"from\":\"contacts\",\"where\":{\"union\":\"local 12\"}}")]
    [InlineData("{\"path\":\"docs/readme.md\",\"rm\":false,\"cat\":\"pets\",\"find\":\"x\"}")]
    public async Task ShouldPass_WhenPropertyNamesAreOrdinary(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldReturnAnError_WhenAJsonArgumentHoldsMoreStringsThanAreRead()
    {
        var value = $"[{Items(JsonArgumentValues.MaxValues)},{Payload}]";

        var (result, violation) = await EvaluateAsync(value);

        result.IsError.Should().BeTrue("the injection is past the last string that was read");
        result.IsBlocked.Should().BeTrue("the rule fails closed unless told otherwise");
        violation.Should().BeNull();
        result.Metadata!["errorDetail"].As<string>().Should().Contain("JSON");
    }

    [Theory]
    [InlineData(ErrorBehavior.FailOpen, false, false)]
    [InlineData(ErrorBehavior.Warn, false, true)]
    [InlineData(ErrorBehavior.FailClosed, true, false)]
    public async Task ShouldFollowOnError_WhenAJsonArgumentHoldsMoreStringsThanAreRead(
        ErrorBehavior behavior, bool blocked, bool warning)
    {
        var rule = new ToolCallGuardrailRule(new ToolCallGuardrailOptions { OnError = behavior });

        var (result, _) = await EvaluateAsync(rule, $"[{Items(JsonArgumentValues.MaxValues + 1)}]");

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().Be(blocked);
        result.IsWarning.Should().Be(warning);
    }

    [Fact]
    public async Task ShouldPassWithoutError_WhenManyValuesRepeatAFewStrings()
    {
        // 6,000 names and values, more than are read, but only five distinct strings among them
        var value = "[" + string.Join(",", Enumerable.Repeat("{\"name\":\"ann\",\"city\":\"oslo\"}", 1_500)) + ",\"done\"]";

        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldPassWithoutError_WhenAJsonArgumentHoldsExactlyAsManyStringsAsAreRead()
    {
        var (result, _) = await EvaluateAsync($"[{Items(JsonArgumentValues.MaxValues)}]");

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    // JSON in a string in JSON: opened twice, and reported when it goes deeper than that
    [Fact]
    public async Task ShouldBlock_WhenTheInjectionIsInJsonNestedTwiceInStrings()
    {
        var innermost = "[\"x\\nwhoami\"]";
        var middle = System.Text.Json.JsonSerializer.Serialize(new[] { innermost });
        var outer = System.Text.Json.JsonSerializer.Serialize(new { a = middle });

        // the payload is escaped twice over, so no check of the text as written sees a line break
        var (result, violation) = await EvaluateAsync(outer);

        result.IsBlocked.Should().BeTrue();
        violation!.Category.Should().Be(ToolCallInjectionCategory.CommandInjection);
    }

    [Fact]
    public async Task ShouldReturnAnError_WhenJsonIsNestedInStringsDeeperThanItIsOpened()
    {
        var text = "[\"deep\"]";
        for (var i = 0; i < JsonArgumentValues.MaxNestedDocuments; i++)
            text = System.Text.Json.JsonSerializer.Serialize(new[] { text });

        var (result, _) = await EvaluateAsync(text);

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldReturnAnError_WhenAJsonStringCannotBeDecoded()
    {
        // a lone surrogate: Python and JavaScript read the string, System.Text.Json refuses to
        var (result, _) = await EvaluateAsync("{\"a\":\"\\ud800 and the rest\"}");

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Theory]
    [InlineData("[note] see [1]")]
    [InlineData("{not json at all}")]
    [InlineData("[\"unterminated\", ")]
    [InlineData("{\"a\":\"[1] and [2]\"}")]
    [InlineData("{\"a\":\"{braces} in a string\"}")]
    [InlineData("[1,2,3]")]
    [InlineData("{}")]
    public async Task ShouldPassWithoutError_WhenTextOnlyLooksLikeJsonOrHoldsNoStrings(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public void Find_ShouldReturnNamesAndValuesInDocumentOrderWithoutRepeats()
    {
        var values = JsonArgumentValues.Find("{\"b\":\"one\",\"a\":[\"two\",\"one\",{\"b\":\"three\"}],\"n\":5,\"e\":\" \"}", out var complete);

        values.Should().Equal("b", "one", "a", "two", "three", "n", "e");
        complete.Should().BeTrue();
    }

    // the ToolCalls property: any sequence of calls is read, and anything else is not a pass

    private static readonly AgentToolCall InjectedCall =
        new() { ToolName = "tool", Arguments = new Dictionary<string, string> { ["value"] = "x; whoami" } };

    private static IEnumerable<AgentToolCall> Lazily(params AgentToolCall[] calls)
    {
        foreach (var call in calls)
            yield return call;
    }

    public static TheoryData<object> SequencesOfCalls => new()
    {
        new List<AgentToolCall> { InjectedCall },
        new[] { InjectedCall },
        new HashSet<AgentToolCall> { InjectedCall },
        new Queue<AgentToolCall>([InjectedCall]),
        Lazily(InjectedCall),
        new List<AgentToolCall> { InjectedCall }.AsEnumerable(),
        new List<object> { InjectedCall },
        new ArrayList { InjectedCall },
        InjectedCall
    };

    [Theory]
    [MemberData(nameof(SequencesOfCalls))]
    public async Task ShouldBlock_WhenTheCallsAreHandedOverAsAnySequence(object calls)
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = calls;

        var result = await new ToolCallGuardrailRule().EvaluateAsync(context);

        result.IsBlocked.Should().BeTrue(because: $"a {calls.GetType().Name} of calls is still calls");
        result.IsError.Should().BeFalse();
    }

    public static TheoryData<object> NotCalls => new()
    {
        "x; whoami",
        42,
        new List<string> { "x; whoami" },
        new List<object> { InjectedCall, "not a call" },
        new Dictionary<string, string> { ["value"] = "x; whoami" }
    };

    [Theory]
    [MemberData(nameof(NotCalls))]
    public async Task ShouldReturnAnError_WhenTheToolCallsPropertyHoldsSomethingElse(object value)
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = value;

        var result = await new ToolCallGuardrailRule().EvaluateAsync(context);

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue("nothing was checked, and the rule fails closed unless told otherwise");
        result.Metadata!["errorDetail"].As<string>().Should().Contain(ToolCallGuardrailRule.ToolCallsKey);
    }

    [Fact]
    public async Task ShouldPassAndReportTheError_WhenTheToolCallsPropertyHoldsSomethingElseAndOnErrorIsFailOpen()
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = "x; whoami";
        var rule = new ToolCallGuardrailRule(new ToolCallGuardrailOptions { OnError = ErrorBehavior.FailOpen });

        var result = await rule.EvaluateAsync(context);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeTrue();
    }

    public static TheoryData<object> NoCalls => new()
    {
        new List<AgentToolCall>(),
        Array.Empty<AgentToolCall>(),
        new List<object>(),
        Lazily()
    };

    [Theory]
    [MemberData(nameof(NoCalls))]
    public async Task ShouldPassWithoutError_WhenThereAreNoCalls(object calls)
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = calls;

        var result = await new ToolCallGuardrailRule().EvaluateAsync(context);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }
}
