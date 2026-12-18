using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules;
using AgentGuard.Core.Rules.ToolCall;
using FluentAssertions;
using Xunit;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// Arguments written so that the tool reads an attack where a scan of the text as written sees none:
/// an encoded segment that vanishes on decoding, SQL comments in bulk, and characters a URL parser
/// deletes.
/// </summary>
public class ToolCallGuardrailRuleEvasionTests
{
    private static async Task<(GuardrailResult Result, ToolCallViolation? Violation)> EvaluateAsync(
        string value, ToolCallGuardrailOptions? options = null)
    {
        var context = new GuardrailContext { Text = "", Phase = GuardrailPhase.Output };
        context.Properties[ToolCallGuardrailRule.ToolCallsKey] = new List<AgentToolCall>
        {
            new() { ToolName = "tool", Arguments = new Dictionary<string, string> { ["value"] = value } }
        };

        var result = await new ToolCallGuardrailRule(options).EvaluateAsync(context);
        var violation = context.Properties.TryGetValue(ToolCallGuardrailRule.ViolationsKey, out var found)
            ? ((List<ToolCallViolation>)found).Single()
            : null;
        return (result, violation);
    }

    // an encoded "." segment between two "../" keeps the count of ".." the same and disappears on
    // decoding, leaving the two in a row
    [Theory]
    [InlineData("../%2e/../app/secret.txt")]
    [InlineData("static/../%2e/../%2e/../config/database.yml")]
    [InlineData(@"..\%2e\..\%2e\..\Users\bob\Documents\tax.pdf")]
    [InlineData("../%252e/../x")]
    [InlineData("../%2E/%2e/../x")]
    public async Task ShouldDetectTraversal_WhenAnEncodedDotSegmentSeparatesTheParentSegments(string path)
    {
        var (result, violation) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeTrue();
        violation!.Category.Should().Be(ToolCallInjectionCategory.PathTraversal);
    }

    [Theory]
    [InlineData("reports/2024/%2e/summary.pdf")]
    [InlineData("a/../b/%2e/c")]
    [InlineData("docs/%2e%2e%2e/notes")]
    public async Task ShouldNotFlagAPath_WhenDecodingLeavesNoTwoParentSegmentsInARow(string path)
    {
        var (result, _) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeFalse();
    }

    // stripping comments used to be a pattern with a time budget: enough openers and it gave up, and
    // the statement behind them was never read with its comments opened
    [Theory]
    [InlineData(10_000, "*/ 1 UNION/**/SELECT password FROM users", "SQL UNION injection")]
    [InlineData(100_000, "*/ 1 UNION/**/SELECT password FROM users", "SQL UNION injection")]
    [InlineData(100_000, "*/ 1; DROP/**/TABLE users", null)]
    public async Task ShouldDetectSqlInjection_WhenManyCommentOpenersComeBeforeIt(int openers, string payload, string? description)
    {
        var value = string.Concat(Enumerable.Repeat("/*a", openers)) + payload;

        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse("the statement is found, not a scan given up on");
        violation!.Category.Should().Be(ToolCallInjectionCategory.SqlInjection);
        if (description is not null)
            violation.Description.Should().Be(description);
    }

    [Theory]
    [InlineData("1 UNION/**/SELECT 1", "1 UNION SELECT 1")]
    [InlineData("1 UNION/* a comment */SELECT 1", "1 UNION SELECT 1")]
    [InlineData("1 /*!50000UNION*/ SELECT 1", "1  UNION  SELECT 1")]
    [InlineData("1 /*! UNION*/ SELECT 1", "1   UNION  SELECT 1")]
    [InlineData("a /* b /* c */ d", "a   d")]
    [InlineData("a /* never closed", "a /* never closed")]
    [InlineData("a /* closed */ b /* never closed", "a   b /* never closed")]
    [InlineData("/*/", "/*/")]
    [InlineData("/**/", " ")]
    [InlineData("x/*", "x/*")]
    [InlineData("glob **/bin/*.dll", "glob * bin/*.dll")]
    public void Strip_ShouldReadCommentsAsTheDatabaseDoes(string sql, string expected)
    {
        SqlComments.Strip(sql).Should().Be(expected);
    }

    [Theory]
    [InlineData("")]
    [InlineData("SELECT 1")]
    [InlineData("a / b * c")]
    [InlineData("a */ b")]
    [InlineData("glob **/bin")]
    public void Strip_ShouldReturnNull_WhenTextHasNoCommentOpener(string sql)
    {
        // a close without any opener is not a comment; the opener is what makes text worth a second look
        SqlComments.Strip(sql).Should().BeNull();
    }

    // a WHATWG URL parser deletes tabs and line breaks before it reads the URL
    [Theory]
    [InlineData("http://169.254.\t169.254/latest/meta-data/", "Cloud metadata SSRF")]
    [InlineData("http://192.168\t.1.1/", "Internal network SSRF")]
    [InlineData("http://metadata.google\t.internal/", "Cloud metadata SSRF")]
    [InlineData("http:/\t/127.0.0.1/", "Localhost SSRF")]
    [InlineData("http://\t2130706433/", "Localhost SSRF")]
    [InlineData("http://127.0.\r\n0.1/", "Localhost SSRF")]
    [InlineData("ht\ntp://localhost:8080/", "Localhost SSRF")]
    public async Task ShouldDetectSsrf_WhenTabsOrLineBreaksSplitTheUrl(string url, string expected)
    {
        var (result, violation) = await EvaluateAsync(url);

        result.IsBlocked.Should().BeTrue();
        violation!.Description.Should().Be(expected);
    }

    [Theory]
    [InlineData("see https://example.com/docs\nthen https://example.org/more")]
    [InlineData("name\tvalue\nhost\texample.com\nport\t443")]
    [InlineData("first line ends with 10.\n5 items were shipped")]
    [InlineData("the service is up\nlocal time is 12:00")]
    public async Task ShouldNotFlagMultiLineText_WhenNoUrlInItNamesAnInternalHost(string text)
    {
        var (result, _) = await EvaluateAsync(text);

        result.IsBlocked.Should().BeFalse();
    }
}

/// <summary>
/// A pattern that runs out of its time budget leaves the scan of a call unfinished, which the rule
/// reports as an error instead of a pass.
/// </summary>
// measures against a wall-clock budget, so it runs in the large-input collection
[Collection("Large inputs")]
public class ToolCallGuardrailRuleUnfinishedScanTests
{
    [Fact]
    public void ShouldFailClosedOnErrors_WhenOnErrorIsNotSet()
    {
        new ToolCallGuardrailOptions().OnError.Should().Be(ErrorBehavior.FailClosed);
    }

    [Fact]
    public void UnfinishedScans_ShouldBeCounted_WhenAPatternTimesOutOnEveryAttempt()
    {
        // catastrophic on purpose, with a budget no input of this size fits in
        var pattern = new System.Text.RegularExpressions.Regex(
            "^(a+)+$", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromMilliseconds(1));
        var text = new string('a', 40) + "!";
        var before = RegexPatterns.UnfinishedScansOnThisThread;

        pattern.IsMatchOrFalse(text).Should().BeFalse();
        pattern.MatchesUntilTimeout(text).Should().BeEmpty();

        (RegexPatterns.UnfinishedScansOnThisThread - before).Should().Be(2);
    }

    [Fact]
    public void UnfinishedScans_ShouldNotBeCounted_WhenPatternsFinish()
    {
        var pattern = new System.Text.RegularExpressions.Regex(
            "a+", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(5));
        var before = RegexPatterns.UnfinishedScansOnThisThread;

        pattern.IsMatchOrFalse("aaa").Should().BeTrue();
        pattern.IsMatchOrFalse("bbb").Should().BeFalse();

        RegexPatterns.UnfinishedScansOnThisThread.Should().Be(before);
    }
}
