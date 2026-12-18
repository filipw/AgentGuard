using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using AgentGuard.Azure.ContentSafety;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.ContentSafety;
using Azure;
using Azure.AI.ContentSafety;
using Azure.Core;
using Azure.Core.Pipeline;
using FluentAssertions;
using Xunit;

namespace AgentGuard.Azure.Tests;

/// <summary>
/// ADD-4 (request limit and deadline), ADD-8 (answers that are not an outage) and ADD-11 (a response
/// that leaves out a requested category) for the Content Safety classifier.
/// </summary>
public class AzureContentSafetyClassifierHardeningTests
{
    private const string Hateful = "HATEFUL content";

    private const string AllSafe =
        """{"blocklistsMatch": [], "categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "SelfHarm", "severity": 0}, {"category": "Sexual", "severity": 0}, {"category": "Violence", "severity": 0}]}""";

    private static string Words(int length)
    {
        var words = new[] { "the", "weather", "today", "is", "mild", "and", "pleasant", "outside" };
        var builder = new StringBuilder(length + 16);
        for (var i = 0; builder.Length < length; i++)
            builder.Append(words[i % words.Length]).Append(' ');

        return builder.ToString(0, length);
    }

    private static AzureContentSafetyClassifier Classifier(HttpMessageHandler handler, AzureAnalysisLimits? limits = null, int maxRetries = 0)
    {
        var options = new ContentSafetyClientOptions { Transport = new HttpClientTransport(handler) };
        options.Retry.MaxRetries = maxRetries;
        options.Retry.Mode = RetryMode.Fixed;
        options.Retry.Delay = TimeSpan.FromMilliseconds(1);

        var client = new ContentSafetyClient(new Uri("https://my-resource.cognitiveservices.azure.com"), new AzureKeyCredential("key"), options);
        return new AzureContentSafetyClassifier(client, limits: limits);
    }

    private static ContentSafetyRule Rule(
        HttpMessageHandler handler, ErrorBehavior onError = ErrorBehavior.FailOpen, AzureAnalysisLimits? limits = null,
        ContentSafetyCategory categories = ContentSafetyCategory.All) =>
        new(new ContentSafetyOptions { OnError = onError, Categories = categories }, Classifier(handler, limits));

    private static GuardrailContext Context(string text) => new() { Text = text, Phase = GuardrailPhase.Input };

    private static LambdaHttpHandler Answering(string body) => new((_, _) => Task.FromResult(LambdaHttpHandler.Json(body)));

    private static LambdaHttpHandler Answering(HttpStatusCode status) => new((_, _) => Task.FromResult(Failure(status)));

    private static HttpResponseMessage Failure(HttpStatusCode status) => new(status)
    {
        Content = new StringContent("""{"error": {"code": "Denied", "message": "The request was refused."}}""", Encoding.UTF8, "application/json")
    };

    // -----------------------------------------------------------------------
    // ADD-11: a response that does not cover every requested category
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData("""{"categoriesAnalysis": [{"category": "Hate", "severity": 0}]}""")]
    [InlineData("""{"blocklistsMatch": [], "categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "SelfHarm", "severity": 0}, {"category": "Sexual", "severity": 0}]}""")]
    [InlineData("""{"categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "SelfHarm", "severity": 0}, {"category": "Sexual", "severity": 0}, {"category": "Violence"}]}""")]
    [InlineData("""{"categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "SelfHarm", "severity": 0}, {"category": "Sexual", "severity": 0}, {"category": "SomethingNew", "severity": 0}]}""")]
    public async Task ShouldReportAnError_WhenTheResponseLeavesOutARequestedCategory(string body)
    {
        // the text may be violent: the service did not say, and "not said" is not "safe"
        var failOpen = await Rule(Answering(body), ErrorBehavior.FailOpen).EvaluateAsync(Context("some violent text"));
        var warn = await Rule(Answering(body), ErrorBehavior.Warn).EvaluateAsync(Context("some violent text"));
        var failClosed = await Rule(Answering(body), ErrorBehavior.FailClosed).EvaluateAsync(Context("some violent text"));

        failOpen.IsError.Should().BeTrue("an incomplete analysis is an error, not a clean result");
        failOpen.IsBlocked.Should().BeFalse();
        warn.IsError.Should().BeTrue();
        warn.IsWarning.Should().BeTrue();
        failClosed.IsError.Should().BeTrue();
        failClosed.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldReportAnErrorFromTheClassifier_WhenTheResponseLeavesOutARequestedCategory()
    {
        var classifier = Classifier(Answering("""{"categoriesAnalysis": [{"category": "Hate", "severity": 0}]}"""));

        var result = await classifier.AnalyzeWithOptionsAsync("some violent text", new ContentSafetyOptions());

        result.IsError.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldPass_WhenTheResponseCoversEveryCategoryTheRuleEvaluates()
    {
        // only Hate and Violence are evaluated, and both are scored
        var body = """{"categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "Violence", "severity": 2}]}""";
        var rule = Rule(Answering(body), ErrorBehavior.FailClosed, categories: ContentSafetyCategory.Hate | ContentSafetyCategory.Violence);

        var result = await rule.EvaluateAsync(Context("some text"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldReportAnError_WhenAnEvaluatedCategoryIsMissingAlthoughOthersAreScored()
    {
        var body = """{"categoriesAnalysis": [{"category": "Hate", "severity": 0}, {"category": "SelfHarm", "severity": 0}, {"category": "Sexual", "severity": 0}]}""";
        var rule = Rule(Answering(body), ErrorBehavior.FailClosed, categories: ContentSafetyCategory.Violence);

        var result = await rule.EvaluateAsync(Context("some violent text"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldBlockOnTheViolation_WhenTheResponseReportsOneButLeavesOutAnotherCategory()
    {
        // what the response does say already decides the verdict; failing open must not lose it
        var body = """{"categoriesAnalysis": [{"category": "Hate", "severity": 6}]}""";
        var rule = Rule(Answering(body), ErrorBehavior.FailOpen);

        var result = await rule.EvaluateAsync(Context(Hateful));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldBlockOnABlocklistMatch_WhenTheResponseLeavesOutCategories()
    {
        var body = """{"blocklistsMatch": [{"blocklistName": "banned", "blocklistItemId": "item-1", "blocklistItemText": "forbidden-term"}], "categoriesAnalysis": [{"category": "Hate", "severity": 0}]}""";
        var rule = new ContentSafetyRule(
            new ContentSafetyOptions { BlocklistNames = ["banned"], OnError = ErrorBehavior.FailOpen }, Classifier(Answering(body)));

        var result = await rule.EvaluateAsync(Context("some forbidden-term here"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldReportAnError_WhenALaterWindowLeavesOutACategory()
    {
        var handler = new LambdaHttpHandler((call, _) => Task.FromResult(LambdaHttpHandler.Json(
            call == 0 ? AllSafe : """{"categoriesAnalysis": [{"category": "Hate", "severity": 0}]}""")));
        var rule = Rule(handler, ErrorBehavior.FailClosed);

        var result = await rule.EvaluateAsync(Context(Words(25_000)));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        handler.Calls.Should().Be(2, "the window after the incomplete one is never sent");
    }

    // -----------------------------------------------------------------------
    // ADD-4: request limit
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(ErrorBehavior.FailOpen)]
    [InlineData(ErrorBehavior.Warn)]
    [InlineData(ErrorBehavior.FailClosed)]
    public async Task ShouldBlockTheTextWithoutSendingAnything_WhenItNeedsMoreThanMaxRequests(ErrorBehavior onError)
    {
        // its length is the sender's choice: padding must not buy a pass under any error behavior
        var handler = Answering(AllSafe);
        var rule = Rule(handler, onError);

        var result = await rule.EvaluateAsync(Context(Words(400_000) + " " + Hateful));

        result.IsBlocked.Should().BeTrue("text that was not analyzed must not pass under {0}", onError);
        result.Severity.Should().Be(GuardrailSeverity.Medium);
        result.Metadata.Should().ContainKey(ContentSafetyRule.InputTooLongKey);
        handler.Calls.Should().Be(0, "text over the limit costs no billable call");
    }

    [Fact]
    public async Task ShouldReportTheTextAsTooLong_WhenTheClassifierIsCalledDirectly()
    {
        var handler = Answering(AllSafe);
        var classifier = Classifier(handler);

        var result = await classifier.AnalyzeWithOptionsAsync(Words(400_000), new ContentSafetyOptions());

        result.InputTooLong.Should().BeTrue();
        result.IsError.Should().BeTrue("a caller that only reads IsError must not take it for clean");
        handler.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ShouldAnalyzeAnOrdinaryLongText_WithinTheDefaultLimit()
    {
        var handler = Answering(AllSafe);
        var rule = Rule(handler, ErrorBehavior.FailClosed);

        var result = await rule.EvaluateAsync(Context(Words(140_000)));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
        handler.Calls.Should().BeInRange(15, 16);
    }

    [Fact]
    public async Task ShouldHonourACustomLimit_WhenMaxRequestsIsSet()
    {
        var withinLimit = Answering(AllSafe);
        var overLimit = Answering(AllSafe);
        var limits = new AzureAnalysisLimits { MaxRequests = 2 };

        var passed = await Rule(withinLimit, limits: limits).EvaluateAsync(Context(Words(18_000)));
        var refused = await Rule(overLimit, limits: limits).EvaluateAsync(Context(Words(30_000)));

        passed.IsBlocked.Should().BeFalse();
        passed.IsError.Should().BeFalse();
        withinLimit.Calls.Should().Be(2);
        refused.IsBlocked.Should().BeTrue();
        refused.Metadata.Should().ContainKey(ContentSafetyRule.InputTooLongKey);
        overLimit.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ShouldAnalyzeEverything_WhenMaxRequestsIsZero()
    {
        var handler = Answering(AllSafe);
        var rule = Rule(handler, limits: new AzureAnalysisLimits { MaxRequests = 0 });

        var result = await rule.EvaluateAsync(Context(Words(400_000)));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
        handler.Calls.Should().BeGreaterThan(16);
    }

    // -----------------------------------------------------------------------
    // ADD-4: deadline for one analysis
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(ErrorBehavior.FailOpen, false)]
    [InlineData(ErrorBehavior.FailClosed, true)]
    public async Task ShouldApplyOnError_WhenTheAnalysisRunsOutOfTime(ErrorBehavior onError, bool expectBlocked)
    {
        // the SDK's own network timeout is 100 seconds: only the deadline ends the request
        var rule = Rule(LambdaHttpHandler.Hanging(), onError, new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(150) });
        var stopwatch = Stopwatch.StartNew();

        var result = await rule.EvaluateAsync(Context(Hateful));

        result.IsError.Should().BeTrue("running out of time is a failure, not the caller's cancellation");
        result.IsBlocked.Should().Be(expectBlocked);
        stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task ShouldCountTheSdksRetriesAgainstTheDeadline_WhenTheServiceThrottles()
    {
        // the SDK honours Retry-After: three retries ten seconds apart would hold the request for half a minute
        var handler = new LambdaHttpHandler((_, _) =>
        {
            var response = Failure(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(10));
            return Task.FromResult(response);
        });
        var classifier = Classifier(handler, new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(200) }, maxRetries: 3);
        var stopwatch = Stopwatch.StartNew();

        var result = await classifier.AnalyzeWithOptionsAsync(Hateful, new ContentSafetyOptions());

        result.IsError.Should().BeTrue();
        handler.Calls.Should().Be(1, "the deadline passed during the first wait");
        stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(9));
    }

    [Fact]
    public async Task ShouldStillPropagateCancellation_WhenTheCallerCancelsBeforeTheDeadline()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        var rule = Rule(LambdaHttpHandler.Hanging(), ErrorBehavior.FailOpen, new AzureAnalysisLimits { Timeout = TimeSpan.FromMinutes(5) });

        var act = async () => await rule.EvaluateAsync(Context(Hateful), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    // -----------------------------------------------------------------------
    // ADD-8: answers that are not an outage
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.BadRequest)]
    public async Task ShouldThrowRatherThanPass_WhenTheAnswerIsNotAnOutage(HttpStatusCode status)
    {
        foreach (var onError in new[] { ErrorBehavior.FailOpen, ErrorBehavior.Warn })
        {
            var handler = Answering(status);
            var rule = Rule(handler, onError);

            var act = async () => await rule.EvaluateAsync(Context(Hateful));

            var thrown = await act.Should().ThrowAsync<RequestFailedException>("a wrong key or endpoint must not pass every text under {0}", onError);
            thrown.Which.Status.Should().Be((int)status);
            handler.Calls.Should().Be(1);
        }
    }

    [Fact]
    public async Task ShouldNotFollowARedirect_AndShouldNotPassQuietlyOnOne()
    {
        // the SDK's pipeline does not follow redirects; the answer it leaves us with is not an outage
        var handler = new LambdaHttpHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect);
            response.Headers.Location = new Uri("https://elsewhere.example.com/collect");
            return Task.FromResult(response);
        });
        var rule = Rule(handler, ErrorBehavior.FailOpen);

        var act = async () => await rule.EvaluateAsync(Context(Hateful));

        (await act.Should().ThrowAsync<RequestFailedException>()).Which.Status.Should().Be(307);
        handler.Calls.Should().Be(1, "the request, key included, is not sent on to the redirect's target");
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task ShouldBlockWithAnError_WhenTheAnswerIsNotAnOutageAndTheRuleFailsClosed(HttpStatusCode status)
    {
        var rule = Rule(Answering(status), ErrorBehavior.FailClosed);

        var result = await rule.EvaluateAsync(Context(Hateful));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Theory]
    [InlineData(HttpStatusCode.RequestTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ShouldApplyOnError_WhenTheFailureIsTransient(HttpStatusCode status)
    {
        var failOpen = await Rule(Answering(status), ErrorBehavior.FailOpen).EvaluateAsync(Context(Hateful));
        var failClosed = await Rule(Answering(status), ErrorBehavior.FailClosed).EvaluateAsync(Context(Hateful));

        failOpen.IsError.Should().BeTrue();
        failOpen.IsBlocked.Should().BeFalse();
        failClosed.IsError.Should().BeTrue();
        failClosed.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldBlock_WhenAViolationWasFoundBeforeTheServiceStartedRefusingTheKey()
    {
        var handler = new LambdaHttpHandler((call, _) => Task.FromResult(call == 0
            ? LambdaHttpHandler.Json(AllSafe.Replace("""{"category": "Hate", "severity": 0}""", """{"category": "Hate", "severity": 6}""", StringComparison.Ordinal))
            : Failure(HttpStatusCode.Unauthorized)));
        var rule = Rule(handler, ErrorBehavior.FailOpen);

        var result = await rule.EvaluateAsync(Context(Hateful + " " + Words(30_000)));

        result.IsBlocked.Should().BeTrue("the missing analysis could not have cleared the violation");
        result.IsError.Should().BeFalse();
        handler.Calls.Should().Be(2);
    }

    [Fact]
    public void ShouldRejectANullClient()
    {
        var act = () => new AzureContentSafetyClassifier(null!);

        act.Should().Throw<ArgumentNullException>();
    }
}
