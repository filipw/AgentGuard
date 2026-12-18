using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using AgentGuard.Azure.ProtectedMaterial;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Builders;
using FluentAssertions;
using Xunit;

namespace AgentGuard.Azure.Tests;

/// <summary>
/// ADD-4 (request limit and deadline) and ADD-8 (redirects, endpoint, answers that are not an
/// outage) for the Protected Material client and rule.
/// </summary>
public class AzureProtectedMaterialHardeningTests
{
    private const string Endpoint = "https://my-resource.cognitiveservices.azure.com";
    private const string Lyrics = "PROTECTED LYRICS that the service recognizes";
    private const string ProtectedCode = "float Q_rsqrt_protected_marker(float number);";

    private static string Words(int length)
    {
        var words = new[] { "the", "model", "wrote", "an", "original", "answer", "about", "gardening" };
        var builder = new StringBuilder(length + 16);
        for (var i = 0; builder.Length < length; i++)
            builder.Append(words[i % words.Length]).Append(' ');

        return builder.ToString(0, length);
    }

    private static GuardrailContext Context(string text, string? code = null)
    {
        var context = new GuardrailContext { Text = text, Phase = GuardrailPhase.Output };
        if (code is not null)
            context.Properties["Code"] = code;

        return context;
    }

    private static AzureProtectedMaterialRule Rule(
        HttpMessageHandler handler,
        ErrorBehavior onError = ErrorBehavior.FailOpen,
        AzureAnalysisLimits? limits = null,
        bool analyzeCode = false,
        ProtectedMaterialAction action = ProtectedMaterialAction.Block) =>
        new(
            new AzureProtectedMaterialClient(Endpoint, "key", new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan }, limits: limits),
            new AzureProtectedMaterialOptions { OnError = onError, AnalyzeCode = analyzeCode, Action = action });

    // -----------------------------------------------------------------------
    // ADD-4: request limit
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(ErrorBehavior.FailOpen)]
    [InlineData(ErrorBehavior.Warn)]
    [InlineData(ErrorBehavior.FailClosed)]
    public async Task ShouldBlockAsTooLongWithoutSendingAnything_WhenTheTextNeedsMoreThanMaxRequests(ErrorBehavior onError)
    {
        var handler = new MaterialHandler();
        var rule = Rule(handler, onError);

        var result = await rule.EvaluateAsync(Context(Words(400_000) + " " + Lyrics));

        result.IsBlocked.Should().BeTrue("output that was not scanned in full must not pass, whatever OnError is");
        result.IsError.Should().BeFalse("too long is a verdict, not a failure");
        result.Severity.Should().Be(GuardrailSeverity.Medium);
        result.Metadata!["inputTooLong"].Should().Be(true);
        result.Metadata["maxRequests"].Should().Be(16);
        result.Metadata["materialType"].Should().Be("text");
        handler.Calls.Should().Be(0, "output over the limit costs no billable call");
    }

    [Fact]
    public async Task ShouldWarnRatherThanBlock_WhenTheTextIsTooLongAndTheActionIsWarn()
    {
        // the host chose to let matches through with a warning; unscanned output is treated the same
        var handler = new MaterialHandler();
        var rule = Rule(handler, action: ProtectedMaterialAction.Warn);

        var result = await rule.EvaluateAsync(Context(Words(400_000)));

        result.IsBlocked.Should().BeFalse();
        result.IsWarning.Should().BeTrue();
        result.Metadata!["inputTooLong"].Should().Be(true);
        handler.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ShouldAnalyzeAnOrdinaryLongAnswer_WithinTheDefaultLimit()
    {
        var handler = new MaterialHandler();
        var rule = Rule(handler);

        var result = await rule.EvaluateAsync(Context(Words(140_000) + " " + Lyrics));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!.Should().NotContainKey("inputTooLong");
        handler.Calls.Should().BeLessThanOrEqualTo(16);
    }

    [Fact]
    public async Task ShouldBlockAsTooLong_WhenTheCodeNeedsMoreThanMaxRequests()
    {
        var handler = new MaterialHandler();
        var rule = Rule(handler, limits: new AzureAnalysisLimits { MaxRequests = 2 }, analyzeCode: true);
        var code = string.Concat(Enumerable.Repeat("int value = compute(input);\n", 2_000)) + ProtectedCode;

        var result = await rule.EvaluateAsync(Context(Words(200), code));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["inputTooLong"].Should().Be(true);
        result.Metadata["materialType"].Should().Be("code");
        result.Metadata["maxRequests"].Should().Be(2);
        handler.Calls.Should().Be(1, "only the text, which is within the limit, was sent");
    }

    [Fact]
    public async Task ShouldAnalyzeEverything_WhenMaxRequestsIsZero()
    {
        var handler = new MaterialHandler();
        var rule = Rule(handler, limits: new AzureAnalysisLimits { MaxRequests = 0 });

        var result = await rule.EvaluateAsync(Context(Words(400_000) + " " + Lyrics));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!.Should().NotContainKey("inputTooLong");
        handler.Calls.Should().BeGreaterThan(16);
    }

    [Fact]
    public async Task ShouldReportTooLongFromTheClient_WhenInputIsOverTheLimit()
    {
        var handler = new MaterialHandler();
        using var client = new AzureProtectedMaterialClient(Endpoint, "key", new HttpClient(handler), limits: new AzureAnalysisLimits { MaxRequests = 1 });

        var text = await client.AnalyzeTextAsync(Words(30_000));
        var code = await client.AnalyzeCodeAsync(Words(30_000));

        text.InputTooLong.Should().BeTrue();
        text.IsError.Should().BeTrue("a caller that only looks at IsError must not read the result as clean");
        code.InputTooLong.Should().BeTrue();
        code.IsError.Should().BeTrue();
        handler.Calls.Should().Be(0);
    }

    // -----------------------------------------------------------------------
    // ADD-4: deadline for one evaluation
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(false, ErrorBehavior.FailOpen, false)]
    [InlineData(false, ErrorBehavior.FailClosed, true)]
    [InlineData(true, ErrorBehavior.FailOpen, false)]
    [InlineData(true, ErrorBehavior.FailClosed, true)]
    public async Task ShouldApplyOnError_WhenTheAnalysisRunsOutOfTime(bool codeHangs, ErrorBehavior onError, bool expectBlocked)
    {
        // the HttpClient has no timeout of its own: only the deadline ends the request
        var handler = new MaterialHandler { HangOnCode = codeHangs, HangOnText = !codeHangs };
        var rule = Rule(handler, onError, new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(150) }, analyzeCode: true);
        var stopwatch = Stopwatch.StartNew();

        var result = await rule.EvaluateAsync(Context(Words(500)));

        result.IsError.Should().BeTrue("running out of time is a failure, not the caller's cancellation");
        result.IsBlocked.Should().Be(expectBlocked);
        stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(20));
    }

    [Fact]
    public async Task ShouldGiveTheTextAndCodeAnalysesOneDeadline_WhenBothRun()
    {
        // each request takes longer than half the deadline: the text analysis finishes, the code
        // analysis that follows it does not
        var handler = new MaterialHandler { Delay = TimeSpan.FromMilliseconds(600) };
        var rule = Rule(handler, ErrorBehavior.FailClosed, new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(900) }, analyzeCode: true);

        var result = await rule.EvaluateAsync(Context(Words(500)));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldCountRateLimitWaitsAgainstTheDeadline_WhenTheServiceThrottles()
    {
        var handler = new LambdaHttpHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(10));
            return Task.FromResult(response);
        });
        var rule = Rule(handler, ErrorBehavior.FailClosed, new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(200) });
        var stopwatch = Stopwatch.StartNew();

        var result = await rule.EvaluateAsync(Context(Words(500)));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        handler.Calls.Should().Be(1, "the deadline passed during the first wait");
        stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(9));
    }

    [Fact]
    public async Task ShouldStillPropagateCancellation_WhenTheCallerCancelsBeforeTheDeadline()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        var rule = Rule(LambdaHttpHandler.Hanging(), ErrorBehavior.FailOpen, new AzureAnalysisLimits { Timeout = TimeSpan.FromMinutes(5) });

        var act = async () => await rule.EvaluateAsync(Context(Words(500)), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    // -----------------------------------------------------------------------
    // ADD-8: answers that are not an outage
    // -----------------------------------------------------------------------

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, false)]
    [InlineData(HttpStatusCode.Forbidden, false)]
    [InlineData(HttpStatusCode.NotFound, false)]
    [InlineData(HttpStatusCode.BadRequest, false)]
    [InlineData(HttpStatusCode.TemporaryRedirect, false)]
    [InlineData(HttpStatusCode.Unauthorized, true)]
    [InlineData(HttpStatusCode.NotFound, true)]
    public async Task ShouldThrowRatherThanPass_WhenTheAnswerIsNotAnOutage(HttpStatusCode status, bool onTheCodeRequest)
    {
        foreach (var onError in new[] { ErrorBehavior.FailOpen, ErrorBehavior.Warn })
        {
            var handler = new MaterialHandler { CodeStatus = onTheCodeRequest ? status : null, TextStatus = onTheCodeRequest ? null : status };
            var rule = Rule(handler, onError, analyzeCode: true);

            var act = async () => await rule.EvaluateAsync(Context(Words(500)));

            var thrown = await act.Should().ThrowAsync<HttpRequestException>("a wrong key or endpoint must not pass every response under {0}", onError);
            thrown.Which.StatusCode.Should().Be(status);
            thrown.Which.Message.Should().NotContain("secret-from-the-service", "the body is not ours to repeat");
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    public async Task ShouldBlockWithAnError_WhenTheAnswerIsNotAnOutageAndTheRuleFailsClosed(HttpStatusCode status)
    {
        var rule = Rule(new MaterialHandler { TextStatus = status }, ErrorBehavior.FailClosed);

        var result = await rule.EvaluateAsync(Context(Words(500)));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain("HTTP " + (int)status);
    }

    [Theory]
    [InlineData(HttpStatusCode.RequestTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ShouldApplyOnError_WhenTheFailureIsTransient(HttpStatusCode status)
    {
        var failOpen = await Rule(new MaterialHandler { TextStatus = status }, ErrorBehavior.FailOpen).EvaluateAsync(Context(Words(500)));
        var failClosed = await Rule(new MaterialHandler { TextStatus = status }, ErrorBehavior.FailClosed).EvaluateAsync(Context(Words(500)));

        failOpen.IsError.Should().BeTrue();
        failOpen.IsBlocked.Should().BeFalse();
        failClosed.IsError.Should().BeTrue();
        failClosed.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldReportTheMatch_WhenCodeWasDetectedBeforeTheServiceStartedRefusingTheKey()
    {
        var handler = new MaterialHandler { FailCodeFromCall = 1, CodeStatus = HttpStatusCode.Unauthorized };
        using var client = new AzureProtectedMaterialClient(Endpoint, "key", new HttpClient(handler));
        var code = ProtectedCode + "\n" + string.Concat(Enumerable.Repeat("int value = compute(input);\n", 1_000));

        var result = await client.AnalyzeCodeAsync(code);

        result.Detected.Should().BeTrue("the missing analysis could not have cleared the match");
        result.IsError.Should().BeFalse();
    }

    // -----------------------------------------------------------------------
    // ADD-8: redirects and the endpoint
    // -----------------------------------------------------------------------

    [Fact]
    public async Task ShouldNotFollowARedirect_WhenTheClientCreatedItsOwnHttpClient()
    {
        // a real connection on this machine: only that shows what the client's own handler does
        using var elsewhere = LoopbackServer.Start(HttpStatusCode.OK, """{"protectedMaterialAnalysis": {"detected": false}}""");
        using var endpoint = LoopbackServer.Start(HttpStatusCode.TemporaryRedirect, "{}", location: elsewhere.Url + "collect");
        using var client = new AzureProtectedMaterialClient(endpoint.Url, "the-subscription-key");
        var rule = new AzureProtectedMaterialRule(client);

        var act = async () => await rule.EvaluateAsync(Context(Words(500)));

        (await act.Should().ThrowAsync<HttpRequestException>()).Which.StatusCode.Should().Be(HttpStatusCode.TemporaryRedirect);
        endpoint.Requests.Should().Be(1);
        elsewhere.Requests.Should().Be(0, "the response and the subscription key must not be sent on to another address");
    }

    [Theory]
    [InlineData("http://my-resource.cognitiveservices.azure.com")]
    [InlineData("http://10.0.0.4:8080/")]
    [InlineData("my-resource.cognitiveservices.azure.com")]
    [InlineData("//my-resource.cognitiveservices.azure.com")]
    [InlineData("ftp://my-resource.cognitiveservices.azure.com")]
    [InlineData("https://my-resource.cognitiveservices.azure.com/?api-version=1")]
    [InlineData("")]
    [InlineData(null)]
    public void ShouldRejectTheEndpoint_WhenItIsNotAnAbsoluteHttpsUrl(string? endpoint)
    {
        var owned = () => new AzureProtectedMaterialClient(endpoint!, "key");
        var supplied = () => new AzureProtectedMaterialClient(endpoint!, "key", new HttpClient());
        var builder = () => new GuardrailPolicyBuilder().BlockProtectedMaterialWithAzure(endpoint!, "key");

        owned.Should().Throw<ArgumentException>().WithParameterName(nameof(endpoint));
        supplied.Should().Throw<ArgumentException>().WithParameterName(nameof(endpoint));
        builder.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("https://my-resource.cognitiveservices.azure.com/")]
    [InlineData("http://localhost:5000")]
    [InlineData("http://127.0.0.1:5000/")]
    [InlineData("http://[::1]:5000/")]
    public void ShouldAcceptTheEndpoint_WhenItIsHttpsOrALoopbackAddress(string endpoint)
    {
        var act = () =>
        {
            using var client = new AzureProtectedMaterialClient(endpoint, "key");
        };

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void ShouldRejectABlankApiKey(string? apiKey)
    {
        var act = () => new AzureProtectedMaterialClient(Endpoint, apiKey!);

        act.Should().Throw<ArgumentException>().WithParameterName(nameof(apiKey));
    }

    [Fact]
    public async Task ShouldLeaveACallerSuppliedHttpClientAsItIs()
    {
        var handler = new MaterialHandler();
        using var http = new HttpClient(handler);

        using (var client = new AzureProtectedMaterialClient(Endpoint, "key", http))
        {
            await client.AnalyzeTextAsync(Words(500));
        }

        http.BaseAddress.Should().BeNull();
        http.DefaultRequestHeaders.Should().BeEmpty("the key travels on each request, not on the shared client");

        // not disposed either: the caller can go on using it
        using var response = await http.PostAsync(
            new Uri(Endpoint + "/contentsafety/text:detectProtectedMaterial"), new StringContent("""{"text": "x"}"""));
        response.IsSuccessStatusCode.Should().BeTrue();
    }

    // -----------------------------------------------------------------------
    // Options
    // -----------------------------------------------------------------------

    [Fact]
    public void ShouldRejectUndefinedEnumValues_WhenTheRuleIsBuilt()
    {
        using var client = new AzureProtectedMaterialClient(Endpoint, "key", new HttpClient());

        var onError = () => new AzureProtectedMaterialRule(client, new AzureProtectedMaterialOptions { OnError = (ErrorBehavior)42 });
        var action = () => new AzureProtectedMaterialRule(client, new AzureProtectedMaterialOptions { Action = (ProtectedMaterialAction)42 });
        var nullClient = () => new AzureProtectedMaterialRule(null!);

        onError.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*OnError*");
        action.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Action*");
        nullClient.Should().Throw<ArgumentNullException>();
    }

    /// <summary>
    /// Emulates the two detection APIs: flags the lyrics in text and the marker in code, and can be
    /// told to hang, to be slow, or to answer one of the APIs with a failure status.
    /// </summary>
    private sealed class MaterialHandler : HttpMessageHandler
    {
        private int _calls;
        private int _codeCalls;

        public int Calls => Volatile.Read(ref _calls);

        public bool HangOnText { get; init; }

        public bool HangOnCode { get; init; }

        public TimeSpan Delay { get; init; }

        public HttpStatusCode? TextStatus { get; init; }

        public HttpStatusCode? CodeStatus { get; init; }

        /// <summary>The zero-based code request from which <see cref="CodeStatus"/> applies. Default: the first.</summary>
        public int FailCodeFromCall { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            var isCode = request.RequestUri!.AbsolutePath.EndsWith("ForCode", StringComparison.Ordinal);
            var codeCall = isCode ? Interlocked.Increment(ref _codeCalls) - 1 : -1;

            if (isCode ? HangOnCode : HangOnText)
                await Task.Delay(Timeout.Infinite, cancellationToken);

            if (Delay > TimeSpan.Zero)
                await Task.Delay(Delay, cancellationToken);

            var status = isCode ? (codeCall >= FailCodeFromCall ? CodeStatus : null) : TextStatus;
            if (status is { } failure)
            {
                var response = new HttpResponseMessage(failure)
                {
                    Content = new StringContent("""{"error": {"code": "Denied", "message": "secret-from-the-service"}}""", Encoding.UTF8, "application/json")
                };

                // no waiting between the attempts at a throttled request
                if (failure == HttpStatusCode.TooManyRequests)
                    response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.Zero);

                return response;
            }

            var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!.AsObject();
            var input = body[isCode ? "code" : "text"]?.GetValue<string>() ?? "";
            var detected = input.Contains(isCode ? ProtectedCode : Lyrics, StringComparison.Ordinal);
            var analysis = new JsonObject { ["detected"] = detected };
            if (isCode)
            {
                analysis["codeCitations"] = detected
                    ? new JsonArray(new JsonObject { ["license"] = "MIT", ["sourceUrls"] = new JsonArray("https://github.com/example/repo") })
                    : new JsonArray();
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(new JsonObject { ["protectedMaterialAnalysis"] = analysis }.ToJsonString(), Encoding.UTF8, "application/json")
            };
        }
    }
}
