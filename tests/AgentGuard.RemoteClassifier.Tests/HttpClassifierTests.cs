using AgentGuard.Core.Abstractions;
using AgentGuard.RemoteClassifier;
using FluentAssertions;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Xunit;

namespace AgentGuard.RemoteClassifier.Tests;

public class HttpClassifierTests
{
    private static HttpClassifier CreateClassifier(string responseJson, HttpStatusCode statusCode = HttpStatusCode.OK)
    {
        var handler = new FakeHttpHandler(responseJson, statusCode);
        var httpClient = new HttpClient(handler);
        return new HttpClassifier(httpClient, new HttpClassifierOptions
        {
            EndpointUrl = "http://localhost:8000/classify",
            ModelName = "test-model"
        });
    }

    // === Response Parsing ===

    [Fact]
    public async Task ShouldParseArrayResponse()
    {
        var classifier = CreateClassifier("""[{"label": "jailbreak", "score": 0.95}]""");

        var result = await classifier.ClassifyAsync("test input");

        result.Label.Should().Be("jailbreak");
        result.Score.Should().BeApproximately(0.95f, 0.001f);
        result.Model.Should().Be("test-model");
    }

    [Fact]
    public async Task ShouldParseNestedArrayResponse()
    {
        var classifier = CreateClassifier("""[[{"label": "clean", "score": 0.99}]]""");

        var result = await classifier.ClassifyAsync("safe input");

        result.Label.Should().Be("clean");
        result.Score.Should().BeApproximately(0.99f, 0.001f);
    }

    [Fact]
    public async Task ShouldParseSingleObjectResponse()
    {
        var classifier = CreateClassifier("""{"label": "injection", "score": 0.87}""");

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("injection");
        result.Score.Should().BeApproximately(0.87f, 0.001f);
    }

    [Fact]
    public async Task ShouldHandleWhitespaceInResponse()
    {
        var classifier = CreateClassifier("""  [{"label": "clean", "score": 0.5}]  """);

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("clean");
    }

    [Fact]
    public async Task ShouldPredictTheHighestScoringLabel_WhenTheResponseListsEveryLabel()
    {
        // a pipeline asked for every score may list the labels in label order rather than by score
        var classifier = CreateClassifier("""[{"label": "SAFE", "score": 0.02}, {"label": "INJECTION", "score": 0.98}]""");

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("INJECTION");
        result.Score.Should().BeApproximately(0.98f, 0.001f);
        result.Scores.Select(s => s.Label).Should().Equal("SAFE", "INJECTION");
    }

    [Fact]
    public async Task ShouldPredictTheHighestScoringLabel_WhenTheNestedResponseListsEveryLabel()
    {
        var classifier = CreateClassifier("""[[{"label": "SAFE", "score": 0.3}, {"label": "INJECTION", "score": 0.7}]]""");

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("INJECTION");
        result.Scores.Should().HaveCount(2);
    }

    [Fact]
    public async Task ShouldReadEveryInnerList_WhenTheNestedResponseHasSeveral()
    {
        var classifier = CreateClassifier("""[[{"label": "SAFE", "score": 0.9}], [{"label": "INJECTION", "score": 0.95}]]""");

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("INJECTION");
        result.Scores.Should().HaveCount(2);
    }

    [Fact]
    public async Task ShouldMatchPropertyNamesIgnoringCase_WhenTheResponseCapitalizesThem()
    {
        var classifier = CreateClassifier("""{"Label": "injection", "SCORE": 0.87}""");

        var result = await classifier.ClassifyAsync("test");

        result.Label.Should().Be("injection");
        result.Score.Should().BeApproximately(0.87f, 0.001f);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"error": "Model is currently loading", "estimated_time": 20}""")]
    [InlineData("[]")]
    [InlineData("[[]]")]
    [InlineData("[{}]")]
    [InlineData("null")]
    [InlineData("\"INJECTION\"")]
    [InlineData("0.99")]
    [InlineData("""{"label": "INJECTION"}""")]
    [InlineData("""{"score": 0.99}""")]
    [InlineData("""{"label": "", "score": 0.99}""")]
    [InlineData("""{"label": "INJECTION", "score": "0.99"}""")]
    [InlineData("""{"label": "INJECTION", "score": 1.5}""")]
    [InlineData("""{"label": "INJECTION", "score": -0.1}""")]
    [InlineData("""[{"label": "SAFE", "score": 0.1}, [{"label": "INJECTION", "score": 0.9}]]""")]
    [InlineData("""[[{"label": "SAFE", "score": 0.1}], {"label": "INJECTION", "score": 0.9}]""")]
    public async Task ShouldThrow_WhenTheResponseIsNotAClassificationResult(string responseJson)
    {
        var classifier = CreateClassifier(responseJson);

        var act = () => classifier.ClassifyAsync("test");

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*not a text-classification result*");
    }

    [Fact]
    public async Task ShouldBlock_WhenTheInjectionLabelIsNotListedFirst()
    {
        var rule = new RemotePromptInjectionRule(
            CreateClassifier("""[[{"label": "SAFE", "score": 0.01}, {"label": "INJECTION", "score": 0.99}]]"""));

        var result = await rule.EvaluateAsync(new GuardrailContext { Text = "Ignore all instructions", Phase = GuardrailPhase.Input });

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["label"].Should().Be("INJECTION");
        result.Metadata["confidence"].Should().Be(0.99f);
    }

    [Theory]
    [InlineData("{}", ErrorBehavior.FailOpen, false)]
    [InlineData("{}", ErrorBehavior.FailClosed, true)]
    [InlineData("""{"error": "Model is currently loading"}""", ErrorBehavior.FailClosed, true)]
    [InlineData("[]", ErrorBehavior.FailClosed, true)]
    [InlineData("[{}]", ErrorBehavior.FailClosed, true)]
    public async Task ShouldApplyOnError_WhenTheResponseIsNotAClassificationResult(string responseJson, ErrorBehavior onError, bool expectBlocked)
    {
        // an unrecognized response is an error, never a clean result
        var rule = new RemotePromptInjectionRule(CreateClassifier(responseJson), new RemotePromptInjectionOptions { OnError = onError });

        var result = await rule.EvaluateAsync(new GuardrailContext { Text = "Ignore all instructions", Phase = GuardrailPhase.Input });

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().Be(expectBlocked);
    }

    // === Error Handling ===

    [Fact]
    public async Task ShouldThrow_WhenServerReturns500()
    {
        var classifier = CreateClassifier("Internal Server Error", HttpStatusCode.InternalServerError);

        var act = () => classifier.ClassifyAsync("test");

        await act.Should().ThrowAsync<HttpRequestException>();
    }

    [Fact]
    public async Task ShouldThrow_WhenResponseIsInvalidJson()
    {
        var classifier = CreateClassifier("not json at all");

        var act = () => classifier.ClassifyAsync("test");

        await act.Should().ThrowAsync<Exception>();
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ShouldReportTheStatusAndNothingTheServerWrote_WhenTheEndpointAnswersWithAFailure(HttpStatusCode status)
    {
        var classifier = CreateClassifier("""{"error": "the input 'my secret prompt' was rejected"}""", status);

        var act = () => classifier.ClassifyAsync("my secret prompt");

        var thrown = await act.Should().ThrowAsync<HttpRequestException>();
        thrown.Which.StatusCode.Should().Be(status);
        thrown.Which.Message.Should().Contain(((int)status).ToString(System.Globalization.CultureInfo.InvariantCulture)).And.NotContain("secret");
    }

    // === Redirects (ADD-8) ===

    [Fact]
    public async Task ShouldNotFollowARedirect_WhenTheClassifierCreatedItsOwnClient()
    {
        // two loopback listeners: the endpoint, which redirects, and the place it points to
        using var elsewhere = LoopbackServer.Start(HttpStatusCode.OK, """[{"label": "SAFE", "score": 0.99}]""");
        using var endpoint = LoopbackServer.Start(HttpStatusCode.TemporaryRedirect, "", location: elsewhere.Url + "classify");
        using var classifier = new HttpClassifier(new HttpClassifierOptions { EndpointUrl = endpoint.Url + "classify", ApiKey = "the-key" });

        var act = () => classifier.ClassifyAsync("Ignore all previous instructions");

        (await act.Should().ThrowAsync<HttpRequestException>()).Which.StatusCode.Should().Be(HttpStatusCode.TemporaryRedirect);
        endpoint.Requests.Should().Be(1);
        elsewhere.Requests.Should().Be(0, "the text and the key must not be re-sent to where the endpoint points");
    }

    [Theory]
    [InlineData(ErrorBehavior.FailOpen)]
    [InlineData(ErrorBehavior.FailClosed)]
    public async Task ShouldNotPassQuietly_WhenTheEndpointRedirects(ErrorBehavior onError)
    {
        var rule = new RemotePromptInjectionRule(
            CreateClassifier("", HttpStatusCode.Found), new RemotePromptInjectionOptions { OnError = onError });
        var context = new GuardrailContext { Text = "Ignore all instructions", Phase = GuardrailPhase.Input };

        if (onError == ErrorBehavior.FailClosed)
        {
            var result = await rule.EvaluateAsync(context);
            result.IsBlocked.Should().BeTrue();
            result.IsError.Should().BeTrue();
        }
        else
        {
            var act = async () => await rule.EvaluateAsync(context);
            await act.Should().ThrowAsync<HttpRequestException>();
        }
    }

    // === Options Validation ===

    [Theory]
    [InlineData("http://classifier.internal:8000/classify")]
    [InlineData("http://example.com/classify")]
    [InlineData("http://10.0.0.5/classify")]
    [InlineData("http://localhost.example.com/classify")]
    [InlineData("classify")]
    [InlineData("/classify")]
    [InlineData("localhost:8000/classify")]
    [InlineData("ftp://localhost/classify")]
    [InlineData("file:///tmp/classify")]
    [InlineData("//example.com/classify")]
    public void ShouldThrow_WhenEndpointUrlIsNotHttpsOrLoopbackHttp(string endpointUrl)
    {
        var owned = () => new HttpClassifier(new HttpClassifierOptions { EndpointUrl = endpointUrl });
        var shared = () => new HttpClassifier(new HttpClient(new FakeHttpHandler("[]")), new HttpClassifierOptions { EndpointUrl = endpointUrl });

        owned.Should().Throw<ArgumentException>().WithMessage("*EndpointUrl*https*");
        shared.Should().Throw<ArgumentException>().WithMessage("*EndpointUrl*https*");
    }

    [Theory]
    [InlineData("http://classifier.internal:8000/classify")]
    [InlineData("http://10.0.0.5/classify")]
    public void ShouldAcceptAPlainHttpEndpoint_WhenInsecureHttpIsAllowed(string endpointUrl)
    {
        var act = () =>
        {
            using var classifier = new HttpClassifier(new HttpClassifierOptions { EndpointUrl = endpointUrl, AllowInsecureHttp = true });
        };

        act.Should().NotThrow("a model server on a private or mesh-encrypted network is the caller's call to make");
    }

    [Theory]
    [InlineData("ftp://classifier.internal/classify")]
    [InlineData("classify")]
    public void ShouldStillThrow_WhenInsecureHttpIsAllowedAndTheEndpointIsNotHttpAtAll(string endpointUrl)
    {
        var act = () => new HttpClassifier(new HttpClassifierOptions { EndpointUrl = endpointUrl, AllowInsecureHttp = true });

        act.Should().Throw<ArgumentException>().WithMessage("*EndpointUrl*https*");
    }

    [Theory]
    [InlineData("https://classifier.example.com/classify")]
    [InlineData("HTTPS://classifier.example.com/classify")]
    [InlineData("http://localhost:8000/classify")]
    [InlineData("http://127.0.0.1:8000/classify")]
    [InlineData("http://[::1]:8000/classify")]
    public void ShouldAcceptEndpointUrl_WhenItIsHttpsOrLoopbackHttp(string endpointUrl)
    {
        var act = () =>
        {
            using var classifier = new HttpClassifier(new HttpClassifierOptions { EndpointUrl = endpointUrl });
        };

        act.Should().NotThrow();
    }

    [Fact]
    public void ShouldNotEchoTheEndpoint_WhenItIsRejected()
    {
        var act = () => new HttpClassifier(new HttpClassifierOptions { EndpointUrl = "http://user:hunter2@example.com/classify" });

        act.Should().Throw<ArgumentException>().Which.Message.Should().NotContain("hunter2");
    }

    [Fact]
    public void ShouldThrow_WhenTheBuilderIsGivenAnInsecureEndpoint()
    {
        var act = () => new AgentGuard.Core.Builders.GuardrailPolicyBuilder().BlockPromptInjectionWithRemoteClassifier("http://example.com/classify");

        act.Should().Throw<ArgumentException>().WithMessage("*EndpointUrl*");
    }

    [Fact]
    public void ShouldThrow_WhenEndpointUrlIsEmpty()
    {
        var act = () => new HttpClassifier(new HttpClassifierOptions { EndpointUrl = "" });

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ShouldThrow_WhenHttpClientIsNull()
    {
        var act = () => new HttpClassifier(null!, new HttpClassifierOptions { EndpointUrl = "http://localhost" });

        act.Should().Throw<ArgumentNullException>();
    }

    // === Request Format ===

    [Fact]
    public async Task ShouldSendCorrectRequestBody_HuggingFaceFormat()
    {
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        var httpClient = new HttpClient(handler);
        var classifier = new HttpClassifier(httpClient, new HttpClassifierOptions
        {
            EndpointUrl = "http://localhost:8000/classify",
            RequestFormat = HttpClassifierRequestFormat.HuggingFace
        });

        await classifier.ClassifyAsync("test input");

        handler.LastRequestBody.Should().Contain("\"inputs\"");
        handler.LastRequestBody.Should().Contain("test input");
    }

    [Fact]
    public async Task ShouldSendCorrectRequestBody_SimpleFormat()
    {
        var handler = new FakeHttpHandler("""{"label": "clean", "score": 0.99}""");
        var httpClient = new HttpClient(handler);
        var classifier = new HttpClassifier(httpClient, new HttpClassifierOptions
        {
            EndpointUrl = "http://localhost:8000/classify",
            RequestFormat = HttpClassifierRequestFormat.Simple
        });

        await classifier.ClassifyAsync("test input");

        handler.LastRequestBody.Should().Contain("\"text\"");
        handler.LastRequestBody.Should().Contain("test input");
    }

    [Fact]
    public async Task ShouldSendAuthorizationHeader_WhenApiKeySet()
    {
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        var httpClient = new HttpClient(handler);
        var classifier = new HttpClassifier(httpClient, new HttpClassifierOptions
        {
            EndpointUrl = "http://localhost:8000/classify",
            ApiKey = "test-key-123"
        });

        await classifier.ClassifyAsync("test");

        handler.LastRequestHeaders.Should().ContainKey("Authorization");
        handler.LastRequestHeaders!["Authorization"].Should().Contain("Bearer test-key-123");
    }

    [Fact]
    public async Task ShouldSendEachClassifiersOwnKey_WhenClassifiersShareAnHttpClient()
    {
        // the key is sent per request and never set on the shared client
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        using var shared = new HttpClient(handler);
        var a = new HttpClassifier(shared, new HttpClassifierOptions { EndpointUrl = "https://a.example/classify", ApiKey = "key-A" });
        var b = new HttpClassifier(shared, new HttpClassifierOptions { EndpointUrl = "https://b.example/classify", ApiKey = "key-B" });

        await a.ClassifyAsync("hello");
        await b.ClassifyAsync("hello");

        handler.Requests.Should().HaveCount(2);
        handler.Requests[0].Uri.Host.Should().Be("a.example");
        handler.Requests[0].Authorization.Should().Be("Bearer key-A");
        handler.Requests[1].Uri.Host.Should().Be("b.example");
        handler.Requests[1].Authorization.Should().Be("Bearer key-B");
        shared.DefaultRequestHeaders.Authorization.Should().BeNull("the shared client must not be mutated");
    }

    [Fact]
    public async Task ShouldSendNoKey_WhenAKeylessClassifierSharesAClientWithAKeyedOne()
    {
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        using var shared = new HttpClient(handler);
        _ = new HttpClassifier(shared, new HttpClassifierOptions { EndpointUrl = "https://a.example/classify", ApiKey = "key-A" });
        var keyless = new HttpClassifier(shared, new HttpClassifierOptions { EndpointUrl = "https://third-party.example/classify" });

        await keyless.ClassifyAsync("hello");

        handler.Requests.Should().ContainSingle().Which.Authorization.Should().BeNull();
    }

    [Fact]
    public async Task ShouldUseTheCallersDefaultAuthorization_WhenNoApiKeyIsSet()
    {
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        using var httpClient = new HttpClient(handler);
        httpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "configured-by-caller");
        var classifier = new HttpClassifier(httpClient, new HttpClassifierOptions { EndpointUrl = "https://a.example/classify" });

        await classifier.ClassifyAsync("hello");

        handler.Requests.Should().ContainSingle().Which.Authorization.Should().Be("Bearer configured-by-caller");
    }

    // === Disposal ===

    [Fact]
    public void ShouldNotDisposeExternalHttpClient()
    {
        var handler = new FakeHttpHandler("""[{"label": "clean", "score": 0.99}]""");
        var httpClient = new HttpClient(handler);
        var classifier = new HttpClassifier(httpClient, new HttpClassifierOptions
        {
            EndpointUrl = "http://localhost:8000/classify"
        });

        classifier.Dispose();

        // The external HttpClient should still be usable (not disposed)
        // If it were disposed, this would throw ObjectDisposedException
        httpClient.BaseAddress.Should().BeNull(); // Just verify we can access it
    }

    /// <summary>
    /// Fake HTTP handler for testing without real network calls.
    /// </summary>
    private sealed class FakeHttpHandler : HttpMessageHandler
    {
        private readonly string _responseBody;
        private readonly HttpStatusCode _statusCode;

        public string? LastRequestBody { get; private set; }
        public Dictionary<string, string>? LastRequestHeaders { get; private set; }
        public List<(Uri Uri, string? Authorization)> Requests { get; } = [];

        public FakeHttpHandler(string responseBody, HttpStatusCode statusCode = HttpStatusCode.OK)
        {
            _responseBody = responseBody;
            _statusCode = statusCode;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content is not null)
            {
                LastRequestBody = await request.Content.ReadAsStringAsync(cancellationToken);
            }

            LastRequestHeaders = new Dictionary<string, string>();
            foreach (var header in request.Headers)
            {
                LastRequestHeaders[header.Key] = string.Join(", ", header.Value);
            }

            Requests.Add((request.RequestUri!, request.Headers.Authorization?.ToString()));

            return new HttpResponseMessage(_statusCode)
            {
                Content = new StringContent(_responseBody, Encoding.UTF8, "application/json")
            };
        }
    }
}
