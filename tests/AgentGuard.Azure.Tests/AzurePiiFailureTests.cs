using System.Net;
using System.Text;
using AgentGuard.Azure.Pii;
using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Builders;
using AgentGuard.Core.Guardrails;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using TasmanianDevil;
using TasmanianDevil.Azure;
using Xunit;

namespace AgentGuard.Azure.Tests;

/// <summary>
/// What the Azure-backed PII rule reports when Azure AI Language could not analyze the text. Failing
/// open is an explicit choice, and only an outage (a transport failure, a 429 or 5xx, a timeout) is
/// ridden out; a long text is analyzed whole or not at all.
/// </summary>
public class AzurePiiFailureTests
{
    private const string TextWithNameAndEmail = "John Smith's email is john@example.com";

    private static GuardrailContext Context(string text) => new() { Text = text, Phase = GuardrailPhase.Input };

    private static IGuardrailRule Rule(HttpMessageHandler handler, bool failOpen = true, Action<Exception>? onError = null)
    {
        var azureOptions = new AzurePiiOptions
        {
            SupportedEntities = [PiiEntities.Person],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            FailOpen = failOpen,
            OnError = onError,
            MaxRetries = 0,
        };

        return new GuardrailPolicyBuilder()
            .RedactPiiWithAzure(new AzurePiiClient(new HttpClient(handler), azureOptions), azureOptions)
            .Build()
            .Rules.Single();
    }

    private static string Words(int length)
    {
        var words = new[] { "the", "meeting", "notes", "cover", "budget", "planning", "for", "next", "quarter" };
        var builder = new StringBuilder(length + 16);
        for (var i = 0; builder.Length < length; i++)
            builder.Append(words[i % words.Length]).Append(' ');

        return builder.ToString(0, length);
    }

    [Fact]
    public async Task EvaluateAsync_ShouldReportAnErrorAndKeepLocalRedactions_WhenAzureCannotBeReached()
    {
        var rule = Rule(LambdaHttpHandler.Unreachable());

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeFalse();
        result.ModifiedText.Should().Be("John Smith's email is <EMAIL_ADDRESS>");
        result.Metadata!["error"].Should().Be(true);
        result.Metadata["errorDetail"].Should().BeOfType<string>().Which.Should().Contain("No connection could be made");
    }

    [Fact]
    public async Task EvaluateAsync_ShouldReportAnError_WhenAzureCannotBeReachedAndNothingElseIsFound()
    {
        var rule = Rule(LambdaHttpHandler.Unreachable());

        var result = await rule.EvaluateAsync(Context("John Smith called"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeFalse();
        result.IsModified.Should().BeFalse();
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task EvaluateAsync_ShouldReportAnError_WhenAzureIsOverloadedAndTheRuleFailsOpen(HttpStatusCode status)
    {
        var rule = Rule(new FakeAzureLanguage(_ => new HttpResponseMessage(status)));

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeFalse();
        result.ModifiedText.Should().Be("John Smith's email is <EMAIL_ADDRESS>");
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task EvaluateAsync_ShouldThrow_WhenAzureRejectsTheRequestAndTheRuleFailsOpen(HttpStatusCode status)
    {
        // a wrong key or endpoint will not go away: failing open on it would switch the detection off for good
        var rule = Rule(new FakeAzureLanguage(_ => new HttpResponseMessage(status)));

        var act = async () => await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.StatusCode.Should().Be(status);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task EvaluateAsync_ShouldBlockWithAnError_WhenAzureAnswersWithAFailureStatus(HttpStatusCode status)
    {
        var rule = Rule(new FakeAzureLanguage(_ => new HttpResponseMessage(status)), failOpen: false);

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        result.IsModified.Should().BeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EvaluateAsync_ShouldNeverPassADocumentAzureRejected(bool failOpen)
    {
        const string serviceText = "Invalid document in request.";
        var rule = Rule(
            new FakeAzureLanguage(_ => LambdaHttpHandler.Json(
                $$"""
                { "kind": "PiiEntityRecognitionResults", "results": { "documents": [], "errors": [
                    { "id": "1", "error": { "code": "InvalidArgument", "message": "{{serviceText}}" } }
                ] } }
                """)),
            failOpen);

        if (failOpen)
        {
            var act = async () => await rule.EvaluateAsync(Context(TextWithNameAndEmail));
            await act.Should().ThrowAsync<AzurePiiException>();
            return;
        }

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();

        // the service's free text can quote the document, so only its error code is reported
        var detail = result.Metadata!["errorDetail"].Should().BeOfType<string>().Subject;
        detail.Should().Contain("InvalidArgument").And.NotContain(serviceText);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task EvaluateAsync_ShouldReportAnError_WhenAzureDoesNotAnswerInTime(bool failOpen, bool blocked)
    {
        var azureOptions = new AzurePiiOptions
        {
            SupportedEntities = [PiiEntities.Person],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            Timeout = TimeSpan.FromMilliseconds(50),
            FailOpen = failOpen,
        };
        var rule = new GuardrailPolicyBuilder()
            .RedactPiiWithAzure(new AzurePiiClient(new HttpClient(LambdaHttpHandler.Hanging()), azureOptions), azureOptions)
            .Build()
            .Rules.Single();

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().Be(blocked);
        if (!blocked)
            result.ModifiedText.Should().Be("John Smith's email is <EMAIL_ADDRESS>");
    }

    [Fact]
    public async Task EvaluateAsync_ShouldBlockWithAnError_WhenAzureFailsAndFailOpenIsLeftAtItsDefault()
    {
        var azureOptions = new AzurePiiOptions
        {
            SupportedEntities = [PiiEntities.Person],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            MaxRetries = 0,
        };
        var rule = new GuardrailPolicyBuilder()
            .RedactPiiWithAzure(new AzurePiiClient(new HttpClient(LambdaHttpHandler.Unreachable()), azureOptions), azureOptions)
            .Build()
            .Rules.Single();

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue("an unreachable service must not let unchecked text through unless that was asked for");
        result.IsModified.Should().BeFalse();
    }

    [Fact]
    public async Task EvaluateAsync_ShouldBlockWithAnError_WhenAzureFailsAndFailOpenIsOff()
    {
        var rule = Rule(LambdaHttpHandler.Unreachable(), failOpen: false);

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        result.IsModified.Should().BeFalse();
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain("No connection could be made");
    }

    [Fact]
    public async Task EvaluateAsync_ShouldNotReportAnError_WhenAzureAnswers()
    {
        var rule = Rule(new FakeAzureLanguage());

        var result = await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        result.IsError.Should().BeFalse();
        result.ModifiedText.Should().Be("<PERSON>'s email is <EMAIL_ADDRESS>");
    }

    [Fact]
    public async Task EvaluateAsync_ShouldStillCallTheConfiguredErrorCallback_WhenAzureFails()
    {
        var seen = new List<Exception>();
        var rule = Rule(LambdaHttpHandler.Unreachable(), onError: seen.Add);

        await rule.EvaluateAsync(Context(TextWithNameAndEmail));

        seen.Should().ContainSingle().Which.Should().BeOfType<HttpRequestException>();
    }

    [Fact]
    public async Task EvaluateAsync_ShouldPropagateCancellation_WhenTheCallerCancels()
    {
        using var caller = new CancellationTokenSource();
        var rule = Rule(LambdaHttpHandler.CancelsThenFails(caller));

        var act = async () => await rule.EvaluateAsync(Context(TextWithNameAndEmail), caller.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    // a long text is sent as several documents, five to a request; one request failing means the text
    // was not analyzed, and nothing Azure found in the others is used

    private static string LongText() =>
        "John Smith opened, write to john@example.com. " + Words(30_000) + " John Smith closed.";

    [Fact]
    public async Task EvaluateAsync_ShouldReportAnErrorAndKeepLocalRedactions_WhenOneRequestOfALongTextFails()
    {
        var handler = new FakeAzureLanguage(request => request == 1 ? new HttpResponseMessage(HttpStatusCode.TooManyRequests) : null);
        var rule = Rule(handler);

        var result = await rule.EvaluateAsync(Context(LongText()));

        handler.Requests.Should().Be(2, "the text needs more documents than one request takes");
        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeFalse();
        result.ModifiedText.Should().StartWith("John Smith opened, write to <EMAIL_ADDRESS>. ").And.EndWith(" John Smith closed.");
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain("429");
        result.Metadata["entityTypes"].Should().BeEquivalentTo(new[] { PiiEntities.EmailAddress });
    }

    [Fact]
    public async Task EvaluateAsync_ShouldBlockWithAnError_WhenOneRequestOfALongTextFailsAndFailOpenIsOff()
    {
        var rule = Rule(
            new FakeAzureLanguage(request => request == 1 ? new HttpResponseMessage(HttpStatusCode.TooManyRequests) : null),
            failOpen: false);

        var result = await rule.EvaluateAsync(Context(LongText()));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        result.IsModified.Should().BeFalse();
    }

    [Fact]
    public async Task EvaluateAsync_ShouldNotReportAnError_WhenEveryDocumentOfALongTextIsAnalyzed()
    {
        var handler = new FakeAzureLanguage();
        var rule = Rule(handler);

        var result = await rule.EvaluateAsync(Context(LongText()));

        result.IsError.Should().BeFalse();
        result.ModifiedText.Should().StartWith("<PERSON> opened, write to <EMAIL_ADDRESS>. ").And.EndWith(" <PERSON> closed.");
        handler.RejectedDocuments.Should().Be(0);
    }

    [Fact]
    public async Task RunAsync_ShouldPassTheRedactedTextAndRecordTheError_WhenAzureFailsOpen()
    {
        var azureOptions = new AzurePiiOptions
        {
            SupportedEntities = [PiiEntities.Person],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            FailOpen = true,
            MaxRetries = 0,
        };
        var policy = new GuardrailPolicyBuilder()
            .RedactPiiWithAzure(new AzurePiiClient(new HttpClient(LambdaHttpHandler.Unreachable()), azureOptions), azureOptions)
            .Build();
        var pipeline = new GuardrailPipeline(policy, NullLogger<GuardrailPipeline>.Instance);

        var result = await pipeline.RunAsync(Context(TextWithNameAndEmail));

        result.IsBlocked.Should().BeFalse();
        result.FinalText.Should().Be("John Smith's email is <EMAIL_ADDRESS>");
        result.AllResults.Should().ContainSingle().Which.IsError.Should().BeTrue();
    }
}
