using AgentGuard.Azure.ContentSafety;
using AgentGuard.Azure.PromptShield;
using AgentGuard.Azure.ProtectedMaterial;
using AgentGuard.Core.Builders;
using Azure;
using Azure.AI.ContentSafety;
using FluentAssertions;
using Xunit;

namespace AgentGuard.Azure.Tests;

/// <summary>
/// ADD-4: the limits on one analysis are checked when a client is built, like every other option.
/// </summary>
public class AzureAnalysisLimitsTests
{
    private const string Endpoint = "https://my-resource.cognitiveservices.azure.com";

    public static TheoryData<AzureAnalysisLimits> OutOfRange() => new()
    {
        new AzureAnalysisLimits { MaxRequests = -1 },
        new AzureAnalysisLimits { Timeout = TimeSpan.Zero },
        new AzureAnalysisLimits { Timeout = TimeSpan.FromSeconds(-5) },
        new AzureAnalysisLimits { Timeout = TimeSpan.FromDays(60) },
        new AzureAnalysisLimits { Timeout = TimeSpan.MaxValue },
    };

    public static TheoryData<AzureAnalysisLimits> InRange() => new()
    {
        new AzureAnalysisLimits(),
        new AzureAnalysisLimits { MaxRequests = 0 },
        new AzureAnalysisLimits { MaxRequests = 1 },
        new AzureAnalysisLimits { Timeout = Timeout.InfiniteTimeSpan },
        new AzureAnalysisLimits { Timeout = TimeSpan.FromMilliseconds(1) },
    };

    [Fact]
    public void ShouldDefaultToSixteenRequestsAndThirtySeconds()
    {
        var limits = new AzureAnalysisLimits();

        limits.MaxRequests.Should().Be(16);
        limits.Timeout.Should().Be(TimeSpan.FromSeconds(30));
    }

    [Theory]
    [MemberData(nameof(OutOfRange))]
    public void ShouldRejectLimitsOutOfRange_WhenAClientIsBuilt(AzureAnalysisLimits limits)
    {
        using var http = new HttpClient();
        var sdk = new ContentSafetyClient(new Uri(Endpoint), new AzureKeyCredential("key"));

        var shield = () => new AzurePromptShieldClient(Endpoint, "key", http, limits: limits);
        var material = () => new AzureProtectedMaterialClient(Endpoint, "key", http, limits: limits);
        var contentSafety = () => new AzureContentSafetyClassifier(sdk, limits: limits);
        var shieldBuilder = () => new GuardrailPolicyBuilder().BlockPromptInjectionWithAzurePromptShield(Endpoint, "key", limits: limits);
        var materialBuilder = () => new GuardrailPolicyBuilder().BlockProtectedMaterialWithAzure(Endpoint, "key", limits: limits);

        shield.Should().Throw<ArgumentOutOfRangeException>().WithParameterName(nameof(limits));
        material.Should().Throw<ArgumentOutOfRangeException>().WithParameterName(nameof(limits));
        contentSafety.Should().Throw<ArgumentOutOfRangeException>().WithParameterName(nameof(limits));
        shieldBuilder.Should().Throw<ArgumentOutOfRangeException>();
        materialBuilder.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Theory]
    [MemberData(nameof(InRange))]
    public void ShouldAcceptLimitsInRange_WhenAClientIsBuilt(AzureAnalysisLimits limits)
    {
        using var http = new HttpClient();
        var sdk = new ContentSafetyClient(new Uri(Endpoint), new AzureKeyCredential("key"));

        var shield = () => new AzurePromptShieldClient(Endpoint, "key", http, limits: limits);
        var material = () => new AzureProtectedMaterialClient(Endpoint, "key", http, limits: limits);
        var contentSafety = () => new AzureContentSafetyClassifier(sdk, limits: limits);

        shield.Should().NotThrow();
        material.Should().NotThrow();
        contentSafety.Should().NotThrow();
    }
}
