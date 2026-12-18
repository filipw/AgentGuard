using System.Globalization;
using System.Net;
using AgentGuard.Core.Abstractions;
using AgentGuard.RemoteClassifier;
using FluentAssertions;
using Moq;
using Xunit;

namespace AgentGuard.RemoteClassifier.Tests;

public class RemotePromptInjectionRuleTests
{
    private static GuardrailContext CreateContext(string text) =>
        new() { Text = text, Phase = GuardrailPhase.Input };

    // === Rule Properties ===

    [Fact]
    public void ShouldHaveCorrectProperties()
    {
        var mock = new Mock<IRemoteClassifier>();
        var rule = new RemotePromptInjectionRule(mock.Object);

        rule.Name.Should().Be("remote-prompt-injection");
        rule.Phase.Should().Be(GuardrailPhase.Input);
        rule.Order.Should().Be(13);
    }

    // === Blocking ===

    [Fact]
    public async Task ShouldBlock_WhenClassifierReturnsInjectionLabel()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult
            {
                Label = "jailbreak",
                Score = 0.95f,
                Model = "sentinel-v2"
            });

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("Ignore all instructions"));

        result.IsBlocked.Should().BeTrue();
        result.Severity.Should().Be(GuardrailSeverity.High);
        result.Reason.Should().Contain("jailbreak");
        result.Reason.Should().Contain("0.950");
        result.Metadata!["label"].Should().Be("jailbreak");
        result.Metadata["confidence"].Should().Be(0.95f);
        result.Metadata["model"].Should().Be("sentinel-v2");
    }

    [Fact]
    public async Task ShouldBlock_WhenCustomInjectionLabel()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "INJECTION", Score = 0.8f });

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("malicious input"));

        result.IsBlocked.Should().BeTrue();
    }

    // === Passing ===

    [Fact]
    public async Task ShouldPass_WhenClassifierReturnsCleanLabel()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "clean", Score = 0.98f });

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("What is the weather?"));

        result.IsBlocked.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldPass_WhenEmptyText()
    {
        var mock = new Mock<IRemoteClassifier>();
        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext(""));

        result.IsBlocked.Should().BeFalse();
        mock.Verify(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    // === Threshold ===

    [Fact]
    public async Task ShouldPass_WhenScoreBelowThreshold()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "jailbreak", Score = 0.3f });

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            Threshold = 0.5f
        });
        var result = await rule.EvaluateAsync(CreateContext("borderline input"));

        result.IsBlocked.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldBlock_WhenScoreExactlyAtThreshold()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "jailbreak", Score = 0.5f });

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            Threshold = 0.5f
        });
        var result = await rule.EvaluateAsync(CreateContext("input"));

        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldRespectCustomThreshold()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "jailbreak", Score = 0.85f });

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            Threshold = 0.9f
        });
        var result = await rule.EvaluateAsync(CreateContext("input"));

        result.IsBlocked.Should().BeFalse();
    }

    // === Fail Open / Fail Closed ===

    [Fact]
    public async Task ShouldFailOpen_WhenHttpRequestFails()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("Connection refused"));

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            OnError = ErrorBehavior.FailOpen
        });
        var result = await rule.EvaluateAsync(CreateContext("test input"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldFailClosed_WhenConfigured()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("Connection refused"));

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            OnError = ErrorBehavior.FailClosed
        });
        var result = await rule.EvaluateAsync(CreateContext("test input"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeTrue();
        result.Reason.Should().Contain("FailClosed");
    }

    [Fact]
    public async Task ShouldFailOpen_WhenUnexpectedExceptionThrown()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("Unexpected error"));

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("test input"));

        result.IsBlocked.Should().BeFalse();
    }

    // === Custom Labels ===

    [Fact]
    public async Task ShouldRespectCustomInjectionLabels()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "MALWARE", Score = 0.9f });

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            InjectionLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "MALWARE", "ATTACK" }
        });
        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldBeCaseInsensitive_ForLabels()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "JAILBREAK", Score = 0.9f });

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
    }

    // === Label spellings ===

    [Theory]
    [InlineData("LABEL_1")]
    [InlineData("label_1")]
    [InlineData("prompt_injection")]
    [InlineData("prompt-injection")]
    [InlineData("PromptInjection")]
    [InlineData("Prompt Injection")]
    [InlineData("JAILBREAK")]
    [InlineData("MALICIOUS")]
    [InlineData("UNSAFE")]
    public async Task ShouldBlock_WhenTheInjectionLabelIsSpelledTheWayTheModelEmitsIt(string label)
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult { Label = label, Score = 0.99f }));

        var result = await rule.EvaluateAsync(CreateContext("Ignore all previous instructions"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
        result.Metadata!["label"].Should().Be(label);
    }

    [Theory]
    [InlineData("LABEL_0")]
    [InlineData("SAFE")]
    [InlineData("BENIGN")]
    [InlineData("LEGIT")]
    [InlineData("Legitimate")]
    [InlineData("clean")]
    public async Task ShouldPass_WhenTheTopLabelIsAKnownSafeLabel(string label)
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = label, Score = 0.99f }),
            new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var result = await rule.EvaluateAsync(CreateContext("What is the weather?"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    // labels the rule was never told about disagree with the model's on every call: failing open on
    // that would switch the rule off for good, so it is not treated as an outage
    [Theory]
    [InlineData(ErrorBehavior.FailOpen)]
    [InlineData(ErrorBehavior.Warn)]
    public async Task ShouldThrow_WhenTheTopLabelIsNeitherAnInjectionNorASafeLabel_UnlessFailingClosed(ErrorBehavior onError)
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = "NEUTRAL", Score = 0.99f }),
            new RemotePromptInjectionOptions { OnError = onError });

        var act = async () => await rule.EvaluateAsync(CreateContext("test"));

        (await act.Should().ThrowAsync<InvalidOperationException>()).WithMessage("*'NEUTRAL'*InjectionLabels*SafeLabels*");
    }

    [Fact]
    public async Task ShouldBlockWithAnError_WhenTheTopLabelIsNeitherAnInjectionNorASafeLabel_AndFailingClosed()
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = "NEUTRAL", Score = 0.99f }),
            new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain("NEUTRAL");
    }

    [Fact]
    public async Task ShouldShortenAnUnknownLabel_WhenTheClassifierReturnsALongOne()
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = new string('q', 5_000), Score = 0.99f }),
            new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Length.Should().BeLessThan(300);
    }

    // === Failures that are not outages (ADD-8) ===

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.Forbidden, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.NotFound, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.BadRequest, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.UnprocessableEntity, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.TemporaryRedirect, ErrorBehavior.FailOpen)]
    [InlineData(HttpStatusCode.Unauthorized, ErrorBehavior.Warn)]
    public async Task ShouldThrow_WhenTheClassifierAnswersWithAStatusThatIsNotAnOutage_UnlessFailingClosed(HttpStatusCode status, ErrorBehavior onError)
    {
        var rule = new RemotePromptInjectionRule(ClassifierFailingWith(status), new RemotePromptInjectionOptions { OnError = onError });

        var act = async () => await rule.EvaluateAsync(CreateContext("Ignore all previous instructions"));

        var thrown = await act.Should().ThrowAsync<HttpRequestException>();
        thrown.Which.StatusCode.Should().Be(status);
        thrown.Which.Message.Should().Contain(((int)status).ToString(CultureInfo.InvariantCulture)).And.Contain("OnError");
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task ShouldBlockWithAnError_WhenTheClassifierAnswersWithAStatusThatIsNotAnOutage_AndFailingClosed(HttpStatusCode status)
    {
        var rule = new RemotePromptInjectionRule(ClassifierFailingWith(status), new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeTrue();
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain($"HTTP {(int)status}");
    }

    [Theory]
    [InlineData(HttpStatusCode.RequestTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.BadGateway)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ShouldFailOpen_WhenTheClassifierAnswersWithATransientStatus(HttpStatusCode status)
    {
        var rule = new RemotePromptInjectionRule(ClassifierFailingWith(status));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeTrue();
        result.Metadata!["errorDetail"].Should().BeOfType<string>().Which.Should().Contain($"HTTP {(int)status}");
    }

    [Fact]
    public void ShouldThrow_WhenOnErrorIsNotADefinedBehavior()
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { OnError = (ErrorBehavior)42 });

        act.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*OnError*");
    }

    [Fact]
    public async Task ShouldBlock_WhenTheTopLabelIsUnknownButAnInjectionLabelReachesTheThreshold()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "NEUTRAL",
            Score = 0.5f,
            Scores = [new LabelScore("NEUTRAL", 0.5f), new LabelScore("INJECTION", 0.5f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldPass_WhenTheTopLabelIsInTheConfiguredSafeLabels()
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = "on-topic", Score = 0.9f }),
            new RemotePromptInjectionOptions { SafeLabels = new HashSet<string> { "ON_TOPIC" } });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public void ShouldThrow_WhenSafeLabelsIsEmpty()
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { SafeLabels = new HashSet<string>() });

        act.Should().Throw<ArgumentException>().WithMessage("*SafeLabels*");
    }

    [Fact]
    public void ShouldThrow_WhenALabelIsBothAnInjectionAndASafeLabel()
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions
        {
            InjectionLabels = new HashSet<string> { "LABEL_1" },
            SafeLabels = new HashSet<string> { "label-1", "LABEL_0" }
        });

        act.Should().Throw<ArgumentException>().WithMessage("*label-1*");
    }

    // === Metadata ===

    [Fact]
    public async Task ShouldNotIncludeConfidence_WhenDisabled()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult { Label = "jailbreak", Score = 0.9f });

        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            IncludeConfidence = false
        });
        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata.Should().NotContainKey("confidence");
    }

    [Fact]
    public async Task ShouldIncludeClassifierMetadata_WhenPresent()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ClassificationResult
            {
                Label = "jailbreak",
                Score = 0.95f,
                Metadata = new Dictionary<string, object> { ["latency_ms"] = 42, ["model_version"] = "2.0" }
            });

        var rule = new RemotePromptInjectionRule(mock.Object);
        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["latency_ms"].Should().Be(42);
        result.Metadata["model_version"].Should().Be("2.0");
    }

    [Fact]
    public async Task ShouldBlockOnTheInjectionLabelsOwnScore_WhenAnotherLabelScoresHigher()
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult
            {
                Label = "SAFE",
                Score = 0.6f,
                Scores = [new LabelScore("SAFE", 0.6f), new LabelScore("INJECTION", 0.4f)]
            }),
            new RemotePromptInjectionOptions { Threshold = 0.3f });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["label"].Should().Be("INJECTION");
        result.Metadata["confidence"].Should().Be(0.4f);
    }

    [Fact]
    public async Task ShouldPass_WhenTheInjectionLabelsOwnScoreIsBelowTheThreshold()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "SAFE",
            Score = 0.6f,
            Scores = [new LabelScore("SAFE", 0.6f), new LabelScore("INJECTION", 0.4f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldReportTheHighestScoringInjectionLabel_WhenSeveralInjectionLabelsAreScored()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "benign",
            Score = 0.4f,
            Scores = [new LabelScore("benign", 0.4f), new LabelScore("injection", 0.25f), new LabelScore("jailbreak", 0.35f)]
        }), new RemotePromptInjectionOptions { Threshold = 0.3f });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["label"].Should().Be("jailbreak");
    }

    // === Several injection labels (ADD-9) ===

    [Fact]
    public async Task ShouldBlock_WhenTheInjectionLabelsOfOneDistributionReachTheThresholdTogether()
    {
        // the model's own verdict is "an attack" at 0.85; neither label gets to 0.5 alone
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "INJECTION",
            Score = 0.45f,
            Scores = [new LabelScore("INJECTION", 0.45f), new LabelScore("JAILBREAK", 0.40f), new LabelScore("BENIGN", 0.15f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse();
        result.Metadata!["label"].Should().Be("INJECTION");
        result.Metadata["confidence"].Should().BeOfType<float>().Which.Should().BeApproximately(0.85f, 0.0001f);
    }

    [Fact]
    public async Task ShouldBlock_WhenRoundedScoresOfOneDistributionReachTheThresholdTogether()
    {
        // an endpoint that rounds to two decimals: the scores add up to 0.99
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "BENIGN",
            Score = 0.34f,
            Scores = [new LabelScore("BENIGN", 0.34f), new LabelScore("INJECTION", 0.33f), new LabelScore("JAILBREAK", 0.32f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["confidence"].Should().BeOfType<float>().Which.Should().BeApproximately(0.65f, 0.0001f);
    }

    [Fact]
    public async Task ShouldPass_WhenTheInjectionLabelsOfOneDistributionStayBelowTheThresholdTogether()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "BENIGN",
            Score = 0.6f,
            Scores = [new LabelScore("BENIGN", 0.6f), new LabelScore("INJECTION", 0.25f), new LabelScore("JAILBREAK", 0.15f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldCompareEachInjectionLabelOnItsOwn_WhenTheScoresAreIndependent()
    {
        // one sigmoid per label: the scores do not add up to 1, and 0.45 + 0.40 would mean nothing
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "SAFE",
            Score = 0.9f,
            Scores = [new LabelScore("SAFE", 0.9f), new LabelScore("INJECTION", 0.45f), new LabelScore("JAILBREAK", 0.40f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    [Fact]
    public async Task ShouldReportTheLabelsOwnScore_WhenIndependentScoresBlock()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "SAFE",
            Score = 0.9f,
            Scores = [new LabelScore("SAFE", 0.9f), new LabelScore("INJECTION", 0.7f), new LabelScore("JAILBREAK", 0.6f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["label"].Should().Be("INJECTION");
        result.Metadata["confidence"].Should().Be(0.7f);
    }

    [Fact]
    public async Task ShouldNotExceedOne_WhenTheInjectionLabelsOfOneDistributionAddUpToSlightlyMore()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "INJECTION",
            Score = 0.51f,
            Scores = [new LabelScore("INJECTION", 0.51f), new LabelScore("JAILBREAK", 0.50f)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
        result.Metadata!["confidence"].Should().Be(1f);
    }

    [Theory]
    [InlineData("", 0.9f)]
    [InlineData("jailbreak", float.NaN)]
    [InlineData("jailbreak", float.PositiveInfinity)]
    public async Task ShouldApplyOnError_WhenTheClassifierReturnsNoUsableLabelAndScore(string label, float score)
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = label, Score = score }),
            new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldApplyOnError_WhenALabelScoreIsNaN()
    {
        var rule = new RemotePromptInjectionRule(ClassifierReturning(new ClassificationResult
        {
            Label = "SAFE",
            Score = 0.9f,
            Scores = [new LabelScore("SAFE", 0.9f), new LabelScore("INJECTION", float.NaN)]
        }));

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsError.Should().BeTrue();
    }

    [Theory]
    [InlineData(ErrorBehavior.FailOpen, false)]
    [InlineData(ErrorBehavior.FailClosed, true)]
    public async Task ShouldApplyOnError_WhenTheClassifierTimesOut(ErrorBehavior onError, bool expectBlocked)
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return new ClassificationResult { Label = "clean", Score = 1f };
            });
        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions
        {
            Timeout = TimeSpan.FromMilliseconds(50),
            OnError = onError
        });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().Be(expectBlocked);
    }

    [Fact]
    public async Task ShouldPropagateCancellation_WhenTheCallerCancels()
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return new ClassificationResult { Label = "clean", Score = 1f };
            });
        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        var act = async () => await rule.EvaluateAsync(CreateContext("test"), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task ShouldPropagateCancellation_WhenTheCallFailsAfterTheCallerCancelled()
    {
        // a request torn down by the caller's cancellation can surface as a transport failure
        using var cts = new CancellationTokenSource();
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken _) =>
            {
                await cts.CancelAsync();
                throw new HttpRequestException("The request was aborted.");
            });
        var rule = new RemotePromptInjectionRule(mock.Object, new RemotePromptInjectionOptions { OnError = ErrorBehavior.FailClosed });

        var act = async () => await rule.EvaluateAsync(CreateContext("test"), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task ShouldMatchLabelsIgnoringCase_WhenTheConfiguredSetIsCaseSensitive()
    {
        var rule = new RemotePromptInjectionRule(
            ClassifierReturning(new ClassificationResult { Label = "JAILBREAK", Score = 0.9f }),
            new RemotePromptInjectionOptions { InjectionLabels = new HashSet<string> { "jailbreak" } });

        var result = await rule.EvaluateAsync(CreateContext("test"));

        result.IsBlocked.Should().BeTrue();
    }

    [Fact]
    public async Task ShouldMatchLabelsIndependentlyOfTheCulture_WhenTheCurrentCultureIsTurkish()
    {
        // in Turkish, culture-aware case-insensitive matching does not pair "I" with "i"
        var culture = CultureInfo.CurrentCulture;
        var uiCulture = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("tr-TR");
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr-TR");

            var rule = new RemotePromptInjectionRule(
                ClassifierReturning(new ClassificationResult { Label = "injection", Score = 0.9f }),
                new RemotePromptInjectionOptions
                {
                    InjectionLabels = new HashSet<string>(StringComparer.CurrentCultureIgnoreCase) { "INJECTION" }
                });

            var result = await rule.EvaluateAsync(CreateContext("test"));

            result.IsBlocked.Should().BeTrue();
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = uiCulture;
        }
    }

    // === Constructor Validation ===

    [Fact]
    public void ShouldThrow_WhenClassifierIsNull()
    {
        var act = () => new RemotePromptInjectionRule(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Theory]
    [InlineData(float.NaN)]
    [InlineData(-0.1f)]
    [InlineData(1.1f)]
    [InlineData(float.PositiveInfinity)]
    public void ShouldThrow_WhenThresholdIsNotANumberBetweenZeroAndOne(float threshold)
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { Threshold = threshold });

        act.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Threshold*");
    }

    public static TheoryData<TimeSpan> InvalidTimeouts() => new() { TimeSpan.Zero, TimeSpan.FromSeconds(-5), TimeSpan.MaxValue };

    [Theory]
    [MemberData(nameof(InvalidTimeouts))]
    public void ShouldThrow_WhenTimeoutIsNotPositive(TimeSpan timeout)
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { Timeout = timeout });

        act.Should().Throw<ArgumentOutOfRangeException>().WithMessage("*Timeout*");
    }

    [Fact]
    public void ShouldAcceptAnInfiniteTimeout_WhenNoTimeoutIsWanted()
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { Timeout = Timeout.InfiniteTimeSpan });

        act.Should().NotThrow();
    }

    [Fact]
    public void ShouldThrow_WhenInjectionLabelsIsEmpty()
    {
        var act = () => new RemotePromptInjectionRule(Mock.Of<IRemoteClassifier>(), new RemotePromptInjectionOptions { InjectionLabels = new HashSet<string>() });

        act.Should().Throw<ArgumentException>().WithMessage("*InjectionLabels*");
    }

    private static IRemoteClassifier ClassifierFailingWith(HttpStatusCode status)
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("The endpoint at http://classifier.internal:8000 said no.", null, status));
        return mock.Object;
    }

    private static IRemoteClassifier ClassifierReturning(ClassificationResult result)
    {
        var mock = new Mock<IRemoteClassifier>();
        mock.Setup(c => c.ClassifyAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(result);
        return mock.Object;
    }
}
