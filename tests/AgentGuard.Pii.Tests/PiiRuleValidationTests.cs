using System.Reflection;
using AgentGuard.Core.Abstractions;
using FluentAssertions;
using TasmanianDevil;
using TasmanianDevil.Anonymizer.Operators;
using Xunit;

namespace AgentGuard.Pii.Tests;

// options that could only ever fail are refused when the rule is built, not on the first text
public class PiiRuleValidationTests
{
    private static GuardrailContext Context(string text) => new() { Text = text, Phase = GuardrailPhase.Input };

    [Theory]
    [InlineData(-0.1)]
    [InlineData(1.5)]
    [InlineData(double.NaN)]
    public void ShouldThrow_WhenTheScoreThresholdIsNotBetweenZeroAndOne(double threshold)
    {
        var act = () => new PiiRule(new PiiOptions { ScoreThreshold = threshold });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Theory]
    [InlineData("xx")]
    [InlineData("")]
    public void ShouldThrow_WhenACountryIsNotSupported(string country)
    {
        var act = () => new PiiRule(new PiiOptions { Countries = [country] });

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ShouldThrow_WhenNoRecognizerServesTheLanguage()
    {
        // the generic recognizers serve every language; a registry holding only an English one does not
        var analyzer = new TasmanianDevil.Analyzer.AnalyzerEngine(
            new TasmanianDevil.Analyzer.RecognizerRegistry(PiiRecognizers.CreateForCountry("us", "en")));

        var act = () => new PiiRule(new PiiOptions { Language = "de" }, analyzer);

        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void ShouldThrow_WhenTheLanguageIsEmpty(string language)
    {
        var act = () => new PiiRule(new PiiOptions { Language = language });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void ShouldThrow_WhenAnAllowListEntryIsEmpty()
    {
        var act = () => new PiiRule(new PiiOptions { AllowList = ["jane@example.com", ""] });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void ShouldThrow_WhenAnOperatorIsUnknown()
    {
        var act = () => new PiiRule(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("no_such_operator") },
        });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void ShouldThrow_WhenAnOperatorIsMissingAParameter()
    {
        // encrypt without a key would fail on the first detected entity
        var act = () => new PiiRule(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { [PiiEntities.EmailAddress] = new("encrypt") },
        });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void ShouldThrow_WhenTheDefaultOperatorKeyIsWrittenInAnotherCase()
    {
        // "default" would be read as an entity type nothing detects, and every entity would get the
        // built-in replacement instead of the configured operator
        var act = () => new PiiRule(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { ["default"] = new("redact") },
        });

        act.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public async Task ShouldUseTheResolvedEntityNames_WhenTheyAreGivenInAnotherCase()
    {
        var rule = new PiiRule(new PiiOptions { Entities = ["email_address"] });

        var result = await rule.EvaluateAsync(Context("write to jane@example.com or call +1 212 555 0182"));

        result.ModifiedText.Should().Be("write to <EMAIL_ADDRESS> or call +1 212 555 0182");
    }

    [Fact]
    public void WithEntities_ShouldCarryEveryOtherSettingOver()
    {
        var source = FullyConfigured();

        var copy = PiiOptionsCopy.WithEntities(source, [PiiEntities.Person]);

        copy.Entities.Should().Equal(PiiEntities.Person);
        ShouldEqualExcept(copy, source, nameof(PiiOptions.Entities));
    }

    [Fact]
    public void WithOperators_ShouldCarryEveryOtherSettingOver_AndDropTheReplacement()
    {
        var source = FullyConfigured();
        var operators = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("keep") };

        var copy = PiiOptionsCopy.WithOperators(source, operators);

        copy.Operators.Should().BeSameAs(operators);
        copy.Replacement.Should().BeNull("a replacement would otherwise override the operators");
        ShouldEqualExcept(copy, source, nameof(PiiOptions.Operators), nameof(PiiOptions.Replacement));
    }

    // every public property set to something other than its default, so that a copy which leaves one
    // out is caught; the count check fails when the engine package adds a property this does not set
    private static PiiOptions FullyConfigured()
    {
        var options = new PiiOptions
        {
            Entities = [PiiEntities.EmailAddress],
            Operators = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("redact") },
            Replacement = "[x]",
            Language = "de",
            Countries = ["de"],
            ContextMatchingMode = TasmanianDevil.Analyzer.Context.ContextMatchingMode.WholeWord,
            ScoreThreshold = 0.7,
            AllowList = ["a"],
            AllowListMatch = TasmanianDevil.Analyzer.AllowListMatch.Regex,
            MergeEntitiesWithSpaces = false,
        };

        var defaults = new PiiOptions();
        foreach (var property in Properties())
        {
            Equals(property.GetValue(options), property.GetValue(defaults)).Should().BeFalse(
                "the test has to set {0} to a value of its own; PiiOptionsCopy has to copy it too", property.Name);
        }

        return options;
    }

    private static void ShouldEqualExcept(PiiOptions copy, PiiOptions source, params string[] changed)
    {
        foreach (var property in Properties().Where(property => !changed.Contains(property.Name)))
            property.GetValue(copy).Should().Be(property.GetValue(source), "{0} is not the setting that was replaced", property.Name);
    }

    private static IEnumerable<PropertyInfo> Properties() =>
        typeof(PiiOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(property => property.CanWrite);
}
