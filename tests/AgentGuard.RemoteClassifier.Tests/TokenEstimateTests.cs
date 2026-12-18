using System.Text;
using AgentGuard.RemoteClassifier;
using FluentAssertions;
using Xunit;

namespace AgentGuard.RemoteClassifier.Tests;

public class TokenEstimateTests
{
    [Theory]
    [InlineData("a")]
    [InlineData("Z")]
    [InlineData("7")]
    [InlineData("!")]
    [InlineData(" ")]
    [InlineData("\n")]
    [InlineData("\u0001")]
    public void ShouldCostOneToken_WhenTheCharacterIsAscii(string character)
    {
        TokenEstimate.CostAt(character, 0, out var length).Should().Be(1);
        length.Should().Be(1);
    }

    [Theory]
    [InlineData("é", 3, 1)]        // e with acute: two bytes, three once decomposed into e and the accent
    [InlineData("Ж", 2, 1)]        // a Cyrillic letter
    [InlineData("龘", 3, 1)]        // a CJK ideograph
    [InlineData("한", 9, 1)]        // a Hangul syllable: three jamo of three bytes each once decomposed
    [InlineData("Ａ", 3, 1)]        // fullwidth A: three bytes as it is, one after normalization
    [InlineData("½", 5, 1)]        // one half: 1, fraction slash, 2 once decomposed
    [InlineData("Ⱥ", 3, 1)]        // two bytes, three in lower case
    [InlineData("ﷺ", 33, 1)]       // a ligature that stands for an 18-character phrase
    [InlineData("\U0001F600", 4, 2)]    // an emoji: one code point, two code units
    public void ShouldCostTheMostBytesTheCodePointCanBecome(string codePoint, int expectedCost, int expectedLength)
    {
        TokenEstimate.CostAt(codePoint, 0, out var length).Should().Be(expectedCost);
        length.Should().Be(expectedLength);
    }

    // built from code units: a lone surrogate does not survive being theory data
    [Theory]
    [InlineData(0xD83D, 0)]
    [InlineData(0xDE00, 0)]
    [InlineData(0xD83D, 'x')]
    [InlineData(0xDE00, 0xD83D)]
    public void ShouldCostAnUnpairedSurrogateAsTheReplacementCharacter(int first, int second)
    {
        var text = second == 0 ? ((char)first).ToString() : new string([(char)first, (char)second]);

        TokenEstimate.CostAt(text, 0, out var length).Should().Be(3);
        length.Should().Be(1);
    }

    [Fact]
    public void ShouldNeverCostLessThanTheUtf8BytesOfAnyNormalizationForm()
    {
        var random = new Random(20260612);
        var forms = new[] { NormalizationForm.FormC, NormalizationForm.FormD, NormalizationForm.FormKC, NormalizationForm.FormKD };

        for (var i = 0; i < 20_000; i++)
        {
            var codePoint = random.Next(0x80, 0x30000);
            if (codePoint is >= 0xD800 and <= 0xDFFF)
                continue;

            var text = new Rune(codePoint).ToString();
            var cost = TokenEstimate.CostAt(text, 0, out _);

            cost.Should().BeGreaterThanOrEqualTo(Encoding.UTF8.GetByteCount(text));
            cost.Should().BeLessThanOrEqualTo(TokenEstimate.MaxCost);
            foreach (var form in forms)
            {
                string normalized;
                try
                {
                    normalized = text.Normalize(form);
                }
                catch (ArgumentException)
                {
                    continue;
                }

                cost.Should().BeGreaterThanOrEqualTo(Encoding.UTF8.GetByteCount(normalized), "U+{0:X4} in {1}", codePoint, form);
                cost.Should().BeGreaterThanOrEqualTo(Encoding.UTF8.GetByteCount(normalized.ToLowerInvariant()), "U+{0:X4} in lower-case {1}", codePoint, form);
            }
        }
    }

    [Fact]
    public void ShouldAddUpTheCostOfEveryCodePoint()
    {
        TokenEstimate.Cost("x y 7!").Should().Be(6);
        TokenEstimate.Cost("龘\U0001F600\uD83D").Should().Be(3 + 4 + 3);
        TokenEstimate.Cost("").Should().Be(0);
    }
}
