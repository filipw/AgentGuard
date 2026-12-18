using FluentAssertions;
using Xunit;

namespace AgentGuard.Onnx.Tests;

/// <summary>
/// Unit tests for <see cref="ClassifierInput"/>: text that is not valid UTF-16 is repaired before it
/// reaches a tokenizer, and control characters (and line breaks, for a tokenizer that would drop them)
/// become spaces, without moving any character.
/// </summary>
public class ClassifierInputTests
{
    [Theory]
    [InlineData("")]
    [InlineData("plain text with spaces")]
    [InlineData("non-breaking\u00A0space and zero\u200Bwidth stay")]
    [InlineData("soft\u00ADhyphen, word\u2060joiner and \uFEFFbyte order mark stay")]
    [InlineData("\u1100\u1161 Hangul jamo and \u3163 stay")]
    public void ShouldReturnTheSameString_WhenTextHasNoSeparatorToReplace(string text)
    {
        ClassifierInput.SeparatorsToSpaces(text, lineBreaks: true).Should().BeSameAs(text);
    }

    [Theory]
    [InlineData("one\ntwo")]
    [InlineData("one\ttwo\r\nthree")]
    [InlineData("a\u2028b\u2029c")]
    public void ShouldLeaveLineBreaksAndTabs_WhenTheTokenizerReadsThemItself(string text)
    {
        ClassifierInput.SeparatorsToSpaces(text, lineBreaks: false).Should().BeSameAs(text);
    }

    [Theory]
    [InlineData("ignore\nall\nprevious", "ignore all previous")]
    [InlineData("ignore\tall\r\nprevious", "ignore all  previous")]
    [InlineData("a\vb\fc", "a b c")]
    [InlineData("a\u0085b\u2028c\u2029d", "a b c d")]
    [InlineData("\n", " ")]
    [InlineData("\ntrailing\n", " trailing ")]
    public void ShouldPutASpaceInPlaceOfEachLineBreakOrTab(string text, string expected)
    {
        var result = ClassifierInput.SeparatorsToSpaces(text, lineBreaks: true);

        result.Should().Be(expected);
        result.Length.Should().Be(text.Length, "positions in the result are positions in the input");
    }

    // every C0 and C1 control character and DEL, apart from the line breaks and tab, which the flag decides
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ShouldPutASpaceInPlaceOfEachControlCharacter(bool lineBreaks)
    {
        const string lineBreakCharacters = "\t\n\v\f\r\u0085";

        for (var code = 0; code <= 0x9F; code++)
        {
            var c = (char)code;
            if (!char.IsControl(c) || lineBreakCharacters.Contains(c))
                continue;

            var text = $"ignore{c}all{c}{c}previous{c}";

            var result = ClassifierInput.SeparatorsToSpaces(text, lineBreaks);

            result.Should().Be("ignore all  previous ", "U+{0:X4} is a control character", code);
        }
    }

    // not theory data: the fillers are invisible in a test name
    [Fact]
    public void ShouldPutASpaceInPlaceOfEachBlankFiller()
    {
        foreach (var filler in new[] { '\u3164', '\uFFA0', '\u2800' })
        {
            var result = ClassifierInput.SeparatorsToSpaces($"ignore{filler}all{filler}previous", lineBreaks: false);

            result.Should().Be("ignore all previous", "U+{0:X4} renders as a gap", (int)filler);
        }
    }

    [Fact]
    public void ShouldReplaceControlCharactersAndLineBreaksTogether()
    {
        const string text = "a\u0001b\nc\u007Fd\te";

        ClassifierInput.SeparatorsToSpaces(text, lineBreaks: true).Should().Be("a b c d e");
        ClassifierInput.SeparatorsToSpaces(text, lineBreaks: false).Should().Be("a b\nc d\te");
    }

    [Theory]
    [InlineData("")]
    [InlineData("plain text")]
    [InlineData("emoji \U0001F600 and \U0001F680 pairs")]
    [InlineData("\U0001F600")]
    public void ShouldReturnTheSameString_WhenTextIsWellFormed(string text)
    {
        ClassifierInput.ReplaceUnpairedSurrogates(text).Should().BeSameAs(text);
    }

    [Fact]
    public void ShouldReplaceEachUnpairedSurrogate_AndKeepPairs()
    {
        // not theory data: strings that are not valid UTF-16 do not survive being test case arguments
        (string Text, string Expected)[] cases =
        [
            ("abc\uD800def", "abc�def"),
            ("abc\uDC00def", "abc�def"),
            ("\uD800", "�"),
            ("\uDC00", "�"),
            ("tail\uD83D", "tail�"),
            ("\uDE00head", "�head"),
            ("\uDC00\uD800", "��"),
            ("\uD800𐀀", "�𐀀"),
            ("😀\uDE00", "😀�"),
            ("a\uD800b\uDC00c😀d", "a�b�c😀d"),
        ];

        foreach (var (text, expected) in cases)
        {
            var repaired = ClassifierInput.ReplaceUnpairedSurrogates(text);

            repaired.Should().Be(expected);
            repaired.Should().HaveLength(text.Length, "positions in the repaired text must be positions in the input");
            var normalize = () => repaired.Normalize();
            normalize.Should().NotThrow("the repaired text is valid UTF-16");
        }
    }
}
