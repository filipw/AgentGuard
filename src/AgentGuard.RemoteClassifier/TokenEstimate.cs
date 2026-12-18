using System.Text;

namespace AgentGuard.RemoteClassifier;

/// <summary>
/// An upper bound on the number of tokens a subword tokenizer makes of a piece of text, for sizing
/// requests to a model whose tokenizer the rule does not have.
/// </summary>
/// <remarks>
/// <para>
/// A subword tokenizer - WordPiece, SentencePiece with or without byte fallback, byte-level BPE -
/// emits at most one token per UTF-8 byte of the text it tokenizes, and it tokenizes the text as its
/// normalizer leaves it. No Unicode normalization form makes a code point longer than its
/// compatibility decomposition (NFKD) does, and lower-casing lengthens only a handful. So a code
/// point costs the most UTF-8 bytes it can turn into: of itself, of its lower-case form, and of the
/// decomposition of either. That is 1 for an ASCII character (letters, digits, punctuation and
/// whitespace alike), 2 to 4 for most other characters, and up to <see cref="MaxCost"/> for a
/// compatibility character that stands for a whole phrase.
/// </para>
/// <para>
/// The bound is deliberately the worst case: ordinary prose tokenizes to about a quarter of it. The
/// text is the attacker's to choose, though, and one token per character is what single letters,
/// digits and punctuation cost.
/// </para>
/// </remarks>
internal static class TokenEstimate
{
    /// <summary>
    /// The highest cost of any code point in current Unicode (U+FDFA, whose decomposition is 18
    /// characters long). A window limit must leave room for a few of these.
    /// </summary>
    public const int MaxCost = 33;

    // what an unpaired surrogate costs: it reaches the endpoint as U+FFFD, three bytes
    private const int UnpairedSurrogateCost = 3;

    // costs of the BMP code points seen so far (0 = not computed yet); a racing write stores the same value
    private static readonly byte[] BmpCosts = new byte[char.MaxValue + 1];

    /// <summary>
    /// The cost of the code point at <paramref name="index"/> of <paramref name="text"/>, and how
    /// many UTF-16 code units it takes up. An unpaired surrogate is one unit.
    /// </summary>
    public static int CostAt(string text, int index, out int length)
    {
        var c = text[index];
        length = 1;

        if (c < 0x80)
            return 1;

        if (char.IsSurrogate(c))
        {
            if (!char.IsHighSurrogate(c) || index + 1 >= text.Length || !char.IsLowSurrogate(text[index + 1]))
                return UnpairedSurrogateCost;

            length = 2;
            return Compute(text.Substring(index, 2));
        }

        var cached = BmpCosts[c];
        if (cached != 0)
            return cached;

        var cost = Compute(c.ToString());
        BmpCosts[c] = (byte)cost;
        return cost;
    }

    /// <summary>The cost of all of <paramref name="text"/>.</summary>
    public static long Cost(string text)
    {
        long total = 0;
        for (var index = 0; index < text.Length;)
        {
            total += CostAt(text, index, out var length);
            index += length;
        }

        return total;
    }

    private static int Compute(string codePoint)
    {
        var lower = codePoint.ToLowerInvariant();
        var cost = Math.Max(Encoding.UTF8.GetByteCount(codePoint), Encoding.UTF8.GetByteCount(lower));

        try
        {
            cost = Math.Max(cost, Encoding.UTF8.GetByteCount(codePoint.Normalize(NormalizationForm.FormKD)));
            cost = Math.Max(cost, Encoding.UTF8.GetByteCount(lower.Normalize(NormalizationForm.FormKD)));
        }
        catch (ArgumentException)
        {
            // a code point the platform refuses to normalize has no decomposition to count
        }

        // a byte holds it: the longest decomposition is far below 255 bytes
        return Math.Min(cost, byte.MaxValue);
    }
}
