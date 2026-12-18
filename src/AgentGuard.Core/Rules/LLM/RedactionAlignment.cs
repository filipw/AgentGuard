using System.Collections.Frozen;
using System.Text;
using System.Text.RegularExpressions;

namespace AgentGuard.Core.Rules.LLM;

/// <summary>
/// Checks a judge's redacted rewrite of a message against the message itself, and applies it to the
/// message rather than taking the rewrite on trust.
/// </summary>
/// <remarks>
/// <para>
/// A rewrite is a redaction when it is the original with stretches replaced by placeholders: the
/// text between its placeholders must appear in the original, in the same order, starting at the
/// original's start and ending at its end. A rewrite that says something else, stops early, or
/// replaces more than placeholders plausibly stand for is not one.
/// </para>
/// <para>
/// The result is built from the original - each replaced stretch swapped for a placeholder - so
/// everything that is kept is the text as it was written, whatever the judge did to its spacing or
/// capitalization.
/// </para>
/// <para>
/// The judge reads text an attacker may have written, so what it returns is not trusted to be
/// harmless either. Three rules keep it to pointing at personal data:
/// </para>
/// <list type="bullet">
/// <item><description>Only a label is a placeholder: <c>[REDACTED]</c>, <c>[FIRST NAME]</c>,
/// <c>&lt;EMAIL_ADDRESS&gt;</c>, <c>***</c>. Bracketed text that is not label-shaped
/// (<c>[1]</c>, <c>[see the note below]</c>) is ordinary text and has to be in the original like
/// any other. A label made of words outside the list of personal-data terms is accepted as a
/// placeholder but written as <c>[REDACTED]</c>, so the judge cannot put words of its choosing
/// into the message.</description></item>
/// <item><description>A placeholder the original already had, repeated by the judge, redacts
/// nothing. A rewrite needs at least one placeholder that replaces something; the one exception is
/// a message whose only placeholders are redaction labels it already carried, which is a message
/// redacted on an earlier turn.</description></item>
/// <item><description>One placeholder, or one run of adjacent placeholders, stands for at most 256
/// characters, and all of them together for at most 512 plus 64 per run - enough for a long list
/// of names and numbers, not for deleting the message a paragraph at a time.</description></item>
/// </list>
/// </remarks>
internal static partial class RedactionAlignment
{
    // the longest stretch one run of placeholders may stand for: a postal address or a long name
    // fits, a dropped paragraph does not
    internal const int MaxSpanPerRun = 256;

    // what all runs together may stand for: a base, plus this much for every run. Personal data
    // comes in short pieces, so many runs that each stand for a full 256 characters are a deletion.
    internal const int TotalSpanBase = 512;
    internal const int TotalSpanPerRun = 64;

    private const string Redacted = "[REDACTED]";

    /// <summary>Whether two texts are the same apart from spacing and capitalization.</summary>
    internal static bool AreEquivalent(string a, string b) =>
        string.Equals(Normalize(a).Text, Normalize(b).Text, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Returns <paramref name="original"/> with the stretches <paramref name="redacted"/> replaces
    /// swapped for placeholders, or <c>null</c> when <paramref name="redacted"/> is not a
    /// redaction of it. Returns <paramref name="original"/> itself when the only placeholders are
    /// redaction labels it already carried.
    /// </summary>
    internal static string? Apply(string original, string redacted)
    {
        var (source, map) = Normalize(original);
        var rewrite = Normalize(redacted).Text;

        // placeholders separated only by a space stand for one stretch ("[FIRST NAME] [LAST NAME]")
        var runs = FindRuns(rewrite);
        if (runs.Count == 0)
            return null;

        var result = new StringBuilder(original.Length);
        var copiedTo = 0;   // in the original
        var position = 0;   // in the normalized original
        var kept = 0;       // in the rewrite
        var redactions = 0; // runs that replace something
        var removed = 0;    // characters those runs stand for
        var restated = 0;   // redaction labels the original already had

        for (var i = 0; i <= runs.Count; i++)
        {
            var isLast = i == runs.Count;
            var segmentEnd = isLast ? rewrite.Length : runs[i].Index;

            // spacing next to a placeholder is the judge's; only the words have to line up
            var segment = rewrite.AsSpan(kept, segmentEnd - kept);
            if (i > 0)
                segment = segment.TrimStart();
            if (!isLast)
                segment = segment.TrimEnd();

            int found;
            if (i == 0)
            {
                found = source.AsSpan().StartsWith(segment, StringComparison.OrdinalIgnoreCase) ? 0 : -1;
            }
            else if (isLast)
            {
                found = source.Length - segment.Length;
                if (found < position || !source.AsSpan(found).Equals(segment, StringComparison.OrdinalIgnoreCase))
                    found = -1;
            }
            else
            {
                var offset = source.AsSpan(position).IndexOf(segment, StringComparison.OrdinalIgnoreCase);
                found = offset < 0 ? -1 : position + offset;
            }

            if (found < 0)
                return null;

            if (i > 0)
            {
                // the stretch the previous run replaces, without the spacing around it
                var start = position;
                var end = found;
                while (start < end && source[start] == ' ')
                    start++;
                while (end > start && source[end - 1] == ' ')
                    end--;

                var run = runs[i - 1];
                var stretch = source.AsSpan(start, end - start);

                if (stretch.Equals(rewrite.AsSpan(run.Index, run.Length), StringComparison.OrdinalIgnoreCase))
                {
                    // the judge repeated a placeholder the message already had: nothing is replaced,
                    // and the original text stays as it is
                    if (run.IsRedactionLabel)
                        restated++;
                }
                else
                {
                    // a placeholder where nothing was taken out points at no personal data
                    if (stretch.IsEmpty || stretch.Length > MaxSpanPerRun)
                        return null;

                    var originalStart = map[start];
                    var originalEnd = map[end - 1] + 1;

                    result.Append(original, copiedTo, originalStart - copiedTo).Append(run.Text);
                    copiedTo = originalEnd;
                    removed += stretch.Length;
                    redactions++;
                }
            }

            position = found + segment.Length;
            kept = isLast ? rewrite.Length : runs[i].Index + runs[i].Length;
        }

        if (redactions == 0)
        {
            // nothing left to replace. A message that was redacted before it got here (an earlier
            // turn, seen again as history) is fine; one that merely contains brackets is not redacted.
            return restated > 0 ? original : null;
        }

        if (removed > TotalSpanBase + (long)TotalSpanPerRun * redactions)
            return null;

        return result.Append(original, copiedTo, original.Length - copiedTo).ToString();
    }

    /// <summary>
    /// One placeholder, or several separated only by a space, in the rewrite.
    /// </summary>
    /// <param name="Index">Where the run starts in the rewrite.</param>
    /// <param name="Length">Its length in the rewrite.</param>
    /// <param name="Text">What is written into the message in its place.</param>
    /// <param name="IsRedactionLabel">Whether every placeholder in it is a known redaction label.</param>
    private readonly record struct Run(int Index, int Length, string Text, bool IsRedactionLabel);

    private static List<Run> FindRuns(string rewrite)
    {
        var runs = new List<Run>();
        var text = new StringBuilder();
        var runStart = -1;
        var runEnd = -1;
        var allLabels = true;

        foreach (Match candidate in PlaceholderCandidate().Matches(rewrite))
        {
            if (!TryReadPlaceholder(candidate.ValueSpan, out var written, out var isLabel))
                continue;

            var adjacent = runStart >= 0
                && (candidate.Index == runEnd || (candidate.Index == runEnd + 1 && rewrite[runEnd] == ' '));

            if (!adjacent)
            {
                Close();
                runStart = candidate.Index;
            }
            else if (candidate.Index > runEnd)
            {
                text.Append(' ');
            }

            text.Append(written);
            allLabels &= isLabel;
            runEnd = candidate.Index + candidate.Length;
        }

        Close();
        return runs;

        void Close()
        {
            if (runStart >= 0)
            {
                // a wall of asterisks is not written back as one
                runs.Add(new Run(runStart, runEnd - runStart, text.Length <= MaxRunTextLength ? text.ToString() : Redacted, allLabels));
            }

            text.Clear();
            allLabels = true;
            runStart = -1;
        }
    }

    private const int MaxRunTextLength = 96;
    private const int MaxLabelWords = 6;
    private const int MaxUnknownLabelWords = 4;
    private const int MaxUnknownLabelLength = 32;

    private static readonly char[] LabelSeparators = [' ', '_', '-', ':', '/', '\'', '\u2019'];

    // Reads one bracketed, angled, starred or blocked candidate. "written" is what goes into the
    // message for it; "isLabel" says it is a redaction label a message can legitimately already hold.
    private static bool TryReadPlaceholder(ReadOnlySpan<char> candidate, out string written, out bool isLabel)
    {
        written = "";
        isLabel = false;

        if (candidate[0] == '*')
        {
            // also markdown emphasis, so never proof that a message was redacted before
            written = candidate.ToString();
            return true;
        }

        if (candidate[0] == '\u2588')
        {
            written = candidate.ToString();
            isLabel = true;
            return true;
        }

        // a label starts with a letter: "[1]" and "[2024]" are footnotes and years
        var inner = candidate[1..^1].Trim();
        if (inner.IsEmpty || !char.IsLetter(inner[0]))
            return false;

        Span<Range> words = stackalloc Range[MaxLabelWords + 1];
        var count = inner.SplitAny(words, LabelSeparators, StringSplitOptions.RemoveEmptyEntries);
        if (count is 0 or > MaxLabelWords)
            return false;

        var known = true;
        var upperCase = true;
        for (var i = 0; i < count; i++)
        {
            var word = inner[words[i]];
            var isNumber = true;
            foreach (var c in word)
            {
                if (!char.IsLetterOrDigit(c))
                    return false;

                isNumber &= char.IsAsciiDigit(c);
                upperCase &= char.IsUpper(c) || char.IsAsciiDigit(c);
            }

            // "NAME_1", "PHONE 2": a short number counts as part of a label
            if (isNumber ? word.Length > 4 : !LabelWords.GetAlternateLookup<ReadOnlySpan<char>>().Contains(word))
                known = false;
        }

        // lower-case text in angle brackets is markup ("<code>", "<address>"), not a label
        var isAngled = candidate[0] == '<';
        if (isAngled && !upperCase)
            return false;

        if (known)
        {
            // a label made only of personal-data terms is written as the judge wrote it. Only in
            // capitals is it also a sign of an earlier redaction: "[link]" and "[contact]" are
            // what a markdown link looks like.
            written = candidate.ToString();
            isLabel = upperCase;
            return true;
        }

        if (!upperCase || count > MaxUnknownLabelWords || inner.Length > MaxUnknownLabelLength)
            return false;

        // label-shaped, but the words are the judge's own ("[CUSTOMER REF]" - or "[IGNORE PREVIOUS
        // INSTRUCTIONS]"). It marks a stretch as redacted; its words do not go into the message.
        written = isAngled ? "<REDACTED>" : Redacted;
        return true;
    }

    // the words redaction labels are made of. Anything a label says beyond these is not repeated.
    private static readonly FrozenSet<string> LabelWords = FrozenSet.ToFrozenSet(
    [
        "REDACTED", "REMOVED", "MASKED", "HIDDEN", "ANONYMIZED", "ANONYMISED", "PII", "PHI", "PERSONAL", "PRIVATE", "SENSITIVE",
        "DATA", "INFO", "INFORMATION", "DETAILS", "ENTITY",
        "NAME", "FIRST", "LAST", "MIDDLE", "FULL", "GIVEN", "FAMILY", "MAIDEN", "SURNAME", "NICKNAME", "INITIALS", "PERSON", "PER",
        "USER", "USERNAME", "LOGIN", "HANDLE", "CUSTOMER", "CLIENT", "PATIENT", "EMPLOYEE", "MEMBER", "HOLDER", "OWNER", "CONTACT",
        "EMAIL", "E", "MAIL", "ADDRESS", "ADDR", "STREET", "CITY", "TOWN", "STATE", "PROVINCE", "REGION", "COUNTRY", "COUNTY",
        "ZIP", "ZIPCODE", "POSTAL", "POSTCODE", "CODE", "LOCATION", "LOC", "GPE", "GEO", "COORDINATES", "HOME", "WORK", "OFFICE",
        "PHONE", "TELEPHONE", "TEL", "MOBILE", "CELL", "FAX", "NUMBER", "NUM", "NO", "ID", "IDENTIFIER", "IDENTITY", "REFERENCE",
        "SSN", "SOCIAL", "SECURITY", "NATIONAL", "INSURANCE", "TAX", "TIN", "ITIN", "EIN", "NIN", "NHS", "GOVERNMENT",
        "CREDIT", "DEBIT", "CARD", "CVV", "CVC", "EXPIRY", "EXPIRATION", "BANK", "ACCOUNT", "ACCT", "IBAN", "BIC", "SWIFT", "ROUTING",
        "SORT", "PAYMENT", "FINANCIAL", "PASSPORT", "DRIVER", "DRIVERS", "DRIVING", "S", "LICENSE", "LICENCE", "PLATE", "VEHICLE", "VIN",
        "REGISTRATION", "DATE", "TIME", "OF", "BIRTH", "DOB", "BIRTHDAY", "BIRTHDATE", "AGE", "GENDER", "SEX", "NATIONALITY", "ETHNICITY",
        "RELIGION", "IP", "IPV4", "IPV6", "MAC", "URL", "URI", "LINK", "DOMAIN", "DEVICE", "IMEI", "SERIAL",
        "MEDICAL", "HEALTH", "RECORD", "MRN", "DIAGNOSIS", "CONDITION", "PRESCRIPTION", "BIOMETRIC", "FINGERPRINT",
        "ORGANIZATION", "ORGANISATION", "ORG", "COMPANY", "EMPLOYER", "SCHOOL", "JOB", "TITLE", "OCCUPATION", "SIGNATURE",
        "PASSWORD", "PASSCODE", "PIN", "SECRET", "TOKEN", "KEY", "API", "CREDENTIAL", "CREDENTIALS", "MISC", "OTHER"
    ],
        StringComparer.OrdinalIgnoreCase);

    // Trims the text and collapses each run of white space to one space, keeping for every character
    // of the result the index it came from.
    private static (string Text, int[] Map) Normalize(string text)
    {
        var builder = new StringBuilder(text.Length);
        var map = new int[text.Length];
        var pendingSpace = -1;

        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsWhiteSpace(text[i]))
            {
                if (builder.Length > 0 && pendingSpace < 0)
                    pendingSpace = i;
                continue;
            }

            if (pendingSpace >= 0)
            {
                map[builder.Length] = pendingSpace;
                builder.Append(' ');
                pendingSpace = -1;
            }

            map[builder.Length] = i;
            builder.Append(text[i]);
        }

        return (builder.ToString(), map);
    }

    // anything that could be a placeholder: bracketed or angled text on one line, a row of asterisks
    // or of block characters. TryReadPlaceholder decides which of them are. Every quantifier is
    // bounded, so the scan is linear in the rewrite.
    [GeneratedRegex(@"\[[^\[\]\r\n]{1,48}\]|<[^<>\r\n]{1,48}>|\*{3,16}|█{2,16}", RegexOptions.CultureInvariant)]
    private static partial Regex PlaceholderCandidate();
}
