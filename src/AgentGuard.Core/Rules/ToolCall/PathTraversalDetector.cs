using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// Finds directory traversal, sensitive paths and NUL bytes in tool call arguments, in the argument
/// as written and in each percent-decoded form of it.
/// </summary>
/// <remarks>
/// Paths are normalized before matching as file APIs read them - backslashes become slashes, runs of
/// slashes collapse to one and <c>.</c> segments are dropped - so <c>..\</c>, <c>..//</c>,
/// <c>.././..</c> and mixed forms read the same as <c>../..</c>. A single plain <c>../</c> is an
/// ordinary relative path, so it takes two in a row (which is also what any path that climbs more
/// than one level above where it starts must contain); a traversal that only appears once the argument
/// is decoded is flagged on its own, since a legitimate path has no reason to encode one. Sensitive
/// paths are matched after <c>name/..</c> pairs are resolved as well, so <c>/etc/x/../passwd</c> reads
/// as <c>/etc/passwd</c>. Dots and slashes written with a look-alike character (fullwidth
/// <c>\uFF0E</c> and <c>\uFF0F</c>, the division slash <c>\u2215</c>) are read as the ASCII ones
/// a best-fit or compatibility mapping turns them into, and count the way an encoded traversal does.
/// </remarks>
internal static class PathTraversalDetector
{
    internal const string Traversal = "Directory traversal (../)";
    internal const string EncodedTraversal = "Encoded directory traversal";
    internal const string SensitiveFile = "Absolute path to sensitive files";
    internal const string NulByte = "Null byte injection";

    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(200);

    // a parent-directory segment: "..", or "..;param" as servlet containers read it. The segment must
    // start a path component, and its parameter is bounded, which keeps the scan linear.
    private static readonly Regex ParentSegment = new(
        @"(?<![\w.~\-])\.\.(?>;[^/]{0,32})?(?=/|$)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // two parent-directory segments in a row
    private static readonly Regex ParentSegments = new(
        @"(?<![\w.~\-])\.\.(?>;[^/]{0,32})?/\.\.(?>;[^/]{0,32})?(?=/|$)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // a parent-directory segment written so that it survives one pass of a filter that deletes "../":
    // "....//" and "..././" are both "../" once that filter has run. Neither is a path anyone writes.
    private static readonly Regex NestedParentSegment = new(
        @"(?<![\w.~\-])(?:\.{4}[/\\]{2}|\.{3}[/\\]\.[/\\])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // files that hold credentials or describe the machine, wherever they are named. Matched after
    // separators are normalized, so each also covers its backslash form.
    private static readonly Regex SensitivePath = new(
        // system accounts, configuration and scheduled jobs
        @"/etc/(?:passwd|shadow|gshadow|sudoers|hosts|crontab(?![\w\-])|cron\.d/|ssh/|kubernetes/|ssl/private/)|/var/spool/cron/"
        // a process's environment, memory and open files
        + @"|/proc/(?:self|thread-self|\d{1,10})/"
        // credentials kept in a home directory, also when the path is relative to it (".ssh/id_rsa")
        + @"|(?<![\w.\-])\.(?:ssh/|aws/(?:credentials|config)\b|azure/|kube/config\b|docker/config\.json\b|config/gcloud/|gnupg/)"
        + @"|/\.(?:git-credentials|netrc|pgpass|npmrc|pypirc|bash_history|zsh_history)\b"
        + @"|(?<![\w.\-])/root/"
        // secrets mounted into a container, and the container runtime's control socket
        + @"|/(?:var/)?run/secrets/|/var/run/docker\.sock\b"
        // Windows system files and credential stores; the Windows directory with or without its drive
        // ("\Windows\win.ini" is on the current one), but not as a segment further down a path or a URL
        + @"|(?:[a-z]:|(?<![\w\-]))/windows/(?:system32|system\.ini|win\.ini|repair/)|[a-z]:/boot\.ini\b|/system32/config/"
        + @"|/ntuser\.dat\b|/appdata/(?:roaming|local)/microsoft/(?:credentials|protect)/",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Timeout);

    // an environment or credential file, when the argument is a path and nothing else: ".env",
    // "app/.env.production", ".netrc". In a sentence ("add the key to your .env file") the name is
    // only being talked about.
    private static readonly Regex EnvironmentFile = new(
        @"^[^\s]{0,1024}(?<![^/])\.(?:env(?:\.[\w\-]{1,32})?|git-credentials|netrc|pgpass|npmrc|pypirc|bash_history|zsh_history)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Timeout);

    // written-out NUL escapes: \x00, \u0000, and a \0 that does not start an octal escape or a
    // Windows path segment (C:\reports\2024\03\ holds a "\0" that is neither)
    private static readonly Regex NulEscape = new(
        @"\\(?:x00|u0000|0(?![0-9/\\]))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Timeout);

    /// <summary>The patterns this detector runs, for warming.</summary>
    internal static IEnumerable<Regex> Patterns => [ParentSegment, ParentSegments, NestedParentSegment, SensitivePath, EnvironmentFile, NulEscape];

    // characters a best-fit mapping (Windows, when a path crosses into an ANSI code page) or a
    // compatibility normalization turns into a dot, a slash or a backslash
    private static readonly SearchValues<char> Lookalikes = SearchValues.Create("\uFF0E\uFF0F\uFF3C\u2215\u2044\u29F8\u2216\u29F5\u29F9");

    /// <summary>
    /// Two parent-directory segments in a row in the argument as written, or one written to survive a
    /// filter that deletes <c>../</c>.
    /// </summary>
    internal static bool HasTraversal(ArgumentText argument) =>
        ParentSegments.IsMatchOrFalse(NormalizeSeparators(argument.Raw)) || NestedParentSegment.IsMatchOrFalse(argument.Raw);

    /// <summary>
    /// A parent-directory segment that only appears once the argument is decoded, or once its
    /// look-alike dots and slashes are read as the ASCII ones.
    /// </summary>
    internal static bool HasEncodedTraversal(ArgumentText argument)
    {
        var folded = FoldLookalikes(argument.Raw);
        if (argument.Decoded.Count == 0 && folded is null)
            return false;

        var written = CountParentSegments(NormalizeSeparators(argument.Raw));
        if (folded is not null && Reveals(folded, written))
            return true;

        foreach (var decoded in argument.Decoded)
        {
            if (Reveals(decoded, written) || (FoldLookalikes(decoded) is { } foldedDecoded && Reveals(foldedDecoded, written)))
                return true;
        }

        return false;
    }

    // more parent segments than were written, or two that only stand in a row once what was between
    // them is decoded: "../%2e/../x" is "../../x" with the same count of ".."
    private static bool Reveals(string decoded, int written)
    {
        var normalized = NormalizeSeparators(decoded);
        return CountParentSegments(normalized) > written
            || ParentSegments.IsMatchOrFalse(normalized)
            || NestedParentSegment.IsMatchOrFalse(decoded);
    }

    /// <summary>An absolute path to a well-known sensitive file, as written or decoded.</summary>
    internal static bool HasSensitivePath(ArgumentText argument) =>
        argument.AnyForm(text => IsSensitive(text) || (FoldLookalikes(text) is { } folded && IsSensitive(folded)));

    private static bool IsSensitive(string text)
    {
        var path = ResolveParentSegments(NormalizeSeparators(text));
        return SensitivePath.IsMatchOrFalse(path) || EnvironmentFile.IsMatchOrFalse(path.Trim());
    }

    /// <summary>
    /// Returns <paramref name="text"/> with each look-alike of a dot, a slash or a backslash replaced
    /// by the ASCII character, or <c>null</c> when it holds none.
    /// </summary>
    internal static string? FoldLookalikes(string text)
    {
        if (text.AsSpan().IndexOfAny(Lookalikes) < 0)
            return null;

        return string.Create(text.Length, text, static (span, source) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                span[i] = source[i] switch
                {
                    '\uFF0E' => '.',
                    '\uFF0F' or '\u2215' or '\u2044' or '\u29F8' => '/',
                    '\uFF3C' or '\u2216' or '\u29F5' or '\u29F9' => '\\',
                    var c => c
                };
            }
        });
    }

    /// <summary>A NUL character or a written-out NUL escape, as written or decoded.</summary>
    internal static bool HasNulByte(ArgumentText argument) =>
        argument.AnyForm(text => text.Contains('\0') || NulEscape.IsMatchOrFalse(text));

    /// <summary>
    /// Replaces backslashes with slashes, collapses runs of slashes into one and drops <c>.</c>
    /// segments.
    /// </summary>
    internal static string NormalizeSeparators(string text)
    {
        if (text.IndexOf('\\') < 0 && !text.Contains("//", StringComparison.Ordinal) && !HasCurrentDirectorySegment(text))
            return text;

        var builder = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            var normalized = c == '\\' ? '/' : c;
            if (normalized == '/' && builder.Length > 0 && builder[^1] == '/')
                continue;

            // a "." segment is dropped together with the slash that ends it: "a/./b" reads "a/b"
            if (normalized == '/' && EndsWithCurrentDirectorySegment(builder))
            {
                builder.Length--;
                continue;
            }

            builder.Append(normalized);
        }

        // a trailing "." segment: "a/." reads "a/"
        if (EndsWithCurrentDirectorySegment(builder))
            builder.Length--;

        return builder.ToString();
    }

    /// <summary>
    /// Resolves each <c>name/..</c> pair the way a file API does, in a text already passed through
    /// <see cref="NormalizeSeparators"/>. A <c>..</c> with nothing left to climb out of stays.
    /// </summary>
    internal static string ResolveParentSegments(string text)
    {
        if (!text.Contains("..", StringComparison.Ordinal))
            return text;

        var segments = text.Split('/');
        var kept = new List<string>(segments.Length);
        foreach (var segment in segments)
        {
            // the empty segment before a leading slash is the root and is never climbed out of
            if (segment == ".." && kept.Count > 0 && kept[^1] is not (".." or ""))
            {
                kept.RemoveAt(kept.Count - 1);
                continue;
            }

            kept.Add(segment);
        }

        return string.Join('/', kept);
    }

    // "." alone between separators (or the start or end of the text)
    private static bool HasCurrentDirectorySegment(string text)
    {
        for (var i = text.IndexOf('.'); i >= 0; i = text.IndexOf('.', i + 1))
        {
            var startsSegment = i == 0 || text[i - 1] is '/' or '\\';
            var endsSegment = i + 1 == text.Length || text[i + 1] is '/' or '\\';
            if (startsSegment && endsSegment)
                return true;
        }

        return false;
    }

    private static bool EndsWithCurrentDirectorySegment(StringBuilder builder) =>
        builder.Length > 0 && builder[^1] == '.' && (builder.Length == 1 || builder[^2] == '/');

    private static int CountParentSegments(string text) => ParentSegment.MatchesUntilTimeout(text).Count;
}
