using System.Text;
using System.Text.RegularExpressions;
using AgentGuard.Core.Abstractions;

namespace AgentGuard.Core.Rules.Secrets;

/// <summary>
/// Categories of secrets to detect.
/// </summary>
[Flags]
public enum SecretCategory
{
    /// <summary>No category.</summary>
    None = 0,

    /// <summary>
    /// Generic API keys, access tokens, bearer tokens, Slack tokens, and quoted secret fields such as
    /// <c>"password": "..."</c> or <c>'client_secret': '...'</c>.
    /// </summary>
    ApiKey = 1,

    /// <summary>AWS access key IDs and secret access keys.</summary>
    AwsCredential = 2,

    /// <summary>
    /// Connection strings carrying a password, and URIs with a password in their user info
    /// (<c>postgres://user:password@host</c>, <c>mongodb+srv://</c>, <c>redis://:password@</c>, ...).
    /// </summary>
    ConnectionString = 4,

    /// <summary>PEM, PGP and SSH2 private key blocks.</summary>
    PrivateKey = 8,

    /// <summary>JSON Web Tokens.</summary>
    JwtToken = 16,

    /// <summary>GitHub personal access (classic and fine-grained), OAuth, user, server and refresh tokens.</summary>
    GitHubToken = 32,

    /// <summary>Azure storage account and subscription keys.</summary>
    AzureKey = 64,

    /// <summary>
    /// Any sufficiently random-looking token. Off by default: it is the highest-recall and
    /// highest-false-positive category, and the most expensive to evaluate.
    /// </summary>
    GenericHighEntropy = 128,

    /// <summary>Everything except <see cref="GenericHighEntropy"/>.</summary>
    Default = ApiKey | AwsCredential | ConnectionString | PrivateKey | JwtToken | GitHubToken | AzureKey,

    /// <summary>Every category.</summary>
    All = Default | GenericHighEntropy
}

/// <summary>
/// Action to take when secrets are detected.
/// </summary>
public enum SecretAction
{
    /// <summary>Block the entire message.</summary>
    Block,

    /// <summary>Redact detected secrets with a placeholder.</summary>
    Redact
}

/// <summary>
/// Options for the secrets detection rule.
/// </summary>
public sealed class SecretsDetectionOptions
{
    /// <summary>Categories of secrets to detect. Default: Default (all except generic high-entropy).</summary>
    public SecretCategory Categories { get; init; } = SecretCategory.Default;

    /// <summary>Action to take when a secret is detected. Default: Block.</summary>
    public SecretAction Action { get; init; } = SecretAction.Block;

    /// <summary>
    /// Replacement text when redacting secrets, inserted literally. Default: [SECRET_REDACTED].
    /// </summary>
    /// <remarks>
    /// Where the secret is a value - a quoted field, the password of a connection string or URI, a
    /// token assigned to a secret-like key name - only the value is replaced, so
    /// <c>"password": "..."</c> becomes <c>"password": "[SECRET_REDACTED]"</c> and a connection URI
    /// keeps its user name and host.
    /// </remarks>
    public string Replacement { get; init; } = "[SECRET_REDACTED]";

    /// <summary>
    /// Custom patterns to match. Key is the label, value is the regex pattern. A pattern with a
    /// group named <c>secret</c> has only that group replaced when redacting; otherwise the whole
    /// match is.
    /// </summary>
    public IDictionary<string, string> CustomPatterns { get; init; } = new Dictionary<string, string>();

    /// <summary>
    /// Minimum length for generic high-entropy string detection. Default: 20. A value assigned to a
    /// secret-like key name (<c>db_password=...</c>, <c>"apiKey": "..."</c>) is considered from 12
    /// characters, or from this length when it is shorter.
    /// Only applies when <see cref="SecretCategory.GenericHighEntropy"/> is enabled.
    /// </summary>
    public int MinHighEntropyLength { get; init; } = 20;

    /// <summary>
    /// What to do when a pattern ran out of its match time budget on the text and nothing else was
    /// found, so the scan of that text is unfinished. Default: <see cref="ErrorBehavior.FailClosed"/>.
    /// </summary>
    /// <remarks>
    /// The rule defaults to blocking: its subject is text somebody else wrote, and whoever writes it
    /// also chooses its size, so a text built to make a pattern run out of time is exactly the one
    /// that must not pass unread. Set <see cref="ErrorBehavior.FailOpen"/> or
    /// <see cref="ErrorBehavior.Warn"/> to let such a text through. The result has
    /// <see cref="GuardrailResult.IsError"/> set under every behavior, so an incomplete scan is never
    /// reported as a clean one. When redacting, what was found is still redacted and the result
    /// carries the error beside the rewritten text.
    /// </remarks>
    public ErrorBehavior OnError { get; init; } = ErrorBehavior.FailClosed;
}

/// <summary>
/// Detects API keys, tokens, connection strings, private keys, and other secrets in text.
/// Runs on output by default to prevent the LLM from leaking secrets, but can also guard input.
/// Order 22 - runs after PII redaction (order 20).
/// </summary>
public sealed class SecretsDetectionRule : IGuardrailRule
{
    private const RegexOptions Options = RegexOptions.Compiled | RegexOptions.CultureInvariant;

    // the capture group a pattern uses to mark the part of its match that is the secret itself
    private const string SecretGroup = "secret";

    // a quote as it opens a key or a value: bare, or escaped once or twice over when the JSON it
    // belongs to is itself a string inside JSON ({"body": "{\"password\": \"...\"}"})
    private const string OpeningQuote = @"\\{0,3}[""']";

    // a quoted value, as the secret: double or single quotes, backslash escapes allowed - or the
    // quotes themselves escaped, around a value that then holds no backslash of its own
    private const string QuotedValue =
        @"(?:""(?<secret>(?:[^""\\\s]|\\.)+)""|'(?<secret>(?:[^'\\\s]|\\.)+)'"
        + @"|(?<vq>\\{1,3}[""'])(?<secret>[^""'\\\s]+)\k<vq>)";

    // the user info of a URI: the user name, a colon, and the password up to the last '@' of the
    // authority (a raw '@' inside the password is common enough), followed by a host. When the
    // authority holds no '@' the password may be one with a raw '/' in it: then it runs to an '@'
    // further on that a host follows. That second reading is written as atomic runs without '@' -
    // one of at most 128 characters and up to three more of 64 - so that a line of "scheme://user:"
    // openers costs each of them one bounded look ahead and no backtracking (a lazy scan for the
    // '@' took ten times as long on such a line). IsUriPassword tells such a password from a port
    // and a path.
    private const string UriUserInfo =
        @"://(?<user>[^\s:/?#@""'<>`]*):(?:(?<secret>[^\s/?#""'<>`]+)@(?=[^\s/?#@""'<>`])"
        + @"|(?<secret>(?>[^\s?#@""'<>`]{1,128})(?:@(?>[^\s?#@""'<>`]{1,64})){0,3}?)@(?=[^\s/?#@""'<>`]{1,255}(?:[\s/?#""'<>`]|$)))";

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private readonly SecretsDetectionOptions _options;
    private readonly List<SecretPattern> _patterns;
    private readonly HighEntropyDetector? _highEntropy;

    /// <summary>Initializes a new instance of the <see cref="SecretsDetectionRule"/> class.</summary>
    /// <param name="options">Categories, action and custom patterns. Defaults when null.</param>
    /// <exception cref="ArgumentException"><c>MinHighEntropyLength</c> is below 8.</exception>
    public SecretsDetectionRule(SecretsDetectionOptions? options = null)
        : this(options, RegexTimeout)
    {
    }

    // lets a test give the high-entropy check a budget it cannot meet
    internal SecretsDetectionRule(SecretsDetectionOptions? options, TimeSpan highEntropyTimeout)
    {
        _options = options ?? new();

        if (_options.MinHighEntropyLength < 8)
            throw new ArgumentException("MinHighEntropyLength must be at least 8.", nameof(options));

        _patterns = BuildPatterns();

        _highEntropy = _options.Categories.HasFlag(SecretCategory.GenericHighEntropy)
            ? new HighEntropyDetector(_options.MinHighEntropyLength, highEntropyTimeout)
            : null;

        // compiled patterns generate IL on first use; pay it here, not on the first request
        RegexPatterns.Warm(Patterns);
    }

    /// <inheritdoc />
    public string Name => "secrets-detection";
    /// <inheritdoc />
    public GuardrailPhase Phase => GuardrailPhase.Both;
    /// <inheritdoc />
    public int Order => 22;

    /// <summary>Every regex the rule runs, including context gates and the high-entropy check.</summary>
    internal IEnumerable<Regex> Patterns =>
        _patterns.Select(p => p.Pattern)
            .Concat(_patterns.Select(p => p.RequiredContext).OfType<Regex>())
            .Concat(_highEntropy?.Patterns ?? []);

    /// <inheritdoc />
    public ValueTask<GuardrailResult> EvaluateAsync(GuardrailContext context, CancellationToken cancellationToken = default)
    {
        var text = context.Text;
        if (string.IsNullOrWhiteSpace(text)) return ValueTask.FromResult(GuardrailResult.Passed());

        var replacement = _options.Action == SecretAction.Redact ? _options.Replacement : null;
        var detected = new List<string>();
        var modified = text;
        var timedOut = 0;

        foreach (var pattern in _patterns)
        {
            // the context is looked for in the text as it came in: an earlier pattern may already have
            // redacted the very thing that gives it away (the AKIA id next to an AWS secret key)
            if (pattern.RequiredContext is not null)
            {
                switch (pattern.RequiredContext.TryIsMatch(text))
                {
                    case false:
                        continue;
                    case null:
                        timedOut++;
                        continue;
                }
            }

            if (Scan(pattern, modified, replacement, out var rewritten, out var incomplete))
            {
                if (!detected.Contains(pattern.Label))
                    detected.Add(pattern.Label);
                modified = rewritten;
            }

            if (incomplete)
                timedOut++;
        }

        if (_highEntropy is not null)
        {
            if (_highEntropy.Scan(modified, replacement, out var withoutTokens, out var unfinished))
            {
                detected.Add("high-entropy-string");
                modified = withoutTokens;
            }

            // a part of the text the check could not read is a part nothing was looked for in
            timedOut += unfinished;
        }

        if (detected.Count == 0)
        {
            // a scan that could not finish is not a clean one
            return ValueTask.FromResult(timedOut == 0
                ? GuardrailResult.Passed()
                : GuardrailResult.Error(Name, _options.OnError,
                    $"{timedOut} pattern(s) exceeded the {RegexTimeout.TotalMilliseconds:F0} ms match timeout and no other pattern matched"));
        }

        if (_options.Action == SecretAction.Redact)
        {
            var redacted = GuardrailResult.Modified(modified, $"Secrets detected and redacted: {string.Join(", ", detected)}");
            return ValueTask.FromResult(timedOut == 0
                ? redacted
                : redacted with
                {
                    IsError = true,
                    IsWarning = true,
                    Metadata = new Dictionary<string, object>
                    {
                        ["error"] = true,
                        ["errorDetail"] = $"{timedOut} pattern(s) exceeded the {RegexTimeout.TotalMilliseconds:F0} ms match timeout; the text may hold secrets that were not redacted"
                    }
                });
        }

        return ValueTask.FromResult(new GuardrailResult
        {
            IsBlocked = true,
            Reason = $"Secrets detected in content: {string.Join(", ", detected)}",
            Severity = GuardrailSeverity.Critical,
            Metadata = new Dictionary<string, object>
            {
                ["detectedCategories"] = detected.ToArray()
            }
        });
    }

    /// <summary>
    /// Finds the matches of <paramref name="pattern"/> that its <see cref="SecretPattern.Accept"/>
    /// check lets through. With a <paramref name="replacement"/>, each one's secret - its
    /// <c>secret</c> group when the pattern has one, else the whole match - is replaced in
    /// <paramref name="rewritten"/>; without one the scan stops at the first.
    /// </summary>
    /// <remarks>
    /// A pattern that exceeds its match timeout is skipped from that point on; the other patterns
    /// still run, and whatever it already found still counts and stays replaced.
    /// </remarks>
    private static bool Scan(SecretPattern pattern, string text, string? replacement, out string rewritten, out bool incomplete)
    {
        // a scan that ran out of time is run again before it counts as unfinished: see RegexPatterns
        for (var attempt = 1; ; attempt++)
        {
            var found = ScanOnce(pattern, text, replacement, out rewritten, out incomplete);
            if (!incomplete || attempt >= RegexPatterns.Attempts)
                return found;
        }
    }

    private static bool ScanOnce(SecretPattern pattern, string text, string? replacement, out string rewritten, out bool incomplete)
    {
        rewritten = text;
        incomplete = false;
        StringBuilder? builder = null;
        var copied = 0;
        var found = false;

        try
        {
            foreach (var (start, length) in Secrets(pattern, text))
            {
                found = true;
                if (replacement is null)
                    break;

                builder ??= new StringBuilder(text.Length);
                builder.Append(text, copied, start - copied).Append(replacement);
                copied = start + length;
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // the scan could not finish inside its budget; keep what it found, and say so
            incomplete = true;
        }

        if (builder is not null)
            rewritten = builder.Append(text, copied, text.Length - copied).ToString();

        return found;
    }

    // where the secrets a pattern finds are, in order: what its own scan reports, or for each match
    // its Accept check lets through the secret group when the pattern has one, else the whole match
    private static IEnumerable<(int Start, int Length)> Secrets(SecretPattern pattern, string text)
    {
        if (pattern.Find is not null)
        {
            foreach (var secret in pattern.Find(text, pattern.Pattern))
                yield return secret;

            yield break;
        }

        for (var match = pattern.Pattern.Match(text); match.Success; match = match.NextMatch())
        {
            if (pattern.Accept is not null && !pattern.Accept(match))
                continue;

            var secret = match.Groups[SecretGroup];
            yield return secret.Success ? (secret.Index, secret.Length) : (match.Index, match.Length);
        }
    }

    private List<SecretPattern> BuildPatterns()
    {
        var p = new List<SecretPattern>();
        var c = _options.Categories;

        // AWS access key ID (AKIA...) and secret access key
        if (c.HasFlag(SecretCategory.AwsCredential))
        {
            // the leading lookbehind deliberately omits '=': it is base64 padding, so it only ever
            // trails a value, and the commonest form is KEY=<value>.
            p.Add(new("aws-access-key", Compile(@"(?<![A-Za-z0-9/+])AKIA[0-9A-Z]{16}(?![A-Za-z0-9/+=])")));
            // A bare 40-character base64 run is far too common to flag on its own, so it is gated
            // on AWS context appearing anywhere in the text, before or after the value.
            // "aws" has to start a word ("flaws" and "draws" contain it), the key's own label is
            // written with spaces as often as with underscores, and an access key id is context too.
            // Forty hex digits are a SHA-1 - a commit id - not a base64 secret.
            p.Add(new("aws-secret-key",
                Compile(@"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])"),
                Compile(@"(?<![A-Za-z])aws|secret[\s_\-]?access|secret[\s_\-]?key|(?<![A-Za-z0-9/+])AKIA[0-9A-Z]{16}", RegexOptions.IgnoreCase),
                Accept: m => !SecretValues.IsHex(m.ValueSpan)));
        }

        // GitHub tokens: classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained personal access
        // tokens (github_pat_ and 82 characters)
        if (c.HasFlag(SecretCategory.GitHubToken))
        {
            p.Add(new("github-token", Compile(
                @"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{82,255})(?![A-Za-z0-9_])")));
        }

        // Azure subscription keys and storage account keys
        if (c.HasFlag(SecretCategory.AzureKey))
        {
            // an Azure storage account key is 88 base64 characters ending in "==" (64 decoded bytes).
            // a SHA-512 digest in Subresource Integrity form ("sha512-" and 88 characters) has the
            // same shape, so the key cannot follow a '-'.
            p.Add(new("azure-storage-key", Compile(@"(?<![A-Za-z0-9/+-])[A-Za-z0-9/+]{86}==(?![A-Za-z0-9/+=])")));
            // Cognitive Services / APIM subscription keys are 32 lowercase hex characters.
            p.Add(new("azure-subscription-key",
                Compile(@"(?<![A-Za-z0-9])[a-f0-9]{32}(?![A-Za-z0-9])"),
                // a key has to be named: "azure" next to 32 hex digits is as often a Content-MD5
                Compile(@"ocp-apim-subscription-key|cognitiveservices|subscription[\s_\-]?key|azure[A-Za-z0-9_\s\-]{0,30}key|api[\s_\-]?key", RegexOptions.IgnoreCase)));
        }

        // JWT tokens (eyJ...). A token only starts where no base64url character precedes it, so a
        // long run of them is scanned once rather than once per "eyJ" inside it.
        if (c.HasFlag(SecretCategory.JwtToken))
        {
            p.Add(new("jwt-token", Compile(@"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")));
        }

        // Private keys (PEM, PGP, SSH2). The whole block matches, not just the header line, so
        // redaction removes the key body too.
        if (c.HasFlag(SecretCategory.PrivateKey))
        {
            p.Add(new("private-key", Compile(RegexPatterns.PemPrivateKeyBlock)));
        }

        if (c.HasFlag(SecretCategory.ApiKey))
        {
            // quoted keys with a quoted value, as in JSON, YAML flow maps and Python or JS literals
            // ("password": "...", 'client_secret': '...'). A key name ending in a secret-like word,
            // or exactly "token" (so "next_page_token" is not a secret); the name is at most 40
            // characters, which keeps the scan linear. Only the value is replaced. The quotes may be
            // escaped: JSON carried as a string inside JSON is where a tool result holds its secrets.
            p.Add(new("secret-field",
                Compile(
                    @"(?<q>" + OpeningQuote + @")(?<name>[A-Za-z0-9_.-]{0,40}?(?:password|passwd|pwd|passphrase|secret"
                    + @"|(?:api|secret|private|access|signing|encryption|master)[_-]?key"
                    + @"|(?:access|auth|refresh|api|bearer|session|oauth|bot|id)[_-]?token)|token)\k<q>"
                    + @"[^\S\r\n]*(?::|=>?)[^\S\r\n]*" + QuotedValue,
                    RegexOptions.IgnoreCase),
                Accept: m => IsSecretValue(m.Groups[SecretGroup].ValueSpan, minLength: 6)));

            // Generic API key patterns (api_key=..., apikey:..., x-api-key:...)
            // Only the value is replaced. A value that reads as code or as a placeholder is not a key:
            // "apiKey: process.env.OPENAI_API_KEY", "api_key=your-api-key-goes-here". A key starts
            // with twenty characters of the usual alphabet and ends where the value does - at
            // whitespace, a quote or a delimiter - so a '!' or '$' in it does not leave its tail behind.
            p.Add(new("api-key",
                Compile(@"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*[""']?(?<secret>[A-Za-z0-9_\-./+=]{20,}[^\s""'`&,;<>()\[\]{}\\]*)[""']?"),
                Accept: m => IsToken(m.Groups[SecretGroup].ValueSpan)));
            p.Add(new("bearer-token",
                Compile(@"(?i)Bearer\s+(?<secret>[A-Za-z0-9_\-./+=]{20,})"),
                Accept: m => IsToken(m.Groups[SecretGroup].ValueSpan)));
            // Slack tokens
            p.Add(new("slack-token", Compile(@"xox[bprs]-[A-Za-z0-9\-]{10,}")));
        }

        if (c.HasFlag(SecretCategory.ConnectionString))
        {
            // key=value connection strings (SQL Server, PostgreSQL, MySQL, ODBC): a password key
            // with a host key in reach before or after it. Only the password values are replaced,
            // every one of them. See ConnectionStringPasswords for why this is not a pattern.
            p.Add(new("connection-string",
                Compile(ConnectionStringPasswords.KeyPattern, RegexOptions.IgnoreCase),
                Find: static (text, keys) => ConnectionStringPasswords.Find(
                    text, keys, static value => IsSecretValue(value, minLength: 1))));

            // Azure Service Bus, Event Hubs and Storage connection strings carry the key itself
            p.Add(new("connection-string",
                Compile(@"(?<![A-Za-z0-9])(?:SharedAccessKey|AccountKey)[^\S\r\n]*=[^\S\r\n]*(?<secret>[A-Za-z0-9+/]{20,}={0,2})", RegexOptions.IgnoreCase),
                Accept: m => IsSecretValue(m.Groups[SecretGroup].ValueSpan, minLength: 20)));

            // URIs with a password in their user info: mongodb:// and redis:// under their own
            // labels, then any other scheme (postgres, mysql, amqp, ftp, sqlserver, https, ...).
            // only the password is replaced; the user name and host stay
            p.Add(new("mongodb-uri",
                Compile(@"(?<![A-Za-z0-9+.-])mongodb(?:\+srv)?" + UriUserInfo, RegexOptions.IgnoreCase),
                Accept: m => IsUriPassword(m.Groups[SecretGroup].ValueSpan)));
            p.Add(new("redis-uri",
                Compile(@"(?<![A-Za-z0-9+.-])rediss?" + UriUserInfo, RegexOptions.IgnoreCase),
                Accept: m => IsUriPassword(m.Groups[SecretGroup].ValueSpan)));
            p.Add(new("connection-uri",
                Compile(@"(?<![A-Za-z0-9+.-])(?!mongodb(?:\+srv)?://|rediss?://)[A-Za-z][A-Za-z0-9+.-]{0,30}" + UriUserInfo, RegexOptions.IgnoreCase),
                Accept: m => IsUriPassword(m.Groups[SecretGroup].ValueSpan)));
        }

        // Custom patterns
        foreach (var (label, pattern) in _options.CustomPatterns)
        {
            p.Add(new(label, Compile(pattern)));
        }

        return p;
    }

    private static Regex Compile(string pattern, RegexOptions extra = RegexOptions.None) =>
        new(pattern, Options | extra, RegexTimeout);

    /// <summary>
    /// Whether a value found in a secret's position is a credential: long enough, and not a
    /// placeholder, a path or a URL.
    /// </summary>
    private static bool IsSecretValue(ReadOnlySpan<char> value, int minLength) =>
        value.Length >= minLength
        && !SecretValues.IsPlaceholder(value)
        && !SecretValues.LooksLikePath(value)
        && !value.Contains("://", StringComparison.Ordinal);

    /// <summary>
    /// Whether what stands in a URI's password position is one. A password with a <c>/</c> in it is
    /// only found where the authority held no <c>@</c>, and there the same shape is far more often
    /// a port and a path with an <c>@</c> further on (<c>http://host:8080/users/jo@example.com</c>,
    /// <c>http://[::1]:5173/@vite/client</c>, <c>http://host:{port}/@me</c>).
    /// </summary>
    private static bool IsUriPassword(ReadOnlySpan<char> value)
    {
        if (!IsSecretValue(value, minLength: 1))
            return false;

        var slash = value.IndexOf('/');
        if (slash < 0)
            return true;

        var head = value[..slash];
        var port = head[(head.LastIndexOf(':') + 1)..];
        return !port.IsEmpty && port.ContainsAnyExceptInRange('0', '9') && !SecretValues.IsPlaceholder(port);
    }

    /// <summary>
    /// Whether a value assigned to an API key or sent as a bearer token is a token rather than a
    /// placeholder or a piece of code: a variable, a property path, a function name.
    /// </summary>
    private static bool IsToken(ReadOnlySpan<char> value) =>
        !SecretValues.IsPlaceholder(value)
        && !(SecretValues.IsWordLike(value) && !value.ContainsAnyInRange('0', '9'));

    /// <summary>
    /// The Shannon entropy of <paramref name="s"/>, in bits per character.
    /// </summary>
    internal static double CalculateShannonEntropy(string s) => SecretValues.ShannonEntropy(s);

    /// <summary>A detection pattern.</summary>
    /// <param name="Label">What a match is reported as.</param>
    /// <param name="Pattern">The pattern.</param>
    /// <param name="RequiredContext">When set, the pattern only runs if this also matches somewhere in the text.</param>
    /// <param name="Accept">When set, the matches it rejects are not secrets.</param>
    /// <param name="Find">
    /// When set, the scan itself: given the text and <paramref name="Pattern"/>, where the secrets are,
    /// in order. It lets a match timeout escape like a pattern does.
    /// </param>
    private sealed record SecretPattern(
        string Label,
        Regex Pattern,
        Regex? RequiredContext = null,
        Func<Match, bool>? Accept = null,
        Func<string, Regex, List<(int Start, int Length)>>? Find = null);
}
