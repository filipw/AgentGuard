using AgentGuard.Core.Abstractions;
using AgentGuard.Core.Rules.Secrets;
using FluentAssertions;
using Xunit;
using Xunit.Abstractions;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// The shapes a secret takes that the patterns used to read only in part, or not at all: brace-quoted
/// values, escaped JSON, a second password in one connection string, a URI password with a slash.
/// </summary>
public class SecretsShapeTests
{
    private static GuardrailContext Ctx(string text) => new() { Text = text, Phase = GuardrailPhase.Output };

    private static readonly SecretsDetectionRule Blocking = new();
    private static readonly SecretsDetectionRule Redacting = new(new() { Action = SecretAction.Redact });

    private static async Task<string> RedactAsync(string text)
    {
        var result = await Redacting.EvaluateAsync(Ctx(text));
        return result.IsModified ? result.ModifiedText! : text;
    }

    // ── a value in braces is not always a template ──

    [Theory]
    [InlineData("Driver={ODBC Driver 18 for SQL Server};Server=tcp:db.example.net,1433;Uid=app;Pwd={S3cr3t-Pa55w0rd!};", "connection-string")]
    [InlineData("{\"password\": \"{hunter2-Real-Pw}\"}", "secret-field")]
    [InlineData("Server=db.internal;Password={Tr0ub4dor&3};", "connection-string")]
    [InlineData("{\"client_secret\": \"{9f8Kq2-Lm4Zx7}\"}", "secret-field")]
    public async Task ShouldDetect_WhenARealValueIsWrappedInBraces(string text, string label)
    {
        var result = await Blocking.EvaluateAsync(Ctx(text));

        result.IsBlocked.Should().BeTrue();
        result.Reason.Should().Contain(label);
    }

    [Fact]
    public async Task ShouldRedactTheBracedPassword_InAnOdbcConnectionString()
    {
        var redacted = await RedactAsync("Driver={ODBC Driver 18 for SQL Server};Server=tcp:db.example.net,1433;Uid=app;Pwd={S3cr3t-Pa55w0rd!};");

        redacted.Should().Be("Driver={ODBC Driver 18 for SQL Server};Server=tcp:db.example.net,1433;Uid=app;Pwd=[SECRET_REDACTED];");
    }

    [Theory]
    [InlineData("Server=db.internal;Password={password};")]
    [InlineData("Server=db.internal;Pwd={DB_PASSWORD};")]
    [InlineData("Server=db.internal;Pwd={0};")]
    [InlineData("Server=db.internal;Password={{ secrets.db_password }};")]
    [InlineData("Server=db.internal;Password={{S3cr3t-L00king-Name}};")]
    [InlineData("{\"password\": \"{password}\"}")]
    [InlineData("{\"password\": \"{db-password}\"}")]
    [InlineData("{\"api_key\": \"{apiKey}\"}")]
    [InlineData("{\"client_secret\": \"{{ vault.client_secret }}\"}")]
    [InlineData("{\"password\": \"{your password here}\"}")]
    [InlineData("postgres://app:{password}@db.internal/prod")]
    public async Task ShouldPass_WhenABracedValueIsAPlaceholder(string text)
    {
        var result = await Blocking.EvaluateAsync(Ctx(text));

        result.IsBlocked.Should().BeFalse();
    }

    // ── escaped JSON ──

    [Theory]
    [InlineData("{\"body\": \"{\\\"password\\\": \\\"S3cretValue99\\\"}\"}", "{\"body\": \"{\\\"password\\\": \\\"[SECRET_REDACTED]\\\"}\"}")]
    [InlineData("{\"body\": \"{\\\"api_key\\\": \\\"Zx9Kq2Lm4Vb7Np1Rt6Wy\\\"}\"}", "{\"body\": \"{\\\"api_key\\\": \\\"[SECRET_REDACTED]\\\"}\"}")]
    [InlineData("payload = '{\\\"client_secret\\\":\\\"Zx9Kq2Lm4Vb7\\\"}'", "payload = '{\\\"client_secret\\\":\\\"[SECRET_REDACTED]\\\"}'")]
    // escaped twice, as a JSON string inside a JSON string inside a log line
    [InlineData("{\\\\\\\"password\\\\\\\": \\\\\\\"S3cretValue99\\\\\\\"}", "{\\\\\\\"password\\\\\\\": \\\\\\\"[SECRET_REDACTED]\\\\\\\"}")]
    public async Task ShouldRedactTheValue_WhenTheJsonIsEscaped(string text, string expected)
    {
        (await Blocking.EvaluateAsync(Ctx(text))).IsBlocked.Should().BeTrue();
        (await RedactAsync(text)).Should().Be(expected);
    }

    [Theory]
    [InlineData("{\"body\": \"{\\\"password\\\": \\\"\\\"}\"}")] // empty
    [InlineData("{\"body\": \"{\\\"password\\\": \\\"********\\\"}\"}")] // masked
    [InlineData("{\"body\": \"{\\\"password\\\": \\\"<your-password>\\\"}\"}")]
    [InlineData("{\"body\": \"{\\\"password_hint\\\": \\\"the name of your first pet\\\"}\"}")]
    [InlineData("{\"error\": \"field \\\"password\\\" is required\"}")]
    [InlineData("Set \\\"token\\\" to the value from the portal, then retry.")]
    public async Task ShouldPass_WhenEscapedJsonHoldsNoSecret(string text)
    {
        (await Blocking.EvaluateAsync(Ctx(text))).IsBlocked.Should().BeFalse();
    }

    // ── all of the value, and every value ──

    [Theory]
    [InlineData("api_key=abcdefghij1234567890!REMAINDERofSECRET", "api_key=[SECRET_REDACTED]")]
    [InlineData("api_key=abcdefghij1234567890!REMAINDERofSECRET and more", "api_key=[SECRET_REDACTED] and more")]
    [InlineData("apikey: abcdefghij1234567890$%^tail, next", "apikey: [SECRET_REDACTED], next")]
    [InlineData("?api_key=abcdefghij1234567890ABCD&page=2", "?api_key=[SECRET_REDACTED]&page=2")]
    [InlineData("(api_key=abcdefghij1234567890ABCD)", "(api_key=[SECRET_REDACTED])")]
    public async Task ShouldRedactTheWholeApiKey_WhenItHoldsOtherCharacters(string text, string expected)
    {
        (await RedactAsync(text)).Should().Be(expected);
    }

    [Theory]
    [InlineData("Pwd=decoy;Pwd=RealS3cret99;Server=db;", "Pwd=[SECRET_REDACTED];Pwd=[SECRET_REDACTED];Server=db;")]
    [InlineData("Server=db;Pwd=decoy;Pwd=RealS3cret99;", "Server=db;Pwd=[SECRET_REDACTED];Pwd=[SECRET_REDACTED];")]
    [InlineData("Server=db;Pwd=decoy;Database=app;Password=RealS3cret99", "Server=db;Pwd=[SECRET_REDACTED];Database=app;Password=[SECRET_REDACTED]")]
    [InlineData("Password=first1;Server=a;Database=x\nPassword=second2;Server=b;", "Password=[SECRET_REDACTED];Server=a;Database=x\nPassword=[SECRET_REDACTED];Server=b;")]
    [InlineData("Server=db;User Id=sa;Password=\"semi;colon pw\";Encrypt=true", "Server=db;User Id=sa;Password=\"[SECRET_REDACTED]\";Encrypt=true")]
    public async Task ShouldRedactEveryPassword_WhenAConnectionStringHoldsMoreThanOne(string text, string expected)
    {
        (await RedactAsync(text)).Should().Be(expected);
    }

    [Theory]
    [InlineData("Enter your Password=hunter2 on the login page")] // no server anywhere
    [InlineData("Password=hunter2\n\nServer=db.internal")] // a host key, but in another paragraph
    [InlineData("Server=db.internal;Database=app;Integrated Security=true;")]
    [InlineData("Server=db.internal;Password=;Database=app")]
    [InlineData("Server=db.internal;Password=<password>;Database=app")]
    [InlineData("Server=db.internal;Password=${DB_PASSWORD};Database=app")]
    [InlineData("Host: example.com\nContent-Type: text/plain\n\nMy password=hunter2 does not work")]
    public async Task ShouldPass_WhenNoConnectionStringHoldsAPassword(string text)
    {
        var rule = new SecretsDetectionRule(new() { Categories = SecretCategory.ConnectionString });

        (await rule.EvaluateAsync(Ctx(text))).IsBlocked.Should().BeFalse();
    }

    // ── a URI password with a slash in it ──

    [Theory]
    [InlineData("postgres://app:Zm9v/YmFyQmF6@db.internal:5432/prod", "postgres://app:[SECRET_REDACTED]@db.internal:5432/prod")]
    [InlineData("mongodb://admin:pa/ss/w0rd@mongo.internal:27017/admin", "mongodb://admin:[SECRET_REDACTED]@mongo.internal:27017/admin")]
    [InlineData("amqp://svc:Kq2/Lm4+Zx7==@rabbit.internal", "amqp://svc:[SECRET_REDACTED]@rabbit.internal")]
    [InlineData("see redis://:p4ss/w0rd@cache.internal:6379 for the cache", "see redis://:[SECRET_REDACTED]@cache.internal:6379 for the cache")]
    public async Task ShouldRedactTheUriPassword_WhenItHoldsASlash(string text, string expected)
    {
        (await Blocking.EvaluateAsync(Ctx(text))).IsBlocked.Should().BeTrue();
        (await RedactAsync(text)).Should().Be(expected);
    }

    [Theory]
    [InlineData("http://host:8080/users/jo@example.com")] // a port and a path with an address in it
    [InlineData("http://localhost:5173/@vite/client")]
    [InlineData("http://[::1]:5173/@vite/client")]
    [InlineData("https://example.com:443/path/user@domain.com/x")]
    [InlineData("https://registry.npmjs.org:443/@scope/pkg@1.2.3")]
    [InlineData("https://unpkg.com/react@18.3.1/umd/react.production.min.js")]
    [InlineData("ssh://git@github.com:22/org/repo.git")]
    [InlineData("https://medium.com/@someone/a-post-about-things-1a2b3c4d5e6f")]
    [InlineData("postgres://app@db.internal:5432/prod")] // no password
    [InlineData("postgres://app:${DB_PASSWORD}@db.internal:5432/prod")]
    [InlineData("Docs: https://example.com:8443/api/v2/users/42/contact/mail@example.org.")]
    public async Task ShouldPass_WhenAUriOnlyHoldsAPortAndAnAtSign(string text)
    {
        var result = await Blocking.EvaluateAsync(Ctx(text));

        result.IsBlocked.Should().BeFalse();
        (await RedactAsync(text)).Should().Be(text);
    }

    // ── an unfinished scan blocks unless configured otherwise ──

    [Fact]
    public void ShouldFailClosedByDefault()
    {
        new SecretsDetectionOptions().OnError.Should().Be(ErrorBehavior.FailClosed);
    }

    [Fact]
    public async Task ShouldBlock_WhenAPatternTimesOutAndOnErrorIsLeftAtItsDefault()
    {
        var rule = new SecretsDetectionRule(new() { CustomPatterns = new Dictionary<string, string> { ["slow"] = "(a+)+$" } });

        var result = await rule.EvaluateAsync(Ctx(new string('a', 60) + "!"));

        result.IsError.Should().BeTrue();
        result.IsBlocked.Should().BeTrue();
    }

    // ── the high-entropy check reports what it could not read ──

    private static readonly string Prose =
        string.Concat(Enumerable.Repeat("getUserAccountSettingsHandler 9f86d081884c7d659a2feaa0c55ad015 password: key= token: ", 400));

    [Fact]
    public void HighEntropyScan_ShouldCountTheChunk_WhenItRunsOutOfTime()
    {
        var detector = new HighEntropyDetector(20, TimeSpan.FromTicks(1));

        var found = detector.Scan(Prose, replacement: null, out _, out var unfinished);

        found.Should().BeFalse();
        unfinished.Should().BeGreaterThan(0);
    }

    [Fact]
    public void HighEntropyScan_ShouldCountNothing_WhenItFinishes()
    {
        var detector = new HighEntropyDetector(20, TimeSpan.FromSeconds(30));

        detector.Scan(Prose, replacement: null, out _, out var unfinished).Should().BeFalse();

        unfinished.Should().Be(0);
    }

    [Theory]
    [InlineData(ErrorBehavior.FailClosed, true)]
    [InlineData(ErrorBehavior.FailOpen, false)]
    public async Task ShouldReportAnError_WhenTheHighEntropyCheckRunsOutOfTime(ErrorBehavior onError, bool blocked)
    {
        var rule = new SecretsDetectionRule(
            new() { Categories = SecretCategory.GenericHighEntropy, OnError = onError },
            highEntropyTimeout: TimeSpan.FromTicks(1));

        var result = await rule.EvaluateAsync(Ctx(Prose + " token=q8Zr2LmX9vK4pTn7BwY3sHd6"));

        result.IsError.Should().BeTrue("a check that could not read the text has not found it clean");
        result.IsBlocked.Should().Be(blocked);
    }

    [Fact]
    public async Task ShouldKeepTheRedactionAndFlagIt_WhenTheHighEntropyCheckRunsOutOfTime()
    {
        var rule = new SecretsDetectionRule(
            new() { Categories = SecretCategory.Default | SecretCategory.GenericHighEntropy, Action = SecretAction.Redact },
            highEntropyTimeout: TimeSpan.FromTicks(1));

        var result = await rule.EvaluateAsync(Ctx("AKIAIOSFODNN7EXAMPLE " + Prose));

        result.IsModified.Should().BeTrue();
        result.ModifiedText.Should().StartWith("[SECRET_REDACTED] ");
        result.IsError.Should().BeTrue();
    }
}

/// <summary>Large inputs for the hand-written connection string scan and the chunked high-entropy check.</summary>
[Collection(LargeInputTestGroup.Name)]
public class SecretsShapeLargeInputTests(ITestOutputHelper output)
{
    private static GuardrailContext Ctx(string text) => new() { Text = text, Phase = GuardrailPhase.Output };

    private static string Repeat(string fragment, int length) =>
        string.Concat(Enumerable.Repeat(fragment, length / fragment.Length));

    // every fragment is what made a version of the connection string patterns do work in proportion
    // to the square of the line: password keys that each start a scan for a host key, host keys that
    // each start a scan for a password, and the whitespace inside "Data Source"
    [Theory]
    [InlineData("pwd=x;")]
    [InlineData("pwd=x ")]
    [InlineData("Password=a;b=c;")]
    [InlineData("pwd=\"x;")]
    [InlineData("Host=a;")]
    [InlineData("Server=a;b=c;")]
    [InlineData("Data    ")]
    [InlineData("Data Source ")]
    [InlineData("a=b;\n")]
    [InlineData(";")]
    public async Task ShouldFindTheConnectionStringInLinearTime_WhenItFollowsALineBuiltToMakeTheScanBacktrack(string fragment)
    {
        var rule = new SecretsDetectionRule(new() { Categories = SecretCategory.ConnectionString });
        var elapsed = new List<long>();

        foreach (var length in new[] { 32 * 1024, 320 * 1024, 4 * 1024 * 1024 })
        {
            var text = Repeat(fragment, length) + "\nPassword=RealS3cret99;Server=db.internal;";

            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var result = await rule.EvaluateAsync(Ctx(text));
            stopwatch.Stop();
            elapsed.Add(stopwatch.ElapsedMilliseconds);

            result.IsError.Should().BeFalse($"the scan of {length / 1024} KB finishes inside the match timeout");
            result.IsBlocked.Should().BeTrue();
            result.Reason.Should().Contain("connection-string");
        }

        output.WriteLine($"{fragment.Replace("\n", "\\n")}: 32 KB {elapsed[0]} ms, 320 KB {elapsed[1]} ms, 4 MB {elapsed[2]} ms");
    }

    [Fact]
    public async Task ShouldRedactEveryPassword_WhenALineHoldsThousandsOfThem()
    {
        var rule = new SecretsDetectionRule(new() { Categories = SecretCategory.ConnectionString, Action = SecretAction.Redact });
        var text = "Server=db;" + Repeat("Pwd=S3cr3t;", 110_000);

        var result = await rule.EvaluateAsync(Ctx(text));

        result.IsError.Should().BeFalse();
        // a password counts while a host key is within the last twenty-one segments before it
        result.ModifiedText.Should().StartWith("Server=db;" + Repeat("Pwd=[SECRET_REDACTED];", 22 * 20));
    }

    [Theory]
    [InlineData("scheme://u:")]
    [InlineData("postgres://u:a/")]
    [InlineData("://a:b/c@")]
    [InlineData("\\\"password\\\": \\\"")]
    [InlineData("\\\\\\\"")]
    [InlineData("api_key=abcdefghij1234567890!")]
    [InlineData("api_key=")]
    public async Task ShouldFindTheSecret_WhenItFollowsPaddingBuiltFromWhatTheChangedPatternsRead(string fragment)
    {
        var elapsed = new List<long>();

        foreach (var length in new[] { 32 * 1024, 320 * 1024 })
        {
            var text = Repeat(fragment, length) + "\nkey AKIAIOSFODNN7EXAMPLE";

            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var result = await new SecretsDetectionRule().EvaluateAsync(Ctx(text));
            stopwatch.Stop();
            elapsed.Add(stopwatch.ElapsedMilliseconds);

            result.IsBlocked.Should().BeTrue();
        }

        output.WriteLine($"{fragment}: 32 KB {elapsed[0]} ms, 320 KB {elapsed[1]} ms");
    }

    [Theory]
    [InlineData("scheme://u:")]
    [InlineData("postgres://u:a/")]
    [InlineData("://a:b/c@")]
    [InlineData("\\\"password\\\": \\\"")]
    [InlineData("\\\\\\\"")]
    [InlineData("api_key=")]
    public async Task ShouldFinishTheScan_WhenBenignPaddingIsBuiltFromWhatTheChangedPatternsRead(string fragment)
    {
        var rule = new SecretsDetectionRule(new() { OnError = ErrorBehavior.FailOpen });

        foreach (var length in new[] { 32 * 1024, 320 * 1024 })
        {
            var result = await rule.EvaluateAsync(Ctx(Repeat(fragment, length)));

            result.IsError.Should().BeFalse($"no pattern should need the match timeout on {length / 1024} KB of '{fragment}'");
        }
    }

    // the review's case: the token stands at the end of one line of a megabyte. The line used to be
    // one chunk, the chunk ran out of time, and the result was a clean pass.
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    public async Task ShouldFindTheToken_WhenItEndsAVeryLongLine(int megabytes)
    {
        var rule = new SecretsDetectionRule(new() { Categories = SecretCategory.GenericHighEntropy });
        var line = Repeat("getUserAccountSettingsHandlerForTenantsXy ", megabytes * 1024 * 1024);

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var result = await rule.EvaluateAsync(Ctx(line + "token=q8Zr2LmX9vK4pTn7BwY3sHd6"));
        stopwatch.Stop();

        output.WriteLine($"{megabytes} MB line: {stopwatch.ElapsedMilliseconds} ms, error={result.IsError}");
        result.IsBlocked.Should().BeTrue();
        result.Reason.Should().Contain("high-entropy-string");
    }

    [Fact]
    public async Task ShouldNeverPassClean_WhenALineHasNoPlaceToSplit()
    {
        // 24 MB without a space: one chunk. Either the check gets through it and finds the token, or
        // it reports the scan as unfinished - which blocks by default.
        var rule = new SecretsDetectionRule(new() { Categories = SecretCategory.GenericHighEntropy });
        var line = Repeat("a.b-c.d_e.", 24 * 1024 * 1024);

        var result = await rule.EvaluateAsync(Ctx(line + " token=q8Zr2LmX9vK4pTn7BwY3sHd6"));

        result.IsBlocked.Should().BeTrue();
    }
}
