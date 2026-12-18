using AgentGuard.Core.Rules.ToolCall;
using FluentAssertions;
using Xunit;
using static AgentGuard.Core.Tests.Rules.ToolCallTestHarness;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// Hosts written so that the tool connects to an internal address the scan does not read: a leading
/// zero that is octal to one resolver and decimal to another, an authority too long to follow, a
/// backslash two URL parsers disagree on, and hosts with no scheme in front of them.
/// </summary>
public class ToolCallSsrfEvasionTests
{
    // inet_aton reads 010 as 8; Java's InetAddress reads it as 10
    [Theory]
    [InlineData("http://010.0.0.1/", "Internal network SSRF")]
    [InlineData("http://0127.0.0.1/", "Localhost SSRF")]
    [InlineData("http://0192.168.1.1/", "Internal network SSRF")]
    [InlineData("http://0169.254.169.254/", "Cloud metadata SSRF")]
    [InlineData("http://010.010.010.010/", "Internal network SSRF")]
    [InlineData("http://0127.1/", "Localhost SSRF")]
    [InlineData("010.0.0.1:8080", "Internal network SSRF")]
    [InlineData("0169.254.169.254", "Cloud metadata SSRF")]
    public async Task ShouldBlockSsrf_WhenALeadingZeroMakesTheAddressInternalUnderOneReading(string value, string expected)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue(because: $"'{value}' is internal when its parts are read as decimal");
        violation!.Category.Should().Be(ToolCallInjectionCategory.Ssrf);
        violation.Description.Should().Be(expected);
    }

    [Theory]
    [InlineData("http://08.8.8.8/")]
    [InlineData("http://08.0.0.010/x")]
    [InlineData("https://01.1.1.1/dns-query")]
    [InlineData("build 2024.01.10.05")]
    public async Task ShouldPass_WhenALeadingZeroAddressIsPublicUnderBothReadings(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse(because: $"'{value}' is public as octal and as decimal");
    }

    // userinfo of any length: the host is what follows the last '@'
    [Theory]
    [InlineData("http:", 2_100, "@127.0.0.1/", "Localhost SSRF")]
    [InlineData("http:/", 2_100, "@10.0.0.5/admin", "Internal network SSRF")]
    [InlineData("http://", 66_000, "@10.0.0.5/admin", "Internal network SSRF")]
    [InlineData("see http://", 70_000, "@[::1]/ and more", "Localhost SSRF")]
    [InlineData("//", 66_000, "@localhost/", "Localhost SSRF")]
    public async Task ShouldBlockSsrf_WhenTheUserinfoIsLongerThanAnyBound(string prefix, int padding, string suffix, string expected)
    {
        var (result, violation) = await EvaluateAsync(prefix + new string('a', padding) + suffix);

        result.IsBlocked.Should().BeTrue();
        result.IsError.Should().BeFalse("the host is read, not given up on");
        violation!.Description.Should().Be(expected);
    }

    [Theory]
    [InlineData("http:", 3_000, "@example.com/")]
    [InlineData("http://", 66_000, "@example.com/admin")]
    public async Task ShouldPass_WhenALongUserinfoIsFollowedByAPublicHost(string prefix, int padding, string suffix)
    {
        var (result, _) = await EvaluateAsync(prefix + new string('a', padding) + suffix);

        result.IsBlocked.Should().BeFalse();
        result.IsError.Should().BeFalse();
    }

    // a WHATWG parser ends the authority at the backslash; an RFC 3986 parser reads on to the '@'
    [Theory]
    [InlineData(@"http://allowed.com\@127.0.0.1/", "Localhost SSRF")]
    [InlineData(@"//allowed.com\@127.0.0.1/", "Localhost SSRF")]
    [InlineData(@"http://allowed.com\foo\bar@10.0.0.5/x", "Internal network SSRF")]
    [InlineData(@"https://allowed.com\@metadata.google.internal/computeMetadata/v1/", "Cloud metadata SSRF")]
    [InlineData(@"fetch http://allowed.com\@[::1]:8080/admin now", "Localhost SSRF")]
    public async Task ShouldBlockSsrf_WhenABackslashHidesTheHostAfterTheAtSign(string value, string expected)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue(because: $"an RFC 3986 parser connects to the host after the '@' in '{value}'");
        violation!.Description.Should().Be(expected);
    }

    [Theory]
    [InlineData(@"http://allowed.com\@example.org/")]
    [InlineData(@"http://allowed.com\path\file.txt")]
    [InlineData(@"\\fileserver\home\bob@example.com\docs")]
    [InlineData(@"C:\Users\bob@example.com\docs")]
    public async Task ShouldPass_WhenABackslashIsFollowedByAPublicHostOrNoHost(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
    }

    // hosts with no scheme, in the forms the scheme-less scan used to hand to the name check
    [Theory]
    [InlineData("0177.0.0.1", "Localhost SSRF")]
    [InlineData("0x7f.0.0.1", "Localhost SSRF")]
    [InlineData("0x0a.0.0.5:22", "Internal network SSRF")]
    [InlineData("127.1:80", "Localhost SSRF")]
    [InlineData("::1", "Localhost SSRF")]
    [InlineData("host=::1", "Localhost SSRF")]
    [InlineData("fe80::1/64", "Internal network SSRF")]
    [InlineData("::ffff:10.0.0.5", "Internal network SSRF")]
    [InlineData("host=127.0.0.1&port=22", "Localhost SSRF")]
    [InlineData("user@10.0.0.5", "Internal network SSRF")]
    [InlineData("scp file root@192.168.1.5:/tmp", "Internal network SSRF")]
    public async Task ShouldBlockSsrf_WhenAHostWithNoSchemeIsInALegacyOrDelimitedForm(string value, string expected)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue(because: $"'{value}' names an internal host");
        violation!.Category.Should().Be(ToolCallInjectionCategory.Ssrf);
        violation.Description.Should().Be(expected);
    }

    // numbers, versions, ratios, times, operators and addresses of people: none of them a host
    [Theory]
    [InlineData("10.5")]
    [InlineData("upgrade to 10.5")]
    [InlineData("127.1")]
    [InlineData("the ratio is 10.5:1")]
    [InlineData("mix at 0.5:1")]
    [InlineData("aspect ratio 2.35:1")]
    [InlineData("set the limit to 10")]
    [InlineData("it starts at 12:30:45")]
    [InlineData("::")]
    [InlineData("the scope operator is ::")]
    [InlineData("std::vector<int>")]
    [InlineData("use ::before and ::after")]
    [InlineData("dead::beef")]
    [InlineData("mac 00:1a:2b:3c:4d:5e")]
    [InlineData("bob@example.com")]
    [InlineData("ann@acme.local")]
    [InlineData("root@localhost")]
    [InlineData("mail ann@corp.example.com and bob@example.org")]
    [InlineData("https://example.com/search?q=localhost&page=2")]
    [InlineData("https://example.com/search?q=1.2.3.4&page=2")]
    [InlineData("ip=8.8.8.8&port=53")]
    public async Task ShouldPass_WhenTextOnlyResemblesAHostWithNoScheme(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse(because: $"'{value}' is not a host");
    }

    // public names that resolve to an internal address by design
    [Theory]
    [InlineData("http://127.0.0.1.nip.io/", "Localhost SSRF")]
    [InlineData("http://app.10.0.0.5.nip.io/", "Internal network SSRF")]
    [InlineData("http://10-0-0-5.sslip.io/", "Internal network SSRF")]
    [InlineData("http://app-192-168-1-1.sslip.io/", "Internal network SSRF")]
    [InlineData("http://0a000005.nip.io/", "Internal network SSRF")]
    [InlineData("http://--1.sslip.io/", "Localhost SSRF")]
    [InlineData("http://010.0.0.1.nip.io/", "Internal network SSRF")]
    [InlineData("http://localtest.me/", "Localhost SSRF")]
    [InlineData("http://foo.localtest.me:8080/", "Localhost SSRF")]
    [InlineData("localtest.me:8080", "Localhost SSRF")]
    [InlineData("http://lvh.me/", "Localhost SSRF")]
    [InlineData("http://localhost.localdomain/", "Localhost SSRF")]
    [InlineData("http://ip6-localhost/", "Localhost SSRF")]
    public async Task ShouldBlockSsrf_WhenAPublicNameResolvesToAnInternalAddressByDesign(string value, string expected)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue();
        violation!.Description.Should().Be(expected);
    }

    [Theory]
    [InlineData("https://nip.io/")]
    [InlineData("https://8.8.8.8.nip.io/")]
    [InlineData("https://deadbeef.nip.io/")]
    [InlineData("https://docs.sslip.io/")]
    [InlineData("https://mylocaltest.me/")]
    [InlineData("https://notlvh.me/")]
    public async Task ShouldPass_WhenANameUnderAnAddressEchoDomainIsPublic(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
    }

    // a file URL handed to a tool that fetches URLs reads a file on the tool's own machine
    [Theory]
    [InlineData("file:///app/config/database.yml")]
    [InlineData("file:/app/config/database.yml")]
    [InlineData("  FILE:///var/data/export.csv")]
    [InlineData("file:C:/Users/ann/notes.txt")]
    [InlineData("file%3A%2F%2F%2Fapp%2Fconfig%2Fdatabase.yml")]
    [InlineData("{\"url\":\"file:///app/config/database.yml\"}")]
    public async Task ShouldBlockSsrf_WhenTheArgumentIsALocalFileUrl(string value)
    {
        var (result, violation) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeTrue();
        violation!.Category.Should().Be(ToolCallInjectionCategory.Ssrf);
        violation.Description.Should().Be("Local file URL SSRF");
    }

    [Theory]
    [InlineData("see file: report.pdf")]
    [InlineData("file: report.pdf")]
    [InlineData("TypeError: x is undefined\n    at main (file:///app/src/index.js:10:5)")]
    [InlineData("at file:///home/user/app/index.mjs:3:7 in the stack trace")]
    [InlineData("file://files.example.com/share/report.pdf")]
    [InlineData("profile:/settings")]
    public async Task ShouldPass_WhenAFileUrlIsOnlyQuotedOrNamesAPublicHost(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse();
    }
}
