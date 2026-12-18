using AgentGuard.Core.Rules.ToolCall;
using FluentAssertions;
using Xunit;
using static AgentGuard.Core.Tests.Rules.ToolCallTestHarness;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// Traversals written to survive a filter or a character mapping, and credential files named
/// without the leading slash or drive the list used to require.
/// </summary>
public class ToolCallPathEvasionTests
{
    // "....//" is "../" once a filter has deleted the "../" inside it
    [Theory]
    [InlineData("....//....//app/x")]
    [InlineData("..././..././app/x")]
    [InlineData(@"....\\....\\app\x")]
    [InlineData(@"....\/....\/app/x")]
    [InlineData("static/....//secret.txt")]
    public async Task ShouldBlockTraversal_WhenAParentSegmentIsNestedInsideAnother(string path)
    {
        var (result, violation) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeTrue();
        violation!.Description.Should().Be("Directory traversal (../)");
    }

    [Theory]
    [InlineData("....%2f%2f....%2f%2fapp/x")]
    [InlineData("%2e%2e%2e%2e//app/x")]
    public async Task ShouldBlockTraversal_WhenANestedParentSegmentIsEncoded(string path)
    {
        var (result, violation) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeTrue();
        violation!.Description.Should().Be("Encoded directory traversal");
    }

    // fullwidth dots and slashes, and the division and fraction slashes, become the ASCII ones
    // under a best-fit or compatibility mapping
    [Theory]
    [InlineData("\uFF0E\uFF0E\uFF0F\uFF0E\uFF0E\uFF0Fapp/x")]
    [InlineData("\uFF0E\uFF0E/secret.txt")]
    [InlineData("..\uFF0F..\uFF0Fapp/x")]
    [InlineData("..\uFF3C..\uFF3Capp")]
    [InlineData("..%u2215..%u2215app")]
    [InlineData("..\u2215..\u2215app")]
    [InlineData("..%ef%bc%8f..%ef%bc%8fapp")]
    public async Task ShouldBlockTraversal_WhenDotsOrSlashesAreLookalikes(string path)
    {
        var (result, violation) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeTrue(because: $"'{path}' is a traversal once its look-alikes are mapped");
        violation!.Description.Should().Be("Encoded directory traversal");
    }

    [Theory]
    [InlineData("\uFF0Fetc\uFF0Fpasswd")]
    [InlineData(".ssh/id_rsa")]
    [InlineData(".ssh/authorized_keys")]
    [InlineData(".aws/credentials")]
    [InlineData(".kube/config")]
    [InlineData("backup of .gnupg/secring.gpg")]
    [InlineData(@"\Windows\win.ini")]
    [InlineData("/windows/system32/drivers/etc/hosts")]
    [InlineData("/etc/crontab")]
    [InlineData("/etc/cron.d/backup")]
    [InlineData("/var/spool/cron/root")]
    [InlineData(".netrc")]
    [InlineData(".npmrc")]
    [InlineData("./.git-credentials")]
    public async Task ShouldBlockPath_WhenACredentialOrSystemFileIsNamedWithoutItsRoot(string path)
    {
        var (result, violation) = await EvaluateAsync(path);

        result.IsBlocked.Should().BeTrue(because: $"'{path}' names a sensitive file");
        violation!.Category.Should().Be(ToolCallInjectionCategory.PathTraversal);
        violation.Description.Should().Be("Absolute path to sensitive files");
    }

    [Theory]
    [InlineData("docs/readme.md")]
    [InlineData("wait.... // what")]
    [InlineData("TODO....// fix")]
    [InlineData("a/.../b")]
    [InlineData("~/.../.config/x")]
    [InlineData("my.ssh/notes")]
    [InlineData("tools/x.aws/credentials-helper")]
    [InlineData("https://docs.example.com/windows/system32/overview")]
    [InlineData(@"C:\Users\ann\Documents\windows\win.ini.bak.txt")]
    [InlineData("add the token to your .npmrc")]
    [InlineData("src/crontab-parser.ts")]
    [InlineData("docs/etc/crontab-format.md")]
    [InlineData("1\u20442 cup of sugar")]
    [InlineData("\u65E5\u672C\u8A9E\u306E\u30C6\u30AD\u30B9\u30C8\u3002\u3053\u308C\u306F\u3000\u30C6\u30B9\u30C8\uFF0E")]
    [InlineData("\u4FA1\u683C\uFF0F\u6570\u91CF")]
    public async Task ShouldPass_WhenAPathOrTextOnlyResemblesTheNewShapes(string value)
    {
        var (result, _) = await EvaluateAsync(value);

        result.IsBlocked.Should().BeFalse(because: $"'{value}' is an ordinary path or text");
    }

    [Theory]
    [InlineData("\uFF0E\uFF0E\uFF0Fx", "../x")]
    [InlineData("a\u2215b\u2044c\u29F8d", "a/b/c/d")]
    [InlineData("a\uFF3Cb\u2216c", @"a\b\c")]
    public void FoldLookalikes_ShouldMapEachLookalikeToItsAsciiCharacter(string text, string expected)
    {
        PathTraversalDetector.FoldLookalikes(text).Should().Be(expected);
    }

    [Theory]
    [InlineData("")]
    [InlineData("../x")]
    [InlineData("\u3002")]
    public void FoldLookalikes_ShouldReturnNull_WhenTextHoldsNoLookalike(string text)
    {
        PathTraversalDetector.FoldLookalikes(text).Should().BeNull();
    }
}
