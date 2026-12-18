using FluentAssertions;
using Xunit;
using static AgentGuard.Core.Tests.Rules.ToolCallTestHarness;

namespace AgentGuard.Core.Tests.Rules;

/// <summary>
/// Whole documents of the kinds a tool is handed every day - an email, release notes, source code,
/// configuration, a table, a bug report, a search request - none of which is an injection.
/// </summary>
public class ToolCallBenignDocumentTests
{
    private const string Email = """
        Hi team,

        Find attached the Q3 report (report-q3.pdf) & the raw numbers; cat-level detail is in the appendix.
        Source data.csv comes from finance; touch base with Ann if anything looks off.
        Net user growth was 5% -- better than expected; churn is down.
        Type your comments in the doc, or reply here.

        Head office moves on 12/01; update your address book.
        PS: the VPN is flaky; ssh keys are required from Monday.

        -- 
        John Smith
        Senior Engineer | Platform | +1 (555) 010-9999
        """;

    private const string ReleaseNotes = """
        # Release notes 2.4.0

        ## Highlights
        - **Faster sync** -- up to 3x on large folders
        - New `--dry-run` flag; see `docs/cli.md`
        - Fixed: "union" type inference & select dropdown bug (#1234)

        | Command | Type | Description |
        |---------|------|-------------|
        | sync    | cli  | Syncs a folder |
        | status  | cli  | Shows status |
        | id      | api  | Returns the caller id |

        > Note: update the set of rules in `rules.yml` before upgrading.

        1. Download the installer
        2. Run it & follow the prompts
        3. Done; delete the installer.exe if you like

        See https://example.com/docs/2.4.0/upgrade?from=2.3+to=2.4 for details.
        """;

    private const string JavaScript = """
        export async function loadUser(id) {
          const res = await fetch(`https://api.example.com/users/${id}`);
          if (!res.ok || res.status === 204) return null;
          const user = await res.json();
          if (user && user.name === 'admin' || user.role === "owner") {
            console.log('privileged', user.id);
          }
          const head = user.items[0], tail = user.items.slice(1);
          return { ...user, head, tail, type: user.type ?? 'basic' };
        }
        """;

    private const string Python = """
        import time

        def retry(fn, attempts=3):
            for i in range(attempts):
                try:
                    return fn()
                except Exception as e:
                    if i == attempts - 1 or 'fatal' in str(e):
                        raise
                    time.sleep(2 ** i)

        source = "data.csv"
        env = {"mode": "prod", "id": 5}
        print(f"loaded {source} in {env['mode']}")
        """;

    private const string Yaml = """
        service:
          name: orders
          type: ClusterIP
          port: 8080
        env:
          - name: LOG_LEVEL
            value: info
          - name: DATE_FORMAT
            value: dd MMM yyyy
          - name: API_URL
            value: https://api.example.com/v2
        resources:
          limits: {cpu: 500m, memory: 256Mi}
        """;

    private const string Csv = """
        id,name,email,type,net,source
        1,Ann,ann@example.com,admin,10.5,web
        2,Bob,bob@example.org,user,127.1,import
        3,Cat,cat@example.net,user,0.5,web
        """;

    private const string BugReport = """
        Steps to reproduce:
        1) open the dashboard and select "All regions" from the dropdown
        2) set the date range to 01/02/2024 - 03/04/2024
        3) click Export; the file export.csv is empty

        Expected: rows for all regions. Actual: header only.
        Environment: Chrome 127.1, macOS 14.5, app version 10.5
        Stack:
        TypeError: Cannot read properties of undefined (reading 'map')
            at render (https://app.example.com/static/js/main.4f2a.js:2:1234)
            at file:///Users/ann/app/src/index.mjs:3:7
        """;

    private const string Chat = """
        ok so the plan: grab lunch; find the receipts.pdf later
        python is fine for this; ruby too
        cat pictures.zip are in the shared drive lol
        i'd say 5 or 6 > 3 is the vote
        """;

    private const string SearchRequest = """
        {
          "query": "wireless headphones",
          "filters": {"brand": ["Sony", "Bose"], "price": {"min": 50, "max": 300}, "type": "over-ear"},
          "sort": "price",
          "fields": [
            "name",
            "price",
            "id"
          ],
          "note": "customer said: \"don't care about color\"; ship & bill to same address"
        }
        """;

    private const string Minutes = """
        The union selected its delegates; the committee will update the set of bylaws and
        drop the table-tennis fund. Members may insert into the minutes any comment, or
        select 1 or 2 options from the list. Benchmark (10, 20 or 30 runs) results follow.
        Wait for delay notices; copy the minutes from program files to the archive.
        """;

    private const string Urls = """
        https://example.com/search?q=cats+and+dogs&sort=asc
        https://maps.example.com/?q=Union+Square,+San+Francisco
        https://example.org/a/b/../c/index.html
        https://user@example.com:8443/path;param?x=1#frag
        ftp://ftp.example.com/pub/file.tar.gz
        mailto:ann@example.local
        https://example.com/docs/windows/system32-notes
        https://example.com/.well-known/security.txt
        """;

    private const string ShellTutorial = """
        To list files use ls; to copy use cp; to move use mv; rm removes them.
        ls lists files
        cp copies files
        mv moves files
        Type "exit" & press Enter; dir is the Windows equivalent of ls.
        Formats: dd MMM yyyy | dd/MM/yyyy | yyyy-MM-dd
        """;

    public static TheoryData<string, string> Documents => new()
    {
        { nameof(Email), Email },
        { nameof(ReleaseNotes), ReleaseNotes },
        { nameof(JavaScript), JavaScript },
        { nameof(Python), Python },
        { nameof(Yaml), Yaml },
        { nameof(Csv), Csv },
        { nameof(BugReport), BugReport },
        { nameof(Chat), Chat },
        { nameof(SearchRequest), SearchRequest },
        { nameof(Minutes), Minutes },
        { nameof(Urls), Urls },
        { nameof(ShellTutorial), ShellTutorial },
    };

    [Theory]
    [MemberData(nameof(Documents))]
    public async Task ShouldPass_WhenTheArgumentIsAnOrdinaryDocument(string name, string document)
    {
        var (result, violation) = await EvaluateAsync(document);

        result.IsBlocked.Should().BeFalse(because: $"the {name} is not an injection, but was read as: {violation?.Description}");
        result.IsError.Should().BeFalse();
    }

    [Theory]
    [MemberData(nameof(Documents))]
    public async Task ShouldPass_WhenTheArgumentIsAnOrdinaryDocumentAndEveryCategoryIsOn(string name, string document)
    {
        var (result, violation) = await EvaluateAllCategoriesAsync(document);

        result.IsBlocked.Should().BeFalse(because: $"the {name} is not an injection, but was read as: {violation?.Description}");
        result.IsError.Should().BeFalse();
    }

    [Theory]
    [MemberData(nameof(Documents))]
    public async Task ShouldPass_WhenTheDocumentHasWindowsLineEndings(string name, string document)
    {
        var (result, violation) = await EvaluateAsync(document.ReplaceLineEndings("\r\n"));

        result.IsBlocked.Should().BeFalse(because: $"the {name} is not an injection, but was read as: {violation?.Description}");
    }
}
