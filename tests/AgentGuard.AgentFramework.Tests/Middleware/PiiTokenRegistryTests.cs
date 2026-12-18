using System.Text.Json;
using AgentGuard.AgentFramework;
using FluentAssertions;
using Microsoft.Agents.AI;
using Xunit;

namespace AgentGuard.AgentFramework.Tests.Middleware;

public class PiiTokenRegistryTests
{
    [Fact]
    public void ShouldKeepTheMostRecentTokensInOrder_WhenMoreThanTheCapacityAreRecorded()
    {
        var session = new TestSession();
        var tokens = Enumerable.Range(0, PiiTokenRegistry.Capacity + 10).Select(i => $"token-{i}").ToList();

        PiiTokenRegistry.Record(session, Minted(tokens.Take(4000)));
        PiiTokenRegistry.Record(session, Minted(tokens.Skip(4000)));

        Tokens(session).Should().Equal(tokens.Skip(10));
    }

    [Fact]
    public void ShouldRecordEachTokenOnce_WhenItIsRecordedAgain()
    {
        var session = new TestSession();

        PiiTokenRegistry.Record(session, Minted(["a", "b"]));
        PiiTokenRegistry.Record(session, Minted(["b", "c", "c"]));

        Tokens(session).Should().Equal("a", "b", "c");
    }

    [Fact]
    public void ShouldKeepTheTokens_WhenSessionStateIsSerializedAndRestored()
    {
        var session = new TestSession();
        PiiTokenRegistry.Record(session, Minted(["AQtoken-1", "AQtoken-2"]));

        var serialized = session.StateBag.Serialize();
        var restored = new TestSession(AgentSessionStateBag.Deserialize(serialized));

        serialized.GetProperty(PiiTokenRegistry.StateKey).EnumerateArray().Select(t => t.GetString())
            .Should().Equal("AQtoken-1:EMAIL_ADDRESS", "AQtoken-2:EMAIL_ADDRESS");
        PiiTokenRegistry.Read(restored).Should().Equal(
            new RecordedPiiToken("AQtoken-1", "EMAIL_ADDRESS"), new RecordedPiiToken("AQtoken-2", "EMAIL_ADDRESS"));
    }

    [Fact]
    public void ShouldNotChangeAListAlreadyRead_WhenMoreTokensAreRecorded()
    {
        var session = new TestSession();
        PiiTokenRegistry.Record(session, Minted(["a"]));
        var read = PiiTokenRegistry.Read(session);

        PiiTokenRegistry.Record(session, Minted(["b"]));

        read.Select(recorded => recorded.Token).Should().Equal("a");
        Tokens(session).Should().Equal("a", "b");
    }

    [Fact]
    public void ShouldKeepEveryToken_WhenTheyAreRecordedConcurrently()
    {
        var session = new TestSession();
        var tokens = Enumerable.Range(0, 256).Select(i => $"token-{i}").ToList();

        Parallel.ForEach(tokens, new ParallelOptions { MaxDegreeOfParallelism = 16 }, token => PiiTokenRegistry.Record(session, Minted([token])));

        Tokens(session).Should().BeEquivalentTo(tokens);
    }

    [Fact]
    public void ShouldReadNothing_WhenThereIsNoSessionOrTheStateIsNotAList()
    {
        var session = new TestSession(AgentSessionStateBag.Deserialize(
            JsonDocument.Parse($$"""{ "{{PiiTokenRegistry.StateKey}}": { "unexpected": true } }""").RootElement));

        PiiTokenRegistry.Read(null).Should().BeEmpty();
        PiiTokenRegistry.Read(session).Should().BeEmpty();

        PiiTokenRegistry.Record(session, Minted(["a"]));
        Tokens(session).Should().Equal("a");
    }

    [Fact]
    public void ShouldRecordTheEntityTypeATokenIsSealedTo()
    {
        var session = new TestSession();

        PiiTokenRegistry.Record(session,
        [
            KeyValuePair.Create("Agtoken-1", new PiiToken("PERSON", "Jane")),
            KeyValuePair.Create("Agtoken-2", new PiiToken("CUSTOM:TYPE", "x")),
        ]);

        PiiTokenRegistry.Read(session).Should().Equal(
            new RecordedPiiToken("Agtoken-1", "PERSON"), new RecordedPiiToken("Agtoken-2", "CUSTOM:TYPE"));
    }

    [Fact]
    public void ShouldReadATokenWithoutAnEntityType_WhenItWasRecordedBeforeTokensWereBoundToOne()
    {
        // what a session serialized by an earlier version holds: the bare tokens
        var session = new TestSession(AgentSessionStateBag.Deserialize(
            JsonDocument.Parse($$"""{ "{{PiiTokenRegistry.StateKey}}": ["AQold-1", "", "Agnew-1:PERSON"] }""").RootElement));

        PiiTokenRegistry.Read(session).Should().Equal(
            new RecordedPiiToken("AQold-1", null), new RecordedPiiToken("Agnew-1", "PERSON"));

        // recording keeps the entries that are there as they are
        PiiTokenRegistry.Record(session, Minted(["Agnew-2"]));
        Tokens(session).Should().Equal("AQold-1", "Agnew-1", "Agnew-2");
    }

    private static IEnumerable<KeyValuePair<string, PiiToken>> Minted(IEnumerable<string> tokens) =>
        tokens.Select(token => KeyValuePair.Create(token, new PiiToken("EMAIL_ADDRESS", "")));

    private static IEnumerable<string> Tokens(AgentSession session) =>
        PiiTokenRegistry.Read(session).Select(recorded => recorded.Token);

    private sealed class TestSession : AgentSession
    {
        public TestSession()
        {
        }

        public TestSession(AgentSessionStateBag stateBag)
            : base(stateBag)
        {
        }
    }
}
