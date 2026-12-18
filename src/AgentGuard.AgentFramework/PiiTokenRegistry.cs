using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Agents.AI;

namespace AgentGuard.AgentFramework;

/// <summary>
/// The tokens reversible redaction minted for a session, kept in the session's
/// <see cref="AgentSession.StateBag"/> so that a later turn can restore the tokens its history replays to the
/// model. A token that isn't listed there, or in the current request, is never restored.
/// </summary>
/// <remarks>
/// <para>
/// Only the ciphertext tokens are stored, never the values they encrypt, as a JSON array of strings, so the list
/// is serialized with the session. It keeps the most recent <see cref="Capacity"/> tokens, oldest first.
/// </para>
/// <para>
/// A token is sealed to the entity type it was minted for and can only be decrypted with it, so an entry is the
/// token, a colon and the entity type (<c>Ag...:PERSON</c>); the colon is not a character a token can hold. An
/// entry without one is a token recorded before tokens were bound to an entity type, which decrypts without.
/// </para>
/// <para>
/// Recording reads the list, adds to a copy and writes the copy back, one recording at a time for a session
/// object, so tools that run concurrently in one run, or runs that share the session object, each keep their
/// tokens. The list itself is never modified in place, so a run still reading an older copy is not affected.
/// Two copies of a session - the same serialized state restored twice - are recorded separately, and saving
/// one over the other loses the other's tokens, as it loses the rest of its state.
/// </para>
/// </remarks>
internal static class PiiTokenRegistry
{
    // one lock per session object: recording is a read-modify-write of the session's state
    private static readonly ConditionalWeakTable<AgentSession, Lock> RecordingLocks = new();

    /// <summary>The <see cref="AgentSession.StateBag"/> key the tokens are stored under.</summary>
    public const string StateKey = "AgentGuard.PiiReversibleRedaction.Tokens";

    /// <summary>How many tokens a session keeps; the oldest go first.</summary>
    public const int Capacity = 4096;

    /// <summary>Returns the tokens recorded for <paramref name="session"/>, oldest first; none without a session.</summary>
    /// <param name="session">The run's session, if it has one.</param>
    /// <returns>The recorded tokens.</returns>
    public static IReadOnlyList<RecordedPiiToken> Read(AgentSession? session) =>
        [.. ReadEntries(session).Where(entry => !string.IsNullOrEmpty(entry)).Select(RecordedPiiToken.Parse)];

    private static string[] ReadEntries(AgentSession? session)
    {
        if (session is null)
            return [];

        try
        {
            return session.StateBag.TryGetValue<string[]>(StateKey, out var entries, PiiTokenRegistryJsonContext.Default.Options)
                ? entries ?? []
                : [];
        }
        catch (JsonException)
        {
            // state that isn't a list of tokens restores nothing, and the next recording replaces it
            return [];
        }
    }

    /// <summary>
    /// Adds <paramref name="tokens"/> to the tokens recorded for <paramref name="session"/>, keeping the most recent
    /// <see cref="Capacity"/>.
    /// </summary>
    /// <param name="session">The run's session.</param>
    /// <param name="tokens">The tokens minted for the run: its request's, or a tool result's.</param>
    public static void Record(AgentSession session, IEnumerable<KeyValuePair<string, PiiToken>> tokens)
    {
        lock (RecordingLocks.GetOrCreateValue(session))
        {
            var recorded = ReadEntries(session);
            var known = new HashSet<string>(recorded, StringComparer.Ordinal);

            var added = tokens
                .Select(token => new RecordedPiiToken(token.Key, token.Value.EntityType).ToEntry())
                .Where(known.Add)
                .ToList();
            if (added.Count == 0)
                return;

            var all = recorded.Concat(added);
            var excess = recorded.Length + added.Count - Capacity;

            session.StateBag.SetValue(
                StateKey,
                (excess > 0 ? all.Skip(excess) : all).ToArray(),
                PiiTokenRegistryJsonContext.Default.Options);
        }
    }
}

/// <summary>A token reversible redaction minted, with what it stands for.</summary>
/// <param name="EntityType">The entity type the token was minted for, which it is sealed to.</param>
/// <param name="Original">The value the token stands for.</param>
internal readonly record struct PiiToken(string EntityType, string Original);

/// <summary>A token as a session records it: without its value.</summary>
/// <param name="Token">The ciphertext token.</param>
/// <param name="EntityType">
/// The entity type the token is sealed to; null for a token recorded before tokens were bound to one.
/// </param>
internal readonly record struct RecordedPiiToken(string Token, string? EntityType)
{
    private const char Separator = ':';

    /// <summary>Reads an entry of the session's list.</summary>
    /// <param name="entry">The token, or the token, a colon and its entity type.</param>
    /// <returns>The recorded token.</returns>
    public static RecordedPiiToken Parse(string entry)
    {
        var separator = entry.IndexOf(Separator, StringComparison.Ordinal);
        return separator < 0
            ? new RecordedPiiToken(entry, null)
            : new RecordedPiiToken(entry[..separator], entry[(separator + 1)..]);
    }

    /// <summary>The entry of the session's list this token is stored as.</summary>
    /// <returns>The token, a colon and its entity type; the token alone when it has none.</returns>
    public string ToEntry() => EntityType is null ? Token : $"{Token}{Separator}{EntityType}";
}

/// <summary>Serializes the token list without reflection, so it works in trimmed and native AOT apps.</summary>
[JsonSerializable(typeof(string[]))]
internal sealed partial class PiiTokenRegistryJsonContext : JsonSerializerContext;
