using System.Text;
using System.Text.Json;

namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// The strings inside a tool call argument that is itself JSON - an object or an array - so each
/// one can be checked the way a flat argument is.
/// </summary>
/// <remarks>
/// <para>
/// Checked only as JSON text, a nested value keeps its quotes, braces and escapes around it, which
/// hides it from every check that looks at where a value starts or ends, and from any check when the
/// value is written with <c>\u</c> escapes. Property names are read as well as values: a tool that
/// walks an object uses its keys as file names, column names and hosts just as it uses its values.
/// </para>
/// <para>
/// The document is read as a stream of tokens, in the order it is written and at whatever depth, so
/// nesting alone never stops the read. What is bounded is how many distinct strings are handed back
/// (<see cref="MaxValues"/>) and how many times a string that is JSON in turn is opened
/// (<see cref="MaxNestedDocuments"/>). Reaching either bound, or meeting a string that cannot be
/// decoded, is reported through <c>complete</c>: the strings that were not read have not been
/// checked, and the caller must not take the argument for clean.
/// </para>
/// </remarks>
internal static class JsonArgumentValues
{
    /// <summary>How many distinct strings of one argument are read.</summary>
    internal const int MaxValues = 4096;

    /// <summary>How many documents deep a string that is JSON in turn is opened, the argument itself included.</summary>
    internal const int MaxNestedDocuments = 3;

    private static readonly JsonReaderOptions Options = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,

        // no recursion here, so depth costs nothing: a text can't nest deeper than it is long
        MaxDepth = int.MaxValue
    };

    /// <summary>
    /// The distinct strings in <paramref name="text"/> - property names and values, in document
    /// order - or none when it is not a JSON object or array.
    /// </summary>
    /// <param name="text">The argument value.</param>
    /// <param name="complete">
    /// <c>false</c> when the argument holds strings that were not returned: more than
    /// <see cref="MaxValues"/> of them, JSON nested in strings beyond <see cref="MaxNestedDocuments"/>,
    /// or a string no decoder accepts.
    /// </param>
    internal static List<string> Find(string text, out bool complete)
    {
        var collector = new Collector();
        collector.Collect(text, MaxNestedDocuments);

        complete = collector.Complete;
        return collector.Values;
    }

    private sealed class Collector
    {
        private readonly HashSet<string> _seen = new(StringComparer.Ordinal);

        internal List<string> Values { get; } = [];

        internal bool Complete { get; private set; } = true;

        internal void Collect(string text, int documentsLeft)
        {
            if (!LooksLikeJsonContainer(text))
                return;

            // strings are kept aside until the document has been read to its end: a text that only
            // starts like JSON is not parsed by the tool either
            var found = new List<string>();
            var readable = true;

            try
            {
                var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(text), Options);
                while (reader.Read())
                {
                    if (reader.TokenType is not (JsonTokenType.String or JsonTokenType.PropertyName))
                        continue;

                    try
                    {
                        if (reader.GetString() is { } value && !string.IsNullOrWhiteSpace(value))
                            found.Add(value);
                    }
                    catch (InvalidOperationException)
                    {
                        // an escape that forms no character (a lone surrogate): lenient parsers
                        // accept it, so the tool may read a string this one cannot
                        readable = false;
                    }
                }
            }
            catch (JsonException)
            {
                return;
            }

            if (!readable)
                Complete = false;

            if (documentsLeft == 0)
            {
                // JSON inside a string inside JSON, deeper than is opened: its strings stay unread
                if (found.Count > 0)
                    Complete = false;

                return;
            }

            foreach (var value in found)
            {
                if (!_seen.Add(value))
                    continue;

                if (Values.Count >= MaxValues)
                {
                    Complete = false;
                    return;
                }

                Values.Add(value);
                Collect(value, documentsLeft - 1);
            }
        }
    }

    private static bool LooksLikeJsonContainer(string text)
    {
        var trimmed = text.AsSpan().Trim();
        return trimmed.Length >= 2
            && ((trimmed[0] == '{' && trimmed[^1] == '}') || (trimmed[0] == '[' && trimmed[^1] == ']'));
    }
}
