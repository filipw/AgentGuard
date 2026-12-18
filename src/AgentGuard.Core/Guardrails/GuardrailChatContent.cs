using System.Text.Encodings.Web;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentGuard.Core.Rules.ToolCall;
using AgentGuard.Core.Rules.ToolResult;
using Microsoft.Extensions.AI;

namespace AgentGuard.Core.Guardrails;

/// <summary>
/// Helpers the adapters use to move between Microsoft.Extensions.AI content and the text and
/// property-bag entries the guardrail rules evaluate.
/// </summary>
public static class GuardrailChatContent
{
    // readable JSON for rules to scan: markup and non-ASCII text stay as written instead of escaped
    private static readonly JsonSerializerOptions ReadableJson = new(AIJsonUtilities.DefaultOptions)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false
    };

    /// <summary>
    /// Returns a copy of <paramref name="message"/> whose text is <paramref name="text"/>. Only the
    /// text content is replaced: images, files, function calls, reasoning and other non-text content
    /// stay, as do the role, author, message id, timestamp and additional properties.
    /// </summary>
    /// <remarks>
    /// The raw provider representation is deliberately not carried over - it still holds the original
    /// text. An empty <paramref name="text"/> removes the text content altogether.
    /// </remarks>
    /// <param name="message">The message to copy.</param>
    /// <param name="text">The new text.</param>
    /// <returns>The rewritten message.</returns>
    public static ChatMessage WithText(ChatMessage message, string text)
    {
        ArgumentNullException.ThrowIfNull(message);

        return new ChatMessage(message.Role, ReplaceText(message.Contents, text))
        {
            AuthorName = message.AuthorName,
            MessageId = message.MessageId,
            CreatedAt = message.CreatedAt,
            AdditionalProperties = message.AdditionalProperties
        };
    }

    /// <summary>
    /// Replaces the text content in <paramref name="contents"/> with a single <see cref="TextContent"/>
    /// holding <paramref name="text"/>, placed where the first text content was. Every other content
    /// item keeps its position.
    /// </summary>
    /// <param name="contents">The original content items.</param>
    /// <param name="text">The new text; empty removes the text content.</param>
    /// <returns>A new content list.</returns>
    public static IList<AIContent> ReplaceText(IEnumerable<AIContent> contents, string text)
    {
        ArgumentNullException.ThrowIfNull(contents);

        var result = new List<AIContent>();
        var placed = string.IsNullOrEmpty(text);

        foreach (var content in contents)
        {
            if (content is TextContent)
            {
                if (!placed)
                {
                    result.Add(new TextContent(text));
                    placed = true;
                }

                continue;
            }

            result.Add(content);
        }

        if (!placed)
            result.Insert(0, new TextContent(text));

        return result;
    }

    /// <summary>
    /// Returns a copy of <paramref name="update"/> whose text is <paramref name="text"/>. Only the text
    /// content is replaced: function calls, usage and other non-text content stay, as do the role,
    /// author, ids, timestamp, model, finish reason, continuation token and additional properties.
    /// </summary>
    /// <remarks>
    /// The raw provider representation is not carried over, since it still holds the original text. An
    /// empty <paramref name="text"/> removes the text content altogether.
    /// </remarks>
    /// <param name="update">The update to copy.</param>
    /// <param name="text">The new text.</param>
    /// <returns>The rewritten update.</returns>
    public static ChatResponseUpdate WithText(ChatResponseUpdate update, string text)
    {
        ArgumentNullException.ThrowIfNull(update);

        return new ChatResponseUpdate(update.Role, ReplaceText(update.Contents, text))
        {
            AuthorName = update.AuthorName,
            MessageId = update.MessageId,
            ResponseId = update.ResponseId,
            ConversationId = update.ConversationId,
            CreatedAt = update.CreatedAt,
            ModelId = update.ModelId,
            FinishReason = update.FinishReason,
            ContinuationToken = update.ContinuationToken,
            AdditionalProperties = update.AdditionalProperties
        };
    }

    /// <summary>
    /// Returns the reasoning text in <paramref name="contents"/>: the text of every
    /// <see cref="TextReasoningContent"/>, concatenated. <see cref="ChatMessage.Text"/> does not include it.
    /// </summary>
    /// <param name="contents">The content items of a message or update.</param>
    /// <returns>The reasoning text, or an empty string when there is none.</returns>
    public static string GetReasoningText(IEnumerable<AIContent> contents)
    {
        ArgumentNullException.ThrowIfNull(contents);

        return string.Concat(contents.OfType<TextReasoningContent>().Select(reasoning => reasoning.Text));
    }

    /// <summary>
    /// Returns a copy of <paramref name="message"/> whose reasoning text is <paramref name="reasoningText"/>
    /// (see <see cref="ReplaceReasoningText"/>). The answer text, every other content, the role, author,
    /// message id, timestamp and additional properties stay.
    /// </summary>
    /// <param name="message">The message to copy.</param>
    /// <param name="reasoningText">The new reasoning text; empty removes it.</param>
    /// <returns>The rewritten message.</returns>
    public static ChatMessage WithReasoningText(ChatMessage message, string reasoningText)
    {
        ArgumentNullException.ThrowIfNull(message);

        return new ChatMessage(message.Role, ReplaceReasoningText(message.Contents, reasoningText))
        {
            AuthorName = message.AuthorName,
            MessageId = message.MessageId,
            CreatedAt = message.CreatedAt,
            AdditionalProperties = message.AdditionalProperties
        };
    }

    /// <summary>
    /// Replaces the reasoning text in <paramref name="contents"/> with <paramref name="reasoningText"/>,
    /// placed where the first <see cref="TextReasoningContent"/> was. Every other content item keeps its
    /// position.
    /// </summary>
    /// <remarks>
    /// Encrypted reasoning (<see cref="TextReasoningContent.ProtectedData"/>) stays on the item that carried
    /// it, with only its text replaced or removed: providers such as the OpenAI Responses API need it
    /// back to continue a tool-calling turn. A reasoning item left with neither text nor protected data is
    /// dropped.
    /// </remarks>
    /// <param name="contents">The original content items.</param>
    /// <param name="reasoningText">The new reasoning text; empty removes the reasoning text.</param>
    /// <returns>A new content list.</returns>
    public static IList<AIContent> ReplaceReasoningText(IEnumerable<AIContent> contents, string reasoningText)
    {
        ArgumentNullException.ThrowIfNull(contents);

        var result = new List<AIContent>();
        var placed = string.IsNullOrEmpty(reasoningText);

        foreach (var content in contents)
        {
            if (content is not TextReasoningContent reasoning)
            {
                result.Add(content);
                continue;
            }

            var text = placed ? "" : reasoningText;
            placed = true;

            if (text.Length == 0 && reasoning.ProtectedData is null)
                continue;

            result.Add(new TextReasoningContent(text)
            {
                ProtectedData = reasoning.ProtectedData,
                AdditionalProperties = reasoning.AdditionalProperties
            });
        }

        if (!placed)
            result.Insert(0, new TextReasoningContent(reasoningText));

        return result;
    }

    /// <summary>
    /// Makes <paramref name="answer"/> the whole text of a response: it goes into the last assistant
    /// message that has text, the other assistant messages lose their text, and a message left with no
    /// content is dropped. Non-text content and the other messages stay as they are.
    /// </summary>
    /// <remarks>
    /// Use it when one piece of text replaces everything the response said, such as a re-asked answer or
    /// the rewritten text of a progressively streamed response. When no assistant message has text, the
    /// answer is added as a new assistant message.
    /// </remarks>
    /// <param name="messages">The response's messages.</param>
    /// <param name="answer">The text that replaces the response's text.</param>
    /// <returns>A new message list.</returns>
    public static List<ChatMessage> ReplaceAnswer(IReadOnlyList<ChatMessage> messages, string answer)
    {
        ArgumentNullException.ThrowIfNull(messages);
        ArgumentNullException.ThrowIfNull(answer);

        var last = -1;
        for (var i = messages.Count - 1; i >= 0; i--)
        {
            if (IsAnswer(messages[i]))
            {
                last = i;
                break;
            }
        }

        var result = new List<ChatMessage>(messages.Count + 1);

        for (var i = 0; i < messages.Count; i++)
        {
            if (!IsAnswer(messages[i]))
            {
                result.Add(messages[i]);
                continue;
            }

            var rewritten = WithText(messages[i], i == last ? answer : "");
            if (rewritten.Contents.Count > 0)
                result.Add(rewritten);
        }

        if (last < 0 && answer.Length > 0)
            result.Add(new ChatMessage(ChatRole.Assistant, answer));

        return result;

        static bool IsAnswer(ChatMessage message) =>
            message.Role == ChatRole.Assistant && !string.IsNullOrEmpty(message.Text);
    }

    /// <summary>
    /// Builds the streaming updates that deliver <paramref name="messages"/> as <paramref name="response"/>:
    /// one update per message with its role, author, message id, timestamp, contents and additional
    /// properties, each carrying the response id, conversation id and model; then, when the response has
    /// any, one closing update with its usage, finish reason, continuation token and additional properties.
    /// </summary>
    /// <remarks>
    /// Combined with <c>ToChatResponse()</c>, the updates give back the messages (consecutive messages are
    /// told apart by their role, author or message id, as when the response was first combined from
    /// updates), the usage and the finish reason. The raw provider representations are not carried over.
    /// </remarks>
    /// <param name="response">The response whose metadata the updates carry.</param>
    /// <param name="messages">The messages to deliver, usually a rewritten form of the response's own.</param>
    /// <returns>The updates, in order.</returns>
    public static List<ChatResponseUpdate> ToUpdates(ChatResponse response, IEnumerable<ChatMessage> messages)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(messages);

        var updates = new List<ChatResponseUpdate>();

        foreach (var message in messages)
        {
            updates.Add(new ChatResponseUpdate(message.Role, [.. message.Contents])
            {
                AuthorName = message.AuthorName,
                MessageId = message.MessageId,
                CreatedAt = message.CreatedAt ?? response.CreatedAt,
                AdditionalProperties = message.AdditionalProperties,
                ResponseId = response.ResponseId,
                ConversationId = response.ConversationId,
                ModelId = response.ModelId
            });
        }

        if (response.Usage is not null || response.FinishReason is not null ||
            response.ContinuationToken is not null || response.AdditionalProperties is { Count: > 0 })
        {
            // no role or message id, so it closes the last message rather than starting a new one
            var closing = new ChatResponseUpdate
            {
                ResponseId = response.ResponseId,
                ConversationId = response.ConversationId,
                ModelId = response.ModelId,
                CreatedAt = response.CreatedAt,
                FinishReason = response.FinishReason,
                ContinuationToken = response.ContinuationToken,
                AdditionalProperties = response.AdditionalProperties
            };

            if (response.Usage is { } usage)
                closing.Contents.Add(new UsageContent(usage));

            updates.Add(closing);
        }

        return updates;
    }

    /// <summary>The tool name a code interpreter result is checked under.</summary>
    public const string CodeInterpreterToolName = "code_interpreter";

    /// <summary>The tool name a web search result is checked under.</summary>
    public const string WebSearchToolName = "web_search";

    /// <summary>
    /// Extracts the tool calls in <paramref name="contents"/> as <see cref="AgentToolCall"/>s for
    /// <see cref="ToolCallGuardrailRule"/>: function calls, calls to the tools of a hosted MCP server,
    /// and the call inside a tool approval request or an approved approval response.
    /// </summary>
    /// <remarks>
    /// The service's own code interpreter and web search are left out: what they are given is code and
    /// search terms by design, which the injection patterns for tool arguments would only misread.
    /// Their results are extracted by <see cref="ExtractToolResults"/> like any other.
    /// </remarks>
    /// <param name="contents">Content items from one or more messages or streaming updates.</param>
    /// <returns>The tool calls, in order.</returns>
    public static List<AgentToolCall> ExtractToolCalls(IEnumerable<AIContent> contents)
    {
        ArgumentNullException.ThrowIfNull(contents);

        var calls = new List<AgentToolCall>();
        foreach (var content in contents)
        {
            if (ToToolCall(content) is { } call)
                calls.Add(call);
        }

        return calls;
    }

    private static AgentToolCall? ToToolCall(AIContent? content) => content switch
    {
        FunctionCallContent call => ToToolCall(call.Name ?? "", call.Arguments),
        McpServerToolCallContent call => ToToolCall(call.Name ?? "", call.Arguments),

        // the call the user is asked to approve, or has approved: the only point a call the service
        // runs itself can be checked before it runs
        ToolApprovalRequestContent request => ToToolCall(request.ToolCall),
        ToolApprovalResponseContent { Approved: true } response => ToToolCall(response.ToolCall),
        _ => null,
    };

    /// <summary>
    /// Extracts the tool results in <paramref name="contents"/> as <see cref="ToolResultEntry"/>s for
    /// <see cref="ToolResultGuardrailRule"/>: function results and the results of the tools a service
    /// runs itself (hosted MCP servers, code interpreter, web search). Each result is named after the
    /// call it answers (matched by call id among the same contents), so per-tool risk profiles apply;
    /// empty results are skipped.
    /// </summary>
    /// <param name="contents">Content items from one or more messages or streaming updates.</param>
    /// <returns>The tool results, in order.</returns>
    public static List<ToolResultEntry> ExtractToolResults(IEnumerable<AIContent> contents)
    {
        ArgumentNullException.ThrowIfNull(contents);

        var items = contents as IReadOnlyCollection<AIContent> ?? contents.ToList();
        var toolNames = ToolNamesByCallId(items);

        var results = new List<ToolResultEntry>();
        foreach (var item in items)
        {
            var content = ToolResultText(item);
            if (string.IsNullOrEmpty(content))
                continue;

            results.Add(new ToolResultEntry { ToolName = ToolNameOf(item, toolNames), Content = content });
        }

        return results;
    }

    /// <summary>The name of each tool call in <paramref name="contents"/>, by call id.</summary>
    internal static Dictionary<string, string> ToolNamesByCallId(IEnumerable<AIContent> contents)
    {
        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var content in contents)
        {
            var (callId, name) = content switch
            {
                FunctionCallContent call => (call.CallId, call.Name),
                McpServerToolCallContent call => (call.CallId, call.Name),
                _ => (null, null),
            };

            if (!string.IsNullOrEmpty(callId) && !string.IsNullOrEmpty(name))
                names[callId] = name;
        }

        return names;
    }

    /// <summary>
    /// The name of the tool a result came from: the call it answers when that is among
    /// <paramref name="toolNames"/>, the fixed name of a built-in tool, otherwise the call id.
    /// </summary>
    internal static string ToolNameOf(AIContent result, Dictionary<string, string> toolNames)
    {
        switch (result)
        {
            case CodeInterpreterToolResultContent:
                return CodeInterpreterToolName;
            case WebSearchToolResultContent:
                return WebSearchToolName;
        }

        var callId = (result as ToolResultContent)?.CallId;
        return callId is not null && toolNames.TryGetValue(callId, out var name) ? name : callId ?? "unknown";
    }

    /// <summary>
    /// The text of a tool result, for the rules to read; <c>null</c> when <paramref name="content"/>
    /// is not a tool result.
    /// </summary>
    internal static string? ToolResultText(AIContent content) => content switch
    {
        FunctionResultContent result => ToText(result.Result),
        McpServerToolResultContent result => OutputText(result.Outputs),
        CodeInterpreterToolResultContent result => OutputText(result.Outputs),
        WebSearchToolResultContent result => OutputText(result.Outputs),
        _ => null,
    };

    /// <summary>
    /// A copy of a tool result holding <paramref name="text"/> in place of what the tool returned, or
    /// <c>null</c> when <paramref name="content"/> is not a tool result. The raw provider
    /// representation is not carried over - it still holds the original.
    /// </summary>
    internal static AIContent? WithToolResultText(AIContent content, string text) => content switch
    {
        FunctionResultContent result => new FunctionResultContent(result.CallId, text) { AdditionalProperties = result.AdditionalProperties },
        McpServerToolResultContent result => new McpServerToolResultContent(result.CallId) { Outputs = [new TextContent(text)], AdditionalProperties = result.AdditionalProperties },
        CodeInterpreterToolResultContent result => new CodeInterpreterToolResultContent(result.CallId) { Outputs = [new TextContent(text)], AdditionalProperties = result.AdditionalProperties },
        WebSearchToolResultContent result => new WebSearchToolResultContent(result.CallId) { Outputs = [new TextContent(text)], AdditionalProperties = result.AdditionalProperties },
        _ => null,
    };

    // what a model reads of the output items of a hosted tool: their text, the addresses and titles of
    // the pages a search found, the text of a text attachment, an error message. Files and binary
    // data have no text to read.
    private static string OutputText(IList<AIContent>? outputs)
    {
        if (outputs is not { Count: > 0 })
            return "";

        var parts = new List<string>(outputs.Count);
        foreach (var output in outputs)
        {
            var text = output switch
            {
                TextContent item => item.Text,
                TextReasoningContent item => item.Text,
                ErrorContent item => item.Message,
                UriContent item => WithTitle(item, item.Uri.ToString()),
                DataContent item when IsTextMediaType(item.MediaType) => WithTitle(item, DecodeText(item)),
                _ => null,
            };

            if (!string.IsNullOrEmpty(text))
                parts.Add(text);
        }

        return string.Join("\n", parts);
    }

    // a search result's page title is text the model reads, and whoever owns the page wrote it
    private static string WithTitle(AIContent item, string text) =>
        item.AdditionalProperties?.TryGetValue("title", out var title) == true && title is string { Length: > 0 } titleText
            ? titleText + "\n" + text
            : text;

    /// <summary>What replaces a text attachment the policy rejected.</summary>
    public const string RemovedAttachmentPlaceholder = "[attachment removed by guardrail policy]";

    /// <summary>
    /// The text a request message carries outside its <see cref="ChatMessage.Text"/>, which a model
    /// reads all the same: a text attachment, reasoning text, the arguments of a tool call, an error
    /// message. <c>null</c> when <paramref name="content"/> is none of these.
    /// </summary>
    internal static string? AttachedText(AIContent content) => content switch
    {
        DataContent data when IsTextMediaType(data.MediaType) => DecodeText(data),
        TextReasoningContent reasoning => reasoning.Text,
        FunctionCallContent call => ArgumentsText(call.Arguments),
        McpServerToolCallContent call => ArgumentsText(call.Arguments),
        ErrorContent error => error.Message,
        _ => null,
    };

    /// <summary>
    /// A copy of <paramref name="content"/> with its attached text taken out, for a text the policy
    /// rejected. A tool call keeps its id and name, so the result that answers it still has a call.
    /// </summary>
    internal static AIContent? WithoutAttachedText(AIContent content) => content switch
    {
        DataContent => new TextContent(RemovedAttachmentPlaceholder),
        TextReasoningContent reasoning => new TextReasoningContent("") { ProtectedData = reasoning.ProtectedData, AdditionalProperties = reasoning.AdditionalProperties },
        FunctionCallContent call => new FunctionCallContent(call.CallId, call.Name, new Dictionary<string, object?>()) { AdditionalProperties = call.AdditionalProperties },
        McpServerToolCallContent call => new McpServerToolCallContent(call.CallId, call.Name, call.ServerName) { Arguments = new Dictionary<string, object?>(), AdditionalProperties = call.AdditionalProperties },
        ErrorContent error => new ErrorContent(RemovedAttachmentPlaceholder) { ErrorCode = error.ErrorCode, AdditionalProperties = error.AdditionalProperties },
        _ => null,
    };

    /// <summary>
    /// A copy of <paramref name="content"/> holding <paramref name="text"/> as its attached text, for a
    /// text a rule rewrote; <c>null</c> for content that is not rewritten (the arguments of a tool
    /// call are structured values, and a rewritten text cannot be put back into them).
    /// </summary>
    internal static AIContent? WithAttachedText(AIContent content, string text) => content switch
    {
        DataContent data => new DataContent(Encoding.UTF8.GetBytes(text), data.MediaType) { Name = data.Name, AdditionalProperties = data.AdditionalProperties },
        TextReasoningContent reasoning => new TextReasoningContent(text) { ProtectedData = reasoning.ProtectedData, AdditionalProperties = reasoning.AdditionalProperties },
        ErrorContent error => new ErrorContent(text) { ErrorCode = error.ErrorCode, AdditionalProperties = error.AdditionalProperties },
        _ => null,
    };

    // the argument values, one per line. A name is added only when it is not an ordinary parameter
    // name: a tool's schema fixes the names of a real call, so anything else is text someone wrote
    private static string ArgumentsText(IDictionary<string, object?>? arguments)
    {
        if (arguments is not { Count: > 0 })
            return "";

        var lines = new List<string>(arguments.Count);
        foreach (var (name, value) in arguments)
        {
            if (!IsParameterName(name))
                lines.Add(name);

            var text = ToText(value);
            if (!string.IsNullOrWhiteSpace(text))
                lines.Add(text);
        }

        return string.Join("\n", lines);
    }

    private static bool IsParameterName(string name)
    {
        if (name.Length is 0 or > 64)
            return false;

        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.'))
                return false;
        }

        return true;
    }

    /// <summary>Whether a media type is one whose bytes are text a model reads.</summary>
    internal static bool IsTextMediaType(string? mediaType) =>
        mediaType is not null
        && (mediaType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
            || mediaType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase)
            || mediaType.StartsWith("application/xml", StringComparison.OrdinalIgnoreCase)
            || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase)
            || mediaType.EndsWith("+xml", StringComparison.OrdinalIgnoreCase));

    /// <summary>The bytes of a text attachment as text; invalid UTF-8 becomes U+FFFD rather than failing.</summary>
    internal static string DecodeText(DataContent content) => Encoding.UTF8.GetString(content.Data.Span);

    /// <summary>
    /// Builds an <see cref="AgentToolCall"/> from a tool name and its arguments, with each argument
    /// value converted by <see cref="ToText"/>.
    /// </summary>
    /// <param name="toolName">The tool being called.</param>
    /// <param name="arguments">The call's arguments, if any.</param>
    /// <returns>The tool call.</returns>
    public static AgentToolCall ToToolCall(string toolName, IEnumerable<KeyValuePair<string, object?>>? arguments)
    {
        var values = new Dictionary<string, string>();

        if (arguments is not null)
        {
            foreach (var (key, value) in arguments)
                values[key] = ToText(value);
        }

        return new AgentToolCall { ToolName = toolName, Arguments = values };
    }

    /// <summary>
    /// Converts a tool result or argument value to the text the rules should see.
    /// </summary>
    /// <remarks>
    /// Tools built with <c>AIFunctionFactory</c> return their value as a <see cref="JsonElement"/>, and
    /// Agent-Hooks hands values over as <see cref="JsonNode"/>. A string value of either is unwrapped
    /// rather than re-serialized, so the rules see the text itself. Other values are serialized as
    /// readable JSON.
    /// </remarks>
    /// <param name="value">The value.</param>
    /// <returns>The text, or an empty string for null.</returns>
    public static string ToText(object? value)
    {
        switch (value)
        {
            case null:
                return "";
            case string text:
                return text;
            case JsonElement { ValueKind: JsonValueKind.String } element:
                return element.GetString() ?? "";
            case JsonElement { ValueKind: JsonValueKind.Null or JsonValueKind.Undefined }:
                return "";
            case JsonValue jsonValue when jsonValue.TryGetValue<string>(out var jsonText):
                return jsonText;
            case TextContent textContent:
                return textContent.Text;
            case IEnumerable<AIContent> items when items.All(item => item is TextContent):
                return string.Join("\n", items.Cast<TextContent>().Select(item => item.Text));
        }

        try
        {
            return JsonSerializer.Serialize(value, value.GetType(), ReadableJson);
        }
        catch (Exception ex) when (ex is NotSupportedException or InvalidOperationException or JsonException or ArgumentException)
        {
            return value.ToString() ?? "";
        }
    }
}
