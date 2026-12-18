using System.Collections;
using System.Globalization;
using System.Text.Json;
using AgentGuard.Core.Abstractions;

namespace AgentGuard.Azure.PromptShield;

/// <summary>
/// Options for the Azure Prompt Shield rule.
/// </summary>
public sealed class AzurePromptShieldOptions
{
    /// <summary>
    /// When true, also analyzes documents passed via <see cref="GuardrailContext.Properties"/>
    /// under <see cref="AzurePromptShieldRule.DocumentsKey"/>: any sequence of strings, or a single
    /// string. Detects indirect injection in grounded content. Default: false.
    /// </summary>
    /// <remarks>
    /// A value of any other type makes the evaluation throw <see cref="InvalidOperationException"/>:
    /// the host meant documents to be shielded, and analyzing the prompt alone would leave them
    /// unshielded without a sign.
    /// </remarks>
    public bool AnalyzeDocuments { get; init; }

    /// <summary>
    /// What to do when the analysis could not be done: the service is unreachable, throttles (429
    /// after the retries), answers 408 or 5xx, the analysis runs out of
    /// <see cref="AzureAnalysisLimits.Timeout"/>, or a success response lacks the analysis.
    /// Default: <see cref="ErrorBehavior.FailOpen"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="ErrorBehavior.FailOpen"/> and <see cref="ErrorBehavior.Warn"/> let an outage
    /// through, and nothing else. An answer that will not change by itself - a redirect, or a 4xx
    /// status other than 408 and 429, such as the 401 of a wrong key or the 404 of a wrong endpoint -
    /// is thrown to the caller as <see cref="HttpRequestException"/> under them, since passing it
    /// would switch the check off for good without anyone noticing. Under
    /// <see cref="ErrorBehavior.FailClosed"/> every failure, of either kind, is a blocking error
    /// result. Input over <see cref="AzureAnalysisLimits.MaxRequests"/> is blocked whatever this is.
    /// </remarks>
    public ErrorBehavior OnError { get; init; } = ErrorBehavior.FailOpen;
}

/// <summary>
/// Guardrail rule that uses Azure Content Safety's Prompt Shield API to detect
/// user prompt attacks (jailbreaks) and document attacks (indirect injection).
/// Order 14 - runs between remote ML classifiers (13) and LLM-as-judge (15).
/// Fails open on an outage by default (<see cref="AzurePromptShieldOptions.OnError"/>); a rejected
/// key, a wrong endpoint or another answer that is not an outage is thrown instead, and input that
/// needs more requests than the client's <see cref="AzureAnalysisLimits.MaxRequests"/> is blocked as
/// too long.
/// </summary>
public sealed class AzurePromptShieldRule : IGuardrailRule
{
    /// <summary>
    /// The <see cref="GuardrailContext.Properties"/> key under which the host passes the documents
    /// that accompany the prompt (retrieved chunks, tool output, attachments), analyzed when
    /// <see cref="AzurePromptShieldOptions.AnalyzeDocuments"/> is on. The value is a single
    /// <see cref="string"/>, any sequence of strings (an <see cref="IEnumerable{T}"/> of
    /// <see cref="string"/>, or another sequence whose items are all strings or null), or a
    /// <see cref="JsonElement"/> that is a string or an array of strings. A null item is an empty
    /// document. Any other value makes the evaluation throw <see cref="InvalidOperationException"/>.
    /// </summary>
    public const string DocumentsKey = "Documents";

    private readonly AzurePromptShieldClient _client;
    private readonly AzurePromptShieldOptions _options;

    /// <summary>Initializes a new instance of the <see cref="AzurePromptShieldRule"/> class.</summary>
    /// <param name="client">The configured Azure client.</param>
    /// <param name="options">Rule options. Defaults when null.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <see cref="AzurePromptShieldOptions.OnError"/> is not a defined value.</exception>
    public AzurePromptShieldRule(AzurePromptShieldClient client, AzurePromptShieldOptions? options = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? new();

        // an undefined value would be handled as fail-open, quietly turning the rule off for every failure
        if (!Enum.IsDefined(_options.OnError))
            throw new ArgumentOutOfRangeException(nameof(options), _options.OnError, "OnError must be a defined ErrorBehavior value.");
    }

    /// <inheritdoc />
    public string Name => "azure-prompt-shield";
    /// <inheritdoc />
    public GuardrailPhase Phase => GuardrailPhase.Input;
    /// <inheritdoc />
    public int Order => 14;

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when <see cref="AzurePromptShieldOptions.AnalyzeDocuments"/> is on and the value under
    /// <see cref="DocumentsKey"/> is not a string or a sequence of strings.
    /// </exception>
    /// <exception cref="HttpRequestException">
    /// Thrown when the service answers with a redirect or a 4xx status other than 408 and 429, unless
    /// <see cref="AzurePromptShieldOptions.OnError"/> is <see cref="ErrorBehavior.FailClosed"/>.
    /// </exception>
    public async ValueTask<GuardrailResult> EvaluateAsync(
        GuardrailContext context, CancellationToken cancellationToken = default)
    {
        // every other rule short-circuits here; without it an empty turn costs a billable call and
        // usually comes back 400.
        if (string.IsNullOrWhiteSpace(context.Text))
            return GuardrailResult.Passed();

        var documents = _options.AnalyzeDocuments && context.Properties.TryGetValue(DocumentsKey, out var value)
            ? ReadDocuments(value)
            : null;

        PromptShieldResult result;
        try
        {
            result = documents is { Count: > 0 }
                ? await _client.AnalyzeAsync(context.Text, documents, cancellationToken)
                : await _client.AnalyzeUserPromptAsync(context.Text, cancellationToken);
        }
        catch (HttpRequestException ex) when (_options.OnError == ErrorBehavior.FailClosed && AzureHttp.IsPermanentFailure(ex))
        {
            // failing closed blocks on every failure; under FailOpen and Warn the exception goes on
            // to the caller, as an answer that will not change is not an outage to ride out
            return GuardrailResult.Error(
                Name, ErrorBehavior.FailClosed, string.Create(CultureInfo.InvariantCulture, $"Azure Prompt Shield answered with HTTP {(int)ex.StatusCode!.Value}, which is not a transient failure."));
        }

        // input the request limit does not cover was not analyzed, and not because anything failed:
        // its length is the sender's choice, so OnError does not get to wave it through
        if (result.InputTooLong)
            return InputTooLong();

        if (result.IsError)
            return GuardrailResult.Error(Name, _options.OnError, "Azure Prompt Shield could not analyze the input (see the client's log for the failure).");

        if (result.UserPromptAttackDetected)
        {
            return new GuardrailResult
            {
                IsBlocked = true,
                Reason = "Azure Prompt Shield detected a user prompt attack (jailbreak/injection attempt).",
                Severity = GuardrailSeverity.High,
                Metadata = new Dictionary<string, object>
                {
                    ["attackType"] = "userPrompt"
                }
            };
        }

        for (var i = 0; i < result.DocumentAttacksDetected.Count; i++)
        {
            if (result.DocumentAttacksDetected[i])
            {
                return new GuardrailResult
                {
                    IsBlocked = true,
                    Reason = $"Azure Prompt Shield detected an indirect injection attack in document {i}.",
                    Severity = GuardrailSeverity.High,
                    Metadata = new Dictionary<string, object>
                    {
                        ["attackType"] = "document",
                        ["documentIndex"] = i
                    }
                };
            }
        }

        return GuardrailResult.Passed();
    }

    private GuardrailResult InputTooLong()
    {
        var maxRequests = _client.Limits.MaxRequests;
        return GuardrailResult.Blocked(
            string.Create(CultureInfo.InvariantCulture,
                $"Input is too long for Azure Prompt Shield to scan completely: the prompt and its documents need more than the {maxRequests} requests that MaxRequests allows. Shorten the input or raise {nameof(AzureAnalysisLimits)}.{nameof(AzureAnalysisLimits.MaxRequests)} on the client (0 = no limit)."),
            GuardrailSeverity.Medium) with
        {
            Metadata = new Dictionary<string, object>
            {
                ["inputTooLong"] = true,
                ["maxRequests"] = maxRequests
            }
        };
    }

    // hosts hand the documents over in whatever collection they have, so any sequence of strings
    // counts, and a lone string is one document. A null entry keeps its place as an empty document,
    // so the reported document index still matches the host's collection.
    //
    // A value that is none of these throws, whatever OnError is. It is the host's mistake and the
    // same on every call: an error result would pass under FailOpen, and the documents - the very
    // thing AnalyzeDocuments was switched on for - would go unshielded with nothing to show for it.
    private static List<string>? ReadDocuments(object? value)
    {
        switch (value)
        {
            case null:
                return null;
            case string single:
                return [single];
            case IEnumerable<string?> many:
                return many.Select(document => document ?? "").ToList();
            case JsonElement { ValueKind: JsonValueKind.Null or JsonValueKind.Undefined }:
                return null;
            case JsonElement { ValueKind: JsonValueKind.String } json:
                return [json.GetString() ?? ""];
            case JsonElement { ValueKind: JsonValueKind.Array } json:
                return json.EnumerateArray().Select(ReadDocument).ToList();
            case JsonElement:
                throw UnsupportedDocuments(value);
            case IEnumerable items:
                var documents = new List<string>();
                foreach (var item in items)
                {
                    documents.Add(item switch
                    {
                        null => "",
                        string document => document,
                        JsonElement json => ReadDocument(json),
                        _ => throw UnsupportedDocuments(value, item)
                    });
                }

                return documents;
            default:
                throw UnsupportedDocuments(value);
        }
    }

    private static string ReadDocument(JsonElement item) => item.ValueKind switch
    {
        JsonValueKind.String => item.GetString() ?? "",
        JsonValueKind.Null => "",
        _ => throw new InvalidOperationException(
            $"The '{DocumentsKey}' property holds a JSON array with a {item.ValueKind} item; every document must be a string. " +
            "The documents were not analyzed.")
    };

    // types only: the value itself may be the document text
    private static InvalidOperationException UnsupportedDocuments(object value, object? item = null) =>
        new(item is null
            ? $"The '{DocumentsKey}' property holds a {value.GetType().Name}, which is not a string or a sequence of strings. The documents were not analyzed."
            : $"The '{DocumentsKey}' property holds a {value.GetType().Name} with a {item.GetType().Name} item; every document must be a string. The documents were not analyzed.");
}
