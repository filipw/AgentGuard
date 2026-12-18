using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AgentGuard.Azure.PromptShield;

/// <summary>
/// Result from the Azure Prompt Shield API.
/// </summary>
public sealed record PromptShieldResult
{
    /// <summary>Whether an attack was detected in the user prompt.</summary>
    public bool UserPromptAttackDetected { get; init; }

    /// <summary>
    /// Per-document attack detection results, one per input document in input order. A document that
    /// was split across several requests is flagged when any of its parts is.
    /// </summary>
    public IReadOnlyList<bool> DocumentAttacksDetected { get; init; } = [];

    /// <summary>
    /// True when the input was not analyzed in full and none of the calls that did complete detected
    /// an attack: an API call failed (the service is unreachable, answers 408, 429 or 5xx, the
    /// analysis ran out of time, or a success response lacks the analysis the request asked for), or
    /// the input was too long (<see cref="InputTooLong"/>).
    /// The result is a fail-open default, not an actual classification.
    /// An attack that was detected is reported as such even when a later call failed, because the
    /// missing analysis could not have cleared it.
    /// </summary>
    public bool IsError { get; init; }

    /// <summary>
    /// True when the input needs more requests than <see cref="AzureAnalysisLimits.MaxRequests"/>
    /// allows. Nothing was sent and nothing was analyzed, so <see cref="IsError"/> is set as well;
    /// <see cref="AzurePromptShieldRule"/> blocks such input as too long.
    /// </summary>
    public bool InputTooLong { get; init; }
}

/// <summary>
/// Lightweight HTTP client for the Azure Content Safety Prompt Shield API
/// (<c>/contentsafety/text:shieldPrompt</c>).
/// Detects user prompt attacks (jailbreaks) and document attacks (indirect injection).
/// Input over the service's per-request limits is analyzed in several requests rather than rejected,
/// up to <see cref="AzureAnalysisLimits.MaxRequests"/> of them and within
/// <see cref="AzureAnalysisLimits.Timeout"/>.
/// </summary>
/// <remarks>
/// A failure that can pass - the service is unreachable, throttles (429), answers 408 or 5xx, or the
/// analysis runs out of time - comes back as <see cref="PromptShieldResult.IsError"/>. A failure
/// that will not go away by itself - any other 4xx answer (a wrong key or endpoint, a rejected
/// request) or a redirect - is thrown as <see cref="HttpRequestException"/>: reported like an
/// outage it would let every prompt through from then on.
/// <para>
/// The client this class creates does not follow redirects, so the subscription key is never
/// re-sent to wherever the endpoint points. An <see cref="HttpClient"/> passed in stays the
/// caller's, with whatever its handler does; turn <c>AllowAutoRedirect</c> off on it for the same
/// protection.
/// </para>
/// </remarks>
public sealed partial class AzurePromptShieldClient : IDisposable
{
    private const string ApiVersion = "2024-09-01";

    // the service's documented per-request limits: a prompt of up to 10K characters, and up to five
    // documents totalling 10K characters
    private const int MaxPromptLength = 10_000;
    private const int MaxDocumentsPerRequest = 5;
    private const int MaxDocumentsLength = 10_000;

    // windows of an oversized prompt or document overlap by this much, so an attack up to this long
    // that straddles a window boundary is still seen whole by one request
    private const int ChunkOverlap = 2_000;

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly string _endpoint;
    private readonly string _apiKey;
    private readonly AzureAnalysisLimits _limits;

    private static readonly TimeSpan DefaultRetryDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(10);
    private readonly ILogger<AzurePromptShieldClient> _logger;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>
    /// Creates a new client targeting the specified Azure Content Safety endpoint.
    /// </summary>
    /// <param name="endpoint">
    /// The Azure Content Safety endpoint URL (e.g. https://my-resource.cognitiveservices.azure.com/):
    /// absolute and <c>https://</c>; <c>http://</c> is accepted for a loopback address only.
    /// </param>
    /// <param name="apiKey">The API key for the Content Safety resource.</param>
    /// <param name="httpClient">
    /// Optional pre-configured HttpClient, which stays the caller's: it is neither reconfigured nor
    /// disposed. If null, a new one is created that does not follow redirects.
    /// </param>
    /// <param name="logger">Optional logger.</param>
    /// <param name="limits">How many requests one analysis may make and how long it may take. Defaults when null.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="endpoint"/> is not such a URL, or <paramref name="apiKey"/> is blank.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when a value in <paramref name="limits"/> is out of range.</exception>
    public AzurePromptShieldClient(
        string endpoint, string apiKey,
        HttpClient? httpClient = null,
        ILogger<AzurePromptShieldClient>? logger = null,
        AzureAnalysisLimits? limits = null)
    {
        _logger = logger ?? NullLogger<AzurePromptShieldClient>.Instance;

        // everything is checked before a client of our own exists to be left behind
        endpoint = AzureHttp.RequireEndpoint(endpoint, nameof(endpoint));
        apiKey = AzureHttp.RequireApiKey(apiKey, nameof(apiKey));
        _limits = AzureAnalysisLimits.Validated(limits, nameof(limits));

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = AzureHttp.CreateClient();
            _ownsHttpClient = true;
        }

        // The endpoint and key are held per instance and applied per request rather than written
        // onto the HttpClient. Mutating a client that came from IHttpClientFactory is shared state:
        // BaseAddress ??= silently ignored the configured endpoint when one was already set, and
        // TryAddWithoutValidation appended a second subscription-key header for every additional
        // instance built over the same client.
        _endpoint = endpoint;
        _apiKey = apiKey;
    }

    /// <summary>The limits one analysis runs under.</summary>
    internal AzureAnalysisLimits Limits => _limits;

    /// <summary>
    /// Analyzes a user prompt for prompt injection attacks.
    /// </summary>
    public ValueTask<PromptShieldResult> AnalyzeUserPromptAsync(
        string userPrompt, CancellationToken cancellationToken = default)
        => AnalyzeAsync(userPrompt, null, cancellationToken);

    /// <summary>
    /// Analyzes a user prompt and documents for prompt injection and indirect injection attacks.
    /// </summary>
    /// <remarks>
    /// Input over the service's per-request limits (a 10K-character prompt; five documents totalling
    /// 10K characters) is split instead of being sent as one request the service would reject: the
    /// prompt into overlapping windows, each oversized document likewise, and the documents packed into
    /// batches that fit. Requests are sent one at a time, each prompt window paired with a document
    /// batch, and an attack found by any of them is reported. Whitespace-only prompts and documents are
    /// not sent. A response is only a verdict when it holds an <c>attackDetected</c> value for the
    /// prompt and for every document sent; a success response without them (an empty or error-shaped
    /// body, fewer document analyses than documents) counts as a failed request. When a request fails
    /// the remaining ones are skipped, and the result is an error unless an attack was already detected.
    /// Input that needs more than <see cref="AzureAnalysisLimits.MaxRequests"/> requests is not sent:
    /// the result has <see cref="PromptShieldResult.InputTooLong"/> set. The whole analysis has
    /// <see cref="AzureAnalysisLimits.Timeout"/> to finish, and running out of it is a failed request.
    /// Cancellation of <paramref name="cancellationToken"/> is never a
    /// failure: it throws <see cref="OperationCanceledException"/>, whatever exception the request
    /// that was under way ends with.
    /// </remarks>
    /// <exception cref="HttpRequestException">
    /// Thrown when the service answers with a redirect or a 4xx status other than 408 and 429 and no
    /// attack was detected before: the configuration is wrong, which is not an outage to fail open on.
    /// </exception>
    public async ValueTask<PromptShieldResult> AnalyzeAsync(
        string userPrompt, IReadOnlyList<string>? documents = null,
        CancellationToken cancellationToken = default)
    {
        documents ??= [];

        // no further than one past the limit: an oversized input is not copied window by window
        // just to be turned away
        var promptWindows = TextChunker.SplitToStrings(userPrompt, MaxPromptLength, ChunkOverlap).Take(_limits.CountUpTo).ToList();
        var documentBatches = BatchDocuments(documents, _limits.CountUpTo);
        var requestCount = Math.Max(promptWindows.Count, documentBatches.Count);

        // input the limit does not cover is not sent at all: the requests within the limit could not
        // clear it, and it is the sender who chooses how long it is
        if (_limits.IsOver(requestCount))
        {
            LogInputTooLong(_logger, _limits.MaxRequests);
            return new PromptShieldResult { IsError = true, InputTooLong = true };
        }

        if (requestCount > 1)
            LogSplitAnalysis(_logger, requestCount);

        var userPromptAttackDetected = false;
        var documentAttacksDetected = new bool[documents.Count];
        var failed = false;

        using var deadline = _limits.StartDeadline(cancellationToken);

        for (var i = 0; i < requestCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (deadline.IsCancellationRequested)
            {
                LogTimedOut(_logger, _limits.Timeout);
                failed = true;
                break;
            }

            var batch = i < documentBatches.Count ? documentBatches[i] : [];
            var request = new ShieldPromptRequest
            {
                // a request carrying only a document batch leaves the prompt out; the service accepts
                // either field on its own
                UserPrompt = i < promptWindows.Count ? promptWindows[i] : null,
                Documents = batch.Select(part => part.Text).ToList()
            };

            try
            {
                var result = await ShieldAsync(request, deadline.Token);

                if (result?.UserPromptAnalysis?.AttackDetected == true)
                    userPromptAttackDetected = true;

                var analyses = result?.DocumentsAnalysis ?? [];
                for (var j = 0; j < batch.Count && j < analyses.Count; j++)
                {
                    if (analyses[j]?.AttackDetected == true)
                        documentAttacksDetected[batch[j].DocumentIndex] = true;
                }

                // a success status alone is not a verdict: the attacks a partial answer does report
                // are kept above, but what it leaves out was not analyzed
                if (DescribeMissingAnalysis(request, result) is { } missing)
                {
                    LogIncompleteResponse(_logger, missing);
                    failed = true;
                    break;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // the caller gave up; that is not an analysis failure and must not become a fail-open pass
                throw;
            }
            catch (Exception ex) when (cancellationToken.IsCancellationRequested)
            {
                // a request torn down by the caller's cancellation can end with another exception
                throw new OperationCanceledException("The Prompt Shield analysis was canceled.", ex, cancellationToken);
            }
            catch (Exception ex) when (AzureHttp.IsPermanentFailure(ex)
                                       && !userPromptAttackDetected && Array.IndexOf(documentAttacksDetected, true) < 0)
            {
                // a wrong key or endpoint, or a request the service rejects, is the same on every
                // call. Reported as an error it would pass every prompt under FailOpen, so it goes to
                // the caller; an attack already found decides the verdict instead (below)
                LogAnalysisFailed(_logger, ex);
                throw;
            }
            catch (Exception ex)
            {
                if (deadline.IsCancellationRequested)
                    LogTimedOut(_logger, _limits.Timeout);
                else
                    LogAnalysisFailed(_logger, ex);

                // stop rather than keep calling a failing service once per remaining request
                failed = true;
                break;
            }
        }

        // an attack found before the failure decides the verdict whatever the rest would have said
        if (failed && !userPromptAttackDetected && Array.IndexOf(documentAttacksDetected, true) < 0)
            return new PromptShieldResult { IsError = true }; // not analyzed; the rule's OnError decides

        return new PromptShieldResult
        {
            UserPromptAttackDetected = userPromptAttackDetected,
            DocumentAttacksDetected = documentAttacksDetected
        };
    }

    /// <summary>Disposes the <see cref="HttpClient"/> when this instance created it.</summary>
    public void Dispose()
    {
        if (_ownsHttpClient)
            _httpClient.Dispose();
    }

    /// <summary>
    /// Packs the documents into request-sized batches of at most five parts and 10K characters,
    /// splitting any document over 10K characters into overlapping parts first. Each part keeps the
    /// index of the document it came from. Stops once there are <paramref name="maxBatches"/>.
    /// </summary>
    private static List<List<DocumentPart>> BatchDocuments(IReadOnlyList<string> documents, int maxBatches)
    {
        var batches = new List<List<DocumentPart>>();
        var batch = new List<DocumentPart>();
        var batchLength = 0;

        for (var index = 0; index < documents.Count; index++)
        {
            // a whitespace-only document yields no parts: it cannot carry an injection, and an empty
            // document risks the service rejecting the whole request
            foreach (var part in TextChunker.SplitToStrings(documents[index], MaxDocumentsLength, ChunkOverlap))
            {
                if (batch.Count == MaxDocumentsPerRequest || batchLength + part.Length > MaxDocumentsLength)
                {
                    batches.Add(batch);
                    if (batches.Count >= maxBatches)
                        return batches;

                    batch = [];
                    batchLength = 0;
                }

                batch.Add(new DocumentPart(index, part));
                batchLength += part.Length;
            }
        }

        if (batch.Count > 0)
            batches.Add(batch);

        return batches;
    }

    /// <summary>
    /// What a response fails to cover of the request it answers, or null when it holds an
    /// <c>attackDetected</c> verdict for the prompt and for every document that was sent.
    /// </summary>
    private static string? DescribeMissingAnalysis(ShieldPromptRequest request, ShieldPromptResponse? response)
    {
        if (response is null)
            return "the response body is empty";

        if (request.UserPrompt is not null && response.UserPromptAnalysis?.AttackDetected is null)
            return "userPromptAnalysis.attackDetected is missing";

        var analyzed = response.DocumentsAnalysis?.Count(analysis => analysis?.AttackDetected is not null) ?? 0;
        if (analyzed < request.Documents.Count)
            return $"documentsAnalysis covers {analyzed} of the {request.Documents.Count} documents sent";

        return null;
    }

    private async Task<ShieldPromptResponse?> ShieldAsync(ShieldPromptRequest request, CancellationToken cancellationToken)
    {
        var url = $"/contentsafety/text:shieldPrompt?api-version={ApiVersion}";
        using var response = await SendWithRetryAsync(url, request, cancellationToken);
        if (!response.IsSuccessStatusCode)
            throw AzureHttp.Failure("Azure Prompt Shield", response.StatusCode);

        return await response.Content.ReadFromJsonAsync<ShieldPromptResponse>(JsonOptions, cancellationToken);
    }

    /// <summary>
    /// POSTs <paramref name="request"/>, retrying on 429 up to <c>maxRetries</c> times.
    /// </summary>
    /// <remarks>
    /// Discarded 429 responses are disposed rather than leaked, and the server's Retry-After is
    /// clamped to <see cref="MaxRetryDelay"/> so a misconfigured or hostile value cannot park a
    /// guarded request for minutes.
    /// </remarks>
    private async Task<HttpResponseMessage> SendWithRetryAsync<TRequest>(
        string path, TRequest request, CancellationToken cancellationToken)
    {
        const int maxRetries = 3;
        HttpResponseMessage? response = null;

        for (var attempt = 0; attempt < maxRetries; attempt++)
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, _endpoint + path)
            {
                Content = JsonContent.Create(request, options: JsonOptions)
            };
            message.Headers.TryAddWithoutValidation("Ocp-Apim-Subscription-Key", _apiKey);

            response = await _httpClient.SendAsync(message, cancellationToken);

            if ((int)response.StatusCode != 429)
                return response;

            if (attempt == maxRetries - 1)
            {
                LogRetryExhausted(_logger, maxRetries);
                return response; // a failure status: the caller reports the request as failed
            }

            var retryAfter = response.Headers.RetryAfter?.Delta ?? DefaultRetryDelay;
            if (retryAfter > MaxRetryDelay)
                retryAfter = MaxRetryDelay;
            if (retryAfter < TimeSpan.Zero)
                retryAfter = DefaultRetryDelay;

            // this response is being thrown away; its content stream has to go with it
            response.Dispose();
            response = null;

            LogRateLimited(_logger, attempt + 1, maxRetries, retryAfter);
            await Task.Delay(retryAfter, cancellationToken);
        }

        // unreachable: the loop either returns or throws
        throw new InvalidOperationException("retry loop completed without a response");
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure Prompt Shield analysis failed")]
    private static partial void LogAnalysisFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure Prompt Shield returned a success response without the analysis the request asked for: {Missing}")]
    private static partial void LogIncompleteResponse(ILogger logger, string missing);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Azure Prompt Shield rate limited, retry {Attempt}/{MaxRetries} after {RetryAfter}")]
    private static partial void LogRateLimited(ILogger logger, int attempt, int maxRetries, TimeSpan retryAfter);

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure Prompt Shield rate limit retries exhausted after {MaxRetries} attempts")]
    private static partial void LogRetryExhausted(ILogger logger, int maxRetries);

    [LoggerMessage(Level = LogLevel.Error, Message = "Azure Prompt Shield analysis did not finish within {Timeout}")]
    private static partial void LogTimedOut(ILogger logger, TimeSpan timeout);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Azure Prompt Shield input needs more than the {MaxRequests} requests allowed; nothing was sent")]
    private static partial void LogInputTooLong(ILogger logger, int maxRequests);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Azure Prompt Shield input exceeds the per-request limits, analyzing it in {RequestCount} requests")]
    private static partial void LogSplitAnalysis(ILogger logger, int requestCount);

    /// <summary>A request-sized piece of an input document, and the index of that document.</summary>
    private readonly record struct DocumentPart(int DocumentIndex, string Text);

    // wire DTOs

    private sealed class ShieldPromptRequest
    {
        public string? UserPrompt { get; init; }
        public List<string> Documents { get; init; } = [];
    }

    private sealed class ShieldPromptResponse
    {
        public AnalysisResult? UserPromptAnalysis { get; init; }
        public List<AnalysisResult?>? DocumentsAnalysis { get; init; }
    }

    private sealed class AnalysisResult
    {
        // nullable so that a body without the field is told apart from "no attack"
        public bool? AttackDetected { get; init; }
    }
}
