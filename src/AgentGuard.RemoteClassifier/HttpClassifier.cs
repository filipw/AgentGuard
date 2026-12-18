using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AgentGuard.Core.Telemetry;

namespace AgentGuard.RemoteClassifier;

/// <summary>
/// Options for configuring the HTTP classifier.
/// </summary>
public sealed class HttpClassifierOptions
{
    /// <summary>
    /// URL of the classifier endpoint. Required: an absolute <c>https://</c> URL, or an
    /// <c>http://</c> one for a loopback address (<c>localhost</c>, <c>127.0.0.1</c>, <c>[::1]</c>)
    /// only, since the request carries the text and the key in the clear - unless
    /// <see cref="AllowInsecureHttp"/> is set.
    /// Examples:
    /// - "http://localhost:8000/classify" (custom FastAPI)
    /// - "https://api-inference.huggingface.co/models/rogue-security/..." (HuggingFace Inference API)
    /// </summary>
    public required string EndpointUrl { get; init; }

    /// <summary>
    /// Accepts an <c>http://</c> <see cref="EndpointUrl"/> that is not a loopback address. Default: false.
    /// </summary>
    /// <remarks>
    /// For a model server reached over a network that is private or encrypted by other means (a
    /// sidecar, a service mesh with mutual TLS). Every request carries the text being checked and
    /// the <see cref="ApiKey"/>, readable to anything on the path, and a response that says "safe"
    /// can be forged there: do not set it for an endpoint reached over a network you do not control.
    /// </remarks>
    public bool AllowInsecureHttp { get; init; }

    /// <summary>
    /// Optional API key for authenticated endpoints. Sent as "Bearer" in the Authorization header of
    /// each request to <see cref="EndpointUrl"/>; it is never written onto the <see cref="HttpClient"/>,
    /// so classifiers sharing a client each send their own key.
    /// </summary>
    public string? ApiKey { get; init; }

    /// <summary>
    /// The model name to include in the classification result metadata. Default: null.
    /// </summary>
    public string? ModelName { get; init; }

    /// <summary>
    /// The request format to use. Default: HuggingFace (text-classification pipeline format).
    /// </summary>
    public HttpClassifierRequestFormat RequestFormat { get; init; } = HttpClassifierRequestFormat.HuggingFace;
}

/// <summary>
/// Supported request formats for remote classifier endpoints. Both read the same response shapes:
/// a <c>{ "label": "jailbreak", "score": 0.99 }</c> object, a list of them, or a list of such lists
/// (one per input, as the HuggingFace Inference API returns).
/// </summary>
public enum HttpClassifierRequestFormat
{
    /// <summary>
    /// HuggingFace text-classification pipeline format.
    /// Request: { "inputs": "text" }
    /// Response: [{ "label": "jailbreak", "score": 0.99 }], [[{ "label": "...", "score": ... }, ...]] or { "label": "...", "score": ... }
    /// </summary>
    HuggingFace,

    /// <summary>
    /// Simple JSON format with "text" input and "label"/"score" output.
    /// Request: { "text": "text" }
    /// Response: { "label": "jailbreak", "score": 0.99 }
    /// </summary>
    Simple
}

/// <summary>
/// HTTP-based remote classifier that calls a text-classification endpoint.
/// Supports HuggingFace Inference API format (default) and a simple custom format.
/// Works with any server that implements the text-classification API:
/// - Custom FastAPI/Flask wrapping <c>transformers.pipeline</c>
/// - HuggingFace Inference API
/// - HuggingFace TGI
/// - Any custom endpoint matching the supported formats
/// </summary>
/// <remarks>
/// The endpoint may return the top label only or every label with its score, in any order: the
/// predicted label is the one with the highest score, and every score is kept in
/// <see cref="ClassificationResult.Scores"/>. A response of any other shape, or one without a label
/// and a score between 0.0 and 1.0, is an error rather than a clean result.
/// <para>
/// The client this class creates does not follow redirects: a 3xx answer is a failed request, so the
/// text and the key are never re-sent to wherever the endpoint points. An <see cref="HttpClient"/>
/// passed in stays the caller's, with whatever its handler does; turn <c>AllowAutoRedirect</c> off on
/// it for the same protection.
/// </para>
/// </remarks>
public sealed class HttpClassifier : IRemoteClassifier, IDisposable
{
    // how much of an unrecognized response body goes into the exception message, when it may at all
    private const int MaxResponseExcerptLength = 200;

    private readonly HttpClient _httpClient;
    private readonly HttpClassifierOptions _options;
    private readonly Uri _endpoint;
    private readonly bool _ownsClient;

    /// <summary>
    /// Creates a new HTTP classifier with a new HttpClient, one that does not follow redirects.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Thrown when <see cref="HttpClassifierOptions.EndpointUrl"/> is missing, not an absolute
    /// <c>https://</c> URL, or an <c>http://</c> URL for anything but a loopback address.
    /// </exception>
    public HttpClassifier(HttpClassifierOptions options) : this(CreateClient(options), options, ownsClient: true)
    {
    }

    /// <summary>
    /// Creates a new HTTP classifier with an existing HttpClient (for use with IHttpClientFactory).
    /// The client stays the caller's: it is neither reconfigured nor disposed.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Thrown when <see cref="HttpClassifierOptions.EndpointUrl"/> is missing, not an absolute
    /// <c>https://</c> URL, or an <c>http://</c> URL for anything but a loopback address.
    /// </exception>
    public HttpClassifier(HttpClient httpClient, HttpClassifierOptions options) : this(httpClient, options, ownsClient: false)
    {
    }

    private HttpClassifier(HttpClient httpClient, HttpClassifierOptions options, bool ownsClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _ownsClient = ownsClient;
        _endpoint = RequireEndpoint(options);

        // the API key is applied per request in ClassifyAsync, never to the client's default headers:
        // a client from IHttpClientFactory or DI is shared, so the last classifier constructed over it
        // would send its key to every other classifier's endpoint (and mutating DefaultRequestHeaders
        // while requests are in flight is not thread-safe).
    }

    // the options are checked before the client exists, so a bad endpoint leaves no client behind.
    // Following a redirect would re-send the text, and the key with it, to whatever host the
    // endpoint names, so a client created here does not
    private static HttpClient CreateClient(HttpClassifierOptions options)
    {
        RequireEndpoint(options ?? throw new ArgumentNullException(nameof(options)));
        return new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }, disposeHandler: true);
    }

    // plain http sends the text and the key in the clear, which only a loopback connection keeps
    // private; the message leaves the URL out, as it may carry credentials of its own
    private static Uri RequireEndpoint(HttpClassifierOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.EndpointUrl))
            throw new ArgumentException("EndpointUrl is required.", nameof(options));

        if (!Uri.TryCreate(options.EndpointUrl, UriKind.Absolute, out var endpoint)
            || (endpoint.Scheme != Uri.UriSchemeHttps && endpoint.Scheme != Uri.UriSchemeHttp))
        {
            throw new ArgumentException("EndpointUrl must be an absolute https:// URL (http:// is accepted for a loopback address, or with AllowInsecureHttp).", nameof(options));
        }

        if (endpoint.Scheme == Uri.UriSchemeHttp && !endpoint.IsLoopback && !options.AllowInsecureHttp)
        {
            throw new ArgumentException(
                "EndpointUrl must use https://: http:// sends the text and the key in the clear, and is accepted for a loopback address only "
                + "unless AllowInsecureHttp is set for an endpoint on a network that is private or encrypted by other means.",
                nameof(options));
        }

        return endpoint;
    }

    /// <inheritdoc />
    /// <exception cref="HttpRequestException">
    /// Thrown when the endpoint cannot be reached or answers with anything but a success status - a
    /// redirect included, when this instance created its client. <see cref="HttpRequestException.StatusCode"/>
    /// holds the status.
    /// </exception>
    /// <exception cref="JsonException">Thrown when the response is not JSON.</exception>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the response is JSON but not a text-classification result: a
    /// <c>{"label", "score"}</c> object, a list of them or a list of such lists, holding at least one
    /// non-empty label with a score between 0.0 and 1.0.
    /// </exception>
    public async Task<ClassificationResult> ClassifyAsync(string text, CancellationToken cancellationToken = default)
    {
        object requestBody = _options.RequestFormat switch
        {
            HttpClassifierRequestFormat.HuggingFace => new { inputs = text },
            HttpClassifierRequestFormat.Simple => new { text },
            _ => new { inputs = text }
        };

        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            Content = JsonContent.Create(requestBody)
        };

        if (_options.ApiKey is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.ApiKey);

        using var response = await _httpClient.SendAsync(request, cancellationToken);

        // status only: the reason phrase and the body are the server's to write
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"The classifier endpoint answered with HTTP {(int)response.StatusCode}.", inner: null, response.StatusCode);
        }

        var contentString = await response.Content.ReadAsStringAsync(cancellationToken);
        var scores = ParseScores(contentString);

        // the endpoint may list the labels in any order, so the prediction is the highest-scoring one
        var predicted = scores[0];
        foreach (var score in scores)
        {
            if (score.Score > predicted.Score)
                predicted = score;
        }

        return new ClassificationResult
        {
            Label = predicted.Label,
            Score = predicted.Score,
            Model = _options.ModelName,
            Scores = scores
        };
    }

    /// <summary>
    /// Reads the labels and scores of a text-classification response: a single
    /// <c>{"label": ..., "score": ...}</c> object, a list of them (the output of
    /// <c>transformers.pipeline("text-classification")</c>), or a list of such lists - one per input,
    /// as the HuggingFace Inference API returns, whose labels are all taken. Property names are matched
    /// ignoring case.
    /// </summary>
    /// <param name="json">The response body.</param>
    /// <returns>The labels and scores, in response order; never empty.</returns>
    /// <exception cref="JsonException">Thrown when <paramref name="json"/> is not JSON.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the JSON has any other shape or holds no label.</exception>
    internal static List<LabelScore> ParseScores(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var scores = new List<LabelScore>();

        if (root.ValueKind == JsonValueKind.Object)
        {
            scores.Add(ReadLabelScore(root, json));
        }
        else if (root.ValueKind == JsonValueKind.Array)
        {
            // a list of lists when the first item is one, otherwise a flat list; no mixing
            var nested = root.GetArrayLength() > 0 && root[0].ValueKind == JsonValueKind.Array;
            foreach (var item in root.EnumerateArray())
            {
                if (!nested)
                {
                    scores.Add(ReadLabelScore(item, json));
                    continue;
                }

                if (item.ValueKind != JsonValueKind.Array)
                    throw Unrecognized(json);

                foreach (var inner in item.EnumerateArray())
                    scores.Add(ReadLabelScore(inner, json));
            }
        }

        if (scores.Count == 0)
            throw Unrecognized(json);

        return scores;
    }

    private static LabelScore ReadLabelScore(JsonElement element, string json)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            string? label = null;
            double? score = null;
            foreach (var property in element.EnumerateObject())
            {
                if (property.Value.ValueKind == JsonValueKind.String && property.Name.Equals("label", StringComparison.OrdinalIgnoreCase))
                    label ??= property.Value.GetString();
                else if (property.Value.ValueKind == JsonValueKind.Number && property.Name.Equals("score", StringComparison.OrdinalIgnoreCase)
                         && property.Value.TryGetDouble(out var value))
                    score ??= value;
            }

            if (!string.IsNullOrWhiteSpace(label) && score is >= 0d and <= 1d)
                return new LabelScore(label, (float)score.Value);
        }

        throw Unrecognized(json);
    }

    // a response body can quote the text that was classified, and this message ends up in the
    // rule's error detail, in logs and in spans: the body is shown only when sensitive data capture
    // is on, its length otherwise
    private static InvalidOperationException Unrecognized(string json)
    {
        const string description =
            "The classifier response is not a text-classification result (a {\"label\", \"score\"} object, a list of them, " +
            "or a list of such lists, with a non-empty label and a score between 0.0 and 1.0)";

        if (!AgentGuardTelemetry.EnableSensitiveData)
            return new InvalidOperationException($"{description}; it is {json.Length} characters long.");

        var excerpt = json.Length <= MaxResponseExcerptLength ? json : json[..MaxResponseExcerptLength] + "...";
        return new InvalidOperationException($"{description}: {excerpt}");
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_ownsClient)
            _httpClient.Dispose();
    }
}
