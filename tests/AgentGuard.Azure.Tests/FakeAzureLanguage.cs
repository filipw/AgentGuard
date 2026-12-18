using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace AgentGuard.Azure.Tests;

/// <summary>
/// Emulates Azure AI Language's synchronous <c>PiiEntityRecognition</c> call with its documented
/// limits: a request of more than 5 documents is refused, and a document over 5,120 text elements
/// comes back as a per-document error on an HTTP 200, as the service does. Every "John Smith" is
/// reported as a Person, unless <paramref name="failure"/> returns a response for the zero-based
/// request index.
/// </summary>
internal sealed class FakeAzureLanguage(Func<int, HttpResponseMessage?>? failure = null) : HttpMessageHandler
{
    private const int MaxDocumentsPerRequest = 5;
    private const int MaxTextElements = 5_120;

    private readonly List<string> _documents = [];
    private int _requests;
    private int _rejected;

    /// <summary>How many requests arrived, the failed ones included.</summary>
    public int Requests => Volatile.Read(ref _requests);

    /// <summary>Every document sent, in order.</summary>
    public IReadOnlyList<string> Documents
    {
        get
        {
            lock (_documents)
                return [.. _documents];
        }
    }

    /// <summary>How many documents were over the service's size limit.</summary>
    public int RejectedDocuments => Volatile.Read(ref _rejected);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var index = Interlocked.Increment(ref _requests) - 1;
        if (failure?.Invoke(index) is { } failed)
            return failed;

        var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!;
        var sent = body["analysisInput"]!["documents"]!.AsArray();
        if (sent.Count > MaxDocumentsPerRequest)
            return new HttpResponseMessage(HttpStatusCode.BadRequest);

        var documents = new JsonArray();
        var errors = new JsonArray();

        foreach (var document in sent)
        {
            var id = document!["id"]!.GetValue<string>();
            var text = document["text"]!.GetValue<string>();
            lock (_documents)
                _documents.Add(text);

            // the service counts a text element as a Unicode scalar value at most
            if (text.EnumerateRunes().Count() > MaxTextElements)
            {
                Interlocked.Increment(ref _rejected);
                errors.Add(new JsonObject
                {
                    ["id"] = id,
                    ["error"] = new JsonObject
                    {
                        ["code"] = "InvalidArgument",
                        ["message"] = "Invalid document in request.",
                        ["innererror"] = new JsonObject
                        {
                            ["code"] = "InvalidDocument",
                            ["message"] = "A document within the request was too large to be processed. Limit document size to: 5120 text elements."
                        }
                    }
                });
                continue;
            }

            var entities = new JsonArray();
            for (var at = text.IndexOf("John Smith", StringComparison.Ordinal); at >= 0; at = text.IndexOf("John Smith", at + 1, StringComparison.Ordinal))
            {
                entities.Add(new JsonObject
                {
                    ["text"] = "John Smith",
                    ["category"] = "Person",
                    ["offset"] = at,
                    ["length"] = 10,
                    ["confidenceScore"] = 0.95
                });
            }

            documents.Add(new JsonObject { ["id"] = id, ["entities"] = entities, ["warnings"] = new JsonArray() });
        }

        var response = new JsonObject
        {
            ["kind"] = "PiiEntityRecognitionResults",
            ["results"] = new JsonObject { ["documents"] = documents, ["errors"] = errors, ["modelVersion"] = "2025-01-15" },
        };

        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(response.ToJsonString(), Encoding.UTF8, "application/json"),
        };
    }
}
