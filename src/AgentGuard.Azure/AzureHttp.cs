using System.Net;

namespace AgentGuard.Azure;

/// <summary>
/// What the Azure REST clients of this package share: how an endpoint is checked, how the
/// <see cref="HttpClient"/> they create is configured, and which failures are not outages.
/// </summary>
internal static class AzureHttp
{
    /// <summary>
    /// Checks an endpoint when a client is built and returns it without a trailing slash: an absolute
    /// <c>https://</c> URL without a query or fragment, or an <c>http://</c> one for a loopback
    /// address only, since the request carries the text and the key in the clear.
    /// </summary>
    /// <exception cref="ArgumentException">Thrown when the endpoint is anything else.</exception>
    public static string RequireEndpoint(string? endpoint, string paramName)
    {
        // the messages leave the value out: a URL can carry credentials of its own
        if (string.IsNullOrWhiteSpace(endpoint))
            throw new ArgumentException("The endpoint is required.", paramName);

        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new ArgumentException(
                "The endpoint must be an absolute https:// URL (http:// is accepted for a loopback address only).", paramName);
        }

        if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
        {
            throw new ArgumentException(
                "The endpoint must use https://: http:// is accepted for a loopback address only, as it sends the text and the key in the clear.",
                paramName);
        }

        // the request path is appended to the endpoint as it is
        if (uri.Query.Length > 0 || uri.Fragment.Length > 0)
            throw new ArgumentException("The endpoint must not have a query string or a fragment.", paramName);

        return endpoint.Trim().TrimEnd('/');
    }

    /// <summary>Checks that a key was given at all; without one every request would be refused.</summary>
    /// <exception cref="ArgumentException">Thrown when the key is null or blank.</exception>
    public static string RequireApiKey(string? apiKey, string paramName)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new ArgumentException("The API key is required.", paramName);

        return apiKey;
    }

    /// <summary>
    /// The <see cref="HttpClient"/> a client creates for itself. It does not follow redirects:
    /// following one would re-send the request, subscription key included, to whatever host the
    /// endpoint names. A 3xx answer is a failed request instead.
    /// </summary>
    public static HttpClient CreateClient() =>
        new(new HttpClientHandler { AllowAutoRedirect = false }, disposeHandler: true);

    /// <summary>
    /// Whether a failure status stays until someone fixes the configuration: a redirect, 401, 403,
    /// 404 or another 4xx. 408, 429 and 5xx come and go.
    /// </summary>
    public static bool IsPermanent(int status) => status is >= 300 and < 500 and not (408 or 429);

    /// <summary>
    /// The exception for a response with a failure status. It holds the status and nothing the
    /// service wrote: the reason phrase and the body are not ours to repeat.
    /// </summary>
    public static HttpRequestException Failure(string service, HttpStatusCode status)
    {
        var code = (int)status;
        var message = IsPermanent(code)
            ? $"{service} answered with HTTP {code}. That is not an outage: the endpoint, the key or the request is wrong and will " +
              "stay wrong, so OnError does not let the text pass. Fix the configuration, or set OnError to FailClosed to block " +
              "with an error result instead."
            : $"{service} answered with HTTP {code}.";

        return new HttpRequestException(message, inner: null, status);
    }

    /// <summary>Whether <paramref name="exception"/> is a failure that is not an outage.</summary>
    public static bool IsPermanentFailure(Exception exception) =>
        exception is HttpRequestException { StatusCode: { } status } && IsPermanent((int)status);
}
