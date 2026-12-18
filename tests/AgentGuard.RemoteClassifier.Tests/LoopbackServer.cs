using System.Net;
using System.Net.Sockets;
using System.Text;

namespace AgentGuard.RemoteClassifier.Tests;

/// <summary>
/// A minimal HTTP server on a loopback port of this machine that gives every request the same
/// answer, for the behaviour only a real connection shows (whether a client follows a redirect).
/// Nothing leaves the machine.
/// </summary>
internal sealed class LoopbackServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly byte[] _response;
    private int _requests;

    private LoopbackServer(TcpListener listener, byte[] response)
    {
        _listener = listener;
        _response = response;
        Url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
    }

    /// <summary>The server's base URL, ending in a slash.</summary>
    public string Url { get; }

    /// <summary>How many requests have arrived.</summary>
    public int Requests => Volatile.Read(ref _requests);

    /// <summary>Starts a server that answers with the given status, JSON body and, for a redirect, location.</summary>
    public static LoopbackServer Start(HttpStatusCode status, string body, string? location = null)
    {
        var content = Encoding.UTF8.GetBytes(body);
        var head = new StringBuilder()
            .Append("HTTP/1.1 ").Append((int)status).Append(' ').Append(status).Append("\r\n")
            .Append("Content-Type: application/json\r\n")
            .Append("Content-Length: ").Append(content.Length).Append("\r\n")
            .Append("Connection: close\r\n");
        if (location is not null)
            head.Append("Location: ").Append(location).Append("\r\n");
        head.Append("\r\n");

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        var server = new LoopbackServer(listener, [.. Encoding.ASCII.GetBytes(head.ToString()), .. content]);
        _ = server.ServeAsync();
        return server;
    }

    private async Task ServeAsync()
    {
        try
        {
            while (true)
            {
                using var client = await _listener.AcceptTcpClientAsync();
                Interlocked.Increment(ref _requests);

                var stream = client.GetStream();
                await ReadRequestAsync(stream);
                await stream.WriteAsync(_response);
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException or InvalidOperationException)
        {
            // the listener was stopped
        }
    }

    // reads the request to its end, so that closing the connection does not cut the response off:
    // the headers, then a body of Content-Length bytes or one in chunks
    private static async Task ReadRequestAsync(NetworkStream stream)
    {
        var received = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var text = Encoding.ASCII.GetString(received.GetBuffer(), 0, (int)received.Length);
            var headersEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headersEnd >= 0)
            {
                var headers = text[..headersEnd];
                var body = text[(headersEnd + 4)..];
                if (headers.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                {
                    if (body.EndsWith("0\r\n\r\n", StringComparison.Ordinal))
                        return;
                }
                else
                {
                    var lengthAt = headers.IndexOf("Content-Length:", StringComparison.OrdinalIgnoreCase);
                    var length = lengthAt < 0 ? 0 : int.Parse(headers[(lengthAt + 15)..].Split('\r')[0].Trim(), System.Globalization.CultureInfo.InvariantCulture);
                    if (body.Length >= length)
                        return;
                }
            }

            var read = await stream.ReadAsync(buffer);
            if (read == 0)
                return;

            received.Write(buffer, 0, read);
        }
    }

    /// <inheritdoc />
    public void Dispose() => _listener.Stop();
}
