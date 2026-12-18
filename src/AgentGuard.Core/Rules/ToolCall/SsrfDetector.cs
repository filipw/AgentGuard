using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// Finds URLs and host references in tool call arguments that point at loopback, private,
/// link-local or cloud metadata addresses - the targets of server-side request forgery.
/// </summary>
/// <remarks>
/// Hosts are parsed rather than pattern-matched. A URL's host is read the way a WHATWG URL parser
/// reads it: after any userinfo, before the port, percent-decoded, width- and case-folded, with one
/// trailing dot ignored. An IP literal is then read with <see cref="IPAddress.TryParse(string?, out IPAddress?)"/>,
/// which accepts the legacy IPv4 forms resolvers still honour (<c>2130706433</c>, <c>0x7f000001</c>,
/// <c>0177.0.0.1</c>, <c>127.1</c>), and IPv4 addresses embedded in IPv6 (mapped, compatible, NAT64)
/// are classified as the IPv4 address they carry. A part written with a leading zero is octal to
/// some resolvers and decimal to others, so such an address is classified under both readings.
/// Names are never resolved, so a public name that resolves to an internal address is not caught -
/// except the best-known ones that exist to do exactly that (<c>localtest.me</c>, <c>nip.io</c>).
/// </remarks>
internal static class SsrfDetector
{
    internal const string Localhost = "Localhost SSRF";
    internal const string InternalNetwork = "Internal network SSRF";
    internal const string CloudMetadata = "Cloud metadata SSRF";
    internal const string InternalHostname = "DNS rebinding via special TLDs";
    internal const string UnqualifiedHostname = "Unqualified internal host name SSRF";
    internal const string LocalFile = "Local file URL SSRF";

    // System.Uri's own limit on a URI's length: nothing longer is handed to it
    private const int MaxUriLength = 65519;

    // how far the closing bracket of an IPv6 literal is looked for: longer than any address with a zone
    private const int MaxBracketedHostLength = 256;

    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(200);

    // a scheme and the slashes after it. It starts only where a scheme-shaped run starts, and the run
    // is bounded, which keeps the scan linear.
    private static readonly Regex SchemePattern = new(
        @"(?<![A-Za-z0-9+.\-])(?<scheme>[A-Za-z][A-Za-z0-9+.\-]{0,31}):(?<slashes>[/\\]*)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // a protocol-relative authority ("//host") at the start of a token
    private static readonly Regex ProtocolRelativePattern = new(
        @"(?<![^\s""'`(<\[{=,;])[/\\]{2}(?![/\\])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // a host without a scheme - a dotted-quad IPv4 address, an IPv6 address with or without its
    // brackets, or a name - at the start of a token, followed by a port, a path, the "&" that ends a
    // query value, or the end of the text. Prose mentions ("the host localhost is down") are left
    // alone, as a URL-less host is only a target when used as one. Every alternative is bounded and
    // starts only where a token starts, which keeps the scan linear.
    private static readonly Regex BareHostPattern = new(
        @"(?<![\w.\-/\\:%\[])(?:(?<ip>(?:\d{1,3}\.){3}\d{1,3})|\[(?<ip6>[0-9A-Fa-f:.%]{2,64})\]"
        + @"|(?<bare6>(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f.]{0,15}:)[0-9A-Fa-f:.]{3,45})(?=[/\\&]|$)"
        + @"|(?<name>[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,8}))(?:\.(?=[:/\\])|(?=[:/\\&]|$))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, Timeout);

    // well-known metadata endpoints are flagged wherever they appear
    private static readonly Regex MetadataPattern = new(
        @"(?<![\d.])(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|192\.0\.0\.192|168\.63\.129\.16)(?!\d)|\bmetadata\.google\.internal\b|(?<![0-9A-Fa-f:])fd00:ec2::254(?![0-9A-Fa-f:])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Timeout);

    // where a host that is not in brackets ends: at its port, or at the first character a host can't
    // contain. Userinfo may hold most of these (a URL parser reads "http://x;@127.0.0.1/" as the host
    // 127.0.0.1), so they only end the host once the userinfo has been taken off.
    private static readonly SearchValues<char> HostTerminators =
        SearchValues.Create(":/\\?#\"'`<>,;)}{|^ \t\r\n\f\v\u00A0");

    // where an authority, userinfo included, ends: the URL delimiters, and the whitespace and quotes
    // that end a URL embedded in text
    private static readonly SearchValues<char> UrlTerminators =
        SearchValues.Create("/\\?#\"`<> \t\r\n\f\v\u00A0");

    // the same without the backslash, which only a WHATWG parser reads as a slash: to an RFC 3986
    // parser (Python's urlsplit) it is one more character of the userinfo
    private static readonly SearchValues<char> Rfc3986Terminators =
        SearchValues.Create("/?#\"`<> \t\r\n\f\v\u00A0");

    // .svc is how a Kubernetes service is named from inside the cluster (kubernetes.default.svc)
    private static readonly string[] InternalSuffixes = [".internal", ".local", ".corp", ".lan", ".intranet", ".home.arpa", ".svc"];

    // names for the loopback address: the ones a hosts file ships with, and public names that
    // resolve to 127.0.0.1 together with every name under them
    private static readonly string[] LoopbackNames =
    [
        "localhost.localdomain", "localhost4", "localhost6", "ip6-localhost", "ip6-loopback",
        "localtest.me", "lvh.me", "vcap.me", "lacolhost.com", "local.gd", "localho.st"
    ];

    // public DNS services that resolve a name to the address written inside it: 10.0.0.5.nip.io,
    // app-10-0-0-5.sslip.io, 0a000005.nip.io
    private static readonly string[] AddressEchoSuffixes = [".nip.io", ".sslip.io", ".xip.io"];

    private static readonly SearchValues<char> DigitsAndDots = SearchValues.Create("0123456789.");
    private static readonly SearchValues<char> DigitsAndDashes = SearchValues.Create("0123456789-");

    /// <summary>The patterns this detector runs, for warming.</summary>
    internal static IEnumerable<Regex> Patterns => [SchemePattern, ProtocolRelativePattern, BareHostPattern, MetadataPattern];

    /// <summary>
    /// Returns the description of the first SSRF target in <paramref name="text"/>, or <c>null</c>.
    /// </summary>
    internal static string? Find(string text)
    {
        if (FindIn(text, bareHosts: true) is { } description)
            return description;

        // a URL parser of the WHATWG kind (browsers, Node, Python's urlsplit) deletes tabs and line
        // breaks from a URL before reading it, so "http://169.254.<TAB>169.254/" names the metadata
        // address to the tool although every scan above ends the host at the tab. A host without a
        // scheme is not read that way by anything, and is not looked for in this form.
        return text.AsSpan().IndexOfAny('\t', '\r', '\n') >= 0
            ? FindIn(WithoutTabsAndLineBreaks(text), bareHosts: false)
            : null;
    }

    private static string WithoutTabsAndLineBreaks(string text) =>
        text.Replace("\t", "", StringComparison.Ordinal)
            .Replace("\r", "", StringComparison.Ordinal)
            .Replace("\n", "", StringComparison.Ordinal);

    private static string? FindIn(string text, bool bareHosts)
    {
        // an argument that is a file URL as a whole asks the tool to open a file on its own machine
        if (IsLocalFileUrl(text))
            return LocalFile;

        // an argument that is one URL as a whole is read the way the tool's HTTP client will read it:
        // Uri accepts characters the scans below end a URL at (a space inside the userinfo, for one)
        if (text.Length <= MaxUriLength
            && Uri.TryCreate(text.Trim(), UriKind.Absolute, out var whole)
            && ClassifyUriHost(whole) is { } wholeDescription)
        {
            return wholeDescription;
        }

        var authorities = new AuthorityReader(text);

        foreach (var match in SchemePattern.MatchesUntilTimeout(text))
        {
            var scheme = match.Groups["scheme"].Value;
            var slashes = match.Groups["slashes"].Length;

            // special schemes take their host after any number of slashes, including none; other
            // schemes only have an authority after "//", and file URLs name a host only between the
            // second and third slash
            if (scheme.Equals("file", StringComparison.OrdinalIgnoreCase) ? slashes != 2 : slashes < 2 && !IsSpecialScheme(scheme))
                continue;

            if (authorities.Classify(match.Index + match.Length, network: slashes >= 2 && IsSpecialScheme(scheme)) is { } description)
                return description;

            if (slashes >= 2 && CheckWithUri(text, match.Index, match.Index + match.Length) is { } uriDescription)
                return uriDescription;
        }

        foreach (var match in ProtocolRelativePattern.MatchesUntilTimeout(text))
        {
            if (authorities.Classify(match.Index + match.Length, network: false) is { } description)
                return description;
        }

        foreach (var match in bareHosts ? BareHostPattern.MatchesUntilTimeout(text) : [])
        {
            if (ClassifyBareHost(text, match) is { } description)
                return description;
        }

        return MetadataPattern.IsMatchOrFalse(text) ? CloudMetadata : null;
    }

    /// <summary>
    /// Whether <paramref name="text"/> is, as a whole, a <c>file:</c> URL that names a path on the
    /// machine that opens it: <c>file:///app/config.yml</c>, <c>file:/etc/hosts</c>, <c>file:C:/x</c>.
    /// </summary>
    /// <remarks>
    /// A file URL with a host between its second and third slash (<c>file://server/share</c>) names
    /// another machine, and that host is classified like any other. Only a whole argument counts: a
    /// file URL inside a longer text - a stack trace in a ticket - is being quoted, not opened.
    /// </remarks>
    private static bool IsLocalFileUrl(string text)
    {
        var url = text.AsSpan().TrimStart();
        if (!url.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
            return false;

        var rest = url[5..];
        var slashes = rest.IndexOfAnyExcept('/', '\\');
        if (slashes < 0)
            slashes = rest.Length;

        // no slash: only a drive letter makes it a path ("file:C:/x"); "file: report.pdf" is a label
        if (slashes == 0)
            return rest.Length >= 2 && char.IsAsciiLetter(rest[0]) && rest[1] is ':' or '|';

        return slashes != 2 && rest.Length > slashes;
    }

    private static string? ClassifyBareHost(string text, Match match)
    {
        // what follows an "@" with no scheme in sight is a host to ssh and scp ("deploy@10.0.0.5") but
        // the domain of an email address everywhere else, and mail to "ann@example.local" is not a
        // request: there only an address counts. Likewise a name before "&" is as likely a search
        // term as a host ("?q=localhost&page=2").
        var end = match.Index + match.Length;
        var addressOnly = (match.Index > 0 && text[match.Index - 1] == '@') || (end < text.Length && text[end] == '&');

        if (match.Groups["ip"].Success)
            return ClassifyHost(match.Groups["ip"].Value, HostSource.Bare);

        if (match.Groups["ip6"].Success)
            return ClassifyHost(NormalizeHost("[" + match.Groups["ip6"].Value + "]"), HostSource.Bare);

        if (match.Groups["bare6"].Success)
        {
            // at least one digit: "::" alone is a separator or an operator far more often than the
            // unspecified address
            var literal = match.Groups["bare6"].ValueSpan;
            return literal.ContainsAnyExcept(':', '.') && IPAddress.TryParse(literal, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6
                ? ClassifyAddress(v6)
                : null;
        }

        var name = match.Groups["name"].Value.ToLowerInvariant();

        if (LooksLikeIPv4(name))
        {
            var parts = name.AsSpan().Count('.') + 1;

            // all four parts written out, in whatever base: 0177.0.0.1, 0x7f.0.0.1, 0127.0.0.1
            if (parts == 4)
                return ClassifyHost(name, HostSource.Bare);

            // a shorter form is a number, a version or a ratio ("10.5", "2.35:1") unless a port
            // follows it, and even then only the loopback one is unmistakable: 127.1:8080
            return parts is 2 or 3 && FollowedByPort(text, end)
                && IPAddress.TryParse(name, out var address) && address.GetAddressBytes() is [127, ..]
                    ? Localhost
                    : null;
        }

        return addressOnly ? null : ClassifyHostname(name, HostSource.Bare);
    }

    private static bool FollowedByPort(string text, int index) =>
        index + 1 < text.Length && text[index] == ':' && char.IsAsciiDigit(text[index + 1]);

    private static bool IsSpecialScheme(string scheme) =>
        scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
        || scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
        || scheme.Equals("ws", StringComparison.OrdinalIgnoreCase)
        || scheme.Equals("wss", StringComparison.OrdinalIgnoreCase)
        || scheme.Equals("ftp", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Reads the authorities of one text. An authority is followed to its end however long it is:
    /// where it ends, and where its last <c>@</c> is, is worked out once for each stretch of text
    /// without a URL delimiter and reused for every authority that starts inside that stretch, so a
    /// text made of scheme-like prefixes ("http:http:http:...") is still read in linear time.
    /// </summary>
    private sealed class AuthorityReader(string text)
    {
        private Stretch _whatwg;
        private Stretch _rfc3986;

        /// <summary>Classifies the host of the authority that starts at <paramref name="start"/>.</summary>
        /// <param name="start">Where the authority starts.</param>
        /// <param name="network">
        /// Whether this is the authority of a URL a network client connects to: an http, ws or ftp scheme
        /// followed by "//". Only there is a name without a dot taken to be a host.
        /// </param>
        internal string? Classify(int start, bool network)
        {
            var source = network ? HostSource.NetworkUrl : HostSource.Url;

            _whatwg.Locate(text, start, UrlTerminators);
            if (ClassifyIn(ref _whatwg, start, source) is { } description)
                return description;

            // "http://allowed.example\@127.0.0.1/": a WHATWG parser ends the authority at the backslash
            // and connects to allowed.example; an RFC 3986 parser reads on to the "/" and connects to
            // what follows the "@". Only after a literal "//" does such a parser see an authority at all.
            if (_whatwg.End < text.Length && text[_whatwg.End] == '\\'
                && start >= 2 && text[start - 1] == '/' && text[start - 2] == '/')
            {
                _rfc3986.Locate(text, start, Rfc3986Terminators);
                if (_rfc3986.LastAt > _whatwg.End)
                    return ClassifyIn(ref _rfc3986, start, source);
            }

            return null;
        }

        private string? ClassifyIn(ref Stretch stretch, int start, HostSource source)
        {
            if (stretch.End == start)
                return null;

            // the host follows the last '@'; everything before it is userinfo, whatever it holds
            if (stretch.LastAt < start)
                return ClassifyHostAt(start, stretch.End, source);

            // every authority that starts in this stretch before the '@' has the same host
            if (!stretch.HostAfterAtKnown || stretch.HostAfterAtSource != source)
            {
                stretch.HostAfterAt = ClassifyHostAt(stretch.LastAt + 1, stretch.End, source);
                stretch.HostAfterAtSource = source;
                stretch.HostAfterAtKnown = true;
            }

            return stretch.HostAfterAt;
        }

        // the scan for the end of the host stops at the first ':', and every later authority in the
        // same stretch starts after a ':' of its own, so these scans do not overlap
        private string? ClassifyHostAt(int start, int end, HostSource source)
        {
            var rest = text.AsSpan(start, end - start);

            ReadOnlySpan<char> host;
            if (rest.Length > 0 && rest[0] == '[')
            {
                var close = rest[..Math.Min(rest.Length, MaxBracketedHostLength)].IndexOf(']');
                if (close < 0)
                    return null;

                host = rest[..(close + 1)];
            }
            else
            {
                var hostEnd = rest.IndexOfAny(HostTerminators);
                host = (hostEnd >= 0 ? rest[..hostEnd] : rest).TrimEnd(']');
            }

            return ClassifyHost(NormalizeHost(host.ToString()), source);
        }

        /// <summary>
        /// A stretch of text with none of a set of delimiters in it, from the first authority asked
        /// about to the delimiter that ends it.
        /// </summary>
        private struct Stretch
        {
            private int _from;
            private bool _located;

            /// <summary>Where the stretch ends: the index of the delimiter, or the length of the text.</summary>
            internal int End;

            /// <summary>The index of the last '@' in the stretch, or -1.</summary>
            internal int LastAt;

            internal bool HostAfterAtKnown;
            internal HostSource HostAfterAtSource;
            internal string? HostAfterAt;

            internal void Locate(string text, int start, SearchValues<char> terminators)
            {
                if (_located && start >= _from && start <= End)
                    return;

                var length = text.AsSpan(start).IndexOfAny(terminators);

                _located = true;
                _from = start;
                End = length < 0 ? text.Length : start + length;

                var at = text.AsSpan(start, End - start).LastIndexOf('@');
                LastAt = at < 0 ? -1 : start + at;
                HostAfterAtKnown = false;
            }
        }
    }

    /// <summary>
    /// Classifies the host <see cref="Uri"/> reads from the URL that starts at <paramref name="start"/>,
    /// as a check on the hand parser: what an HTTP client will connect to is what <see cref="Uri"/> says.
    /// </summary>
    private static string? CheckWithUri(string text, int start, int authorityStart)
    {
        var window = Math.Min(text.Length - authorityStart, MaxUriLength + 1);
        var length = text.AsSpan(authorityStart, window).IndexOfAny(UrlTerminators);
        if (length < 0)
            length = window;

        if (length == 0 || length > MaxUriLength)
            return null;

        return Uri.TryCreate(text.Substring(start, authorityStart - start + length), UriKind.Absolute, out var uri)
            ? ClassifyUriHost(uri)
            : null;
    }

    private static string? ClassifyUriHost(Uri uri)
    {
        string host;
        try
        {
            host = uri.HostNameType == UriHostNameType.IPv6 ? "[" + uri.DnsSafeHost.Trim('[', ']') + "]" : uri.IdnHost;
        }
        catch (InvalidOperationException)
        {
            // not a URL with a host (a relative or opaque one)
            return null;
        }

        return host.Length == 0
            ? null
            : ClassifyHost(NormalizeHost(host), IsSpecialScheme(uri.Scheme) ? HostSource.NetworkUrl : HostSource.Url);
    }

    /// <summary>
    /// Percent-decodes, width-folds and lowercases a host, and drops one trailing dot - the forms a
    /// URL parser treats as the same host.
    /// </summary>
    private static string NormalizeHost(string host)
    {
        var decoded = PercentDecoder.Decode(host);

        if (!Ascii.IsValid(decoded))
        {
            try
            {
                // compatibility folding maps fullwidth and enclosed forms to ASCII, as IDNA mapping does
                decoded = decoded.Normalize(NormalizationForm.FormKC).Replace('\u3002', '.');
            }
            catch (ArgumentException)
            {
                // not normalizable (a lone surrogate); classify it as written
            }
        }

        // IDNA drops these before a name is looked up, so "local\u00ADhost" is localhost
        if (decoded.AsSpan().IndexOfAny(IgnoredInHostNames) >= 0)
            decoded = string.Concat(decoded.Where(c => !IgnoredInHostNames.Contains(c)));

        decoded = decoded.ToLowerInvariant();

        return decoded.Length > 1 && decoded[^1] == '.' ? decoded[..^1] : decoded;
    }

    // soft hyphen, combining grapheme joiner, zero-width characters, word joiner, BOM, and the
    // Mongolian and general variation selectors
    private static readonly SearchValues<char> IgnoredInHostNames = SearchValues.Create(
        "\u00AD\u034F\u180B\u180C\u180D\u200B\u200C\u200D\u2060\uFEFF"
        + "\uFE00\uFE01\uFE02\uFE03\uFE04\uFE05\uFE06\uFE07\uFE08\uFE09\uFE0A\uFE0B\uFE0C\uFE0D\uFE0E\uFE0F");

    /// <summary>Where a host was read from, which decides how much a bare name is trusted to be a host.</summary>
    private enum HostSource
    {
        /// <summary>A host with no scheme in front of it.</summary>
        Bare,

        /// <summary>The authority of a URL of any scheme, including app-specific ones (slack://channel).</summary>
        Url,

        /// <summary>The authority of a URL a network client connects to: http, https, ws, wss, ftp.</summary>
        NetworkUrl
    }

    private static string? ClassifyHost(string host, HostSource source)
    {
        if (host.Length == 0)
            return null;

        if (host[0] == '[')
        {
            if (host[^1] != ']')
                return null;

            return IPAddress.TryParse(host.AsSpan(1, host.Length - 2), out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6
                ? ClassifyAddress(v6)
                : null;
        }

        if (LooksLikeIPv4(host))
        {
            var isAddress = false;
            string? description = null;

            if (IPAddress.TryParse(host, out var v4) && v4.AddressFamily == AddressFamily.InterNetwork)
            {
                isAddress = true;
                description = ClassifyAddress(v4);
            }

            // "010.0.0.1" is 8.0.0.1 to a resolver that reads a leading zero as octal (inet_aton, and
            // so IPAddress) and 10.0.0.1 to one that reads every part as decimal (Java's InetAddress).
            // Which one the tool uses is not known here, so the address is internal if either reading is.
            if (description is null && TryReadAsDecimal(host, out var decimalReading))
            {
                isAddress = true;
                description = ClassifyAddress(decimalReading);
            }

            if (isAddress)
                return description;
        }

        return ClassifyHostname(host, source);
    }

    // the character set of every IPv4 form IPAddress accepts: decimal, octal and 0x-prefixed hex parts
    private static bool LooksLikeIPv4(string host)
    {
        if (!char.IsAsciiDigit(host[0]))
            return false;

        foreach (var c in host)
        {
            if (!char.IsAsciiHexDigit(c) && c != '.' && c != 'x' && c != 'X')
                return false;
        }

        return true;
    }

    /// <summary>
    /// Reads a dotted IPv4 address with every part taken as decimal, when at least one part has a
    /// leading zero - the only case where this differs from the octal reading. One to four parts, the
    /// last one filling the bytes that are left, as <c>inet_aton</c> lays them out.
    /// </summary>
    private static bool TryReadAsDecimal(string host, out IPAddress address)
    {
        address = IPAddress.None;

        Span<Range> ranges = stackalloc Range[5];
        var span = host.AsSpan();
        var count = span.Split(ranges, '.');
        if (count is < 1 or > 4)
            return false;

        var hasLeadingZero = false;
        uint value = 0;

        for (var i = 0; i < count; i++)
        {
            var part = span[ranges[i]];

            // ten digits hold any 32-bit value; more can only be zero padding, which nothing accepts
            if (part.Length is 0 or > 10 || part.ContainsAnyExceptInRange('0', '9')
                || !ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
                return false;

            hasLeadingZero |= part.Length > 1 && part[0] == '0';

            var isLast = i == count - 1;
            var limit = isLast ? 1UL << (8 * (4 - i)) : 256UL;
            if (number >= limit)
                return false;

            value = isLast ? value | (uint)number : value | ((uint)number << (8 * (3 - i)));
        }

        if (!hasLeadingZero)
            return false;

        address = new IPAddress([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
        return true;
    }

    private static string? ClassifyHostname(string host, HostSource source)
    {
        var fromUrl = source != HostSource.Bare;

        if (host == "localhost" || host.EndsWith(".localhost", StringComparison.Ordinal))
            return Localhost;

        foreach (var name in LoopbackNames)
        {
            if (host.EndsWith(name, StringComparison.Ordinal) && (host.Length == name.Length || host[^(name.Length + 1)] == '.'))
                return Localhost;
        }

        // the short metadata names resolve through the cloud's search domain; outside a URL they are
        // ordinary words
        if (host is "metadata.google.internal" or "instance-data.ec2.internal"
            || (fromUrl && host is "metadata" or "instance-data"))
        {
            return CloudMetadata;
        }

        // the API server as named from another namespace, without the .svc suffix
        if (fromUrl && host is "kubernetes.default")
            return InternalHostname;

        foreach (var suffix in InternalSuffixes)
        {
            if (host.EndsWith(suffix, StringComparison.Ordinal) && host.Length > suffix.Length)
                return InternalHostname;
        }

        foreach (var suffix in AddressEchoSuffixes)
        {
            if (host.EndsWith(suffix, StringComparison.Ordinal) && host.Length > suffix.Length)
                return ClassifyEchoedAddress(host.AsSpan(0, host.Length - suffix.Length));
        }

        // a name with no dot is resolved through the local search domain or the hosts file, so it
        // can only be a machine on the caller's own network: http://redis:6379/, http://kubernetes/
        if (source == HostSource.NetworkUrl && IsUnqualifiedName(host))
            return UnqualifiedHostname;

        return null;
    }

    /// <summary>
    /// Classifies the address a name under an address-echo domain resolves to. The address is the end
    /// of the name: four dotted labels (<c>app.10.0.0.5</c>), four dash-separated numbers
    /// (<c>app-10-0-0-5</c>), eight hex digits (<c>0a000005</c>) or an IPv6 address written with
    /// dashes (<c>--1</c>).
    /// </summary>
    private static string? ClassifyEchoedAddress(ReadOnlySpan<char> name)
    {
        // dotted: the last four labels
        var start = name.Length;
        for (var dots = 0; dots < 4 && start > 0; dots++)
            start = name[..(start - 1)].LastIndexOf('.') + 1;

        var dotted = name[start..];
        if (dotted.Count('.') == 3 && !dotted.ContainsAnyExcept(DigitsAndDots))
            return ClassifyHost(dotted.ToString(), HostSource.Bare);

        var label = name[(name.LastIndexOf('.') + 1)..];

        // IPv6 with dashes for colons: "--1" is ::1, "fe80--1" is fe80::1
        if (label.Contains("--", StringComparison.Ordinal))
        {
            var literal = label.ToString().Replace('-', ':');
            if (IPAddress.TryParse(literal, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6)
                return ClassifyAddress(v6);
        }

        // dashed: the last four dash-separated pieces of the last label
        var dashStart = label.Length;
        for (var dashes = 0; dashes < 4 && dashStart > 0; dashes++)
            dashStart = label[..(dashStart - 1)].LastIndexOf('-') + 1;

        var dashed = label[dashStart..];
        if (dashed.Count('-') == 3 && !dashed.ContainsAnyExcept(DigitsAndDashes))
            return ClassifyHost(dashed.ToString().Replace('-', '.'), HostSource.Bare);

        // hex: the last eight characters of the last label
        if (label.Length >= 8 && (label.Length == 8 || label[^9] == '-'))
        {
            var hex = label[^8..];
            if (uint.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value))
                return ClassifyAddress(new IPAddress([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]));
        }

        return null;
    }

    private static bool IsUnqualifiedName(string host)
    {
        foreach (var c in host)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
                return false;
        }

        return host.Length > 0;
    }

    private static string? ClassifyAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return ClassifyIPv6(address);

        Span<byte> b = stackalloc byte[4];
        if (!address.TryWriteBytes(b, out _))
            return null;

        // the instance metadata services, and Azure's WireServer, which hands out the same secrets
        if ((b[0], b[1], b[2], b[3]) is (169, 254, 169, 254) or (169, 254, 170, 2) or (100, 100, 100, 200) or (192, 0, 0, 192)
            or (168, 63, 129, 16))
        {
            return CloudMetadata;
        }

        // 127/8 loopback; 0/8 "this network", which connects to the local host
        if (b[0] is 127 or 0)
            return Localhost;

        var isInternal = b[0] == 10
            || (b[0] == 172 && (b[1] & 0xF0) == 16)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && (b[1] & 0xC0) == 64);

        return isInternal ? InternalNetwork : null;
    }

    private static string? ClassifyIPv6(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            return ClassifyAddress(address.MapToIPv4());

        Span<byte> b = stackalloc byte[16];
        if (!address.TryWriteBytes(b, out _))
            return null;

        // ::/96: the unspecified address, loopback, or a deprecated IPv4-compatible address
        if (b[..12].IndexOfAnyExcept((byte)0) < 0)
        {
            if (b[12..15].IndexOfAnyExcept((byte)0) < 0 && b[15] is 0 or 1)
                return Localhost;

            return ClassifyAddress(new IPAddress(b[12..]));
        }

        // 64:ff9b::/96, the NAT64 well-known prefix, reaches the IPv4 address it carries
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4..12].IndexOfAnyExcept((byte)0) < 0)
            return ClassifyAddress(new IPAddress(b[12..]));

        // fd00:ec2::254, the AWS instance metadata service over IPv6
        if (b[0] == 0xFD && b[1] == 0x00 && b[2] == 0x0E && b[3] == 0xC2 && b[4..14].IndexOfAnyExcept((byte)0) < 0 && b[14] == 0x02 && b[15] == 0x54)
            return CloudMetadata;

        // fc00::/7 unique local, fe80::/10 link-local, fec0::/10 site-local
        var isInternal = (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0x80) == 0x80);

        return isInternal ? InternalNetwork : null;
    }
}
