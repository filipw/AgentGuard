namespace AgentGuard.Core.Rules.ToolCall;

/// <summary>
/// A tool call argument value and the decoded forms it is also checked in, so an injection hidden
/// behind one or more layers of URL encoding (<c>%2e%2e%2f</c>, <c>%252e</c>, <c>%0a</c>,
/// <c>1+UNION+SELECT</c>) is seen the way the tool that decodes it will see it.
/// </summary>
/// <remarks>
/// Decoding runs on first use and at most <see cref="MaxDecodeRounds"/> times for each of the two
/// readings: percent-decoding alone, and form decoding, where a <c>+</c> is a space as well.
/// </remarks>
internal sealed class ArgumentText(string raw)
{
    /// <summary>How many layers of percent-encoding are peeled off.</summary>
    internal const int MaxDecodeRounds = 3;

    private List<string>? _decoded;
    private List<string>? _forms;
    private List<string>? _uncommented;
    private List<string>? _unobfuscated;

    /// <summary>The value as written.</summary>
    internal string Raw { get; } = raw;

    /// <summary>The value with each layer of percent-encoding removed, outermost first; empty when nothing decodes.</summary>
    internal List<string> Decoded => _decoded ??= PercentDecoder.DecodeLayers(Raw, MaxDecodeRounds);

    /// <summary>
    /// Every form the value is checked in: as written, each percent-decoded layer, and each
    /// form-decoded layer that reads differently from those.
    /// </summary>
    private List<string> Forms
    {
        get
        {
            if (_forms is not null)
                return _forms;

            var forms = new List<string>(1 + Decoded.Count) { Raw };
            forms.AddRange(Decoded);

            // a query string or a form body writes a space as "+": "?q=1+UNION+SELECT+1". A "+" can
            // also come out of a decoded layer ("%2B"), for the layer after it to read as a space.
            if (Raw.Contains('+') || Raw.Contains("%2b", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var layer in PercentDecoder.DecodeLayers(Raw, MaxDecodeRounds, plusAsSpace: true))
                {
                    if (!forms.Contains(layer))
                        forms.Add(layer);
                }
            }

            return _forms = forms;
        }
    }

    /// <summary>Whether <paramref name="test"/> holds for the value as written or for any decoded form.</summary>
    internal bool AnyForm(Func<string, bool> test)
    {
        foreach (var form in Forms)
        {
            if (test(form))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Whether <paramref name="test"/> holds for any form, or for any form with its SQL comments
    /// read as the white space they stand for (see <see cref="SqlComments"/>).
    /// </summary>
    internal bool AnyFormOrUncommented(Func<string, bool> test) =>
        AnyForm(test) || Any(_uncommented ??= Rewritten(SqlComments.Strip), test);

    /// <summary>
    /// Whether <paramref name="test"/> holds for any form, or for any form with its shell quoting
    /// tricks undone (see <see cref="ShellObfuscation"/>).
    /// </summary>
    internal bool AnyFormOrUnobfuscated(Func<string, bool> test) =>
        AnyForm(test) || Any(_unobfuscated ??= Rewritten(ShellObfuscation.Normalize), test);

    /// <summary>
    /// The first non-null result of <paramref name="find"/> for the value as written, then for each
    /// decoded form.
    /// </summary>
    internal string? FirstFound(Func<string, string?> find)
    {
        foreach (var form in Forms)
        {
            if (find(form) is { } found)
                return found;
        }

        return null;
    }

    // each form as the rewrite reads it, where it reads differently; worked out once, however many
    // patterns ask
    private List<string> Rewritten(Func<string, string?> rewrite)
    {
        var rewritten = new List<string>();
        foreach (var form in Forms)
        {
            if (rewrite(form) is { } changed)
                rewritten.Add(changed);
        }

        return rewritten;
    }

    private static bool Any(List<string> texts, Func<string, bool> test)
    {
        foreach (var text in texts)
        {
            if (test(text))
                return true;
        }

        return false;
    }
}
