namespace Storii.Core;

/// <summary>URL matching, as internal/vault/match.go: the same host or a subdomain of the context's host, ignoring the
/// port and a leading "www.".</summary>
public static class Match
{
    public static string Host(string? raw)
    {
        var s = (raw ?? "").Trim();
        if (s == "") return "";
        if (!s.Contains("://")) s = "https://" + s;
        var after = s[(s.IndexOf("://", StringComparison.Ordinal) + 3)..];
        var end = after.IndexOfAny(['/', '?', '#']);
        var authority = end >= 0 ? after[..end] : after;
        var at = authority.LastIndexOf('@');
        if (at >= 0) authority = authority[(at + 1)..];
        string h;
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            h = close >= 0 ? authority[1..close] : authority[1..];
        }
        else
        {
            var colon = authority.LastIndexOf(':');
            h = colon >= 0 && authority[(colon + 1)..].All(char.IsAsciiDigit) ? authority[..colon] : authority;
        }
        h = h.ToLowerInvariant().TrimEnd('.');
        if (h.StartsWith("www.", StringComparison.Ordinal)) h = h[4..];
        return h;
    }

    public static bool MatchesHost(string contextUrl, string pageHost)
    {
        string ch = Host(contextUrl), ph = Host(pageHost);
        if (ch == "" || ph == "") return false;
        return ph == ch || ph.EndsWith("." + ch, StringComparison.Ordinal);
    }
}
