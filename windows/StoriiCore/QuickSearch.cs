namespace Storii.Core;

/// <summary>One row of a search: internal/quick.Result.</summary>
public sealed record SearchResult(string Id, string Name, string Type, string Subtitle, string Url, bool Has2Fa)
{
    internal int Score { get; init; }
}

/// <summary>Search ranking shared with the Go tray (internal/quick): every word must match; the name counts most, then
/// contexts, URLs, the username and the type label.</summary>
public static class QuickSearch
{
    public static List<SearchResult> Search(IReadOnlyDictionary<string, Item> items, string query, IReadOnlyList<string>? recent = null)
    {
        var words = query.ToLowerInvariant().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var outp = new List<SearchResult>();
        foreach (var (id, e) in items)
        {
            if (!e.IsSecret) continue;
            var names = new List<string>();
            var hay = new List<string>();
            var url = "";
            foreach (var cid in e.Contexts)
            {
                if (!items.TryGetValue(cid, out var c) || !c.IsContext) continue;
                names.Add(c.Name);
                hay.Add(c.Name.ToLowerInvariant());
                foreach (var u in c.Urls)
                {
                    hay.Add(u.ToLowerInvariant());
                    if (url == "" && (c.ContextType ?? "website") == "website") url = u;
                }
                hay.AddRange(c.AndroidPackages.Select(p => p.ToLowerInvariant()));
            }
            var user = Username(e);
            hay.Add(user.ToLowerInvariant());
            hay.Add(TypeLabel(e.Type));
            hay.Add(e.Field("issuer").ToLowerInvariant());
            if (!Score(e.Name.ToLowerInvariant(), hay, words, out var score)) continue;
            var i = recent is null ? -1 : IndexOf(recent, id);
            if (i >= 0) score += 50 - Math.Min(i, 40); // recent use breaks ties and lifts weak matches a little
            var sub = user;
            if (names.Count > 0) sub = string.Join(" · ", new[] { user, string.Join(", ", names) }.Where(s => s != ""));
            outp.Add(new SearchResult(id, e.Name, e.Type ?? "", sub, url,
                e.Type != Item.Totp && e.Type != Item.Card && Related2Fa(items, id) is not null) { Score = score });
        }
        return outp.OrderByDescending(r => r.Score)
            .ThenBy(r => r.Name.ToLowerInvariant(), StringComparer.Ordinal)
            .ThenBy(r => TypeRank(r.Type))
            .ThenBy(r => r.Id, StringComparer.Ordinal).ToList();
    }

    static int IndexOf(IReadOnlyList<string> list, string s)
    {
        for (var i = 0; i < list.Count; i++) if (list[i] == s) return i;
        return -1;
    }

    /// <summary>Orders secrets of the same name: the login before its 2FA code.</summary>
    static int TypeRank(string t) => t switch { Item.Password => 0, Item.ApiKey => 1, Item.Totp => 2, _ => 3 };

    static bool Score(string name, List<string> hay, string[] words, out int total)
    {
        total = 0;
        foreach (var w in words)
        {
            var best = name == w ? 100 : name.StartsWith(w, StringComparison.Ordinal) ? 60 : WordPrefix(name, w) ? 40 : name.Contains(w, StringComparison.Ordinal) ? 20 : 0;
            if (best < 10 && hay.Any(h => h.Contains(w, StringComparison.Ordinal))) best = 10;
            if (best == 0) return false;
            total += best;
        }
        return true;
    }

    /// <summary>Whether w starts any word of s ("hub" in "git hub", "bank" in "my-bank").</summary>
    static bool WordPrefix(string s, string w)
    {
        var prevAlnum = false;
        for (var i = 0; i < s.Length; i++)
        {
            var alnum = char.IsLetterOrDigit(s[i]);
            if (alnum && !prevAlnum && s.AsSpan(i).StartsWith(w, StringComparison.Ordinal)) return true;
            prevAlnum = alnum;
        }
        return false;
    }

    /// <summary>The short name shown for a secret type.</summary>
    public static string TypeLabel(string? t) => t switch
    {
        Item.Password => "password", Item.Totp => "2fa", Item.ApiKey => "api key", Item.Note => "note", _ => t ?? "",
    };

    /// <summary>What "copy username" copies: the login, the 2FA account or the key id; a card shows its last digits.</summary>
    public static string Username(Item it) => it.Type switch
    {
        Item.Password => it.Field("username"),
        Item.Totp => it.Field("account"),
        Item.ApiKey => it.Field("key_id"),
        Item.Passkey => it.Field("user_name"),
        Item.Card when it.Field("number") != "" => Card.Masked(it.Field("number")),
        _ => "",
    };

    /// <summary>What copying a secret's main value puts on the clipboard.</summary>
    public static string What(string? t) => t switch
    {
        Item.Password => "password", Item.Totp => "2FA code", Item.ApiKey => "API key", Item.Card => "card number", Item.Passkey => "passkey", _ => "note",
    };

    /// <summary>A 2FA secret that shares a context with the given secret, preferring one with the same name.</summary>
    public static string? Related2Fa(IReadOnlyDictionary<string, Item> items, string id)
    {
        if (!items.TryGetValue(id, out var it) || it.Contexts.Count == 0) return null;
        string? best = null;
        foreach (var (eid, e) in items.OrderBy(p => p.Value.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(p => p.Key, StringComparer.Ordinal))
        {
            if (!e.IsSecret || e.Type != Item.Totp || eid == id || !e.Contexts.Any(it.Contexts.Contains)) continue;
            if (string.Equals(e.Name, it.Name, StringComparison.OrdinalIgnoreCase)) return eid;
            best ??= eid;
        }
        return best;
    }

    /// <summary>The current code grouped for reading ("123 456") and the seconds it stays valid.</summary>
    public static (string Code, int Remaining) TotpStatus(Item it, DateTimeOffset now)
    {
        try
        {
            var t = new Totp(it.Fields);
            var c = t.Code(now);
            if (c.Length is 6 or 8) c = c[..(c.Length / 2)] + " " + c[(c.Length / 2)..];
            return (c, t.Remaining(now));
        }
        catch (StoriiException) { return ("", 0); }
    }

    /// <summary>Keeps the most recently used ids first, at most 20.</summary>
    public static List<string> Recent(IEnumerable<string> list, string id) => list.Where(s => s != id).Prepend(id).Take(20).ToList();
}
