namespace Storii.Core;

/// <summary>Password history, as internal/vault/history.go (shared cases: testdata/history.json).</summary>
public static class PasswordHistory
{
    public const int Max = 10;
    public static readonly string[] HistoryFields = ["password", "key"];

    /// <summary>next as it should be stored when it replaces prev: the history always comes from prev, and each history
    /// field whose value changed adds prev's value in front. now is an RFC 3339 time in whole seconds.</summary>
    public static Item Apply(Item prev, Item next, string now)
    {
        var h = new List<HistoryEntry>(prev.History);
        if (prev.IsSecret)
            foreach (var f in HistoryFields.Reverse())
            {
                var old = prev.Field(f);
                if (old != "" && (!next.Fields.TryGetValue(f, out var nv) || nv != old)) h.Insert(0, new HistoryEntry(f, old, now));
            }
        var outp = next.Clone();
        outp.History = h.Take(Max).ToList();
        return outp;
    }
}
