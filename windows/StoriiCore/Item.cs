using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Storii.Core;

public sealed record CustomField(string Name, string Value, bool Hidden = false);

/// <summary>A value a secret had before it was changed.</summary>
public sealed record HistoryEntry(string Field, string Value, string ChangedAt);

/// <summary>The decrypted JSON of one item: a secret or a context (internal/vault/item.go). Empty values are left out,
/// like Go's omitempty, so every client writes the same shape. Keys are written sorted.</summary>
public sealed class Item : IEquatable<Item>
{
    public const string KindSecret = "secret", KindContext = "context";
    public const string Password = "password", Totp = "totp", ApiKey = "api_key", Note = "note", Card = "card";
    /// <summary>Created by the browser extension; listed, not edited.</summary>
    public const string Passkey = "passkey";
    public static readonly string[] Types = [Password, Totp, ApiKey, Note, Card];
    public static readonly string[] ContextTypes = ["website", "app", "other"];

    public string Kind { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Type { get; set; }
    public List<string> Contexts { get; set; } = [];
    public Dictionary<string, string> Fields { get; set; } = [];
    public List<CustomField> Custom { get; set; } = [];
    public string? ContextType { get; set; }
    public List<string> Urls { get; set; } = [];
    public List<string> AndroidPackages { get; set; } = [];
    public string? Notes { get; set; }
    /// <summary>Earlier passwords and API keys, newest first (PasswordHistory.Apply).</summary>
    public List<HistoryEntry> History { get; set; } = [];
    public string? CreatedAt { get; set; }
    public string? UpdatedAt { get; set; }

    public static Item Secret(string type, string name, Dictionary<string, string>? fields = null) =>
        new() { Kind = KindSecret, Name = name, Type = type, Fields = fields ?? [] };

    public static Item Context(string name, string type = "website", List<string>? urls = null) =>
        new() { Kind = KindContext, Name = name, ContextType = type, Urls = urls ?? [] };

    public bool IsSecret => Kind == KindSecret;
    public bool IsContext => Kind == KindContext;
    public string Field(string name) => Fields.TryGetValue(name, out var v) ? v : "";

    /// <summary>Does this context apply to a web host?</summary>
    public bool MatchesHost(string host) => IsContext && host != "" && Urls.Any(u => Match.MatchesHost(u, host));

    /// <summary>What "copy" means for each type: the password, the current code, the key, the card number or the note.</summary>
    public string SecretValue(DateTimeOffset? now = null) => Type switch
    {
        Password => Field("password"),
        Totp => new Totp(Fields).Code(now ?? DateTimeOffset.UtcNow),
        ApiKey => Field("key"),
        Card => Core.Card.Digits(Field("number")),
        _ => Notes ?? "",
    };

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name)) throw new StoriiException("Give it a name.");
        switch (Kind)
        {
            case KindSecret:
                if (Type is null || !(Types.Contains(Type) || Type == Passkey)) throw new StoriiException($"Unknown secret type {Type}");
                if (Type == Totp) _ = new Totp(Fields);
                break;
            case KindContext:
                if (ContextType is null || !ContextTypes.Contains(ContextType)) throw new StoriiException($"Unknown context type {ContextType}");
                break;
            default:
                throw new StoriiException($"Unknown item kind {Kind}");
        }
    }

    public Item Clone() => Parse(ToJson());

    static readonly JsonWriterOptions WriterOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The item's JSON: sorted keys, empty values left out.</summary>
    public byte[] ToJson()
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, WriterOptions))
        {
            w.WriteStartObject();
            void Str(string k, string? v) { if (!string.IsNullOrEmpty(v)) w.WriteString(k, v); }
            void List(string k, List<string> l)
            {
                if (l.Count == 0) return;
                w.WriteStartArray(k);
                foreach (var s in l) w.WriteStringValue(s);
                w.WriteEndArray();
            }
            // Alphabetical order.
            List("android_packages", AndroidPackages);
            Str("context_type", ContextType);
            List("contexts", Contexts);
            Str("created_at", CreatedAt);
            if (Custom.Count > 0)
            {
                w.WriteStartArray("custom");
                foreach (var c in Custom)
                {
                    w.WriteStartObject();
                    if (c.Hidden) w.WriteBoolean("hidden", true);
                    w.WriteString("name", c.Name);
                    w.WriteString("value", c.Value);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            if (Fields.Count > 0)
            {
                w.WriteStartObject("fields");
                foreach (var (k, v) in Fields.OrderBy(p => p.Key, StringComparer.Ordinal)) w.WriteString(k, v);
                w.WriteEndObject();
            }
            if (History.Count > 0)
            {
                w.WriteStartArray("history");
                foreach (var h in History)
                {
                    w.WriteStartObject();
                    w.WriteString("changed_at", h.ChangedAt);
                    w.WriteString("field", h.Field);
                    w.WriteString("value", h.Value);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            w.WriteString("kind", Kind);
            w.WriteString("name", Name);
            Str("notes", Notes);
            Str("type", Type);
            Str("updated_at", UpdatedAt);
            List("urls", Urls);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    public string ToJsonString() => System.Text.Encoding.UTF8.GetString(ToJson());

    public static Item Parse(byte[] json) => Parse(JsonNode.Parse(json));
    public static Item Parse(string json) => Parse(JsonNode.Parse(json));

    /// <summary>Lenient like the other clients: missing or null values take their defaults; anything not an object fails.</summary>
    public static Item Parse(JsonNode? n)
    {
        if (n is not JsonObject o) throw new JsonException("an item must be a JSON object");
        static string? S(JsonNode? x) => x is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        static List<string> L(JsonNode? x) => x is JsonArray a ? a.Select(S).Where(s => s is not null).Select(s => s!).ToList() : [];
        var it = new Item
        {
            Kind = S(o["kind"]) ?? "",
            Name = S(o["name"]) ?? "",
            Type = S(o["type"]),
            Contexts = L(o["contexts"]),
            ContextType = S(o["context_type"]),
            Urls = L(o["urls"]),
            AndroidPackages = L(o["android_packages"]),
            Notes = S(o["notes"]),
            CreatedAt = S(o["created_at"]),
            UpdatedAt = S(o["updated_at"]),
        };
        if (o["fields"] is JsonObject f)
            foreach (var (k, v) in f)
                if (S(v) is { } s) it.Fields[k] = s;
        if (o["custom"] is JsonArray c)
            foreach (var x in c.OfType<JsonObject>())
                it.Custom.Add(new CustomField(S(x["name"]) ?? "", S(x["value"]) ?? "",
                    x["hidden"] is JsonValue hv && hv.TryGetValue<bool>(out var hb) && hb));
        if (o["history"] is JsonArray h)
            foreach (var x in h.OfType<JsonObject>())
                it.History.Add(new HistoryEntry(S(x["field"]) ?? "", S(x["value"]) ?? "", S(x["changed_at"]) ?? ""));
        return it;
    }

    /// <summary>RFC 3339 in UTC, whole seconds, as Go writes it.</summary>
    public static string Now(DateTimeOffset? t = null) =>
        (t ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    public bool Equals(Item? other) => other is not null && ToJson().AsSpan().SequenceEqual(other.ToJson());
    public override bool Equals(object? obj) => Equals(obj as Item);
    public override int GetHashCode() => ToJsonString().GetHashCode();
    public override string ToString() => ToJsonString();

    public static string TypeLabel(string? type) => type switch
    {
        Password => "Password",
        Totp => "2FA code",
        ApiKey => "API key",
        Note => "Note",
        Card => "Card",
        Passkey => "Passkey",
        _ => type ?? "?",
    };
}

/// <summary>An item with its id.</summary>
public sealed record Entry(string Id, Item Item);
