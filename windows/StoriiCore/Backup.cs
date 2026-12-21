using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Storii.Core;

/// <summary>Encrypted storii backups (internal/vault/backup.go has the format): every item's plaintext keyed by id,
/// sealed with a key derived from a backup password like the login keys (Argon2id + HKDF "storii wrap"), with AAD
/// "storii:backup".</summary>
public static class Backup
{
    public const int Version = 1;
    const string Aad = "storii:backup";

    public sealed class WrongPasswordException() : StoriiException("Wrong backup password, or the file is damaged.");
    public sealed class NotABackupException(string message = "That isn't a storii backup.") : StoriiException(message);

    public static bool IsBackup(byte[] data)
    {
        try
        {
            return JsonNode.Parse(data) is JsonObject o && o["storii_backup"] is JsonValue v && v.TryGetValue<int>(out var n) && n > 0;
        }
        catch (JsonException) { return false; }
    }

    /// <summary>items: id → the item's JSON. Returns the file.</summary>
    public static byte[] Seal(string password, IReadOnlyDictionary<string, byte[]> items, Kdf? kdf = null, DateTimeOffset? now = null, byte[]? nonce = null)
    {
        kdf ??= Kdf.New();
        var keys = Crypto.DeriveKeys(password, kdf);
        var objects = new JsonObject();
        foreach (var (id, raw) in items.OrderBy(p => p.Key, StringComparer.Ordinal)) objects[id] = JsonNode.Parse(raw);
        var plain = Encoding.UTF8.GetBytes(new JsonObject { ["items"] = objects }.ToJsonString());
        var file = new JsonObject
        {
            ["data"] = Crypto.Seal(keys.Wrap, plain, Aad, nonce),
            ["exported_at"] = Item.Now(now),
            ["kdf"] = JsonSerializer.SerializeToNode(kdf),
            ["storii_backup"] = Version,
        };
        return Encoding.UTF8.GetBytes(file.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    /// <summary>Returns id → the item's JSON.</summary>
    public static Dictionary<string, byte[]> Open(string password, byte[] file)
    {
        if (!IsBackup(file)) throw new NotABackupException();
        var o = (JsonObject)JsonNode.Parse(file)!;
        var version = o["storii_backup"]!.GetValue<int>();
        if (version != Version) throw new NotABackupException($"This backup (version {version}) needs a newer storii.");
        Kdf kdf;
        string data;
        try
        {
            kdf = o["kdf"].Deserialize<Kdf>() ?? throw new JsonException();
            data = o["data"]!.GetValue<string>();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or NullReferenceException)
        {
            throw new NotABackupException("That backup is damaged.");
        }
        var keys = Crypto.DeriveKeys(password, kdf);
        byte[] plain;
        try { plain = Crypto.Open(keys.Wrap, data, Aad); }
        catch (DecryptionException) { throw new WrongPasswordException(); }
        if (JsonNode.Parse(plain) is not JsonObject p || p["items"] is not JsonObject items) throw new NotABackupException("That backup is damaged.");
        return items.ToDictionary(kv => kv.Key, kv => Encoding.UTF8.GetBytes(kv.Value?.ToJsonString() ?? "null"));
    }

    public sealed record BackupEntry(string Id, Item Item, byte[] Raw);

    /// <summary>What restoring adds: the backup's valid items the vault doesn't have, sorted by name.</summary>
    public sealed record Plan(List<BackupEntry> Add, int Skipped);

    public static Plan MakePlan(IReadOnlyDictionary<string, byte[]> items, IReadOnlySet<string> have)
    {
        var skipped = 0;
        var add = new List<BackupEntry>();
        foreach (var (id, raw) in items)
        {
            Item? item = null;
            try { item = Item.Parse(raw); } catch (Exception e) when (e is JsonException or InvalidOperationException) { }
            if (id.Length != 36 || !Guid.TryParse(id, out _) || have.Contains(id) || item is null ||
                string.IsNullOrWhiteSpace(item.Name) || !(item.IsSecret || item.IsContext))
            {
                skipped++;
                continue;
            }
            add.Add(new BackupEntry(id, item, raw));
        }
        return new Plan(add.OrderBy(e => e.Item.Name.ToLowerInvariant(), StringComparer.Ordinal).ToList(), skipped);
    }
}
