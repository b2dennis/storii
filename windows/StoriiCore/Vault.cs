using System.Text.Json;
using System.Text.Json.Serialization;

namespace Storii.Core;

/// <summary>What is kept on disk: the session token and the still-encrypted vault. Useless without the master password.
/// Same file and format as the Go CLI and tray (internal/client.State), so logging in with one works for all.</summary>
public sealed class VaultState
{
    [JsonPropertyName("server")] public string Server { get; set; } = "";
    [JsonPropertyName("username")] public string Username { get; set; } = "";
    [JsonPropertyName("token")] public string Token { get; set; } = "";
    [JsonPropertyName("kdf")] public Kdf Kdf { get; set; } = new();
    [JsonPropertyName("wrapped_key")] public string WrappedKey { get; set; } = "";
    [JsonPropertyName("revision")] public long Revision { get; set; }
    [JsonPropertyName("items")] public Dictionary<string, RemoteItem> Items { get; set; } = [];
    [JsonPropertyName("public_key")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public string? PublicKey { get; set; }
    [JsonPropertyName("sealed_private_key")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public string? SealedPrivateKey { get; set; }
    [JsonPropertyName("shares")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public Dictionary<string, ShareState>? Shares { get; set; }
    /// <summary>The server no longer accepts the token: log in again. (Go clients ignore it.)</summary>
    [JsonPropertyName("expired")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Expired { get; set; }

    public VaultState Clone() => JsonSerializer.Deserialize<VaultState>(JsonSerializer.SerializeToUtf8Bytes(this))!;
}

/// <summary>A share as kept on disk, still encrypted.</summary>
public sealed class ShareState
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("owner")] public string Owner { get; set; } = "";
    [JsonPropertyName("meta")] public string Meta { get; set; } = "";
    [JsonPropertyName("wrapped_key")] public string WrappedKey { get; set; } = "";
    [JsonPropertyName("epoch")] public int Epoch { get; set; }
    [JsonPropertyName("members")] public List<ShareMember>? Members { get; set; }
    [JsonPropertyName("revision")] public long Revision { get; set; }
    [JsonPropertyName("items")] public Dictionary<string, RemoteItem>? Items { get; set; }
}

/// <summary>A share this account can open.</summary>
public sealed record Share(string Id, string Name, string Owner, IReadOnlyList<ShareMember> Members, bool Mine);

/// <summary>A change to upload: a put (id null = new; Share places a new item in that share) or a delete.</summary>
public abstract record Change
{
    public sealed record Put(string? Id, Item Item, string? Share = null) : Change;
    public sealed record Delete(string Id) : Change;
}

/// <summary>A deleted item from the server's trash, with its ciphertext so a restore puts back exactly what was there.
/// Share is the share it was deleted from, "" for the personal vault.</summary>
public sealed record Deleted(string Id, Item Item, DateTimeOffset? DeletedAt, string Data, string Share = "", string ShareName = "");

/// <summary>The vault: the encrypted state on disk and, while unlocked, the vault key and decrypted items in memory.
/// Use it from one thread (the UI thread); the slow parts (Argon2, network) are awaited.</summary>
public sealed class Vault(string file)
{
    public string File { get; } = file;
    public VaultState? State { get; private set; } = Load(file);
    byte[]? vaultKey;
    Dictionary<string, Item> items = [];
    /// <summary>Which share each shared item is in; personal items aren't listed.</summary>
    Dictionary<string, string> itemShare = [];
    Dictionary<string, Share> shareInfo = [];
    Dictionary<string, byte[]> shareKeys = [];
    byte[]? sharePriv;

    /// <summary>Raised after every change of status or items.</summary>
    public event Action? Changed;

    /// <summary>%APPDATA%\storii\state.json on Windows: the file the CLI and storii-tray use.</summary>
    /// <summary>%APPDATA%\storii\state.json, or STORII_STATE like the CLI.</summary>
    public static string DefaultFile => Environment.GetEnvironmentVariable("STORII_STATE") is { Length: > 0 } f
        ? f : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "storii", "state.json");

    public bool IsSetUp => State is not null;
    public bool IsUnlocked => vaultKey is not null && State is { Expired: false };
    public bool IsExpired => State?.Expired ?? false;
    /// <summary>The vault key while unlocked, e.g. to keep it for Windows Hello.</summary>
    public byte[]? Key => vaultKey;
    public string Username => State?.Username ?? "";
    public string Server => State?.Server ?? "";
    public IReadOnlyDictionary<string, Item> Items => items;

    static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    static VaultState? Load(string file)
    {
        try
        {
            var s = JsonSerializer.Deserialize<VaultState>(System.IO.File.ReadAllBytes(file));
            if (s is not null) s.Items ??= [];
            return s;
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>When the file was last written, to notice changes made by the CLI or tray.</summary>
    public DateTime FileTime => System.IO.File.Exists(File) ? System.IO.File.GetLastWriteTimeUtc(File) : default;

    /// <summary>Re-reads the file, which another storii program may have changed.</summary>
    public void Reload()
    {
        State = Load(File);
        if (State is null) Lock();
        else
        {
            DecryptAll();
            Changed?.Invoke();
        }
    }

    void Save(VaultState s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(File)!);
        var tmp = File + ".tmp";
        System.IO.File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(s, Indented));
        System.IO.File.Move(tmp, File, true);
        State = s;
    }

    void DecryptAll()
    {
        if (vaultKey is not { } key || State is not { } s)
        {
            ClearDecrypted();
            return;
        }
        var outp = new Dictionary<string, Item>();
        foreach (var (id, r) in s.Items)
            if (r.Data is { } d)
                try { outp[id] = Crypto.DecryptItem(key, id, d); } catch (Exception e) when (e is DecryptionException or JsonException) { }
        Dictionary<string, string> whereIs = [];
        Dictionary<string, Share> info = [];
        Dictionary<string, byte[]> keys = [];
        sharePriv = null;
        if (!string.IsNullOrEmpty(s.SealedPrivateKey))
            try { sharePriv = ShareCrypto.OpenPrivateKey(key, s.SealedPrivateKey); } catch (DecryptionException) { }
        if (sharePriv is { } priv && s.Shares is { } shares)
            foreach (var (sid, sh) in shares)
            {
                byte[] k;
                try { k = ShareCrypto.UnwrapShareKey(priv, sid, sh.WrappedKey); } catch (DecryptionException) { continue; }
                keys[sid] = k;
                var name = "";
                try { name = ShareCrypto.OpenMeta(k, sid, sh.Meta); } catch (DecryptionException) { }
                info[sid] = new Share(sid, name, sh.Owner, sh.Members ?? [], string.Equals(sh.Owner, s.Username, StringComparison.OrdinalIgnoreCase));
                foreach (var (id, r) in sh.Items ?? [])
                {
                    if (outp.ContainsKey(id) || r.Data is not { } d) continue; // the same id in two places: the personal copy wins
                    try
                    {
                        outp[id] = ShareCrypto.DecryptItem(k, sid, id, d);
                        whereIs[id] = sid;
                    }
                    catch (Exception e) when (e is DecryptionException or JsonException) { }
                }
            }
        items = outp;
        itemShare = whereIs;
        shareInfo = info;
        shareKeys = keys;
    }

    void ClearDecrypted()
    {
        items = [];
        itemShare = [];
        shareInfo = [];
        shareKeys = [];
        sharePriv = null;
    }

    static Task<Crypto.Keys> Derive(string password, Kdf kdf) => Task.Run(() => Crypto.DeriveKeys(password, kdf));

    /// <summary>Logs in (or registers) and unlocks. Replaces whatever account was on this device.</summary>
    public async Task LoginAsync(string server, string username, string password, bool register, string device)
    {
        var api = new Api(Api.Normalize(server));
        await api.PingAsync();
        byte[] key;
        SessionResponse resp;
        if (register)
        {
            var kdf = Kdf.New();
            var keys = await Derive(password, kdf);
            key = Crypto.RandomBytes(32);
            resp = await api.RegisterAsync(username, kdf, keys.AuthKey, Crypto.WrapVaultKey(keys.Wrap, key), device);
        }
        else
        {
            var keys = await Derive(password, await api.PreloginAsync(username));
            resp = await api.LoginAsync(username, keys.AuthKey, device);
            key = Crypto.UnwrapVaultKey(keys.Wrap, resp.Account.WrappedKey);
        }
        api.Token = resp.Token;
        var s = new VaultState
        {
            Server = api.BaseUrl, Username = resp.Account.Username, Token = resp.Token, Kdf = resp.Account.Kdf, WrappedKey = resp.Account.WrappedKey,
        };
        Save(await Pull(s));
        vaultKey = key;
        DecryptAll();
        try { await SetupSharing(); } catch (StoriiException) { }
        Changed?.Invoke();
    }

    /// <summary>Unlocks with the master password. Works offline. Returns the vault key, for Windows Hello enrolment.</summary>
    public async Task<byte[]> UnlockAsync(string password)
    {
        var s = State ?? throw new StoriiException("Not set up");
        var keys = await Derive(password, s.Kdf);
        byte[] key;
        try { key = Crypto.UnwrapVaultKey(keys.Wrap, s.WrappedKey); }
        catch (DecryptionException) { throw new StoriiException("Wrong master password"); }
        Unlock(key);
        return key;
    }

    /// <summary>Unlocks with a vault key kept for Windows Hello. It must still open this account's vault.</summary>
    public void Unlock(byte[] key)
    {
        var s = State ?? throw new StoriiException("Not set up");
        var first = s.Items.FirstOrDefault(p => p.Value.Data is not null);
        if (first.Key is not null) _ = Crypto.DecryptItem(key, first.Key, first.Value.Data!);
        vaultKey = key;
        DecryptAll();
        Changed?.Invoke();
    }

    /// <summary>A new master password. The vault key stays, so nothing is re-encrypted and Hello unlock keeps working;
    /// the server signs out every other device.</summary>
    public async Task ChangePasswordAsync(string current, string password)
    {
        var s = State ?? throw new StoriiException("Not set up");
        var key = vaultKey ?? throw new StoriiException("Locked");
        var old = await Derive(current, s.Kdf);
        try { Crypto.UnwrapVaultKey(old.Wrap, s.WrappedKey); }
        catch (DecryptionException) { throw new StoriiException("The current master password is wrong"); }
        var kdf = Kdf.New();
        var keys = await Derive(password, kdf);
        var acct = await new Api(s.Server, s.Token).ChangePasswordAsync(old.AuthKey, kdf, keys.AuthKey, Crypto.WrapVaultKey(keys.Wrap, key));
        if (State is not { } now) return;
        now = now.Clone();
        now.Kdf = acct.Kdf;
        now.WrappedKey = acct.WrappedKey;
        Save(now);
    }

    public void Lock()
    {
        if (vaultKey is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(vaultKey);
        vaultKey = null;
        ClearDecrypted();
        Changed?.Invoke();
    }

    public async Task LogoutAsync()
    {
        if (State is { } s)
            try { await new Api(s.Server, s.Token).LogoutAsync(); } catch (StoriiException) { }
        try { System.IO.File.Delete(File); } catch (IOException) { }
        State = null;
        Lock();
    }

    static async Task<VaultState> Pull(VaultState s)
    {
        var api = new Api(s.Server, s.Token);
        var acct = await api.AccountAsync();
        var sync = await api.SyncAsync(s.Revision);
        var outp = s.Clone();
        // since=0 is a full snapshot without tombstones: replace, or deletions made elsewhere would never arrive.
        if (s.Revision == 0) outp.Items = [];
        foreach (var it in sync.Items ?? [])
            if (it.Deleted) outp.Items.Remove(it.Id);
            else outp.Items[it.Id] = it;
        outp.Kdf = acct.Kdf;
        outp.WrappedKey = acct.WrappedKey;
        outp.Revision = sync.Revision;
        outp.PublicKey = acct.PublicKey;
        outp.SealedPrivateKey = acct.SealedPrivateKey;
        outp.Shares = await PullShares(api, s.Shares ?? []);
        outp.Expired = false;
        return outp;
    }

    /// <summary>Follows the shares list: new shares are fetched whole, changed ones from their revision, gone ones dropped.</summary>
    static async Task<Dictionary<string, ShareState>> PullShares(Api api, Dictionary<string, ShareState> old)
    {
        List<RemoteShare> list;
        try { list = await api.SharesAsync(); }
        catch (ApiException e) when (e.Status == 404) { return []; } // a server from before sharing
        var outp = new Dictionary<string, ShareState>();
        foreach (var r in list)
        {
            var sh = old.TryGetValue(r.Id, out var o) && o.WrappedKey == r.WrappedKey ? o : new ShareState { WrappedKey = r.WrappedKey };
            sh.Id = r.Id;
            sh.Owner = r.Owner;
            sh.Meta = r.Meta;
            sh.Members = r.Members ?? [];
            sh.Epoch = r.Epoch;
            sh.Items ??= [];
            if (r.Revision != sh.Revision)
            {
                var sync = await api.ShareSyncAsync(r.Id, sh.Revision);
                if (sh.Revision == 0) sh.Items = [];
                foreach (var it in sync.Items ?? [])
                    if (it.Deleted) sh.Items.Remove(it.Id);
                    else sh.Items[it.Id] = it;
                sh.Revision = sync.Revision;
            }
            outp[r.Id] = sh;
        }
        return outp;
    }

    /// <summary>Creates this account's sharing key pair if it has none yet, so others can add it to shares.</summary>
    async Task SetupSharing()
    {
        if (State is not { } s || vaultKey is not { } key || !string.IsNullOrEmpty(s.PublicKey)) return;
        var (priv, pub) = ShareCrypto.NewKeyPair();
        var api = new Api(s.Server, s.Token);
        Account acct;
        try { acct = await api.SetShareKeysAsync(Convert.ToBase64String(pub), ShareCrypto.SealPrivateKey(key, priv)); }
        catch (ApiException e) when (e.Status == 404) { return; } // a server from before sharing
        catch (ApiException e) when (e.Status == 409) { acct = await api.AccountAsync(); } // another device got there first
        var x = (State ?? s).Clone();
        x.PublicKey = acct.PublicKey;
        x.SealedPrivateKey = acct.SealedPrivateKey;
        Save(x);
        DecryptAll();
    }

    /// <summary>Fetches changes; marks the session expired when the server no longer accepts it.</summary>
    public async Task SyncAsync()
    {
        if (State is not { } s) return;
        try { Save(await Pull(s)); }
        catch (ApiException e) when (e.Unauthorized)
        {
            var x = s.Clone();
            x.Expired = true;
            try { Save(x); } catch (IOException) { }
            Lock();
            throw;
        }
        DecryptAll();
        try { await SetupSharing(); } catch (StoriiException) { }
        Changed?.Invoke();
    }

    /// <summary>Uploads changes and applies them locally. Returns the ids, new ones included.</summary>
    public async Task<List<string>> WriteAsync(IEnumerable<Change> changes)
    {
        if (State is null) throw new StoriiException("Not set up");
        var key = vaultKey ?? throw new StoriiException("Locked");
        var now = Item.Now();
        var writes = new List<Write>();
        var place = new Dictionary<string, string>();
        foreach (var ch in changes)
            switch (ch)
            {
                case Change.Delete d:
                    writes.Add(new Write { Id = d.Id, Delete = true });
                    place[d.Id] = itemShare.GetValueOrDefault(d.Id, "");
                    break;
                case Change.Put p:
                    var item = p.Item.Clone();
                    item.Validate();
                    var id = p.Id ?? NewId();
                    var sid = items.ContainsKey(id) ? itemShare.GetValueOrDefault(id, "") : p.Share ?? "";
                    place[id] = sid;
                    item.CreatedAt ??= now;
                    item.UpdatedAt = now;
                    if (items.TryGetValue(id, out var prev)) item = PasswordHistory.Apply(prev, item, now);
                    writes.Add(new Write { Id = id, Data = Encrypt(key, sid, id, item) });
                    break;
            }
        try { await Send(writes, id => place.GetValueOrDefault(id, "")); }
        finally
        {
            DecryptAll();
            Changed?.Invoke();
        }
        return writes.Select(w => w.Id).ToList();
    }

    public async Task<string> PutAsync(string? id, Item item, string? share = null) => (await WriteAsync([new Change.Put(id, item, share)]))[0];

    public static string NewId() => Guid.NewGuid().ToString("D");

    string Encrypt(byte[] vk, string shareId, string id, Item item)
    {
        if (shareId == "") return Crypto.EncryptItem(vk, id, item);
        if (!shareKeys.TryGetValue(shareId, out var k)) throw new StoriiException("No such share");
        return ShareCrypto.EncryptItem(k, shareId, id, item);
    }

    /// <summary>Uploads writes to the personal vault or the share place names, keeping each chunk on disk once it's
    /// stored. The server takes at most 2000 writes per request (a big import has more).</summary>
    async Task Send(List<Write> writes, Func<string, string> place)
    {
        foreach (var group in writes.GroupBy(w => place(w.Id)))
        {
            var sid = group.Key;
            foreach (var chunk in group.Chunk(1000))
            {
                var s0 = State ?? throw new StoriiException("Not set up");
                var api = new Api(s0.Server, s0.Token);
                var list = chunk.ToList();
                var rev = sid == "" ? await api.WriteAsync(list) : await api.ShareWriteAsync(sid, s0.Shares?.GetValueOrDefault(sid)?.Epoch ?? 0, list);
                // Another write may have landed while this one was in flight; start from the newest state.
                var s = (State ?? throw new StoriiException("Not set up")).Clone();
                var m = sid == "" ? s.Items : s.Shares?.GetValueOrDefault(sid)?.Items;
                if (m is not null)
                    foreach (var w in list)
                        if (w.Delete) m.Remove(w.Id);
                        else m[w.Id] = new RemoteItem { Id = w.Id, Data = w.Data, Revision = rev };
                Save(s);
            }
        }
    }

    Api MakeApi() => State is { } s ? new Api(s.Server, s.Token) : throw new StoriiException("Not set up");

    static DateTimeOffset? ParseTime(string s) => DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? t : null;

    /// <summary>The trash of the vault and its shares, decrypted (entries this account can't read are left out), newest
    /// first, and how many days it keeps items.</summary>
    public async Task<(List<Deleted> Items, int Days)> TrashAsync()
    {
        var key = vaultKey ?? throw new StoriiException("Locked");
        var api = MakeApi();
        var (list, days) = await api.TrashAsync();
        var outp = new List<Deleted>();
        foreach (var d in list)
            try { outp.Add(new Deleted(d.Id, Crypto.DecryptItem(key, d.Id, d.Data), ParseTime(d.DeletedAt), d.Data)); }
            catch (Exception e) when (e is DecryptionException or JsonException) { }
        foreach (var (sid, sk) in shareKeys.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            List<TrashItem> st;
            try { st = await api.ShareTrashAsync(sid); }
            catch (ApiException e) when (e.Status == 404) { continue; } // a server from before shared trash
            foreach (var d in st)
                try
                {
                    outp.Add(new Deleted(d.Id, ShareCrypto.DecryptItem(sk, sid, d.Id, d.Data), ParseTime(d.DeletedAt), d.Data, sid,
                        shareInfo.GetValueOrDefault(sid)?.Name ?? ""));
                }
                catch (Exception e) when (e is DecryptionException or JsonException) { }
        }
        return (outp.OrderByDescending(d => d.DeletedAt ?? DateTimeOffset.MinValue).ToList(), days);
    }

    /// <summary>Puts deleted items back under their ids, as they were, where they were deleted from.</summary>
    public async Task RestoreAsync(IReadOnlyList<Deleted> deleted)
    {
        if (vaultKey is null) throw new StoriiException("Locked");
        var place = deleted.ToDictionary(d => d.Id, d => d.Share);
        try { await Send(deleted.Select(d => new Write { Id = d.Id, Data = d.Data }).ToList(), id => place.GetValueOrDefault(id, "")); }
        finally
        {
            DecryptAll();
            Changed?.Invoke();
        }
    }

    /// <summary>Forgets deleted items for good: deleted, or the whole trash (the vault's and the shares') when it's empty.</summary>
    public async Task EmptyTrashAsync(IReadOnlyList<Deleted>? deleted = null)
    {
        var api = MakeApi();
        if (deleted is null || deleted.Count == 0)
        {
            await api.EmptyTrashAsync([]);
            foreach (var sid in shareKeys.Keys.Order(StringComparer.Ordinal))
                try { await api.EmptyShareTrashAsync(sid, []); } catch (ApiException e) when (e.Status == 404) { }
            return;
        }
        foreach (var g in deleted.GroupBy(d => d.Share))
            if (g.Key == "") await api.EmptyTrashAsync(g.Select(d => d.Id));
            else await api.EmptyShareTrashAsync(g.Key, g.Select(d => d.Id));
    }

    /// <summary>An encrypted backup of every item, shared ones included, sealed with password.</summary>
    public async Task<byte[]> BackupAsync(string password)
    {
        var s = State ?? throw new StoriiException("Not set up");
        var key = vaultKey ?? throw new StoriiException("Locked");
        var plain = new Dictionary<string, byte[]>();
        foreach (var (id, r) in s.Items)
            if (r.Data is { } d)
                try { plain[id] = Crypto.OpenItem(key, id, d); } catch (DecryptionException) { }
        foreach (var (id, sid) in itemShare)
            if (s.Shares?.GetValueOrDefault(sid)?.Items?.GetValueOrDefault(id)?.Data is { } d && shareKeys.TryGetValue(sid, out var k))
                try { plain[id] = ShareCrypto.OpenItem(k, sid, id, d); } catch (DecryptionException) { }
        return await Task.Run(() => Backup.Seal(password, plain));
    }

    /// <summary>Opens a backup and says what restoring it would add (items this vault doesn't have) and skip.</summary>
    public Task<Backup.Plan> PlanRestoreAsync(string password, byte[] file)
    {
        var have = items.Keys.ToHashSet();
        return Task.Run(() => Backup.MakePlan(Backup.Open(password, file), have));
    }

    /// <summary>Adds plan's items exactly as they were backed up, under their ids. Returns how many.</summary>
    public async Task<int> RestoreBackupAsync(Backup.Plan plan)
    {
        var key = vaultKey ?? throw new StoriiException("Locked");
        var writes = plan.Add.Where(e => !items.ContainsKey(e.Id)).Select(e => new Write { Id = e.Id, Data = Crypto.EncryptRaw(key, e.Id, e.Raw) }).ToList();
        try { await Send(writes, _ => ""); }
        finally
        {
            DecryptAll();
            Changed?.Invoke();
        }
        return writes.Count;
    }

    /// <summary>Matches an export against the vault (Import.Build). New items go into the personal vault.</summary>
    public Import.Plan PlanImport(Import.Parsed parsed) => Import.Build(items, parsed, NewId);

    /// <summary>Writes an import plan. Returns how many items were written.</summary>
    public async Task<int> ImportAsync(Import.Plan plan)
    {
        if (plan.Writes.Count == 0) return 0;
        await WriteAsync(plan.Writes.Select(w => (Change)new Change.Put(w.Id, w.Item)));
        return plan.Writes.Count;
    }

    /// <summary>Deletes items; deleting a context also unlinks it from its secrets.</summary>
    public Task DeleteAsync(IReadOnlyCollection<string> ids)
    {
        var gone = ids.ToHashSet();
        var changes = new List<Change>();
        foreach (var (id, it) in items)
        {
            if (gone.Contains(id) || !it.Contexts.Any(gone.Contains)) continue;
            var x = it.Clone();
            x.Contexts.RemoveAll(gone.Contains);
            changes.Add(new Change.Put(id, x));
        }
        changes.AddRange(ids.Select(id => new Change.Delete(id)));
        return WriteAsync(changes);
    }

    // Sharing

    /// <summary>This account's key fingerprint, for others to compare when they add it; empty before sharing is set up.</summary>
    public string Fingerprint
    {
        get
        {
            if (string.IsNullOrEmpty(State?.PublicKey)) return "";
            try { return ShareCrypto.Fingerprint(Convert.FromBase64String(State.PublicKey)); } catch (FormatException) { return ""; }
        }
    }

    public List<Share> Shares() => shareInfo.Values.OrderBy(s => s.Name.ToLowerInvariant(), StringComparer.Ordinal).ThenBy(s => s.Id, StringComparer.Ordinal).ToList();

    /// <summary>The share an item is in, or null for the personal vault.</summary>
    public Share? ShareOf(string id) => itemShare.TryGetValue(id, out var sid) ? shareInfo.GetValueOrDefault(sid) : null;

    async Task<byte[]> NeedSharing()
    {
        if (sharePriv is null) await SetupSharing();
        return sharePriv ?? throw new StoriiException("Sharing isn't set up: the server may be too old.");
    }

    public async Task<Share> CreateShareAsync(string name)
    {
        var priv = await NeedSharing();
        var n = name.Trim();
        if (n == "") throw new StoriiException("A share needs a name.");
        var id = NewId();
        var key = Crypto.RandomBytes(32);
        var wrapped = ShareCrypto.WrapShareKey(ShareCrypto.PublicKey(priv), id, key);
        var meta = ShareCrypto.SealMeta(key, id, n);
        await MakeApi().CreateShareAsync(id, meta, wrapped);
        var s = (State ?? throw new StoriiException("Not set up")).Clone();
        s.Shares ??= [];
        s.Shares[id] = new ShareState
        {
            Id = id, Owner = s.Username, Meta = meta, WrappedKey = wrapped, Items = [],
            Members = [new ShareMember { Username = s.Username, PublicKey = s.PublicKey ?? "", Owner = true }],
        };
        Save(s);
        DecryptAll();
        Changed?.Invoke();
        return shareInfo.GetValueOrDefault(id) ?? throw new StoriiException("No such share");
    }

    public async Task RenameShareAsync(string id, string name)
    {
        if (!shareKeys.TryGetValue(id, out var key)) throw new StoriiException("No such share");
        var meta = ShareCrypto.SealMeta(key, id, name.Trim());
        await MakeApi().RenameShareAsync(id, meta);
        if (State is null) return;
        var s = State.Clone();
        if (s.Shares?.GetValueOrDefault(id) is { } sh) sh.Meta = meta;
        Save(s);
        DecryptAll();
        Changed?.Invoke();
    }

    /// <summary>Someone's public key and its fingerprint, to compare with them before adding them.</summary>
    public async Task<(string Username, string PublicKey, string Fingerprint)> MemberKeyAsync(string username)
    {
        var k = await MakeApi().UserKeyAsync(username.Trim());
        byte[] pub;
        try { pub = Convert.FromBase64String(k.public_key); } catch (FormatException) { pub = []; }
        if (pub.Length != 32) throw new StoriiException("The server sent a malformed key.");
        return (k.username, k.public_key, ShareCrypto.Fingerprint(pub));
    }

    public async Task AddMemberAsync(string id, string username, string publicKey)
    {
        if (!shareKeys.TryGetValue(id, out var key)) throw new StoriiException("No such share");
        byte[] pub;
        try { pub = Convert.FromBase64String(publicKey); } catch (FormatException) { throw new StoriiException("Malformed key"); }
        await MakeApi().AddShareMemberAsync(id, username, ShareCrypto.WrapShareKey(pub, id, key));
        await SyncAsync();
    }

    /// <summary>Takes someone out of a share. When the owner removes someone, the share gets a new key, so they can't read
    /// what's added later. They keep whatever they copied before.</summary>
    public async Task RemoveMemberAsync(string id, string username)
    {
        var me = State?.Username ?? "";
        if (shareInfo.GetValueOrDefault(id)?.Mine != true || string.Equals(username, me, StringComparison.OrdinalIgnoreCase))
        {
            await MakeApi().RemoveShareMemberAsync(id, username);
            await SyncAsync();
            return;
        }
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await SyncAsync();
                await Rekey(id, username);
                break;
            }
            catch (ApiException e) when (e.Status == 409 && attempt < 3) { } // the share changed meanwhile: sync and try again
            catch (ApiException e) when (e.Status == 404 && e.Message == "Server answered 404")
            {
                await MakeApi().RemoveShareMemberAsync(id, username); // a server from before re-keying
                break;
            }
        }
        await SyncAsync();
    }

    /// <summary>Re-encrypts a share, its items and its trash under a new key for everyone in it but drop.</summary>
    async Task Rekey(string id, string drop)
    {
        if (State?.Shares?.GetValueOrDefault(id) is not { } st || !shareKeys.TryGetValue(id, out var old)) throw new StoriiException("No such share");
        bool IsDropped(string u) => string.Equals(u, drop, StringComparison.OrdinalIgnoreCase);
        if (!(st.Members ?? []).Any(m => IsDropped(m.Username))) throw new StoriiException($"{drop} isn't in this share");
        var api = MakeApi();
        var trash = await api.ShareTrashAsync(id);
        var key = Crypto.RandomBytes(32);
        string Reseal(string itemId, string data) => ShareCrypto.EncryptRaw(key, id, itemId, ShareCrypto.OpenItem(old, id, itemId, data));
        var rk = new ShareRekey { Revision = st.Revision, Meta = ShareCrypto.SealMeta(key, id, shareInfo.GetValueOrDefault(id)?.Name ?? "") };
        foreach (var m in st.Members ?? [])
        {
            if (IsDropped(m.Username)) continue;
            byte[] pub;
            try { pub = Convert.FromBase64String(m.PublicKey); } catch (FormatException) { throw new StoriiException($"Malformed key for {m.Username}"); }
            rk.Keys[m.Username] = ShareCrypto.WrapShareKey(pub, id, key);
        }
        foreach (var (itemId, r) in (st.Items ?? []).OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            try { rk.Items.Add(new Write { Id = itemId, Data = Reseal(itemId, r.Data ?? throw new DecryptionException()) }); }
            catch (DecryptionException)
            {
                throw new StoriiException("An item in this share can't be read, so it can't get a new key. Delete it first.");
            }
        }
        foreach (var t in trash)
            try { rk.Trash.Add(new Write { Id = t.Id, Data = Reseal(t.Id, t.Data) }); } catch (DecryptionException) { } // unreadable trash is dropped
        await api.RekeyShareAsync(id, rk);
    }

    /// <summary>Deletes a share with its items (owner) or leaves it (members).</summary>
    public async Task DeleteShareAsync(string id)
    {
        await MakeApi().DeleteShareAsync(id);
        if (State is null) return;
        var s = State.Clone();
        s.Shares?.Remove(id);
        Save(s);
        DecryptAll();
        Changed?.Invoke();
    }

    /// <summary>Puts items into a share (shareId "" = the personal vault) under the same ids. Contexts a moved secret
    /// links go along when nothing staying behind uses them; otherwise the secret gets a copy. Writes the new place first,
    /// so a failure halfway leaves a copy rather than nothing.</summary>
    public async Task MoveAsync(IReadOnlyCollection<string> ids, string shareId)
    {
        var key = vaultKey ?? throw new StoriiException("Locked");
        if (shareId != "" && !shareKeys.ContainsKey(shareId)) throw new StoriiException("No such share");
        string Where(string id) => itemShare.GetValueOrDefault(id, "");
        var moving = new HashSet<string>();
        foreach (var id in ids)
        {
            if (Where(id) == shareId) continue;
            if (!items.ContainsKey(id)) throw new StoriiException($"No such item {id}");
            moving.Add(id);
        }
        var outp = moving.ToDictionary(id => id, id => items[id].Clone());
        foreach (var id in moving.ToList())
        {
            var it = outp[id];
            if (!it.IsSecret) continue;
            for (var i = 0; i < it.Contexts.Count; i++)
            {
                var c = it.Contexts[i];
                if (moving.Contains(c) || Where(c) == shareId || !items.TryGetValue(c, out var ctx)) continue;
                var usedElsewhere = items.Any(p => !moving.Contains(p.Key) && p.Value.Contexts.Contains(c));
                if (!usedElsewhere)
                {
                    moving.Add(c);
                    outp[c] = ctx.Clone();
                }
                else
                {
                    var copy = NewId();
                    var x = ctx.Clone();
                    x.CreatedAt = null;
                    outp[copy] = x;
                    it.Contexts[i] = copy;
                }
            }
        }
        if (outp.Count == 0) return;
        var now = Item.Now();
        var from = moving.ToDictionary(id => id, Where);
        var puts = outp.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p =>
        {
            p.Value.CreatedAt ??= now;
            return new Write { Id = p.Key, Data = Encrypt(key, shareId, p.Key, p.Value) };
        }).ToList();
        try
        {
            await Send(puts, _ => shareId);
            await Send(from.Keys.Order(StringComparer.Ordinal).Select(id => new Write { Id = id, Delete = true }).ToList(), id => from.GetValueOrDefault(id, ""));
            // A moved item isn't deleted: keep it out of the trash it left, where restoring it would duplicate it.
            foreach (var g in from.GroupBy(p => p.Value))
                try
                {
                    if (g.Key == "") await MakeApi().EmptyTrashAsync(g.Select(p => p.Key));
                    else await MakeApi().EmptyShareTrashAsync(g.Key, g.Select(p => p.Key));
                }
                catch (StoriiException) { }
        }
        finally
        {
            DecryptAll();
            Changed?.Invoke();
        }
    }

    // Reading

    List<Entry> Sorted(Func<Item, bool> f) => items.Where(p => f(p.Value)).Select(p => new Entry(p.Key, p.Value))
        .OrderBy(e => e.Item.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(e => e.Id, StringComparer.Ordinal).ToList();

    public List<Entry> Secrets() => Sorted(i => i.IsSecret);
    public List<Entry> Contexts() => Sorted(i => i.IsContext);
    public Item? Get(string id) => items.GetValueOrDefault(id);

    /// <summary>Secrets whose contexts match a web host.</summary>
    public List<Entry> ForHost(string host)
    {
        var ctxIds = items.Where(p => p.Value.MatchesHost(host)).Select(p => p.Key).ToHashSet();
        return Secrets().Where(e => e.Item.Contexts.Any(ctxIds.Contains)).ToList();
    }

    /// <summary>Links a secret to a website host, reusing a context that already covers it (google.com for
    /// accounts.google.com) or creating one.</summary>
    public async Task RememberAsync(string secretId, string host)
    {
        var h = Match.Host(host);
        if (h == "" || Get(secretId) is not { } found) return;
        var secret = found.Clone();
        var changes = new List<Change>();
        var ctxId = Contexts().FirstOrDefault(e => e.Item.MatchesHost(h))?.Id;
        if (ctxId is null)
        {
            ctxId = NewId();
            changes.Add(new Change.Put(ctxId, Item.Context(h, "website", ["https://" + h])));
        }
        if (!secret.Contexts.Contains(ctxId))
        {
            secret.Contexts.Add(ctxId);
            changes.Add(new Change.Put(secretId, secret));
        }
        if (changes.Count > 0) await WriteAsync(changes);
    }

    /// <summary>The 2FA code that belongs with a login: a TOTP secret linked to one of the same contexts.</summary>
    public string? Related2Fa(string id) => QuickSearch.Related2Fa(items, id);

    public List<SearchResult> Search(string query, IReadOnlyList<string>? recent = null) => QuickSearch.Search(items, query, recent);
}
