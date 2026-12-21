using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Storii.Core;

public sealed class ApiException(int status, string message) : StoriiException(message)
{
    public int Status { get; } = status;
    public bool Unauthorized => Status == 401;
}

public sealed record Account
{
    [JsonPropertyName("username")] public string Username { get; init; } = "";
    [JsonPropertyName("kdf")] public Kdf Kdf { get; init; } = new();
    [JsonPropertyName("wrapped_key")] public string WrappedKey { get; init; } = "";
    [JsonPropertyName("revision")] public long Revision { get; init; }
    [JsonPropertyName("public_key")] public string PublicKey { get; init; } = "";
    [JsonPropertyName("sealed_private_key")] public string SealedPrivateKey { get; init; } = "";
}

public sealed record ShareMember
{
    [JsonPropertyName("username")] public string Username { get; init; } = "";
    [JsonPropertyName("public_key")] public string PublicKey { get; init; } = "";
    [JsonPropertyName("owner")] public bool Owner { get; init; }
}

/// <summary>A share as the server lists it; meta and the wrapped key are encrypted.</summary>
public sealed record RemoteShare
{
    [JsonPropertyName("id")] public string Id { get; init; } = "";
    [JsonPropertyName("owner")] public string Owner { get; init; } = "";
    [JsonPropertyName("meta")] public string Meta { get; init; } = "";
    [JsonPropertyName("wrapped_key")] public string WrappedKey { get; init; } = "";
    [JsonPropertyName("members")] public List<ShareMember>? Members { get; init; }
    [JsonPropertyName("revision")] public long Revision { get; init; }
    /// <summary>The key generation; it goes up when the owner gives the share a new key.</summary>
    [JsonPropertyName("epoch")] public int Epoch { get; init; }
}

public sealed record RemoteItem
{
    [JsonPropertyName("id")] public string Id { get; init; } = "";
    [JsonPropertyName("data")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Data { get; init; }
    [JsonPropertyName("deleted")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Deleted { get; init; }
    [JsonPropertyName("revision")] public long Revision { get; init; }
}

public sealed record Write
{
    [JsonPropertyName("id")] public string Id { get; init; } = "";
    [JsonPropertyName("data")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Data { get; init; }
    [JsonPropertyName("delete")] [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Delete { get; init; }
}

public sealed record TrashItem
{
    [JsonPropertyName("id")] public string Id { get; init; } = "";
    [JsonPropertyName("data")] public string Data { get; init; } = "";
    [JsonPropertyName("deleted_at")] public string DeletedAt { get; init; } = "";
}

public sealed record SessionResponse
{
    [JsonPropertyName("token")] public string Token { get; init; } = "";
    [JsonPropertyName("account")] public Account Account { get; init; } = new();
}

public sealed record SyncResponse
{
    [JsonPropertyName("revision")] public long Revision { get; init; }
    [JsonPropertyName("items")] public List<RemoteItem>? Items { get; init; }
}

/// <summary>The body of POST /api/v2/shares/{id}/rekey.</summary>
public sealed record ShareRekey
{
    [JsonPropertyName("revision")] public long Revision { get; init; }
    [JsonPropertyName("meta")] public string Meta { get; init; } = "";
    [JsonPropertyName("keys")] public Dictionary<string, string> Keys { get; init; } = [];
    [JsonPropertyName("items")] public List<Write> Items { get; init; } = [];
    [JsonPropertyName("trash")] public List<Write> Trash { get; init; } = [];
}

/// <summary>The storii v2 HTTP API (api/openapi.yaml).</summary>
public sealed class Api(string baseUrl, string token = "")
{
    /// <summary>One client for the whole process.</summary>
    public static readonly HttpClient Http = new(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
    {
        Timeout = TimeSpan.FromSeconds(60),
    };

    public string BaseUrl { get; } = baseUrl.Trim().TrimEnd('/');
    public string Token { get; set; } = token;

    /// <summary>Adds https:// when the user typed only a host.</summary>
    public static string Normalize(string server)
    {
        var s = server.Trim();
        return s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? s : "https://" + s;
    }

    sealed record Empty;

    async Task<T> Call<T>(HttpMethod method, string path, object? body = null, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(method, BaseUrl + path);
        if (Token != "") req.Headers.Authorization = new("Bearer", Token);
        if (body is not null) req.Content = JsonContent.Create(body, body.GetType());
        HttpResponseMessage resp;
        try { resp = await Http.SendAsync(req, ct); }
        catch (HttpRequestException e) { throw new StoriiException("Can't reach the server: " + e.Message); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new StoriiException("The server didn't answer in time."); }
        using (resp)
        {
            var status = (int)resp.StatusCode;
            if (status is < 200 or >= 300)
            {
                var msg = $"Server answered {status}";
                try
                {
                    var e = await resp.Content.ReadFromJsonAsync<JsonElement>(ct);
                    if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("error", out var m) && m.ValueKind == JsonValueKind.String) msg = m.GetString()!;
                }
                catch (Exception) { /* not JSON */ }
                throw new ApiException(status, msg);
            }
            if (typeof(T) == typeof(Empty) || resp.StatusCode == HttpStatusCode.NoContent) return default!;
            return await resp.Content.ReadFromJsonAsync<T>(ct) ?? throw new StoriiException("The server sent an empty answer.");
        }
    }

    static string Esc(string s) => Uri.EscapeDataString(s);
    static string SharePath(string id) => "/api/v2/shares/" + Esc(id);

    sealed record Ping(string? api);

    public async Task PingAsync(CancellationToken ct = default)
    {
        if ((await Call<Ping>(HttpMethod.Get, "/api/v2/ping", ct: ct)).api != "v2") throw new ApiException(0, "That is not a storii v2 server.");
    }

    sealed record KdfResp(Kdf kdf);

    public async Task<Kdf> PreloginAsync(string username) =>
        (await Call<KdfResp>(HttpMethod.Post, "/api/v2/prelogin", new { username })).kdf;

    public Task<SessionResponse> LoginAsync(string username, string authKey, string device) =>
        Call<SessionResponse>(HttpMethod.Post, "/api/v2/login", new { username, auth_key = authKey, device_name = device });

    public Task<SessionResponse> RegisterAsync(string username, Kdf kdf, string authKey, string wrappedKey, string device) =>
        Call<SessionResponse>(HttpMethod.Post, "/api/v2/register", new { username, kdf, auth_key = authKey, wrapped_key = wrappedKey, device_name = device });

    /// <summary>A new master password: the same vault key, wrapped with the new keys. Signs out every other session.</summary>
    public Task<Account> ChangePasswordAsync(string currentAuthKey, Kdf kdf, string authKey, string wrappedKey) =>
        Call<Account>(HttpMethod.Put, "/api/v2/account/password", new { current_auth_key = currentAuthKey, kdf, auth_key = authKey, wrapped_key = wrappedKey });

    public Task LogoutAsync() => Call<Empty>(HttpMethod.Post, "/api/v2/logout");
    public Task<Account> AccountAsync() => Call<Account>(HttpMethod.Get, "/api/v2/account");
    public Task<SyncResponse> SyncAsync(long since) => Call<SyncResponse>(HttpMethod.Get, $"/api/v2/sync?since={since}");

    sealed record TrashResp(List<TrashItem>? items, int days);

    /// <summary>Deleted items the server still keeps, newest first, and for how many days.</summary>
    public async Task<(List<TrashItem> Items, int Days)> TrashAsync()
    {
        var r = await Call<TrashResp>(HttpMethod.Get, "/api/v2/trash");
        return (r.items ?? [], r.days);
    }

    /// <summary>Forgets deleted items for good: ids, or all of them when it's empty.</summary>
    public Task EmptyTrashAsync(IEnumerable<string> ids) => Call<Empty>(HttpMethod.Delete, "/api/v2/trash", new { ids = ids.ToList() });

    sealed record RevResp(long revision);

    public async Task<long> WriteAsync(List<Write> writes) => (await Call<RevResp>(HttpMethod.Post, "/api/v2/items", new { writes })).revision;

    // Sharing

    sealed record SharesResp(List<RemoteShare>? shares);

    public async Task<List<RemoteShare>> SharesAsync() => (await Call<SharesResp>(HttpMethod.Get, "/api/v2/shares")).shares ?? [];

    public Task<Account> SetShareKeysAsync(string publicKey, string sealedPrivateKey) =>
        Call<Account>(HttpMethod.Put, "/api/v2/account/keys", new { public_key = publicKey, sealed_private_key = sealedPrivateKey });

    public sealed record UserKey(string username, string public_key);

    public Task<UserKey> UserKeyAsync(string username) => Call<UserKey>(HttpMethod.Get, $"/api/v2/users/{Esc(username)}/key");

    public Task CreateShareAsync(string id, string meta, string wrappedKey) =>
        Call<Empty>(HttpMethod.Post, "/api/v2/shares", new { id, meta, wrapped_key = wrappedKey });

    public Task RenameShareAsync(string id, string meta) => Call<Empty>(HttpMethod.Put, SharePath(id), new { meta });
    public Task DeleteShareAsync(string id) => Call<Empty>(HttpMethod.Delete, SharePath(id));

    public Task AddShareMemberAsync(string id, string username, string wrappedKey) =>
        Call<Empty>(HttpMethod.Put, SharePath(id) + "/members/" + Esc(username), new { wrapped_key = wrappedKey });

    public Task RemoveShareMemberAsync(string id, string username) => Call<Empty>(HttpMethod.Delete, SharePath(id) + "/members/" + Esc(username));

    public Task<SyncResponse> ShareSyncAsync(string id, long since) => Call<SyncResponse>(HttpMethod.Get, SharePath(id) + $"/sync?since={since}");

    /// <summary>Writes items encrypted with the key of generation epoch; the server refuses (409) when the share has a newer key.</summary>
    public async Task<long> ShareWriteAsync(string id, int epoch, List<Write> writes) =>
        (await Call<RevResp>(HttpMethod.Post, SharePath(id) + "/items", new { writes, epoch })).revision;

    sealed record ShareTrashResp(List<TrashItem>? items);

    public async Task<List<TrashItem>> ShareTrashAsync(string id) => (await Call<ShareTrashResp>(HttpMethod.Get, SharePath(id) + "/trash")).items ?? [];

    public Task EmptyShareTrashAsync(string id, IEnumerable<string> ids) =>
        Call<Empty>(HttpMethod.Delete, SharePath(id) + "/trash", new { ids = ids.ToList() });

    public Task RekeyShareAsync(string id, ShareRekey rk) => Call<Empty>(HttpMethod.Post, SharePath(id) + "/rekey", rk);
}
