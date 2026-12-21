using Storii.Core;
using Xunit;

namespace Storii.Core.Tests;

/// <summary>Round trip against a real server (never production): STORII_E2E_SERVER=http://localhost:9999 dotnet test.
/// Skipped without it. The same story as the Swift LiveServerTests.</summary>
/// <summary>A test that needs STORII_E2E_SERVER; reported as skipped without it.</summary>
public sealed class LiveFactAttribute : FactAttribute
{
    public LiveFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("STORII_E2E_SERVER"))) Skip = "Set STORII_E2E_SERVER to a dev server.";
    }
}

public class LiveServer
{
    static readonly string? Server = Environment.GetEnvironmentVariable("STORII_E2E_SERVER");
    const string Pw = "Win-Test-Pass-1";

    static string TempFile() => Path.Combine(Path.GetTempPath(), "storii-" + Guid.NewGuid().ToString("N"), "state.json");
    static string Tag() => Guid.NewGuid().ToString("N")[..8];

    static async Task<Vault> NewUser(string user, bool register = true, string pw = Pw)
    {
        var v = new Vault(TempFile());
        await v.LoginAsync(Server!, user, pw, register, "dotnet test");
        return v;
    }

    static Item Linked(Item it, params string[] ctx) { it.Contexts.AddRange(ctx); return it; }

    [LiveFact]
    public async Task RoundTrip()
    {
        var user = "win-" + Tag();
        var a = await NewUser(user);
        var ctx = await a.PutAsync(null, Item.Context("Example", "website", ["https://example.com"]));
        var loginId = await a.PutAsync(null, Linked(Item.Secret(Item.Password, "Example", new() { ["username"] = "me", ["password"] = "hunter2" }), ctx));
        var otpId = await a.PutAsync(null, Item.Secret(Item.Totp, "Example 2FA", new() { ["secret"] = "JBSWY3DPEHPK3PXP" }));
        await a.RememberAsync(otpId, "login.example.com");
        Assert.Equal(new[] { loginId, otpId }.Order(), a.ForHost("www.example.com").Select(e => e.Id).Order());

        var b = await NewUser(user, register: false);
        Assert.Equal(a.Items.OrderBy(p => p.Key), b.Items.OrderBy(p => p.Key));
        b.Lock();
        Assert.Empty(b.Items);
        var key = (byte[])(await b.UnlockAsync(Pw)).Clone();
        Assert.Equal("hunter2", b.Get(loginId)!.Field("password"));
        await Assert.ThrowsAsync<StoriiException>(() => b.UnlockAsync("wrong"));

        await b.DeleteAsync([ctx]);
        await a.SyncAsync();
        Assert.Null(a.Get(ctx));
        Assert.Empty(a.Get(loginId)!.Contexts);
        Assert.Empty(a.ForHost("example.com"));
        Assert.Empty(a.Get(otpId)!.Contexts);

        await a.DeleteAsync([otpId]);
        var (trash, days) = await a.TrashAsync();
        Assert.Equal(30, days);
        Assert.Equal([otpId, ctx], trash.Select(d => d.Id));
        Assert.Equal("Example 2FA", trash[0].Item.Name);
        await a.RestoreAsync([trash[0]]);
        await b.SyncAsync();
        Assert.Equal("JBSWY3DPEHPK3PXP", b.Get(otpId)!.Field("secret"));
        await a.EmptyTrashAsync();
        Assert.Empty((await a.TrashAsync()).Items);

        var backup = await a.BackupAsync("backup Horse 42");
        await a.DeleteAsync([otpId]);
        Assert.Empty((await b.PlanRestoreAsync("backup Horse 42", backup)).Add);
        await b.SyncAsync();
        var plan = await b.PlanRestoreAsync("backup Horse 42", backup);
        Assert.Equal([otpId], plan.Add.Select(e => e.Id));
        Assert.Equal(1, await b.RestoreBackupAsync(plan));
        await a.SyncAsync();
        Assert.Equal("JBSWY3DPEHPK3PXP", a.Get(otpId)!.Field("secret"));
        await Assert.ThrowsAsync<Backup.WrongPasswordException>(() => a.PlanRestoreAsync("nope", backup));

        var c = new Vault(b.File);
        Assert.True(c.IsSetUp && !c.IsUnlocked && c.Username == user && c.Server == Api.Normalize(Server));
        c.Unlock(key);
        Assert.Equal(b.Items.OrderBy(p => p.Key), c.Items.OrderBy(p => p.Key));
        await b.LogoutAsync();
        Assert.False(File.Exists(b.File));
    }

    [LiveFact]
    public async Task ChangePassword()
    {
        var user = "win-" + Tag();
        var a = await NewUser(user);
        var id = await a.PutAsync(null, Item.Secret(Item.Password, "Kept", new() { ["password"] = "same-1" }));
        var b = await NewUser(user, register: false);

        await Assert.ThrowsAsync<StoriiException>(() => a.ChangePasswordAsync("Wrong-Pass-123", "Win-New-Pass-2"));
        await a.ChangePasswordAsync(Pw, "Win-New-Pass-2");
        a.Lock();
        await Assert.ThrowsAsync<StoriiException>(() => a.UnlockAsync(Pw));
        await a.UnlockAsync("Win-New-Pass-2");
        Assert.Equal("same-1", a.Get(id)!.Field("password"));
        await a.SyncAsync();
        var e = await Assert.ThrowsAsync<ApiException>(() => b.SyncAsync());
        Assert.True(e.Unauthorized && b.IsExpired && new Vault(b.File).IsExpired);
        await Assert.ThrowsAnyAsync<StoriiException>(() => NewUser(user, register: false));
        var c = await NewUser(user, register: false, pw: "Win-New-Pass-2");
        Assert.Equal("same-1", c.Get(id)!.Field("password"));
    }

    [LiveFact]
    public async Task Sharing()
    {
        var tag = Tag();
        var alice = await NewUser("wa-" + tag);
        var bob = await NewUser("wb-" + tag);
        Assert.True(alice.Fingerprint != "" && alice.Fingerprint != bob.Fingerprint);

        var site = await alice.PutAsync(null, Item.Context("Netflix", "website", ["https://netflix.com"]));
        var shared = await alice.PutAsync(null, Item.Context("Shared site", "website", ["https://example.org"]));
        var loginId = await alice.PutAsync(null, Linked(Item.Secret(Item.Password, "Netflix", new() { ["username"] = "family", ["password"] = "popcorn" }), site, shared));
        var otherId = await alice.PutAsync(null, Linked(Item.Secret(Item.Password, "Other", new() { ["password"] = "x" }), shared));

        var family = await alice.CreateShareAsync("Family");
        Assert.True(family.Mine);
        Assert.Equal(["Family"], alice.Shares().Select(s => s.Name));
        var k = await alice.MemberKeyAsync("WB-" + tag);
        Assert.Equal("wb-" + tag, k.Username);
        Assert.Equal(bob.Fingerprint, k.Fingerprint);
        await alice.AddMemberAsync(family.Id, k.Username, k.PublicKey);
        await alice.MoveAsync([loginId], family.Id);
        Assert.Equal("Family", alice.ShareOf(loginId)?.Name);
        Assert.Equal(family.Id, alice.ShareOf(site)?.Id);
        Assert.Null(alice.ShareOf(shared));
        Assert.Null(alice.ShareOf(otherId));
        var moved = alice.Get(loginId)!;
        Assert.Equal(2, moved.Contexts.Count);
        Assert.Equal(site, moved.Contexts[0]);
        Assert.NotEqual(shared, moved.Contexts[1]);
        Assert.Equal([loginId], alice.ForHost("netflix.com").Select(e => e.Id));

        await bob.SyncAsync();
        Assert.Equal(["Family"], bob.Shares().Select(s => s.Name));
        Assert.False(bob.Shares()[0].Mine);
        Assert.Equal("popcorn", bob.Get(loginId)!.Field("password"));
        Assert.Equal([loginId], bob.ForHost("example.org").Select(e => e.Id));
        var edit = bob.Get(loginId)!.Clone();
        edit.Fields["password"] = "popcorn-2";
        await bob.PutAsync(loginId, edit);
        Assert.Equal(family.Id, bob.ShareOf(loginId)?.Id);
        var note = await bob.PutAsync(null, Item.Secret(Item.Note, "Wifi", new() { ["note"] = "pw" }), family.Id);
        await alice.SyncAsync();
        Assert.Equal("popcorn-2", alice.Get(loginId)!.Field("password"));
        Assert.Equal(family.Id, alice.ShareOf(note)?.Id);
        Assert.Single(alice.Get(loginId)!.History);

        Assert.Empty((await alice.PlanRestoreAsync("b", await alice.BackupAsync("b"))).Add);

        await alice.MoveAsync([loginId], "");
        Assert.Null(alice.ShareOf(loginId));
        Assert.Equal("popcorn-2", alice.Get(loginId)!.Field("password"));
        await bob.SyncAsync();
        Assert.Null(bob.Get(loginId));
        Assert.NotNull(bob.Get(note));

        await alice.RenameShareAsync(family.Id, "Household");
        await bob.SyncAsync();
        Assert.Equal(["Household"], bob.Shares().Select(s => s.Name));
        await bob.DeleteAsync([note]);
        await alice.SyncAsync();
        var deleted = (await alice.TrashAsync()).Items.First(d => d.Id == note);
        Assert.Equal(family.Id, deleted.Share);
        Assert.Equal("Household", deleted.ShareName);

        var oldKey = alice.State!.Shares![family.Id].WrappedKey;
        await alice.RemoveMemberAsync(family.Id, k.Username);
        Assert.Equal(1, alice.State!.Shares![family.Id].Epoch);
        Assert.NotEqual(oldKey, alice.State!.Shares![family.Id].WrappedKey);
        await bob.SyncAsync();
        Assert.Empty(bob.Shares());
        Assert.Null(bob.Get(note));
        var again1 = (await alice.TrashAsync()).Items.First(d => d.Id == note);
        await alice.RestoreAsync([again1]);
        Assert.Equal(family.Id, alice.ShareOf(note)?.Id);
        Assert.Equal("pw", alice.Get(note)!.Field("note"));
        await alice.DeleteShareAsync(family.Id);
        Assert.Empty(alice.Shares());
        Assert.Null(alice.Get(note));

        var again = new Vault(alice.File);
        await again.UnlockAsync(Pw);
        Assert.Equal(alice.Items.OrderBy(p => p.Key), again.Items.OrderBy(p => p.Key));
    }

    [LiveFact]
    public async Task ImportBitwarden()
    {
        var a = await NewUser("win-" + Tag());
        var file = File.ReadAllBytes(Path.Combine(TestData.Dir(), "import", "bitwarden.json"));
        var plan = a.PlanImport(Import.Read(file));
        Assert.True(plan.Count(Import.Action.Add) > 0);
        var n = await a.ImportAsync(plan);
        Assert.Equal(plan.Writes.Count, n);
        var b = await NewUser(a.Username, register: false);
        Assert.Equal(n, b.Items.Count);
        Assert.Empty(b.PlanImport(Import.Read(file)).Writes);
    }
}
