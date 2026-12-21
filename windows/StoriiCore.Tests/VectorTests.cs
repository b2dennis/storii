using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Storii.Core;
using Xunit;

namespace Storii.Core.Tests;

static class TestData
{
    public static string Dir([System.Runtime.CompilerServices.CallerFilePath] string path = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, "..", "..", "testdata"));

    public static JsonNode Load(string name) => JsonNode.Parse(File.ReadAllBytes(Path.Combine(Dir(), name)))!;
    public static byte[] B64(JsonNode? n) => Convert.FromBase64String((string)n!);
    public static Item ItemOf(JsonNode? n) => Item.Parse(n!.ToJsonString());
    public static Dictionary<string, string> Strings(JsonNode? n) => n!.AsObject().ToDictionary(p => p.Key, p => p.Value!.ToString());
}

/// <summary>testdata/vectors.json, shared with the Go, JS, Kotlin and Swift tests.</summary>
public class Vectors
{
    static readonly JsonNode V = TestData.Load("vectors.json");
    static IEnumerable<JsonNode> List(string k) => V[k]!.AsArray().Select(n => n!);

    [Fact]
    public void KeyDerivation()
    {
        foreach (var v in List("kdf"))
        {
            var keys = Crypto.DeriveKeys((string)v["password"]!, v["kdf"].Deserialize<Kdf>()!);
            Assert.Equal((string)v["auth_key"]!, keys.AuthKey);
            Assert.Equal(TestData.B64(v["wrap_key"]), keys.Wrap);
        }
    }

    [Fact]
    public void VaultKey()
    {
        var v = V["vault_key"]!;
        var wrapped = Crypto.WrapVaultKey(TestData.B64(v["wrap_key"]), TestData.B64(v["vault_key"]), TestData.B64(v["nonce"]));
        Assert.Equal((string)v["wrapped"]!, wrapped);
        Assert.Equal(TestData.B64(v["vault_key"]), Crypto.UnwrapVaultKey(TestData.B64(v["wrap_key"]), wrapped));
        Assert.Throws<DecryptionException>(() => Crypto.UnwrapVaultKey(TestData.B64(v["vault_key"]), wrapped));
    }

    [Fact]
    public void Items()
    {
        foreach (var v in List("items"))
        {
            var key = TestData.B64(v["vault_key"]);
            string id = (string)v["id"]!, data = (string)v["data"]!;
            var plaintext = Encoding.UTF8.GetBytes((string)v["plaintext"]!);
            Assert.Equal(data, Crypto.EncryptRaw(key, id, plaintext, TestData.B64(v["nonce"])));
            var item = Crypto.DecryptItem(key, id, data);
            Assert.Equal(Item.Parse(plaintext), item);
            Assert.Equal(item, Item.Parse(item.ToJson()));
            Assert.Throws<DecryptionException>(() => Crypto.DecryptItem(key, id + "x", data));
        }
    }

    [Fact]
    public void Totps()
    {
        foreach (var v in List("totp"))
        {
            var t = new Totp(TestData.Strings(v["fields"]));
            Assert.Equal((string)v["code"]!, t.Code(DateTimeOffset.FromUnixTimeSeconds((long)(double)v["time"]!)));
        }
    }

    [Fact]
    public void Otpauth()
    {
        foreach (var v in List("otpauth"))
        {
            var uri = (string)v["uri"]!;
            if (v["fields"] is { } f)
            {
                var t = Totp.FromUri(uri);
                Assert.Equal(new Totp(TestData.Strings(f)).Fields, t.Fields);
                Assert.Equal(t, Totp.FromUri(t.Uri));
            }
            else Assert.ThrowsAny<Exception>(() => Totp.FromUri(uri));
        }
    }

    [Fact]
    public void Matching()
    {
        foreach (var v in List("match"))
            Assert.True(Match.MatchesHost((string)v["context_url"]!, (string)v["host"]!) == (bool)v["match"]!, v.ToJsonString());
    }
}

public class Units
{
    [Fact]
    public void Base32RoundTrip()
    {
        for (var n = 1; n <= 40; n++)
        {
            var d = Crypto.RandomBytes(n);
            Assert.Equal(d, Base32.Decode(Base32.Encode(d)));
        }
        Assert.Equal(Base32.Decode("JBSWY3DPEHPK3PXP"), Base32.Decode("jbsw y3dp-ehpk3pxp===="));
        Assert.ThrowsAny<StoriiException>(() => Base32.Decode("1"));
    }

    [Fact]
    public void Generator()
    {
        for (var i = 0; i < 50; i++)
        {
            var p = Crypto.GeneratePassword(8, true);
            Assert.Equal(8, p.Length);
            Assert.True(p.Any(char.IsAsciiDigit) && p.Any(char.IsAsciiLetterUpper) && p.Any(char.IsAsciiLetterLower), p);
            Assert.True(p.Any("!@#$%^&*.()".Contains), p);
        }
        Assert.DoesNotContain(Crypto.GeneratePassword(30, false), c => !char.IsAsciiLetterOrDigit(c));
    }

    [Fact]
    public void EmptyValuesAreLeftOut() =>
        Assert.Equal("""{"context_type":"website","kind":"context","name":"GitHub"}""", Item.Context("GitHub").ToJsonString());

    [Fact]
    public void Validation()
    {
        Assert.ThrowsAny<StoriiException>(() => Item.Secret(Item.Totp, "x", new() { ["secret"] = "!!" }).Validate());
        Assert.ThrowsAny<StoriiException>(() => Item.Secret("bogus", "x").Validate());
        Assert.ThrowsAny<StoriiException>(() => Item.Secret(Item.Password, " ").Validate());
        Item.Secret(Item.Password, "ok", new() { ["password"] = "x" }).Validate();
    }

    [Fact]
    public void UnknownFieldsAndOrderSurviveARoundTrip()
    {
        var it = Item.Parse("""{"name":"N","kind":"secret","type":"password","fields":{"b":"2","a":"1"},"custom":[{"name":"PIN","value":"1","hidden":true}],"history":[{"field":"password","value":"o","changed_at":"2026-01-01T00:00:00Z"}]}""");
        Assert.Equal("""{"custom":[{"hidden":true,"name":"PIN","value":"1"}],"fields":{"a":"1","b":"2"},"history":[{"changed_at":"2026-01-01T00:00:00Z","field":"password","value":"o"}],"kind":"secret","name":"N","type":"password"}""", it.ToJsonString());
    }

    [Fact]
    public void WeakMasterPassword()
    {
        Assert.True(Crypto.IsWeakPassword("Passw0rd2024"));
        Assert.True(Crypto.IsWeakPassword("alllowercaseletters"));
        Assert.False(Crypto.IsWeakPassword("Correct horse 42"));
    }
}

/// <summary>testdata/sharing.json.</summary>
public class ShareVectors
{
    static readonly JsonNode V = TestData.Load("sharing.json");
    static byte[] B(string k) => TestData.B64(V[k]);
    static string S(string k) => (string)V[k]!;
    static byte[] Nonce(byte b) => Enumerable.Repeat(b, 12).ToArray();

    [Fact]
    public void Keys()
    {
        var priv = B("private_key");
        Assert.Equal(B("public_key"), ShareCrypto.PublicKey(priv));
        Assert.Equal(S("fingerprint"), ShareCrypto.Fingerprint(B("public_key")));
        var sealedKey = ShareCrypto.SealPrivateKey(B("vault_key"), priv, Nonce(1));
        Assert.Equal(S("sealed_private_key"), sealedKey);
        Assert.Equal(priv, ShareCrypto.OpenPrivateKey(B("vault_key"), sealedKey));
        Assert.Throws<DecryptionException>(() => ShareCrypto.OpenPrivateKey(B("share_key"), sealedKey));
    }

    [Fact]
    public void ShareKeyAndItems()
    {
        string sid = S("share_id"), id = S("item_id");
        byte[] key = B("share_key"), priv = B("private_key");
        var wrapped = ShareCrypto.WrapShareKey(B("public_key"), sid, key, B("ephemeral_private_key"), Nonce(2));
        Assert.Equal(S("wrapped_key"), wrapped);
        Assert.Equal(key, ShareCrypto.UnwrapShareKey(priv, sid, wrapped));
        Assert.Throws<DecryptionException>(() => ShareCrypto.UnwrapShareKey(priv, sid + "x", wrapped));
        Assert.Throws<DecryptionException>(() => ShareCrypto.UnwrapShareKey(key, sid, wrapped));

        Assert.Equal(S("meta_data"), ShareCrypto.SealMeta(key, sid, "Family", Nonce(3)));
        Assert.Equal("Family", ShareCrypto.OpenMeta(key, sid, S("meta_data")));

        var want = TestData.ItemOf(V["item"]);
        Assert.Equal(want, ShareCrypto.DecryptItem(key, sid, id, S("item_data")));
        Assert.Throws<DecryptionException>(() => Crypto.DecryptItem(key, id, S("item_data")));
        Assert.Equal(want, ShareCrypto.DecryptItem(key, sid, id, ShareCrypto.EncryptItem(key, sid, id, want)));
    }

    [Fact]
    public void RoundTripWithFreshKeys()
    {
        var (priv, pub) = ShareCrypto.NewKeyPair();
        var key = Crypto.RandomBytes(32);
        var w = ShareCrypto.WrapShareKey(pub, "s", key);
        Assert.Equal(key, ShareCrypto.UnwrapShareKey(priv, "s", w));
        Assert.Throws<DecryptionException>(() => ShareCrypto.UnwrapShareKey(priv, "s", Convert.ToBase64String(new byte[32]) + "." + w.Split('.')[1]));
    }

    [Fact]
    public void KdfSentInFull()
    {
        var o = JsonSerializer.SerializeToNode(new Kdf { Salt = "c2FsdA==" })!;
        Assert.Equal("argon2id", (string)o["alg"]!);
        Assert.Equal(3, (int)o["iterations"]!);
        Assert.Equal(65536, (int)o["memory_kib"]!);
        Assert.Equal(2, (int)o["parallelism"]!);
    }
}

public class SharedCases
{
    [Fact]
    public void Backups()
    {
        var v = TestData.Load("backup.json");
        var password = (string)v["password"]!;
        var want = v["items"]!.AsObject().ToDictionary(p => p.Key, p => TestData.ItemOf(p.Value));
        var file = Encoding.UTF8.GetBytes(v["file"]!.ToJsonString());
        Assert.True(Backup.IsBackup(file));
        Assert.False(Backup.IsBackup("""{"items":[]}"""u8.ToArray()));
        Assert.False(Backup.IsBackup("url,username"u8.ToArray()));
        var items = Backup.Open(password, file);
        Assert.Equal(want, items.ToDictionary(p => p.Key, p => Item.Parse(p.Value)));
        Assert.Throws<Backup.WrongPasswordException>(() => Backup.Open("wrong", file));

        var again = Backup.Seal("other pw", items, new Kdf { Salt = Convert.ToBase64String(Crypto.RandomBytes(16)), Iterations = 1, MemoryKib = 16384, Parallelism = 1 });
        Assert.Equal(want, Backup.Open("other pw", again).ToDictionary(p => p.Key, p => Item.Parse(p.Value)));
        var ids = items.Keys.Order(StringComparer.Ordinal).ToList();
        var extra = new Dictionary<string, byte[]>(items) { ["nope"] = "{}"u8.ToArray() };
        var plan = Backup.MakePlan(extra, new HashSet<string> { ids[0] });
        Assert.Equal(ids.Skip(1).ToHashSet(), plan.Add.Select(e => e.Id).ToHashSet());
        Assert.Equal(2, plan.Skipped);
    }

    [Fact]
    public void Health()
    {
        var c = TestData.Load("health.json");
        foreach (var w in c["weak"]!.AsArray())
            Assert.True(PasswordHealth.IsWeak((string)w!["password"]!) == (bool)w["weak"]!, (string)w["password"]!);
        foreach (var w in c["master"]!.AsArray())
            Assert.True(Crypto.IsWeakPassword((string)w!["password"]!) == (bool)w["weak"]!, (string)w["password"]!);
        var list = File.ReadAllText(Path.Combine(TestData.Dir(), "common-passwords.txt")).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(list, PasswordHealth.CommonList.Order(StringComparer.Ordinal));
        var items = c["items"]!.AsObject().ToDictionary(p => p.Key, p => TestData.ItemOf(p.Value));
        var r = PasswordHealth.Check(items);
        Assert.Equal(c["health"]!["weak"]!.AsArray().Select(n => (string)n!), r.Weak);
        Assert.Equal(c["health"]!["reused"]!.AsArray().Select(a => a!.AsArray().Select(n => (string)n!).ToList()).ToList(), r.Reused);
        var p = c["pwned"]!;
        var h = PasswordHealth.PwnedHash((string)p["password"]!);
        Assert.Equal(((string)p["prefix"]!, (string)p["suffix"]!), h);
        var body = (string)p["body"]!;
        Assert.Equal((int)p["count"]!, PasswordHealth.PwnedCount(body, (string)p["suffix"]!));
        Assert.Equal(0, PasswordHealth.PwnedCount(body, (string)p["missing_suffix"]!));
        Assert.Equal(0, PasswordHealth.PwnedCount(body, (string)p["padding_suffix"]!));
    }

    [Fact]
    public void History()
    {
        var c = TestData.Load("history.json");
        var now = (string)c["now"]!;
        foreach (var t in c["cases"]!.AsArray())
        {
            var got = PasswordHistory.Apply(TestData.ItemOf(t!["prev"]), TestData.ItemOf(t["next"]), now).History;
            var want = t["want"]?.AsArray().Select(h => new HistoryEntry((string)h!["field"]!, (string)h["value"]!, (string)h["changed_at"]!)).ToList() ?? [];
            Assert.True(want.SequenceEqual(got), (string)t["name"]!);
        }
    }

    [Fact]
    public void Cards()
    {
        var c = TestData.Load("cards.json");
        foreach (var n in c["numbers"]!.AsArray())
        {
            var num = (string)n!["number"]!;
            Assert.Equal((string)n["brand"]!, Card.Brand(num));
            Assert.Equal((bool)n["valid"]!, Card.Valid(num));
            Assert.Equal((string)n["masked"]!, Card.Masked(num));
        }
        foreach (var e in c["expiry"]!.AsArray())
            Assert.Equal((string)e!["normalized"]!, Card.NormalizeExpiry((string)e["input"]!));
    }
}
