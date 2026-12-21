using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Storii.Core;

/// <summary>Sharing crypto (docs/CRYPTO.md#sharing), pinned by testdata/sharing.json.</summary>
public static class ShareCrypto
{
    public static byte[] PublicKey(byte[] priv)
    {
        if (priv.Length != 32) throw new DecryptionException();
        var pub = new byte[32];
        X25519.ScalarMultBase(priv, 0, pub, 0);
        return pub;
    }

    /// <summary>A new X25519 key pair.</summary>
    public static (byte[] Priv, byte[] Pub) NewKeyPair()
    {
        var priv = Crypto.RandomBytes(32);
        return (priv, PublicKey(priv));
    }

    public static string SealPrivateKey(byte[] vaultKey, byte[] priv, byte[]? nonce = null) =>
        Crypto.Seal(vaultKey, priv, "storii:share-private-key", nonce);

    public static byte[] OpenPrivateKey(byte[] vaultKey, string sealedKey)
    {
        var k = Crypto.Open(vaultKey, sealedKey, "storii:share-private-key");
        if (k.Length != 32) throw new DecryptionException();
        return k;
    }

    /// <summary>The first 16 bytes of SHA-256(public key), as 8 groups of 4 hex digits.</summary>
    public static string Fingerprint(byte[] pub)
    {
        var hex = Convert.ToHexString(SHA256.HashData(pub), 0, 16).ToLowerInvariant();
        return string.Join(' ', Enumerable.Range(0, 8).Select(i => hex.Substring(i * 4, 4)));
    }

    static byte[] Agree(byte[] priv, byte[] pub)
    {
        if (pub.Length != 32 || priv.Length != 32) throw new DecryptionException();
        var shared = new byte[32];
        // false for a low-order point (an all-zero result).
        if (!X25519.CalculateAgreement(priv, 0, pub, 0, shared, 0)) throw new DecryptionException();
        return shared;
    }

    static byte[] WrapKey(byte[] shared, byte[] ephPub, byte[] recipientPub) => Crypto.Hkdf([.. shared, .. ephPub, .. recipientPub], "storii share key");

    /// <summary>The share key for one member: "base64(ephemeral public key).envelope".</summary>
    public static string WrapShareKey(byte[] recipientPub, string shareId, byte[] shareKey, byte[]? eph = null, byte[]? nonce = null)
    {
        var e = eph ?? Crypto.RandomBytes(32);
        var ephPub = PublicKey(e);
        var key = WrapKey(Agree(e, recipientPub), ephPub, recipientPub);
        return Convert.ToBase64String(ephPub) + "." + Crypto.Seal(key, shareKey, "storii:share-key:" + shareId, nonce);
    }

    public static byte[] UnwrapShareKey(byte[] priv, string shareId, string wrapped)
    {
        var dot = wrapped.IndexOf('.');
        if (dot < 0) throw new DecryptionException();
        byte[] ephPub;
        try { ephPub = Convert.FromBase64String(wrapped[..dot]); }
        catch (FormatException) { throw new DecryptionException(); }
        var key = WrapKey(Agree(priv, ephPub), ephPub, PublicKey(priv));
        var k = Crypto.Open(key, wrapped[(dot + 1)..], "storii:share-key:" + shareId);
        if (k.Length != 32) throw new DecryptionException();
        return k;
    }

    public static string SealMeta(byte[] shareKey, string shareId, string name, byte[]? nonce = null) =>
        Crypto.Seal(shareKey, Encoding.UTF8.GetBytes(new JsonObject { ["name"] = name }.ToJsonString()), "storii:share:" + shareId, nonce);

    /// <summary>The share's name.</summary>
    public static string OpenMeta(byte[] shareKey, string shareId, string data)
    {
        var raw = Crypto.Open(shareKey, data, "storii:share:" + shareId);
        try
        {
            return JsonNode.Parse(raw)?["name"]?.GetValue<string>() ?? "";
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { throw new DecryptionException(); }
    }

    static string ItemAad(string shareId, string id) => $"storii:share:{shareId}:item:{id}";

    public static string EncryptItem(byte[] shareKey, string shareId, string id, Item item, byte[]? nonce = null) =>
        Crypto.Seal(shareKey, item.ToJson(), ItemAad(shareId, id), nonce);

    public static string EncryptRaw(byte[] shareKey, string shareId, string id, byte[] plaintext, byte[]? nonce = null) =>
        Crypto.Seal(shareKey, plaintext, ItemAad(shareId, id), nonce);

    public static byte[] OpenItem(byte[] shareKey, string shareId, string id, string data) => Crypto.Open(shareKey, data, ItemAad(shareId, id));

    public static Item DecryptItem(byte[] shareKey, string shareId, string id, string data) => Item.Parse(OpenItem(shareKey, shareId, id, data));
}
