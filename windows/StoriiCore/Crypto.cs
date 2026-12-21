using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Storii.Core;

/// <summary>Wrong key or damaged data: the one error every failed decryption turns into.</summary>
public sealed class DecryptionException() : Exception("Decryption failed (wrong master password or corrupted data).");

/// <summary>An error with a message meant for people.</summary>
public class StoriiException(string message) : Exception(message);

/// <summary>Argon2id parameters, stored per account (docs/CRYPTO.md).</summary>
public sealed record Kdf
{
    [JsonPropertyName("alg")] public string Alg { get; init; } = "argon2id";
    [JsonPropertyName("salt")] public string Salt { get; init; } = "";
    [JsonPropertyName("iterations")] public int Iterations { get; init; } = 3;
    [JsonPropertyName("memory_kib")] public int MemoryKib { get; init; } = 65536;
    [JsonPropertyName("parallelism")] public int Parallelism { get; init; } = 2;

    public static Kdf New() => new() { Salt = Convert.ToBase64String(Crypto.RandomBytes(16)) };
}

/// <summary>storii v2 crypto (docs/CRYPTO.md), pinned by testdata/vectors.json.</summary>
public static class Crypto
{
    public sealed record Keys(byte[] Auth, byte[] Wrap)
    {
        public string AuthKey => Convert.ToBase64String(Auth);
    }

    public static byte[] RandomBytes(int n) => RandomNumberGenerator.GetBytes(n);

    /// <summary>Argon2id over the NFC-normalized password, split with HKDF-SHA256. Slow on purpose: call it off the UI thread.</summary>
    public static Keys DeriveKeys(string password, Kdf kdf)
    {
        byte[] salt;
        try { salt = Convert.FromBase64String(kdf.Salt); }
        catch (FormatException) { throw new StoriiException("Unsupported key derivation settings."); }
        if (kdf.Alg != "argon2id" || kdf.Iterations < 1 || kdf.Parallelism < 1 || kdf.MemoryKib < 8 * kdf.Parallelism)
            throw new StoriiException("Unsupported key derivation settings.");
        var pw = Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC));
        var p = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(kdf.Iterations)
            .WithMemoryAsKB(kdf.MemoryKib)
            .WithParallelism(kdf.Parallelism)
            .WithSalt(salt)
            .Build();
        var gen = new Argon2BytesGenerator();
        gen.Init(p);
        var master = new byte[32];
        try
        {
            gen.GenerateBytes(pw, master);
            return new Keys(Hkdf(master, "storii auth"), Hkdf(master, "storii wrap"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(pw);
        }
    }

    /// <summary>RFC 5869 with an empty salt and 32 bytes of output.</summary>
    public static byte[] Hkdf(byte[] ikm, string info) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, [], Encoding.UTF8.GetBytes(info));

    /// <summary>base64(0x01 || nonce(12) || ciphertext || tag(16))</summary>
    public static string Seal(byte[] key, byte[] plaintext, string aad, byte[]? nonce = null)
    {
        var n = nonce ?? RandomBytes(12);
        var outp = new byte[1 + 12 + plaintext.Length + 16];
        outp[0] = 1;
        n.CopyTo(outp, 1);
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(n, plaintext, outp.AsSpan(13, plaintext.Length), outp.AsSpan(13 + plaintext.Length, 16), Encoding.UTF8.GetBytes(aad));
        return Convert.ToBase64String(outp);
    }

    public static byte[] Open(byte[] key, string data, string aad)
    {
        byte[] raw;
        try { raw = Convert.FromBase64String(data); }
        catch (FormatException) { throw new DecryptionException(); }
        if (raw.Length < 29 || raw[0] != 1 || key.Length != 32) throw new DecryptionException();
        var plain = new byte[raw.Length - 29];
        try
        {
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(raw.AsSpan(1, 12), raw.AsSpan(13, plain.Length), raw.AsSpan(raw.Length - 16), plain, Encoding.UTF8.GetBytes(aad));
        }
        catch (CryptographicException) { throw new DecryptionException(); }
        return plain;
    }

    public static string WrapVaultKey(byte[] wrap, byte[] vaultKey, byte[]? nonce = null) => Seal(wrap, vaultKey, "storii:vault-key", nonce);

    public static byte[] UnwrapVaultKey(byte[] wrap, string wrapped)
    {
        var k = Open(wrap, wrapped, "storii:vault-key");
        if (k.Length != 32) throw new DecryptionException();
        return k;
    }

    static string ItemAad(string id) => "storii:item:" + id;

    public static string EncryptItem(byte[] vaultKey, string id, Item item, byte[]? nonce = null) => Seal(vaultKey, item.ToJson(), ItemAad(id), nonce);
    public static string EncryptRaw(byte[] vaultKey, string id, byte[] plaintext, byte[]? nonce = null) => Seal(vaultKey, plaintext, ItemAad(id), nonce);
    public static byte[] OpenItem(byte[] vaultKey, string id, string data) => Open(vaultKey, data, ItemAad(id));
    public static Item DecryptItem(byte[] vaultKey, string id, string data) => Item.Parse(OpenItem(vaultKey, id, data));

    const string Lower = "abcdefghijklmnopqrstuvwxyz", Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", Digits = "0123456789", Symbols = "!@#$%^&*.()";

    /// <summary>A random password of at least 4 characters with at least one of each enabled class (internal/vault/generate.go).</summary>
    public static string GeneratePassword(int length = 20, bool symbols = true)
    {
        var n = Math.Max(length, 4);
        string[] classes = symbols ? [Lower, Upper, Digits, Symbols] : [Lower, Upper, Digits];
        var all = string.Concat(classes);
        while (true)
        {
            var chars = new char[n];
            for (var i = 0; i < n; i++) chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];
            var s = new string(chars);
            if (classes.All(c => s.Any(c.Contains))) return s;
        }
    }

    /// <summary>The rule every client uses for master and backup passwords: at least 12 characters, three of
    /// lowercase, uppercase, digits and anything else (ASCII classes, like the other clients), and not
    /// PasswordHealth.IsCommon. Shared cases: testdata/health.json "master".</summary>
    public static bool IsWeakPassword(string pw)
    {
        var kinds = new[]
        {
            pw.Any(c => c is >= 'a' and <= 'z'), pw.Any(c => c is >= 'A' and <= 'Z'), pw.Any(c => c is >= '0' and <= '9'),
            pw.Any(c => c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9')),
        }.Count(b => b);
        return pw.EnumerateRunes().Count() < 12 || kinds < 3 || PasswordHealth.IsCommon(pw);
    }

    public const string WeakPasswordHint = "Use at least 12 characters with three of: lowercase, uppercase, digits, symbols, and nothing well-known like Passw0rd2024.";
}
