using System.Security.Cryptography;
using System.Text;

namespace Storii.Core;

/// <summary>RFC 6238 codes and otpauth:// URIs, matching internal/vault/totp.go.</summary>
public sealed record Totp
{
    public byte[] Secret { get; init; } = [];
    public string Algorithm { get; init; } = "SHA1";
    public int Digits { get; init; } = 6;
    public int Period { get; init; } = 30;
    public string Issuer { get; init; } = "";
    public string Account { get; init; } = "";

    public Totp() { }

    /// <summary>From an item's fields; missing values take the defaults.</summary>
    public Totp(IReadOnlyDictionary<string, string> f)
    {
        string Get(string k) => f.TryGetValue(k, out var v) ? v : "";
        int Int(string k, int def, string what)
        {
            var s = Get(k);
            if (s == "") return def;
            return int.TryParse(s, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var v)
                ? v : throw new StoriiException($"TOTP {what} must be a number");
        }
        Secret = Base32.Decode(Get("secret"));
        Algorithm = (Get("algorithm") is { Length: > 0 } a ? a : "SHA1").ToUpperInvariant();
        Digits = Int("digits", 6, "digits");
        Period = Int("period", 30, "period");
        Issuer = Get("issuer");
        Account = Get("account");
        if (Algorithm is not ("SHA1" or "SHA256" or "SHA512")) throw new StoriiException($"Unsupported TOTP algorithm {Algorithm}");
        if (Digits is < 6 or > 10) throw new StoriiException("TOTP digits must be 6 to 10");
        if (Period is < 1 or > 300) throw new StoriiException("TOTP period must be 1 to 300 seconds");
    }

    public string Code(DateTimeOffset at)
    {
        var counter = (ulong)Math.Max(0, at.ToUnixTimeSeconds() / Period);
        var msg = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(msg, counter);
        var sum = Algorithm switch
        {
            "SHA256" => HMACSHA256.HashData(Secret, msg),
            "SHA512" => HMACSHA512.HashData(Secret, msg),
            _ => HMACSHA1.HashData(Secret, msg),
        };
        var off = sum[^1] & 0x0f;
        var v = ((ulong)(sum[off] & 0x7f) << 24) | ((ulong)sum[off + 1] << 16) | ((ulong)sum[off + 2] << 8) | sum[off + 3];
        ulong mod = 1;
        for (var i = 0; i < Digits; i++) mod *= 10;
        return (v % mod).ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(Digits, '0');
    }

    /// <summary>Seconds until the code changes.</summary>
    public int Remaining(DateTimeOffset at) => Period - (int)(at.ToUnixTimeSeconds() % Period);

    /// <summary>Inverse of the fields constructor; defaults are left out.</summary>
    public Dictionary<string, string> Fields
    {
        get
        {
            var f = new Dictionary<string, string> { ["secret"] = Base32.Encode(Secret) };
            if (Algorithm != "SHA1") f["algorithm"] = Algorithm;
            if (Digits != 6) f["digits"] = Digits.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (Period != 30) f["period"] = Period.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (Issuer != "") f["issuer"] = Issuer;
            if (Account != "") f["account"] = Account;
            return f;
        }
    }

    /// <summary>Parses otpauth://totp/Issuer:account?secret=…, what 2FA QR codes contain.</summary>
    public static Totp FromUri(string raw)
    {
        var s = raw.Trim();
        if (!s.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) throw new StoriiException("Not an otpauth:// URI");
        var rest = s["otpauth://".Length..];
        var slash = rest.IndexOf('/');
        var host = slash >= 0 ? rest[..slash] : rest.Split('?')[0];
        if (!host.Equals("totp", StringComparison.OrdinalIgnoreCase)) throw new StoriiException("Only TOTP (time-based) codes are supported");
        var afterHost = slash >= 0 ? rest[(slash + 1)..] : "";
        var q = afterHost.IndexOf('?');
        var label = PercentDecode(q >= 0 ? afterHost[..q] : afterHost, false);
        var query = new Dictionary<string, string>();
        if (q >= 0)
            foreach (var pair in afterHost[(q + 1)..].Split('&'))
            {
                if (pair == "") continue;
                var eq = pair.IndexOf('=');
                var k = PercentDecode(eq >= 0 ? pair[..eq] : pair, true);
                var v = eq >= 0 ? PercentDecode(pair[(eq + 1)..], true) : "";
                query.TryAdd(k, v);
            }
        string Q(string k) => query.TryGetValue(k, out var v) ? v : "";
        var f = new Dictionary<string, string>
        {
            ["secret"] = Q("secret"), ["algorithm"] = Q("algorithm"), ["digits"] = Q("digits"), ["period"] = Q("period"), ["issuer"] = Q("issuer"),
        };
        var colon = label.IndexOf(':');
        if (colon >= 0)
        {
            if (f["issuer"] == "") f["issuer"] = label[..colon].Trim();
            f["account"] = label[(colon + 1)..].Trim();
        }
        else f["account"] = label;
        return new Totp(f);
    }

    /// <summary>The otpauth:// URI for this code, e.g. to show it as a QR code again.</summary>
    public string Uri
    {
        get
        {
            var label = Enc(Account);
            if (Issuer != "") label = Enc(Issuer) + ":" + label;
            var q = "secret=" + Base32.Encode(Secret);
            if (Issuer != "") q += "&issuer=" + Enc(Issuer);
            if (Algorithm != "SHA1") q += "&algorithm=" + Algorithm;
            if (Digits != 6) q += "&digits=" + Digits;
            if (Period != 30) q += "&period=" + Period;
            return $"otpauth://totp/{label}?{q}";
        }
    }

    static string Enc(string s)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(s))
        {
            var c = (char)b;
            if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '.' or '_' or '~') sb.Append(c);
            else sb.Append('%').Append(b.ToString("X2"));
        }
        return sb.ToString();
    }

    static string PercentDecode(string s, bool plusIsSpace)
    {
        var b = Encoding.UTF8.GetBytes(s);
        var outp = new List<byte>(b.Length);
        for (var i = 0; i < b.Length; i++)
        {
            if (b[i] == '%' && i + 2 < b.Length && IsHex(b[i + 1]) && IsHex(b[i + 2]))
            {
                outp.Add(Convert.ToByte(Encoding.ASCII.GetString(b, i + 1, 2), 16));
                i += 2;
                continue;
            }
            outp.Add(plusIsSpace && b[i] == '+' ? (byte)' ' : b[i]);
        }
        return Encoding.UTF8.GetString(outp.ToArray());
    }

    static bool IsHex(byte c) => c is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';

    public bool Equals(Totp? o) => o is not null && Secret.AsSpan().SequenceEqual(o.Secret) && Algorithm == o.Algorithm &&
                                    Digits == o.Digits && Period == o.Period && Issuer == o.Issuer && Account == o.Account;
    public override int GetHashCode() => HashCode.Combine(Convert.ToBase64String(Secret), Algorithm, Digits, Period, Issuer, Account);
}

public static class Base32
{
    const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>Lenient like Go's decoder: case, spaces, dashes and padding are ignored.</summary>
    public static byte[] Decode(string input)
    {
        var s = input.ToUpperInvariant().Where(c => c is not (' ' or '-' or '=')).ToArray();
        var bad = new StoriiException("TOTP secret is not valid base32");
        if (s.Length == 0 || s.Length % 8 is 1 or 3 or 6) throw bad;
        int bits = 0, value = 0;
        var outp = new List<byte>();
        foreach (var c in s)
        {
            var i = Alphabet.IndexOf(c);
            if (i < 0) throw bad;
            value = ((value << 5) | i) & 0xffff;
            bits += 5;
            if (bits >= 8)
            {
                outp.Add((byte)((value >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }
        if (outp.Count == 0) throw bad;
        return outp.ToArray();
    }

    public static string Encode(byte[] data)
    {
        var sb = new StringBuilder();
        int bits = 0, value = 0;
        foreach (var b in data)
        {
            value = ((value << 8) | b) & 0xffff;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(value >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) sb.Append(Alphabet[(value << (5 - bits)) & 31]);
        return sb.ToString();
    }
}
