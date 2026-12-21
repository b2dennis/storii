using System.Security.Cryptography;
using System.Text;

namespace Storii.Core;

/// <summary>Password health, as internal/vault/health.go (shared cases: testdata/health.json).</summary>
public static class PasswordHealth
{
    public const double WeakBits = 50.0;
    public const string PwnedRangeUrl = "https://api.pwnedpasswords.com/range/";

    public sealed record Report(List<string> Weak, List<List<string>> Reused);

    /// <summary>testdata/common-passwords.txt; the tests check this copy matches.</summary>
    internal static readonly HashSet<string> CommonList = """
abc abcd abcde abcdef abcdefg abcdefgh access admin administrator andrew apple april asdf asdfgh asdfghjkl
ashley august autumn azerty bailey banana baseball basel basketball batman bern bienvenue bitwarden buster
butterfly changeme charlie cheese chocolate ciao computer contrasena cookie daniel december default dezember
dragon engel facebook februar february ferrari flower football freedom fruehling fuckoff fuckyou fussball
geneve genf ginger golf google guest hallo harley hase hello herbst hockey hola hunter ichliebedich iloveu
iloveyou instagram internet januar january jennifer jessica jetaime jordan joshua juli july june juni killer
lastpass letmein liebe linux login love lovely loveyou luzern maerz maggie march master matrix maus michael
microsoft money monkey motdepasse mustang ninja nothing november october oktober onepassword orange pass
passw passwd password passwort pepper pikachu pokemon porsche princess qazwsx qwe qwer qwerty qwertyu
qwertyuiop qwertz qwertzu qwertzuiop rainbow robert root samsung schatz schatzi schweiz secret secure
security september shadow soccer sommer spiderman spring starwars storii suisse summer sunshine superman
svizzera switzerland tennis test tester testing thomas tigger trustno user welcome whatever willkommen
windows winter yxcvbnm zuerich zurich zxcvbnm
""".Split((char[])[' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

    static readonly Dictionary<char, char> Leet = new()
    {
        ['@'] = 'a', ['4'] = 'a', ['3'] = 'e', ['1'] = 'i', ['!'] = 'i', ['0'] = 'o', ['$'] = 's', ['5'] = 's', ['7'] = 't',
    };

    /// <summary>A well-known password with small changes: lowercased (ASCII only), with the digits and symbols at both
    /// ends cut off and leetspeak undone in what's left, it's on the list. "P@ssw0rd2024!" is common.</summary>
    public static bool IsCommon(string pw)
    {
        var s = new string(pw.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c).ToArray());
        int a = 0, b = s.Length;
        while (a < b && s[a] is not (>= 'a' and <= 'z')) a++;
        while (b > a && s[b - 1] is not (>= 'a' and <= 'z')) b--;
        return CommonList.Contains(new string(s[a..b].Select(c => Leet.GetValueOrDefault(c, c)).ToArray()));
    }

    /// <summary>Too short or too guessable: under 8 characters, under 5 different ones, IsCommon, or under WeakBits by
    /// length × log2(pool), where the pool counts 26 lowercase, 26 uppercase, 10 digits and 33 for anything else.</summary>
    public static bool IsWeak(string pw)
    {
        var r = pw.EnumerateRunes().ToList();
        if (r.Count < 8 || r.Distinct().Count() < 5 || IsCommon(pw)) return true;
        bool lower = false, upper = false, digit = false, other = false;
        foreach (var c in r)
        {
            if (c.Value is >= 'a' and <= 'z') lower = true;
            else if (c.Value is >= 'A' and <= 'Z') upper = true;
            else if (c.Value is >= '0' and <= '9') digit = true;
            else other = true;
        }
        var pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (other ? 33 : 0);
        return r.Count * Math.Log2(pool) < WeakBits;
    }

    /// <summary>Password items with a password, as id → password.</summary>
    public static Dictionary<string, string> Passwords(IReadOnlyDictionary<string, Item> items) =>
        items.Where(p => p.Value.IsSecret && p.Value.Type == Item.Password && p.Value.Field("password") != "")
            .ToDictionary(p => p.Key, p => p.Value.Field("password"));

    /// <summary>Weak ids, and groups of ids sharing a password (each sorted, groups by their first id).</summary>
    public static Report Check(IReadOnlyDictionary<string, Item> items)
    {
        var pws = Passwords(items);
        var reused = pws.GroupBy(p => p.Value).Where(g => g.Count() > 1)
            .Select(g => g.Select(p => p.Key).OrderBy(x => x, StringComparer.Ordinal).ToList())
            .OrderBy(g => g[0], StringComparer.Ordinal).ToList();
        return new Report(pws.Where(p => IsWeak(p.Value)).Select(p => p.Key).OrderBy(x => x, StringComparer.Ordinal).ToList(), reused);
    }

    /// <summary>The uppercase SHA-1 split into the 5 characters sent to Have I Been Pwned and the rest.</summary>
    public static (string Prefix, string Suffix) PwnedHash(string pw)
    {
        var h = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(pw)));
        return (h[..5], h[5..]);
    }

    /// <summary>How often suffix appears in a range answer ("SUFFIX:COUNT" lines; padding lines have count 0).</summary>
    public static int PwnedCount(string body, string suffix)
    {
        foreach (var line in body.Split('\n', '\r'))
        {
            var parts = line.Trim().Split(':');
            if (parts.Length == 2 && parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase))
                return int.TryParse(parts[1], out var n) ? n : 0;
        }
        return 0;
    }

    /// <summary>Asks Have I Been Pwned how often each password was seen in breaches; only the first 5 hex digits of each
    /// SHA-1 leave the device, and answers are padded. Returns password → count for the ones that were seen.</summary>
    public static async Task<Dictionary<string, int>> Pwned(IEnumerable<string> passwords, HttpClient? http = null, CancellationToken ct = default)
    {
        http ??= Api.Http;
        var found = new Dictionary<string, int>();
        foreach (var pw in passwords.Distinct())
        {
            var (prefix, suffix) = PwnedHash(pw);
            using var req = new HttpRequestMessage(HttpMethod.Get, PwnedRangeUrl + prefix);
            req.Headers.Add("Add-Padding", "true");
            using var resp = await http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) throw new StoriiException("The breach check failed.");
            var n = PwnedCount(await resp.Content.ReadAsStringAsync(ct), suffix);
            if (n > 0) found[pw] = n;
        }
        return found;
    }
}
