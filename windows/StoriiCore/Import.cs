using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Storii.Core;

/// <summary>
/// Brings items over from other apps' exports, with the same rules as the CLI's internal/importer, Android's Import*
/// and iOS's Import (shared cases in testdata/import):
/// <list type="bullet">
/// <item>a login becomes a password secret with a website or app context (an existing one is reused); one already in
/// the vault (same site, username and password) is skipped, so importing twice is safe; one matching a login without
/// a username fills that username in;</item>
/// <item>a 2FA code already saved is skipped, the others are linked to a context with a fitting name;</item>
/// <item>cards are skipped on the same number, passkeys on the same credential id, notes on the same name and text.</item>
/// </list>
/// Formats: login CSVs (Google, Chrome, Firefox, Bitwarden, 1Password), Bitwarden JSON, 1Password .1pux, Authy token
/// exports and lists of otpauth:// URIs.
/// </summary>
public static class Import
{
    public sealed record Login(string Name, string Url, string Username, string Password, string Note = "");
    /// <summary>A 2FA code. Url is its login's website (Bitwarden, 1Password): that context wins over the issuer.</summary>
    public sealed record Code(string Name, Totp Totp, string Url = "");
    public sealed record CardRow(string Name, string Cardholder, string Number, string Expiry, string Cvc, string Note);
    public sealed record PasskeyRow(string Name, Dictionary<string, string> Fields);
    public sealed record NoteRow(string Name, string Text);

    /// <summary>Everything read from an export.</summary>
    public sealed class Parsed
    {
        public List<Login> Logins { get; } = [];
        public List<Code> Codes { get; } = [];
        public List<CardRow> Cards { get; } = [];
        public List<PasskeyRow> Passkeys { get; } = [];
        public List<NoteRow> Notes { get; } = [];
        /// <summary>Entries storii couldn't read, with the reason in brackets.</summary>
        public List<string> Failed { get; } = [];
        public int Count => Logins.Count + Codes.Count + Cards.Count + Passkeys.Count + Notes.Count;
    }

    public enum Action { Add, Username, Skip, Invalid }

    /// <summary>What happens to one entry. Id is the secret written (or the one already there, for a skip).</summary>
    public sealed record Line(Action Action, string? Id, string Name, string Site = "", bool Differs = false);

    public sealed class Plan
    {
        /// <summary>Items to write in creation order (contexts before the secrets that use them).</summary>
        public List<(string Id, Item Item)> Writes { get; } = [];
        public List<Line> Lines { get; } = [];
        public int Count(Action a) => Lines.Count(l => l.Action == a);
        public Item? this[string id] => Writes.LastOrDefault(w => w.Id == id).Item;
    }

    public class NotAnExport(string message) : StoriiException(message);
    public sealed class NeedPassword() : NotAnExport("This Authy export is encrypted with your Authy backup password.");
    public sealed class WrongPassword() : NotAnExport("None of the codes could be decrypted. Is that your Authy backup password?");
    public sealed class EncryptedBitwarden() : NotAnExport("This Bitwarden export is encrypted. Export again with the file format \".json\", not \".json (Encrypted)\".");

    public enum Kind { Logins, Authy, Otp, Bitwarden, OnePassword }

    /// <summary>The largest export read (1Password zips may be bigger: their attachments are skipped).</summary>
    public const int MaxBytes = 20 << 20;

    // Reading files.

    /// <summary>Reads any supported export. A .1pux zip is unpacked first. Authy exports need authyPassword (else NeedPassword).</summary>
    public static Parsed Read(byte[] data, string? authyPassword = null)
    {
        if (data.Length >= 4 && data[0] == 'P' && data[1] == 'K')
        {
            var inner = Unzip(new MemoryStream(data)) ?? throw new NotAnExport("This zip has no export.data: it isn't a 1Password export (.1pux).");
            return OnePassword(inner);
        }
        var text = Encoding.UTF8.GetString(data);
        return Detect(text) switch
        {
            Kind.Bitwarden => Bitwarden(text),
            Kind.OnePassword => OnePassword(text),
            Kind.Authy or Kind.Otp => Otp(text, authyPassword),
            _ => Logins(text),
        };
    }

    public static Kind Detect(string text)
    {
        var s = text.TrimStart('﻿');
        if (s.TrimStart().StartsWith('{'))
        {
            var root = JsonObj(s);
            if (root?["encrypted"] is JsonValue v && v.TryGetValue<bool>(out _)) return Kind.Bitwarden;
            if (root?["accounts"] is JsonArray { Count: > 0 } a && a[0]?["vaults"] is JsonArray) return Kind.OnePassword;
        }
        if (s.Contains("encrypted_seed")) return Kind.Authy;
        if (s.Contains("decrypted_seed") || s.Contains("otpauth://totp/", StringComparison.OrdinalIgnoreCase)) return Kind.Otp;
        return Kind.Logins;
    }

    static JsonObject? JsonObj(string s)
    {
        try { return JsonNode.Parse(s) as JsonObject; } catch (System.Text.Json.JsonException) { return null; }
    }

    // Login CSVs.

    static readonly (string Field, string[] Names)[] Columns =
    [
        ("name", ["name", "title"]),
        ("url", ["url", "login_uri", "website", "web site"]),
        ("username", ["username", "login_username", "login"]),
        ("password", ["password", "login_password"]),
        ("note", ["note", "notes", "extra"]),
    ];

    public static Parsed Logins(string text)
    {
        var records = Csv(text.TrimStart('﻿'));
        if (records.Count == 0) throw new NotAnExport("The file is empty.");
        var idx = new Dictionary<string, int>();
        for (var i = 0; i < records[0].Count; i++)
        {
            var h = records[0][i].Trim().ToLowerInvariant();
            foreach (var (field, names) in Columns)
                if (!idx.ContainsKey(field) && names.Contains(h)) idx[field] = i;
        }
        if (!idx.ContainsKey("password")) throw new NotAnExport("This doesn't look like a password export: it has no password column.");
        var p = new Parsed();
        foreach (var r in records.Skip(1))
        {
            if (r.All(f => f == "")) continue;
            string Get(string f) => idx.TryGetValue(f, out var i) && i < r.Count ? r[i] : "";
            p.Logins.Add(new Login(Get("name").Trim(), Get("url").Trim(), Get("username").Trim(), Get("password"), Get("note").Trim()));
        }
        return p;
    }

    /// <summary>RFC 4180 as Go's encoding/csv reads it: quoted fields may hold commas, "" and line breaks (\r\n → \n).</summary>
    public static List<List<string>> Csv(string text)
    {
        var records = new List<List<string>>();
        var record = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        char? At(int i) => i < text.Length ? text[i] : null;
        void EndField() { record.Add(field.ToString()); field.Clear(); }
        void EndRecord() { EndField(); records.Add(record); record = []; }
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"' && At(i + 1) == '"') { field.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else if (c == '\r' && At(i + 1) == '\n') { field.Append('\n'); i++; }
                else field.Append(c);
            }
            else switch (c)
            {
                case '"': if (field.Length == 0) quoted = true; else field.Append(c); break;
                case ',': EndField(); break;
                case '\r': if (At(i + 1) == '\n') i++; EndRecord(); break;
                case '\n': EndRecord(); break;
                default: field.Append(c); break;
            }
        }
        if (field.Length > 0 || record.Count > 0) EndRecord();
        return records;
    }

    // 2FA exports.

    /// <summary>Authy token exports (decrypted with the backup password), the same tokens already decrypted, or text with otpauth:// URIs.</summary>
    public static Parsed Otp(string text, string? authyPassword)
    {
        var s = text.TrimStart('﻿');
        var kind = Detect(s);
        if (kind == Kind.Authy && string.IsNullOrEmpty(authyPassword)) throw new NeedPassword();
        var tokens = AuthyTokens(s);
        var p = new Parsed();
        if (tokens.Count == 0)
        {
            foreach (var f in Regex.Split(s, "[\\s\",'<>\\[\\]]+"))
            {
                if (!f.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    var t = Totp.FromUri(f);
                    p.Codes.Add(new Code(CodeName(t, ""), t));
                }
                catch (StoriiException e) { p.Failed.Add($"{f.Split('?')[0]} ({e.Message})"); }
            }
            if (p.Codes.Count == 0 && p.Failed.Count == 0) throw new NotAnExport("No 2FA codes found in this file.");
            return p;
        }
        var decrypted = 0;
        foreach (var tok in tokens)
        {
            string T(string k) => tok.TryGetValue(k, out var v) ? v.Trim() : "";
            var label = new[] { "name", "original_name", "issuer" }.Select(T).FirstOrDefault(v => v != "") ?? "a token without a name";
            var encrypted = T("decrypted_seed") == "";
            var seed = encrypted ? DecryptAuthy(tok, authyPassword!) : T("decrypted_seed");
            var secret = seed is null ? null : SeedBytes(seed);
            if (secret is null) { p.Failed.Add(label); continue; }
            if (encrypted) decrypted++;
            var issuer = T("issuer");
            var account = "";
            var name = T("name");
            var colon = name.IndexOf(':');
            if (colon >= 0)
            {
                if (issuer == "") issuer = name[..colon].Trim();
                account = name[(colon + 1)..].Trim();
            }
            else if (!name.Equals(issuer, StringComparison.OrdinalIgnoreCase)) account = name;
            var digits = double.TryParse(T("digits"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var d)
                && (int)d is >= 6 and <= 10 ? (int)d : 6;
            var totp = new Totp { Secret = secret, Digits = digits, Issuer = issuer, Account = account };
            p.Codes.Add(new Code(CodeName(totp, name), totp));
        }
        if (kind == Kind.Authy && decrypted == 0 && p.Failed.Count > 0) throw new WrongPassword();
        return p;
    }

    static string CodeName(Totp t, string fallback) =>
        t.Issuer != "" ? t.Issuer : fallback != "" ? fallback : t.Account != "" ? t.Account : "2FA code";

    /// <summary>Token objects (anything with encrypted_seed or decrypted_seed) in JSON of any shape, or a CSV with those columns.</summary>
    static List<Dictionary<string, string>> AuthyTokens(string text)
    {
        var tokens = new List<Dictionary<string, string>>();
        JsonNode? json;
        try { json = JsonNode.Parse(text); } catch (System.Text.Json.JsonException) { json = null; }
        if (json is not null)
        {
            void Walk(JsonNode? n)
            {
                if (n is JsonArray a) foreach (var e in a) Walk(e);
                else if (n is JsonObject o)
                {
                    if (o.ContainsKey("encrypted_seed") || o.ContainsKey("decrypted_seed"))
                    {
                        var t = new Dictionary<string, string>();
                        foreach (var (k, v) in o)
                            if (v is JsonValue jv && (jv.GetValueKind() is System.Text.Json.JsonValueKind.String or System.Text.Json.JsonValueKind.Number))
                                t[k] = jv.GetValueKind() == System.Text.Json.JsonValueKind.String ? jv.GetValue<string>() : jv.ToJsonString();
                        tokens.Add(t);
                    }
                    else foreach (var (_, v) in o) Walk(v);
                }
            }
            Walk(json);
            return tokens;
        }
        var records = Csv(text);
        if (records.Count == 0) return tokens;
        var header = records[0].Select(h => h.Trim()).ToList();
        if (!header.Contains("encrypted_seed") && !header.Contains("decrypted_seed")) return tokens;
        foreach (var r in records.Skip(1))
        {
            var t = new Dictionary<string, string>();
            for (var i = 0; i < header.Count && i < r.Count; i++) t[header[i]] = r[i];
            tokens.Add(t);
        }
        return tokens;
    }

    /// <summary>AES-256-CBC, key = PBKDF2-HMAC-SHA1(backup password, salt as text, key_derivation_iterations or 1000), IV = hex unique_iv or zeros.</summary>
    static string? DecryptAuthy(Dictionary<string, string> tok, string password)
    {
        string T(string k) => tok.TryGetValue(k, out var v) ? v.Trim() : "";
        byte[] ct;
        try { ct = Convert.FromBase64String(T("encrypted_seed")); } catch (FormatException) { return null; }
        if (ct.Length == 0 || ct.Length % 16 != 0) return null;
        var rounds = double.TryParse(T("key_derivation_iterations"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var r)
            && r >= 1 ? (int)r : 1000;
        var salt = tok.TryGetValue("salt", out var sv) ? sv : "";
        var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), rounds, HashAlgorithmName.SHA1, 32);
        var ivHex = T("unique_iv");
        var iv = ivHex == "" ? new byte[16] : Hex(ivHex);
        if (iv is not { Length: 16 }) return null;
        using var aes = Aes.Create();
        aes.Key = key;
        var pt = aes.DecryptCbc(ct, iv, PaddingMode.None);
        int n = pt[^1];
        if (n is 0 or > 16) return null;
        for (var i = pt.Length - n; i < pt.Length; i++) if (pt[i] != n) return null;
        try { return new UTF8Encoding(false, true).GetString(pt, 0, pt.Length - n); } catch (DecoderFallbackException) { return null; }
    }

    /// <summary>A decrypted seed: base32 as a rule, hex for some Authy tokens.</summary>
    static byte[]? SeedBytes(string seed)
    {
        var s = seed.Trim();
        try { if (Base32.Decode(s) is { Length: > 0 } b) return b; } catch (StoriiException) { } catch (FormatException) { }
        return Hex(s) is { Length: > 0 } h ? h : null;
    }

    static byte[]? Hex(string s)
    {
        if (s.Length % 2 != 0 || !s.All(Uri.IsHexDigit)) return null;
        return Convert.FromHexString(s);
    }

    // Bitwarden.

    static string S(JsonNode? o, string k) =>
        o?[k] is JsonValue v ? (v.GetValueKind() == System.Text.Json.JsonValueKind.String ? v.GetValue<string>() : v.ToJsonString()) : "";

    /// <summary>Bitwarden's JSON export (not the encrypted one): logins with their 2FA codes and passkeys, and cards.</summary>
    public static Parsed Bitwarden(string text)
    {
        var root = JsonObj(text.TrimStart('﻿'));
        if (root?["encrypted"] is not JsonValue enc || !enc.TryGetValue<bool>(out var encrypted)) throw new NotAnExport("This isn't a Bitwarden JSON export.");
        if (encrypted) throw new EncryptedBitwarden();
        var p = new Parsed();
        foreach (var it in root["items"] as JsonArray ?? [])
        {
            if (it is not JsonObject) continue;
            var name = S(it, "name");
            var type = S(it, "type");
            var login = it["login"] as JsonObject;
            var card = it["card"] as JsonObject;
            if (type == "1" && login is not null)
            {
                var url = (login["uris"] as JsonArray)?.FirstOrDefault() is JsonObject u ? S(u, "uri").Trim() : "";
                var password = S(login, "password");
                if (password != "") p.Logins.Add(new Login(name.Trim(), url, S(login, "username").Trim(), password, S(it, "notes").Trim()));
                AddCode(p, S(login, "totp").Trim(), name, S(login, "username"), url);
                foreach (var f in login["fido2Credentials"] as JsonArray ?? [])
                {
                    if (f is not JsonObject c) continue;
                    try
                    {
                        if (S(c, "rpId") == "") throw new StoriiException("no website");
                        var fields = Passkey(S(c, "credentialId"), S(c, "keyAlgorithm"), S(c, "keyCurve"), S(c, "keyValue"), S(c, "userHandle"));
                        fields["rp_id"] = S(c, "rpId").ToLowerInvariant();
                        fields["user_name"] = S(c, "userName");
                        fields["user_display_name"] = S(c, "userDisplayName");
                        p.Passkeys.Add(new PasskeyRow(S(c, "rpName") is { Length: > 0 } rn ? rn : S(c, "rpId"), fields));
                    }
                    catch (StoriiException e) { p.Failed.Add($"{name} (passkey: {e.Message})"); }
                }
            }
            else if (type == "2") AddNote(p, name, S(it, "notes"));
            else if (type == "3" && card is not null)
            {
                var (m, y) = (S(card, "expMonth"), S(card, "expYear"));
                p.Cards.Add(new CardRow(name.Trim(), S(card, "cardholderName").Trim(), Card.Digits(S(card, "number")),
                    m != "" && y != "" ? Card.NormalizeExpiry($"{m}/{y}") : "", S(card, "code").Trim(), S(it, "notes").Trim()));
            }
        }
        return p;
    }

    /// <summary>A secure note, unless it has neither a name nor text.</summary>
    static void AddNote(Parsed p, string name, string text)
    {
        (name, text) = (name.Trim(), text.Trim());
        if (name == "" && text == "") return;
        p.Notes.Add(new NoteRow(name == "" ? "Note" : name, text));
    }

    static void AddCode(Parsed p, string code, string name, string user, string url)
    {
        if (code == "") return;
        try
        {
            var t = LoginTotp(code, name, user);
            p.Codes.Add(new Code(CodeName(t, name), t, url));
        }
        catch (StoriiException e) { p.Failed.Add($"{name} (2FA code: {e.Message})"); }
        catch (FormatException e) { p.Failed.Add($"{name} (2FA code: {e.Message})"); }
    }

    /// <summary>A login's 2FA field: an otpauth:// URI or a bare base32 secret (Steam codes aren't supported).</summary>
    static Totp LoginTotp(string code, string name, string user) =>
        code.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) ? Totp.FromUri(code)
        : code.Contains("://") ? throw new StoriiException("unsupported kind")
        : new Totp(new Dictionary<string, string> { ["secret"] = code, ["issuer"] = name, ["account"] = user });

    static readonly Regex Guid = new("^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$");

    /// <summary>Credential ids are GUIDs (16 bytes) or "b64."-prefixed base64url; the key is PKCS#8 (P-256) in base64url.</summary>
    static Dictionary<string, string> Passkey(string credId, string alg, string curve, string key, string userHandle)
    {
        if (!alg.Equals("ECDSA", StringComparison.OrdinalIgnoreCase) || !curve.Equals("P-256", StringComparison.OrdinalIgnoreCase))
            throw new StoriiException($"unsupported key type {alg} {curve}");
        var id = credId.StartsWith("b64.") ? Unb64(credId[4..])
            : Guid.IsMatch(credId) ? Convert.FromHexString(credId.Replace("-", ""))
            : Unb64(credId);
        if (id is not { Length: > 0 }) throw new StoriiException("unreadable credential id");
        var der = Unb64(key) ?? throw new StoriiException("unreadable key");
        try
        {
            using var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(der, out _);
            if (ec.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new StoriiException("unreadable key");
        }
        catch (CryptographicException) { throw new StoriiException("unreadable key"); }
        var f = new Dictionary<string, string> { ["credential_id"] = B64u(id), ["private_key"] = B64u(der) };
        if (userHandle != "") f["user_handle"] = B64u(Unb64(userHandle) ?? throw new StoriiException("unreadable user handle"));
        return f;
    }

    static string B64u(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>base64url or standard base64, padded or not.</summary>
    static byte[]? Unb64(string s)
    {
        var t = s.Trim().TrimEnd('=').Replace('-', '+').Replace('_', '/');
        t += new string('=', (4 - t.Length % 4) % 4);
        try { return Convert.FromBase64String(t); } catch (FormatException) { return null; }
    }

    // 1Password.

    /// <summary>export.data from a .1pux zip (attachments are skipped without being read), or null.</summary>
    public static string? Unzip(Stream input, int maxBytes = MaxBytes)
    {
        try
        {
            using var z = new ZipArchive(input, ZipArchiveMode.Read);
            var e = z.GetEntry("export.data");
            if (e is null) return null;
            if (e.Length > maxBytes) throw new NotAnExport("That file is too big for a password export.");
            using var s = e.Open();
            using var r = new StreamReader(s, Encoding.UTF8);
            return r.ReadToEnd();
        }
        catch (InvalidDataException) { return null; }
    }

    /// <summary>1Password's export.data: logins and passwords with their 2FA codes, and cards. Archived items are skipped.</summary>
    public static Parsed OnePassword(string text)
    {
        var root = JsonObj(text.TrimStart('﻿'));
        if (root?["accounts"] is not JsonArray { Count: > 0 } accounts || accounts[0]?["vaults"] is not JsonArray)
            throw new NotAnExport("This isn't a 1Password export (.1pux).");
        var p = new Parsed();
        static IEnumerable<JsonObject> Objs(JsonNode? n) => (n as JsonArray ?? []).OfType<JsonObject>();
        string T(JsonNode? o, string k) => S(o, k).Trim();
        foreach (var it in Objs(accounts).SelectMany(a => Objs(a["vaults"])).SelectMany(v => Objs(v["items"])))
        {
            if (T(it, "state") == "archived") continue;
            var overview = it["overview"] as JsonObject;
            var details = it["details"] as JsonObject;
            var name = T(overview, "title");
            var note = T(details, "notesPlain");
            var url = T(overview, "url") is { Length: > 0 } ou ? ou : T(Objs(overview?["urls"]).FirstOrDefault(), "url");
            var fields = Objs(details?["sections"]).SelectMany(s => Objs(s["fields"])).ToList();
            JsonObject? Value(string id) => fields.FirstOrDefault(f => T(f, "id") == id)?["value"] as JsonObject;
            switch (T(it, "categoryUuid"))
            {
                case "001" or "005":
                    var user = "";
                    var pw = S(details, "password");
                    foreach (var f in Objs(details?["loginFields"]))
                    {
                        var v = S(f, "value");
                        switch (T(f, "designation"))
                        {
                            case "username": user = v.Trim(); break;
                            case "password": pw = v; break;
                        }
                    }
                    if (pw != "") p.Logins.Add(new Login(name, url, user, pw, note));
                    foreach (var f in fields) AddCode(p, T(f["value"], "totp"), name, user, url);
                    break;
                case "003":
                    AddNote(p, name, note);
                    break;
                case "002":
                    // monthYear is YYYYMM, e.g. 202703.
                    var my = T(Value("expiry"), "monthYear");
                    var expiry = my.Length == 6 ? Card.NormalizeExpiry($"{my[4..]}/{my[2..4]}") : "";
                    var cvv = Value("cvv");
                    var cvc = T(cvv, "concealed") is { Length: > 0 } cc ? cc : T(cvv, "string");
                    p.Cards.Add(new CardRow(name, T(Value("cardholder"), "string"), Card.Digits(T(Value("ccnum"), "creditCardNumber")), expiry, cvc, note));
                    break;
            }
        }
        return p;
    }

    // Matching against the vault.

    /// <summary>Matches p against the vault (id → item). newId makes ids for new items.</summary>
    public static Plan Build(IReadOnlyDictionary<string, Item> existing, Parsed p, Func<string> newId, string? now = null)
    {
        now ??= Item.Now();
        var items = new Dictionary<string, Item>(existing);
        var plan = new Plan();
        void Put(string id, Item it)
        {
            items[id] = it;
            plan.Writes.RemoveAll(w => w.Id == id);
            plan.Writes.Add((id, it));
        }
        string? First(Func<Item, bool> match) => items.Keys.Order(StringComparer.Ordinal).FirstOrDefault(id => match(items[id]));
        string NewContext(Item c) { var id = newId(); c.CreatedAt = c.UpdatedAt = now; Put(id, c); return id; }

        foreach (var r in p.Logins)
        {
            if (r.Password == "") { plan.Lines.Add(new Line(Action.Invalid, null, r.Name)); continue; }
            var s = SiteOf(r);
            var name = r.Name != "" ? r.Name : s.ToString();
            string? same = null, noUser = null, sameUser = null;
            foreach (var id in items.Keys.Order(StringComparer.Ordinal))
            {
                var it = items[id];
                if (!it.IsSecret || it.Type != Item.Password) continue;
                if (s.Empty)
                {
                    if (!it.Name.Equals(name, StringComparison.OrdinalIgnoreCase) || it.Contexts.Count > 0) continue;
                }
                else if (!it.Contexts.Any(c => items.TryGetValue(c, out var ctx) && ContextFor(ctx, s))) continue;
                var (u, pw) = (it.Field("username"), it.Field("password"));
                if (u == r.Username && pw == r.Password) same = id;
                else if (u == "" && pw == r.Password && r.Username != "" && noUser is null) noUser = id;
                else if (u == r.Username && sameUser is null) sameUser = id;
            }
            if (same is not null) plan.Lines.Add(new Line(Action.Skip, same, name, s.ToString()));
            else if (noUser is not null)
            {
                var it = items[noUser].Clone();
                it.Fields["username"] = r.Username;
                it.UpdatedAt = now;
                Put(noUser, it);
                plan.Lines.Add(new Line(Action.Username, noUser, name, s.ToString()));
            }
            else
            {
                var contexts = new List<string>();
                if (!s.Empty)
                    contexts.Add(First(c => ContextFor(c, s)) ?? NewContext(s.Pkg != ""
                        ? new Item { Kind = Item.KindContext, Name = name, ContextType = "app", AndroidPackages = [s.Pkg] }
                        : Item.Context(s.Host, "website", [$"{(r.Url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? "http" : "https")}://{s.Host}"])));
                var fields = new Dictionary<string, string> { ["password"] = r.Password };
                if (r.Username != "") fields["username"] = r.Username;
                var id = newId();
                Put(id, new Item
                {
                    Kind = Item.KindSecret, Type = Item.Password, Name = name, Contexts = contexts, Fields = fields,
                    Notes = r.Note == "" ? null : r.Note, CreatedAt = now, UpdatedAt = now,
                });
                plan.Lines.Add(new Line(Action.Add, id, name, s.ToString(), sameUser is not null));
            }
        }

        foreach (var c in p.Codes)
        {
            var secret = c.Totp.Fields["secret"];
            var dup = First(it => it.IsSecret && it.Type == Item.Totp && TotpSecret(it) == secret);
            if (dup is not null) { plan.Lines.Add(new Line(Action.Skip, dup, c.Name, c.Totp.Account)); continue; }
            var site = c.Url != "" ? SiteOf(new Login("", c.Url, "", "")) : default;
            var ctx = (site.Empty ? null : First(it => ContextFor(it, site))) ?? CodeContext(items, [c.Totp.Issuer, c.Name]);
            var id = newId();
            Put(id, new Item
            {
                Kind = Item.KindSecret, Type = Item.Totp, Name = c.Name, Contexts = ctx is null ? [] : [ctx], Fields = c.Totp.Fields,
                CreatedAt = now, UpdatedAt = now,
            });
            plan.Lines.Add(new Line(Action.Add, id, c.Name, c.Totp.Account));
        }

        foreach (var c in p.Cards)
        {
            var name = c.Name;
            if (name == "")
            {
                var brand = Card.DisplayBrand(c.Number);
                name = $"{(brand == "" ? "Card" : brand)} {(c.Number.Length > 4 ? c.Number[^4..] : c.Number)}".Trim();
            }
            if (c.Number == "") { plan.Lines.Add(new Line(Action.Invalid, null, name)); continue; }
            var dup = First(it => it.IsSecret && it.Type == Item.Card && Card.Digits(it.Field("number")) == c.Number);
            if (dup is not null) { plan.Lines.Add(new Line(Action.Skip, dup, name, Card.Masked(c.Number))); continue; }
            var fields = new Dictionary<string, string> { ["number"] = c.Number };
            if (c.Cardholder != "") fields["cardholder"] = c.Cardholder;
            if (c.Expiry != "") fields["expiry"] = c.Expiry;
            if (c.Cvc != "") fields["cvc"] = c.Cvc;
            var id = newId();
            Put(id, new Item
            {
                Kind = Item.KindSecret, Type = Item.Card, Name = name, Fields = fields, Notes = c.Note == "" ? null : c.Note,
                CreatedAt = now, UpdatedAt = now,
            });
            plan.Lines.Add(new Line(Action.Add, id, name, Card.Masked(c.Number)));
        }

        foreach (var pk in p.Passkeys)
        {
            var rp = pk.Fields.GetValueOrDefault("rp_id", "");
            var dup = First(it => it.IsSecret && it.Type == Item.Passkey && it.Field("credential_id") == pk.Fields.GetValueOrDefault("credential_id"));
            if (dup is not null) { plan.Lines.Add(new Line(Action.Skip, dup, pk.Name, rp)); continue; }
            var ctx = First(c => c.IsContext && c.Urls.Any(u => Match.Host(u) == rp)) ?? NewContext(Item.Context(rp, "website", [$"https://{rp}"]));
            var id = newId();
            Put(id, new Item
            {
                Kind = Item.KindSecret, Type = Item.Passkey, Name = pk.Name, Contexts = [ctx], Fields = new(pk.Fields),
                CreatedAt = now, UpdatedAt = now,
            });
            plan.Lines.Add(new Line(Action.Add, id, pk.Name, rp));
        }

        foreach (var n in p.Notes)
        {
            var dup = First(it => it.IsSecret && it.Type == Item.Note && it.Name == n.Name && (it.Notes ?? "") == n.Text);
            if (dup is not null) { plan.Lines.Add(new Line(Action.Skip, dup, n.Name)); continue; }
            var id = newId();
            Put(id, new Item { Kind = Item.KindSecret, Type = Item.Note, Name = n.Name, Notes = n.Text, CreatedAt = now, UpdatedAt = now });
            plan.Lines.Add(new Line(Action.Add, id, n.Name));
        }
        return plan;
    }

    static string? TotpSecret(Item it)
    {
        try { return new Totp(it.Fields).Fields["secret"]; } catch (StoriiException) { return null; } catch (FormatException) { return null; }
    }

    /// <summary>Where a login is used: a web host or an Android package.</summary>
    readonly record struct Site(string Host, string Pkg)
    {
        public bool Empty => Host == "" && Pkg == "";
        public override string ToString() => Pkg != "" ? Pkg : Host;
    }

    static Site SiteOf(Login r)
    {
        if (r.Url.StartsWith("android://", StringComparison.OrdinalIgnoreCase))
        {
            var rest = r.Url["android://".Length..];
            rest = rest[(rest.LastIndexOf('@') + 1)..];
            var slash = rest.IndexOf('/');
            return new Site("", slash >= 0 ? rest[..slash] : rest);
        }
        var h = Match.Host(r.Url);
        if (h != "") return new Site(h, "");
        if (LooksLikeDomain(r.Name)) return new Site(Match.Host(r.Name), "");
        return new Site("", "");
    }

    static bool ContextFor(Item ctx, Site s) =>
        ctx.IsContext && (s.Pkg != "" ? ctx.AndroidPackages.Contains(s.Pkg) : ctx.Urls.Any(u => Match.Host(u) == s.Host));

    static bool LooksLikeDomain(string s)
    {
        if (s.IndexOfAny([' ', '/', '@']) >= 0 || !s.Contains('.')) return false;
        var tld = s[(s.LastIndexOf('.') + 1)..];
        return tld.Length >= 2 && tld.All(c => c is >= 'a' and <= 'z');
    }

    /// <summary>A context for a 2FA code: one whose name matches, or the only website whose host starts with the name
    /// ("GitHub" → github.com). A first label several websites share ("Example": example.com, example.org) links nothing.</summary>
    static string? CodeContext(Dictionary<string, Item> items, string[] names)
    {
        static string Norm(string s) => new(s.ToLowerInvariant().Where(c => c is >= 'a' and <= 'z' or >= '0' and <= '9').ToArray());
        foreach (var n in names)
        {
            var want = Norm(n);
            if (want == "") continue;
            var ids = items.Keys.Order(StringComparer.Ordinal).Where(id => items[id].IsContext).ToList();
            if (ids.FirstOrDefault(id => Norm(items[id].Name) == want) is { } named) return named;
            var byLabel = ids.Where(id => items[id].Urls.Any(u => Norm(Match.Host(u).Split('.')[0]) == want)).Take(2).ToList();
            if (byLabel.Count == 1) return byLabel[0];
        }
        return null;
    }
}
