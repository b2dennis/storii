using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using Storii.Core;
using Xunit;

namespace Storii.Core.Tests;

/// <summary>testdata/import, shared with internal/importer and the Android and iOS tests.</summary>
public class ImportTests
{
    static string Text(string name) => File.ReadAllText(Path.Combine(TestData.Dir(), "import", name));
    static string S(JsonNode? o, string k) => o?[k]?.ToString() ?? "";

    static Dictionary<string, Item> Existing(JsonNode cases) =>
        cases["existing"]!.AsObject().ToDictionary(p => p.Key, p => TestData.ItemOf(p.Value));

    static Dictionary<string, Item> With(Dictionary<string, Item> existing, Import.Plan plan)
    {
        var all = new Dictionary<string, Item>(existing);
        foreach (var (id, it) in plan.Writes) all[id] = it;
        return all;
    }

    [Fact]
    public void GoogleCsv()
    {
        var cases = TestData.Load("import/cases.json");
        var parsed = Import.Logins(Text("google.csv"));
        Assert.Equal(Import.Kind.Logins, Import.Detect(Text("google.csv")));
        var existing = Existing(cases);
        var want = cases["rows"]!.AsArray();
        Assert.Equal(want.Count, parsed.Logins.Count);
        var n = 0;
        var plan = Import.Build(existing, parsed, () => $"new-{++n}");
        for (var i = 0; i < want.Count; i++)
        {
            var w = want[i]!;
            var got = plan.Lines[i];
            var row = $"row {i + 1}";
            Assert.True(S(w, "action") == got.Action.ToString().ToLowerInvariant(), row);
            if (got.Action == Import.Action.Username)
            {
                Assert.Equal(S(w, "id"), got.Id);
                Assert.Equal(S(w, "username"), plan[got.Id!]!.Field("username"));
            }
            else if (got.Action == Import.Action.Add)
            {
                var it = plan[got.Id!]!;
                Assert.Equal((S(w, "name"), S(w, "username"), S(w, "password"), S(w, "notes")), (it.Name, it.Field("username"), it.Field("password"), it.Notes ?? ""));
                Assert.Equal(w["differs"]?.GetValue<bool>() ?? false, got.Differs);
                if (w["context"] is not null) Assert.Equal([S(w, "context")], it.Contexts);
                else if (w["new_context"] is JsonObject nc)
                {
                    var c = plan[Assert.Single(it.Contexts)]!;
                    var wc = Item.Parse(new JsonObject(nc.Select(p => KeyValuePair.Create(p.Key, p.Value?.DeepClone()))) { ["kind"] = "context" }.ToJsonString());
                    Assert.Equal((wc.Name, wc.ContextType, string.Join(" ", wc.Urls), string.Join(" ", wc.AndroidPackages)),
                        (c.Name, c.ContextType, string.Join(" ", c.Urls), string.Join(" ", c.AndroidPackages)));
                }
                else Assert.Empty(it.Contexts);
            }
        }
        var again = Import.Build(With(existing, plan), parsed, () => $"again-{++n}");
        Assert.Empty(again.Writes);
    }

    [Theory]
    [InlineData("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://github.com\",\"dennis\",\"pw\",,\"https://github.com\",\"{x}\"\n")]
    [InlineData("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,GitHub,,,0,https://github.com,dennis,pw,\n")]
    [InlineData("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nGitHub,https://github.com,dennis,pw,,false,false,,\n")]
    public void OtherCsvExports(string csv)
    {
        var r = Assert.Single(Import.Logins("﻿" + csv).Logins);
        Assert.Equal(("https://github.com", "dennis", "pw"), (r.Url, r.Username, r.Password));
    }

    [Fact]
    public void NotACsvExport() => Assert.Throws<Import.NotAnExport>(() => Import.Logins("a,b\n1,2\n"));

    [Fact]
    public void Authy()
    {
        var data = Text("authy.json");
        var cases = TestData.Load("import/authy-cases.json");
        Assert.Equal(Import.Kind.Authy, Import.Detect(data));
        Assert.Throws<Import.NeedPassword>(() => Import.Otp(data, null));
        Assert.Throws<Import.WrongPassword>(() => Import.Otp(data, "wrong"));
        var parsed = Import.Read(Encoding.UTF8.GetBytes(data), S(cases, "password"));
        Assert.Empty(parsed.Failed);
        var want = cases["tokens"]!.AsArray();
        Assert.Equal(want.Count, parsed.Codes.Count);
        for (var i = 0; i < want.Count; i++)
        {
            var w = want[i]!;
            var r = parsed.Codes[i];
            Assert.Equal((S(w, "name"), S(w, "issuer"), S(w, "account"), S(w, "secret"), S(w, "digits")),
                (r.Name, r.Totp.Issuer, r.Totp.Account, r.Totp.Fields["secret"], r.Totp.Digits.ToString()));
        }
        var existing = new Dictionary<string, Item> { ["ctx-gh"] = Item.Context("github.com", "website", ["https://github.com"]) };
        var n = 0;
        var plan = Import.Build(existing, parsed, () => $"new-{++n}");
        for (var i = 0; i < want.Count; i++)
        {
            var w = want[i]!;
            var l = plan.Lines[i];
            if (w["duplicate_of"] is { } dup)
            {
                Assert.Equal(Import.Action.Skip, l.Action);
                Assert.Equal(plan.Lines[dup.GetValue<int>()].Id, l.Id);
            }
            else
            {
                Assert.Equal(Import.Action.Add, l.Action);
                Assert.Equal(w["context"] is null ? [] : [S(w, "context")], plan[l.Id!]!.Contexts);
            }
        }
        Assert.Equal(0, Import.Build(With(existing, plan), parsed, () => "x").Count(Import.Action.Add));
    }

    [Fact]
    public void OtpauthList()
    {
        const string text = "otpauth://totp/GitHub:dennis?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n  otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQ&digits=8\nnot a uri\notpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1\n";
        Assert.Equal(Import.Kind.Otp, Import.Detect(text));
        var p = Import.Otp(text, null);
        Assert.Equal(["GitHub", "Example"], p.Codes.Select(c => c.Name));
        Assert.Equal(("dennis", 8), (p.Codes[0].Totp.Account, p.Codes[1].Totp.Digits));
        Assert.Single(p.Failed);
    }

    /// <summary>Imports a whole-vault export into the vault of the cases file and compares the plan with its lines.</summary>
    static void CheckCases(Import.Parsed parsed, string casesFile)
    {
        var cases = TestData.Load("import/" + casesFile);
        var privateKey = S(TestData.Load("passkey.json")["passkey"], "private_key");
        Assert.Equal(cases["failed"]!.AsArray().Select(f => f!.ToString()), parsed.Failed.Select(f => f.Split(" (")[0]));
        var existing = Existing(cases);
        var n = 0;
        var plan = Import.Build(existing, parsed, () => $"new-{++n}");
        var want = cases["lines"]!.AsArray();
        Assert.Equal(want.Count, plan.Lines.Count);
        for (var i = 0; i < want.Count; i++)
        {
            var w = want[i]!;
            var got = plan.Lines[i];
            Assert.Equal((S(w, "action"), S(w, "id"), S(w, "name")), (got.Action.ToString().ToLowerInvariant(), got.Id, got.Name));
            if (S(w, "action") != "add") continue;
            var it = plan[got.Id!]!;
            var fields = new Dictionary<string, string>(it.Fields);
            if (it.Type == Item.Passkey)
            {
                Assert.Equal(privateKey, fields["private_key"]);
                fields.Remove("private_key");
            }
            Assert.Equal(S(w, "type"), it.Type);
            Assert.Equal(S(w, "notes"), it.Notes ?? "");
            Assert.Equal(w["contexts"]?.AsArray().Select(c => c!.ToString()) ?? [], it.Contexts);
            Assert.Equal(w["fields"] is { } wf ? TestData.Strings(wf).OrderBy(p => p.Key) : [], fields.OrderBy(p => p.Key));
        }
        var newContexts = cases["new_contexts"]!.AsObject();
        foreach (var (id, e) in newContexts)
        {
            var wc = TestData.ItemOf(e);
            var c = plan[id]!;
            Assert.Equal((wc.Name, wc.ContextType, string.Join(" ", wc.Urls)), (c.Name, c.ContextType, string.Join(" ", c.Urls)));
        }
        Assert.Equal(want.Count(w => S(w, "action") == "add") + newContexts.Count, plan.Writes.Count);
        Assert.Empty(Import.Build(With(existing, plan), parsed, () => "x").Writes);
    }

    [Fact]
    public void Bitwarden()
    {
        var text = Text("bitwarden.json");
        Assert.Equal(Import.Kind.Bitwarden, Import.Detect(text));
        CheckCases(Import.Bitwarden(text), "bitwarden-cases.json");
        const string enc = """{"encrypted": true, "passwordProtected": true, "data": "2.abc"}""";
        Assert.Equal(Import.Kind.Bitwarden, Import.Detect(enc));
        Assert.Throws<Import.EncryptedBitwarden>(() => Import.Bitwarden(enc));
        Assert.Equal(Import.Kind.Logins, Import.Detect("""{"services": []}"""));
    }

    [Fact]
    public void OnePassword()
    {
        var text = Text("1password.json");
        Assert.Equal(Import.Kind.OnePassword, Import.Detect(text));
        CheckCases(Import.OnePassword(text), "1password-cases.json");

        var zip = new MemoryStream();
        using (var z = new ZipArchive(zip, ZipArchiveMode.Create, true))
        {
            using (var s = z.CreateEntry("export.attributes").Open()) s.Write("{}"u8);
            using (var s = z.CreateEntry("files/big.bin").Open()) s.Write(new byte[1 << 20]);
            using (var s = z.CreateEntry("export.data").Open()) s.Write(Encoding.UTF8.GetBytes(text));
        }
        CheckCases(Import.Read(zip.ToArray()), "1password-cases.json");
        var other = new MemoryStream();
        using (var z = new ZipArchive(other, ZipArchiveMode.Create, true)) z.CreateEntry("a.txt");
        Assert.Throws<Import.NotAnExport>(() => Import.Read(other.ToArray()));
    }
}
