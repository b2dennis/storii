using Storii.Core;
using Xunit;

namespace Storii.Core.Tests;

/// <summary>The same cases as internal/quick/quick_test.go, so the app and the tray rank alike.</summary>
public class QuickSearchTests
{
    static Dictionary<string, Item> TestVault() => new()
    {
        ["c-gh"] = Item.Context("GitHub", "website", ["https://github.com"]),
        ["c-bank"] = Item.Context("Sparkasse", "website", ["https://banking.sparkasse.de"]),
        ["s-gh"] = With(Item.Secret(Item.Password, "GitHub", new() { ["username"] = "dennis", ["password"] = "pw1" }), "c-gh"),
        ["s-a2fa"] = With(Item.Secret(Item.Totp, "GitHub", new() { ["secret"] = "JBSWY3DPEHPK3PXP", ["account"] = "dennis@example.com" }), "c-gh"),
        ["s-ghtoken"] = With(Item.Secret(Item.ApiKey, "Deploy token", new() { ["key"] = "ghp_x" }), "c-gh"),
        ["s-bank"] = With(Item.Secret(Item.Password, "Online banking", new() { ["username"] = "12345", ["password"] = "pw2" }), "c-bank"),
        ["s-wifi"] = Notes(Item.Secret(Item.Note, "Home wifi"), "hunter2"),
    };

    static Item With(Item it, params string[] ctx) { it.Contexts.AddRange(ctx); return it; }
    static Item Notes(Item it, string n) { it.Notes = n; return it; }

    [Theory]
    [InlineData("", null, "s-ghtoken s-gh s-a2fa s-wifi s-bank")]
    [InlineData("", "s-bank", "s-bank s-ghtoken s-gh s-a2fa s-wifi")]
    [InlineData("git", null, "s-gh s-a2fa s-ghtoken")]
    [InlineData("sparkasse", null, "s-bank")]
    [InlineData("banking.spark", null, "s-bank")]
    [InlineData("wifi", null, "s-wifi")]
    [InlineData("git 2fa", null, "s-a2fa")]
    [InlineData("token", null, "s-ghtoken")]
    [InlineData("12345", null, "s-bank")]
    [InlineData("nothing", null, "")]
    public void Ranking(string q, string? recent, string want)
    {
        var got = QuickSearch.Search(TestVault(), q, recent is null ? null : [recent]).Select(r => r.Id);
        Assert.Equal(want, string.Join(" ", got));
    }

    [Fact]
    public void Rows()
    {
        var r = QuickSearch.Search(TestVault(), "online")[0];
        Assert.Equal("12345 · Sparkasse", r.Subtitle);
        Assert.Equal("https://banking.sparkasse.de", r.Url);
        Assert.False(r.Has2Fa);
        var gh = QuickSearch.Search(TestVault(), "github")[0];
        Assert.Equal("s-gh", gh.Id);
        Assert.True(gh.Has2Fa);
        Assert.Equal("s-a2fa", QuickSearch.Related2Fa(TestVault(), "s-gh"));
        Assert.Null(QuickSearch.Related2Fa(TestVault(), "s-bank"));
    }

    [Fact]
    public void TotpStatusAndRecent()
    {
        var (code, left) = QuickSearch.TotpStatus(TestVault()["s-a2fa"], DateTimeOffset.FromUnixTimeSeconds(59));
        Assert.Equal(7, code.Length);
        Assert.Equal(' ', code[3]);
        Assert.Equal(1, left);
        Assert.Equal(["a", "b"], QuickSearch.Recent(QuickSearch.Recent(QuickSearch.Recent([], "a"), "b"), "a"));
    }
}
