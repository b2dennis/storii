using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Storii.Core;

namespace Storii.App;

/// <summary>Weak and reused passwords, and (when asked) which ones appeared in known breaches. The breach check sends
/// only the first five characters of each password's SHA-1 to haveibeenpwned.com.</summary>
public sealed class HealthView : UserControl, IRefresh
{
    readonly Action<string> open;
    Dictionary<string, int>? pwned;
    bool checking;

    static Vault Vault => App.Current.Vault;

    public HealthView(Action<string> open)
    {
        this.open = open;
        Refresh();
    }

    public void Refresh()
    {
        var body = Ui.Stack(12, Ui.Title("Password health"));
        var report = PasswordHealth.Check(Vault.Items);
        var passwords = PasswordHealth.Passwords(Vault.Items);
        var leaked = pwned?.Where(p => p.Value > 0 && passwords.ContainsKey(p.Key)).Select(p => p.Key).ToList() ?? [];
        var bad = report.Weak.Count + report.Reused.Sum(g => g.Count) + leaked.Count;
        body.Children.Add(Ui.Body(passwords.Count == 0 ? "No passwords yet." : bad == 0 && pwned is not null
            ? $"All {passwords.Count} passwords look good."
            : $"{passwords.Count} passwords checked.", secondary: true));

        var check = Ui.Button(pwned is null ? "Check for breaches" : "Check again", G.Shield, () => _ = Pwned(passwords.Values.Distinct().ToList()));
        check.IsEnabled = !checking && passwords.Count > 0;
        body.Children.Add(Ui.SettingRow(G.Shield, "Breached passwords",
            "Asks haveibeenpwned.com with only the first 5 characters of each password's hash; the passwords never leave this PC.",
            checking ? new ProgressRing { IsActive = true, Width = 24, Height = 24 } : check));

        if (pwned is not null)
            body.Children.Add(Group("Found in breaches", "Change these first: they're on lists attackers try.", leaked.Select(id => (id, $"seen {pwned[id]:N0} times")).ToList()));
        body.Children.Add(Group("Reused", "The same password on several sites: one breach opens them all.",
            report.Reused.SelectMany((g, i) => g.Select(id => (id, $"group {i + 1}, used {g.Count} times"))).ToList()));
        body.Children.Add(Group("Weak", "Short or predictable. Generate a new one in the editor.", report.Weak.Select(id => (id, "")).ToList()));
        Content = Ui.Scroll(body, 860, 28);
    }

    UIElement Group(string title, string why, List<(string Id, string Note)> rows)
    {
        var s = Ui.Stack(4, Ui.Strong($"{title} ({rows.Count})"), Ui.Caption(why));
        s.Margin = new Thickness(0, 12, 0, 0);
        if (rows.Count == 0) s.Children.Add(Ui.Body("None.", secondary: true));
        foreach (var (id, note) in rows)
        {
            if (Vault.Get(id) is not { } it) continue;
            var b = new HyperlinkButton { Content = it.Name + (it.Field("username") is { Length: > 0 } u ? "  ·  " + u : "") + (note != "" ? "  —  " + note : "") };
            b.Click += (_, _) => open(id);
            s.Children.Add(b);
        }
        return s;
    }

    async Task Pwned(List<string> passwords)
    {
        checking = true;
        Refresh();
        try
        {
            var counts = await PasswordHealth.Pwned(passwords);
            var byId = PasswordHealth.Passwords(Vault.Items);
            pwned = byId.ToDictionary(p => p.Key, p => counts.GetValueOrDefault(p.Value));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or StoriiException)
        {
            App.Current.Window.Toast("Couldn't reach haveibeenpwned.com: " + e.Message, error: true);
        }
        finally { checking = false; }
        Refresh();
    }
}
