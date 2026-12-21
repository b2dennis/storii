using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Storii.Core;

namespace Storii.App;

/// <summary>An item read-only: every field with copy (and reveal for secrets), its live 2FA code, websites, history.</summary>
public sealed class ItemDetail : UserControl
{
    readonly string id;
    readonly Item it;
    readonly VaultPage page;
    readonly List<(Item Totp, TextBlock Code, ProgressRing Ring)> codes = [];

    static Vault Vault => App.Current.Vault;
    static MainWindow Win => App.Current.Window;

    public ItemDetail(string id, Item it, VaultPage page)
    {
        this.id = id;
        this.it = it;
        this.page = page;
        var body = new StackPanel { Spacing = 16 };
        body.Children.Add(Header());
        if (it.IsSecret) Secret(body);
        else Context(body);
        if (it.IsSecret && it.Type != Item.Note && !string.IsNullOrEmpty(it.Notes)) body.Children.Add(Section("Notes", NotesText(it.Notes)));
        if (it.Custom.Count > 0)
        {
            var c = Ui.Stack(4);
            foreach (var f in it.Custom) c.Children.Add(Field(f.Name, f.Value, f.Hidden, f.Name));
            body.Children.Add(Section("More fields", c));
        }
        if (it.History.Count > 0) body.Children.Add(History());
        var meta = new List<string>();
        if (Ui.When(it.CreatedAt) is { Length: > 0 } c1) meta.Add("Created " + c1);
        if (Ui.When(it.UpdatedAt) is { Length: > 0 } u1) meta.Add("changed " + u1);
        if (meta.Count > 0) body.Children.Add(Ui.Caption(string.Join(", ", meta) + "."));
        Content = Ui.Scroll(body, 760, 28);
        Tick();
    }

    UIElement Header()
    {
        var icon = new Border
        {
            Width = 48, Height = 48, CornerRadius = new CornerRadius(10), Background = Ui.Brush("AccentFillColorDefaultBrush"),
            Child = new FontIcon { Glyph = Ui.Glyph(it.IsContext ? it.ContextType : it.Type), FontSize = 22, Foreground = Ui.Brush("TextOnAccentFillColorPrimaryBrush") },
        };
        var what = it.IsContext ? Item.TypeLabel(it.ContextType) switch { "website" => "Website", "app" => "App", var o => char.ToUpper(o[0]) + o[1..] } : Item.TypeLabel(it.Type);
        if (Vault.ShareOf(id) is { } s) what += " · shared in " + s.Name;
        var title = Ui.Stack(2, Ui.Title(it.Name), Ui.Caption(what));
        title.VerticalAlignment = VerticalAlignment.Center;
        var edit = Ui.Button("Edit", G.Edit, () => page.Edit(id));
        var more = new Button { Content = Ui.Icon(G.More, 14), Flyout = page.ItemMenu(id) };
        ToolTipService.SetToolTip(more, "More");
        var g = Ui.Columns((Ui.Auto, icon), (Ui.Star, title), (Ui.Auto, Ui.Row(8, edit, more)));
        g.ColumnSpacing = 14;
        return g;
    }

    void Secret(StackPanel body)
    {
        var f = Ui.Stack(4);
        switch (it.Type)
        {
            case Item.Password:
                f.Children.Add(Field("Username", it.Field("username"), false, "username", secretCopy: false));
                f.Children.Add(Field("Password", it.Field("password"), true, "password"));
                if (it.Field("password") is { Length: > 0 } pw && PasswordHealth.IsWeak(pw)) f.Children.Add(Warn("This password is weak. Generate a new one with Edit."));
                break;
            case Item.Totp:
                f.Children.Add(Code(it, "Code"));
                f.Children.Add(Field("Issuer", it.Field("issuer"), false, null));
                f.Children.Add(Field("Account", it.Field("account"), false, "account", secretCopy: false));
                f.Children.Add(Field("Secret key", it.Field("secret"), true, "secret key"));
                var t = new Totp(it.Fields);
                if (t.Algorithm != "SHA1" || t.Digits != 6 || t.Period != 30)
                    f.Children.Add(Ui.Caption($"{t.Algorithm}, {t.Digits} digits, every {t.Period} s"));
                break;
            case Item.ApiKey:
                f.Children.Add(Field("Key ID", it.Field("key_id"), false, "key ID", secretCopy: false));
                f.Children.Add(Field("Key", it.Field("key"), true, "API key"));
                break;
            case Item.Card:
                f.Children.Add(Field("Cardholder", it.Field("cardholder"), false, "cardholder", secretCopy: false));
                var number = it.Field("number");
                f.Children.Add(Field(Card.DisplayBrand(number) is { Length: > 0 } b ? $"Number ({b})" : "Number", number, true, "card number", copyValue: Card.Digits(number), masked: Card.Masked(number)));
                f.Children.Add(Field("Expires", it.Field("expiry"), false, "expiry date", secretCopy: false));
                f.Children.Add(Field("Security code", it.Field("cvc"), true, "security code"));
                break;
            case Item.Note:
                f.Children.Add(NotesText(it.Notes ?? ""));
                f.Children.Add(Ui.Row(8, Ui.Button("Copy note", G.Copy, () => Win.Copy(id, "note", it.Notes ?? ""))));
                break;
            case Item.Passkey:
                f.Children.Add(Field("Username", it.Field("user_name"), false, "username", secretCopy: false));
                f.Children.Add(Ui.Caption("Signs you in with the storii browser extension, the Android app or the Windows passkey provider. The private key never leaves storii."));
                break;
        }
        body.Children.Add(Ui.Card(f));

        // A login's 2FA code, from the 2FA secret on the same website.
        if (it.Type == Item.Password && Vault.Related2Fa(id) is { } tid && Vault.Get(tid) is { } tot)
            body.Children.Add(Section("2FA", Ui.Card(Code(tot, tot.Name, tid))));

        var sites = it.Contexts.Select(c => (Id: c, Item: Vault.Get(c))).Where(c => c.Item is not null).ToList();
        if (sites.Count > 0)
        {
            var w = Ui.Stack(4);
            foreach (var (cid, c) in sites) w.Children.Add(SiteRow(cid, c!));
            body.Children.Add(Section("Used on", w));
        }
    }

    void Context(StackPanel body)
    {
        if (it.Urls.Count > 0)
        {
            var u = Ui.Stack(4);
            foreach (var url in it.Urls)
            {
                var open = Ui.IconButton(G.Open, "Open", () => Launch(url));
                var copy = Ui.IconButton(G.Copy, "Copy", () => { Copier.Copy(url, secret: false); Win.Toast("Copied the address."); });
                u.Children.Add(Ui.Columns((Ui.Star, Ui.Text(url, "BodyTextBlockStyle", wrap: false, selectable: true)), (Ui.Auto, Ui.Row(0, open, copy))));
            }
            body.Children.Add(Section(it.ContextType == "app" ? "Addresses" : "Websites", Ui.Card(u)));
        }
        if (it.AndroidPackages.Count > 0) body.Children.Add(Section("Android apps", Ui.Card(Ui.Text(string.Join("\n", it.AndroidPackages), selectable: true))));
        if (!string.IsNullOrEmpty(it.Notes)) body.Children.Add(Section("Notes", NotesText(it.Notes)));
        var linked = Vault.Secrets().Where(e => e.Item.Contexts.Contains(id)).ToList();
        var l = Ui.Stack(4);
        foreach (var e in linked)
        {
            var b = new HyperlinkButton { Content = Ui.Label(Ui.Glyph(e.Item.Type), e.Item.Name + (QuickSearch.Username(e.Item) is { Length: > 0 } u ? "  ·  " + u : "")) };
            b.Click += (_, _) => page.Open(e.Id);
            l.Children.Add(b);
        }
        if (linked.Count == 0) l.Children.Add(Ui.Body("No secrets use this yet. Link one from its editor.", secondary: true));
        body.Children.Add(Section("Secrets", l));
    }

    UIElement SiteRow(string cid, Item c)
    {
        var link = new HyperlinkButton { Content = Ui.Label(Ui.Glyph(c.ContextType), c.Name), Padding = new Thickness(4, 2, 4, 2) };
        link.Click += (_, _) => page.Open(cid);
        var row = new List<(GridLength, UIElement?)> { (Ui.Star, link) };
        if (c.Urls.FirstOrDefault() is { } url)
        {
            var host = Ui.Caption(Match.Host(url));
            host.VerticalAlignment = VerticalAlignment.Center;
            row.Add((Ui.Auto, host));
            row.Add((Ui.Auto, Ui.IconButton(G.Open, "Open " + url, () => Launch(url))));
        }
        return Ui.Columns(row.ToArray());
    }

    static void Launch(string url)
    {
        if (!url.Contains("://")) url = "https://" + url;
        if (Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "http" or "https")
            _ = Windows.System.Launcher.LaunchUriAsync(u);
    }

    static UIElement Section(string title, UIElement content)
    {
        var t = Ui.Strong(title);
        return Ui.Stack(8, t, content);
    }

    static TextBlock NotesText(string s) => new() { Text = s, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true, Style = Ui.Style("BodyTextBlockStyle") };

    static UIElement Warn(string message)
    {
        var w = Ui.Row(6, Ui.Icon(G.Warning, 12), Ui.Caption(message));
        ((FontIcon)w.Children[0]).Foreground = Ui.Brush("SystemFillColorCautionBrush");
        w.Margin = new Thickness(0, 2, 0, 4);
        return w;
    }

    /// <summary>A labelled value with copy, and reveal when it's secret.</summary>
    UIElement Field(string label, string value, bool hidden, string? what, bool secretCopy = true, string? copyValue = null, string? masked = null)
    {
        if (value == "") return new StackPanel();
        var shown = masked ?? "••••••••••";
        var text = Ui.Text(hidden ? shown : value, "BodyTextBlockStyle", wrap: true, selectable: !hidden);
        if (hidden) text.FontFamily = Ui.Mono;
        var buttons = Ui.Row(0);
        if (hidden)
        {
            Button? reveal = null;
            reveal = Ui.IconButton(G.Show, "Show", () =>
            {
                var on = text.Text == shown;
                text.Text = on ? value : shown;
                text.IsTextSelectionEnabled = on;
                ((FontIcon)reveal!.Content).Glyph = on ? G.Hide : G.Show;
                ToolTipService.SetToolTip(reveal, on ? "Hide" : "Show");
            });
            buttons.Children.Add(reveal);
        }
        if (what is not null)
        {
            buttons.Children.Add(Ui.IconButton(G.Copy, "Copy " + what, () =>
            {
                if (secretCopy) Win.Copy(id, what, copyValue ?? value);
                else
                {
                    Copier.Copy(copyValue ?? value, secret: false);
                    Win.Toast($"Copied the {what}.");
                }
            }));
        }
        var g = Ui.Columns((Ui.Star, Ui.Stack(2, Ui.Caption(label), text)), (Ui.Auto, buttons));
        g.Padding = new Thickness(0, 4, 0, 4);
        return g;
    }

    /// <summary>A live 2FA code with its countdown. Click to copy.</summary>
    UIElement Code(Item totp, string label, string? totpId = null)
    {
        var code = Ui.Text("", "TitleLargeTextBlockStyle", wrap: false);
        code.FontFamily = Ui.Mono;
        var ring = new ProgressRing { IsIndeterminate = false, Width = 28, Height = 28, Minimum = 0, Maximum = 100, VerticalAlignment = VerticalAlignment.Center };
        codes.Add((totp, code, ring));
        var copy = Ui.Button("Copy", G.Copy, () => Win.Copy(totpId ?? id, "2FA code", totp.SecretValue()));
        copy.VerticalAlignment = VerticalAlignment.Center;
        var texts = Ui.Stack(0, Ui.Caption(label), code);
        var g = Ui.Columns((Ui.Star, texts), (Ui.Auto, ring), (Ui.Auto, copy));
        g.ColumnSpacing = 12;
        return g;
    }

    public void Tick()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var (t, code, ring) in codes)
        {
            var (c, left) = QuickSearch.TotpStatus(t, now);
            code.Text = c == "" ? "invalid secret" : c;
            var period = int.TryParse(t.Field("period"), out var p) && p > 0 ? p : 30;
            ring.Value = 100.0 * left / period;
            ToolTipService.SetToolTip(ring, $"{left} s left");
        }
    }

    UIElement History()
    {
        var h = Ui.Stack(4);
        foreach (var e in it.History.AsEnumerable().Reverse())
        {
            var label = (e.Field == "key" ? "API key" : "Password") + (Ui.When(e.ChangedAt) is { Length: > 0 } w ? ", until " + w : "");
            h.Children.Add(Field(label, e.Value, true, "old " + (e.Field == "key" ? "API key" : "password")));
        }
        return new Expander { Header = $"Earlier values ({it.History.Count})", Content = h, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch };
    }
}
