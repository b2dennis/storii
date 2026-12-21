using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Storii.Core;

namespace Storii.App;

/// <summary>Adds or edits an item. Saving mirrors the other clients: card numbers are checked and kept as digits,
/// 2FA secrets accept an otpauth:// link, empty custom fields go, and a website added while editing a shared secret
/// is created in the same share.</summary>
public sealed class ItemEditor : UserControl
{
    readonly string? id;
    readonly Item orig;
    readonly Action<string?> done;
    readonly TextBox name;
    readonly Dictionary<string, Control> f = [];
    readonly TextBox notes;
    readonly StackPanel custom = Ui.Stack(8);
    readonly List<(TextBox Name, TextBox Value, CheckBox Hidden, UIElement Row)> customRows = [];
    readonly StackPanel chips = new() { Orientation = Orientation.Horizontal, Spacing = 6 };
    readonly List<string> linked = [];
    readonly List<(string Id, Item Item)> newSites = [];
    readonly AutoSuggestBox addSite = new() { PlaceholderText = "Add a website or app: pick one or type an address", QueryIcon = new SymbolIcon(Symbol.Add) };
    readonly ComboBox? place;
    readonly TextBlock error = Ui.Error();
    readonly Button save = Ui.Button("Save", G.Save, accent: true);
    // Contexts: addresses and Android packages, one per line.
    readonly ComboBox? contextType;
    readonly TextBox? urls, packages;

    static Vault Vault => App.Current.Vault;

    public ItemEditor(string? id, Item item, string? share, Action<string?> done)
    {
        this.id = id;
        orig = item;
        this.done = done;
        var body = Ui.Stack(16);
        var it = item.Clone();
        var kind = it.IsContext ? "website or app" : Item.TypeLabel(it.Type).ToLowerInvariant();
        body.Children.Add(Ui.Title(id is null ? $"New {kind}" : $"Edit {it.Name}"));
        name = Ui.TextBox("Name", it.Name, it.IsContext ? "GitHub" : it.Type == Item.Card ? "Visa (left empty: brand and last digits)" : "");
        var fields = Ui.Stack(12, name);

        if (it.IsContext)
        {
            contextType = Ui.Combo("Kind", [("website", "Website"), ("app", "App"), ("other", "Other")], it.ContextType ?? "website");
            urls = Ui.TextBox("Addresses, one per line", string.Join("\n", it.Urls), "github.com", multiline: true);
            packages = Ui.TextBox("Android app packages, one per line", string.Join("\n", it.AndroidPackages), "com.github.android", multiline: true);
            fields.Children.Add(contextType);
            fields.Children.Add(urls);
            fields.Children.Add(packages);
        }
        else
        {
            switch (it.Type)
            {
                case Item.Password:
                    fields.Children.Add(Text("username", "Username or email", it));
                    var pw = Secret("password", "Password", it);
                    var strength = Ui.Caption("");
                    void Rate() => strength.Text = pw.Password == "" ? "" : PasswordHealth.IsWeak(pw.Password) ? "Weak: easy to guess." : "Strong.";
                    pw.PasswordChanged += (_, _) => Rate();
                    Rate();
                    var gen = Ui.Button("Generate", G.Dice, () => _ = Generate(pw));
                    gen.VerticalAlignment = VerticalAlignment.Bottom;
                    fields.Children.Add(Ui.Columns((Ui.Star, pw), (Ui.Auto, gen)));
                    fields.Children.Add(strength);
                    if (id is null) Loaded += (_, _) => { if (pw.Password == "") pw.Password = Crypto.GeneratePassword(App.Current.Settings.GeneratorLength, App.Current.Settings.GeneratorSymbols); };
                    break;
                case Item.Totp:
                    var secret = Text("secret", "Secret key, or an otpauth:// link", it, mono: true);
                    fields.Children.Add(secret);
                    fields.Children.Add(Ui.Caption("Copy the key or the setup link from the site's 2FA page (often under \"can't scan the code?\")."));
                    fields.Children.Add(Ui.Columns((Ui.Star, Text("issuer", "Issuer", it)), (Ui.Star, Text("account", "Account", it))));
                    var alg = Ui.Combo("Algorithm", [("SHA1", "SHA-1"), ("SHA256", "SHA-256"), ("SHA512", "SHA-512")], it.Field("algorithm") is { Length: > 0 } a ? a : "SHA1");
                    var digits = new NumberBox { Header = "Digits", Value = int.TryParse(it.Field("digits"), out var d) ? d : 6, Minimum = 6, Maximum = 10, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
                    var period = new NumberBox { Header = "Seconds", Value = int.TryParse(it.Field("period"), out var p) ? p : 30, Minimum = 1, Maximum = 300, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
                    f["algorithm"] = alg;
                    f["digits"] = digits;
                    f["period"] = period;
                    var adv = Ui.Columns((Ui.Star, alg), (Ui.Star, digits), (Ui.Star, period));
                    var exp = new Expander { Header = "Advanced (rarely needed)", Content = adv, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch };
                    exp.IsExpanded = it.Field("algorithm") is not ("" or "SHA1") || digits.Value != 6 || period.Value != 30;
                    fields.Children.Add(exp);
                    break;
                case Item.ApiKey:
                    fields.Children.Add(Text("key_id", "Key ID (optional)", it, mono: true));
                    fields.Children.Add(Secret("key", "Key", it));
                    break;
                case Item.Card:
                    fields.Children.Add(Text("cardholder", "Cardholder", it));
                    fields.Children.Add(Text("number", "Card number", it, mono: true));
                    fields.Children.Add(Ui.Columns((Ui.Star, Text("expiry", "Expires (MM/YY)", it)), (Ui.Star, Secret("cvc", "Security code", it))));
                    break;
                case Item.Passkey:
                    fields.Children.Add(Ui.Caption("A passkey's key can't be edited; rename it or change its websites and notes."));
                    break;
            }
        }
        notes = Ui.TextBox(it.Type == Item.Note ? "Note" : "Notes", it.Notes ?? "", multiline: true);
        if (it.Type == Item.Note) notes.MinHeight = 240;
        fields.Children.Add(notes);
        body.Children.Add(Ui.Card(fields));

        if (it.IsSecret)
        {
            // Websites and apps this secret is for.
            linked.AddRange(it.Contexts.Where(c => Vault.Get(c) is not null));
            addSite.TextChanged += (s, e) =>
            {
                if (e.Reason != AutoSuggestionBoxTextChangeReason.UserInput) return;
                var q = s.Text.Trim();
                s.ItemsSource = q == "" ? null : Vault.Contexts()
                    .Where(c => !linked.Contains(c.Id) && (c.Item.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || c.Item.Urls.Any(u => u.Contains(q, StringComparison.OrdinalIgnoreCase))))
                    .Take(8).Select(c => new SiteChoice(c.Id, c.Item.Name + (c.Item.Urls.FirstOrDefault() is { } u ? "  ·  " + Match.Host(u) : ""))).ToList();
            };
            addSite.QuerySubmitted += (s, e) =>
            {
                if (e.ChosenSuggestion is SiteChoice c) Link(c.Id);
                else if (e.QueryText.Trim() is { Length: > 0 } q)
                {
                    var existing = Vault.Contexts().FirstOrDefault(c => string.Equals(c.Item.Name, q, StringComparison.OrdinalIgnoreCase) || c.Item.Urls.Any(u => Match.Host(u) == Match.Host(q) && Match.Host(q) != ""));
                    if (existing is not null) Link(existing.Id);
                    else NewSite(q);
                }
                s.Text = "";
                s.ItemsSource = null;
            };
            var sites = Ui.Stack(8, new ScrollViewer { Content = chips, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled }, addSite);
            body.Children.Add(Ui.Stack(8, Ui.Strong("Websites & apps"), Ui.Card(sites)));
            Chips();

            foreach (var c in it.Custom) AddCustom(c);
            var add = Ui.Button("Add a field", G.Add, () => AddCustom(new CustomField("", "")));
            body.Children.Add(Ui.Stack(8, Ui.Strong("More fields"), Ui.Card(Ui.Stack(8, custom, add))));
        }

        // Where a new item goes: the personal vault or a share.
        if (id is null && Vault.Shares().Count > 0)
        {
            var opts = new List<(string, string)> { ("", "My vault") };
            opts.AddRange(Vault.Shares().Select(s => (s.Id, "Share: " + s.Name)));
            place = Ui.Combo("Save in", opts, share ?? "");
            body.Children.Add(place);
        }

        save.Click += (_, _) => _ = Save();
        var cancel = Ui.Button("Cancel", G.Cancel, () => done(null));
        body.Children.Add(error);
        body.Children.Add(Ui.Row(8, save, cancel));

        var esc = new KeyboardAccelerator { Key = Windows.System.VirtualKey.Escape };
        esc.Invoked += (snd, e) => { e.Handled = true; done(null); };
        var ctrlS = new KeyboardAccelerator { Key = Windows.System.VirtualKey.S, Modifiers = Windows.System.VirtualKeyModifiers.Control };
        ctrlS.Invoked += (snd, e) => { e.Handled = true; _ = Save(); };
        KeyboardAccelerators.Add(esc);
        KeyboardAccelerators.Add(ctrlS);
        KeyboardAcceleratorPlacementMode = Microsoft.UI.Xaml.Input.KeyboardAcceleratorPlacementMode.Hidden;
        Content = Ui.Scroll(body, 760, 28);
        Loaded += (_, _) => name.Focus(FocusState.Programmatic);
    }

    sealed record SiteChoice(string Id, string Label)
    {
        public override string ToString() => Label;
    }

    TextBox Text(string key, string header, Item it, bool mono = false)
    {
        var t = Ui.TextBox(header, it.Field(key), mono: mono);
        f[key] = t;
        return t;
    }

    PasswordBox Secret(string key, string header, Item it)
    {
        var p = new PasswordBox { Header = Ui.PlainHeader(header), Password = it.Field(key), PasswordRevealMode = PasswordRevealMode.Peek, FontFamily = Ui.Mono };
        f[key] = p;
        return p;
    }

    string Value(string key) => f.GetValueOrDefault(key) switch
    {
        TextBox t => t.Text.Trim(),
        PasswordBox p => p.Password,
        ComboBox c => c.Selected(),
        NumberBox n => double.IsNaN(n.Value) ? "" : ((int)n.Value).ToString(System.Globalization.CultureInfo.InvariantCulture),
        _ => "",
    };

    async Task Generate(PasswordBox target)
    {
        var pw = await Dialogs.Generator(use: true);
        if (pw is not null) target.Password = pw;
    }

    void AddCustom(CustomField c)
    {
        var n = Ui.TextBox("", c.Name, "Name");
        var v = Ui.TextBox("", c.Value, "Value");
        var h = new CheckBox { Content = "Hidden", IsChecked = c.Hidden, MinWidth = 0 };
        Grid? row = null;
        var remove = Ui.IconButton(G.Delete, "Remove", () =>
        {
            custom.Children.Remove(row);
            customRows.RemoveAll(r => r.Row == row);
        });
        row = Ui.Columns((new GridLength(1, GridUnitType.Star), n), (new GridLength(2, GridUnitType.Star), v), (Ui.Auto, h), (Ui.Auto, remove));
        customRows.Add((n, v, h, row));
        custom.Children.Add(row);
        if (c.Name == "") n.Focus(FocusState.Programmatic);
    }

    void Link(string cid)
    {
        if (!linked.Contains(cid)) linked.Add(cid);
        Chips();
    }

    /// <summary>A website typed in that doesn't exist yet: created with the secret.</summary>
    void NewSite(string text)
    {
        var host = Match.Host(text);
        var looksLikeAddress = host != "" && (text.Contains('.') || text.Contains("://"));
        var c = Item.Context(looksLikeAddress ? host : text, "website", looksLikeAddress ? [text.Contains("://") ? text : "https://" + host] : []);
        var cid = Vault.NewId();
        newSites.Add((cid, c));
        linked.Add(cid);
        Chips();
    }

    void Chips()
    {
        chips.Children.Clear();
        foreach (var cid in linked)
        {
            var label = Vault.Get(cid)?.Name ?? newSites.FirstOrDefault(n => n.Id == cid).Item?.Name + " (new)";
            var b = new Button { Content = Ui.Label(G.Cancel, label), Padding = new Thickness(10, 4, 10, 4), CornerRadius = new CornerRadius(12) };
            ToolTipService.SetToolTip(b, "Unlink " + label);
            var c = cid;
            b.Click += (_, _) =>
            {
                linked.Remove(c);
                newSites.RemoveAll(n => n.Id == c);
                Chips();
            };
            chips.Children.Add(b);
        }
        if (linked.Count == 0) chips.Children.Add(Ui.Caption("Not linked to a website. Linking lets the browser extension fill it in."));
    }

    async Task Save()
    {
        error.Show(null);
        Item it;
        try { it = Build(); }
        catch (StoriiException e)
        {
            error.Show(e.Message);
            return;
        }
        // Anything typed into the website box but not added yet counts too.
        if (addSite.Text.Trim() is { Length: > 0 } pending)
        {
            NewSite(pending);
            it.Contexts = [.. linked];
            addSite.Text = "";
        }
        if (id is not null && it.Equals(orig) && newSites.Count == 0)
        {
            done(id);
            return;
        }
        var share = id is not null ? Vault.ShareOf(id)?.Id : place?.Selected() is { Length: > 0 } p ? p : null;
        var changes = new List<Change>();
        foreach (var (cid, c) in newSites.Where(n => linked.Contains(n.Id))) changes.Add(new Change.Put(cid, c, share));
        var myId = id ?? Vault.NewId();
        changes.Add(new Change.Put(myId, it, share));
        save.IsEnabled = false;
        try
        {
            await Vault.WriteAsync(changes);
            App.Current.Window.Toast(id is null ? "Saved." : "Changes saved.");
            done(myId);
        }
        catch (StoriiException e) { error.Show(e.Message); }
        finally { save.IsEnabled = true; }
    }

    Item Build()
    {
        var it = orig.Clone();
        it.Name = name.Text.Trim();
        it.Notes = notes.Text.TrimEnd() is { Length: > 0 } n ? notes.Text.Replace("\r\n", "\n").Replace('\r', '\n').TrimEnd() : null;
        if (it.IsContext)
        {
            it.ContextType = contextType!.Selected();
            it.Urls = Lines(urls!.Text);
            it.AndroidPackages = Lines(packages!.Text);
            it.Validate();
            return it;
        }
        void Set(string key, string value)
        {
            if (value == "") it.Fields.Remove(key);
            else it.Fields[key] = value;
        }
        switch (it.Type)
        {
            case Item.Password:
                Set("username", Value("username"));
                Set("password", Value("password"));
                break;
            case Item.Totp:
                var raw = Value("secret");
                if (raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
                {
                    var t = Totp.FromUri(raw);
                    foreach (var k in new[] { "secret", "issuer", "account", "algorithm", "digits", "period" }) it.Fields.Remove(k);
                    foreach (var (k, v) in t.Fields) it.Fields[k] = v;
                    if (Value("issuer") is { Length: > 0 } iss) it.Fields["issuer"] = iss;
                    if (Value("account") is { Length: > 0 } acc) it.Fields["account"] = acc;
                    if (it.Name == "") it.Name = t.Issuer != "" ? t.Issuer : t.Account;
                }
                else
                {
                    var secret = new string(raw.Where(c => !char.IsWhiteSpace(c) && c != '-').ToArray()).ToUpperInvariant().TrimEnd('=');
                    if (secret == "") throw new StoriiException("Enter the secret key.");
                    try { if (Base32.Decode(secret).Length == 0) throw new StoriiException(""); }
                    catch (Exception e) when (e is StoriiException or FormatException) { throw new StoriiException("That secret key isn't valid: it's letters A-Z and digits 2-7."); }
                    Set("secret", secret);
                    Set("issuer", Value("issuer"));
                    Set("account", Value("account"));
                    // Defaults stay implicit, like the other clients write them.
                    Set("algorithm", Value("algorithm") is "SHA1" ? "" : Value("algorithm"));
                    Set("digits", Value("digits") is "6" ? "" : Value("digits"));
                    Set("period", Value("period") is "30" ? "" : Value("period"));
                    if (it.Name == "") it.Name = Value("issuer");
                }
                break;
            case Item.ApiKey:
                Set("key_id", Value("key_id"));
                Set("key", Value("key").Trim());
                break;
            case Item.Card:
                var number = Card.Digits(Value("number"));
                if (number != "" && !Card.Valid(number)) throw new StoriiException("That card number has a typo (its check digit doesn't match).");
                var expiry = Value("expiry");
                var norm = expiry == "" ? "" : Card.NormalizeExpiry(expiry);
                if (expiry != "" && norm == "") throw new StoriiException("Write the expiry date as MM/YY.");
                Set("cardholder", Value("cardholder"));
                Set("number", number);
                Set("expiry", norm);
                Set("cvc", Value("cvc").Trim());
                if (it.Name == "") it.Name = (Card.DisplayBrand(number) is { Length: > 0 } b ? b : "Card") + (number.Length >= 4 ? " " + number[^4..] : "");
                break;
        }
        it.Custom = customRows
            .Select(r => new CustomField(r.Name.Text.Trim(), r.Value.Text, r.Hidden.IsChecked == true))
            .Where(c => c.Name != "" || c.Value != "")
            .Select(c => c with { Name = c.Name == "" ? "Field" : c.Name })
            .ToList();
        it.Contexts = [.. linked];
        it.Validate();
        return it;
    }

    static List<string> Lines(string s) => s.Split('\n', '\r').Select(l => l.Trim()).Where(l => l != "").Distinct().ToList();
}
