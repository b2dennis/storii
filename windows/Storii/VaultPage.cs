using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Storii.Core;
using Windows.System;

namespace Storii.App;

/// <summary>The unlocked vault: navigation on the left (types, websites, shares, health, trash, settings), then a
/// searchable list and the selected item's details or editor.</summary>
public sealed class VaultPage : UserControl
{
    readonly NavigationView nav = new()
    {
        PaneDisplayMode = NavigationViewPaneDisplayMode.Auto, IsBackButtonVisible = NavigationViewBackButtonVisible.Collapsed,
        IsSettingsVisible = true, OpenPaneLength = 250, IsPaneToggleButtonVisible = true,
        // In Minimal mode (narrow windows) the ☰ button floats over the content; a header row gives it its own line.
        AlwaysShowHeader = false, Header = "storii",
    };
    readonly Grid browse = new();
    readonly TextBox search = new() { PlaceholderText = "Search  (Ctrl+F)", IsSpellCheckEnabled = false };
    readonly ListView list = new() { SelectionMode = ListViewSelectionMode.Single };
    readonly TextBlock listTitle = Ui.Subtitle("");
    readonly TextBlock listEmpty = Ui.Body("", secondary: true);
    readonly ContentControl detail = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
    readonly StackPanel listHeader = new() { Spacing = 8 };
    readonly TextBlock syncStatus = Ui.Caption("");
    string filter = "all";
    string? selected;
    bool rebuilding;
    /// <summary>Below CompactWidth the list and the detail share one pane: the detail opens over the list with a back button.</summary>
    const double CompactWidth = 720;
    bool compact, detailOpen;
    readonly Border detailBorder = new();
    readonly Grid left = new();
    readonly Grid backBar = new() { Padding = new Thickness(8, 6, 12, 6) };

    Vault Vault => App.Current.Vault;
    MainWindow Win => App.Current.Window;

    public VaultPage()
    {
        nav.SelectionChanged += (snd, e) =>
        {
            if (e.IsSettingsSelected) Show("settings");
            else if (e.SelectedItem is NavigationViewItem { Tag: string tag }) Show(tag);
        };
        nav.ItemInvoked += (snd, e) =>
        {
            if (e.InvokedItemContainer is NavigationViewItem { Tag: string tag } && tag.StartsWith('!')) Action(tag);
        };

        // The list column: title, search, list. The detail column: the selected item.
        var newButton = new DropDownButton { Content = Ui.Label(G.Add, "New"), Flyout = NewMenu() };
        newButton.Style = Ui.Style("AccentButtonStyle");
        search.TextChanged += (_, _) => RebuildList();
        search.KeyDown += (snd, e) =>
        {
            if (e.Key == VirtualKey.Down && list.Items.Count > 0)
            {
                list.SelectedIndex = Math.Max(0, list.SelectedIndex);
                (list.ContainerFromIndex(list.SelectedIndex) as ListViewItem)?.Focus(FocusState.Keyboard);
                e.Handled = true;
            }
            else if (e.Key == VirtualKey.Enter && list.Items.Count > 0)
            {
                list.SelectedIndex = Math.Max(0, list.SelectedIndex);
                CopyMain(Selected());
                e.Handled = true;
            }
            else if (e.Key == VirtualKey.Escape && search.Text != "")
            {
                search.Text = "";
                e.Handled = true;
            }
        };
        list.SelectionChanged += (_, _) =>
        {
            if (rebuilding) return;
            selected = Selected();
            ShowDetail();
            if (selected is not null) OpenDetail(true);
        };
        list.KeyDown += (snd, e) =>
        {
            if (e.Key == VirtualKey.Enter) { CopyMain(Selected()); e.Handled = true; }
            else if (e.Key == VirtualKey.Delete && Selected() is { } id) { _ = Delete(id); e.Handled = true; }
        };
        listEmpty.Margin = new Thickness(4, 12, 4, 0);

        listHeader.Children.Add(Ui.Columns((Ui.Star, listTitle), (Ui.Auto, newButton)));
        listHeader.Children.Add(search);
        listHeader.Margin = new Thickness(16, 12, 12, 8);
        left.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        left.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        left.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        left.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        left.Children.Add(listHeader);
        Grid.SetRow(listEmpty, 1);
        left.Children.Add(listEmpty);
        Grid.SetRow(list, 2);
        list.Margin = new Thickness(4, 0, 4, 0);
        left.Children.Add(list);
        syncStatus.Margin = new Thickness(16, 6, 12, 10);
        Grid.SetRow(syncStatus, 3);
        left.Children.Add(syncStatus);

        browse.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(340), MinWidth = 260 });
        browse.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var back = new Button { Content = Ui.Label(G.Back, "Back"), Background = Ui.Brush("SubtleFillColorTransparentBrush"), BorderThickness = new Thickness(0) };
        back.Click += (_, _) => Back();
        backBar.Children.Add(back);
        var detailGrid = new Grid();
        detailGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        detailGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        detailGrid.Children.Add(backBar);
        Grid.SetRow(detail, 1);
        detailGrid.Children.Add(detail);
        detailBorder.Child = detailGrid;
        detailBorder.Background = Ui.Brush("LayerFillColorDefaultBrush");
        detailBorder.BorderBrush = Ui.Brush("CardStrokeColorDefaultBrush");
        browse.Children.Add(left);
        browse.Children.Add(detailBorder);
        browse.SizeChanged += (_, e) =>
        {
            var c = e.NewSize.Width < CompactWidth;
            if (c != compact) { compact = c; Layout(); }
        };
        Layout();
        var esc = new KeyboardAccelerator { Key = VirtualKey.Escape };
        esc.Invoked += (_, e) =>
        {
            if (compact && detailOpen && detail.Content is not ItemEditor) { Back(); e.Handled = true; }
        };
        detailBorder.KeyboardAccelerators.Add(esc);

        nav.IsPaneOpen = App.Current.Settings.PaneOpen;
        void RememberPane(bool open)
        {
            if (nav.DisplayMode != NavigationViewDisplayMode.Expanded || App.Current.Settings.PaneOpen == open) return;
            App.Current.Settings.PaneOpen = open;
            App.Current.Settings.Save();
        }
        nav.PaneOpened += (_, _) => RememberPane(true);
        nav.PaneClosed += (_, _) => RememberPane(false);

        Content = nav;
        Accelerators();
        BuildNav();
        if (nav.Content is null) Show(filter);
        SetSyncStatus(DateTime.UtcNow);
        Loaded += (_, _) => search.Focus(FocusState.Programmatic);
    }

    void Accelerators()
    {
        void Key(VirtualKey k, Action a, VirtualKeyModifiers m = VirtualKeyModifiers.Control)
        {
            var acc = new KeyboardAccelerator { Key = k, Modifiers = m };
            acc.Invoked += (snd, e) => { e.Handled = true; a(); };
            KeyboardAccelerators.Add(acc);
        }
        Key(VirtualKey.F, () =>
        {
            if (!ReferenceEquals(nav.Content, browse)) nav.SelectedItem = nav.MenuItems[0];
            search.Focus(FocusState.Keyboard);
            search.SelectAll();
        });
        Key(VirtualKey.N, () => New(Item.Password));
        Key(VirtualKey.L, () => Win.Lock());
        Key(VirtualKey.R, () => _ = Win.Sync());
        Key(VirtualKey.F5, () => _ = Win.Sync(), VirtualKeyModifiers.None);
        Key(VirtualKey.G, () => App.Current.Window.Fire(() => Dialogs.Generator()));
        KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
    }

    MenuFlyout NewMenu()
    {
        var m = new MenuFlyout();
        foreach (var t in Item.Types) m.Items.Add(Ui.MenuItem(Item.TypeLabel(t), Ui.Glyph(t), () => New(t)));
        m.Items.Add(new MenuFlyoutSeparator());
        m.Items.Add(Ui.MenuItem("Website or app", G.Globe, () => New("context")));
        return m;
    }

    static NavigationViewItem NavItem(string text, string glyph, string tag) =>
        new() { Content = text, Icon = new FontIcon { Glyph = glyph }, Tag = tag, SelectsOnInvoked = !tag.StartsWith('!') };

    /// <summary>The navigation pane; rebuilt when shares come and go.</summary>
    void BuildNav()
    {
        var keep = filter;
        nav.MenuItems.Clear();
        nav.FooterMenuItems.Clear();
        nav.MenuItems.Add(NavItem("All items", G.All, "all"));
        foreach (var t in Item.Types) nav.MenuItems.Add(NavItem(Plural(t), Ui.Glyph(t), "type:" + t));
        if (Vault.Secrets().Any(e => e.Item.Type == Item.Passkey)) nav.MenuItems.Add(NavItem("Passkeys", G.Fingerprint, "type:" + Item.Passkey));
        nav.MenuItems.Add(NavItem("Websites & apps", G.Globe, "contexts"));
        nav.MenuItems.Add(new NavigationViewItemHeader { Content = "Shared" });
        foreach (var s in Vault.Shares()) nav.MenuItems.Add(NavItem(s.Name, G.People, "share:" + s.Id));
        nav.MenuItems.Add(NavItem("New share…", G.Add, "!newshare"));
        nav.MenuItems.Add(new NavigationViewItemSeparator());
        nav.MenuItems.Add(NavItem("Password health", G.Shield, "health"));
        nav.MenuItems.Add(NavItem("Trash", G.Delete, "trash"));
        nav.FooterMenuItems.Add(NavItem("Generator", G.Dice, "!generator"));
        nav.FooterMenuItems.Add(NavItem("Sync now", G.Sync, "!sync"));
        nav.FooterMenuItems.Add(NavItem("Lock", G.Lock, "!lock"));
        var again = nav.MenuItems.OfType<NavigationViewItem>().FirstOrDefault(i => (string)i.Tag == keep) ?? (NavigationViewItem)nav.MenuItems[0];
        if (keep == "settings") nav.SelectedItem = nav.SettingsItem;
        else nav.SelectedItem = again;
    }

    static string Plural(string t) => t switch
    {
        Item.Password => "Passwords", Item.Totp => "2FA codes", Item.ApiKey => "API keys", Item.Note => "Notes", Item.Card => "Cards", _ => Item.TypeLabel(t),
    };

    void Action(string tag)
    {
        switch (tag)
        {
            case "!lock": Win.Lock(); break;
            case "!sync": _ = Win.Sync(); break;
            case "!generator": App.Current.Window.Fire(() => Dialogs.Generator()); break;
            case "!newshare": _ = NewShare(); break;
        }
    }

    async Task NewShare()
    {
        var name = await Dialogs.Ask("New share", "Share secrets with other storii users on this server. Name the share:", "", "Create");
        if (string.IsNullOrWhiteSpace(name)) return;
        Share? s = null;
        if (await Win.Try(async () => s = await Vault.CreateShareAsync(name.Trim()), "Share created. Add people with Manage share."))
        {
            filter = "share:" + s!.Id;
            BuildNav();
        }
    }

    void Show(string tag)
    {
        if (tag != filter) selected = null;
        filter = tag;
        switch (tag)
        {
            case "settings": nav.Content = new SettingsView(); break;
            case "trash": nav.Content = new TrashView(); break;
            case "health": nav.Content = new HealthView(Open); break;
            default:
                nav.Content = browse;
                RebuildList();
                if (detail.Content is not ItemEditor) ShowDetail();
                break;
        }
    }

    /// <summary>Jumps to an item (from health, a linked secret, a website).</summary>
    public void Open(string id)
    {
        var it = Vault.Get(id);
        if (it is null) return;
        search.Text = "";
        filter = it.IsContext ? "contexts" : "all";
        nav.SelectedItem = nav.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == filter);
        selected = id;
        RebuildList();
        ShowDetail();
    }

    /// <summary>The vault changed (sync, another client, our own write).</summary>
    public void Reload()
    {
        var shares = string.Join(",", Vault.Shares().Select(s => s.Id + s.Name));
        var navShares = string.Join(",", nav.MenuItems.OfType<NavigationViewItem>().Where(i => ((string)i.Tag).StartsWith("share:")).Select(i => ((string)i.Tag)[6..] + i.Content));
        if (shares != navShares) BuildNav();
        SetSyncStatus(syncedAt); // the count changes with imports and local edits, not only with syncs
        if (ReferenceEquals(nav.Content, browse))
        {
            RebuildList();
            if (detail.Content is not ItemEditor) ShowDetail();
        }
        else if (nav.Content is IRefresh r) r.Refresh();
    }

    public void Tick() => (detail.Content as ItemDetail)?.Tick();

    DateTime syncedAt;
    public void SetSyncStatus(DateTime at)
    {
        syncedAt = at;
        syncStatus.Text = $"{Vault.Secrets().Count} secrets · synced {Ui.Ago(new DateTimeOffset(at, TimeSpan.Zero))}";
    }

    string? Selected() => (list.SelectedItem as ListViewItem)?.Tag as string;

    IEnumerable<Entry> InFilter()
    {
        if (filter == "contexts") return Vault.Contexts();
        var secrets = Vault.Secrets();
        if (filter.StartsWith("type:")) return secrets.Where(e => e.Item.Type == filter[5..]);
        if (filter.StartsWith("share:"))
        {
            var sid = filter[6..];
            return secrets.Concat(Vault.Contexts()).Where(e => Vault.ShareOf(e.Id)?.Id == sid);
        }
        return secrets;
    }

    void RebuildList()
    {
        rebuilding = true;
        try
        {
            var q = search.Text.Trim();
            var entries = InFilter().ToList();
            if (q != "")
            {
                var ids = entries.Select(e => e.Id).ToHashSet();
                var hits = Vault.Search(q, App.Current.Settings.Recent).Where(r => ids.Contains(r.Id)).Select(r => r.Id).ToList();
                // Websites aren't secrets: match them by name and address.
                var lq = q.ToLowerInvariant();
                hits.AddRange(entries.Where(e => e.Item.IsContext && (e.Item.Name.Contains(lq, StringComparison.OrdinalIgnoreCase) || e.Item.Urls.Any(u => u.Contains(lq, StringComparison.OrdinalIgnoreCase)))).Select(e => e.Id));
                var byId = entries.ToDictionary(e => e.Id);
                entries = hits.Distinct().Select(id => byId[id]).ToList();
            }
            list.Items.Clear();
            foreach (var e in entries) list.Items.Add(Row(e));
            listTitle.Text = Title();
            listEmpty.Text = q != "" ? "Nothing matches." : filter switch
            {
                "contexts" => "No websites or apps yet. They group logins and fill in the browser extension.",
                _ when filter.StartsWith("share:") => "Nothing shared here yet. Move secrets in from their ⋯ menu.",
                _ => "Nothing here yet. Add something with New.",
            };
            listEmpty.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            var idx = entries.FindIndex(e => e.Id == selected);
            if (idx < 0 && q != "" && entries.Count > 0) idx = 0;
            list.SelectedIndex = idx;
            if (idx >= 0) list.ScrollIntoView(list.Items[idx]);
            var now = Selected();
            if (now != selected && detail.Content is not ItemEditor)
            {
                selected = now;
                ShowDetail();
            }
        }
        finally { rebuilding = false; }
        UpdateShareHeader();
    }

    string Title() => filter switch
    {
        "all" => "All items",
        "contexts" => "Websites & apps",
        _ when filter.StartsWith("type:") => Plural(filter[5..]),
        _ when filter.StartsWith("share:") => Vault.Shares().FirstOrDefault(s => s.Id == filter[6..])?.Name ?? "Share",
        _ => "",
    };

    Border? shareHeader;

    /// <summary>On a share's list: who's in it and a button to manage it.</summary>
    void UpdateShareHeader()
    {
        if (shareHeader is not null) listHeader.Children.Remove(shareHeader);
        shareHeader = null;
        if (!filter.StartsWith("share:") || Vault.Shares().FirstOrDefault(s => s.Id == filter[6..]) is not { } s) return;
        var who = string.Join(", ", s.Members.Select(m => m.Username));
        var manage = Ui.Button("Manage", G.People, () => App.Current.Window.Fire(() => Dialogs.ManageShare(s.Id)));
        shareHeader = Ui.Card(Ui.Columns((Ui.Star, Ui.Stack(2, Ui.Caption(s.Mine ? "You own this share" : $"Shared by {s.Owner}"), Ui.Text(who, "BodyTextBlockStyle", wrap: true))), (Ui.Auto, manage)), 10);
        listHeader.Children.Insert(1, shareHeader);
    }

    ListViewItem Row(Entry e)
    {
        var it = e.Item;
        var sub = it.IsContext ? string.Join(", ", it.Urls.Select(Match.Host).Where(h => h != "").DefaultIfEmpty(Item.TypeLabel(it.ContextType))) : QuickSearch.Username(it);
        if (sub == "") sub = Item.TypeLabel(it.Type);
        if (it.IsSecret && filter == "all")
        {
            var where = string.Join(", ", it.Contexts.Select(c => Vault.Get(c)?.Name).Where(n => n is not null));
            if (where != "" && sub != where) sub = $"{sub} · {where}";
        }
        var icon = new Border
        {
            Width = 32, Height = 32, CornerRadius = new CornerRadius(6), Background = Ui.Brush("SubtleFillColorSecondaryBrush"),
            Child = new FontIcon { Glyph = Ui.Glyph(it.IsContext ? it.ContextType : it.Type), FontSize = 15 },
        };
        var texts = Ui.Stack(0, Ui.Text(it.Name, "BodyTextBlockStyle", wrap: false), Ui.Text(sub, "CaptionTextBlockStyle", wrap: false, secondary: true));
        texts.VerticalAlignment = VerticalAlignment.Center;
        var cols = new List<(GridLength, UIElement?)> { (Ui.Auto, icon), (Ui.Star, texts) };
        if (Vault.ShareOf(e.Id) is { } s && !filter.StartsWith("share:"))
        {
            var badge = Ui.Icon(G.People, 12);
            badge.Foreground = Ui.Brush("TextFillColorTertiaryBrush");
            ToolTipService.SetToolTip(badge, "In " + s.Name);
            cols.Add((Ui.Auto, badge));
        }
        var g = Ui.Columns(cols.ToArray());
        g.ColumnSpacing = 12;
        g.Padding = new Thickness(0, 6, 0, 6);
        var item = new ListViewItem { Content = g, Tag = e.Id };
        // Screen readers read the row as "name, type, username".
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(item, string.Join(", ",
            new[] { it.Name, Item.TypeLabel(it.IsContext ? it.ContextType : it.Type), it.IsSecret ? QuickSearch.Username(it) : "" }.Where(x => x != "")));
        item.DoubleTapped += (_, _) => CopyMain(e.Id);
        item.ContextFlyout = ItemMenu(e.Id);
        return item;
    }

    /// <summary>Right-click and ⋯ menu for an item.</summary>
    public MenuFlyout ItemMenu(string id)
    {
        var m = new MenuFlyout();
        m.Opening += (_, _) =>
        {
            m.Items.Clear();
            var it = Vault.Get(id);
            if (it is null) return;
            if (it.IsSecret)
            {
                m.Items.Add(Ui.MenuItem("Copy " + QuickSearch.What(it.Type), G.Copy, () => CopyMain(id)));
                if (QuickSearch.Username(it) is { Length: > 0 } u && it.Type != Item.Card)
                    m.Items.Add(Ui.MenuItem("Copy username", G.Person, () => { Copier.Copy(u, secret: false); Win.Toast("Copied the username."); }));
                if (Vault.Related2Fa(id) is { } tid && Vault.Get(tid) is { } t)
                    m.Items.Add(Ui.MenuItem("Copy 2FA code", G.Clock, () => Win.Copy(tid, "2FA code", t.SecretValue())));
            }
            m.Items.Add(Ui.MenuItem("Edit", G.Edit, () => Edit(id)));
            var move = new MenuFlyoutSubItem { Text = "Move to", Icon = Ui.Icon(G.Move) };
            var here = Vault.ShareOf(id)?.Id ?? "";
            if (here != "") move.Items.Add(Ui.MenuItem("My vault", G.Lock, () => _ = Move(id, "")));
            foreach (var s in Vault.Shares().Where(s => s.Id != here)) move.Items.Add(Ui.MenuItem(s.Name, G.People, () => _ = Move(id, s.Id)));
            if (move.Items.Count > 0) m.Items.Add(move);
            m.Items.Add(new MenuFlyoutSeparator());
            m.Items.Add(Ui.MenuItem("Delete", G.Delete, () => _ = Delete(id)));
        };
        return m;
    }

    void CopyMain(string? id)
    {
        if (id is null || Vault.Get(id) is not { } it) return;
        if (it.IsContext)
        {
            if (it.Urls.FirstOrDefault() is { } u) { Copier.Copy(u, secret: false); Win.Toast("Copied the address."); }
            return;
        }
        Win.Copy(id, QuickSearch.What(it.Type), it.SecretValue());
    }

    async Task Move(string id, string shareId)
    {
        var name = shareId == "" ? "your own vault" : Vault.Shares().First(s => s.Id == shareId).Name;
        await Win.Try(() => Vault.MoveAsync([id], shareId), $"Moved to {name}.");
    }

    public async Task Delete(string id)
    {
        if (Vault.Get(id) is not { } it) return;
        var msg = it.IsContext
            ? $"Delete {it.Name}? Secrets linked to it stay, without the link. It goes to the trash."
            : $"Delete {it.Name}? It goes to the trash, where you can restore it for a while.";
        if (Vault.ShareOf(id) is { } s) msg += $" It's deleted for everyone in {s.Name}.";
        if (!await Win.Confirm("Delete?", msg, "Delete", destructive: true)) return;
        if (await Win.Try(() => Vault.DeleteAsync([id]), "Moved to the trash."))
        {
            selected = null;
            ShowDetail();
        }
    }

    /// <summary>Wide: list and detail side by side. Compact: one of them, with a back button on the detail.</summary>
    void Layout()
    {
        browse.ColumnDefinitions[0].Width = compact ? new GridLength(1, GridUnitType.Star) : new GridLength(340);
        browse.ColumnDefinitions[1].Width = compact ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
        browse.ColumnDefinitions[1].MinWidth = compact ? 0 : 360;
        Grid.SetColumn(detailBorder, compact ? 0 : 1);
        detailBorder.BorderThickness = new Thickness(compact ? 0 : 1, 0, 0, 0);
        backBar.Visibility = compact ? Visibility.Visible : Visibility.Collapsed;
        left.Visibility = compact && detailOpen ? Visibility.Collapsed : Visibility.Visible;
        detailBorder.Visibility = compact && !detailOpen ? Visibility.Collapsed : Visibility.Visible;
    }

    void OpenDetail(bool open)
    {
        if (detailOpen == open) return;
        detailOpen = open;
        Layout();
    }

    /// <summary>Compact mode: back from the detail (or the editor, which cancels) to the list.</summary>
    void Back()
    {
        if (detail.Content is ItemEditor) { Done(null); }
        OpenDetail(false);
        rebuilding = true;
        try { list.SelectedIndex = -1; } finally { rebuilding = false; }
        selected = null;
        ShowDetail();
        search.Focus(FocusState.Programmatic);
    }

    void ShowDetail()
    {
        if (selected is null || Vault.Get(selected) is not { } it)
        {
            var hint = Ui.Stack(8, Ui.Icon(G.Lock, 36), Ui.Subtitle("Pick something on the left"),
                Ui.Body("Enter copies its secret, double-click too. Ctrl+F searches, Ctrl+N adds a password, Ctrl+L locks.", secondary: true));
            hint.HorizontalAlignment = HorizontalAlignment.Center;
            hint.VerticalAlignment = VerticalAlignment.Center;
            hint.MaxWidth = 360;
            foreach (var c in hint.Children.OfType<FrameworkElement>()) c.HorizontalAlignment = HorizontalAlignment.Center;
            ((TextBlock)hint.Children[2]).TextAlignment = TextAlignment.Center;
            detail.Content = hint;
            return;
        }
        detail.Content = new ItemDetail(selected, it, this);
    }

    public void Edit(string id)
    {
        if (Vault.Get(id) is not { } it) return;
        if (!ReferenceEquals(nav.Content, browse)) Open(id);
        selected = id;
        detail.Content = new ItemEditor(id, it, null, Done);
        OpenDetail(true);
    }

    void New(string type)
    {
        if (!ReferenceEquals(nav.Content, browse) || filter is "contexts" && type != "context" || filter.StartsWith("type:") && filter[5..] != type)
            nav.SelectedItem = nav.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == (type == "context" ? "contexts" : "all"));
        list.SelectedIndex = -1;
        var it = type == "context" ? Item.Context("") : Item.Secret(type, "");
        var share = filter.StartsWith("share:") ? filter[6..] : null;
        detail.Content = new ItemEditor(null, it, share, Done);
        OpenDetail(true);
    }

    /// <summary>The editor closed: show what was saved (or what was there before).</summary>
    void Done(string? id)
    {
        selected = id ?? selected;
        detail.Content = null;
        RebuildList();
        ShowDetail();
        if (selected is null) OpenDetail(false);
    }
}

interface IRefresh
{
    void Refresh();
}
