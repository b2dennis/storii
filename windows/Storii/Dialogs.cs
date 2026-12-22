using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using Storii.Core;

namespace Storii.App;

/// <summary>The app's dialogs. WinUI shows one ContentDialog at a time, so confirmations inside a dialog are flyouts.</summary>
static class Dialogs
{
    static MainWindow Win => App.Current.Window;
    static Vault Vault => App.Current.Vault;

    static ContentDialog Make(string title, UIElement content, string? primary = null, string close = "Close") => new()
    {
        Title = title, Content = content, PrimaryButtonText = primary ?? "", CloseButtonText = close, XamlRoot = Win.XamlRoot,
        DefaultButton = primary is null ? ContentDialogButton.Close : ContentDialogButton.Primary, Style = Ui.Style("DefaultContentDialogStyle"),
    };

    public static async Task<string?> Ask(string title, string message, string text, string yes)
    {
        var box = Ui.TextBox("", text);
        var d = Make(title, Ui.Stack(12, Ui.Body(message), box), yes, "Cancel");
        box.OnEnter(() => { d.Hide(); box.Tag = "ok"; });
        d.Opened += (_, _) => { box.Focus(FocusState.Programmatic); box.SelectAll(); };
        var r = await d.ShowAsync();
        return r == ContentDialogResult.Primary || box.Tag is "ok" ? box.Text : null;
    }

    /// <summary>A small flyout asking to confirm, for use inside dialogs.</summary>
    static Flyout ConfirmFlyout(string message, string yes, Func<Task> action)
    {
        var fl = new Flyout();
        var b = Ui.Button(yes, accent: true);
        b.Click += async (_, _) =>
        {
            fl.Hide();
            await action();
        };
        fl.Content = Ui.Stack(12, Ui.Body(message), b);
        ((FrameworkElement)fl.Content).MaxWidth = 300;
        return fl;
    }

    /// <summary>The password generator. With use, it returns the password the user picked.</summary>
    public static async Task<string?> Generator(bool use = false)
    {
        var s = App.Current.Settings;
        var value = new TextBox { FontFamily = Ui.Mono, FontSize = 18, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, IsSpellCheckEnabled = false };
        var length = new Slider { Minimum = 8, Maximum = 64, Value = Math.Clamp(s.GeneratorLength, 8, 64), Header = "" };
        var lengthLabel = Ui.Body("");
        var symbols = new ToggleSwitch { Header = "Symbols", IsOn = s.GeneratorSymbols };
        void Roll()
        {
            lengthLabel.Text = $"{(int)length.Value} characters";
            value.Text = Crypto.GeneratePassword((int)length.Value, symbols.IsOn);
        }
        length.ValueChanged += (_, _) => Roll();
        symbols.Toggled += (_, _) => Roll();
        Roll();
        var again = Ui.Button("New one", G.Refresh, Roll);
        var copy = Ui.Button("Copy", G.Copy, () =>
        {
            Copier.Copy(value.Text);
            Win.Toast($"Copied. It's cleared from the clipboard in {Math.Max(5, s.ClearSeconds)} s.");
        });
        var content = Ui.Stack(12, value, Ui.Row(8, again, copy), lengthLabel, length, symbols);
        content.MinWidth = 380;
        var d = Make("Generate a password", content, use ? "Use it" : null, use ? "Cancel" : "Close");
        var r = await d.ShowAsync();
        s.GeneratorLength = (int)length.Value;
        s.GeneratorSymbols = symbols.IsOn;
        try { s.Save(); } catch (IOException) { }
        return use && r == ContentDialogResult.Primary ? value.Text : null;
    }

    /// <summary>A share's people: fingerprints, adding (after comparing fingerprints), removing; rename, delete or leave.</summary>
    public static async Task ManageShare(string id)
    {
        var body = Ui.Stack(16);
        body.MinWidth = 440;
        var d = Make("", new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 560 });
        var error = Ui.Error();

        void Build()
        {
            body.Children.Clear();
            if (Vault.Shares().FirstOrDefault(s => s.Id == id) is not { } share)
            {
                d.Hide();
                return;
            }
            d.Title = share.Name;
            var me = Vault.Username;

            if (share.Mine)
            {
                var rename = Ui.TextBox("Name", share.Name);
                var save = Ui.Button("Rename", G.Rename, async () =>
                {
                    if (rename.Text.Trim() is { Length: > 0 } n && n != share.Name && await Run(() => Vault.RenameShareAsync(id, n))) Build();
                });
                save.VerticalAlignment = VerticalAlignment.Bottom;
                body.Children.Add(Ui.Columns((Ui.Star, rename), (Ui.Auto, save)));
            }

            var people = Ui.Stack(6);
            foreach (var m in share.Members.OrderBy(m => !m.Owner).ThenBy(m => m.Username, StringComparer.OrdinalIgnoreCase))
            {
                var fp = "";
                try { fp = ShareCrypto.Fingerprint(Convert.FromBase64String(m.PublicKey)); } catch (FormatException) { }
                var who = m.Username + (m.Owner ? " (owner)" : "") + (string.Equals(m.Username, me, StringComparison.OrdinalIgnoreCase) ? " · you" : "");
                var info = Ui.Stack(0, Ui.Body(who), Ui.Text(fp, "CaptionTextBlockStyle", secondary: true, selectable: true));
                ((TextBlock)info.Children[1]).FontFamily = Ui.Mono;
                UIElement? action = null;
                if (share.Mine && !m.Owner)
                {
                    var rm = Ui.IconButton(G.Delete, "Remove " + m.Username, () => { });
                    rm.Flyout = ConfirmFlyout($"Remove {m.Username}? The share gets a new key, so they can't read anything added later. What they've already seen, they may have kept.", "Remove", async () =>
                    {
                        if (await Run(() => Vault.RemoveMemberAsync(id, m.Username))) Build();
                    });
                    action = rm;
                }
                people.Children.Add(Ui.Columns((Ui.Star, info), (Ui.Auto, action)));
            }
            body.Children.Add(Ui.Stack(8, Ui.Strong("People"), people));

            if (share.Mine)
            {
                var user = Ui.TextBox("", "", "Their username on this server");
                var found = Ui.Stack(8);
                var look = Ui.Button("Look up", G.Search);
                async Task Lookup()
                {
                    found.Children.Clear();
                    error.Show(null);
                    if (user.Text.Trim() == "") return;
                    try
                    {
                        var (u, key, fp) = await Vault.MemberKeyAsync(user.Text);
                        var fpText = Ui.Text(fp, "BodyStrongTextBlockStyle", selectable: true);
                        fpText.FontFamily = Ui.Mono;
                        var add = Ui.Button($"Add {u}", G.Add, accent: true);
                        add.Click += async (_, _) =>
                        {
                            if (await Run(() => Vault.AddMemberAsync(id, u, key))) Build();
                        };
                        found.Children.Add(Ui.Card(Ui.Stack(8,
                            Ui.Body($"Ask {u} for the fingerprint their app shows (Settings → Account) and check it matches:"),
                            fpText,
                            Ui.Caption("If it differs, don't add them: someone, maybe the server, could read the share."),
                            add), 12));
                    }
                    catch (ApiException e) when (e.Status == 404) { error.Show($"There's no {user.Text.Trim()} on this server, or they haven't opened storii since sharing arrived."); }
                    catch (StoriiException e) { error.Show(e.Message); }
                }
                look.Click += (_, _) => _ = Lookup();
                user.OnEnter(() => _ = Lookup());
                body.Children.Add(Ui.Stack(8, Ui.Strong("Add someone"), Ui.Columns((Ui.Star, user), (Ui.Auto, look)), found));
            }

            body.Children.Add(error);
            body.Children.Add(Ui.Caption($"Your fingerprint: {Vault.Fingerprint}"));
            var leave = Ui.Button(share.Mine ? "Delete share" : "Leave share", share.Mine ? G.Delete : G.Leave);
            leave.Flyout = ConfirmFlyout(share.Mine
                    ? $"Delete {share.Name} and everything in it, for everyone? Move what you want to keep to your vault first."
                    : $"Leave {share.Name}? Its secrets disappear from your vault. {share.Owner} can add you again.",
                share.Mine ? "Delete" : "Leave",
                async () =>
                {
                    if (await Run(() => Vault.DeleteShareAsync(id))) d.Hide();
                });
            body.Children.Add(leave);
        }

        async Task<bool> Run(Func<Task> a)
        {
            error.Show(null);
            try
            {
                await a();
                return true;
            }
            catch (StoriiException e)
            {
                error.Show(e.Message);
                return false;
            }
        }

        Build();
        await d.ShowAsync();
    }

    public static async Task ChangePassword()
    {
        var current = Ui.PasswordBox("Current master password");
        var next = Ui.PasswordBox("New master password");
        var again = Ui.PasswordBox("Repeat the new one");
        var error = Ui.Error();
        var busy = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var content = Ui.Stack(12, Ui.Body("Your vault stays as it is; only the key that unlocks it changes. Your other devices are signed out and need the new password.", secondary: true),
            current, next, again, Ui.Caption(Crypto.WeakPasswordHint), error, busy);
        content.MinWidth = 400;
        var d = Make("Change master password", content, "Change", "Cancel");
        d.PrimaryButtonClick += async (s, e) =>
        {
            var def = e.GetDeferral();
            e.Cancel = true;
            error.Show(null);
            try
            {
                if (next.Password != again.Password) throw new StoriiException("The new passwords differ.");
                if (Crypto.IsWeakPassword(next.Password)) throw new StoriiException("The new password is too weak.");
                if (next.Password == current.Password) throw new StoriiException("That's the current password.");
                s.IsPrimaryButtonEnabled = false;
                busy.Visibility = Visibility.Visible;
                await Vault.ChangePasswordAsync(current.Password, next.Password);
                e.Cancel = false;
                Win.Toast("Master password changed. Other devices need it to log in again.");
            }
            catch (StoriiException ex) { error.Show(ex.Message); }
            finally
            {
                s.IsPrimaryButtonEnabled = true;
                busy.Visibility = Visibility.Collapsed;
                def.Complete();
            }
        };
        await d.ShowAsync();
    }

    /// <summary>Saves an encrypted backup file of everything this account can read.</summary>
    public static async Task ExportBackup()
    {
        var pw = Ui.PasswordBox("Backup password");
        var again = Ui.PasswordBox("Repeat it");
        var error = Ui.Error();
        var content = Ui.Stack(12, Ui.Body("The file is encrypted with this password (it can be your master password). Keep both somewhere safe: the backup opens on any storii app.", secondary: true), pw, again, error);
        content.MinWidth = 400;
        var d = Make("Save a backup", content, "Choose where…", "Cancel");
        byte[]? data = null;
        d.PrimaryButtonClick += async (snd, e) =>
        {
            var def = e.GetDeferral();
            error.Show(null);
            try
            {
                if (pw.Password == "") throw new StoriiException("Pick a password for the backup.");
                if (pw.Password != again.Password) throw new StoriiException("The passwords differ.");
                data = await Vault.BackupAsync(pw.Password);
            }
            catch (StoriiException ex)
            {
                error.Show(ex.Message);
                e.Cancel = true;
            }
            finally { def.Complete(); }
        };
        if (await d.ShowAsync() != ContentDialogResult.Primary || data is null) return;
        var picker = new FileSavePicker(Win.AppWindow.Id) { SuggestedFileName = $"storii-backup-{DateTime.Now:yyyy-MM-dd}" };
        picker.FileTypeChoices.Add("storii backup", [".json"]);
        var file = await OnePicker(() => picker.PickSaveFileAsync());
        if (file is null) return;
        await Win.Try(() => File.WriteAllBytesAsync(file.Path, data), "Backup saved.");
    }

    static Windows.Foundation.IAsyncInfo? pending;
    static DateTime pendingSince;

    /// <summary>Runs a file picker unless one is already opening: double-clicks (or a slow remote session) would
    /// otherwise stack pickers that open one after another. A picker call that has hung for over 15 seconds without a
    /// window (seen over Remote Desktop) is cancelled by the next click, which opens a fresh one.</summary>
    static async Task<T?> OnePicker<T>(Func<Windows.Foundation.IAsyncOperation<T>> pick) where T : class
    {
        if (pending is not null)
        {
            if (DateTime.UtcNow - pendingSince < TimeSpan.FromSeconds(15))
            {
                Win.Toast("A file window is already opening. It can take a while over Remote Desktop.");
                return null;
            }
            try { pending.Cancel(); } catch (Exception) { }
            Win.Toast("The last file window never opened. Trying again.");
        }
        Windows.Foundation.IAsyncOperation<T> op;
        try { op = pick(); }
        catch (Exception e)
        {
            Win.Toast($"The file window didn't open: {e.Message}", error: true);
            return null;
        }
        pending = op;
        pendingSince = DateTime.UtcNow;
        try { return await op; }
        catch (TaskCanceledException) { return null; }
        catch (OperationCanceledException) { return null; }
        catch (Exception e)
        {
            Win.Toast($"The file window didn't open: {e.Message}", error: true);
            return null;
        }
        finally { if (ReferenceEquals(pending, op)) pending = null; }
    }

    /// <summary>Adds what a backup has and the vault doesn't. Nothing is overwritten.</summary>
    public static async Task RestoreBackup()
    {
        var picker = new FileOpenPicker(Win.AppWindow.Id);
        picker.FileTypeFilter.Add(".json");
        picker.FileTypeFilter.Add("*");
        var file = await OnePicker(() => picker.PickSingleFileAsync());
        if (file is null) return;
        byte[] raw;
        try { raw = await File.ReadAllBytesAsync(file.Path); }
        catch (IOException e)
        {
            Win.Toast(e.Message, error: true);
            return;
        }
        if (!Backup.IsBackup(raw))
        {
            Win.Toast("That isn't a storii backup.", error: true);
            return;
        }
        var pw = Ui.PasswordBox("Backup password");
        var error = Ui.Error();
        var summary = Ui.Body("");
        var content = Ui.Stack(12, Ui.Body("Restoring adds what the backup has and this vault doesn't. Nothing here is changed or removed.", secondary: true), pw, summary, error);
        content.MinWidth = 400;
        var d = Make("Restore a backup", content, "Open", "Cancel");
        Backup.Plan? plan = null;
        d.PrimaryButtonClick += async (s, e) =>
        {
            var def = e.GetDeferral();
            error.Show(null);
            try
            {
                if (plan is null)
                {
                    e.Cancel = true;
                    plan = await Vault.PlanRestoreAsync(pw.Password, raw);
                    pw.IsEnabled = false;
                    summary.Text = plan.Add.Count == 0
                        ? $"Everything in it is already here ({plan.Skipped} items)."
                        : $"Adds {plan.Add.Count} item{(plan.Add.Count == 1 ? "" : "s")}" + (plan.Skipped > 0 ? $"; {plan.Skipped} already here are skipped." : ".");
                    s.PrimaryButtonText = plan.Add.Count == 0 ? "" : "Restore";
                    return;
                }
                var n = await Vault.RestoreBackupAsync(plan);
                Win.Toast($"Restored {n} item{(n == 1 ? "" : "s")}.");
            }
            catch (StoriiException ex)
            {
                error.Show(ex.Message);
                e.Cancel = true;
            }
            finally { def.Complete(); }
        };
        await d.ShowAsync();
    }

    /// <summary>Imports another app's export: pick a file, ask for the Authy backup password if needed, show what
    /// happens to each entry, then write.</summary>
    public static async Task ImportFrom()
    {
        var picker = new FileOpenPicker(Win.AppWindow.Id);
        foreach (var ext in new[] { ".csv", ".json", ".1pux", ".txt", "*" }) picker.FileTypeFilter.Add(ext);
        var file = await OnePicker(() => picker.PickSingleFileAsync());
        if (file is null) return;
        byte[] raw;
        try
        {
            var info = new FileInfo(file.Path);
            var zip = file.Path.EndsWith(".1pux", StringComparison.OrdinalIgnoreCase) || file.Path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
            if (!zip && info.Length > Import.MaxBytes)
            {
                Win.Toast("That file is too big for a password export.", error: true);
                return;
            }
            raw = await File.ReadAllBytesAsync(file.Path);
        }
        catch (IOException e)
        {
            Win.Toast(e.Message, error: true);
            return;
        }

        var authy = Ui.PasswordBox("Authy backup password");
        var error = Ui.Error();
        var summary = Ui.Body("");
        var details = Ui.Stack(2);
        var detailScroll = Ui.Scroll(details, padding: 0);
        detailScroll.MaxHeight = 260;
        detailScroll.Visibility = Visibility.Collapsed;
        var needPassword = false;
        try { needPassword = raw.Length < 4 || raw[0] != 'P' ? Import.Detect(System.Text.Encoding.UTF8.GetString(raw)) == Import.Kind.Authy : false; }
        catch (ArgumentException) { }
        authy.Visibility = needPassword ? Visibility.Visible : Visibility.Collapsed;
        var content = Ui.Stack(12,
            Ui.Body(needPassword ? "This Authy export is encrypted with your Authy backup password." : $"From {Path.GetFileName(file.Path)}", secondary: true),
            authy, summary, detailScroll, error);
        content.MinWidth = 460;
        var d = Make("Import", content, needPassword ? "Open" : "Import", "Cancel");
        Import.Plan? plan = null;

        async Task<bool> Prepare()
        {
            error.Show(null);
            try
            {
                var pw = authy.Password;
                var parsed = await Task.Run(() => Import.Read(raw, pw));
                plan = Vault.PlanImport(parsed);
                authy.IsEnabled = false;
                Show(parsed, plan);
                d.PrimaryButtonText = plan.Writes.Count == 0 ? "" : "Import";
                return true;
            }
            catch (StoriiException ex)
            {
                error.Show(ex.Message);
                return false;
            }
        }

        void Show(Import.Parsed parsed, Import.Plan p)
        {
            int add = p.Count(Import.Action.Add), user = p.Count(Import.Action.Username), skip = p.Count(Import.Action.Skip), bad = p.Count(Import.Action.Invalid);
            var parts = new List<string>();
            if (add > 0) parts.Add($"adds {add} item{(add == 1 ? "" : "s")}");
            if (user > 0) parts.Add($"fills in {user} username{(user == 1 ? "" : "s")}");
            if (skip > 0) parts.Add($"skips {skip} already here");
            if (bad > 0) parts.Add($"leaves out {bad} without a password or number");
            summary.Text = parsed.Count == 0 && parsed.Failed.Count == 0 ? "There's nothing to import in this file."
                : parts.Count == 0 ? "Nothing to change."
                : char.ToUpperInvariant(parts[0][0]) + string.Join(", ", parts)[1..] + ".";
            if (parsed.Failed.Count > 0 && parts.Count > 0)
                summary.Text = summary.Text[..^1] + $", {parsed.Failed.Count} couldn't be read.";
            var differs = p.Lines.Count(l => l.Differs);
            if (differs > 0)
                summary.Text += $" {differs} of the new logins have a different password than one already saved for the same site and username: check which is current.";
            details.Children.Clear();
            foreach (var l in p.Lines)
            {
                var (glyph, what) = l.Action switch
                {
                    Import.Action.Add => (G.Add, l.Differs ? "New (another password is saved)" : "New"),
                    Import.Action.Username => (G.Person, "Username filled in"),
                    Import.Action.Skip => (G.Accept, "Already here"),
                    _ => (G.Warning, "Left out"),
                };
                details.Children.Add(Line(glyph, l.Name == "" ? "(no name)" : l.Name, l.Site == "" ? what : $"{l.Site} · {what}"));
            }
            foreach (var f in parsed.Failed) details.Children.Add(Line(G.ErrorBadge, f, "Couldn't be read"));
            detailScroll.Visibility = details.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        static UIElement Line(string glyph, string name, string sub)
        {
            var row = Ui.Row(10, Ui.Icon(glyph, 14), Ui.Stack(0, Ui.Body(name), Ui.Caption(sub)));
            row.Padding = new Thickness(0, 4, 0, 4);
            return row;
        }

        if (!needPassword && !await Prepare()) d.PrimaryButtonText = "";
        d.PrimaryButtonClick += async (s, e) =>
        {
            var def = e.GetDeferral();
            try
            {
                if (plan is null)
                {
                    e.Cancel = true;
                    await Prepare();
                    return;
                }
                await Vault.ImportAsync(plan);
                var secrets = plan.Writes.Count(w => w.Item.IsSecret);
                var sites = plan.Writes.Count(w => w.Item.IsContext);
                Win.Toast($"Imported {secrets} item{(secrets == 1 ? "" : "s")}" + (sites > 0 ? $" and {sites} website{(sites == 1 ? "" : "s")}." : "."));
            }
            catch (StoriiException ex)
            {
                error.Show(ex.Message);
                e.Cancel = true;
            }
            finally { def.Complete(); }
        };
        await d.ShowAsync();
    }
}
