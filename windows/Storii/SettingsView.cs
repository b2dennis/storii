using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Win32;
using Storii.Core;

namespace Storii.App;

public sealed class SettingsView : UserControl, IRefresh
{
    static Vault Vault => App.Current.Vault;
    static MainWindow Win => App.Current.Window;
    static AppSettings S => App.Current.Settings;

    public SettingsView() => Refresh();

    string shown = "";

    /// <summary>Rebuilds the page only when the account it shows changed. The vault changes after every sync (once a
    /// minute), and rebuilding then would swap the buttons out from under a click and drop the keyboard focus.</summary>
    public void Refresh()
    {
        var now = string.Join("\n", Vault.Username, Vault.Server, Vault.Fingerprint, Vault.File);
        if (now == shown) return;
        shown = now;
        var body = Ui.Stack(8, Ui.Title("Settings"));
        void Head(string t)
        {
            var h = Ui.Strong(t);
            h.Margin = new Thickness(0, 16, 0, 4);
            body.Children.Add(h);
        }

        Head("Account");
        var fp = Ui.Text(Vault.Fingerprint is { Length: > 0 } f ? f : "not set up yet", "CaptionTextBlockStyle", secondary: true, selectable: true);
        fp.FontFamily = Ui.Mono;
        body.Children.Add(Ui.SettingRow(G.Person, Vault.Username, Vault.Server, Ui.Button("Log out", G.Leave, () => _ = Logout())));
        // Under the description, not beside it: the fingerprint is long and would squeeze a narrow window.
        var fpRow = Ui.SettingRow(G.Fingerprint, "Your fingerprint", "People who add you to a share compare this with what their app shows.", null);
        fp.TextWrapping = TextWrapping.Wrap;
        ((StackPanel)((Grid)fpRow.Child).Children[1]).Children.Add(fp);
        body.Children.Add(fpRow);
        body.Children.Add(Ui.SettingRow(G.Key, "Master password", "Change it here; other devices are signed out.", Ui.Button("Change…", click: () => App.Current.Window.Fire(() => Dialogs.ChangePassword()))));

        Head("Security");
        var hello = new ToggleSwitch { IsOn = Hello.Enabled(Vault.Username), OnContent = "", OffContent = "" };
        hello.IsEnabled = false;
        var helloRow = Ui.SettingRow(G.Hello, "Unlock with Windows Hello", "Face, fingerprint or PIN instead of the master password, on this PC.", hello);
        _ = Hello.Available().ContinueWith(t => App.Current.Dispatcher.TryEnqueue(() =>
        {
            hello.IsEnabled = t.Result || hello.IsOn; // still lets you turn it off
            if (!t.Result)
                ((TextBlock)((StackPanel)((Grid)helloRow.Child).Children[1]).Children[1]).Text =
                    "Set up a Windows Hello PIN, face or fingerprint first (Windows Settings → Accounts → Sign-in options).";
        }), TaskScheduler.Default);
        var helloBusy = false;
        hello.Toggled += async (_, _) =>
        {
            if (helloBusy || hello.IsOn == Hello.Enabled(Vault.Username)) return;
            helloBusy = true;
            try
            {
                if (hello.IsOn) await Hello.Enable(Vault.Username, Vault.Key ?? throw new StoriiException("Locked"));
                else await Hello.Disable(Vault.Username);
                Win.Toast(hello.IsOn ? "Windows Hello unlocks storii now." : "Windows Hello is off.");
            }
            catch (Exception e) when (e is StoriiException or System.Runtime.InteropServices.COMException or IOException)
            {
                Win.Toast(e.Message, error: true);
                hello.IsOn = Hello.Enabled(Vault.Username);
            }
            finally { helloBusy = false; }
        };
        body.Children.Add(helloRow);

        var lockAfter = Ui.Combo("", [("1", "1 minute"), ("5", "5 minutes"), ("10", "10 minutes"), ("30", "30 minutes"), ("60", "1 hour"), ("0", "Never")], S.LockMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture));
        lockAfter.SelectionChanged += (_, _) => Save(() => S.LockMinutes = int.Parse(lockAfter.Selected(), System.Globalization.CultureInfo.InvariantCulture));
        body.Children.Add(Ui.SettingRow(G.Lock, "Lock when idle", "Also locks when Windows locks.", lockAfter));

        var lockMin = new ToggleSwitch { IsOn = S.LockOnMinimize, OnContent = "", OffContent = "" };
        lockMin.Toggled += (_, _) => Save(() => S.LockOnMinimize = lockMin.IsOn);
        body.Children.Add(Ui.SettingRow(G.Lock, "Lock when minimized", "", lockMin));

        var clear = Ui.Combo("", [("10", "10 seconds"), ("30", "30 seconds"), ("60", "1 minute"), ("120", "2 minutes")], S.ClearSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        clear.SelectionChanged += (_, _) => Save(() => S.ClearSeconds = int.Parse(clear.Selected(), System.Globalization.CultureInfo.InvariantCulture));
        body.Children.Add(Ui.SettingRow(G.Copy, "Clear copied secrets after", "Copied secrets never go into clipboard history or to other devices.", clear));

        Head("App");
        var theme = Ui.Combo("", [("system", "Windows setting"), ("light", "Light"), ("dark", "Dark")], S.Theme);
        theme.SelectionChanged += (_, _) =>
        {
            Save(() => S.Theme = theme.Selected());
            if (Win.Content is FrameworkElement fe)
                fe.RequestedTheme = S.Theme switch { "light" => ElementTheme.Light, "dark" => ElementTheme.Dark, _ => ElementTheme.Default };
        };
        body.Children.Add(Ui.SettingRow(G.Settings, "Theme", "", theme));

        var start = new ToggleSwitch { IsOn = StartsWithWindows, OnContent = "", OffContent = "" };
        start.Toggled += (_, _) =>
        {
            try { StartsWithWindows = start.IsOn; }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { Win.Toast(e.Message, error: true); }
        };
        body.Children.Add(Ui.SettingRow(G.App, "Start with Windows", "Opens storii (locked) when you sign in.", start));

        Head("Backups");
        body.Children.Add(Ui.SettingRow(G.Download, "Save a backup", "An encrypted file of everything you can read, shares included.", Ui.Button("Save…", click: () => App.Current.Window.Fire(() => Dialogs.ExportBackup()))));
        body.Children.Add(Ui.SettingRow(G.Upload, "Restore a backup", "Adds what's missing; nothing is overwritten.", Ui.Button("Open…", click: () => App.Current.Window.Fire(() => Dialogs.RestoreBackup()))));
        body.Children.Add(Ui.SettingRow(G.Import, "Import from another app", "Bitwarden, 1Password, Google, Chrome, Firefox, Authy or otpauth:// lists. Importing twice is safe.", Ui.Button("Import…", click: () => App.Current.Window.Fire(() => Dialogs.ImportFrom()))));

        Head("About");
        var version = typeof(SettingsView).Assembly.GetName().Version?.ToString(3) ?? "";
        body.Children.Add(Ui.SettingRow(G.Info, "storii for Windows " + version, $"The vault is shared with the storii CLI and tray on this PC ({Path.GetDirectoryName(Vault.File)}). Shortcuts: Ctrl+F search, Ctrl+N new password, Ctrl+G generator, Ctrl+R sync, Ctrl+L lock.", null));
        var offset = (Content as ScrollViewer)?.VerticalOffset ?? 0;
        var scroll = Ui.Scroll(body, 860, 28);
        Content = scroll;
        if (offset > 0) scroll.Loaded += (_, _) => scroll.ChangeView(null, offset, null, true);
    }

    static void Save(Action change)
    {
        change();
        try { S.Save(); } catch (IOException e) { Win.Toast(e.Message, error: true); }
    }

    async Task Logout()
    {
        if (!await Win.Confirm("Log out?", "This PC forgets the vault (the CLI and tray too). It stays on the server; log in again any time.", "Log out", destructive: true)) return;
        if (Hello.Enabled(Vault.Username)) await Hello.Disable(Vault.Username);
        await Vault.LogoutAsync();
    }

    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    static bool StartsWithWindows
    {
        get
        {
            using var k = Registry.CurrentUser.OpenSubKey(RunKey);
            return k?.GetValue("storii") is string;
        }
        set
        {
            using var k = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) k.SetValue("storii", $"\"{Environment.ProcessPath}\"");
            else k.DeleteValue("storii", false);
        }
    }
}
