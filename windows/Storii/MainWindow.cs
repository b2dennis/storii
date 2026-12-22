using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Storii.Core;

namespace Storii.App;

/// <summary>The one window: a custom title bar over Mica, and the setup, unlock or vault page. It also keeps the vault
/// fresh (sync every few minutes, reload when the CLI or tray change the shared file) and locks it when idle.</summary>
public sealed class MainWindow : Window
{
    readonly Grid root = new();
    readonly Grid titleBar = new() { Height = 48 };
    readonly TextBlock titleText = new() { Text = "storii", VerticalAlignment = VerticalAlignment.Center, Style = Ui.Style("CaptionTextBlockStyle") };
    readonly ContentControl host = new() { HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Stretch };
    readonly InfoBar toast = new() { IsClosable = true, VerticalAlignment = VerticalAlignment.Bottom, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(16), MaxWidth = 560 };
    readonly DispatcherQueueTimer tick;
    CancellationTokenSource? toastCts;
    DateTime lastInput = DateTime.UtcNow, fileTime, lastSync;
    bool active = true;
    string page = "";
    bool syncing, forceSetup;

    public void SetupDone() => forceSetup = false;

    Vault Vault => App.Current.Vault;
    public VaultPage? VaultPage { get; private set; }

    public MainWindow()
    {
        Title = "storii";
        SystemBackdrop = new MicaBackdrop();
        ExtendsContentIntoTitleBar = true;
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        var icon = Path.Combine(AppContext.BaseDirectory, "Assets", "storii.ico");
        if (File.Exists(icon)) AppWindow.SetIcon(icon);

        var logo = new Image { Width = 16, Height = 16, Margin = new Thickness(16, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
        var png = Path.Combine(AppContext.BaseDirectory, "Assets", "storii.png");
        if (File.Exists(png)) logo.Source = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(png));
        var tb = Ui.Row(0, logo, titleText);
        titleBar.Children.Add(tb);
        SetTitleBar(titleBar);

        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.Children.Add(titleBar);
        Grid.SetRow(host, 1);
        root.Children.Add(host);
        Grid.SetRow(toast, 1);
        toast.IsOpen = false;
        root.Children.Add(toast);
        Content = root;

        // Any input in the window counts as use, for the auto-lock.
        root.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler((_, _) => lastInput = DateTime.UtcNow), true);
        root.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, _) => lastInput = DateTime.UtcNow), true);

        var dpi = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96.0;
        // 1180x780, but never bigger than the screen's work area (portrait or small screens), centred in it.
        var work = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Nearest).WorkArea;
        var w = Math.Min((int)(1180 * dpi), work.Width - (int)(16 * dpi));
        var h = Math.Min((int)(780 * dpi), work.Height - (int)(16 * dpi));
        AppWindow.MoveAndResize(new Windows.Graphics.RectInt32(work.X + (work.Width - w) / 2, work.Y + (work.Height - h) / 2, w, h));
        AppWindow.Changed += (snd, e) =>
        {
            if (e.DidPresenterChange && AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } && App.Current.Settings.LockOnMinimize)
                Lock();
        };
        Activated += (snd, e) =>
        {
            active = e.WindowActivationState != WindowActivationState.Deactivated;
            if (e.WindowActivationState != WindowActivationState.Deactivated && Vault.IsUnlocked && DateTime.UtcNow - lastSync > TimeSpan.FromMinutes(1))
                _ = Sync(quiet: true);
        };
        Closed += (_, _) => _ = Copier.ClearIfOurs();

        // Locking Windows locks the vault too.
        Microsoft.Win32.SystemEvents.SessionSwitch += (snd, e) =>
        {
            if (e.Reason is Microsoft.Win32.SessionSwitchReason.SessionLock or Microsoft.Win32.SessionSwitchReason.ConsoleDisconnect)
                App.Current.Dispatcher.TryEnqueue(Lock);
        };

        Vault.Changed += () =>
        {
            fileTime = Vault.FileTime;
            Refresh();
        };
        fileTime = Vault.FileTime;
        tick = DispatcherQueue.CreateTimer();
        tick.Interval = TimeSpan.FromSeconds(1);
        tick.Tick += (_, _) => Tick();
        tick.Start();
        Refresh();
    }

    [DllImport("user32.dll")] static extern uint GetDpiForWindow(nint hwnd);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(nint hwnd);

    public nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);
    public XamlRoot XamlRoot => root.XamlRoot;

    public void Bring()
    {
        if (AppWindow.Presenter is OverlappedPresenter p && p.State == OverlappedPresenterState.Minimized) p.Restore();
        AppWindow.Show();
        Activate();
        SetForegroundWindow(Hwnd);
    }

    void Tick()
    {
        // The CLI or tray wrote the shared state file: pick up their changes (or their logout).
        var ft = Vault.FileTime;
        if (ft != fileTime)
        {
            fileTime = ft;
            Vault.Reload();
        }
        if (Vault.IsUnlocked)
        {
            var mins = App.Current.Settings.LockMinutes;
            if (mins > 0 && DateTime.UtcNow - lastInput > TimeSpan.FromMinutes(mins)) Lock();
            // Every minute while the window is in front (changes from other devices show up soon), else every 5.
            else if (DateTime.UtcNow - lastSync > TimeSpan.FromMinutes(active ? 1 : 5)) _ = Sync(quiet: true);
        }
        VaultPage?.Tick();
    }

    public void Lock()
    {
        if (!Vault.IsUnlocked) return;
        _ = Copier.ClearIfOurs();
        Vault.Lock();
    }

    public async Task Sync(bool quiet = false)
    {
        if (syncing || !Vault.IsUnlocked) return;
        syncing = true;
        lastSync = DateTime.UtcNow;
        try
        {
            await Vault.SyncAsync();
            if (!quiet) Toast("Up to date.");
        }
        catch (ApiException e) when (e.Unauthorized) { Toast("Your session ended. Log in again.", error: true); }
        catch (StoriiException e) { if (!quiet) Toast(e.Message, error: true); }
        finally { syncing = false; }
        VaultPage?.SetSyncStatus(lastSync);
    }

    /// <summary>Shows the page that fits the vault's state; keeps the vault page while it stays unlocked.</summary>
    void Refresh()
    {
        // An ended session (password changed elsewhere, signed out remotely) needs a fresh login.
        var want = !Vault.IsSetUp || Vault.IsExpired || forceSetup ? "setup" : Vault.IsUnlocked ? "vault" : "unlock";
        titleText.Text = Vault.IsSetUp ? $"storii · {Vault.Username}" : "storii";
        if (want == page)
        {
            VaultPage?.Reload();
            return;
        }
        page = want;
        VaultPage = null;
        switch (want)
        {
            case "setup":
                host.Content = new SetupPage();
                break;
            case "unlock":
                host.Content = new UnlockPage();
                break;
            default:
                lastInput = DateTime.UtcNow;
                VaultPage = new VaultPage();
                host.Content = VaultPage;
                lastSync = DateTime.MinValue; // unlocking works offline: sync on the next tick
                break;
        }
    }

    public void ShowSetup()
    {
        forceSetup = true;
        page = "";
        Refresh();
    }

    public void Toast(string message, bool error = false)
    {
        toastCts?.Cancel();
        toast.Severity = error ? InfoBarSeverity.Error : InfoBarSeverity.Success;
        toast.Title = "";
        toast.Message = message;
        toast.IsOpen = true;
        var cts = toastCts = new CancellationTokenSource();
        _ = Task.Delay(error ? 8000 : 3000, cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) App.Current.Dispatcher.TryEnqueue(() => toast.IsOpen = false);
        }, TaskScheduler.Default);
    }

    /// <summary>Runs an action, showing a failure as a toast. Returns whether it worked.</summary>
    /// <summary>Runs a button's task without awaiting it, and shows what went wrong instead of dropping the error.</summary>
    public async void Fire(Func<Task> action)
    {
        try { await action(); }
        catch (Exception e) { Toast($"Something went wrong: {e.Message}", error: true); }
    }

    public async Task<bool> Try(Func<Task> action, string? done = null)
    {
        try
        {
            await action();
            if (done is not null) Toast(done);
            return true;
        }
        catch (StoriiException e)
        {
            Toast(e.Message, error: true);
            return false;
        }
        catch (IOException e)
        {
            Toast(e.Message, error: true);
            return false;
        }
    }

    public void Copy(string id, string what, string value)
    {
        if (value == "") return;
        Copier.Copy(value);
        App.Current.RememberUse(id);
        Toast($"Copied {what}. It's cleared from the clipboard in {Math.Max(5, App.Current.Settings.ClearSeconds)} s.");
    }

    public async Task<bool> Confirm(string title, string message, string yes, bool destructive = false)
    {
        var d = new ContentDialog
        {
            Title = title, Content = Ui.Body(message), PrimaryButtonText = yes, CloseButtonText = "Cancel",
            DefaultButton = destructive ? ContentDialogButton.Close : ContentDialogButton.Primary, XamlRoot = XamlRoot,
        };
        return await d.ShowAsync() == ContentDialogResult.Primary;
    }
}
