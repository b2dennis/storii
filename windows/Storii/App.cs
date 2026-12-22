using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.XamlTypeInfo;
using Microsoft.Windows.AppLifecycle;
using Storii.Core;

namespace Storii.App;

public static class Program
{
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    static extern int RegisterApplicationRestart(string? commandLine, int flags);

    [STAThread]
    static int Main()
    {
        WinRT.ComWrappersSupport.InitializeComWrappers();
        // One window: a second start brings the running one to the front.
        var me = AppInstance.FindOrRegisterForKey("storii-app");
        if (!me.IsCurrent)
        {
            var args = AppInstance.GetCurrent().GetActivatedEventArgs();
            Task.Run(() => me.RedirectActivationToAsync(args).AsTask()).Wait();
            return 0;
        }
        // The installer closes a running storii to update it: this lets Windows open it again afterwards. Not after a
        // crash (1), a hang (2) or a reboot (8): that's what "Start with Windows" is for.
        RegisterApplicationRestart(null, 1 | 2 | 8);
        Application.Start(p =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
            _ = new App(me);
        });
        return 0;
    }
}

/// <summary>The application: one vault, one window. A code-only WinUI app supplies the controls' XAML metadata itself.</summary>
public sealed class App : Application, IXamlMetadataProvider
{
    readonly XamlControlsXamlMetaDataProvider provider = new();
    public static new App Current => (App)Application.Current;

    public Vault Vault { get; } = new(Vault.DefaultFile);
    public AppSettings Settings { get; } = AppSettings.Load();
    public MainWindow Window { get; private set; } = null!;
    public DispatcherQueue Dispatcher { get; } = DispatcherQueue.GetForCurrentThread();

    public App(AppInstance instance)
    {
        RequestedTheme = Settings.Theme switch { "light" => ApplicationTheme.Light, "dark" => ApplicationTheme.Dark, _ => RequestedTheme };
        instance.Activated += (_, _) => Dispatcher.TryEnqueue(() => Window?.Bring());
        UnhandledException += (snd, e) =>
        {
            e.Handled = true;
            Window?.Toast(e.Exception.Message, error: true);
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        Resources.MergedDictionaries.Add(new Microsoft.UI.Xaml.Controls.XamlControlsResources());
        Window = new MainWindow();
        Window.Activate();
    }

    public IXamlType GetXamlType(Type type) => provider.GetXamlType(type);
    public IXamlType GetXamlType(string fullName) => provider.GetXamlType(fullName);
    public XmlnsDefinition[] GetXmlnsDefinitions() => provider.GetXmlnsDefinitions();

    public void RememberUse(string id)
    {
        Settings.Recent = QuickSearch.Recent(Settings.Recent, id);
        try { Settings.Save(); } catch (IOException) { }
    }
}
