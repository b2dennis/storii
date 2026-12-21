using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Storii.Core;

namespace Storii.App;

/// <summary>The locked vault: master password or Windows Hello. Works offline.</summary>
public sealed class UnlockPage : UserControl
{
    readonly PasswordBox password = Ui.PasswordBox("", "Master password");
    readonly TextBlock error = Ui.Error();
    readonly Button go = Ui.Button("Unlock", G.Unlock, accent: true);
    readonly Button hello = Ui.Button("Windows Hello", G.Hello);
    readonly ProgressRing busy = new() { IsActive = false, Width = 20, Height = 20 };

    static bool triedHello;

    public UnlockPage()
    {
        var v = App.Current.Vault;
        go.Click += (_, _) => _ = Submit();
        password.OnEnter(() => _ = Submit());
        hello.Click += (_, _) => _ = UseHello();
        hello.Visibility = Hello.Enabled(v.Username) ? Visibility.Visible : Visibility.Collapsed;

        var lockIcon = Ui.Icon(G.Lock, 40);
        lockIcon.HorizontalAlignment = HorizontalAlignment.Left;
        var other = new HyperlinkButton { Content = "Log in with another account" };
        other.Click += async (_, _) =>
        {
            if (await App.Current.Window.Confirm("Log in with another account?", $"This PC forgets {v.Username}'s vault (it stays on the server) and asks for the new account.", "Continue", destructive: true))
            {
                await v.LogoutAsync();
            }
        };
        var col = Ui.Stack(16,
            lockIcon,
            Ui.Title("storii is locked"),
            Ui.Body($"{v.Username} on {v.Server}", secondary: true),
            Ui.Card(Ui.Stack(12, password, error, Ui.Columns((Ui.Star, Ui.Row(8, go, hello)), (Ui.Auto, busy))), 20),
            other);
        col.MaxWidth = 420;
        col.VerticalAlignment = VerticalAlignment.Center;
        col.HorizontalAlignment = HorizontalAlignment.Center;
        col.Margin = new Thickness(24);
        Content = new ScrollViewer { Content = col, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Loaded += (_, _) =>
        {
            password.Focus(FocusState.Programmatic);
            // Offer Hello straight away the first time; after a manual lock, wait for the button.
            if (hello.Visibility == Visibility.Visible && !triedHello)
            {
                triedHello = true;
                _ = UseHello();
            }
        };
    }

    async Task Submit()
    {
        if (password.Password == "") return;
        error.Show(null);
        go.IsEnabled = false;
        busy.IsActive = true;
        try { await App.Current.Vault.UnlockAsync(password.Password); }
        catch (StoriiException e) { error.Show(e.Message); }
        finally
        {
            go.IsEnabled = true;
            busy.IsActive = false;
            password.Password = "";
        }
    }

    async Task UseHello()
    {
        error.Show(null);
        try
        {
            var v = App.Current.Vault;
            v.Unlock(await Hello.Unlock(v.Username));
        }
        catch (DecryptionException) { error.Show("The key from Windows Hello no longer opens this vault. Use the master password."); }
        catch (StoriiException e) { error.Show(e.Message); }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { error.Show("Windows Hello: " + e.Message); }
    }
}
