using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Storii.Core;

namespace Storii.App;

/// <summary>Log in to (or create) an account on a storii server. Also shown when the session ended.</summary>
public sealed class SetupPage : UserControl
{
    readonly TextBox server = Ui.TextBox("Server", placeholder: "https://storii.example.com");
    readonly TextBox user = Ui.TextBox("Username");
    readonly PasswordBox password = Ui.PasswordBox("Master password");
    readonly PasswordBox confirm = Ui.PasswordBox("Repeat the master password");
    readonly TextBlock hint = Ui.Caption(Crypto.WeakPasswordHint);
    readonly TextBlock error = Ui.Error();
    readonly SelectorBar mode = new();
    readonly Button go = Ui.Button("Log in", accent: true);
    readonly ProgressRing busy = new() { IsActive = false, Width = 20, Height = 20 };
    readonly CheckBox understood = new() { Content = "I understand nobody can recover my vault if I forget the master password." };

    bool Register => mode.SelectedItem == mode.Items[1];

    public SetupPage()
    {
        var v = App.Current.Vault;
        server.Text = v.Server != "" ? v.Server : "";
        user.Text = v.Username;
        mode.Items.Add(new SelectorBarItem { Text = "Log in", IsSelected = true });
        mode.Items.Add(new SelectorBarItem { Text = "Create account" });
        mode.SelectionChanged += (_, _) => Update();

        go.HorizontalAlignment = HorizontalAlignment.Stretch;
        go.Click += (_, _) => _ = Submit();
        password.OnEnter(() => { if (Register) confirm.Focus(FocusState.Keyboard); else _ = Submit(); });
        confirm.OnEnter(() => _ = Submit());
        user.OnEnter(() => password.Focus(FocusState.Keyboard));
        server.OnEnter(() => user.Focus(FocusState.Keyboard));

        var intro = v.IsExpired
            ? Ui.Body("Your session on this PC ended (the master password was changed or this device was signed out). Log in again.", secondary: true)
            : Ui.Body("A zero-knowledge password manager: everything is encrypted on this PC before it reaches your server.", secondary: true);
        var logo = new Image { Width = 40, Height = 40, VerticalAlignment = VerticalAlignment.Center };
        var png = Path.Combine(AppContext.BaseDirectory, "Assets", "storii.png");
        if (File.Exists(png)) logo.Source = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(png));

        // The ring sits inside the button's right end, so the button is as wide as the fields.
        busy.HorizontalAlignment = HorizontalAlignment.Right;
        busy.Margin = new Thickness(0, 0, 12, 0);
        busy.IsHitTestVisible = false;
        busy.Foreground = Ui.Brush("TextOnAccentFillColorPrimaryBrush");
        var submit = new Grid();
        submit.Children.Add(go);
        submit.Children.Add(busy);
        var form = Ui.Stack(12, mode, server, user, password, confirm, hint, understood, error, submit);
        var card = Ui.Card(form, 20);
        var col = Ui.Stack(12, Ui.Row(12, logo, Ui.Title(v.IsExpired ? "Log in again" : "Welcome to storii")), intro, card);
        if (v.IsSetUp)
        {
            var other = new HyperlinkButton { Content = "Use another account (forgets this PC's copy of the vault)" };
            other.Click += async (_, _) =>
            {
                if (await App.Current.Window.Confirm("Use another account?", $"This PC forgets {v.Username}'s vault. It stays on the server.", "Forget it", destructive: true))
                    await v.LogoutAsync();
            };
            if (v.IsExpired) col.Children.Add(other);
        }
        col.MaxWidth = 440;
        col.VerticalAlignment = VerticalAlignment.Center;
        col.HorizontalAlignment = HorizontalAlignment.Center;
        col.Margin = new Thickness(24, 16, 24, 24);
        Content = new ScrollViewer { Content = col, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Loaded += (_, _) => (server.Text == "" ? (Control)server : user.Text == "" ? user : password).Focus(FocusState.Programmatic);
        Update();
    }

    void Update()
    {
        var r = Register;
        confirm.Visibility = hint.Visibility = understood.Visibility = r ? Visibility.Visible : Visibility.Collapsed;
        go.Content = r ? "Create account" : "Log in";
        error.Show(null);
    }

    async Task Submit()
    {
        error.Show(null);
        var r = Register;
        if (server.Text.Trim() == "" || user.Text.Trim() == "" || password.Password == "")
        {
            error.Show("Fill in the server, your username and the master password.");
            return;
        }
        if (r)
        {
            if (password.Password != confirm.Password) { error.Show("The two master passwords differ."); return; }
            if (Crypto.IsWeakPassword(password.Password)) { error.Show("That master password is too weak. " + Crypto.WeakPasswordHint); return; }
            if (understood.IsChecked != true) { error.Show("Tick the box: there's no way to recover a forgotten master password."); return; }
        }
        go.IsEnabled = false;
        busy.IsActive = true;
        try
        {
            await App.Current.Vault.LoginAsync(server.Text.Trim(), user.Text.Trim(), password.Password, r, "storii for Windows on " + Environment.MachineName);
            App.Current.Window.SetupDone();
        }
        catch (ApiException e) when (e.Unauthorized) { error.Show("Wrong username or master password."); }
        catch (StoriiException e) { error.Show(e.Message); }
        catch (IOException e) { error.Show(e.Message); }
        finally
        {
            go.IsEnabled = true;
            busy.IsActive = false;
            password.Password = confirm.Password = "";
        }
    }
}
