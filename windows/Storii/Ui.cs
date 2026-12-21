using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;

namespace Storii.App;

/// <summary>Small builders for the code-only UI (no XAML files, so it also compiles on Linux).</summary>
static class Ui
{
    public static T Res<T>(string key) => (T)Application.Current.Resources[key];
    public static Style Style(string key) => Res<Style>(key);
    public static Brush Brush(string key) => Res<Brush>(key);

    public static readonly FontFamily Mono = new("Cascadia Mono, Consolas");

    public static TextBlock Text(string text, string? style = null, bool wrap = true, bool secondary = false, bool selectable = false)
    {
        var t = new TextBlock { Text = text, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap, IsTextSelectionEnabled = selectable };
        if (!wrap) t.TextTrimming = TextTrimming.CharacterEllipsis;
        if (style is not null) t.Style = Style(style);
        if (secondary) t.Foreground = Brush("TextFillColorSecondaryBrush");
        return t;
    }

    public static TextBlock Title(string text) => Text(text, "TitleTextBlockStyle");
    public static TextBlock Subtitle(string text) => Text(text, "SubtitleTextBlockStyle");
    public static TextBlock Caption(string text) => Text(text, "CaptionTextBlockStyle", secondary: true);
    public static TextBlock Body(string text, bool secondary = false) => Text(text, "BodyTextBlockStyle", secondary: secondary);
    public static TextBlock Strong(string text) => Text(text, "BodyStrongTextBlockStyle");

    public static FontIcon Icon(string glyph, double size = 16) => new() { Glyph = glyph, FontSize = size };

    public static object Label(string glyph, string text)
    {
        if (glyph == "") return text;
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        p.Children.Add(Icon(glyph, 14));
        p.Children.Add(new TextBlock { Text = text });
        return p;
    }

    public static Button Button(string text, string glyph = "", Action? click = null, bool accent = false, string? tip = null)
    {
        var b = new Button { Content = Label(glyph, text) };
        if (accent) b.Style = Style("AccentButtonStyle");
        if (click is not null) b.Click += (_, _) => click();
        if (tip is not null) ToolTipService.SetToolTip(b, tip);
        return b;
    }

    /// <summary>A small icon-only button with a tooltip.</summary>
    public static Button IconButton(string glyph, string tip, Action click)
    {
        var b = new Button { Content = Icon(glyph, 14), Padding = new Thickness(8, 6, 8, 6), Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent), BorderThickness = new Thickness(0) };
        ToolTipService.SetToolTip(b, tip);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(b, tip);
        b.Click += (_, _) => click();
        return b;
    }

    public static StackPanel Stack(double spacing = 8, params UIElement[] children)
    {
        var p = new StackPanel { Spacing = spacing };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }

    public static StackPanel Row(double spacing = 8, params UIElement[] children)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = spacing };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }

    /// <summary>A rounded card, the Fluent way of grouping settings and fields.</summary>
    public static Border Card(UIElement child, double padding = 16) => new()
    {
        Child = child,
        Padding = new Thickness(padding),
        CornerRadius = new CornerRadius(8),
        Background = Brush("CardBackgroundFillColorDefaultBrush"),
        BorderBrush = Brush("CardStrokeColorDefaultBrush"),
        BorderThickness = new Thickness(1),
    };

    /// <summary>A settings row: title and description left, a control right.</summary>
    public static Border SettingRow(string glyph, string title, string description, UIElement? control)
    {
        var g = new Grid { ColumnSpacing = 16 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var icon = Icon(glyph, 18);
        icon.VerticalAlignment = VerticalAlignment.Center;
        g.Children.Add(icon);
        var texts = Stack(2, Body(title), Caption(description));
        texts.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(texts, 1);
        g.Children.Add(texts);
        if (control is FrameworkElement fe)
        {
            fe.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(fe, 2);
            g.Children.Add(fe);
        }
        return Card(g, 14);
    }

    public static Grid Columns(params (GridLength Width, UIElement? Child)[] cols)
    {
        var g = new Grid { ColumnSpacing = 8 };
        for (var i = 0; i < cols.Length; i++)
        {
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = cols[i].Width });
            if (cols[i].Child is { } c)
            {
                Grid.SetColumn((FrameworkElement)c, i);
                g.Children.Add(c);
            }
        }
        return g;
    }

    public static GridLength Star => new(1, GridUnitType.Star);
    public static GridLength Auto => GridLength.Auto;
    public static GridLength Px(double v) => new(v);

    /// <summary>A field header in the normal UI font, for fields whose text is monospace (the header inherits it).</summary>
    public static TextBlock PlainHeader(string text) =>
        new() { Text = text, FontFamily = (FontFamily)Application.Current.Resources["ContentControlThemeFontFamily"] };

    public static TextBox TextBox(string header, string text = "", string placeholder = "", bool mono = false, bool multiline = false)
    {
        var t = new TextBox { Header = header == "" ? null : header, Text = text, PlaceholderText = placeholder, IsSpellCheckEnabled = false };
        if (mono) { t.FontFamily = Mono; if (header != "") t.Header = PlainHeader(header); }
        if (multiline)
        {
            t.AcceptsReturn = true;
            t.TextWrapping = TextWrapping.Wrap;
            t.MinHeight = 80;
        }
        return t;
    }

    public static PasswordBox PasswordBox(string header, string placeholder = "") =>
        new() { Header = header == "" ? null : header, PlaceholderText = placeholder };

    public static TextBlock Error() => new() { Foreground = Brush("SystemFillColorCriticalBrush"), TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };

    public static void Show(this TextBlock error, string? message)
    {
        error.Text = message ?? "";
        error.Visibility = string.IsNullOrEmpty(message) ? Visibility.Collapsed : Visibility.Visible;
    }

    public static void OnEnter(this Control c, Action a) => c.KeyDown += (snd, e) =>
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            e.Handled = true;
            a();
        }
    };

    public static ComboBox Combo(string header, IEnumerable<(string Value, string Label)> options, string selected)
    {
        var c = new ComboBox { Header = header == "" ? null : header, MinWidth = 160 };
        foreach (var (v, l) in options) c.Items.Add(new ComboBoxItem { Content = l, Tag = v });
        c.SelectedIndex = Math.Max(0, options.Select(o => o.Value).ToList().IndexOf(selected));
        return c;
    }

    public static string Selected(this ComboBox c) => (c.SelectedItem as ComboBoxItem)?.Tag as string ?? "";

    public static ScrollViewer Scroll(UIElement content, double maxWidth = 900, double padding = 24)
    {
        if (content is FrameworkElement fe)
        {
            fe.MaxWidth = maxWidth;
            fe.HorizontalAlignment = HorizontalAlignment.Stretch;
            fe.Margin = new Thickness(padding, padding, padding, padding);
        }
        return new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Disabled };
    }

    public static MenuFlyoutItem MenuItem(string text, string glyph, Action click)
    {
        var m = new MenuFlyoutItem { Text = text, Icon = Icon(glyph) };
        m.Click += (_, _) => click();
        return m;
    }

    public static string Glyph(string? type) => type switch
    {
        "password" => G.Key,
        "totp" => G.Clock,
        "api_key" => G.Code,
        "note" => G.Note,
        "card" => G.Card,
        "passkey" => G.Fingerprint,
        "website" => G.Globe,
        "app" => G.App,
        _ => G.Tag,
    };

    public static string Ago(DateTimeOffset t)
    {
        var d = DateTimeOffset.Now - t;
        if (d.TotalSeconds < 60) return "just now";
        if (d.TotalMinutes < 60) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalHours < 24) return $"{(int)d.TotalHours} h ago";
        return t.LocalDateTime.ToString("d MMM yyyy, HH:mm", System.Globalization.CultureInfo.InvariantCulture);
    }

    public static string When(string? rfc3339) =>
        DateTimeOffset.TryParse(rfc3339, out var t) ? t.LocalDateTime.ToString("dddd d MMMM yyyy, HH:mm", System.Globalization.CultureInfo.InvariantCulture) : "";
}

/// <summary>Segoe Fluent Icons code points.</summary>
static class G
{
    public const string Key = "", Clock = "", Code = "", Note = "", Card = "", Fingerprint = "",
        Globe = "", App = "", Tag = "", All = "", People = "", Add = "", Delete = "",
        Lock = "", Unlock = "", Copy = "", Show = "", Hide = "", Edit = "", Open = "",
        Sync = "", Settings = "", Shield = "", Dice = "", Move = "", Share = "", Restore = "",
        More = "", Save = "", Cancel = "", Download = "", Upload = "", Search = "", Back = "",
        Accept = "", Warning = "", Person = "", Hello = "", History = "", Rename = "",
        Leave = "", Server = "", Info = "", Refresh = "";
    public const string Import = "\uE8B5", ErrorBadge = "\uEA39";
}
