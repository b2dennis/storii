using System.Text.Json;
using System.Text.Json.Serialization;

namespace Storii.App;

/// <summary>The app's own settings, next to the state file the CLI and tray share: %APPDATA%\storii\app.json.</summary>
public sealed class AppSettings
{
    [JsonPropertyName("lock_minutes")] public int LockMinutes { get; set; } = 10;
    [JsonPropertyName("clear_seconds")] public int ClearSeconds { get; set; } = 30;
    [JsonPropertyName("lock_on_minimize")] public bool LockOnMinimize { get; set; }
    /// <summary>"system", "light" or "dark".</summary>
    [JsonPropertyName("theme")] public string Theme { get; set; } = "system";
    [JsonPropertyName("generator_length")] public int GeneratorLength { get; set; } = 20;
    [JsonPropertyName("generator_symbols")] public bool GeneratorSymbols { get; set; } = true;
    /// <summary>Most recently copied secrets first, to rank searches like the tray does.</summary>
    /// <summary>Whether the navigation pane is expanded (when the window is wide enough for it).</summary>
    [JsonPropertyName("pane_open")] public bool PaneOpen { get; set; } = true;
    [JsonPropertyName("recent")] public List<string> Recent { get; set; } = [];
    /// <summary>The vault key sealed with a key only Windows Hello can produce (Hello.cs).</summary>
    [JsonPropertyName("hello")] public HelloKey? Hello { get; set; }

    public sealed class HelloKey
    {
        [JsonPropertyName("account")] public string Account { get; set; } = "";
        [JsonPropertyName("challenge")] public string Challenge { get; set; } = "";
        [JsonPropertyName("sealed")] public string Sealed { get; set; } = "";
    }

    /// <summary>Next to the state file (so STORII_STATE moves both).</summary>
    public static string File => Path.Combine(Path.GetDirectoryName(Core.Vault.DefaultFile)!, "app.json");

    public static AppSettings Load()
    {
        try { return JsonSerializer.Deserialize<AppSettings>(System.IO.File.ReadAllBytes(File)) ?? new(); }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return new(); }
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(File)!);
        var tmp = File + ".tmp";
        System.IO.File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(this, new JsonSerializerOptions { WriteIndented = true }));
        System.IO.File.Move(tmp, File, true);
    }
}
