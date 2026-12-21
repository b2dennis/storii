using Windows.ApplicationModel.DataTransfer;

namespace Storii.App;

/// <summary>Copies secrets so they stay out of clipboard history and cloud clipboard, and clears them again.</summary>
static class Copier
{
    static string? copied;
    static CancellationTokenSource? pending;

    public static void Copy(string text, bool secret = true)
    {
        var p = new DataPackage();
        p.SetText(text);
        // Secrets stay out of Win+V history and aren't synced to other devices.
        Clipboard.SetContentWithOptions(p, new ClipboardContentOptions { IsAllowedInHistory = !secret, IsRoamable = !secret });
        Clipboard.Flush();
        if (!secret) return;
        copied = text;
        pending?.Cancel();
        var cts = pending = new CancellationTokenSource();
        var seconds = Math.Max(5, App.Current.Settings.ClearSeconds);
        _ = Task.Delay(TimeSpan.FromSeconds(seconds), cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) App.Current.Dispatcher.TryEnqueue(() => _ = ClearIfOurs());
        }, TaskScheduler.Default);
    }

    /// <summary>Empties the clipboard if it still holds the last secret copied (not something copied since).</summary>
    public static async Task ClearIfOurs()
    {
        if (copied is null) return;
        try
        {
            var c = Clipboard.GetContent();
            if (c.Contains(StandardDataFormats.Text) && await c.GetTextAsync() == copied) Clipboard.Clear();
        }
        catch (Exception) { /* the clipboard is busy; leave it */ }
        copied = null;
    }
}
