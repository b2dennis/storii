using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Storii.Core;

namespace Storii.App;

/// <summary>Deleted items, the vault's and the shares'. Restore, or forget for good.</summary>
public sealed class TrashView : UserControl, IRefresh
{
    readonly StackPanel body = Ui.Stack(12);
    List<Deleted> items = [];
    readonly HashSet<string> chosen = [];
    int days;
    bool loaded;

    static Vault Vault => App.Current.Vault;
    static MainWindow Win => App.Current.Window;

    public TrashView()
    {
        Content = Ui.Scroll(body, 860, 28);
        body.Children.Add(Ui.Title("Trash"));
        body.Children.Add(new ProgressRing { IsActive = true, HorizontalAlignment = HorizontalAlignment.Left });
        _ = Load();
    }

    public void Refresh()
    {
        if (loaded) _ = Load();
    }

    async Task Load()
    {
        try
        {
            (items, days) = await Vault.TrashAsync();
            loaded = true;
            chosen.IntersectWith(items.Select(i => i.Id));
            Build();
        }
        catch (StoriiException e)
        {
            body.Children.Clear();
            body.Children.Add(Ui.Title("Trash"));
            body.Children.Add(Ui.Body("The trash is on the server and it can't be reached: " + e.Message, secondary: true));
            body.Children.Add(Ui.Button("Try again", G.Refresh, () => _ = Load()));
        }
    }

    void Build()
    {
        body.Children.Clear();
        body.Children.Add(Ui.Title("Trash"));
        body.Children.Add(Ui.Body(days > 0 ? $"Deleted items stay here for {days} days, then they're gone." : "Deleted items stay here until you empty the trash.", secondary: true));
        if (items.Count == 0)
        {
            body.Children.Add(Ui.Body("The trash is empty."));
            return;
        }
        var pick = chosen.Count > 0 ? items.Where(i => chosen.Contains(i.Id)).ToList() : items;
        var what = chosen.Count > 0 ? $"{chosen.Count} selected" : "all";
        var restore = Ui.Button($"Restore {what}", G.Restore, async () =>
        {
            if (await Win.Try(() => Vault.RestoreAsync(pick), $"Restored {pick.Count} item{(pick.Count == 1 ? "" : "s")}.")) { chosen.Clear(); await Load(); }
        }, accent: true);
        var forget = Ui.Button(chosen.Count > 0 ? $"Delete {what} forever" : "Empty trash", G.Delete, async () =>
        {
            if (!await Win.Confirm("Delete forever?", $"{pick.Count} item{(pick.Count == 1 ? "" : "s")} can't be restored afterwards, for anyone sharing them either.", "Delete forever", destructive: true)) return;
            if (await Win.Try(() => Vault.EmptyTrashAsync(chosen.Count > 0 ? pick : null), "Gone for good.")) { chosen.Clear(); await Load(); }
        });
        body.Children.Add(Ui.Row(8, restore, forget));
        var rows = Ui.Stack(2);
        foreach (var d in items)
        {
            var check = new CheckBox { IsChecked = chosen.Contains(d.Id), MinWidth = 0, VerticalAlignment = VerticalAlignment.Center };
            check.Checked += (_, _) => { chosen.Add(d.Id); Build(); };
            check.Unchecked += (_, _) => { chosen.Remove(d.Id); Build(); };
            var sub = (d.Item.IsContext ? "Website or app" : Item.TypeLabel(d.Item.Type)) + (d.DeletedAt is { } t ? " · deleted " + Ui.Ago(t) : "") + (d.ShareName != "" ? " · in " + d.ShareName : "");
            var texts = Ui.Stack(0, Ui.Body(d.Item.Name), Ui.Caption(sub));
            var icon = Ui.Icon(Ui.Glyph(d.Item.IsContext ? d.Item.ContextType : d.Item.Type));
            icon.VerticalAlignment = VerticalAlignment.Center;
            var g = Ui.Columns((Ui.Auto, check), (Ui.Auto, icon), (Ui.Star, texts));
            g.ColumnSpacing = 12;
            rows.Children.Add(Ui.Card(g, 10));
        }
        body.Children.Add(rows);
    }
}
