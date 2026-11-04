using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.App.ViewModels;

public sealed class LogEntryCollection : ObservableCollection<LogEntry>
{
    public void ReplaceWith(IEnumerable<LogEntry> entries)
    {
        ResetItems(entries);
    }

    public void PrependNewestBatch(IReadOnlyList<LogEntry> arrivals, int maxRows, IReadOnlySet<string>? changedKeys = null)
    {
        if ((arrivals.Count == 0 && (changedKeys is null || changedKeys.Count == 0)) || maxRows <= 0)
        {
            return;
        }

        var next = new List<LogEntry>(Math.Min(maxRows, arrivals.Count + Count));
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var index = arrivals.Count - 1; index >= 0 && next.Count < maxRows; index--)
        {
            var entry = arrivals[index];
            if (entry.CorrelationKey.Length == 0 || seen.Add(entry.CorrelationKey)) next.Add(entry);
        }

        for (var index = 0; index < Items.Count && next.Count < maxRows; index++)
        {
            var entry = Items[index];
            if (entry.CorrelationKey.Length == 0
                || (changedKeys?.Contains(entry.CorrelationKey) != true && seen.Add(entry.CorrelationKey)))
            {
                next.Add(entry);
            }
        }

        ResetItems(next);
    }

    private void ResetItems(IEnumerable<LogEntry> entries)
    {
        CheckReentrancy();
        Items.Clear();

        foreach (var entry in entries)
        {
            Items.Add(entry);
        }

        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
