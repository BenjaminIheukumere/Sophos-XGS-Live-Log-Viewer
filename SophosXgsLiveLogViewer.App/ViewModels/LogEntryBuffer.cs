using System.Collections;
using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.App.ViewModels;

public sealed class LogEntryBuffer(int capacity) : IEnumerable<LogEntry>
{
    private readonly int _capacity = capacity > 0 ? capacity : throw new ArgumentOutOfRangeException(nameof(capacity));
    private readonly LinkedList<LogEntry> _entries = [];
    private readonly Dictionary<string, LinkedListNode<LogEntry>> _connections = new(StringComparer.Ordinal);

    public int Count => _entries.Count;

    public void AddOrUpdate(LogEntry entry)
    {
        var key = entry.CorrelationKey;
        if (key.Length > 0 && _connections.TryGetValue(key, out var node))
        {
            _entries.Remove(node);
            node.Value = entry;
            _entries.AddLast(node);
            return;
        }

        var added = _entries.AddLast(entry);
        if (key.Length > 0) _connections.Add(key, added);
        if (_entries.Count > _capacity)
        {
            var oldest = _entries.First!;
            if (oldest.Value.CorrelationKey.Length > 0) _connections.Remove(oldest.Value.CorrelationKey);
            _entries.RemoveFirst();
        }
    }

    public void Clear()
    {
        _entries.Clear();
        _connections.Clear();
    }

    public IEnumerator<LogEntry> GetEnumerator() => _entries.GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
