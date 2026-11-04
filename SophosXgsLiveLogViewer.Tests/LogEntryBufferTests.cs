using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.ViewModels;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class LogEntryBufferTests
{
    [Fact]
    public void Buffer_ReplacesFlowSnapshotWithoutMutatingPausedRows()
    {
        var buffer = new LogEntryBuffer(2);
        var first = Entry("flow", "NEW");
        buffer.AddOrUpdate(first);
        buffer.AddOrUpdate(Entry("other", "NEW"));
        buffer.AddOrUpdate(Entry("flow", "UPDATE"));
        Assert.Equal(2, buffer.Count);
        Assert.Equal("UPDATE", buffer.Last().RawLine);
        Assert.Equal("NEW", first.RawLine);
        buffer.AddOrUpdate(Entry("third", "NEW"));
        Assert.Equal(new[] { "flow", "third" }, buffer.Select(entry => entry.CorrelationKey));
        buffer.Clear();
        buffer.AddOrUpdate(Entry("flow", "NEW"));
        Assert.Single(buffer);
    }

    [Fact]
    public void Buffer_RemainsBoundedBeyond50000FlowsAndRetainsIndependentEvents()
    {
        var buffer = new LogEntryBuffer(50_000);
        for (var i = 0; i < 60_000; i++) buffer.AddOrUpdate(Entry(i.ToString(), "NEW"));
        for (var i = 10_000; i < 60_000; i++) buffer.AddOrUpdate(Entry(i.ToString(), "UPDATE"));
        Assert.Equal(50_000, buffer.Count);
        Assert.All(buffer, entry => Assert.Equal("UPDATE", entry.RawLine));
        buffer.AddOrUpdate(Entry("", "event1"));
        buffer.AddOrUpdate(Entry("", "event2"));
        Assert.Equal(2, buffer.Count(entry => entry.CorrelationKey.Length == 0));
        buffer.AddOrUpdate(Entry("0", "late update"));
        Assert.Equal(50_000, buffer.Count);
        Assert.Equal("late update", buffer.Last().RawLine);
    }

    private static LogEntry Entry(string key, string raw) => new() { CorrelationKey = key, RawLine = raw };
}
