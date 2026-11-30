using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class WebFilterTests
{
    [Theory]
    [InlineData("NEW", 9275, "webfltid=13")]
    [InlineData("UPDATE", 443, "catid=2")]
    [InlineData("DESTROY", 80, "webfltid=13 catid=2")]
    public void PolicyTaggedConnectionsAreNotWebTransactions(string kind, int port, string policy)
    {
        var events = SophosLogParser.ParseConntrackFastEvents(
            $"[{kind}] proto=tcp orig-src=192.0.2.1 orig-dst=203.0.113.5 orig-sport=40000 orig-dport={port} fwid=30 fw_action=1 {policy}");
        Assert.Equal("Firewall", Assert.Single(events).LogType);
    }

    [Theory]
    [InlineData("HTTP", "Allowed", "Denied", LogDisposition.Allowed)]
    [InlineData("HTTPS", "Denied", "Allowed", LogDisposition.Denied)]
    [InlineData("HTTP/HTTPS", "Warned", "Allowed", LogDisposition.Neutral)]
    [InlineData("HTTP", "Override", "Denied", LogDisposition.Neutral)]
    [InlineData("HTTP", "Quota", "Allowed", LogDisposition.Neutral)]
    public void RecordedWebOutcomeTakesPrecedence(string component, string subtype, string status, LogDisposition disposition)
    {
        Assert.True(SophosLogParser.TryParseDatabaseRow(
            ["log_type", "log_component", "log_subtype", "status", "domain", "url", "http_category", "iap"],
            ["Content Filtering", component, subtype, status, "recorded.example", "https://other.example/", "Education", "13"], out var entry));
        Assert.True(LogDefinition.Find("web_filter")!.MatchesEvent(entry!));
        Assert.Equal("eventdb", entry!.SourceLogFile);
        Assert.Equal(subtype, entry.Subtype);
        Assert.Equal(disposition, entry.Disposition);
        Assert.Equal("recorded.example", entry.Fields["domain"]);
        Assert.Equal("Education", entry.Fields["category"]);
        Assert.Equal("13", entry.Fields["web_policy_id"]);
    }

    [Theory]
    [InlineData("https://docs.example:8443/path?q=x", "docs.example")]
    [InlineData("http://name@docs.example/a", "docs.example")]
    [InlineData("https://203.0.113.5/", "")]
    [InlineData("http://[2001:db8::1]/", "")]
    [InlineData("ftp://unused.example/", "")]
    [InlineData("/relative/path", "")]
    [InlineData("", "")]
    public void OnlyLoggedHttpHostCanFillMissingDomain(string url, string expected)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(new {
            log_type = "Content Filtering", log_component = "HTTP", log_subtype = "Denied", domain = (string?)null,
            url, dst_ip = "203.0.113.5", referer = "https://different.example/" });
        Assert.True(SophosLogParser.TryParseDatabaseRow(["rowid", "log"], ["123", json], out var entry));
        Assert.Equal(expected, entry!.Fields["domain"]);
        Assert.Equal(json, entry.RawLine);
    }
}
