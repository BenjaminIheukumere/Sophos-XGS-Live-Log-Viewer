using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class SophosLogParserTests
{
    [Theory]
    [InlineData("udp", "orig-dport=53 reply-sport=53")]
    [InlineData("tcp", "state=ESTABLISHED orig-dport=53 reply-sport=53")]
    [InlineData("icmp", "type=8 code=0")]
    [InlineData("icmpv6", "type=128 code=0")]
    public void Conntrack_NativeReplyUpdateIsRepliedWithoutInventingPolicyAllow(string protocol, string extra)
    {
        var raw = $"[UPDATE] proto={protocol} orig-src=192.0.2.10 orig-dst=203.0.113.53 {extra} reply-src=203.0.113.53 reply-dst=192.0.2.10 id=123 startstamp=1800000000 policytype=0 fw_action=0 fwid=0";
        var entry = SophosLogParser.ParseConntrackFastEvents(raw).Single();
        Assert.Equal(LogDisposition.Replied, entry.Disposition);
        Assert.Equal("Replied", entry.Subtype);
        Assert.Equal(protocol, entry.Protocol);
        Assert.Equal(raw, entry.RawLine);
    }

    [Theory]
    [InlineData("[NEW] [UNREPLIED]")]
    [InlineData("[UPDATE] [UNREPLIED]")]
    [InlineData("[DESTROY] [UNREPLIED]")]
    public void Conntrack_ReplyTupleDoesNotProveAnActualReply(string prefix)
    {
        var entry = SophosLogParser.ParseConntrackFastEvents(
            $"{prefix} proto=icmp orig-src=192.0.2.10 orig-dst=203.0.113.1 reply-src=203.0.113.1 reply-dst=192.0.2.10 id=123 startstamp=1800000000 policytype=0 fw_action=0").Single();
        Assert.Equal(LogDisposition.Neutral, entry.Disposition);
        Assert.Equal("Unconfirmed", entry.Subtype);
    }

    [Fact]
    public void Conntrack_PreservesBothCounterDirectionsAndExplicitDeny()
    {
        const string raw = "[DESTROY] proto=udp orig-src=192.0.2.10 orig-dst=203.0.113.53 packets=5 bytes=400 reply-src=203.0.113.53 reply-dst=192.0.2.10 packets=2 bytes=600 fw_action=0";
        var entry = SophosLogParser.ParseConntrackFastEvents(raw).Single();
        Assert.Equal("5", entry.Fields["orig-packets"]);
        Assert.Equal("2", entry.Fields["reply-packets"]);
        Assert.Equal("400", entry.Fields["orig-bytes"]);
        Assert.Equal("600", entry.Fields["reply-bytes"]);
        Assert.Equal(LogDisposition.Replied, entry.Disposition);
        Assert.Equal(LogDisposition.Denied, SophosLogParser.ParseConntrackFastEvents(raw + " status=Deny").Single().Disposition);
    }

    [Fact]
    public void Conntrack_IncompleteRecordDoesNotInferReplyFromMissingFlag()
    {
        var entry = SophosLogParser.ParseConntrackFastEvents("[UPDATE] proto=udp orig-src=192.0.2.10 orig-dst=203.0.113.53 reply-src=203.0.113.53 reply-dst=192.0.2.10 fw_action=0").Single();
        Assert.Equal(LogDisposition.Neutral, entry.Disposition);
    }

    [Fact]
    public void Conntrack_CorrelationSurvivesRuleAssignmentButSeparatesSessionsAndReusedIds()
    {
        const string tuple = "proto=udp orig-src=192.0.2.10 orig-dst=203.0.113.53 orig-sport=50001 orig-dport=53 id=42 startstamp=1800000000";
        var first = SophosLogParser.ParseConntrackFastEvents("[NEW] " + tuple + " fwid=0 fw_action=0", "session1").Single();
        var update = SophosLogParser.ParseConntrackFastEvents("[UPDATE] " + tuple + " fwid=6 fw_action=1", "session1").Single();
        Assert.NotEmpty(first.CorrelationKey);
        Assert.Equal(first.CorrelationKey, update.CorrelationKey);
        Assert.NotEqual(first.CorrelationKey, SophosLogParser.ParseConntrackFastEvents("[NEW] " + tuple, "session2").Single().CorrelationKey);
        Assert.NotEqual(first.CorrelationKey, SophosLogParser.ParseConntrackFastEvents("[NEW] " + tuple.Replace("1800000000", "1800000001"), "session1").Single().CorrelationKey);
        Assert.Empty(SophosLogParser.ParseConntrackFastEvents("[NEW] orig-src=192.0.2.10 orig-dst=203.0.113.53").Single().CorrelationKey);
    }

    [Theory]
    [InlineData("udp", "53", "0")]
    [InlineData("tcp", "53", "0")]
    [InlineData("udp", "123", "0")]
    [InlineData("tcp", "443", "5")]
    public void Conntrack_ZeroActionDoesNotProveDenial(string protocol, string port, string rule)
    {
        var raw = $"[NEW] proto={protocol} orig-src=192.0.2.10 orig-dst=192.0.2.1 orig-dport={port} fwid={rule} policytype=0 fw_action=0";
        Assert.True(SophosLogParser.TryParseConntrack(raw, out var entry));
        Assert.NotNull(entry);
        Assert.Equal(LogDisposition.Neutral, entry.Disposition);
        Assert.Equal("Unconfirmed", entry.Status);
        Assert.Equal("Unconfirmed", entry.Subtype);
        Assert.Equal("0", entry.Fields["fw_action"]);
        Assert.Equal(raw, entry.RawLine);
    }

    [Theory]
    [InlineData("")]
    [InlineData("fw_action=9")]
    public void Conntrack_MissingOrUnknownActionIsUnconfirmed(string action)
    {
        Assert.True(SophosLogParser.TryParseConntrack($"[NEW] orig-src=192.0.2.10 orig-dst=192.0.2.1 {action}", out var entry));
        Assert.Equal(LogDisposition.Neutral, entry!.Disposition);
        Assert.Equal("Unconfirmed", entry.Subtype);
    }

    [Theory]
    [InlineData("Allow", LogDisposition.Allowed)]
    [InlineData("Deny", LogDisposition.Denied)]
    public void Conntrack_ExplicitStatusTakesPrecedenceOverNumericAction(string status, LogDisposition expected)
    {
        Assert.True(SophosLogParser.TryParseConntrack(
            $"[NEW] orig-src=192.0.2.10 orig-dst=192.0.2.1 orig-dport=53 fw_action=0 status={status}", out var entry));
        Assert.Equal(expected, entry!.Disposition);
        Assert.Equal(status, entry.Status);
    }

    [Theory]
    [InlineData("action=Allow status=Deny", LogDisposition.Allowed)]
    [InlineData("action=Drop status=Successful", LogDisposition.Denied)]
    [InlineData("status=Allowed log_subtype=Denied", LogDisposition.Allowed)]
    [InlineData("status=Information log_subtype=Denied", LogDisposition.Denied)]
    [InlineData("log_subtype=Denied", LogDisposition.Denied)]
    [InlineData("log_subtype=Allowed", LogDisposition.Allowed)]
    [InlineData("log_subtype=\"Reject and notify\"", LogDisposition.Denied)]
    [InlineData("log_subtype=\"Do not decrypt\"", LogDisposition.Neutral)]
    [InlineData("status=Unconfirmed", LogDisposition.Neutral)]
    [InlineData("status=NotAllowed", LogDisposition.Neutral)]
    public void Parse_UsesExactStructuredDecisionFields(string decision, LogDisposition expected)
    {
        var entry = SophosLogParser.Parse($"log_type=Firewall dst_port=53 {decision}", "eventdb");
        Assert.Equal(expected, entry.Disposition);
    }

    [Theory]
    [InlineData("status=Allow", LogDisposition.Allowed)]
    [InlineData("status=Deny", LogDisposition.Denied)]
    [InlineData("", LogDisposition.Neutral)]
    public void Parse_FreeTextCannotDetermineVerdict(string status, LogDisposition expected)
    {
        var entry = SophosLogParser.Parse(
            $"log_type=Firewall {status} fw_rule_name=\"Block malware bypass\" url=\"https://example.test/failed\" message=\"Allowed after failed lookup; drop counter=0\"", "eventdb");
        Assert.Equal(expected, entry.Disposition);
    }

    [Fact]
    public void EventDb_RealDnsDenyRemainsDenied()
    {
        Assert.True(SophosLogParser.TryParseDatabaseRow(
            ["log_type", "log_component", "log_subtype", "dst_port"],
            ["Firewall", "Appliance Access", "Denied", "53"], out var entry));
        Assert.Equal(LogDisposition.Denied, entry!.Disposition);
    }

    [Fact]
    public void Conntrack_PolicyPresenceDoesNotProveInspectionOutcome()
    {
        var entries = SophosLogParser.ParseConntrackFastEvents(
            "[NEW] orig-src=192.0.2.10 orig-dst=192.0.2.1 fw_action=1 fwid=5 webfltid=4 appfltid=1 ips=5 tlsruleid=3");
        Assert.Equal(LogDisposition.Allowed, entries.Single(e => e.LogType == "Firewall").Disposition);
        Assert.All(entries.Where(e => e.LogType != "Firewall"), entry =>
        {
            Assert.Equal(LogDisposition.Neutral, entry.Disposition);
            Assert.Equal("Unconfirmed", entry.Subtype);
        });
    }

    [Fact]
    public void Parse_NormalizesCommonFirewallFields()
    {
        const string raw = "device=\"SFW\" timestamp=\"2026-04-29T13:48:45+0200\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Allowed\" status=\"Allow\" fw_rule_id=\"6\" fw_rule_name=\"LAN\" nat_rule_id=\"2\" in_interface=\"Port1\" out_interface=\"Port2\" src_ip=\"192.168.200.222\" dst_ip=\"62.153.148.173\" src_port=\"56087\" dst_port=\"443\" protocol=\"TCP\" message=\"ok\"";

        var entry = SophosLogParser.Parse(raw, "/log/fwlog.log");

        Assert.Equal("Firewall", entry.LogType);
        Assert.Equal("Firewall Rule", entry.Component);
        Assert.Equal("Allowed", entry.Subtype);
        Assert.Equal("Allow", entry.Status);
        Assert.Equal("192.168.200.222", entry.SourceIp);
        Assert.Equal("62.153.148.173", entry.DestinationIp);
        Assert.Equal("443", entry.DestinationPort);
        Assert.Equal(LogDisposition.Allowed, entry.Disposition);
    }

    [Fact]
    public void Parse_ClassifiesDeniedTraffic()
    {
        const string raw = "log_type=\"Firewall\" log_component=\"Appliance Access\" log_subtype=\"Denied\" status=\"Deny\" src_ip=\"23.234.70.214\" dst_ip=\"192.168.178.20\" dst_port=\"4443\" protocol=\"TCP\"";

        var entry = SophosLogParser.Parse(raw, "/log/fwlog.log");

        Assert.Equal(LogDisposition.Denied, entry.Disposition);
    }

    [Theory]
    [InlineData("0. Exit")]
    [InlineData("Device Management")]
    [InlineData("SFVH_S001_SFOS 22.0.0 GA-Build411# tail -f -n 50 '/log/fwlog.log'")]
    [InlineData("For Sophos End User Terms of Use - https://www.sophos.com/en-us/legal/sophos-end-user-terms-of-use.aspx")]
    public void TryParse_RejectsShellAndMenuNoise(string raw)
    {
        var parsed = SophosLogParser.TryParse(raw, string.Empty, out var entry);

        Assert.False(parsed);
        Assert.Null(entry);
    }

    [Fact]
    public void TryParseDatabaseRow_ParsesEventDbColumns()
    {
        string[] columns = ["rowid", "log_type", "log_component", "log_subtype", "status", "src_ip", "dst_ip", "dst_port", "protocol", "message"];
        string[] values = ["100", "Firewall", "Firewall Rule", "Denied", "Deny", "10.0.0.5", "8.8.8.8", "53", "UDP", "Blocked"];

        var parsed = SophosLogParser.TryParseDatabaseRow(columns, values, out var entry);

        Assert.True(parsed);
        Assert.NotNull(entry);
        Assert.Equal("Firewall", entry.LogType);
        Assert.Equal("10.0.0.5", entry.SourceIp);
        Assert.Equal(LogDisposition.Denied, entry.Disposition);
    }

    [Fact]
    public void TryParseDatabaseRow_ParsesRawJsonPayload()
    {
        string[] columns = ["rowid", "payload"];
        string[] values = ["101", """{"log_type":"Content Filtering","log_component":"HTTP","log_subtype":"Denied","status":"Deny","src_ip":"10.1.1.10","dst_ip":"203.0.113.5","dst_port":443,"message":"blocked"}"""];

        var parsed = SophosLogParser.TryParseDatabaseRow(columns, values, out var entry);

        Assert.True(parsed);
        Assert.NotNull(entry);
        Assert.Equal("Content Filtering", entry.LogType);
        Assert.Equal("HTTP", entry.Component);
        Assert.Equal("443", entry.DestinationPort);
        Assert.Equal(LogDisposition.Denied, entry.Disposition);
    }

    [Fact]
    public void TryParseDatabaseRow_ParsesRealSophosV22JsonShape()
    {
        string[] columns = ["rowid", "log"];
        string[] values =
        [
            "6752",
            """{ "device_name": "fw.example.local", "datetime": "2026-04-29 17:43:15", "tz_offset": "+0200", "log_type": "Firewall", "log_component": "Appliance Access", "log_subtype": "Denied", "status": "Deny", "fw_rule_id": "N\/A", "in_interface": "Port2", "src_ip": "146.70.211.180", "dst_ip": "192.168.178.20", "protocol": "TCP", "src_port": "65085", "dst_port": "4443", "message": "" }"""
        ];

        var parsed = SophosLogParser.TryParseDatabaseRow(columns, values, out var entry);

        Assert.True(parsed);
        Assert.NotNull(entry);
        Assert.Equal("Firewall", entry.LogType);
        Assert.Equal("Appliance Access", entry.Component);
        Assert.Equal("146.70.211.180", entry.SourceIp);
        Assert.Equal("4443", entry.DestinationPort);
        Assert.Equal(LogDisposition.Denied, entry.Disposition);
        Assert.Equal(17, entry.OccurredAt.Hour);
    }

    [Fact]
    public void TryParseConntrack_ParsesFastFirewallEvent()
    {
        const string raw = "    [NEW] proto=tcp proto-no=6 timeout=120 state=SYN_SENT orig-src=192.168.200.23 orig-dst=104.20.23.154 orig-sport=62086 orig-dport=443 devin=Port1 devout=Port2 fwid=6 natid=2 fw_action=1 startstamp=1778920047";

        var parsed = SophosLogParser.TryParseConntrack(raw, out var entry);

        Assert.True(parsed);
        Assert.NotNull(entry);
        Assert.Equal("conntrack", entry.SourceLogFile);
        Assert.Equal("Firewall", entry.LogType);
        Assert.Equal("Firewall Rule", entry.Component);
        Assert.Equal("Allow", entry.Status);
        Assert.Equal("192.168.200.23", entry.SourceIp);
        Assert.Equal("104.20.23.154", entry.DestinationIp);
        Assert.Equal("443", entry.DestinationPort);
        Assert.Equal("6", entry.FirewallRule);
        Assert.Equal(LogDisposition.Allowed, entry.Disposition);
        Assert.False(entry.Fields.ContainsKey("source"));
        Assert.False(entry.Fields.ContainsKey("message"));
    }

    [Fact]
    public void ParseConntrackFastEvents_EmitsSecurityCategoriesFromPolicyIds()
    {
        const string raw = "    [NEW] proto=tcp proto-no=6 orig-src=192.168.200.23 orig-dst=104.20.23.154 orig-sport=62086 orig-dport=443 devin=Port1 devout=Port2 fwid=6 natid=2 fw_action=1 webfltid=4 appfltid=1 ips=5 ipspid=9 tlsruleid=3 sdwan_ruleid[0]=7 startstamp=1778920047";

        var entries = SophosLogParser.ParseConntrackFastEvents(raw);

        Assert.Contains(entries, entry => entry.LogType == "Firewall");
        Assert.DoesNotContain(entries, entry => entry.LogType == "Content Filtering" && entry.Component is "HTTP" or "Web Content Policy");
        Assert.Contains(entries, entry => entry.LogType == "Content Filtering" && entry.Component == "Application");
        Assert.Contains(entries, entry => entry.LogType == "IDP" && entry.Component == "IPS");
        Assert.Contains(entries, entry => entry.LogType == "SSL" && entry.Component == "SSL/TLS Inspection");
        Assert.Contains(entries, entry => entry.LogType == "SD-WAN");
    }

    [Fact]
    public void TryParseFastFileLine_CreatesGenericEntryForUnstructuredTroubleshootingLog()
    {
        var parsed = SophosLogParser.TryParseFastFileLine(
            "/log/syslog.log",
            "2026-05-16 08:03:54Z localhost sudo: admin opened shell",
            out var entry);

        Assert.True(parsed);
        Assert.NotNull(entry);
        Assert.Equal("/log/syslog.log", entry.SourceLogFile);
        Assert.Equal("System", entry.LogType);
        Assert.Equal("syslog.log", entry.Component);
        Assert.Contains("opened shell", entry.Message);
        Assert.False(entry.Fields.ContainsKey("source"));
    }
}
