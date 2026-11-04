using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class LogColumnPolicyTests
{
    [Fact]
    public void SelectDefaultFields_LimitsFirewallColumnsToImportantFields()
    {
        var log = LogDefinition.Find("firewall")!;
        string[] available =
        [
            "log_type", "log_component", "log_subtype", "status", "src_ip", "src_port", "dst_ip", "dst_port",
            "protocol", "fw_rule_id", "fw_rule_name", "in_interface", "out_interface", "nat_rule_id",
            "nat_rule_name", "bytes_sent", "bytes_received", "packets_sent", "packets_received", "raw_id"
        ];

        var selected = LogColumnPolicy.SelectDefaultFields(log, available);

        Assert.True(selected.Count <= LogColumnPolicy.MaxDefaultFieldColumns);
        Assert.Contains("src_ip", selected);
        Assert.Contains("dst_ip", selected);
        Assert.Contains("dst_port", selected);
        Assert.DoesNotContain("log_type", selected);
        Assert.DoesNotContain("status", selected);
        Assert.DoesNotContain("raw_id", selected);
    }

    [Fact]
    public void SelectDefaultFields_OnlyUsesAvailableFields()
    {
        var log = LogDefinition.Find("web_filter")!;
        string[] available = ["src_ip", "url", "category", "unknown_extra"];

        var selected = LogColumnPolicy.SelectDefaultFields(log, available);

        Assert.All(selected, field => Assert.Contains(field, available));
        Assert.DoesNotContain("unknown_extra", selected);
    }

    [Theory]
    [InlineData("firewall", "src_port", "fw_rule_id")]
    [InlineData("web_filter", "url", "category")]
    [InlineData("web_content_policy", "dictionary_name", "url")]
    [InlineData("ssl_tls_inspection", "sni", "reason")]
    [InlineData("web_server_protection", "method", "response_code")]
    [InlineData("ips", "signature_msg", "signature_id")]
    [InlineData("application_filter", "app_name", "app_risk")]
    [InlineData("vpn", "user_name", "con_duration")]
    [InlineData("admin", "user_name", "message")]
    [InlineData("authentication", "auth_mechanism", "reason")]
    [InlineData("email", "sender", "recipient")]
    [InlineData("lets_encrypt", "domain", "message")]
    [InlineData("malware", "virus_name", "file_name")]
    [InlineData("zero_day_protection", "file_name", "file_hash")]
    [InlineData("active_threat_response", "threat_name", "dst_ip")]
    [InlineData("sd_wan", "gateway_name", "profile_name")]
    [InlineData("system", "severity", "message")]
    [InlineData("security_heartbeat", "hb_status", "message")]
    public void Defaults_PrioritizeSourceSpecificEvidence(string logKey, string first, string second)
    {
        var log = LogDefinition.Find(logKey)!;
        var available = LogColumnPolicy.PreferredFieldOrder.Concat(["flags0", "rowid", "timestamp", "status", "log_type"]);
        var selected = LogColumnPolicy.SelectDefaultFields(log, available);
        Assert.Contains(first, selected);
        Assert.Contains(second, selected);
        Assert.InRange(selected.Count, 1, 10);
        Assert.DoesNotContain("status", selected);
        Assert.DoesNotContain("log_type", selected);
        Assert.DoesNotContain("flags0", selected);
        Assert.DoesNotContain("timestamp", selected);
    }

    [Fact]
    public void SparseFileLog_HasMessageWithoutMetadataPadding()
    {
        var selected = LogColumnPolicy.SelectDefaultFields(LogDefinition.Find("lets_encrypt")!,
            ["message", "log_component", "log_file", "rowid", "log_type", "device_name", "timestamp"]);
        Assert.Equal(new[] { "message", "log_component", "log_file" }, selected);
    }

    [Fact]
    public void Defaults_DoNotDuplicateAliases()
    {
        var selected = LogColumnPolicy.SelectDefaultFields(LogDefinition.Find("vpn")!,
            ["user_name", "user", "src_ip", "orig-src", "severity", "priority", "bytes_sent", "sent_bytes", "bytes_received", "recv_bytes"]);
        Assert.Contains("user_name", selected);
        Assert.Contains("src_ip", selected);
        Assert.Contains("severity", selected);
        Assert.Contains("bytes_sent", selected);
        Assert.DoesNotContain("user", selected);
        Assert.DoesNotContain("orig-src", selected);
        Assert.DoesNotContain("priority", selected);
        Assert.DoesNotContain("sent_bytes", selected);
    }

    [Fact]
    public void Defaults_UseAvailableAliasWhenCanonicalFieldIsMissing()
    {
        var selected = LogColumnPolicy.SelectDefaultFields(LogDefinition.Find("vpn")!, ["user", "priority", "sent_bytes"]);
        Assert.Equal(new[] { "user", "sent_bytes", "priority" }, selected);
    }

    [Fact]
    public void EventDbIps_UsesSignatureAliasesWithoutDuplicatingMessage()
    {
        var selected = LogColumnPolicy.SelectDefaultFields(LogDefinition.Find("ips")!,
            ["log_subtype", "priority", "sig_id", "message", "src_ip", "dst_ip"]);
        Assert.Contains("sig_id", selected);
        Assert.Equal(1, selected.Count(field => field == "message"));
    }

    [Theory]
    [InlineData("sd_wan", "gw_name", "sla_status", "packet_loss")]
    [InlineData("security_heartbeat", "ep_name", "ep_ip", "ep_health")]
    [InlineData("security_heartbeat", "endpoint_name", "endpoint_ip", "endpoint_health")]
    [InlineData("security_heartbeat", "red", "yellow", "green")]
    [InlineData("ssl_tls_inspection", "sni", "rule_name", "rule_id")]
    public void Defaults_KeepDiagnosticFieldsForNonTrafficEvents(string logKey, string a, string b, string c)
    {
        var selected = LogColumnPolicy.SelectDefaultFields(LogDefinition.Find(logKey)!,
            [a, b, c, "log_type", "timestamp", "device_name"]);
        Assert.Equal(3, selected.Count);
        Assert.Contains(a, selected);
        Assert.Contains(b, selected);
        Assert.Contains(c, selected);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("  ", false)]
    [InlineData("-", false)]
    [InlineData("n/a", false)]
    [InlineData("0", true)]
    [InlineData("Unconfirmed", true)]
    public void HasDisplayValue_KeepsZeroButExcludesPlaceholders(string? value, bool expected)
    {
        Assert.Equal(expected, LogColumnPolicy.HasDisplayValue(value));
    }

    [Fact]
    public void IsFastModeHiddenField_HidesSyntheticSourceColumn()
    {
        Assert.True(LogColumnPolicy.IsFastModeHiddenField("source"));
        Assert.False(LogColumnPolicy.IsFastModeHiddenField("src_ip"));
    }
}
