using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.App.Services;

public static class LogColumnPolicy
{
    public const int MaxDefaultFieldColumns = 10;

    // Alternatives occupy one default column. All observed fields remain in the picker.
    private static readonly Dictionary<string, string[]> Alternatives = new(StringComparer.OrdinalIgnoreCase)
    {
        ["src_ip"] = ["source_ip", "sourceip", "srcip", "orig-src"],
        ["dst_ip"] = ["destination_ip", "dstip", "dest_ip", "orig-dst"],
        ["src_port"] = ["source_port", "sport", "orig-sport"],
        ["dst_port"] = ["destination_port", "dport", "orig-dport"],
        ["protocol"] = ["proto"],
        ["log_subtype"] = ["log_sub_type", "logsubtype", "subtype"],
        ["log_component"] = ["logcomponent", "component"],
        ["user_name"] = ["user", "username"],
        ["severity"] = ["priority"],
        ["fw_rule_id"] = ["fwid", "rule_id"],
        ["fw_rule_name"] = ["rule_name"],
        ["in_interface"] = ["in_display_interface", "devin"],
        ["out_interface"] = ["out_display_interface", "devout"],
        ["bytes_sent"] = ["sent_bytes"],
        ["bytes_received"] = ["recv_bytes"],
        ["gateway_name"] = ["gw_name"],
        ["ips_policy_id"] = ["idp_policy_id", "ipspid"],
        ["appfilter_policy_id"] = ["appfltid"],
        ["web_policy_id"] = ["webfltid"],
        ["url"] = ["website"],
        ["signature_msg"] = ["signature_name", "message"],
        ["signature_id"] = ["sig_id"],
        ["file_name"] = ["filename"],
        ["file_hash"] = ["sha256", "sha1sum"],
        ["virus_name"] = ["virus", "malware"],
        ["con_duration"] = ["duration"],
        ["rule_id"] = ["tlsruleid"],
        ["ep_name"] = ["endpoint_name", "Endpoint Name"],
        ["ep_ip"] = ["endpoint_ip"],
        ["ep_health"] = ["endpoint_health", "Endpoint Health"],
        ["hb_status"] = ["hb_health"]
    };

    public static IReadOnlyList<string> PreferredFieldOrder { get; } =
        LogDefinition.All.SelectMany(DefaultOrderFor)
            .Concat(["status", "log_type", "log_file"])
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    public static List<string> SelectDefaultFields(LogDefinition activeLog, IEnumerable<string> availableFields)
    {
        var available = new HashSet<string>(availableFields, StringComparer.OrdinalIgnoreCase);
        var selected = new List<string>(MaxDefaultFieldColumns);

        foreach (var field in DefaultOrderFor(activeLog))
        {
            var candidate = available.Contains(field) ? field
                : Alternatives.TryGetValue(field, out var aliases) ? aliases.FirstOrDefault(available.Contains)
                : null;
            if (candidate is not null && !selected.Contains(candidate, StringComparer.OrdinalIgnoreCase))
            {
                selected.Add(candidate);
                if (selected.Count == MaxDefaultFieldColumns)
                {
                    break;
                }
            }
        }

        return selected;
    }

    public static bool HasDisplayValue(string? value)
    {
        return !string.IsNullOrWhiteSpace(value)
            && !string.Equals(value.Trim(), "-", StringComparison.Ordinal)
            && !string.Equals(value.Trim(), "N/A", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsFastModeHiddenField(string field)
    {
        return string.Equals(field, "source", StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<string> DefaultOrderFor(LogDefinition activeLog)
    {
        // No padding with arbitrary metadata, duplicate aliases or kernel flags.
        // Status and Log Type stay picker-only, as requested.
        return activeLog.Key switch
        {
            "firewall" =>
            [
                "log_subtype", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
                "fw_rule_name", "fw_rule_id", "reason", "message", "in_interface", "out_interface", "log_component"
            ],
            "web_filter" =>
            [
                "log_subtype", "src_ip", "domain", "url", "category", "user_name", "reason", "dst_ip",
                "dst_port", "web_policy", "web_policy_id", "message", "fw_rule_id"
            ],
            "web_content_policy" =>
            [
                "log_subtype", "src_ip", "user_name", "url", "dictionary_name", "category",
                "reason", "message", "dst_ip", "web_policy_id", "dst_port"
            ],
            "ssl_tls_inspection" =>
            [
                "log_subtype", "src_ip", "dst_ip", "dst_port", "sni", "reason", "message",
                "rule_name", "rule_id", "tls_version", "cipher_suite", "user_name", "profile_name"
            ],
            "web_server_protection" =>
            [
                "log_subtype", "src_ip", "server", "method", "url", "response_code", "reason",
                "message", "fw_rule_id", "user_name", "dst_ip", "local_ip", "dst_port", "protocol"
            ],
            "ips" =>
            [
                "log_subtype", "severity", "signature_msg", "signature_id", "src_ip", "dst_ip",
                "dst_port", "protocol", "ips_policy_id", "message", "classification", "fw_rule_id", "src_port"
            ],
            "application_filter" =>
            [
                "log_subtype", "src_ip", "user_name", "app_name", "app_category", "app_risk",
                "dst_ip", "dst_port", "appfilter_policy_id", "reason", "message", "fw_rule_id", "protocol"
            ],
            "vpn" =>
            [
                "log_subtype", "log_component", "user_name", "src_ip", "dst_ip", "message",
                "reason", "con_duration", "bytes_sent", "bytes_received", "protocol", "severity"
            ],
            "admin" =>
            [
                "log_subtype", "user_name", "src_ip", "log_component", "message", "reason", "severity", "in_interface"
            ],
            "authentication" =>
            [
                "log_subtype", "user_name", "src_ip", "log_component", "auth_mechanism",
                "user_group", "reason", "message", "severity", "in_interface"
            ],
            "email" =>
            [
                "log_subtype", "sender", "recipient", "subject", "src_ip", "dst_ip",
                "reason", "message", "severity", "log_component", "dst_port"
            ],
            "lets_encrypt" =>
            [
                "domain", "log_subtype", "severity", "message", "reason", "log_component", "log_file"
            ],
            "malware" =>
            [
                "log_subtype", "severity", "virus_name", "file_name", "src_ip", "user_name",
                "url", "dst_ip", "message", "reason", "log_component"
            ],
            "zero_day_protection" =>
            [
                "log_subtype", "severity", "file_name", "file_hash", "src_ip", "user_name",
                "url", "dst_ip", "reason", "message", "log_component"
            ],
            "active_threat_response" =>
            [
                "log_subtype", "severity", "src_ip", "dst_ip", "dst_port", "protocol",
                "threat_name", "url", "reason", "message", "log_component"
            ],
            "sd_wan" =>
            [
                "log_subtype", "gateway_name", "profile_name", "gw_status", "sla_status", "latency",
                "jitter", "packet_loss", "probe_target", "message", "reason", "src_ip", "dst_ip",
                "dst_port", "sdwan_ruleid[0]", "out_interface", "protocol", "fw_rule_id"
            ],
            "system" =>
            [
                "severity", "log_component", "log_subtype", "message", "reason", "interface", "in_interface", "src_ip", "user_name"
            ],
            "security_heartbeat" =>
            [
                "ep_name", "ep_ip", "ep_health", "hb_status", "red", "yellow", "green", "total",
                "message", "log_subtype", "severity", "src_ip", "dst_ip", "reason", "log_component"
            ],
            _ => ["log_subtype", "severity", "log_component", "src_ip", "dst_ip", "message", "reason"]
        };
    }
}
