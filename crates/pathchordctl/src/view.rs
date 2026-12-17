use super::{Output, Value};
use std::fmt::Write;
use unicode_width::UnicodeWidthStr;

pub(super) fn safe(text: &str, limit: usize) -> String {
    let mut result = String::new();
    for (i, ch) in text.chars().enumerate() {
        if i == limit {
            result.push('…');
            break;
        }
        if ch.is_control() || matches!(ch,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
            result.extend(ch.escape_default());
        } else {
            result.push(ch);
        }
    }
    result
}

pub(super) fn display_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => safe(s, 160),
        Some(Value::Array(items)) => format!("{} entries", items.len()),
        Some(Value::Object(map)) => format!("{} fields", map.len()),
        Some(Value::Null) | None => "unknown".into(),
        Some(v) => v.to_string(),
    }
}

fn fields(out: &mut String, value: &Value, depth: usize, remaining: &mut usize) {
    let Some(map) = value.as_object() else { return };
    for (key, item) in map {
        if *remaining == 0 {
            return;
        }
        *remaining -= 1;
        let label = safe(&key.replace('_', " "), 80);
        let _ = write!(out, "{}{label}:", "  ".repeat(depth));
        if depth < 5 && item.as_object().is_some_and(|m| !m.is_empty()) {
            out.push('\n');
            fields(out, item, depth + 1, remaining);
        } else {
            let _ = writeln!(out, " {}", display_value(Some(item)));
        }
    }
}

pub(super) fn human(value: &Value, detailed: bool) -> String {
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        return table("enrollments", items, Output::Human, false);
    }
    let mut out = String::new();
    let egress = value.get("authorization_generation").is_some();
    if egress || value.get("configuration_generation").is_some() {
        let _ = writeln!(out, "Role: {}", if egress { "Egress" } else { "Ingress" });
        if let Some(running) = value.pointer("/runtime/running").and_then(Value::as_bool) {
            let _ = writeln!(
                out,
                "State: {}",
                if running { "running" } else { "stopped" }
            );
        }
        for (path, label) in [
            ("/ingress/state", "State"),
            ("/ingress/uptime_seconds", "Uptime (s)"),
            ("/runtime/uptime_seconds", "Uptime (s)"),
            ("/control_plane/state", "Control plane"),
            ("/observations/state", "Observations"),
            ("/runtime_snapshot/state", "Snapshot"),
            ("/runtime/active_sessions", "Active Sessions"),
            ("/runtime/active_paths", "Active Paths"),
            ("/runtime/restart_required", "Restart required"),
            ("/configuration_reload/state", "Reload"),
            ("/configuration_reload/reason", "Reload reason"),
        ] {
            if let Some(v) = value.pointer(path) {
                let _ = writeln!(out, "{label}: {}", display_value(Some(v)));
            }
        }
        for (key, label) in [
            ("egress_id", "Egress ID"),
            ("data_path_summary", "Data path"),
            ("sessions", "Sessions"),
            ("ready_paths", "Ready Paths"),
            ("streams", "Streams"),
            ("configuration_generation", "Configuration generation"),
            ("authorization_generation", "Authorization generation"),
            ("observation_generation", "Observation generation"),
        ] {
            if let Some(v) = value.get(key) {
                let _ = writeln!(out, "{label}: {}", display_value(Some(v)));
            }
        }
        if !egress && value.get("ingress").is_some() {
            let health = pathchord_control::client::IngressHealth::read(value);
            let label = |v| match v {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            };
            let ready = match health.active {
                Some(true) => health.ready,
                other => other,
            };
            let _ = writeln!(out, "Listeners ready: {}", label(ready));
            let _ = writeln!(out, "Live Egress Path: {}", label(health.connected()));
            if health.connected().is_none() || ready.is_none() {
                out.push_str("Observation unavailable or stale. Run pathchordctl describe status for details.\n");
            } else if ready == Some(false) {
                out.push_str("Inspect local listeners with pathchordctl get listeners.\n");
            } else if health.connected() == Some(false) {
                out.push_str("Direct and Transit Proxy routes can operate without an Egress. For Egress check pathchordctl diagnostics.\n");
            }
        }
        if !detailed {
            return out;
        }
        out.push_str("\nDetails\n");
    }
    if let Some(diag) = value
        .get("diagnostics")
        .or_else(|| value.get("path_diagnostics"))
    {
        if diag.is_null() {
            out.push_str("Path diagnostics unavailable.\n");
        } else if diag.get("last_path_termination").is_none_or(Value::is_null) {
            out.push_str("No recorded Path termination in this snapshot.\n");
        }
    }
    let mut remaining = 128;
    fields(&mut out, value, 0, &mut remaining);
    if remaining == 0 {
        out.push_str("… display limit reached, use -o json for the full result\n");
    }
    out
}

pub(super) fn table(kind: &str, items: &[Value], format: Output, no_headers: bool) -> String {
    let (id, base, extra): (&str, &[&str], &[&str]) = match kind {
        "sessions" => (
            "session_id",
            &[
                "egress_id",
                "state",
                "ready_path_count",
                "usable_path_count",
            ],
            &[
                "active_streams",
                "target_path_count",
                "target_shortfall_reason",
            ],
        ),
        "paths" => (
            "path_id",
            &["egress_id", "transit_proxy_id", "state", "rtt_ms"],
            &["freshness", "jitter_ms", "loss_ppm"],
        ),
        "streams" => (
            "stream_id",
            &["egress_id", "state"],
            &["bytes_sent", "bytes_received", "freshness"],
        ),
        "listeners" => ("id", &["kind", "state"], &["bind", "platform"]),
        "subscriptions" => (
            "id",
            &["source_type", "enabled", "state", "imported_node_count"],
            &["revision", "last_refresh_at"],
        ),
        _ => (
            "ingress_id",
            &["egress_id", "state", "generation", "administrator_labels"],
            &["active_path_count", "active_session_count"],
        ),
    };
    let wide = matches!(format, Output::Wide);
    let keys: Vec<_> = base
        .iter()
        .chain(extra.iter().filter(|_| wide))
        .copied()
        .collect();
    let mut lines = Vec::new();
    let mut out = String::new();
    if !no_headers {
        lines.push(
            std::iter::once(id)
                .chain(keys.iter().copied())
                .map(|k| {
                    if k == "administrator_labels" {
                        "LABELS".to_owned()
                    } else {
                        k.replace('_', " ").to_uppercase()
                    }
                })
                .collect::<Vec<_>>(),
        );
    }
    for item in items {
        let identity = |key: &str| {
            item.get(key)
                .and_then(Value::as_str)
                .map_or_else(|| display_value(item.get(key)), |s| safe(s, usize::MAX))
        };
        let mut name = identity(id);
        if matches!(kind, "paths" | "streams") {
            name = format!("{}:{name}", identity("session_id"));
        }
        if matches!(format, Output::Name) {
            let _ = writeln!(out, "{kind}/{name}");
            continue;
        }
        let mut row = vec![name];
        for k in &keys {
            let cell = if let Some(labels) = item
                .get(*k)
                .and_then(Value::as_object)
                .filter(|_| *k == "administrator_labels")
            {
                let mut s = labels
                    .iter()
                    .take(8)
                    .map(|(k, v)| format!("{}={}", safe(k, 40), display_value(Some(v))))
                    .collect::<Vec<_>>()
                    .join(", ");
                if labels.len() > 8 {
                    s.push_str(", …");
                }
                s
            } else {
                display_value(item.get(*k))
            };
            row.push(cell);
        }
        lines.push(row);
    }
    if matches!(format, Output::Name) {
        return out;
    }
    if items.is_empty() && !no_headers {
        return format!("No {kind} found.\n");
    }
    format_table(lines, no_headers)
}

pub(crate) fn format_table(lines: Vec<Vec<String>>, no_headers: bool) -> String {
    let mut out = String::new();
    let mut widths = vec![0; lines.first().map_or(0, Vec::len)];
    for row in &lines {
        for (w, s) in widths.iter_mut().zip(row) {
            *w = (*w).max(s.width());
        }
    }
    // On narrow terminals keep identity intact and put the other fields below it.
    if !no_headers
        && std::env::var("COLUMNS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|width| {
                widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1) > width
            })
    {
        for row in lines.iter().skip(1) {
            for (label, value) in lines[0].iter().zip(row) {
                let _ = writeln!(out, "{label}: {value}");
            }
            out.push('\n');
        }
        return out;
    }
    for row in lines {
        for (i, s) in row.iter().enumerate() {
            if i + 1 == row.len() {
                out.push_str(s)
            } else {
                out.push_str(s);
                out.extend(std::iter::repeat_n(' ', widths[i] - s.width() + 2));
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wide_paths_show_observed_quality_with_units() {
        let item = json!({"session_id":"s", "path_id":"p", "rtt_ms":31, "jitter_ms":7, "loss_ppm":120, "freshness":"fresh"});
        let text = table("paths", &[item], Output::Wide, false);
        for field in ["RTT MS", "JITTER MS", "LOSS PPM", "31", "7", "120", "fresh"] {
            assert!(text.contains(field), "{text}");
        }
    }

    #[test]
    fn absent_and_redacted_evidence_does_not_look_like_zero() {
        let summary = human(
            &json!({"diagnostics":{"last_path_termination":null,"path_terminations":{}}}),
            false,
        );
        assert!(summary.contains("No recorded Path termination"));
        let details = human(
            &json!({"freshness":"stale","rtt_ms":null,"redaction_reason":"redacted"}),
            true,
        );
        assert!(details.contains("freshness: stale"));
        assert!(details.contains("rtt ms: unknown"));
        assert!(details.contains("redacted"));
        assert_eq!(
            table("paths", &[], Output::Human, false),
            "No paths found.\n"
        );
        assert!(table("paths", &[], Output::Name, false).is_empty());
    }
}
