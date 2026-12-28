//! Only typed fields survive the socket read. Never log a connector message.
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::LazyLock,
    time::{Duration, Instant},
};

static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^[0-9/]+ [0-9:]+ \[(info|error)\] [0-9]+#[0-9]+: \*[0-9]+ (?:\[client [0-9a-fA-F:.]+\] )?ModSecurity: (Warning\.|Access denied with code 403 \(phase [12]\)\.) "
).unwrap()
});
static RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"\[file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-([0-9]{3})-[A-Z0-9-]+\.conf"\] \[line "[0-9]+"\] \[id "([0-9]{6})"\]"#
).unwrap()
});
static SCORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\[msg "Inbound Anomaly Score Exceeded(?: in phase 1)? \(Total Score: ([0-9]{1,8})\)"\]"#,
    )
    .unwrap()
});

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = line.split_once(key)?;
    if rest.contains(key) {
        return None;
    }
    rest.split_once("\"]").map(|(v, _)| v)
}

fn category(family: u32) -> &'static str {
    match family {
        911 => "HTTP method",
        913 => "Scanner detection",
        920 => "Protocol enforcement",
        921 => "Protocol attack",
        922 => "Multipart attack",
        930 => "Local file inclusion",
        931 => "Remote file inclusion",
        932 => "Remote code execution",
        933 => "PHP injection",
        934 => "Application attack",
        941 => "Cross-site scripting",
        942 => "SQL injection",
        943 => "Session fixation",
        944 => "Java attack",
        _ => "Other CRS rule",
    }
}

// Only the demo overlay mounts this rule file. Never print a connector line.
pub fn demo_marker(line: &str) -> Option<Value> {
    let prefix = PREFIX.captures(line)?;
    if &prefix[2] != "Warning."
        || line.matches("[file \"").count() != 1
        || field(line, "[file \"")? != "/etc/modsecurity.d/owasp-crs/rules/REQUEST-901-MIRSOX.conf"
    {
        return None;
    }
    let phase = match field(line, "[id \"")? {
        "10001" => "headers",
        "10002" => "body",
        "10003" => "verification",
        _ => return None,
    };
    let id = field(line, "[unique_id \"")?;
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| json!({"id":id,"source":phase}))
}

pub fn rule_ids(evidence: &Value) -> Vec<&Value> {
    let rules = evidence["rules"].as_array();
    rules.into_iter().flatten().map(|r| &r["id"]).collect()
}

#[derive(Default)]
struct Matches {
    rules: Vec<(u32, u8)>,
    block: Option<(u32, u32)>,
}

// Warnings precede the block and the access record on the same datagram
// socket. Drop unmatched, incomplete and excess evidence without blocking traffic.
pub struct Pending {
    entries: HashMap<String, (String, Matches, Instant)>,
    next_cleanup: Instant,
}

impl Pending {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_cleanup: Instant::now(),
        }
    }

    pub fn record(&mut self, line: &str) -> Option<()> {
        let prefix = PREFIX.captures(line)?;
        let rule = RULE.captures(line)?;
        let id: u32 = rule[2].parse().ok()?;
        if id / 1000 != rule[1].parse::<u32>().ok()?
            || line.matches("[file \"").count() != 1
            || !line.contains("[ver \"OWASP_CRS/")
        {
            return None;
        }
        let host = field(line, "[hostname \"")?;
        let request = field(line, "[unique_id \"")?;
        if request.len() != 32
            || !request.bytes().all(|b| b.is_ascii_hexdigit())
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            || !line.contains("], client: ")
        {
            return None;
        }
        let severity: u8 = field(line, "[severity \"")?.parse().ok()?;
        if severity > 7 {
            return None;
        }
        let block = match (&prefix[1], &prefix[2], id) {
            ("error", msg, 949110 | 949111) if msg.starts_with("Access denied") => {
                Some((id, SCORE.captures(line)?[1].parse::<u32>().ok()?))
            }
            ("info", "Warning.", 911000..=948999) => None,
            _ => return None,
        };
        let now = Instant::now();
        if now >= self.next_cleanup {
            self.entries.retain(|_, (_, _, until)| *until > now);
            self.next_cleanup = now + Duration::from_secs(1);
        }
        if self.entries.len() >= 4096 && !self.entries.contains_key(request) {
            return None;
        }
        let (site, evidence, _) = self.entries.entry(request.into()).or_insert_with(|| {
            (
                host.into(),
                Matches::default(),
                now + Duration::from_secs(30),
            )
        });
        if site != host {
            return None;
        }
        if block.is_some() {
            evidence.block = block;
        } else if evidence.rules.len() < 32 && !evidence.rules.iter().any(|(n, _)| *n == id) {
            evidence.rules.push((id, severity));
        }
        Some(())
    }

    pub fn take(&mut self, host: &str, request: &str) -> Option<Value> {
        let (site, matches, until) = self.entries.remove(request)?;
        if site != host || Instant::now() > until {
            return None;
        }
        let (blocking_rule, score) = matches.block?;
        let rules: Vec<_> = matches
            .rules
            .into_iter()
            .map(|(id, severity)| {
                json!({
                    "id":id,"category":category(id/1000),"severity":severity
                })
            })
            .collect();
        Some(json!({"blocking_rule":blocking_rule,"score":score,"rules":rules}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0123456789abcdef0123456789abcdef";
    fn sample(block: bool) -> String {
        let (prefix, family, rule, msg) = if block {
            (
                "[error] 1#1: *3 [client 192.0.2.1] ModSecurity: Access denied with code 403 (phase 2).",
                949,
                949110,
                "Inbound Anomaly Score Exceeded (Total Score: 10)",
            )
        } else {
            (
                "[info] 1#1: *3 ModSecurity: Warning.",
                941,
                941100,
                "private text",
            )
        };
        format!(
            r#"2026/01/01 00:00:00 {prefix} [file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-{family}-TEST.conf"] [line "5"] [id "{rule}"] [msg "{msg}"] [data "private text"] [severity "2"] [ver "OWASP_CRS/4.25.2"] [hostname "shop.test"] [uri "/private"] [unique_id "{ID}"] [ref ""], client: 192.0.2.1, server: shop.test"#
        )
    }

    #[test]
    fn demo_markers_need_the_overlay_rule_file() {
        let marker = |rule: &str| {
            sample(false)
                .replace("REQUEST-941-TEST", "REQUEST-901-MIRSOX")
                .replace("941100", rule)
        };
        for (rule, source) in [
            ("10001", "headers"),
            ("10002", "body"),
            ("10003", "verification"),
        ] {
            let receipt = demo_marker(&marker(rule)).unwrap();
            assert_eq!(receipt, json!({"id":ID,"source":source}));
        }
        assert!(demo_marker(&marker("10009")).is_none());
        assert!(demo_marker(&marker("10001").replace(ID, "short")).is_none());
        assert!(demo_marker(&sample(false).replace("941100", "10001")).is_none());
    }

    #[test]
    fn requires_same_site_and_block() {
        let mut pending = Pending::new();
        pending.record(&sample(false)).unwrap();
        assert!(pending.take("shop.test", ID).is_none());
        pending.record(&sample(true)).unwrap();
        assert!(pending.take("other.test", ID).is_none());
        assert!(
            pending
                .record(&sample(true).replace("10)", "NaN)"))
                .is_none()
        );
        assert!(
            pending
                .record(&sample(true).replace("private text", "[unique_id \""))
                .is_none()
        );
        assert!(pending.take("shop.test", ID).is_none());
    }

    #[test]
    fn deduplicates_and_redacts() {
        let mut pending = Pending::new();
        for block in [false, false, true] {
            pending.record(&sample(block)).unwrap();
        }
        let event = pending.take("shop.test", ID).unwrap();
        assert_eq!(event["rules"].as_array().unwrap().len(), 1);
        assert_eq!(event["score"], 10);
        assert_eq!(rule_ids(&event), [941100]);
        assert!(!event.to_string().contains("private"));
        assert!(pending.take("shop.test", ID).is_none());
    }
}
