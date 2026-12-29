//! Only typed fields survive the socket read. Never log a connector message.
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::LazyLock,
    time::{Duration, Instant},
};

static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^[0-9/]+ [0-9:]+ \[(info|error)\] [0-9]+#[0-9]+: \*[0-9]+ (?:\[client [0-9a-fA-F:.]+\] )?ModSecurity: (Warning\.|Access denied with code 403 \(phase [1-4]\)\.) "
).unwrap()
});
static RULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"\[file "/etc/modsecurity.d/owasp-crs/rules/(?:REQUEST|RESPONSE)-([0-9]{3})-[A-Z0-9-]+\.conf"\] \[line "[0-9]+"\] \[id "([0-9]{6})"\]"#
).unwrap()
});
static SCORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\[msg "(?:In|Out)bound Anomaly Score Exceeded(?: in phase [13])? \(Total Score: ([0-9]{1,8})\)"\]"#,
    )
    .unwrap()
});

// nginx names what it was doing, such as "while sending to client", before its own fields.
static CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""\](?: while [A-Za-z0-9/ -]{1,64})?, client: "#).unwrap());

// The complete connector message. A visitor chooses the referrer that nginx adds after it,
// and could imitate a connector field there to make the evidence look ambiguous.
fn connector(line: &str) -> Option<&str> {
    let end = CONTEXT.find(line)?.start() + "\"]".len();
    Some(&line[..end])
}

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
        950 => "Data leakage",
        951 => "SQL data leakage",
        952 => "Java data leakage",
        953 => "PHP data leakage",
        954 => "IIS data leakage",
        955 => "Web shell",
        956 => "Ruby data leakage",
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

// CRS numbers its response rules from 950000.
const RESPONSES: u32 = 950_000;

#[derive(Default)]
struct Matches {
    rules: Vec<(u32, u8)>,
    block: Option<(u32, u32)>,
}

const CAPACITY: usize = 4096;
// The record of a refused request waits for its client to read the answer. nginx gives up
// after 30 seconds without progress, so evidence must live longer than that.
const LIFETIME: Duration = Duration::from_secs(600);

struct Entry {
    site: String,
    order: u64,
    matches: Matches,
    until: Instant,
}

// Warnings precede the block and the access record on the same datagram socket. Drop
// unmatched, incomplete and excess evidence without blocking traffic. When the table is
// full, the site that fills it loses its oldest entry, so one site cannot crowd out others.
pub struct Pending {
    entries: HashMap<String, Entry>,
    // Request IDs by age for each site.
    sites: HashMap<String, BTreeMap<u64, String>>,
    next: u64,
    pub dropped: u64,
}

impl Pending {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            sites: HashMap::new(),
            next: 0,
            dropped: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    fn forget(&mut self, request: &str) -> Option<Entry> {
        let entry = self.entries.remove(request)?;
        if let Some(ages) = self.sites.get_mut(&entry.site) {
            ages.remove(&entry.order);
            if ages.is_empty() {
                self.sites.remove(&entry.site);
            }
        }
        Some(entry)
    }

    // Entries of one site expire in the order they arrived.
    pub fn expire(&mut self, now: Instant) {
        let sites: Vec<_> = self.sites.keys().cloned().collect();
        for site in sites {
            while let Some(oldest) = self.oldest(&site)
                && self.entries.get(&oldest).is_none_or(|e| e.until <= now)
            {
                self.forget(&oldest);
            }
        }
    }

    fn oldest(&self, site: &str) -> Option<String> {
        self.sites.get(site)?.values().next().cloned()
    }

    fn make_room(&mut self, now: Instant) {
        if self.entries.len() < CAPACITY {
            return;
        }
        self.expire(now);
        if self.entries.len() < CAPACITY {
            return;
        }
        let busiest = self.sites.iter().max_by_key(|(_, ages)| ages.len());
        if let Some(oldest) = busiest.and_then(|(_, ages)| ages.values().next()).cloned() {
            self.forget(&oldest);
            self.dropped += 1;
        }
    }

    #[cfg(test)]
    pub fn age(&mut self, by: Duration) {
        for entry in self.entries.values_mut() {
            entry.until -= by;
        }
    }

    pub fn record(&mut self, line: &str) -> Option<()> {
        let line = connector(line)?;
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
        {
            return None;
        }
        let severity: u8 = field(line, "[severity \"")?.parse().ok()?;
        if severity > 7 {
            return None;
        }
        let block = match (&prefix[1], &prefix[2], id) {
            ("error", msg, 949110 | 949111 | 959100 | 959101)
                if msg.starts_with("Access denied") =>
            {
                Some((id, SCORE.captures(line)?[1].parse::<u32>().ok()?))
            }
            ("info", "Warning.", 911000..=948999 | 950000..=956999) => None,
            _ => return None,
        };
        let now = Instant::now();
        // A slow page can be stopped after the evidence about its request has expired.
        if self.entries.get(request).is_some_and(|e| e.until <= now) {
            self.forget(request);
        }
        if !self.entries.contains_key(request) {
            self.make_room(now);
            self.next += 1;
            self.sites
                .entry(host.into())
                .or_default()
                .insert(self.next, request.into());
            self.entries.insert(
                request.into(),
                Entry {
                    site: host.into(),
                    order: self.next,
                    matches: Matches::default(),
                    until: now + LIFETIME,
                },
            );
        }
        let entry = self.entries.get_mut(request)?;
        if entry.site != host {
            return None;
        }
        let evidence = &mut entry.matches;
        if block.is_some() {
            evidence.block = block;
        } else if evidence.rules.len() < 32 && !evidence.rules.iter().any(|(n, _)| *n == id) {
            evidence.rules.push((id, severity));
        }
        Some(())
    }

    pub fn take(&mut self, host: &str, request: &str) -> Option<Value> {
        let Entry {
            site,
            matches,
            until,
            ..
        } = self.forget(request)?;
        if site != host || Instant::now() > until {
            return None;
        }
        let (blocking_rule, score) = matches.block?;
        // Requests and responses are scored separately. List only the rules behind this block.
        let response = blocking_rule > RESPONSES;
        let rules: Vec<_> = matches
            .rules
            .into_iter()
            .filter(|(id, _)| (*id > RESPONSES) == response)
            .map(|(id, severity)| {
                json!({
                    "id":id,"category":category(id/1000),"severity":severity
                })
            })
            .collect();
        let mut evidence = json!({"blocking_rule":blocking_rule,"score":score,"rules":rules});
        if response {
            evidence["response"] = json!(true);
        }
        Some(evidence)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    const ID: &str = "0123456789abcdef0123456789abcdef";
    pub fn sample(block: bool) -> String {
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

    fn response(block: bool) -> String {
        let line = sample(block).replace("\"], client", "\"] while sending to client, client");
        if block {
            line.replace("(phase 2)", "(phase 4)")
                .replace("REQUEST-949", "RESPONSE-959")
                .replace("949110", "959100")
                .replace("Inbound", "Outbound")
                .replace("Score: 10", "Score: 4")
        } else {
            line.replace("REQUEST-941", "RESPONSE-950")
                .replace("941100", "950130")
        }
    }

    #[test]
    fn response_blocks_list_only_response_rules() {
        let mut pending = Pending::new();
        for line in [sample(false), response(false), response(true)] {
            pending.record(&line).unwrap();
        }
        let event = pending.take("shop.test", ID).unwrap();
        assert_eq!(event["response"], true);
        assert_eq!(event["blocking_rule"], 959100);
        assert_eq!(event["score"], 4);
        assert_eq!(
            event["rules"],
            json!([{"id":950130,"category":"Data leakage","severity":2}])
        );
        // A page can trip a leakage rule without reaching the threshold.
        for line in [sample(false), response(false), sample(true)] {
            pending.record(&line).unwrap();
        }
        let event = pending.take("shop.test", ID).unwrap();
        assert_eq!(event["rules"][0]["id"], 941100);
        assert_eq!(event["rules"].as_array().unwrap().len(), 1);
        assert!(event.get("response").is_none());
    }

    #[test]
    fn a_visitor_cannot_hide_evidence_in_the_fields_nginx_adds() {
        for text in [
            "[file \"",
            "[unique_id \"x\"]",
            "[hostname \"",
            "[severity \"9\"]",
        ] {
            let mut pending = Pending::new();
            for block in [false, true] {
                let line = format!("{}, referrer: \"{text}\"", sample(block));
                pending.record(&line).unwrap();
            }
            let event = pending.take("shop.test", ID).unwrap();
            assert_eq!(
                (&event["score"], &event["rules"][0]["id"]),
                (&json!(10), &json!(941100))
            );
            // Inside the connector message the same text stays ambiguous.
            let line = sample(true).replace("private text", text);
            assert!(pending.record(&line).is_none());
        }
    }

    #[test]
    fn a_client_cannot_outwait_the_evidence() {
        let mut pending = Pending::new();
        for block in [false, true] {
            pending.record(&sample(block)).unwrap();
        }
        pending.age(Duration::from_secs(300));
        assert_eq!(pending.take("shop.test", ID).unwrap()["score"], 10);
        // A slow body delays the block instead of the record.
        pending.record(&sample(false)).unwrap();
        pending.age(LIFETIME);
        pending.record(&sample(true)).unwrap();
        assert_eq!(pending.take("shop.test", ID).unwrap()["score"], 10);
    }

    #[test]
    fn a_page_that_takes_longer_than_the_evidence_lives_is_still_a_block() {
        let mut pending = Pending::new();
        pending.record(&sample(false)).unwrap();
        pending.entries.get_mut(ID).unwrap().until = Instant::now();
        for line in [response(false), response(true)] {
            pending.record(&line).unwrap();
        }
        let event = pending.take("shop.test", ID).unwrap();
        assert_eq!(event["blocking_rule"], 959100);
        assert!(pending.sites.is_empty());
    }

    #[test]
    fn a_flood_on_one_site_keeps_evidence_for_others() {
        let mut pending = Pending::new();
        let line = |site: &str, id: usize, block| {
            sample(block)
                .replace("shop.test", site)
                .replace(ID, &format!("{id:032x}"))
        };
        pending.record(&line("quiet.test", 1, false)).unwrap();
        for id in 10..10 + 2 * CAPACITY {
            pending.record(&line("shop.test", id, false)).unwrap();
        }
        assert_eq!(pending.entries.len(), CAPACITY);
        assert_eq!(pending.dropped as usize, CAPACITY + 1);
        for block in [false, true] {
            pending.record(&line("quiet.test", 2, block)).unwrap();
        }
        assert!(pending.take("quiet.test", &format!("{:032x}", 2)).is_some());
        pending.record(&line("quiet.test", 1, true)).unwrap();
        assert!(pending.take("quiet.test", &format!("{:032x}", 1)).is_some());
        // The newest entries of the busy site also survive.
        let last = 9 + 2 * CAPACITY;
        pending.record(&line("shop.test", last, true)).unwrap();
        assert!(pending.take("shop.test", &format!("{last:032x}")).is_some());
        pending.expire(Instant::now() + LIFETIME);
        assert!(pending.entries.is_empty() && pending.sites.is_empty());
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
