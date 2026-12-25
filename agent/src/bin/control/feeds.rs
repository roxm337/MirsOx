//! One writer, at most five concurrent requests, and no lookups on visitor traffic.
use super::*;
use ipnet::IpNet;
use mirsox_agent::Group;
use reqwest::{Client, header as h};
use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    sync::LazyLock,
};
use tokio::{sync::watch, task::JoinSet, time};

const FILE: &str = "/state/feeds.json";
const TTL: u64 = 48 * 3600;
const LIMIT: usize = 8 * 1024 * 1024;
#[derive(Deserialize, Clone)]
struct Source {
    label: String,
    group: Group,
    url: String,
    interval: u64,
    minimum: usize,
    family: Option<u8>,
    format: String,
}
static SOURCES: LazyLock<BTreeMap<String, Source>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../sources.json")).expect("valid feed registry")
});

#[derive(Deserialize, Serialize, Clone)]
struct Feed {
    group: Group,
    ranges: Arc<[IpNet]>,
    updated: u64,
    #[serde(default)]
    changed: u64,
    published: Option<u64>,
    #[serde(default)]
    expires: u64,
    etag: Option<String>,
    modified: Option<String>,
}
type Cache = BTreeMap<String, Arc<Feed>>;
pub type Status = watch::Receiver<Value>;
#[derive(Default)]
struct Attempt {
    next: u64,
    failures: u32,
    error: Option<String>,
}

#[derive(Debug)]
enum Failure {
    Invalid,
    Network,
    Http(u16, u64),
}
impl From<reqwest::Error> for Failure {
    fn from(_: reqwest::Error) -> Self {
        Self::Network
    }
}
impl From<serde_json::Error> for Failure {
    fn from(_: serde_json::Error) -> Self {
        Self::Invalid
    }
}
impl Attempt {
    fn failed(&mut self, failure: Failure) {
        let mut delay = (60u64 << self.failures.min(6)).min(3600);
        self.failures = self.failures.saturating_add(1);
        self.error = Some(match failure {
            Failure::Network => "Download failed".into(),
            Failure::Invalid => "Invalid or stale data".into(),
            Failure::Http(code, after) => {
                // A publisher cannot postpone its next check by more than a day.
                delay = delay
                    .max(after.min(86400))
                    .max(if code == 429 { 900 } else { 0 });
                format!("HTTP {code}")
            }
        });
        self.next = now().saturating_add(delay);
    }
}

// Exclude non-public space, including shared IPv4, documentation, local and multicast ranges.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}

// A wide entry can start and end in public space and still contain a private range.
fn contains_special(n: &IpNet) -> bool {
    [
        [10, 0, 0, 0],
        [100, 64, 0, 0],
        [127, 0, 0, 0],
        [169, 254, 0, 0],
        [172, 16, 0, 0],
        [192, 0, 0, 0],
        [192, 0, 2, 0],
        [192, 88, 99, 0],
        [192, 168, 0, 0],
        [198, 18, 0, 0],
        [198, 51, 100, 0],
        [203, 0, 113, 0],
    ]
    .iter()
    .any(|&start| n.contains(&IpAddr::from(start)))
}

// Limit how much of the Internet one publisher can cover. In December 2026 the
// largest lists held 3.4 million VPN and 71,000 crawler IPv4 addresses, and 792
// IPv6 /32 blocks. These ceilings leave about ten times that or more.
fn excessive(group: Group, ranges: &[IpNet]) -> bool {
    let (v4_limit, v6_limit): (u128, u128) = match group {
        Group::Vpn => (40_000_000, 8192),
        Group::Bots => (4_000_000, 256),
        _ => (1_000_000, 1),
    };
    let (mut v4, mut v6) = (0u128, 0u128);
    for net in IpNet::aggregate(&ranges.to_vec()) {
        match net {
            IpNet::V4(n) => v4 += 1 << (32 - n.prefix_len()),
            IpNet::V6(n) => v6 += 1 << (128 - n.prefix_len()),
        }
    }
    v4 > v4_limit || v6 > v6_limit << 96
}

#[derive(Deserialize)]
struct Prefixes {
    prefixes: Vec<Prefix>,
}
#[derive(Deserialize)]
struct Prefix {
    #[serde(rename = "ipv4Prefix", alias = "ipv6Prefix")]
    value: String,
}
#[derive(Deserialize)]
struct Proxy {
    ip: Option<IpAddr>,
    exit_ip: Option<IpAddr>,
}

// Some crawler registries put bare host addresses in their prefix fields.
fn network(value: &str) -> Result<IpNet, Failure> {
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| Failure::Invalid)
}

fn parse(s: &Source, bytes: &[u8], old: usize) -> Result<Vec<IpNet>, Failure> {
    let mut ranges = HashSet::new();
    let mut add = |n: IpNet| -> Result<(), Failure> {
        let v4 = n.addr().is_ipv4();
        let minimum = match (s.format.as_str(), s.group, v4) {
            ("firehol", _, _) => 24,
            (_, Group::Vpn, true) => 12,
            (_, Group::Vpn, false) => 24,
            (_, Group::Bots, true) => 16,
            (_, Group::Bots, false) => 32,
            (_, _, true) => 32,
            (_, _, false) => 128,
        };
        if n.prefix_len() < minimum
            || n.addr() != n.network()
            || s.family.is_some_and(|f| f != if v4 { 4 } else { 6 })
        {
            return Err(Failure::Invalid);
        }
        if public(n.addr()) && public(n.broadcast()) && !contains_special(&n) {
            ranges.insert(n);
        }
        if ranges.len() > 100000 {
            return Err(Failure::Invalid);
        }
        Ok(())
    };
    match s.format.as_str() {
        "prefixes" => {
            for row in serde_json::from_slice::<Prefixes>(bytes)?.prefixes {
                add(network(&row.value)?)?;
            }
        }
        "ip" | "exit_ip" => {
            for proxy in serde_json::from_slice::<Vec<Proxy>>(bytes)? {
                let ip = if s.format == "ip" {
                    proxy.ip
                } else {
                    proxy.exit_ip
                };
                add(ip.ok_or(Failure::Invalid)?.into())?;
            }
        }
        "lines" | "firehol" => {
            for line in std::str::from_utf8(bytes)
                .map_err(|_| Failure::Invalid)?
                .lines()
            {
                let ip = line.split('#').next().unwrap_or("").trim();
                if !ip.is_empty() {
                    add(network(ip)?)?;
                }
            }
        }
        _ => return Err(Failure::Invalid),
    }
    if ranges.len() < s.minimum || ranges.len() * 4 < old {
        return Err(Failure::Invalid);
    }
    let mut result: Vec<_> = ranges.into_iter().collect();
    result.sort_unstable();
    if excessive(s.group, &result) {
        return Err(Failure::Invalid);
    }
    Ok(result)
}

fn date(raw: &str) -> Option<u64> {
    httpdate::parse_http_date(raw)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn expiry(s: &Source, t: u64, published: Option<u64>, changed: u64) -> Result<u64, Failure> {
    if published.is_some_and(|p| p > t + 300) {
        return Err(Failure::Invalid);
    }
    let mut until = t + TTL;
    if matches!(s.group, Group::Malicious | Group::Proxy | Group::Tor) {
        until = until.min(
            published
                .unwrap_or(changed)
                .saturating_add(TTL.max(s.interval * 3)),
        );
    }
    if until <= t {
        Err(Failure::Invalid)
    } else {
        Ok(until)
    }
}

async fn download(client: Client, s: &Source, old: Option<Arc<Feed>>) -> Result<Feed, Failure> {
    let mut request = client.get(&s.url);
    if let Some(f) = &old {
        if let Some(tag) = &f.etag {
            request = request.header(h::IF_NONE_MATCH, tag);
        }
        if let Some(stamp) = &f.modified {
            request = request.header(h::IF_MODIFIED_SINCE, stamp);
        }
    }
    let mut response = request.send().await?;
    let t = now();
    let header = |key: h::HeaderName| {
        response
            .headers()
            .get(key)?
            .to_str()
            .ok()
            .filter(|s| s.len() <= 512)
    };
    match response.status().as_u16() {
        304 => {
            let cached = old
                .filter(|f| !f.ranges.is_empty() && (f.etag.is_some() || f.modified.is_some()))
                .ok_or(Failure::Invalid)?;
            let expires = expiry(s, t, cached.published, cached.changed)?;
            return Ok(Feed {
                expires,
                updated: t,
                ..(*cached).clone()
            });
        }
        200 => {}
        code => {
            let after = header(h::RETRY_AFTER).and_then(|v| {
                v.parse::<u64>()
                    .ok()
                    .or_else(|| date(v).map(|ts| ts.saturating_sub(t)))
            });
            return Err(Failure::Http(code, after.unwrap_or(0)));
        }
    }
    let etag = header(h::ETAG).map(str::to_owned);
    let modified = header(h::LAST_MODIFIED)
        .filter(|v| date(v).is_some())
        .map(str::to_owned);
    if response.content_length().is_some_and(|n| n > LIMIT as u64) {
        return Err(Failure::Invalid);
    }
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if raw.len() + chunk.len() > LIMIT {
            return Err(Failure::Invalid);
        }
        raw.extend_from_slice(&chunk);
    }
    let s = s.clone();
    tokio::task::spawn_blocking(move || {
        let published = if s.format == "firehol" {
            let text = std::str::from_utf8(&raw).map_err(|_| Failure::Invalid)?;
            let stamp = text
                .lines()
                .find_map(|l| l.strip_prefix("# Source File Date:"))
                .ok_or(Failure::Invalid)?;
            let ts =
                chrono::NaiveDateTime::parse_from_str(stamp.trim(), "%a %b %e %H:%M:%S UTC %Y")
                    .map_err(|_| Failure::Invalid)?;
            Some(
                ts.and_utc()
                    .timestamp()
                    .try_into()
                    .map_err(|_| Failure::Invalid)?,
            )
        } else {
            modified.as_deref().and_then(date)
        };
        // An expired list no longer applies, so it cannot veto a smaller replacement.
        let baseline = old.as_ref().filter(|f| f.expires > t);
        let ranges = parse(&s, &raw, baseline.map_or(0, |f| f.ranges.len()))?;
        let (ranges, changed) = match old {
            Some(f) if f.ranges.as_ref() == ranges => (f.ranges.clone(), f.changed),
            _ => (ranges.into(), t),
        };
        Ok(Feed {
            group: s.group,
            ranges,
            changed,
            published,
            updated: t,
            expires: expiry(&s, t, published, changed)?,
            etag,
            modified,
        })
    })
    .await
    .map_err(|_| Failure::Invalid)?
}

fn report(enabled: bool, cache: &Cache, attempts: &BTreeMap<String, Attempt>) -> Value {
    let mut sources = json!({});
    for (name, s) in SOURCES.iter() {
        let current = cache.get(name);
        let a = attempts.get(name);
        let mut row = json!({"label":s.label,"group":s.group,"url":s.url,"interval":s.interval,
            "enabled":a.is_some(),"updated":current.map(|f|f.updated),"changed":current.map(|f|f.changed),
            "published":current.and_then(|f|f.published),"expires":current.map(|f|f.expires),
            "ranges":current.map_or(0,|f|f.ranges.len()),"next_check":a.map(|v|v.next)});
        if let Some(attempt) = a.filter(|a| a.error.is_some()) {
            row["error"] = json!(attempt.error);
            row["failures"] = json!(attempt.failures);
        }
        sources[name] = row;
    }
    json!({"enabled":enabled,"sources":sources})
}

pub fn label(key: &str) -> &str {
    SOURCES.get(key).map_or(key, |s| s.label.as_str())
}

pub async fn status(State(app): State<App>) -> Api {
    use redis::AsyncCommands;
    let loaded: Value = app
        .0
        .cache
        .clone()
        .get::<_, String>("waf:v1:system:feed-versions")
        .await
        .ok()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or(Value::Null);
    let mut data = app.0.feeds.borrow().clone();
    mark_active(&mut data, &loaded, now());
    Ok(Json(data))
}

fn mark_active(data: &mut Value, loaded: &Value, t: u64) {
    for (name, row) in data["sources"].as_object_mut().unwrap() {
        let updated = row["updated"].as_u64();
        let applied = updated.is_some() && loaded[name] == row["updated"];
        let fresh =
            updated.is_some_and(|u| u <= t) && row["expires"].as_u64().is_some_and(|e| t < e);
        row["fresh"] = json!(fresh);
        row["applied"] = json!(applied);
        row["active"] = json!(fresh && applied);
    }
}

pub fn start() -> Result<Status, Box<dyn std::error::Error>> {
    let enabled = std::env::var("WAF_FEEDS").as_deref() == Ok("1");
    let excluded = std::env::var("WAF_DISABLED_FEEDS").unwrap_or_default();
    let disabled: HashSet<_> = excluded
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if disabled.iter().any(|k| !SOURCES.contains_key(*k)) {
        return Err("Unknown WAF_DISABLED_FEEDS ID".into());
    }
    let mut cache: Cache = if enabled && fs::exists(FILE)? {
        serde_json::from_slice(&fs::read(FILE)?)?
    } else {
        Cache::new()
    };
    let attempts = schedule(&mut cache, enabled, &disabled, now());
    publish(FILE, &cache)?;
    let (tx, rx) = watch::channel(report(enabled, &cache, &attempts));
    if !attempts.is_empty() {
        let client = Client::builder()
            .user_agent("MirsOx/1.0 (+IP reputation refresh)")
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .build()?;
        tokio::spawn(refresh(client, cache, attempts, tx));
    }
    Ok(rx)
}

fn schedule(
    cache: &mut Cache,
    enabled: bool,
    disabled: &HashSet<&str>,
    t: u64,
) -> BTreeMap<String, Attempt> {
    let mut attempts = BTreeMap::new();
    for name in SOURCES
        .keys()
        .filter(|k| enabled && !disabled.contains(k.as_str()))
    {
        attempts.insert(
            name.clone(),
            Attempt {
                next: t,
                ..Default::default()
            },
        );
    }
    cache.retain(|name, f| {
        let Some(a) = attempts.get_mut(name) else {
            return false;
        };
        if f.group != SOURCES[name].group || f.updated > t || t - f.updated >= TTL {
            return false;
        }
        // Older snapshots use lexical CIDR order. Compare by network from here on.
        Arc::make_mut(&mut Arc::make_mut(f).ranges).sort_unstable();
        if f.expires == 0 {
            let upgraded = Arc::make_mut(f);
            upgraded.expires = upgraded.updated + TTL;
            upgraded.changed = upgraded.updated;
        } else {
            a.next = (f.updated + SOURCES[name].interval).min(f.expires);
        }
        f.expires > t
    });
    attempts
}

async fn refresh(
    client: Client,
    mut cache: Cache,
    mut attempts: BTreeMap<String, Attempt>,
    tx: watch::Sender<Value>,
) {
    loop {
        let mut due: Vec<_> = attempts.iter().map(|(k, a)| (a.next, k.clone())).collect();
        due.sort_unstable();
        let start = now();
        if due[0].0 > start {
            time::sleep(Duration::from_secs((due[0].0 - start).min(60))).await;
            continue;
        }
        let mut tasks = JoinSet::new();
        for (_, name) in due
            .into_iter()
            .take_while(|(when, _)| *when <= start)
            .take(5)
        {
            let http = client.clone();
            let old = cache.get(&name).cloned();
            tasks.spawn(async move {
                let result = download(http, &SOURCES[&name], old).await;
                (name, result)
            });
        }
        let mut next = cache.clone();
        let mut updated = Vec::new();
        while let Some(result) = tasks.join_next().await {
            let Ok((name, result)) = result else { continue };
            match result {
                Ok(feed) => {
                    next.insert(name.clone(), Arc::new(feed));
                    updated.push(name);
                }
                Err(e) => {
                    eprintln!("Feed {name} unavailable: {e:?}");
                    attempts.get_mut(&name).unwrap().failed(e);
                }
            }
        }
        if !updated.is_empty() {
            let snapshot = next.clone();
            let ok = matches!(
                tokio::task::spawn_blocking(move || publish(FILE, &snapshot)).await,
                Ok(Ok(()))
            );
            if ok {
                cache = next;
            }
            for name in updated {
                let a = attempts.get_mut(&name).unwrap();
                if ok {
                    *a = Attempt {
                        next: now() + SOURCES[&name].interval,
                        ..Default::default()
                    };
                } else {
                    a.failed(Failure::Network);
                    a.error = Some("Publish failed".into());
                }
            }
        }
        tx.send_replace(report(true, &cache, &attempts));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_formats() {
        assert_eq!(SOURCES.len(), 29);
        for (name, raw) in [
            ("amazon", r#"{"prefixes":[{"ipv4Prefix":"8.8.8.8"}]}"#),
            ("gpt", r#"{"prefixes":[{"ipv4Prefix":"8.8.8.8/32"}]}"#),
            (
                "monosans",
                r#"[{"exit_ip":"8.8.8.8","password":"discard"}]"#,
            ),
            ("proxifly", r#"[{"ip":"8.8.8.8","port":3128}]"#),
            (
                "blocklist",
                "127.0.0.1\n8.8.8.8 # one\n10.0.0.1\n8.8.8.8\nff02::1",
            ),
        ] {
            let mut s = SOURCES[name].clone();
            s.minimum = 1;
            assert_eq!(
                parse(&s, raw.as_bytes(), 0).unwrap(),
                ["8.8.8.8/32".parse::<IpNet>().unwrap()]
            );
            assert!(parse(&s, raw.as_bytes(), 10).is_err());
        }
    }
    #[test]
    fn reject_bad_inputs() {
        let mut source = SOURCES["cins"].clone();
        source.minimum = 1;
        for raw in ["8.8.0.0/16", "::1", "8.8.8.8\n<html>", "", "127.0.0.1"] {
            assert!(parse(&source, raw.as_bytes(), 0).is_err())
        }
        assert!(expiry(&SOURCES["greensnow"], 4 * TTL, Some(TTL), 4 * TTL).is_err());
        let mut a = Attempt::default();
        a.failed(Failure::Http(429, 3600));
        assert!(a.next >= now() + 3599);
    }

    #[test]
    fn limit_total_coverage_and_private_overlap() {
        let mut vpn = SOURCES["vpn4"].clone();
        vpn.minimum = 1;
        // Every entry is allowed alone. Together they would match most visitors.
        let wide: String = (16..100).map(|a| format!("{a}.16.0.0/12\n")).collect();
        assert!(parse(&vpn, wide.as_bytes(), 0).is_err());
        assert!(parse(&vpn, b"16.16.0.0/12\n17.16.0.0/12", 0).is_ok());
        // Overlapping entries count once.
        let nested: String = (0..=255)
            .map(|b| format!("16.{b}.0.0/16\n16.{b}.0.0/17\n"))
            .collect();
        assert_eq!(parse(&vpn, nested.as_bytes(), 0).unwrap().len(), 512);
        assert!(parse(&vpn, b"192.160.0.0/12", 0).is_err());
        let mut bots = SOURCES["google"].clone();
        bots.minimum = 1;
        let list = |n: u32| {
            let rows: Vec<_> = (0..n)
                .map(|i| json!({"ipv4Prefix":format!("20.{i}.0.0/16")}))
                .collect();
            json!({"prefixes":rows}).to_string()
        };
        assert!(parse(&bots, list(20).as_bytes(), 0).is_ok());
        assert!(parse(&bots, list(100).as_bytes(), 0).is_err());
    }

    fn fixture(t: u64) -> Arc<Feed> {
        Arc::new(Feed {
            group: Group::Malicious,
            ranges: Arc::new(["8.8.8.8/32".parse().unwrap()]),
            etag: Some("opaque".into()),
            modified: None,
            published: None,
            changed: t - 100,
            updated: t - 90,
            expires: t + 150,
        })
    }

    #[tokio::test]
    async fn conditional_refresh_reuses_ranges() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut source = SOURCES["greensnow"].clone();
        source.url = format!("http://{}/", listener.local_addr().unwrap());
        let route = get(|headers: h::HeaderMap| async move {
            assert_eq!(headers[h::IF_NONE_MATCH], "opaque");
            StatusCode::NOT_MODIFIED
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", route))
                .await
                .unwrap();
        });
        let t = now();
        let old = fixture(t);
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let new = download(client, &source, Some(old.clone())).await.unwrap();
        assert!(new.updated >= t);
        assert_eq!(new.changed, old.changed);
        assert!(Arc::ptr_eq(&new.ranges, &old.ranges));
        server.abort();
    }

    #[test]
    fn disabled_and_failed_sources_and_agent_lag() {
        let t = 1_000_000;
        let mut cache: Cache = ["greensnow", "cins", "et", "obsolete"]
            .into_iter()
            .map(|name| (name.to_owned(), fixture(t)))
            .collect();
        let mut attempts = schedule(&mut cache, true, &HashSet::from(["et"]), t);
        assert_eq!(cache.len(), 2);
        attempts
            .get_mut("greensnow")
            .unwrap()
            .failed(Failure::Network);
        let mut status = report(true, &cache, &attempts);
        let loaded = json!({"greensnow": t - 90, "cins": t - 91});
        mark_active(&mut status, &loaded, t);
        assert_eq!(status["sources"]["greensnow"]["active"], true);
        assert!(status["sources"]["greensnow"]["error"].is_string());
        assert_eq!(status["sources"]["cins"]["active"], false);
        assert_eq!(status["sources"]["et"]["enabled"], false);
        mark_active(&mut status, &loaded, t + 150);
        assert_eq!(status["sources"]["greensnow"]["active"], false);
        assert!(schedule(&mut cache, false, &HashSet::new(), t).is_empty());
        assert!(cache.is_empty());
    }
}
