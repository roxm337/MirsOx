//! One writer, at most five concurrent requests, and no lookups on visitor traffic.
mod quality;
mod review;

use super::*;
use ipnet::IpNet;
use mirsox_agent::{
    Group,
    sources::{SOURCES, Source},
};
use quality::{Index, Quality};
use reqwest::{Client, header as h};
use review::{Action, Book, Event, Record};
use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time,
};

/// Holds `feeds.json` for the agent and a folder with held, former and suspended versions,
/// which the agent never reads.
const STATE: &str = "/state";
const TTL: u64 = 48 * 3600;
const LIMIT: usize = 8 * 1024 * 1024;

#[derive(Deserialize, Serialize, Clone)]
struct Feed {
    group: Group,
    ranges: Ranges,
    updated: u64,
    #[serde(default)]
    changed: u64,
    published: Option<u64>,
    #[serde(default)]
    expires: u64,
    etag: Option<String>,
    modified: Option<String>,
}
type Ranges = Arc<[IpNet]>;
type Cache = BTreeMap<String, Arc<Feed>>;

pub struct Handle {
    status: watch::Receiver<Value>,
    // None while downloads are off.
    commands: Option<mpsc::Sender<Command>>,
}

enum Command {
    Act {
        name: String,
        action: Action,
        reply: oneshot::Sender<Result<String, Error>>,
    },
    Compare {
        name: String,
        version: Option<String>,
        reply: oneshot::Sender<Option<(Ranges, Ranges)>>,
    },
}

#[derive(Clone, Default)]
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
    let (v4_limit, v6_limit): (u64, u64) = match group {
        Group::Vpn => (40_000_000, 8192),
        Group::Bots => (4_000_000, 256),
        _ => (1_000_000, 1),
    };
    let covered = Index::new(ranges);
    covered.v4_addresses() > v4_limit || covered.v6_networks() > v6_limit << 32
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

fn parse(s: &Source, bytes: &[u8]) -> Result<Vec<IpNet>, Failure> {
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
    if ranges.len() < s.minimum {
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

/// `known` holds the versions that need no second copy, the last downloaded one first.
async fn download(client: Client, s: &Source, known: Vec<Arc<Feed>>) -> Result<Feed, Failure> {
    let mut request = client.get(&s.url);
    if let Some(f) = known.first() {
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
            let cached = known
                .into_iter()
                .next()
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
        let ranges = parse(&s, &raw)?;
        let same = known.iter().find(|f| f.ranges.as_ref() == ranges);
        let (ranges, changed) = match same {
            Some(f) => (f.ranges.clone(), f.changed),
            None => (ranges.into(), t),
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

fn list_path(state: &str) -> String {
    format!("{state}/feeds.json")
}

fn review_path(state: &str, name: &str) -> String {
    format!("{state}/feed-reviews/{name}.json")
}

/// Everything that belongs together: what applies, what waits, and how good it is.
#[derive(Clone, Default)]
struct Catalog {
    state: String,
    book: Book,
    quality: Arc<BTreeMap<String, Quality>>,
    attempts: BTreeMap<String, Attempt>,
}

impl Catalog {
    fn next(&self, name: &str, t: u64) -> Option<u64> {
        let record = self.book.records.get(name);
        if record.is_some_and(Record::suspended) {
            return None;
        }
        let next = self.attempts.get(name)?.next;
        Some(next.max(record.and_then(|r| r.pinned(t)).unwrap_or(0)))
    }

    fn report(&self, enabled: bool) -> Value {
        let t = now();
        let mut sources = json!({});
        for (name, s) in SOURCES.iter() {
            let current = self.book.cache.get(name);
            let a = self.attempts.get(name);
            let mut row = json!({"label":s.label,"group":s.group,"url":s.url,"interval":s.interval,
                "publisher":s.publisher,"home":s.home,"license":s.license,"includes":s.includes,
                "enabled":a.is_some(),"updated":current.map(|f|f.updated),"changed":current.map(|f|f.changed),
                "published":current.and_then(|f|f.published),"expires":current.map(|f|f.expires),
                "ranges":current.map_or(0,|f|f.ranges.len()),"next_check":self.next(name,t),
                "quality":self.quality.get(name)});
            if a.is_some() {
                row["review"] = self.book.record(name).describe(t);
            }
            if let Some(attempt) = a.filter(|a| a.error.is_some()) {
                row["error"] = json!(attempt.error);
                row["failures"] = json!(attempt.failures);
            }
            sources[name] = row;
        }
        json!({"enabled":enabled,"sources":sources,"waiting":self.book.waiting()})
    }

    /// Write what the lists in `changed` need, then hand the result to the agent. Blocks.
    fn publish(&mut self, changed: &[String]) -> io::Result<()> {
        for name in changed {
            let record = self.book.record(name);
            let path = review_path(&self.state, name);
            // The next start must know a decision before the list applies.
            mirsox_agent::publish(&path, &record)?;
        }
        mirsox_agent::publish(&list_path(&self.state), &self.book.cache)?;
        self.quality = Arc::new(quality::measure(&self.book.cache, now()));
        Ok(())
    }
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
    let mut data = app.0.feeds.status.borrow().clone();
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

/// Labels of the lists that wait for a decision.
pub fn waiting(app: &App) -> Vec<String> {
    let status = app.0.feeds.status.borrow();
    let names = status["waiting"].as_array().into_iter().flatten();
    names
        .filter_map(|name| Some(label(name.as_str()?).to_owned()))
        .collect()
}

/// Labels of the lists in use that no longer match, because no download worked in time.
pub fn expired(app: &App) -> Vec<String> {
    past(&app.0.feeds.status.borrow(), now())
}

fn past(status: &Value, t: u64) -> Vec<String> {
    let rows = status["sources"].as_object().into_iter().flatten();
    rows.filter(|(_, row)| {
        // A suspended list has no current version, so it does not count here.
        row["enabled"] == true && row["expires"].as_u64().is_some_and(|end| end <= t)
    })
    .map(|(name, _)| label(name).to_owned())
    .collect()
}

pub fn start(db: Pool, sites: Vec<String>) -> Result<Handle, Box<dyn std::error::Error>> {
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
    let mut book = Book::default();
    if enabled {
        fs::create_dir_all(format!("{STATE}/feed-reviews"))?;
        let file = list_path(STATE);
        if fs::exists(&file)? {
            book.cache = serde_json::from_slice(&fs::read(file)?)?;
        }
        for name in SOURCES.keys().filter(|k| !disabled.contains(k.as_str())) {
            let path = review_path(STATE, name);
            if fs::exists(&path)? {
                let record = serde_json::from_slice(&fs::read(&path)?)?;
                book.records.insert(name.clone(), record);
            }
        }
    }
    let attempts = schedule(&mut book, enabled, &disabled, now());
    let mut catalog = Catalog {
        state: STATE.into(),
        book,
        attempts,
        ..Default::default()
    };
    catalog.publish(&[])?;
    let (tx, status) = watch::channel(catalog.report(enabled));
    let mut commands = None;
    if !catalog.attempts.is_empty() {
        let client = Client::builder()
            .user_agent("MirsOx/1.0 (+IP reputation refresh)")
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .build()?;
        let (sender, receiver) = mpsc::channel(8);
        commands = Some(sender);
        let refresher = Refresher {
            client,
            catalog,
            tx,
            db,
            sites,
        };
        tokio::spawn(refresher.run(receiver));
    }
    Ok(Handle { status, commands })
}

fn schedule(
    book: &mut Book,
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
    let records = &book.records;
    book.cache.retain(|name, f| {
        let Some(a) = attempts.get_mut(name) else {
            return false;
        };
        if f.group != SOURCES[name].group
            || f.updated > t
            || t - f.updated >= TTL
            || records.get(name).is_some_and(Record::suspended)
        {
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

type Download = (String, Result<Feed, Failure>);

struct Refresher {
    client: Client,
    catalog: Catalog,
    tx: watch::Sender<Value>,
    db: Pool,
    sites: Vec<String>,
}

impl Refresher {
    /// Decisions are taken while downloads run. Only this task changes the lists.
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut tasks: JoinSet<Download> = JoinSet::new();
        let mut done = Vec::new();
        // A decision about a list makes the download that was already running obsolete.
        let mut decided = HashSet::new();
        loop {
            let mut pause = 60;
            if tasks.is_empty() {
                let t = now();
                let mut due: Vec<_> = self
                    .catalog
                    .attempts
                    .keys()
                    .filter_map(|name| Some((self.catalog.next(name, t)?, name.clone())))
                    .collect();
                due.sort_unstable();
                pause = due
                    .first()
                    .map_or(60, |(next, _)| next.saturating_sub(t).min(60));
                for (_, name) in due.into_iter().take_while(|(next, _)| *next <= t).take(5) {
                    let (http, known) = (self.client.clone(), self.catalog.book.known(&name));
                    tasks.spawn(async move {
                        let result = download(http, &SOURCES[&name], known).await;
                        (name, result)
                    });
                }
            }
            tokio::select! {
                Some(result) = tasks.join_next() => {
                    done.extend(result.ok());
                    if tasks.is_empty() {
                        done.retain(|(name, _)| !decided.contains(name));
                        decided.clear();
                        self.settle(std::mem::take(&mut done)).await;
                        self.tx.send_replace(self.catalog.report(true));
                    }
                }
                Some(command) = commands.recv() => match command {
                    Command::Act { name, action, reply } => {
                        let result = self.act(&name, action).await;
                        if result.is_ok() {
                            decided.insert(name);
                            self.tx.send_replace(self.catalog.report(true));
                        }
                        let _ = reply.send(result);
                    }
                    Command::Compare { name, version, reply } => {
                        let _ = reply.send(self.catalog.book.versions(&name, version.as_deref()));
                    }
                },
                () = time::sleep(Duration::from_secs(pause.max(1))), if tasks.is_empty() => {}
            }
        }
    }

    async fn settle(&mut self, downloads: Vec<Download>) {
        let mut next = self.catalog.clone();
        let mut feeds = Vec::new();
        for (name, result) in downloads {
            match result {
                Ok(feed) => feeds.push((name, Arc::new(feed))),
                Err(e) => {
                    eprintln!("Feed {name} unavailable: {e:?}");
                    self.catalog.attempts.get_mut(&name).unwrap().failed(e);
                }
            }
        }
        if feeds.is_empty() {
            return;
        }
        let names: Vec<_> = feeds.iter().map(|(name, _)| name.clone()).collect();
        // Comparing and writing large lists would hold up the console.
        let stored = tokio::task::spawn_blocking(move || {
            let t = now();
            let mut events = Vec::new();
            let mut changed = Vec::new();
            for (name, feed) in feeds {
                let before = json!(next.book.record(&name).describe(t));
                if let Some(event) = next.book.receive(&name, feed, t) {
                    events.push((name.clone(), event));
                }
                if json!(next.book.record(&name).describe(t)) != before {
                    changed.push(name);
                }
            }
            next.publish(&changed)
                .map(|()| (next.book, next.quality, events))
        })
        .await;
        let events = match stored {
            Ok(Ok((book, quality, events))) => {
                self.catalog.book = book;
                self.catalog.quality = quality;
                Some(events)
            }
            _ => None,
        };
        for name in names {
            let a = self.catalog.attempts.get_mut(&name).unwrap();
            if events.is_some() {
                *a = Attempt {
                    next: now() + SOURCES[&name].interval,
                    ..Default::default()
                };
            } else {
                a.failed(Failure::Network);
                a.error = Some("Publish failed".into());
            }
        }
        for (name, event) in events.unwrap_or_default() {
            self.log(&name, &event);
        }
    }

    /// Nobody asked for these changes, so the audit log must not stop them.
    fn log(&self, name: &str, event: &Event) {
        let (operation, detail) = match event {
            Event::Held(reasons) => {
                let reasons: Vec<_> = reasons.iter().map(|r| r.name()).collect();
                ("IP list held", format!("Abnormal {}", reasons.join(", ")))
            }
            Event::Released => ("IP list released", "The publisher corrected it".into()),
        };
        eprintln!("{operation}: {name}. {detail}");
        let (db, sites, subject) = (self.db.clone(), self.sites.clone(), label(name).to_owned());
        tokio::spawn(async move {
            let recorded = async {
                let db = db.get().await.map_err(|_| STORAGE)?;
                record(&db, &sites, operation, &subject, &detail, None).await
            };
            if recorded.await.is_err() {
                eprintln!("Could not add to the audit log: {operation}, {subject}");
            }
        });
    }

    async fn act(&mut self, name: &str, action: Action) -> Result<String, Error> {
        if !self.catalog.attempts.contains_key(name) {
            return Err(OFF);
        }
        let mut next = self.catalog.clone();
        let list = name.to_owned();
        let changed = tokio::task::spawn_blocking(move || {
            let t = now();
            let detail = next
                .book
                .act(&list, &action, t)
                .map_err(|reason| Error(StatusCode::CONFLICT, reason))?;
            if let Some(attempt) = next.attempts.get_mut(&list) {
                let soon = matches!(action, Action::Resume);
                *attempt = Attempt {
                    next: t + if soon { 0 } else { SOURCES[&list].interval },
                    ..Default::default()
                };
            }
            next.publish(&[list]).map_err(|_| STORAGE)?;
            Ok::<_, Error>((next, detail))
        });
        let (next, detail) = changed.await.map_err(|_| STORAGE)??;
        self.catalog = next;
        Ok(detail)
    }
}

const OFF: Error = Error(StatusCode::CONFLICT, "Downloads of this list are off");

/// The lists are shared, so an entry goes to every site.
async fn record(
    db: &tokio_postgres::Client,
    sites: &[String],
    operation: &str,
    subject: &str,
    detail: &str,
    actor: Option<&str>,
) -> Api<()> {
    db.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor)
         SELECT unnest($1::text[]),$2,$3,$4,$5",
        &[&sites, &operation, &subject, &detail, &actor],
    )
    .await?;
    Ok(())
}

fn commands(app: &App, source: &str) -> Api<mpsc::Sender<Command>> {
    if !SOURCES.contains_key(source) {
        return Err(Error(StatusCode::NOT_FOUND, "Unknown IP list"));
    }
    app.0.feeds.commands.clone().ok_or(OFF)
}

#[derive(Deserialize)]
pub struct Decision {
    #[serde(flatten)]
    action: Action,
    note: String,
}

pub async fn decide(
    State(app): State<App>,
    Path(source): Path<String>,
    Json(Decision { action, note }): Json<Decision>,
) -> Api {
    let commands = commands(&app, &source)?;
    if note.trim().is_empty() || note.chars().count() > 240 {
        return Err(INVALID);
    }
    let actor = accounts::actor();
    tokio::spawn(async move {
        // Without the database nobody could see later who decided this.
        let db = app.enforcement().await?;
        db.simple_query("SELECT 1").await?;
        let operation = match &action {
            Action::Accept { .. } => "IP list accepted",
            Action::Reject { .. } => "IP list rejected",
            Action::Restore { .. } => "IP list restored",
            Action::Suspend => "IP list suspended",
            Action::Resume => "IP list resumed",
        };
        let (reply, result) = oneshot::channel();
        let command = Command::Act {
            name: source.clone(),
            action,
            reply,
        };
        commands.send(command).await.map_err(|_| STORAGE)?;
        let detail = result.await.map_err(|_| STORAGE)??;
        let sites: Vec<_> = app.0.config.sites.iter().map(|s| s.id.clone()).collect();
        let detail = format!("{detail} · {}", note.trim());
        record(
            &db,
            &sites,
            operation,
            label(&source),
            &detail,
            actor.as_deref(),
        )
        .await
        .map_err(|_| {
            Error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Applied, but missing in the audit log",
            )
        })?;
        Ok(Json(json!({"detail":detail})))
    })
    .await
    .map_err(|_| STORAGE)?
}

#[derive(Deserialize)]
pub struct Compared {
    version: Option<String>,
}

const CLIENTS: i64 = 2000;

/// How many clients of the last hour a held or former version would treat differently.
pub async fn preview(
    State(app): State<App>,
    Path((id, source)): Path<(String, String)>,
    Query(q): Query<Compared>,
) -> Api {
    app.site(&id)?;
    let commands = commands(&app, &source)?;
    let (reply, result) = oneshot::channel();
    let command = Command::Compare {
        name: source,
        version: q.version,
        reply,
    };
    commands.send(command).await.map_err(|_| STORAGE)?;
    let (current, other) = result
        .await
        .map_err(|_| STORAGE)?
        .ok_or(Error(StatusCode::NOT_FOUND, "Unknown version of this list"))?;
    let rows = app
        .db()
        .await?
        .query(
            "SELECT address FROM recent_clients WHERE site=$1 AND seen>now()-interval '1 hour'
             ORDER BY seen DESC LIMIT $2",
            &[&id, &CLIENTS],
        )
        .await?;
    let clients: Vec<IpAddr> = rows.iter().map(|r| r.get(0)).collect();
    let total = clients.len();
    let (before, after, added, removed) = tokio::task::spawn_blocking(move || {
        let (a, b) = (Index::new(&current), Index::new(&other));
        clients.iter().fold((0, 0, 0, 0), |n, ip| {
            let net = IpNet::from(ip.to_canonical());
            let (old, new) = (a.touches(&net), b.touches(&net));
            (
                n.0 + usize::from(old),
                n.1 + usize::from(new),
                n.2 + usize::from(new && !old),
                n.3 + usize::from(old && !new),
            )
        })
    })
    .await
    .map_err(|_| STORAGE)?;
    Ok(Json(
        json!({"clients":total,"limit":CLIENTS,"matched":before,"would_match":after,
        "added":added,"removed":removed}),
    ))
}

/// What the lists did for one site: matches since the agent started, and reported mistakes.
pub async fn usage(State(app): State<App>, Path(id): Path<String>) -> Api {
    use redis::AsyncCommands;
    app.site(&id)?;
    let matches: Option<String> = app
        .0
        .cache
        .clone()
        .get(format!("waf:v1:system:feed-matches:{id}"))
        .await
        .unwrap_or_default();
    let matches: Value = matches
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let rows = app
        .db()
        .await?
        .query(
            "SELECT source,count(*) FROM feed_reports WHERE site=$1 GROUP BY source",
            &[&id],
        )
        .await?;
    let reports: BTreeMap<String, i64> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    Ok(Json(json!({"matches":matches,"reports":reports})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mistake {
    source: String,
    address: IpAddr,
    note: String,
}

/// Record that a list named a legitimate client. The address itself is not stored.
pub async fn mistake(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<Mistake>,
) -> Api {
    app.site(&id)?;
    if input.note.trim().is_empty() || input.note.chars().count() > 240 {
        return Err(INVALID);
    }
    let ip = input.address.to_canonical();
    let listed = investigation::listed(&app, ip).await.ok_or(Error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Current IP intelligence unavailable",
    ))?;
    if !listed.contains(&input.source) {
        return Err(Error(
            StatusCode::CONFLICT,
            "This list does not contain the address now",
        ));
    }
    let actor = accounts::actor();
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    let client = investigation::reference(&tx, &id, ip).await?;
    let added = tx
        .execute(
            "INSERT INTO feed_reports(site,source,client) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
            &[&id, &input.source, &client],
        )
        .await?;
    if added == 0 {
        return Err(Error(
            StatusCode::CONFLICT,
            "This client was already reported for this list",
        ));
    }
    tx.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'IP list mistake',$2,$3,$4)",
        &[&id, &label(&input.source), &input.note.trim(), &actor],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"reported":true})))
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
                parse(&s, raw.as_bytes()).unwrap(),
                ["8.8.8.8/32".parse::<IpNet>().unwrap()]
            );
            s.minimum = 2;
            assert!(parse(&s, raw.as_bytes()).is_err());
        }
    }
    #[test]
    fn reject_bad_inputs() {
        let mut source = SOURCES["cins"].clone();
        source.minimum = 1;
        for raw in ["8.8.0.0/16", "::1", "8.8.8.8\n<html>", "", "127.0.0.1"] {
            assert!(parse(&source, raw.as_bytes()).is_err())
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
        assert!(parse(&vpn, wide.as_bytes()).is_err());
        assert!(parse(&vpn, b"16.16.0.0/12\n17.16.0.0/12").is_ok());
        // Overlapping entries count once.
        let nested: String = (0..=255)
            .map(|b| format!("16.{b}.0.0/16\n16.{b}.0.0/17\n"))
            .collect();
        assert_eq!(parse(&vpn, nested.as_bytes()).unwrap().len(), 512);
        assert!(parse(&vpn, b"192.160.0.0/12").is_err());
        let mut bots = SOURCES["google"].clone();
        bots.minimum = 1;
        let list = |n: u32| {
            let rows: Vec<_> = (0..n)
                .map(|i| json!({"ipv4Prefix":format!("20.{i}.0.0/16")}))
                .collect();
            json!({"prefixes":rows}).to_string()
        };
        assert!(parse(&bots, list(20).as_bytes()).is_ok());
        assert!(parse(&bots, list(100).as_bytes()).is_err());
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
        let new = download(client, &source, vec![old.clone()]).await.unwrap();
        assert!(new.updated >= t);
        assert_eq!(new.changed, old.changed);
        assert!(Arc::ptr_eq(&new.ranges, &old.ranges));
        server.abort();
    }

    #[tokio::test]
    async fn a_held_download_reaches_the_disk_but_not_the_agent() {
        let folder = tempfile::tempdir().unwrap();
        let state = folder.path().to_str().unwrap().to_owned();
        fs::create_dir(folder.path().join("feed-reviews")).unwrap();
        let t = now();
        let list = |n: u32| Feed {
            ranges: (0..n)
                .map(|i| IpNet::from(IpAddr::from(std::net::Ipv4Addr::from(0x0808_0000 + i))))
                .collect(),
            ..(*fixture(t)).clone()
        };
        let mut book = Book::default();
        let attempts = schedule(&mut book, true, &HashSet::new(), t);
        let config = tokio_postgres::Config::new();
        let mut refresher = Refresher {
            client: Client::new(),
            catalog: Catalog {
                state: state.clone(),
                book,
                attempts,
                ..Default::default()
            },
            tx: watch::channel(Value::Null).0,
            db: Pool::builder(Manager::new(config, NoTls)).build().unwrap(),
            sites: vec![],
        };
        let applied = || -> usize {
            let raw = fs::read(list_path(&state)).unwrap();
            let lists: Value = serde_json::from_slice(&raw).unwrap();
            lists["cins"]["ranges"].as_array().map_or(0, Vec::len)
        };
        let failed = ("et".to_owned(), Err(Failure::Network));
        refresher
            .settle(vec![("cins".into(), Ok(list(10))), failed])
            .await;
        assert_eq!(applied(), 10);
        assert!(refresher.catalog.attempts["et"].error.is_some());
        refresher
            .settle(vec![("cins".into(), Ok(list(9000)))])
            .await;
        assert_eq!(applied(), 10, "A held list applies");
        let status = refresher.catalog.report(true);
        assert_eq!(status["waiting"], json!(["cins"]));
        let ends = status["sources"]["cins"]["expires"].as_u64().unwrap();
        assert!(past(&status, ends - 1).is_empty());
        assert_eq!(past(&status, ends), [label("cins")]);
        assert!(refresher.catalog.attempts["cins"].next > t);
        // The next start finds the same question.
        let raw = fs::read(review_path(&state, "cins")).unwrap();
        let stored: Record = serde_json::from_slice(&raw).unwrap();
        let version = stored.describe(t)["held"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(status["sources"]["cins"]["review"]["held"]["id"], version);

        // Nothing changes if a decision cannot be stored.
        let accept = Action::Accept { version };
        refresher.catalog.state = format!("{state}/missing");
        assert!(refresher.act("cins", accept.clone()).await.is_err());
        assert_eq!(refresher.catalog.report(true)["waiting"], json!(["cins"]));
        refresher.catalog.state.clone_from(&state);
        refresher.act("cins", accept).await.unwrap();
        assert_eq!(applied(), 9000);
        let status = refresher.catalog.report(true);
        assert_eq!(status["sources"]["cins"]["quality"]["v4_addresses"], 9000);
        assert_eq!(
            refresher
                .act("nothing", Action::Suspend)
                .await
                .unwrap_err()
                .1,
            OFF.1
        );
    }

    #[test]
    fn disabled_and_failed_sources_and_agent_lag() {
        let t = 1_000_000;
        let mut book = Book {
            cache: ["greensnow", "cins", "et", "obsolete"]
                .into_iter()
                .map(|name| (name.to_owned(), fixture(t)))
                .collect(),
            ..Default::default()
        };
        let mut attempts = schedule(&mut book, true, &HashSet::from(["et"]), t);
        assert_eq!(book.cache.len(), 2);
        attempts
            .get_mut("greensnow")
            .unwrap()
            .failed(Failure::Network);
        let mut catalog = Catalog {
            book,
            attempts,
            ..Default::default()
        };
        let mut status = catalog.report(true);
        let loaded = json!({"greensnow": t - 90, "cins": t - 91});
        mark_active(&mut status, &loaded, t);
        assert_eq!(status["sources"]["greensnow"]["active"], true);
        assert!(status["sources"]["greensnow"]["error"].is_string());
        assert_eq!(status["sources"]["cins"]["active"], false);
        assert_eq!(status["sources"]["et"]["enabled"], false);
        mark_active(&mut status, &loaded, t + 150);
        assert_eq!(status["sources"]["greensnow"]["active"], false);
        // A suspended list stays away after a restart, and is not checked.
        catalog.book.act("cins", &Action::Suspend, t).unwrap();
        catalog.book.cache.insert("cins".into(), fixture(t));
        schedule(&mut catalog.book, true, &HashSet::new(), t);
        assert!(!catalog.book.cache.contains_key("cins"));
        assert_eq!(catalog.next("cins", t), None);
        assert!(catalog.next("greensnow", t).is_some());
        assert!(schedule(&mut catalog.book, false, &HashSet::new(), t).is_empty());
        assert!(catalog.book.cache.is_empty());
    }
}
