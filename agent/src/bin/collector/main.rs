//! Private Unix datagrams in, bounded batches of redacted records out.
mod crs;
mod severe;
mod spool;
use hmac::{Hmac, Mac};
use mirsox_agent::{Site, database, deployment, resources::Collection};
use serde::Deserialize;
use sha2::Sha256;
use std::{
    collections::HashMap,
    fs, io,
    net::IpAddr,
    os::unix::{fs::PermissionsExt, net::UnixDatagram},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::mpsc,
    time::{self, Instant},
};
use tokio_postgres::{Client, NoTls, Statement};

const SOCKET: &str = "/telemetry/edge.sock";
const BATCH: usize = 250;
const LARGEST: usize = 4096;
type Signer = Hmac<Sha256>;

// The channel keeps the order in which nginx sent the records.
enum Message {
    Probe(Probe),
    Request(Box<Request>),
    Verification,
    // Counted, then dropped. Only some of these stand for a finished request.
    Unusable { oversized: bool, request: bool },
}

#[derive(Deserialize)]
struct Probe {
    ready: u16,
    // nginx's own count of finished requests, and which nginx process counted them.
    #[serde(default)]
    requests: Box<str>,
    #[serde(default)]
    epoch: Box<str>,
}

// Updated outside the main loop. These start at the totals from before a restart.
#[derive(Default)]
struct Totals {
    evidence_pending: AtomicU64,
    evidence_dropped: AtomicU64,
    gateway_errors: AtomicU64,
    duplicates: AtomicU64,
}

// Verification requests leave no event, only their ID. Without it their CRS evidence would
// wait for a record that never comes.
#[derive(Deserialize)]
struct Verification {
    site: Box<str>,
    id: Box<str>,
}

#[derive(Deserialize)]
struct Request {
    site: Box<str>,
    id: Box<str>,
    ip: IpAddr,
    method: Box<str>,
    route: Box<str>,
    #[serde(default)]
    endpoint: Box<str>,
    reason: Box<str>,
    #[serde(default)]
    rule: Option<Box<str>>,
    #[serde(default)]
    crawler: Option<Box<str>>,
    #[serde(default)]
    risk: Option<Box<str>>,
    #[serde(default = "unmetered")]
    sent: i64,
    status: i16,
    origin: Box<str>,
    #[serde(default)]
    origin_s: Box<str>,
    #[serde(default)]
    check_s: Box<str>,
    #[serde(default)]
    check_status: Box<str>,
    #[serde(default)]
    agent_us: Box<str>,
    duration: f64,
    time: f64,
    #[serde(default)]
    revision: Box<str>,
    #[serde(default)]
    generation: Box<str>,
    #[serde(default)]
    engine: Box<str>,
    #[serde(skip)]
    evidence: Option<Box<serde_json::Value>>,
}

fn unmetered() -> i64 {
    -1
}

fn risk_record(raw: &str) -> Option<serde_json::Value> {
    let mut fields = raw.split('.');
    let score = fields.next()?.parse::<u8>().ok()?;
    let flags = fields.next()?.parse::<u8>().ok()?;
    let cleared = fields.next()?.parse::<u8>().ok()?;
    let client = match fields.next()? {
        "0" => "none",
        "15" => "no_agent",
        "25" => "bot",
        "35" => "network",
        "60" => "malicious",
        _ => return None,
    };
    let threshold = fields.next()?.parse::<u8>().ok()?;
    if !(1..=100).contains(&threshold)
        || score > 100
        || flags > 63
        || cleared > 1
        || fields.next().is_some()
    {
        return None;
    }
    let signals: Vec<_> = [
        client,
        "high_usage",
        "half_usage",
        "recent_limit",
        "recent_crs",
        "under_attack",
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(i, s)| (flags & (1 << i) != 0).then_some(s))
    .collect();
    Some(
        serde_json::json!({"score":score,"threshold":threshold,"signals":signals,"cleared":cleared==1}),
    )
}

// What decided the request. Empty fields, as sent by earlier gateways, stay unknown.
fn revision(raw: &str) -> Option<i64> {
    raw.parse().ok().filter(|n| *n > 0)
}

/// The first 16 characters identify a configuration and match the start of the full digest.
fn generation(raw: &str) -> Option<String> {
    let hex = raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    hex.then(|| raw[..16].to_owned())
}

fn engine(raw: &str) -> Option<String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b',' | b'?');
    ((1..=80).contains(&raw.len()) && raw != "unknown" && raw.bytes().all(plain))
        .then(|| raw.to_owned())
}

fn known(s: &str) -> bool {
    matches!(
        s,
        "bots"
            | "vpn"
            | "proxy"
            | "tor"
            | "malicious"
            | "ban"
            | "monitor"
            | "custom"
            | "canary"
            | "exception"
            | "challenge"
            | "verification"
    )
}

fn classify(status: i16, reason: &str, origin: &str) -> (&'static str, String) {
    let (action, reason) = if !matches!(origin, "" | "-") {
        if status >= 500 {
            // Do not blame an application that answered normally on its last attempt.
            let answered = origin
                .rsplit([',', ':', ' '])
                .next()
                .and_then(|s| s.parse().ok());
            let healthy = answered.is_some_and(|code: i16| code < 500);
            ("error", if healthy { "gateway" } else { "upstream" })
        } else if let Some(observed) = reason.strip_prefix("observe-").filter(|r| known(r)) {
            ("observed", observed)
        } else {
            ("allowed", "allow")
        }
    } else {
        match status {
            503 => ("error", "unavailable"),
            500.. => ("error", "gateway"),
            429 => ("limited", if reason == "quota" { "quota" } else { "burst" }),
            403 => ("blocked", if known(reason) { reason } else { "inspection" }),
            413 => ("blocked", "size"),
            _ => ("rejected", "gateway"),
        }
    };
    (action, reason.into())
}

// The application had already answered, so nginx reports whatever status it had left, often
// 503. Record what CRS decided. The separate reason keeps these out of client strikes.
fn response_block(evidence: Option<&serde_json::Value>) -> bool {
    evidence.is_some_and(|e| e["response"] == true && e["observed"] != true)
}

// CRS would have blocked a request that reached the application. Another control or a
// failing application had the last word on every other one.
fn observed(evidence: Option<&serde_json::Value>, action: &str) -> Option<&'static str> {
    let evidence = evidence.filter(|e| e["observed"] == true)?;
    let passed = matches!(action, "allowed" | "observed");
    passed.then_some(if evidence["response"] == true {
        "response"
    } else {
        "inspection"
    })
}

fn client_ref(key: &Signer, site: &str, ip: IpAddr) -> String {
    let mut mac = key.clone();
    mac.update(site.as_bytes());
    mac.update(b":");
    // Python's ipaddress prints IPv4-mapped addresses in hexadecimal.
    let address = match ip {
        IpAddr::V6(v) if v.to_ipv4_mapped().is_some() => {
            format!("::ffff:{:x}:{:x}", v.segments()[6], v.segments()[7])
        }
        // Strikes count per client, so addresses in one IPv6 /64 share a reference.
        _ => mirsox_agent::client_subject(ip).to_string(),
    };
    mac.update(address.as_bytes());
    format!("{:x}", mac.finalize().into_bytes())[..20].into()
}

#[derive(Default)]
struct Receiver {
    probe: Option<SystemTime>,
    ready: Option<bool>,
    invalid: i64,
    gateway: mirsox_agent::resources::Gateway,
    collection: Collection,
}

impl Receiver {
    fn probed(&mut self, probe: &Probe) -> Option<mirsox_agent::resources::Gap> {
        let now = SystemTime::now();
        self.probe = Some(now);
        self.ready = Some(probe.ready == 204);
        let now = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.collection.probe = Some(now);
        self.collection.ready = self.ready;
        if probe.epoch.is_empty() {
            // Someone else asked for readiness. nginx counted that request as well.
            self.collection.coverage.record();
            return None;
        }
        let (epoch, requests) = (probe.epoch.parse().ok()?, probe.requests.parse().ok()?);
        self.collection.coverage.probe(epoch, requests, now)
    }

    fn unusable(&mut self, oversized: bool) {
        self.invalid += 1;
        if oversized {
            self.collection.discarded.oversized += 1;
        } else {
            self.collection.discarded.malformed += 1;
        }
    }

    fn collection(&self, totals: &Totals) -> Collection {
        let mut c = self.collection.clone();
        c.evidence_pending = totals.evidence_pending.load(Relaxed);
        c.evidence_dropped = totals.evidence_dropped.load(Relaxed);
        c.gateway_errors = totals.gateway_errors.load(Relaxed);
        c.discarded.duplicate = totals.duplicates.load(Relaxed);
        c
    }

    fn timing(&mut self, duration: f64, origin: &str, check: &str, status: &str, agent: &str) {
        // Ignore missing or multi-upstream timings rather than treating them as zero.
        fn seconds(raw: &str) -> Option<Duration> {
            Duration::try_from_secs_f64(raw.parse().ok()?).ok()
        }
        let Ok(total) = Duration::try_from_secs_f64(duration) else {
            return;
        };
        let g = &mut self.gateway;
        g.request.add(total);
        match status {
            "504" => g.timeouts += 1,
            "502" => g.connection_errors += 1,
            _ => {}
        }
        let origin = seconds(origin);
        if let Some(t) = origin {
            g.origin.add(t);
        }
        if let Some(t) = seconds(check) {
            g.authorization.add(t);
            if let Ok(us) = agent.parse::<u64>() {
                g.outside_agent
                    .add(t.saturating_sub(Duration::from_micros(us)));
            }
            if let Some(upstream) = origin {
                g.remaining
                    .add(total.saturating_sub(t).saturating_sub(upstream));
            }
        }
    }
}

// Parallel arrays map directly to Postgres binary parameters. One round trip
// covers the entire batch and its per-client last-seen updates.
#[derive(Default, serde::Serialize, Deserialize)]
struct Batch {
    sites: Vec<String>,
    ids: Vec<String>,
    times: Vec<f64>,
    clients: Vec<String>,
    methods: Vec<String>,
    routes: Vec<String>,
    #[serde(default)]
    endpoints: Vec<Option<i16>>,
    sent: Vec<Option<i64>>,
    statuses: Vec<i16>,
    actions: Vec<String>,
    reasons: Vec<String>,
    rules: Vec<Option<String>>,
    crawlers: Vec<Option<String>>,
    risks: Vec<Option<serde_json::Value>>,
    durations: Vec<i64>,
    countries: Vec<Option<String>>,
    // Absent in batches buffered by earlier versions.
    #[serde(default)]
    revisions: Vec<Option<i64>>,
    #[serde(default)]
    generations: Vec<Option<String>>,
    #[serde(default)]
    engines: Vec<Option<String>>,
    // Raw addresses are used only on the live, in-memory path.
    #[serde(skip)]
    peers: Vec<IpAddr>,
    evidence: Vec<Option<serde_json::Value>>,
}

impl Batch {
    fn split(mut self) -> (Self, Self) {
        let mid = self.ids.len() / 2;
        let tail = Self {
            sites: self.sites.split_off(mid),
            ids: self.ids.split_off(mid),
            times: self.times.split_off(mid),
            clients: self.clients.split_off(mid),
            methods: self.methods.split_off(mid),
            routes: self.routes.split_off(mid),
            endpoints: self.endpoints.split_off(mid),
            sent: self.sent.split_off(mid),
            statuses: self.statuses.split_off(mid),
            actions: self.actions.split_off(mid),
            reasons: self.reasons.split_off(mid),
            rules: self.rules.split_off(mid),
            crawlers: self.crawlers.split_off(mid),
            risks: self.risks.split_off(mid),
            durations: self.durations.split_off(mid),
            countries: self.countries.split_off(mid),
            revisions: self.revisions.split_off(mid),
            generations: self.generations.split_off(mid),
            engines: self.engines.split_off(mid),
            evidence: self.evidence.split_off(mid),
            // Addresses can be absent from a replayed batch.
            peers: self.peers.split_off(mid.min(self.peers.len())),
        };
        (self, tail)
    }

    fn complete(&mut self, n: usize) {
        if self.endpoints.is_empty() {
            self.endpoints.resize(n, None);
        }
        if self.revisions.is_empty() && self.generations.is_empty() && self.engines.is_empty() {
            self.revisions.resize(n, None);
            self.generations.resize(n, None);
            self.engines.resize(n, None);
        }
    }

    fn valid_lengths(&self, n: usize) -> bool {
        [
            self.sites.len(),
            self.ids.len(),
            self.times.len(),
            self.clients.len(),
            self.methods.len(),
            self.routes.len(),
            self.endpoints.len(),
            self.sent.len(),
            self.statuses.len(),
            self.actions.len(),
            self.reasons.len(),
            self.rules.len(),
            self.crawlers.len(),
            self.risks.len(),
            self.durations.len(),
            self.countries.len(),
            self.revisions.len(),
            self.generations.len(),
            self.engines.len(),
            self.evidence.len(),
        ]
        .iter()
        .all(|&len| len == n)
    }

    fn add(
        &mut self,
        packet: Request,
        sites: &HashMap<String, Site>,
        key: &Signer,
        health: &mut Receiver,
        geo: &mirsox_agent::geo::Geo,
    ) {
        let Request {
            site,
            id,
            ip,
            method,
            route,
            endpoint,
            reason,
            rule,
            crawler,
            risk,
            sent,
            status,
            origin,
            origin_s,
            check_s,
            check_status,
            agent_us,
            duration,
            time,
            revision: policy_revision,
            generation: configuration,
            engine: versions,
            evidence,
        } = packet;
        let Some(site) = sites.get(site.as_ref()) else {
            health.collection.discarded.unknown_site += 1;
            return;
        };
        if id.len() != 32
            || !id.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            || !(0.0..253402300799.0).contains(&time)
            || duration < 0.0
            || !(100..600).contains(&status)
        {
            health.unusable(false);
            return;
        }
        health.timing(duration, &origin_s, &check_s, &check_status, &agent_us);
        let ((action, why), status) = if response_block(evidence.as_deref()) {
            (("blocked", "response".into()), 403)
        } else {
            let (action, why) = classify(status, &reason, &origin);
            match observed(evidence.as_deref(), action) {
                Some(why) => (("observed", why.into()), status),
                None => ((action, why), status),
            }
        };
        // A block without evidence of one. An observed route does not block.
        let evidence = evidence.filter(|e| action == "observed" || e["observed"] != true);
        if why == "inspection" && evidence.is_none() {
            health.collection.evidence_missing += 1;
        }
        self.evidence
            .push(if matches!(why.as_str(), "inspection" | "response") {
                evidence.map(|e| *e)
            } else {
                None
            });
        self.sites.push(site.id.clone());
        self.ids.push(id.into());
        self.times.push(time);
        self.clients.push(client_ref(key, &site.id, ip));
        self.methods.push(
            if matches!(
                method.as_ref(),
                "GET" | "POST" | "HEAD" | "OPTIONS" | "PATCH" | "PUT" | "DELETE"
            ) {
                method.into()
            } else {
                "OTHER".into()
            },
        );
        self.endpoints.push(
            endpoint
                .parse::<i16>()
                .ok()
                .filter(|code| (0..mirsox_agent::endpoints::CODE_LIMIT).contains(code)),
        );
        self.routes
            .push(if site.routes.iter().any(|r| r.id == route.as_ref()) {
                route.into()
            } else {
                "-".into()
            });
        self.sent.push((sent >= 0).then_some(sent));
        self.statuses.push(status);
        self.actions.push(action.into());
        self.reasons.push(why);
        self.rules.push(
            rule.filter(|v| {
                !v.is_empty()
                    && v.len() <= 32
                    && v.starts_with(|c: char| c.is_ascii_lowercase())
                    && v.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .map(String::from),
        );
        self.crawlers.push(
            crawler
                .filter(|v| mirsox_agent::rules::is_crawler(v))
                .map(String::from),
        );
        self.risks.push(risk.as_deref().and_then(risk_record));
        self.durations
            .push((duration * 1000.).round_ties_even() as i64);
        let country = if matches!(action, "blocked" | "limited") {
            geo.country(ip.to_canonical())
                .filter(|v| v.len() == 2 && v.bytes().all(|c| c.is_ascii_uppercase()))
                .map(str::to_owned)
        } else {
            None
        };
        self.countries.push(country);
        self.revisions.push(revision(&policy_revision));
        self.generations.push(generation(&configuration));
        self.engines.push(engine(&versions));
        self.peers.push(ip);
    }

    // Returns how many events were new.
    async fn write(&self, db: &Client, insert: &Statement) -> Result<i64, tokio_postgres::Error> {
        let row = db
            .query_one(
                insert,
                &[
                    &self.sites,
                    &self.ids,
                    &self.times,
                    &self.clients,
                    &self.methods,
                    &self.routes,
                    &self.statuses,
                    &self.actions,
                    &self.reasons,
                    &self.durations,
                    &self.peers,
                    &self.evidence,
                    &self.rules,
                    &self.crawlers,
                    &self.risks,
                    &self.sent,
                    &self.countries,
                    &self.revisions,
                    &self.generations,
                    &self.engines,
                    &self.endpoints,
                ],
            )
            .await?;
        Ok(row.get(0))
    }
}

struct Reader {
    receipts: bool,
    pending: crs::Pending,
    severe: severe::Severe,
    totals: Arc<Totals>,
}

impl Reader {
    fn new(totals: Arc<Totals>) -> Self {
        Self {
            totals,
            receipts: std::env::var("MIRSOX_DEMO_RECEIPTS").as_deref() == Ok("1"),
            pending: crs::Pending::new(),
            severe: severe::Severe::default(),
        }
    }

    // CRS evidence and serious errors stay here. Everything else is for the main loop.
    fn read(&mut self, data: &[u8]) -> Option<Message> {
        // Visitors can put any byte in a request. That must not hide CRS evidence.
        let line = String::from_utf8_lossy(data);
        let (prefix, message) = line.split_once(": ").unwrap_or(("", ""));
        let tag = prefix.rsplit(' ').next().unwrap_or_default();
        let unusable = Message::Unusable {
            oversized: data.len() > LARGEST,
            request: matches!(tag, "edge" | "verify"),
        };
        if tag != "crs" && data.len() > LARGEST {
            return Some(unusable);
        }
        let decoded = match tag {
            "crs" => {
                self.diagnostic(message);
                return None;
            }
            "verify" => serde_json::from_str(message).ok().map(|v: Verification| {
                self.pending.take(&v.site, &v.id);
                Message::Verification
            }),
            "edge" => serde_json::from_str(message).ok().map(|mut req: Request| {
                req.evidence = self.pending.take(&req.site, &req.id).map(Box::new);
                if self.receipts {
                    receipt(&req);
                }
                Message::Request(Box::new(req))
            }),
            "probe" => {
                // Checks arrive every few seconds. Forget evidence whose record was lost.
                self.pending.expire(std::time::Instant::now());
                serde_json::from_str(message).ok().map(Message::Probe)
            }
            _ => None,
        };
        self.share();
        Some(decoded.unwrap_or(unusable))
    }

    fn diagnostic(&mut self, message: &str) {
        if self.receipts
            && let Some(marker) = crs::demo_marker(message)
        {
            println!("MIRSOX_RECEIPT {marker}");
        }
        if self.severe.record(message) {
            self.totals.gateway_errors.fetch_add(1, Relaxed);
        } else {
            self.pending.record(message);
        }
        self.share();
    }

    fn share(&mut self) {
        let t = &self.totals;
        t.evidence_pending.store(self.pending.len(), Relaxed);
        t.evidence_dropped
            .fetch_add(std::mem::take(&mut self.pending.dropped), Relaxed);
    }
}

fn receipt(req: &Request) {
    if req.id.len() == 32 && req.id.bytes().all(|b| b.is_ascii_hexdigit()) {
        println!(
            "MIRSOX_RECEIPT {}",
            serde_json::json!({
                "source":"edge","id":req.id,"host":req.site,"route":req.route,
                "status":req.status,"check":req.check_status,"upstream":req.origin,
                "rules":req.evidence.as_deref().map_or_else(Vec::new, crs::rule_ids)
            })
        );
    }
}

fn listen(socket: UnixDatagram, tx: mpsc::Sender<Message>, totals: Arc<Totals>) -> io::Result<()> {
    let mut reader = Reader::new(totals);
    let mut buf = [0; LARGEST + 1];
    loop {
        let size = socket.recv(&mut buf)?;
        if let Some(message) = reader.read(&buf[..size])
            && tx.blocking_send(message).is_err()
        {
            return Ok(());
        }
    }
}

// Heartbeats and retention may wait on locks. Keep them off the ingest connection.
#[derive(Clone)]
struct Beat {
    probe: Option<SystemTime>,
    ready: Option<bool>,
    invalid: i64,
    sample: serde_json::Value,
}

async fn maintain(
    ids: &[String],
    rx: &mut tokio::sync::watch::Receiver<Option<Beat>>,
) -> Result<(), mirsox_agent::ServiceError> {
    let mut config = database("waf_collector")?;
    config.options("-c statement_timeout=30000");
    let (db, connection) = config.connect(NoTls).await?;
    tokio::spawn(connection);
    let beat=db.prepare("INSERT INTO receiver(id,beat,probe,ready,invalid,resources) VALUES(1,now(),$1,$2,$3,$4)
        ON CONFLICT(id) DO UPDATE SET beat=now(),probe=excluded.probe,ready=excluded.ready,invalid=excluded.invalid,resources=excluded.resources").await?;
    let detect = db.prepare(include_str!("detect.sql")).await?;
    let mut alerts = Instant::now();
    while rx.changed().await.is_ok() {
        let Some(b) = rx.borrow_and_update().clone() else {
            continue;
        };
        db.execute(&beat, &[&b.probe, &b.ready, &b.invalid, &b.sample])
            .await?;
        let now = Instant::now();
        if now >= alerts {
            db.execute(&detect, &[&ids]).await?;
            alerts = now + Duration::from_secs(5);
        }
    }
    Ok(())
}

// A large cleanup can take minutes. Give it its own connection and limit, so it can
// finish without delaying heartbeats and alerts.
async fn retain(ids: &[String]) -> Result<(), mirsox_agent::ServiceError> {
    let mut config = database("waf_collector")?;
    config.options("-c statement_timeout=900000");
    let (db, connection) = config.connect(NoTls).await?;
    tokio::spawn(connection);
    let prune = db.prepare(include_str!("prune.sql")).await?;
    loop {
        db.execute(&prune, &[&ids]).await?;
        time::sleep(Duration::from_secs(60)).await;
    }
}

struct Writer {
    connection: Option<(Client, Statement)>,
    retry: Instant,
    limit: Duration,
    totals: Arc<Totals>,
}

// Data and constraint errors fail the same way on every attempt.
fn permanent(error: &mirsox_agent::ServiceError) -> bool {
    error
        .downcast_ref::<tokio_postgres::Error>()
        .and_then(|e| e.code())
        .is_some_and(|c| c.code().starts_with("22") || c.code().starts_with("23"))
}

impl Writer {
    fn new(limit: Duration, totals: Arc<Totals>) -> Self {
        Self {
            connection: None,
            retry: Instant::now(),
            limit,
            totals,
        }
    }

    async fn insert(&mut self, batch: &Batch) -> Result<(), mirsox_agent::ServiceError> {
        if self.connection.is_none() {
            let mut config = database("waf_collector")?;
            config.options(format!(
                "-c statement_timeout={}",
                self.limit.as_millis().max(2000)
            ));
            let (db, driver) = config.connect(NoTls).await?;
            tokio::spawn(driver);
            let stmt = db.prepare(include_str!("insert.sql")).await?;
            self.connection = Some((db, stmt));
        }
        let (db, stmt) = self.connection.as_ref().unwrap();
        let new = batch.write(db, stmt).await? as u64;
        let duplicates = (batch.ids.len() as u64).saturating_sub(new);
        self.totals.duplicates.fetch_add(duplicates, Relaxed);
        Ok(())
    }

    async fn send(&mut self, batch: &Batch) -> bool {
        if Instant::now() < self.retry {
            return false;
        }
        // A timed-out transaction might still commit. The request ID is unique.
        if matches!(
            time::timeout(self.limit, self.insert(batch)).await,
            Ok(Ok(()))
        ) {
            return true;
        }
        self.connection = None;
        self.retry = Instant::now() + Duration::from_secs(2);
        eprintln!("Traffic database unavailable, buffering redacted events");
        false
    }

    // Store everything the database accepts and return how many events it refuses.
    async fn store(&mut self, batch: Batch) -> Result<u64, mirsox_agent::ServiceError> {
        let mut refused = 0;
        let mut work = vec![batch];
        while let Some(batch) = work.pop() {
            let result = time::timeout(self.limit, self.insert(&batch))
                .await
                .unwrap_or_else(|_| Err("Timed out".into()));
            match result {
                Ok(()) => {}
                Err(e) if permanent(&e) && batch.ids.len() > 1 => {
                    let (head, tail) = batch.split();
                    work.extend([tail, head]);
                }
                Err(e) if permanent(&e) => {
                    eprintln!("Discarding an event the database refuses");
                    refused += 1;
                }
                Err(e) => {
                    self.connection = None;
                    return Err(e);
                }
            }
        }
        Ok(refused)
    }
}

// Replay on a separate connection with a longer limit. A slow database then delays
// stored events without holding up new ones. Only this task removes batches.
async fn replay(spool: Arc<Mutex<spool::Spool>>, totals: Arc<Totals>) {
    let mut writer = Writer::new(Duration::from_secs(10), totals);
    loop {
        let next = {
            let mut spool = spool.lock().unwrap();
            spool.expire().and_then(|()| spool.front())
        };
        let result = match next {
            Ok(None) => {
                time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Ok(Some(batch)) => match writer.store(batch).await {
                Ok(refused) => spool.lock().unwrap().remove(refused).map_err(Into::into),
                Err(e) => Err(e),
            },
            Err(e) => Err(e.into()),
        };
        if let Err(error) = result {
            eprintln!("Event replay delayed ({error})");
            time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), mirsox_agent::ServiceError> {
    let geo = mirsox_agent::geo::Geo::watch(true)?;
    let sites: HashMap<_, _> = deployment()?
        .sites
        .into_iter()
        .map(|s| (s.host.clone(), s))
        .collect();
    let ids: Vec<_> = sites.values().map(|s| s.id.clone()).collect();
    let key = Signer::new_from_slice(&fs::read("/run/secrets/client_key")?)?;
    let spool = Arc::new(Mutex::new(spool::Spool::open(std::path::Path::new(
        "/buffer",
    ))?));
    let mut health = Receiver {
        collection: Collection {
            // The spool keeps these, because replay adds to them as well.
            gaps: Vec::new(),
            ..spool.lock().unwrap().collection.clone()
        },
        ..Default::default()
    };
    let totals = Arc::new(Totals {
        evidence_pending: AtomicU64::default(),
        evidence_dropped: health.collection.evidence_dropped.into(),
        gateway_errors: health.collection.gateway_errors.into(),
        duplicates: health.collection.discarded.duplicate.into(),
    });
    let mut writer = Writer::new(Duration::from_millis(500), totals.clone());
    tokio::spawn(replay(spool.clone(), totals.clone()));
    let (beats, mut updates) = tokio::sync::watch::channel(None);
    let sites_to_prune = ids.clone();
    tokio::spawn(async move {
        while retain(&sites_to_prune).await.is_err() {
            eprintln!("Retention cleanup delayed");
            time::sleep(Duration::from_secs(10)).await;
        }
    });
    tokio::spawn(async move {
        while maintain(&ids, &mut updates).await.is_err() {
            eprintln!("Collector heartbeat and traffic alerts delayed");
            time::sleep(Duration::from_secs(2)).await;
        }
    });
    if fs::exists(SOCKET)? {
        fs::remove_file(SOCKET)?;
    }
    let sock = UnixDatagram::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o622))?;
    let (tx, mut rx) = mpsc::channel(2048);
    // Drain the small kernel datagram queue independently of SQL encoding,
    // client anonymization and batch maintenance on the Tokio thread.
    let counters = totals.clone();
    let reader = std::thread::Builder::new()
        .name("edge-reader".into())
        .spawn(move || listen(sock, tx, counters))?;

    let mut meter = mirsox_agent::resources::Meter::default();
    let mut heartbeat = Instant::now();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut stop: Option<Instant> = None;
    loop {
        let mut batch = Batch::default();
        let mut deadline = heartbeat;
        let mut drained = false;
        while batch.ids.len() < BATCH {
            let message = if let Some(until) = stop {
                // Keep what has arrived. nginx counts the rest, so it shows as missing.
                rx.try_recv().ok().filter(|_| Instant::now() < until)
            } else {
                tokio::select! {
                    _ = terminate.recv() => {
                        stop = Some(Instant::now() + Duration::from_secs(1));
                        continue;
                    }
                    next = time::timeout_at(deadline, rx.recv()) => match next {
                        Ok(None) => return Ok(reader.join().map_err(|_| "Telemetry reader stopped")??),
                        Ok(message) => message,
                        Err(_) => None,
                    }
                }
            };
            let Some(message) = message else {
                drained = true;
                break;
            };
            match message {
                Message::Probe(probe) => {
                    if let Some(gap) = health.probed(&probe) {
                        spool.lock().unwrap().gap(gap);
                    }
                }
                Message::Verification => health.collection.coverage.record(),
                Message::Unusable { oversized, request } => {
                    health.unusable(oversized);
                    if request {
                        health.collection.coverage.record();
                    }
                }
                Message::Request(request) => {
                    health.collection.coverage.record();
                    batch.add(*request, &sites, &key, &mut health, &geo.borrow());
                    if batch.ids.len() == 1 {
                        deadline = deadline.min(Instant::now() + Duration::from_millis(400));
                    }
                }
            }
            if stop.is_none() && Instant::now() >= deadline {
                break;
            }
        }
        if !batch.ids.is_empty() {
            // Keep the order: join the queue while older events are waiting.
            let waiting = spool.lock().unwrap().pending();
            if waiting || !writer.send(&batch).await {
                spool.lock().unwrap().push(&batch);
            }
        }
        let stopping = stop.is_some() && drained;
        let now = Instant::now();
        if now >= heartbeat || stopping {
            let mut sample = meter.sample();
            sample.gateway = Some(health.gateway.clone());
            {
                let mut spool = spool.lock().unwrap();
                let gaps = std::mem::take(&mut spool.collection.gaps);
                spool.collection = Collection {
                    gaps,
                    sample: Some(sample.clone()),
                    ..health.collection(&totals)
                };
                spool.publish();
            }
            if stopping {
                return Ok(());
            }
            beats.send_replace(Some(Beat {
                probe: health.probe,
                ready: health.ready,
                invalid: health.invalid,
                sample: serde_json::json!(sample),
            }));
            heartbeat = now + Duration::from_secs(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn risk_fields_are_bounded_and_decoded() {
        assert_eq!(
            risk_record("100.59.1.35.60").unwrap(),
            serde_json::json!({
                "score":100,"threshold":60,"cleared":true,
                "signals":["network","high_usage","recent_limit","recent_crs","under_attack"]
            })
        );
        for raw in [
            "-",
            "101.0.0.0.60",
            "0.64.0.0.60",
            "0.0.0.0.0",
            "1.0.0.0.20.extra",
        ] {
            assert!(risk_record(raw).is_none());
        }
    }

    #[test]
    fn decisions_name_their_configuration() {
        assert_eq!(revision("12"), Some(12));
        assert_eq!(generation(&"ab".repeat(32)).unwrap(), "ab".repeat(8));
        let versions = "nginx 1.30.9, ModSecurity 3.0.19, CRS 4.25.3";
        assert_eq!(engine(versions).unwrap(), versions);
        // Anything unexpected stays unknown.
        for raw in ["", "-", "0", "-1", "1x"] {
            assert_eq!(revision(raw), None);
        }
        for raw in ["", "ab", &"AB".repeat(32), &"g".repeat(64)] {
            assert_eq!(generation(raw), None);
        }
        for raw in ["", "unknown", "<b>", &"a".repeat(81)] {
            assert_eq!(engine(raw), None);
        }
    }

    #[test]
    fn local_and_forwarded_denials_are_distinct() {
        assert_eq!(classify(403, "bots", "-"), ("blocked", "bots".into()));
        assert_eq!(classify(403, "allow", "403"), ("allowed", "allow".into()));
        assert_eq!(
            classify(200, "observe-malicious", "200"),
            ("observed", "malicious".into())
        );
        assert_eq!(classify(429, "quota", "-"), ("limited", "quota".into()));
        assert_eq!(classify(502, "allow", "502"), ("error", "upstream".into()));
        assert_eq!(
            classify(503, "allow", "502, 200"),
            ("error", "gateway".into())
        );
        assert_eq!(
            classify(502, "allow", "200, 502"),
            ("error", "upstream".into())
        );
    }

    #[test]
    fn stopped_responses_are_crs_blocks() {
        let health = std::cell::RefCell::new(Receiver::default());
        let event = |evidence: Option<serde_json::Value>, status, origin: &str| {
            let mut batch = Batch::default();
            let packet = serde_json::json!({
                "site":"shop.test","id":"0".repeat(32),"ip":"192.0.2.1","method":"GET",
                "route":"pages","reason":"allow","status":status,"origin":origin,
                "duration":0.01,"time":1.0
            });
            let mut packet: Request = serde_json::from_value(packet).unwrap();
            packet.evidence = evidence.map(Box::new);
            let site = Site {
                id: "shop".into(),
                host: "shop.test".into(),
                routes: vec![],
                client_ip: None,
                crs_bans: None,
                geo: Default::default(),
                paths: Default::default(),
                body_limit: None,
                client_limits: None,
            };
            batch.add(
                packet,
                &HashMap::from([(site.host.clone(), site)]),
                &Signer::new_from_slice(b"fixture").unwrap(),
                &mut health.borrow_mut(),
                &Default::default(),
            );
            (
                batch.actions.remove(0),
                batch.reasons.remove(0),
                batch.statuses.remove(0),
                batch.evidence.remove(0),
            )
        };
        let crs = serde_json::json!({"blocking_rule":959100,"score":4,"rules":[],"response":true});
        // nginx reports 503 or 200, depending on the protocol and on what it had sent.
        for status in [503, 200] {
            assert_eq!(
                event(Some(crs.clone()), status, "200"),
                ("blocked".into(), "response".into(), 403, Some(crs.clone()))
            );
        }
        let (action, _, status, evidence) = event(None, 200, "200");
        assert_eq!((action.as_str(), status, evidence), ("allowed", 200, None));
        assert_eq!(health.borrow().collection.evidence_missing, 0);
        // CRS refused this request, and the rule behind it never arrived.
        assert_eq!(event(None, 403, "").1, "inspection");
        assert_eq!(health.borrow().collection.evidence_missing, 1);
    }

    #[test]
    fn any_byte_in_a_request_keeps_its_evidence() {
        let id = "0123456789abcdef0123456789abcdef";
        let mut reader = Reader::new(Arc::default());
        let mut blocked = |referrer: &[u8], record: &str| {
            for block in [false, true] {
                let mut line = b"<190>Jan  1 00:00:00 crs: ".to_vec();
                line.extend(crs::tests::sample(block).as_bytes());
                line.extend(b", referrer: \"");
                line.extend(referrer);
                line.push(b'"');
                assert!(reader.read(&line).is_none());
            }
            assert_eq!(reader.pending.len(), 1);
            reader.read(format!("<190>Jan  1 00:00:00 {record}").as_bytes())
        };
        let edge = format!(
            r#"edge: {{"site":"shop.test","id":"{id}","ip":"192.0.2.1","method":"GET","route":"pages","reason":"","status":403,"origin":"","duration":0.0,"time":1.0}}"#
        );
        let Some(Message::Request(event)) = blocked(b"x\xff", &edge) else {
            panic!("event expected");
        };
        assert_eq!(event.evidence.unwrap()["score"], 10);
        // A finished verification request frees its place at once.
        let verify = format!(r#"verify: {{"site":"shop.test","id":"{id}"}}"#);
        assert!(matches!(blocked(b"", &verify), Some(Message::Verification)));
        assert_eq!(reader.pending.len(), 0);
    }

    #[test]
    fn evidence_without_a_record_expires() {
        let mut reader = Reader::new(Arc::default());
        reader.pending.record(&crs::tests::sample(true)).unwrap();
        reader.pending.age(Duration::from_secs(600));
        reader.read(br#"<190>Jan  1 00:00:00 probe: {"ready":204}"#);
        assert_eq!(reader.totals.evidence_pending.load(Relaxed), 0);
    }

    #[test]
    fn unusable_records_are_counted_by_cause() {
        let mut reader = Reader::new(Arc::default());
        let mut read = |data: &[u8]| match reader.read(data) {
            Some(Message::Unusable { oversized, request }) => (oversized, request),
            _ => panic!("unusable record expected"),
        };
        let mut long = b"<190>Jan  1 00:00:00 edge: ".to_vec();
        long.resize(LARGEST + 1, b'A');
        assert_eq!(read(&long), (true, true));
        assert_eq!(read(b"<190>Jan  1 00:00:00 edge: {"), (false, true));
        assert_eq!(read(b"<190>Jan  1 00:00:00 verify: {}"), (false, true));
        assert_eq!(read(b"<190>Jan  1 00:00:00 probe: {}"), (false, false));
        assert_eq!(read(b"\xff\xfe"), (false, false));
        assert_eq!(read(b""), (false, false));
    }

    #[test]
    fn probes_carry_the_request_count() {
        let probe = |raw| serde_json::from_str::<Probe>(raw).unwrap();
        let mut health = Receiver::default();
        // Earlier gateways, and people checking by hand, send only the status.
        assert!(health.probed(&probe(r#"{"ready":204}"#)).is_none());
        assert_eq!(health.collection.coverage.received, 1);
        health.probed(&probe(r#"{"ready":204,"requests":"-2","epoch":"77"}"#));
        assert_eq!(health.collection.coverage.received, 1);
        for _ in 0..2 {
            health.probed(&probe(r#"{"ready":503,"requests":"4","epoch":"77"}"#));
        }
        assert_eq!(health.ready, Some(false));
        assert_eq!(health.collection.coverage.requests, 4);
        assert_eq!(health.collection.coverage.missing, 3);
    }

    #[test]
    fn stable_client_identity() {
        let key = Signer::new_from_slice(b"fixture").unwrap();
        assert_eq!(
            client_ref(&key, "shop", "::ffff:192.0.2.1".parse().unwrap()),
            "cec92ad806ff91b5996d"
        );
        let reference = |ip: &str| client_ref(&key, "shop", ip.parse().unwrap());
        assert_eq!(reference("2001:db8::1"), reference("2001:db8::2"));
        assert_ne!(reference("2001:db8::1"), reference("2001:db8:0:1::1"));
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;

    #[test]
    fn timing_excludes_missing_stages_and_clamps_rounding() {
        let mut r = Receiver::default();
        r.timing(0.023, "0.008", "0.010", "204", "7000");
        r.timing(0.001, "-", "0.000", "403", "340");
        r.timing(0.501, "-", "0.500", "504", "-");
        r.timing(0.002, "-", "-", "502", "-");
        let g = r.gateway;
        assert_eq!(g.request.count, 4);
        assert_eq!(g.authorization.count, 3);
        assert_eq!(g.origin.count, 1);
        assert_eq!(g.remaining.count, 1);
        assert_eq!(g.remaining.micros, 5000);
        assert_eq!(g.outside_agent.count, 2);
        assert_eq!(g.outside_agent.micros, 3000);
        assert_eq!((g.timeouts, g.connection_errors), (1, 1));
    }
}
