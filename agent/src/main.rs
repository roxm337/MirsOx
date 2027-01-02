mod challenge;
mod exceptions;
#[cfg(test)]
mod feed_benchmark;
mod gate;
mod hits;
mod policy;
mod trial;

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use exceptions::Exceptions;
use policy::{Feeds, Match, Snapshot};
use redis::{Script, aio::ConnectionManager};
use std::{
    fs, io,
    net::IpAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UnixListener,
    sync::watch,
    time::{sleep, timeout},
};

const POLICY: &str = "/state/policy.json";
const FEEDS: &str = "/state/feeds.json";
const SOCKET: &str = "/run/waf/agent.sock";
static QUOTA: LazyLock<Script> = LazyLock::new(|| Script::new(include_str!("quota.lua")));

#[derive(Clone)]
struct App {
    gate: Arc<gate::Gate>,
    key: Arc<challenge::Key>,
    geo: watch::Receiver<Arc<mirsox_agent::geo::Geo>>,
    db: ConnectionManager,
    limits: ConnectionManager,
    policy: watch::Receiver<Arc<Snapshot>>,
    feeds: watch::Receiver<Arc<Feeds>>,
    exceptions: Arc<Exceptions>,
    hits: Arc<hits::Hits>,
}

type Stamp = (u64, i64, i64);

fn stamp(metadata: fs::Metadata) -> Stamp {
    (metadata.ino(), metadata.ctime(), metadata.ctime_nsec())
}

fn read<T>(path: &str, decode: impl FnOnce(fs::File) -> io::Result<T>) -> io::Result<(Stamp, T)> {
    let file = fs::File::open(path)?;
    let id = stamp(file.metadata()?);
    Ok((id, decode(file)?))
}

fn read_policy(file: fs::File) -> io::Result<Snapshot> {
    mirsox_agent::signed_policy::read(file)
}

fn read_feeds(file: fs::File, current: &Feeds) -> io::Result<Feeds> {
    Ok(current.refresh(&io::read_to_string(file)?)?)
}

// The only writer replaces the entire file by atomic rename. Keep the prior
// verified schema in memory if a new file is malformed or missing.
fn subscribe<T>(
    path: &'static str,
    initial: (Stamp, T),
    decode: fn(fs::File, &T) -> io::Result<T>,
) -> watch::Receiver<Arc<T>>
where
    T: Send + Sync + 'static,
{
    let (mut inode, value) = initial;
    let (tx, rx) = watch::channel(Arc::new(value));
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(500)).await;
            if fs::metadata(path).is_ok_and(|m| stamp(m) != inode) {
                let current = tx.borrow().clone();
                match tokio::task::spawn_blocking(move || read(path, |file| decode(file, &current)))
                    .await
                {
                    Ok(Ok((id, next))) => {
                        tx.send_replace(Arc::new(next));
                        inode = id;
                    }
                    _ => eprintln!("Rejected snapshot at {path}"),
                }
            }
        }
    });
    rx
}

fn deny(reason: &'static str) -> Response {
    (StatusCode::FORBIDDEN, [("x-decision", reason)]).into_response()
}

// Private subrequest metadata. The public gateway only returns the 503.
fn unavailable(cause: &'static str) -> Response {
    let mut response = deny("unavailable");
    response
        .headers_mut()
        .insert("x-waf-failure", axum::http::HeaderValue::from_static(cause));
    response
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn attributed(
    mut response: Response,
    rule: Option<&mirsox_agent::rules::Rule>,
    crawler: Option<&str>,
) -> Response {
    if let Some(source) = crawler
        && let Ok(value) = source.parse()
    {
        response.headers_mut().insert("x-crawler", value);
    }
    if let Some(rule) = rule
        && let Ok(value) = rule.id.parse()
    {
        response.headers_mut().insert("x-rule", value);
    }
    response
}

async fn decide(
    app: &App,
    snapshot: &Snapshot,
    headers: HeaderMap,
    calls: &mut gate::Calls,
    endpoint: &mut Option<i16>,
) -> Option<Response> {
    if header(&headers, "x-generation")? != snapshot.generation {
        return None;
    }
    let site = header(&headers, "x-site")?;
    let route = header(&headers, "x-route")?;
    let request_id = header(&headers, "x-request-id")?;
    if request_id.len() != 32 || !request_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let policy = snapshot.sites.get(site)?;
    let budget = policy.quotas.get(route)?;
    let ip = header(&headers, "x-client")?
        .parse::<IpAddr>()
        .ok()?
        .to_canonical();
    let ua = headers.get("user-agent").map_or(&[][..], |v| v.as_bytes());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    use mirsox_agent::rules::Action;
    let agent = String::from_utf8_lossy(ua);
    let feeds = app.feeds.borrow().clone();
    let paths: mirsox_agent::paths::Paths = match headers.get("x-waf-paths") {
        Some(raw) => serde_json::from_slice(raw.as_bytes()).ok()?,
        None => Default::default(),
    };
    let raw = headers.get("x-waf-path").map_or(&[][..], |h| h.as_bytes());
    let path: std::borrow::Cow<'_, [u8]> = percent_encoding::percent_decode(raw).into();
    let normalized = paths.normalize(&path);
    if let Some(binding) = snapshot.inventory.get(site).and_then(|r| r.get(route))
        && let Some(normal) = normalized.as_deref()
    {
        *endpoint = binding.endpoint_code(
            &paths,
            normal,
            header(&headers, "x-waf-content-type").unwrap_or_default(),
        );
    }
    let select = |rules| -> Result<_, bool> {
        let method = header(&headers, "x-waf-method").ok_or(false)?;
        if !raw.starts_with(b"/") || method.is_empty() {
            return Err(false);
        }
        let normal = normalized.as_deref().ok_or(true)?;
        // A stray byte must not hide a header from a block rule.
        let text = |name: &str| {
            headers
                .get(name)
                .map_or("".into(), |v| String::from_utf8_lossy(v.as_bytes()))
        };
        Ok(policy::Policy::select(
            rules,
            &policy::Request {
                geo: &app.geo.borrow(),
                route,
                method,
                paths: &paths,
                path: &path,
                normal,
                content_type: &text("x-waf-content-type"),
                accept: &text("x-waf-accept"),
                agent: &agent,
                ip,
                now,
            },
            &feeds,
        ))
    };
    let rule = if policy.rules.is_empty() && paths.is_default() {
        None
    } else {
        match select(&policy.rules[..]) {
            Ok(found) => found,
            Err(true) => return Some(deny("path")),
            Err(false) => return None,
        }
    };
    let source = rule.and_then(|r| r.bot_source.as_deref());
    if rule.is_some_and(|r| r.action == Action::Block) {
        return Some(attributed(deny("custom"), rule, source));
    }
    let skip = rule
        .filter(|r| r.action == Action::Except)
        .and_then(|r| r.except);
    let found = policy.classify(ip, &agent, &feeds, now, skip);
    app.hits.record(site, &found.listed);
    let verdict = found.result;
    let source = source.or(found.crawler);
    let reason = match verdict {
        Match::Deny(group) => return Some(attributed(deny(group.name()), rule, source)),
        Match::Allow(_) if skip.is_some() => "observe-exception",
        Match::Allow(_) if rule.is_some_and(|r| r.action == Action::Monitor) => "observe-monitor",
        Match::Allow(_) if rule.is_some() => "observe-custom",
        Match::Allow(reason) => reason,
    };
    let subject = mirsox_agent::client_subject(ip);
    use mirsox_agent::DefenseMode;
    let d = &policy.defense;
    let under_attack = now < d.attack_until;
    let active =
        (under_attack || d.mode != DefenseMode::Off) && d.routes.iter().any(|r| r == route);
    let attack = active && under_attack;
    let enforce = active && (attack || d.mode == DefenseMode::Challenge);
    let limit = if attack {
        budget.requests.div_ceil(2)
    } else {
        budget.requests
    };
    let binding = enforce.then(|| app.key.bind(site, policy.revision, ip, ua));
    let cleared = binding.as_ref().is_some_and(|b| {
        header(&headers, "x-waf-pass").is_some_and(|v| b.valid("clearance", v, now))
    });
    let mut guard = redis::cmd("MGET");
    guard
        .arg(format!("waf:v1:{site}:ban:{subject}"))
        .arg(format!("waf:v1:{site}:recent-crs:{subject}"));
    let mut quota = QUOTA.key(format!("waf:v1:{site}:quota:{route}:{subject}"));
    quota.arg(budget.seconds).arg(limit).arg(request_id);
    // Redis serializes KEYS before ARGV. Only scored routes use the risk inputs.
    let points = if active {
        let points = match verdict {
            Match::Allow("observe-malicious") => 60,
            Match::Allow("observe-vpn" | "observe-proxy" | "observe-tor") => 35,
            Match::Allow("observe-bots") => 25,
            _ if ua.is_empty() => 15,
            _ => 0,
        };
        let threshold = if enforce && !cleared {
            d.threshold
        } else {
            101
        };
        quota
            .key(format!("waf:v1:{site}:limited:{route}:{subject}"))
            .arg(points)
            .arg(threshold)
            .arg(u8::from(attack));
        points
    } else {
        -1
    };
    type Guard = (Option<redis::Value>, Option<redis::Value>);
    const BANNED: (i64, i32, i32) = (-1, -1, 0);
    let (mut db, mut limits) = (app.db.clone(), app.limits.clone());
    let start = Instant::now();
    let outcome: redis::RedisResult<(i64, i32, i32)> = async {
        if active {
            // The score needs the recent CRS signal before the quota script can run.
            let (ban, recent): Guard = calls.cache.time(guard.query_async(&mut db)).await?;
            if ban.is_some() {
                return Ok(BANNED);
            }
            quota.arg(u8::from(recent.is_some()));
            return calls.limits.time(quota.invoke_async(&mut limits)).await;
        }
        // Ask both stores at once, so the ban check adds no waiting time.
        let ((ban, _), usage): (Guard, _) = tokio::try_join!(
            calls.cache.time(guard.query_async(&mut db)),
            calls.limits.time(quota.invoke_async(&mut limits))
        )?;
        Ok(if ban.is_some() { BANNED } else { usage })
    }
    .await;
    calls.total = Some(start.elapsed());
    let (result, score, flags): (i64, i32, i32) = match outcome {
        Ok(outcome) => outcome,
        Err(_) => return Some(unavailable("redis-error")),
    };
    let mut response = attributed(
        match result {
            -2 if header(&headers, "x-waf-method") == Some("GET")
                && header(&headers, "x-waf-html") == Some("1") =>
            {
                let ticket = binding?.issue("ticket", now + 60)?;
                let mut response = deny("challenge");
                response
                    .headers_mut()
                    .insert("x-waf-ticket", ticket.parse().ok()?);
                response
            }
            -2 => deny("verification"),
            -1 => deny("ban"),
            0 => (StatusCode::NO_CONTENT, [("x-decision", reason)]).into_response(),
            1..=3600 => (
                StatusCode::FORBIDDEN,
                [
                    ("x-decision", "quota"),
                    ("retry-after", &result.to_string()),
                ],
            )
                .into_response(),
            _ => return None,
        },
        rule,
        source,
    );
    if score >= 0 {
        let evidence = format!(
            "{score}.{flags}.{}.{points}.{}",
            u8::from(cleared),
            d.threshold
        );
        response
            .headers_mut()
            .insert("x-risk", evidence.parse().ok()?);
    }
    if result == 0
        && let Some(trial) = snapshot.trials.get(site).filter(|t| t.ends > now)
    {
        let saturated = app.gate.saturated();
        // A request without a usable path cannot match. It counts as skipped, and one visitor
        // who sends such requests must not pause the canary.
        let candidate = (!saturated).then(|| select(&trial.rules).ok()).flatten();
        trial.record(route, candidate);
        if saturated {
            trial.pause("Sampling unavailable");
        } else if let Some(Some(rule)) = candidate
            && trial.active(now)
            && app.key.in_canary(site, &trial.token, ip)
        {
            trial.enforce();
            return Some(attributed(deny("canary"), Some(rule), None));
        }
    }
    Some(response)
}

async fn check(State(app): State<App>, headers: HeaderMap) -> Response {
    let start = Instant::now();
    let _slot = match app.gate.enter().await {
        Ok(slot) => slot,
        Err(cause) => {
            app.gate
                .record(start, None, &gate::Calls::default(), Some(cause));
            return unavailable(cause);
        }
    };
    let entered = Instant::now();
    let mut calls = gate::Calls::default();
    let budget = Duration::from_millis(300).saturating_sub(start.elapsed());
    let snapshot = app.policy.borrow().clone();
    // Name the revision that this very check uses, even if another one loads meanwhile.
    let revision = header(&headers, "x-site")
        .and_then(|site| snapshot.sites.get(site))
        .map(|policy| policy.revision);
    let mut endpoint = None;
    let decision = decide(&app, &snapshot, headers, &mut calls, &mut endpoint);
    let mut response = match timeout(budget, decision).await {
        Ok(Some(response)) => response,
        Ok(None) => unavailable("invalid-check"),
        Err(_) => unavailable("agent-timeout"),
    };
    app.gate.record(
        start,
        Some(entered),
        &calls,
        header(response.headers(), "x-waf-failure"),
    );
    let metadata = response.headers_mut();
    metadata.insert(
        "x-waf-check-us",
        (start.elapsed().as_micros() as u64).into(),
    );
    if let Some(code) = endpoint {
        metadata.insert("x-waf-endpoint", (code as u16).into());
    }
    if let Some(revision) = revision {
        metadata.insert("x-waf-revision", revision.into());
    }
    response
}

// The gateway says which exceptions it runs, whatever the outcome of the check.
async fn ready(State(mut app): State<App>, headers: HeaderMap) -> StatusCode {
    app.exceptions.loaded(
        header(&headers, "x-waf-rules").unwrap_or_default(),
        header(&headers, "x-waf-unknown-rules").unwrap_or_default(),
        Instant::now(),
    );
    if header(&headers, "x-generation") != Some(app.policy.borrow().generation.as_str()) {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let ping = redis::cmd("PING");
    match timeout(Duration::from_millis(300), async {
        tokio::try_join!(
            ping.query_async::<String>(&mut app.db),
            ping.query_async::<String>(&mut app.limits)
        )
    })
    .await
    {
        Ok(Ok(_)) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn refused(State(app): State<App>, headers: HeaderMap) -> StatusCode {
    if let Some(version) = header(&headers, "x-waf-rules") {
        app.exceptions.refused(version);
    }
    StatusCode::NO_CONTENT
}

// When the certificate of each site ends, as nginx serves it. Kept in the ban store, so a
// restart of the agent does not hide it. A silent gateway makes it unknown.
async fn certificates(
    State(mut app): State<App>,
    axum::Json(mut ends): axum::Json<std::collections::BTreeMap<String, u64>>,
) -> StatusCode {
    let policy = app.policy.borrow().clone();
    ends.retain(|site, _| policy.sites.contains_key(site));
    let mut save = redis::cmd("SET");
    save.arg("waf:v1:system:certificates")
        .arg(serde_json::json!(ends).to_string())
        .arg("EX")
        .arg(3600);
    match timeout(Duration::from_secs(1), save.query_async::<()>(&mut app.db)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

// Write the exceptions of each new policy, and try again until that works. Meanwhile the
// gateway keeps the former ones, and the console shows that.
async fn hand_over(mut app: App) {
    loop {
        let sites = app.policy.borrow_and_update().exceptions();
        let exceptions = app.exceptions.clone();
        match tokio::task::spawn_blocking(move || exceptions.publish(&sites)).await {
            Ok(Ok(())) => {
                if app.policy.changed().await.is_err() {
                    return;
                }
            }
            _ => {
                eprintln!("Could not write the CRS exceptions. Trying again");
                sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

async fn heartbeat(mut app: App) {
    let mut meter = mirsox_agent::resources::Meter::default();
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    loop {
        let mut pipeline = redis::pipe();
        let policy = app.policy.borrow().clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for (site, trial) in &policy.trials {
            if trial.ends <= now {
                continue;
            }
            trial.refresh(now).await;
            pipeline
                .cmd("SET")
                .arg(format!("waf:v1:system:trial:{site}"))
                .arg(trial.report(now).to_string())
                .arg("EX")
                .arg(10)
                .ignore();
        }
        let report =
            app.exceptions
                .report(policy.sites.keys(), &policy.exceptions(), Instant::now());
        // Before the revisions below, so that a new one never appears with an old state.
        pipeline
            .cmd("SET")
            .arg("waf:v1:system:exceptions")
            .arg(report.summary.to_string())
            .arg("EX")
            .arg(10)
            .ignore();
        for (site, policy) in &policy.sites {
            pipeline
                .cmd("SET")
                .arg(format!("waf:v1:{site}:applied"))
                .arg(policy.revision)
                .arg("EX")
                .arg(10)
                .ignore();
            pipeline
                .cmd("SET")
                .arg(format!("waf:v1:system:feed-matches:{site}"))
                .arg(app.hits.report(site, started).to_string())
                .arg("EX")
                .arg(10)
                .ignore();
        }
        let feeds = app.feeds.borrow().clone();
        pipeline
            .cmd("SET")
            .arg("waf:v1:system:feed-versions")
            .arg(&feeds.versions)
            .arg("EX")
            .arg(10)
            .ignore();
        let mut sample = meter.sample();
        let mut enforcement = app.gate.snapshot();
        enforcement.exceptions_behind = report.behind;
        sample.enforcement = Some(enforcement);
        pipeline
            .cmd("SET")
            .arg("waf:v1:system:resources")
            .arg(serde_json::json!(sample).to_string())
            .arg("EX")
            .arg(10)
            .ignore();
        if pipeline.query_async::<()>(&mut app.db).await.is_err() {
            eprintln!("Redis heartbeat failed");
        }
        sleep(Duration::from_secs(2)).await;
    }
}

// An isolated socket lets the console query the loaded indexes without
// granting access to request authorization or loading duplicate MMDB files.
async fn lookup(
    State(app): State<App>,
    axum::Json(ip): axum::Json<IpAddr>,
) -> axum::Json<serde_json::Value> {
    let ip = ip.to_canonical();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let feeds = app.feeds.borrow();
    let geo = app.geo.borrow();
    let network = geo.network(ip);
    axum::Json(serde_json::json!({
        "active":feeds.active_count(now),"sources":feeds.lookup(ip,now),"country":geo.country(ip),"asn":network.as_ref().and_then(|r|r.autonomous_system_number),"organization":network.and_then(|r|r.autonomous_system_organization),
        "databases":geo.availability(),"checked":now
    }))
}

#[tokio::main]
async fn main() -> Result<(), mirsox_agent::ServiceError> {
    let initial = read(POLICY, read_policy)?;
    for trial in initial.1.trials.values() {
        trial.pause("Agent restarted");
    }
    let app = App {
        gate: Arc::new(gate::Gate::configured()?),
        key: Arc::new(challenge::Key::new()?),
        geo: mirsox_agent::geo::Geo::watch(false)?,
        db: mirsox_agent::cache("agent")?
            .get_connection_manager_with_config(mirsox_agent::reconnecting())
            .await?,
        limits: mirsox_agent::limits()?
            .get_connection_manager_with_config(mirsox_agent::reconnecting())
            .await?,
        policy: subscribe(POLICY, initial, |file, current| {
            let mut next = read_policy(file)?;
            for (site, trial) in &mut next.trials {
                if let Some(old) = current
                    .trials
                    .get(site)
                    .filter(|old| old.token == trial.token)
                {
                    trial.counts = old.counts.clone();
                }
            }
            if next.generation == current.generation
                && current.sites.iter().any(|(id, old)| {
                    next.sites
                        .get(id)
                        .is_none_or(|new| new.revision < old.revision)
                })
            {
                return Err(io::Error::other("Policy revision regression"));
            }
            Ok(next)
        }),
        feeds: subscribe(
            FEEDS,
            match read(FEEDS, |file| read_feeds(file, &Feeds::empty())) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => ((0, 0, 0), Feeds::empty()),
                other => other?,
            },
            read_feeds,
        ),
        exceptions: Arc::new(Exceptions::new(exceptions::FOLDER)),
        hits: Arc::default(),
    };
    // Before the gateway starts, so that it begins with these exceptions. Enforcement must
    // start in any case, and hand_over tries again.
    let current = app.policy.borrow().exceptions();
    if let Err(error) = app.exceptions.publish(&current) {
        eprintln!("Could not write the CRS exceptions: {error}");
    }
    tokio::spawn(hand_over(app.clone()));
    tokio::spawn(heartbeat(app.clone()));
    if fs::exists(SOCKET)? {
        fs::remove_file(SOCKET)?;
    }
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))?;
    let path = "/run/intel/lookup.sock";
    if fs::exists(path)? {
        fs::remove_file(path)?;
    }
    let intel = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o622))?;
    let queries = Router::new()
        .route(
            "/databases",
            get(
                |State(app): State<App>| async move { axum::Json(app.geo.borrow().availability()) },
            ),
        )
        .route("/lookup", post(lookup))
        .with_state(app.clone());
    let router = Router::new()
        .route("/ready", get(ready))
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .route("/internal/v1/verify", post(challenge::verify))
        .route("/internal/v1/check", post(check))
        .route("/internal/v1/refused", post(refused))
        .route("/internal/v1/certificates", post(certificates))
        .with_state(app);
    tokio::try_join!(async { axum::serve(listener, router).await }, async {
        axum::serve(intel, queries).await
    })?;
    Ok(())
}
