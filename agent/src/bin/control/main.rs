mod accounts;
mod bans;
mod canary;
mod dbip;
mod feeds;
mod inventory;
mod investigation;
mod monitoring;
mod operations;
mod policies;
mod preview;
mod reports;
mod resources;
mod trials;
mod warnings;

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
};
use deadpool_postgres::{Manager, Pool};
use mirsox_agent::{Deployment, database, deployment, publish};
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs, io,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio_postgres::{NoTls, types::ToSql};

#[derive(Clone)]
struct App(Arc<Services>);
struct Services {
    config: Deployment,
    pool: Pool,
    enforcement: Pool,
    sessions: Pool,
    hosts: Vec<String>,
    viewers: Arc<Semaphore>,
    cache: ConnectionManager,
    shared: Option<accounts::Shared>,
    confirmed: accounts::Confirmed,
    feeds: feeds::Handle,
    intel: reqwest::Client,
    report_hook: Option<monitoring::Hook>,
    resources: resources::Monitor,
    warnings: tokio::sync::watch::Receiver<Vec<warnings::Warning>>,
    streams: monitoring::Streams,
    publication: Mutex<()>,
    republish: Notify,
    tracking: Mutex<Vec<(String, u64)>>,
}

#[derive(Clone, Copy)]
struct Role {
    operator: bool,
}

#[derive(Debug)]
struct Error(StatusCode, &'static str);
type Api<T = Json<Value>> = Result<T, Error>;
const INVALID: Error = Error(StatusCode::UNPROCESSABLE_ENTITY, "Invalid or missing field");
const FORBIDDEN: Error = Error(StatusCode::FORBIDDEN, "Operator access required");
const STORAGE: Error = Error(StatusCode::SERVICE_UNAVAILABLE, "Storage unavailable");
const UNKNOWN: Error = Error(StatusCode::NOT_FOUND, "Unknown site");
const BUSY: Error = Error(StatusCode::SERVICE_UNAVAILABLE, "Too many concurrent reads");

// Viewer requests can hold at most four of the six read connections. Publication,
// bans and other operator writes use a separate pool that reads never touch.
const READERS: usize = 6;
const VIEWERS: usize = 4;
const WRITERS: usize = 2;
// Every request from a named account looks up its session first. These connections
// serve nothing else, so slow reads cannot hold up sign-ins, bans or publication.
const SESSIONS: usize = 2;
const WAIT: Duration = Duration::from_secs(3);

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut res = (self.0, Json(json!({"detail":self.1}))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        res
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        eprintln!("Database operation failed ({:?})", error.code());
        STORAGE
    }
}
impl From<redis::RedisError> for Error {
    fn from(_: redis::RedisError) -> Self {
        STORAGE
    }
}
impl App {
    async fn db(&self) -> Api<deadpool_postgres::Object> {
        self.0.pool.get().await.map_err(|_| STORAGE)
    }
    async fn enforcement(&self) -> Api<deadpool_postgres::Object> {
        self.0.enforcement.get().await.map_err(|_| STORAGE)
    }
    async fn sessions(&self) -> Api<deadpool_postgres::Object> {
        self.0.sessions.get().await.map_err(|_| STORAGE)
    }
    fn site(&self, id: &str) -> Api<&mirsox_agent::Site> {
        self.0
            .config
            .sites
            .iter()
            .find(|s| s.id == id)
            .ok_or(UNKNOWN)
    }
    async fn list(&self, sql: &str, args: &[&(dyn ToSql + Sync)]) -> Api {
        let db = self.db().await?;
        let stmt = db.prepare_cached(sql).await?;
        let rows = db.query(&stmt, args).await?;
        Ok(Json(Value::Array(rows.iter().map(|r| r.get(0)).collect())))
    }
}
// Browsers send the name in the address bar as Host. Refusing every other name stops a
// hostile page from pointing its own domain at this listener (DNS rebinding).
fn console_hosts(extra: &str) -> Result<Vec<String>, &'static str> {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let mut hosts = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    for name in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if name.len() > 253 || !name.split('.').all(label) {
            return Err(
                "WAF_CONSOLE_HOSTS takes lowercase hostnames separated by commas, without a scheme, port or wildcard",
            );
        }
        hosts.push(name.to_owned());
    }
    Ok(hosts)
}
fn allowed_host(hosts: &[String], header: &str) -> bool {
    let (name, port) = header
        .split_once(':')
        .map_or((header, None), |(h, p)| (h, Some(p)));
    hosts.iter().any(|h| h == name) && port.is_none_or(|p| p.parse::<u16>().is_ok())
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn request_allowed(hosts: &[String], headers: &axum::http::HeaderMap, path: &str) -> bool {
    let mut names = headers.get_all(header::HOST).iter();
    let Some(host) = names.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if names.next().is_some()
        || !allowed_host(hosts, host)
        || headers
            .get_all(header::AUTHORIZATION)
            .iter()
            .nth(1)
            .is_some()
    {
        return false;
    }
    // Browsers send Fetch Metadata. CLI clients and scrapers can omit it.
    // A link to the console is fine, but API requests belong to the console origin.
    if path.starts_with("/v1/") || path == "/metrics" {
        let mut sites = headers.get_all("sec-fetch-site").iter();
        if let Some(site) = sites.next() {
            return sites.next().is_none() && matches!(site.as_bytes(), b"same-origin" | b"none");
        }
    }
    true
}

async fn auth(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or(req.uri(), |u| &u.0)
        .path();
    if !request_allowed(&app.0.hosts, req.headers(), path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut slot = None;
    let mut actor = None;
    // These routes use no read connection. Waiting for one would block console sign-ins
    // and leave a session open after its owner tried to sign out.
    let reads = !matches!(path, "/v1/session" | "/v1/sites");
    if path != "/" && !path.starts_with("/assets/") && path != "/v1/login" {
        let supplied = req
            .headers()
            .get(header::AUTHORIZATION)
            .map_or(&[][..], |v| v.as_bytes());
        let signing_out = path == "/v1/session" && req.method() == axum::http::Method::DELETE;
        let (identity, operator) =
            match accounts::authorize(&app, supplied, path, signing_out).await {
                Ok(info) => info,
                Err(e) => return e.into_response(),
            };
        if !operator && req.method() != axum::http::Method::GET && !signing_out {
            return FORBIDDEN.into_response();
        }
        actor = identity.name.clone();
        req.extensions_mut().insert(identity);
        if !operator && reads {
            match tokio::time::timeout(WAIT, app.0.viewers.clone().acquire_owned()).await {
                Ok(Ok(permit)) => slot = Some(permit),
                _ => return BUSY.into_response(),
            }
        }
        req.extensions_mut().insert(Role { operator });
    }
    // Finish the handler even if its client leaves. Dropping it during a query would
    // return a busy connection to the pool, and later callers would queue behind it.
    let mut res = tokio::spawn(async move {
        let _slot = slot;
        accounts::ACTOR.scope(actor, next.run(req)).await
    })
    .await
    .unwrap_or_else(|_| STORAGE.into_response());
    if matches!(
        res.status(),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
    ) && res
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|h| h.as_bytes().starts_with(b"text/plain"))
    {
        res = INVALID.into_response();
    }
    res
}

// Outside auth so early errors, including rejected credentials, are covered too.
async fn secure_response(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    h.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(
        "cross-origin-resource-policy",
        "same-origin".parse().unwrap(),
    );
    h.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            .parse()
            .unwrap(),
    );
    res
}

async fn asset(Path(file): Path<String>) -> Response {
    let mime = match file.as_str() {
        "index.html" => "text/html; charset=utf-8",
        "console.js" | "visuals.js" => "text/javascript; charset=utf-8",
        "world.json" => "application/json",
        "style.css" => "text/css",
        "icon.svg" => "image/svg+xml",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match tokio::fs::read(format!("/assets/{file}")).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn routes(app: App) -> Router {
    Router::new()
        .route("/", get(|| asset(Path("index.html".into()))))
        .route("/assets/{file}", get(asset))
        .route(
            "/v1/login",
            get(|State(app): State<App>| async move { Json(json!({"shared":app.0.shared.is_some()})) })
                .post(accounts::login)
                .layer(axum::extract::DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/session",
            get(accounts::session).delete(accounts::logout),
        )
        .route("/v1/access", get(accounts::activity))
        .route("/v1/sites", get(accounts::sites))
        .route("/v1/databases", get(dbip::status))
        .route("/v1/resources", get(resources::status))
        .route("/metrics", get(resources::metrics))
        .route("/v1/feeds", get(feeds::status))
        .route("/v1/feeds/{source}", axum::routing::post(feeds::decide))
        .nest(
            "/v1/sites/{site}",
            Router::new()
                .route("/", get(policies::get_site).put(policies::update))
                .route("/trial", get(trials::status).post(trials::change))
                .route("/trial/canary", axum::routing::post(canary::stage))
                .route("/trial/promote", axum::routing::post(canary::promote))
                .route("/preview", axum::routing::post(preview::evaluate))
                .route("/feeds", get(feeds::usage))
                .route("/feeds/reports", axum::routing::post(feeds::mistake))
                .route("/feeds/{source}/preview", get(feeds::preview))
                .route("/revisions", get(policies::history))
                .route("/revisions/{revision}", get(policies::version))
                .route("/bans", get(bans::list).post(bans::ban))
                .route("/bans/{address}", delete(bans::lift))
                .route("/audit", get(operations::audit))
                .route(
                    "/thresholds",
                    get(operations::thresholds).put(operations::configure),
                )
                .route("/incidents", get(operations::cases))
                .route("/incidents/{id}", put(operations::triage))
                .route("/bots", get(investigation::bots))
                .route("/clients/{reference}", get(investigation::client))
                .route("/lookup", axum::routing::post(investigation::lookup))
                .route("/profile", put(policies::profile))
                .route("/live", get(monitoring::live))
                .route("/live-snapshot", get(monitoring::snapshot))
                .route("/geography", get(reports::geography))
                .route("/schedule", get(reports::schedule).put(reports::configure))
                .route("/archive/{seq}", get(reports::archive))
                .route("/report", get(monitoring::report))
                .route("/events", get(operations::events))
                .route("/inspection", get(operations::inspection))
                .route("/endpoints", get(inventory::list))
                .route("/overview", get(operations::overview)),
        )
        .layer(middleware::from_fn_with_state(app.clone(), auth))
        .layer(middleware::map_response(secure_response))
        .with_state(app)
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("account") {
        return accounts::cli().await;
    }
    let shared = std::env::var("WAF_SHARED_TOKENS")
        .map_or(true, |v| v == "1")
        .then(accounts::Shared::load)
        .transpose()?;
    accounts::check_metrics_token(shared.as_ref())?;
    let hosts = console_hosts(&std::env::var("WAF_CONSOLE_HOSTS").unwrap_or_default())?;
    let config = deployment()?;
    let connect = |config, size| {
        Pool::builder(Manager::new(config, NoTls))
            .max_size(size)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .wait_timeout(Some(WAIT))
            .build()
    };
    let mut reads = database("waf_control")?;
    reads.options("-c statement_timeout=10000");
    let pool = connect(reads, READERS)?;
    let enforcement = connect(database("waf_control")?, WRITERS)?;
    let mut accounts = database("waf_control")?;
    accounts.options("-c statement_timeout=3000");
    let sessions = connect(accounts, SESSIONS)?;
    let cache = mirsox_agent::cache("control")?
        .get_connection_manager_with_config(
            mirsox_agent::reconnecting().set_response_timeout(Duration::from_secs(1)),
        )
        .await?;
    let (warnings, active) = tokio::sync::watch::channel(Vec::new());
    let ids = config.sites.iter().map(|s| s.id.clone()).collect();
    let feeds = feeds::start(enforcement.clone(), ids)?;
    let app = App(Arc::new(Services {
        warnings: active,
        intel: reqwest::Client::builder()
            .unix_socket("/run/intel/lookup.sock")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(1))
            .build()?,
        report_hook: monitoring::webhook("WAF_REPORT_WEBHOOK")?,
        resources: resources::Monitor::start()?,
        streams: monitoring::streams(&config),
        config,
        pool,
        enforcement,
        sessions,
        hosts,
        viewers: Arc::new(Semaphore::new(VIEWERS)),
        cache,
        shared,
        confirmed: Default::default(),
        feeds,
        publication: Mutex::new(()),
        republish: Notify::new(),
        tracking: Mutex::default(),
    }));
    warnings::start(app.clone(), warnings)?;
    // Keep running without a database, so that its absence can be reported.
    while policies::sync(&app).await.is_err() {
        eprintln!("Cannot publish initial policies");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    tokio::spawn(policies::repair(app.clone()));
    bans::migrate(&app).await?;
    if let Some(site) = app.0.config.sites.first() {
        dbip::start(site.geo)?;
    }
    monitoring::start(app.clone()).await?;
    tokio::spawn(reports::worker(app.clone()));
    tokio::spawn(bans::watch_blocks(app.clone()));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8000").await?;
    axum::serve(listener, routes(app)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejected_requests_are_private() {
        let response = secure_response(StatusCode::UNAUTHORIZED.into_response()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    }

    #[test]
    fn console_request_boundaries() {
        let hosts = console_hosts("").unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, "localhost".parse().unwrap());
        assert!(request_allowed(&hosts, &headers, "/metrics"));
        for site in ["same-origin", "none"] {
            headers.insert("sec-fetch-site", site.parse().unwrap());
            assert!(request_allowed(&hosts, &headers, "/v1/login"));
        }
        for site in ["same-site", "cross-site", "unknown"] {
            headers.insert("sec-fetch-site", site.parse().unwrap());
            assert!(request_allowed(&hosts, &headers, "/"));
            assert!(!request_allowed(&hosts, &headers, "/v1/login"));
            assert!(!request_allowed(&hosts, &headers, "/metrics"));
        }
        headers.remove("sec-fetch-site");
        headers.append(header::AUTHORIZATION, "Bearer a".parse().unwrap());
        assert!(request_allowed(&hosts, &headers, "/v1/session"));
        headers.append(header::AUTHORIZATION, "Bearer b".parse().unwrap());
        assert!(!request_allowed(&hosts, &headers, "/v1/session"));
        headers.append(header::HOST, "localhost".parse().unwrap());
        headers.remove(header::AUTHORIZATION);
        assert!(!request_allowed(&hosts, &headers, "/"));
    }

    #[test]
    fn console_accepts_only_listed_hosts() {
        let hosts = console_hosts("").unwrap();
        for ok in ["localhost", "127.0.0.1:18090"] {
            assert!(allowed_host(&hosts, ok), "{ok}");
        }
        for bad in [
            "",
            "waf.example.internal",
            "localhost.evil.test",
            "[::1]:18090",
            "localhost:x",
        ] {
            assert!(!allowed_host(&hosts, bad), "{bad}");
        }
        let hosts = console_hosts(" waf.example.internal, control,").unwrap();
        for ok in [
            "localhost:8000",
            "waf.example.internal",
            "waf.example.internal:8443",
            "control:8000",
        ] {
            assert!(allowed_host(&hosts, ok), "{ok}");
        }
        for bad in [
            "a.waf.example.internal",
            "example.internal",
            "waf.example.internal.",
        ] {
            assert!(!allowed_host(&hosts, bad), "{bad}");
        }
        for bad in [
            "*",
            "*.example.internal",
            "https://waf.test",
            "waf.test:8443",
            "WAF.test",
            "a..b",
            "-a.test",
            "a b",
        ] {
            assert!(console_hosts(bad).is_err(), "{bad}");
        }
    }
}
