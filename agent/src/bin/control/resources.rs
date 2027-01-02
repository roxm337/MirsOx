use super::*;
use mirsox_agent::resources::{
    BufferStatus, Cause, Collection, CollectorStatus, Gap, Meter, Sample,
};
use std::{fmt::Write, time::Instant};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

// Seconds after which a sample no longer describes the present.
const FRESH: u64 = 10;

pub struct Monitor {
    control: watch::Receiver<Sample>,
    cached: Mutex<Option<(Instant, Snapshot)>>,
    quota: redis::Client,
    link: Mutex<Option<redis::aio::MultiplexedConnection>>,
    runs: std::sync::Mutex<[Run; 2]>,
}

// Redis picks a new run ID at every start. Its uptime alone would make the start time
// drift by a second between probes.
#[derive(Clone, Default)]
struct Run {
    id: String,
    started: u64,
}

#[derive(Clone, Copy)]
enum Store {
    Cache,
    Limits,
}

#[derive(Clone, Default, Serialize)]
pub struct StoreStats {
    pub seconds: f64,
    pub bytes: Option<u64>,
    pub limit: Option<u64>,
    pub evicted: Option<u64>,
    pub started: Option<u64>,
}

#[derive(Clone, Default, Serialize)]
pub struct Snapshot {
    pub measured: u64,
    pub agent: Option<Sample>,
    pub collector: Option<Sample>,
    pub buffer: Option<BufferStatus>,
    pub collection: Option<Collection>,
    pub control: Option<Sample>,
    pub failed_sign_ins_this_hour: Option<i64>,
    pub postgres_seconds: Option<f64>,
    // The ban store under its original names. New readers should use `cache`.
    pub redis_seconds: Option<f64>,
    pub redis_bytes: Option<u64>,
    pub redis_limit: Option<u64>,
    pub cache: Option<StoreStats>,
    pub limits: Option<StoreStats>,
    /// When the first certificate of any site ends.
    pub certificate_ends: Option<u64>,
    /// IP lists whose abnormal change waits for an operator.
    pub feeds_waiting: Vec<String>,
    /// Downloaded IP lists that no longer apply.
    pub feeds_expired: Vec<String>,
    pub pool_busy: usize,
    pub pool_max: usize,
    pub pool_waiting: usize,
}

impl Snapshot {
    /// Unknown while the collector or the probe itself is silent.
    pub fn gateway_ready(&self) -> Option<bool> {
        let c = self.collection.as_ref()?;
        let age = self.measured.saturating_sub(c.probe?);
        c.ready.filter(|_| age < 20)
    }
}

fn fresh(s: Option<Sample>, t: u64) -> Option<Sample> {
    s.filter(|s| t.checked_sub(s.at).is_some_and(|age| age < FRESH))
}

impl Monitor {
    pub fn start() -> redis::RedisResult<Self> {
        let mut meter = Meter::default();
        let (tx, control) = watch::channel(meter.sample());
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                if tx.send(meter.sample()).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            control,
            cached: Mutex::default(),
            quota: mirsox_agent::limits_metrics()?,
            link: Mutex::default(),
            runs: std::sync::Mutex::default(),
        })
    }

    fn stats(&self, store: Store, info: &str, elapsed: Duration) -> StoreStats {
        let text = |prefix: &str| info.lines().find_map(|l| l.strip_prefix(prefix));
        let field = |prefix: &str| text(prefix)?.trim().parse::<u64>().ok();
        let started = field("uptime_in_seconds:").map(|uptime| {
            let id = text("run_id:").unwrap_or_default().trim();
            let run = &mut self.runs.lock().unwrap()[store as usize];
            if run.id != id {
                *run = Run {
                    id: id.to_owned(),
                    started: now().saturating_sub(uptime),
                };
            }
            run.started
        });
        StoreStats {
            seconds: elapsed.as_secs_f64(),
            bytes: field("used_memory:"),
            limit: field("maxmemory:").filter(|n| *n > 0),
            evicted: field("evicted_keys:"),
            started,
        }
    }

    // Kept apart from the ban store, whose failure must not hide this one. The credential
    // can only run INFO, so this service cannot read or change quotas.
    async fn quota_store(&self) -> redis::RedisResult<StoreStats> {
        let start = Instant::now();
        let mut link = self.link.lock().await;
        let mut connection = match link.take() {
            Some(open) => open,
            None => {
                let limits = redis::AsyncConnectionConfig::new()
                    .set_connection_timeout(Duration::from_secs(1))
                    .set_response_timeout(Duration::from_secs(1));
                self.quota
                    .get_multiplexed_async_connection_with_config(&limits)
                    .await?
            }
        };
        let info: String = redis::cmd("INFO").query_async(&mut connection).await?;
        *link = Some(connection);
        Ok(self.stats(Store::Limits, &info, start.elapsed()))
    }
}

async fn postgres(app: &App) -> Api<(f64, Option<Sample>, i64)> {
    let start = Instant::now();
    let db = app.db().await?;
    let row = db
        .query_one(
            "SELECT (SELECT resources FROM receiver WHERE id=1 AND beat>now()-interval '10 seconds'),
             (SELECT coalesce(sum(attempts),0)::bigint FROM access_log
              WHERE hour=date_trunc('hour',now()) AND operation='Sign-in failed')",
            &[],
        )
        .await?;
    let sample = row
        .get::<_, Option<Value>>(0)
        .and_then(|v| serde_json::from_value(v).ok());
    Ok((start.elapsed().as_secs_f64(), sample, row.get(1)))
}

/// The end of the certificate of each site, as the gateway reported it.
pub fn certificate_ends(raw: Option<String>) -> std::collections::BTreeMap<String, u64> {
    raw.and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

type BanStore = (StoreStats, Option<Sample>, Option<u64>);
async fn ban_store(app: &App) -> Api<BanStore> {
    let start = Instant::now();
    let (raw, ends, info): (Option<String>, Option<String>, String) = redis::pipe()
        .get("waf:v1:system:resources")
        .get("waf:v1:system:certificates")
        .cmd("INFO")
        .query_async(&mut app.0.cache.clone())
        .await?;
    Ok((
        app.0.resources.stats(Store::Cache, &info, start.elapsed()),
        raw.and_then(|s| serde_json::from_str(&s).ok()),
        certificate_ends(ends).into_values().min(),
    ))
}

/// What the collector last wrote, however old. It needs no database.
async fn collector_status() -> Option<CollectorStatus> {
    let raw = tokio::fs::read("/buffer/status.json").await.ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Periods without complete events for one site, without counts that cover other sites.
pub async fn gaps(site: &str, seconds: i64) -> Value {
    let now = now();
    known_gaps(collector_status().await, site, now, seconds as u64)
}

// A missing answer is not a complete record. Without a recent status, nobody knows whether
// the collector stored what happened since.
fn known_gaps(status: Option<CollectorStatus>, site: &str, now: u64, seconds: u64) -> Value {
    let since = now.saturating_sub(seconds);
    let (until, mut gaps) = match status {
        Some(CollectorStatus {
            buffer,
            collection: Some(collection),
        }) => (buffer.at, collection.gaps),
        _ => (since, Vec::new()),
    };
    if now.saturating_sub(until) >= FRESH {
        gaps.push(Gap {
            from: until.max(since),
            to: now,
            cause: Cause::Unverified,
            events: 0,
            sites: Vec::new(),
        });
    }
    gaps.iter()
        .filter(|g| g.to >= since && (g.sites.is_empty() || g.sites.iter().any(|s| s == site)))
        .map(|g| json!({"from":g.from,"to":g.to,"cause":g.cause}))
        .collect()
}

// Coalesce concurrent console refreshes, scrapes and the warning checks.
pub async fn snapshot(app: &App) -> Snapshot {
    let monitor = &app.0.resources;
    let mut cached = monitor.cached.lock().await;
    if let Some((at, value)) = &*cached
        && at.elapsed() < Duration::from_secs(2)
    {
        return value.clone();
    }
    let deadline = Duration::from_millis(1500);
    let pool = app.0.pool.status();
    let (pg, cache, limits) = tokio::join!(
        timeout(deadline, postgres(app)),
        timeout(deadline, ban_store(app)),
        timeout(deadline, monitor.quota_store())
    );
    let (postgres_seconds, collector, failed_sign_ins_this_hour) = pg
        .ok()
        .and_then(Result::ok)
        .map(|(s, c, failures)| (Some(s), c, Some(failures)))
        .unwrap_or_default();
    let (cache_stats, agent, certificate_ends) = cache
        .ok()
        .and_then(Result::ok)
        .map(|(stats, agent, ends)| (Some(stats), agent, ends))
        .unwrap_or_default();
    let measured = now();
    // This status must remain visible while PostgreSQL is offline.
    let (buffer, mut collection) = collector_status()
        .await
        .filter(|s| {
            measured
                .checked_sub(s.buffer.at)
                .is_some_and(|age| age < FRESH)
        })
        .map(|s| (Some(s.buffer), s.collection))
        .unwrap_or_default();
    let direct = collection.as_mut().and_then(|c| c.sample.take());
    let store = cache_stats.as_ref();
    let value = Snapshot {
        buffer,
        collection,
        measured,
        certificate_ends,
        feeds_waiting: feeds::waiting(app),
        feeds_expired: feeds::expired(app),
        postgres_seconds,
        failed_sign_ins_this_hour,
        redis_seconds: store.map(|s| s.seconds),
        redis_bytes: store.and_then(|s| s.bytes),
        redis_limit: store.and_then(|s| s.limit),
        limits: limits.ok().and_then(Result::ok),
        control: fresh(Some(monitor.control.borrow().clone()), measured),
        agent: fresh(agent, measured),
        collector: fresh(collector.or(direct), measured),
        pool_busy: pool.size.saturating_sub(pool.available),
        pool_waiting: pool.waiting,
        pool_max: pool.max_size,
        cache: cache_stats,
    };
    *cached = Some((Instant::now(), value.clone()));
    value
}

pub async fn status(State(app): State<App>) -> Response {
    let mut value = json!(snapshot(&app).await);
    value["warnings"] = json!(*app.0.warnings.borrow());
    Json(value).into_response()
}

fn timing(out: &mut String, stage: &str, t: &mirsox_agent::resources::Timing) {
    let mut total = 0;
    for (bound, count) in mirsox_agent::resources::BOUNDS.iter().zip(t.buckets) {
        total += count;
        let _ = writeln!(
            out,
            "waf_stage_duration_seconds_bucket{{stage=\"{stage}\",le=\"{}\"}} {total}",
            *bound as f64 / 1e6
        );
    }
    let _ = writeln!(
        out,
        "waf_stage_duration_seconds_bucket{{stage=\"{stage}\",le=\"+Inf\"}} {}",
        t.count
    );
    let _ = writeln!(
        out,
        "waf_stage_duration_seconds_sum{{stage=\"{stage}\"}} {}\nwaf_stage_duration_seconds_count{{stage=\"{stage}\"}} {}",
        t.micros as f64 / 1e6,
        t.count
    );
}

fn render(s: &Snapshot) -> String {
    let mut out = String::new();
    if let Some(count) = s.failed_sign_ins_this_hour {
        let _ = writeln!(out, "waf_failed_sign_ins_this_hour {count}");
    }
    if let Some(b) = &s.buffer {
        for (name, value) in [
            ("pending", b.pending),
            ("bytes", b.bytes),
            ("limit_bytes", b.limit),
            ("replayed_total", b.replayed),
            ("dropped_total", b.dropped),
            ("errors_total", b.errors),
            ("files", b.files),
            ("limit_files", b.file_limit),
            (
                "oldest_age_seconds",
                b.oldest.map_or(0, |at| s.measured.saturating_sub(at)),
            ),
        ] {
            let _ = writeln!(out, "waf_event_buffer_{name} {value}");
        }
        if let Some(n) = b.seconds_left {
            let _ = writeln!(out, "waf_event_buffer_seconds_left {n}");
        }
    }
    let _ = writeln!(
        out,
        "waf_gateway_ready {}",
        u8::from(s.gateway_ready() == Some(true))
    );
    if let Some(c) = &s.collection {
        if let Some(at) = c.probe {
            let age = s.measured.saturating_sub(at);
            let _ = writeln!(out, "waf_gateway_probe_age_seconds {age}");
        }
        for (name, value) in [
            ("gateway_requests_total", c.coverage.requests),
            ("gateway_severe_errors_total", c.gateway_errors),
            ("records_received_total", c.coverage.received),
            ("records_missing_total", c.coverage.missing),
            ("crs_evidence_pending", c.evidence_pending),
            ("crs_evidence_dropped_total", c.evidence_dropped),
            ("crs_evidence_missing_total", c.evidence_missing),
        ] {
            let _ = writeln!(out, "waf_{name} {value}");
        }
        for (cause, value) in [
            ("oversized", c.discarded.oversized),
            ("malformed", c.discarded.malformed),
            ("unknown_site", c.discarded.unknown_site),
            ("duplicate", c.discarded.duplicate),
        ] {
            let _ = writeln!(
                out,
                "waf_records_discarded_total{{cause=\"{cause}\"}} {value}"
            );
        }
    }
    for (name, sample) in [
        ("agent", &s.agent),
        ("collector", &s.collector),
        ("control", &s.control),
    ] {
        let _ = writeln!(
            out,
            "waf_heartbeat_fresh{{service=\"{name}\"}} {}",
            u8::from(sample.is_some())
        );
        if let Some(v) = sample {
            if let Some(n) = v.cpu_cores {
                let _ = writeln!(out, "waf_cpu_cores{{service=\"{name}\"}} {n}");
            }
            if let Some(n) = v.memory_bytes {
                let _ = writeln!(out, "waf_memory_bytes{{service=\"{name}\"}} {n}");
            }
            if let Some(n) = v.limit_bytes {
                let _ = writeln!(out, "waf_memory_limit_bytes{{service=\"{name}\"}} {n}");
            }
        }
    }
    if let Some(e) = s.agent.as_ref().and_then(|a| a.enforcement.as_ref()) {
        for (key, value) in [
            ("active", e.active),
            ("queued", e.queued),
            ("limit", e.limit),
            ("queue_limit", e.queue_limit),
        ] {
            let _ = writeln!(out, "waf_checks_{key} {value}");
        }
        for (stage, t) in [
            ("wait", &e.wait),
            ("execution", &e.execution),
            ("redis", &e.redis),
            ("redis_cache", &e.cache),
            ("redis_limits", &e.limits),
        ] {
            timing(&mut out, stage, t);
        }
        for (cause, count) in [
            ("queue_full", e.full),
            ("queue_timeout", e.queue_timeouts),
            ("agent_timeout", e.timeouts),
            ("redis_error", e.redis_errors),
            ("redis_cache_error", e.cache_errors),
            ("redis_limits_error", e.limits_errors),
            ("invalid_check", e.invalid),
        ] {
            let _ = writeln!(out, "waf_check_failures_total{{cause=\"{cause}\"}} {count}");
        }
    }
    if let Some(g) = s.collector.as_ref().and_then(|c| c.gateway.as_ref()) {
        for (stage, t) in [
            ("request", &g.request),
            ("authorization", &g.authorization),
            ("outside_agent", &g.outside_agent),
            ("origin", &g.origin),
            ("remaining", &g.remaining),
        ] {
            timing(&mut out, stage, t);
        }
        let _ = writeln!(
            out,
            "waf_gateway_check_errors_total{{status=\"504\"}} {}\nwaf_gateway_check_errors_total{{status=\"502\"}} {}",
            g.timeouts, g.connection_errors
        );
    }
    for (name, elapsed) in [
        ("redis", s.redis_seconds),
        ("redis_limits", s.limits.as_ref().map(|l| l.seconds)),
        ("postgres", s.postgres_seconds),
    ] {
        let _ = writeln!(
            out,
            "waf_dependency_up{{service=\"{name}\"}} {}",
            u8::from(elapsed.is_some())
        );
        if let Some(n) = elapsed {
            let _ = writeln!(out, "waf_probe_duration_seconds{{service=\"{name}\"}} {n}");
        }
    }
    for (store, stats) in [("cache", &s.cache), ("limits", &s.limits)] {
        let Some(stats) = stats else { continue };
        for (name, value) in [
            ("memory_bytes", stats.bytes),
            ("memory_limit_bytes", stats.limit),
            ("evicted_keys_total", stats.evicted),
            ("start_time_seconds", stats.started),
        ] {
            if let Some(n) = value {
                let _ = writeln!(out, "waf_redis_{name}{{store=\"{store}\"}} {n}");
            }
        }
    }
    if let Some(n) = s.redis_bytes {
        let _ = writeln!(out, "waf_redis_used_memory_bytes {n}");
    }
    if let Some(n) = s.redis_limit {
        let _ = writeln!(out, "waf_redis_maxmemory_bytes {n}");
    }
    let _ = writeln!(
        out,
        "waf_postgres_pool_busy {}\nwaf_postgres_pool_max {}\nwaf_postgres_pool_waiting {}",
        s.pool_busy, s.pool_max, s.pool_waiting
    );
    out
}

pub async fn metrics(State(app): State<App>) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render(&snapshot(&app).await) + &warnings::metrics(&app.0.warnings.borrow()),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_stale_and_future_samples() {
        let sample = Some(Sample {
            at: 100,
            ..Default::default()
        });
        assert!(fresh(sample.clone(), 109).is_some());
        assert!(fresh(sample.clone(), 110).is_none());
        assert!(fresh(sample, 99).is_none());
    }

    #[test]
    fn a_silent_collector_leaves_an_unverified_period() {
        let gap = |from, to, sites: &[&str]| Gap {
            from,
            to,
            cause: Cause::BufferFull,
            events: 1,
            sites: sites.iter().map(|s| (*s).to_owned()).collect(),
        };
        let status = |at, gaps| {
            Some(CollectorStatus {
                buffer: BufferStatus {
                    at,
                    ..Default::default()
                },
                collection: Some(Collection {
                    gaps,
                    ..Default::default()
                }),
            })
        };
        let unverified = |from| json!({"from":from,"to":1000,"cause":"unverified"});
        let known = vec![
            gap(950, 960, &["shop"]),
            gap(10, 20, &[]),
            gap(970, 980, &["blog"]),
        ];
        let full = json!({"from":950,"to":960,"cause":"buffer_full"});
        assert_eq!(
            known_gaps(status(995, known.clone()), "shop", 1000, 100),
            json!([full])
        );
        // The collector stopped 30 seconds ago, or long before this window.
        assert_eq!(
            known_gaps(status(970, known), "shop", 1000, 100),
            json!([full, unverified(970)])
        );
        for lost in [status(5, Vec::new()), None] {
            assert_eq!(
                known_gaps(lost, "shop", 1000, 100),
                json!([unverified(900)])
            );
        }
    }

    #[test]
    fn stage_times_form_a_histogram() {
        let mut t = mirsox_agent::resources::Timing::default();
        for micros in [100, 250, 251, 9_000, 6_000_000] {
            t.add(Duration::from_micros(micros));
        }
        let mut out = String::new();
        timing(&mut out, "wait", &t);
        for (bound, count) in [
            ("0.00025", 2),
            ("0.0005", 3),
            ("0.005", 3),
            ("0.01", 4),
            ("5", 4),
            ("+Inf", 5),
        ] {
            let line = format!(
                "waf_stage_duration_seconds_bucket{{stage=\"wait\",le=\"{bound}\"}} {count}\n"
            );
            assert!(out.contains(&line), "{line}{out}");
        }
        assert!(out.contains("waf_stage_duration_seconds_count{stage=\"wait\"} 5\n"));
        // Heartbeats from earlier versions have totals only.
        let old = r#"{"count":2,"micros":30}"#;
        let old: mirsox_agent::resources::Timing = serde_json::from_str(old).unwrap();
        assert_eq!((old.count, old.buckets.iter().sum::<u64>()), (2, 0));
    }

    #[test]
    fn stores_and_collection_have_their_own_metrics() {
        let store = |bytes, evicted| StoreStats {
            seconds: 0.001,
            bytes: Some(bytes),
            evicted: Some(evicted),
            ..Default::default()
        };
        let mut snapshot = Snapshot {
            measured: 1000,
            limits: Some(store(7, 9)),
            collection: Some(Collection {
                probe: Some(990),
                ready: Some(true),
                ..Default::default()
            }),
            buffer: Some(BufferStatus {
                oldest: Some(940),
                seconds_left: Some(1200),
                ..Default::default()
            }),
            ..Default::default()
        };
        let text = render(&snapshot);
        for line in [
            "waf_gateway_ready 1",
            "waf_gateway_probe_age_seconds 10",
            "waf_event_buffer_oldest_age_seconds 60",
            "waf_event_buffer_seconds_left 1200",
            "waf_records_discarded_total{cause=\"unknown_site\"} 0",
            // The ban store is down, and the quota store still reports.
            "waf_dependency_up{service=\"redis\"} 0",
            "waf_dependency_up{service=\"redis_limits\"} 1",
            "waf_redis_memory_bytes{store=\"limits\"} 7",
            "waf_redis_evicted_keys_total{store=\"limits\"} 9",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert!(!text.contains("store=\"cache\""));
        // An old probe proves nothing.
        snapshot.measured = 1010;
        assert_eq!(snapshot.gateway_ready(), None);
        assert!(render(&snapshot).contains("waf_gateway_ready 0"));
    }
}
