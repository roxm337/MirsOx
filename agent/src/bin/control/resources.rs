use super::*;
use mirsox_agent::resources::{BufferStatus, Meter, Sample};
use std::{fmt::Write, time::Instant};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

pub struct Monitor {
    control: watch::Receiver<Sample>,
    cached: Mutex<Option<(Instant, Snapshot)>>,
}

#[derive(Clone, Serialize)]
struct Snapshot {
    measured: u64,
    agent: Option<Sample>,
    collector: Option<Sample>,
    buffer: Option<BufferStatus>,
    control: Option<Sample>,
    postgres_seconds: Option<f64>,
    redis_seconds: Option<f64>,
    redis_bytes: Option<u64>,
    redis_limit: Option<u64>,
    pool_busy: usize,
    pool_max: usize,
    pool_waiting: usize,
}

fn fresh(s: Option<Sample>, t: u64) -> Option<Sample> {
    s.filter(|s| t.checked_sub(s.at).is_some_and(|age| age < 10))
}

impl Monitor {
    pub fn start() -> Self {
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
        Self {
            control,
            cached: Mutex::default(),
        }
    }
}

async fn postgres(app: &App) -> Api<(f64, Option<Sample>)> {
    let start = Instant::now();
    let db = app.db().await?;
    let row = db
        .query_opt(
            "SELECT resources FROM receiver WHERE id=1 AND beat>now()-interval '10 seconds'",
            &[],
        )
        .await?;
    let sample = row
        .and_then(|row| row.get::<_, Option<Value>>(0))
        .and_then(|v| serde_json::from_value(v).ok());
    Ok((start.elapsed().as_secs_f64(), sample))
}

async fn redis_stats(app: &App) -> Api<(f64, Option<Sample>, Option<u64>, Option<u64>)> {
    let start = Instant::now();
    let (raw, info): (Option<String>, String) = redis::pipe()
        .get("waf:v1:system:resources")
        .cmd("INFO")
        .arg("memory")
        .query_async(&mut app.0.cache.clone())
        .await?;
    let field = |prefix: &str| {
        info.lines()
            .find_map(|l| l.strip_prefix(prefix)?.parse::<u64>().ok())
    };
    Ok((
        start.elapsed().as_secs_f64(),
        raw.and_then(|s| serde_json::from_str(&s).ok()),
        field("used_memory:"),
        field("maxmemory:").filter(|n| *n > 0),
    ))
}

// Coalesce concurrent console refreshes and scrapes. No queries while idle.
async fn snapshot(app: &App) -> Snapshot {
    let monitor = &app.0.resources;
    let mut cache = monitor.cached.lock().await;
    if let Some((at, value)) = &*cache
        && at.elapsed() < Duration::from_secs(2)
    {
        return value.clone();
    }
    let deadline = Duration::from_millis(1500);
    let pool = app.0.pool.status();
    let (pg, redis) = tokio::join!(
        timeout(deadline, postgres(app)),
        timeout(deadline, redis_stats(app))
    );
    let (postgres_seconds, collector) = pg
        .ok()
        .and_then(Result::ok)
        .map(|(s, c)| (Some(s), c))
        .unwrap_or_default();
    let (redis_seconds, agent, redis_bytes, redis_limit) = redis
        .ok()
        .and_then(Result::ok)
        .map(|(s, a, b, l)| (Some(s), a, b, l))
        .unwrap_or_default();
    let measured = now();
    // This status must remain visible while PostgreSQL is offline.
    let buffer = tokio::fs::read("/buffer/status.json")
        .await
        .ok()
        .and_then(|raw| serde_json::from_slice::<BufferStatus>(&raw).ok())
        .filter(|b| measured.checked_sub(b.at).is_some_and(|age| age < 10));
    let value = Snapshot {
        buffer,
        measured,
        postgres_seconds,
        redis_seconds,
        redis_bytes,
        redis_limit,
        control: fresh(Some(monitor.control.borrow().clone()), measured),
        agent: fresh(agent, measured),
        collector: fresh(collector, measured),
        pool_busy: pool.size.saturating_sub(pool.available),
        pool_waiting: pool.waiting,
        pool_max: pool.max_size,
    };
    *cache = Some((Instant::now(), value.clone()));
    value
}

pub async fn status(State(app): State<App>) -> Response {
    Json(snapshot(&app).await).into_response()
}

fn timing(out: &mut String, stage: &str, t: &mirsox_agent::resources::Timing) {
    let _ = writeln!(
        out,
        "waf_stage_duration_seconds_sum{{stage=\"{stage}\"}} {}\nwaf_stage_duration_seconds_count{{stage=\"{stage}\"}} {}",
        t.micros as f64 / 1e6,
        t.count
    );
}

fn render(s: &Snapshot) -> String {
    let mut out = String::new();
    if let Some(b) = &s.buffer {
        for (name, value) in [
            ("pending", b.pending),
            ("bytes", b.bytes),
            ("limit_bytes", b.limit),
            ("replayed_total", b.replayed),
            ("dropped_total", b.dropped),
            ("errors_total", b.errors),
        ] {
            let _ = writeln!(out, "waf_event_buffer_{name} {value}");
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
        ] {
            timing(&mut out, stage, t);
        }
        for (cause, count) in [
            ("queue_full", e.full),
            ("queue_timeout", e.queue_timeouts),
            ("agent_timeout", e.timeouts),
            ("redis_error", e.redis_errors),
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
    for (name, elapsed) in [("redis", s.redis_seconds), ("postgres", s.postgres_seconds)] {
        let _ = writeln!(
            out,
            "waf_dependency_up{{service=\"{name}\"}} {}",
            u8::from(elapsed.is_some())
        );
        if let Some(n) = elapsed {
            let _ = writeln!(out, "waf_probe_duration_seconds{{service=\"{name}\"}} {n}");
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
        render(&snapshot(&app).await),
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
}
