//! Warn about failing dependencies and lost events. Threshold incidents live in PostgreSQL,
//! so they cannot report that PostgreSQL is down. These warnings never touch it.
use super::*;
use resources::Snapshot;
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write,
};
use tokio::sync::{mpsc, watch};

const INTERVAL: Duration = Duration::from_secs(5);
// A lasting problem must be seen this many times in a row, so a restart does not alert.
const CONFIRM: u32 = 3;
// Keep a single event, such as dropped records, visible for a while.
const HOLD: u64 = 300;
const FULL: f64 = 0.75;
// Long enough to notice that an automatic renewal failed.
const RENEW: u64 = 14 * 86400;
const SOON: u64 = 900;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Warning {
    pub condition: &'static str,
    pub since: u64,
    pub summary: String,
}

struct Change {
    firing: bool,
    warning: Warning,
}

// Counters from the previous check. An increase is the event.
#[derive(Clone, Copy, Default)]
struct Seen {
    dropped: Option<u64>,
    missing: Option<u64>,
    evicted: Option<u64>,
    started: Option<u64>,
}

#[derive(Default)]
struct Watch {
    seen: Seen,
    streaks: HashMap<&'static str, (u32, u64)>,
    events: HashMap<&'static str, (u64, String)>,
    active: BTreeMap<&'static str, Warning>,
}

fn minutes(seconds: u64) -> String {
    match seconds.div_ceil(60) {
        0 | 1 => "a minute".into(),
        n if n < 120 => format!("{n} minutes"),
        n => format!("{} hours", n / 60),
    }
}

fn lasting(s: &Snapshot) -> Vec<(&'static str, String)> {
    let mut found = Vec::new();
    let left = s.buffer.as_ref().and_then(|b| b.seconds_left);
    let deadline = left.map_or(String::new(), |left| {
        format!(
            " At the current rate it is full in about {}.",
            minutes(left)
        )
    });
    if s.postgres_seconds.is_none() {
        let waiting = s.buffer.as_ref().is_some_and(|b| b.pending > 0);
        let events = if waiting {
            " New events wait in the disk buffer."
        } else {
            ""
        };
        found.push((
            "postgres",
            format!("PostgreSQL does not answer.{events}{deadline}"),
        ));
    }
    match &s.buffer {
        None => found.push((
            "collector",
            "The collector does not report. New requests are not being recorded.".into(),
        )),
        Some(b) => {
            let share = |used: u64, limit: u64| used as f64 / limit.max(1) as f64;
            let full = share(b.bytes, b.limit).max(share(b.files, b.file_limit));
            if full >= FULL || left.is_some_and(|left| left <= SOON) {
                found.push((
                    "buffer",
                    format!(
                        "The event buffer is {:.0}% full. New events are dropped when it is full.{deadline}",
                        full * 100.
                    ),
                ));
            }
            if s.collection.is_some() && s.gateway_ready() != Some(true) {
                found.push((
                    "gateway",
                    "The gateway is not ready, or its readiness check does not run.".into(),
                ));
            }
        }
    }
    match &s.cache {
        None => found.push((
            "ban_store",
            "The ban store does not answer. The gateway refuses requests with 503.".into(),
        )),
        Some(c) => {
            if let (Some(used), Some(limit)) = (c.bytes, c.limit)
                && used as f64 >= limit as f64 * 0.9
            {
                found.push((
                    "ban_store_full",
                    "The ban store is over 90% full. New bans fail when it is full.".into(),
                ));
            }
        }
    }
    let enforcement = s.agent.as_ref().and_then(|a| a.enforcement.as_ref());
    // Without a ready gateway, that is the problem to report.
    if s.gateway_ready() == Some(true) && enforcement.is_some_and(|e| e.exceptions_behind) {
        found.push((
            "crs_exceptions",
            "The gateway could not load the latest CRS exceptions. The former ones still apply."
                .into(),
        ));
    }
    if let Some(ends) = s.certificate_ends
        && ends < s.measured + RENEW
    {
        let left = match ends.saturating_sub(s.measured) / 86400 {
            0 if ends <= s.measured => "has ended".into(),
            0 => "ends today".into(),
            1 => "ends in a day".into(),
            days => format!("ends in {days} days"),
        };
        found.push((
            "certificate",
            format!("The certificate of a site {left}. Visitors get an error without a new one."),
        ));
    }
    if !s.feeds_waiting.is_empty() {
        found.push((
            "ip_lists",
            format!(
                "An abnormal change waits for review: {}. The former list applies until it expires.",
                s.feeds_waiting.join(", ")
            ),
        ));
    }
    if !s.feeds_expired.is_empty() {
        let names = &s.feeds_expired[..s.feeds_expired.len().min(5)];
        let more = match s.feeds_expired.len() - names.len() {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        found.push((
            "ip_lists_expired",
            format!(
                "No new version arrived in time, so these IP lists match no visitor: {}{more}.",
                names.join(", ")
            ),
        ));
    }
    if s.limits.is_none() {
        found.push((
            "quota_store",
            "The quota store does not answer. The gateway refuses requests with 503.".into(),
        ));
    }
    found
}

// Two known values are needed. After a restart of this service the first check only learns.
fn increase(now: Option<u64>, before: &mut Option<u64>) -> Option<u64> {
    let now = now?;
    let old = before.replace(now)?;
    now.checked_sub(old).filter(|n| *n > 0)
}

impl Watch {
    fn note_events(&mut self, s: &Snapshot) {
        let buffer = s.buffer.as_ref();
        let coverage = s.collection.as_ref().map(|c| &c.coverage);
        let limits = s.limits.as_ref();
        let mut found = Vec::new();
        if let Some(n) = increase(buffer.map(|b| b.dropped), &mut self.seen.dropped) {
            found.push((
                "events_dropped",
                format!("{n} events could not be stored and were dropped."),
            ));
        }
        if let Some(n) = increase(coverage.map(|c| c.missing), &mut self.seen.missing) {
            found.push((
                "events_missing",
                format!("{n} requests were handled by the gateway and never recorded."),
            ));
        }
        if increase(limits.and_then(|l| l.evicted), &mut self.seen.evicted).is_some() {
            found.push((
                "quota_evictions",
                "The quota store is full. It forgets the least recently seen visitors, whose quotas start again.".into(),
            ));
        }
        if increase(limits.and_then(|l| l.started), &mut self.seen.started).is_some() {
            // Its counter starts again as well.
            self.seen.evicted = limits.and_then(|l| l.evicted);
            found.push((
                "quota_reset",
                "The quota store restarted. Every visitor quota started again.".into(),
            ));
        }
        for (condition, summary) in found {
            self.events.insert(condition, (s.measured, summary));
        }
        self.events
            .retain(|_, (at, _)| s.measured.saturating_sub(*at) < HOLD);
    }

    fn step(&mut self, s: &Snapshot) -> Vec<Change> {
        self.note_events(s);
        let found = lasting(s);
        self.streaks
            .retain(|condition, _| found.iter().any(|(c, _)| c == condition));
        let mut now: BTreeMap<_, _> = self
            .events
            .iter()
            .map(|(condition, (at, summary))| (*condition, (*at, summary.clone())))
            .collect();
        for (condition, summary) in found {
            let (streak, since) = self.streaks.entry(condition).or_insert((0, s.measured));
            *streak += 1;
            if *streak >= CONFIRM {
                now.insert(condition, (*since, summary));
            }
        }
        let mut changes = Vec::new();
        self.active.retain(|condition, warning| {
            let keep = now.contains_key(condition);
            if !keep {
                changes.push(Change {
                    firing: false,
                    warning: warning.clone(),
                });
            }
            keep
        });
        for (condition, (since, summary)) in now {
            match self.active.get_mut(condition) {
                Some(old) => old.summary = summary,
                None => {
                    let warning = Warning {
                        condition,
                        since,
                        summary,
                    };
                    self.active.insert(condition, warning.clone());
                    changes.push(Change {
                        firing: true,
                        warning,
                    });
                }
            }
        }
        changes
    }
}

fn payload(change: &Change, at: u64) -> Value {
    let w = &change.warning;
    let at = chrono::DateTime::from_timestamp(at as i64, 0).map(|t| t.to_rfc3339());
    json!({
        "event":"waf.system","id":format!("{}-{}",w.condition,w.since),"condition":w.condition,
        "state":if change.firing {"firing"} else {"resolved"},"at":at,"summary":w.summary
    })
}

pub fn metrics(active: &[Warning]) -> String {
    let mut out = String::new();
    for w in active {
        let _ = writeln!(out, "waf_warning{{condition=\"{}\"}} 1", w.condition);
    }
    out
}

// In memory only. Unlike incidents, a warning that this service cannot deliver before it
// stops is lost, but it stays in the container log.
async fn send(hook: monitoring::Hook, mut queue: mpsc::Receiver<Value>) {
    let (client, url) = hook;
    while let Some(body) = queue.recv().await {
        let body = body.to_string();
        let mut wait = Duration::from_secs(30);
        for round in 0..5 {
            if monitoring::deliver(&client, &url, &body).await {
                break;
            }
            eprintln!("Delivery failed for a system warning");
            if round < 4 {
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
        }
    }
}

pub fn start(
    app: App,
    active: watch::Sender<Vec<Warning>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let queue = monitoring::webhook("WAF_ALERT_WEBHOOK")?.map(|hook| {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(send(hook, rx));
        tx
    });
    tokio::spawn(async move {
        let mut watch = Watch::default();
        loop {
            tokio::time::sleep(INTERVAL).await;
            for change in watch.step(&resources::snapshot(&app).await) {
                let state = if change.firing { "Warning" } else { "Resolved" };
                eprintln!("{state}: {}", change.warning.summary);
                if let Some(queue) = &queue
                    && queue.try_send(payload(&change, now())).is_err()
                {
                    eprintln!("Too many undelivered system warnings");
                }
            }
            active.send_replace(watch.active.values().cloned().collect());
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirsox_agent::resources::{BufferStatus, Collection, Enforcement, Sample};
    use resources::StoreStats;

    fn healthy(at: u64) -> Snapshot {
        Snapshot {
            measured: at,
            postgres_seconds: Some(0.001),
            buffer: Some(BufferStatus {
                limit: 100,
                file_limit: 100,
                ..Default::default()
            }),
            collection: Some(Collection {
                probe: Some(at),
                ready: Some(true),
                ..Default::default()
            }),
            cache: Some(StoreStats::default()),
            limits: Some(StoreStats {
                evicted: Some(0),
                started: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn changes(watch: &mut Watch, s: &Snapshot) -> Vec<(&'static str, bool)> {
        watch
            .step(s)
            .iter()
            .map(|c| (c.warning.condition, c.firing))
            .collect()
    }

    #[test]
    fn an_outage_is_reported_once_and_resolved_once() {
        let mut watch = Watch::default();
        assert!(changes(&mut watch, &healthy(100)).is_empty());
        let down = |at| {
            let mut s = healthy(at);
            s.postgres_seconds = None;
            s.buffer.as_mut().unwrap().seconds_left = Some(3000);
            s.buffer.as_mut().unwrap().pending = 1;
            s
        };
        assert!(changes(&mut watch, &down(105)).is_empty());
        assert!(changes(&mut watch, &down(110)).is_empty());
        assert_eq!(changes(&mut watch, &down(115)), [("postgres", true)]);
        assert!(changes(&mut watch, &down(120)).is_empty());
        let active = &watch.active["postgres"];
        assert_eq!(active.since, 105);
        assert!(active.summary.contains("wait in the disk buffer"));
        assert!(active.summary.contains("about 50 minutes"));
        assert_eq!(changes(&mut watch, &healthy(125)), [("postgres", false)]);
        // A short interruption, such as a restart, does not alert.
        assert!(changes(&mut watch, &down(130)).is_empty());
        assert!(changes(&mut watch, &healthy(135)).is_empty());
    }

    #[test]
    fn a_filling_buffer_warns_before_it_is_full() {
        let mut watch = Watch::default();
        let filling = |at, files, left| {
            let mut s = healthy(at);
            let b = s.buffer.as_mut().unwrap();
            (b.files, b.seconds_left) = (files, left);
            s
        };
        for at in [100, 105, 110] {
            assert!(changes(&mut watch, &filling(at, 74, Some(901))).is_empty());
        }
        assert!(changes(&mut watch, &filling(115, 75, None)).is_empty());
        assert!(changes(&mut watch, &filling(120, 10, Some(900))).is_empty());
        assert_eq!(
            changes(&mut watch, &filling(125, 80, Some(60))),
            [("buffer", true)]
        );
        assert!(watch.active["buffer"].summary.contains("80% full"));
    }

    #[test]
    fn losses_and_quota_resets_are_events() {
        let mut watch = Watch::default();
        let mut s = healthy(100);
        s.buffer.as_mut().unwrap().dropped = 5;
        s.limits.as_mut().unwrap().evicted = Some(40);
        // Totals from before this service started are not news.
        assert!(changes(&mut watch, &s).is_empty());
        s.measured = 105;
        s.buffer.as_mut().unwrap().dropped = 8;
        assert_eq!(changes(&mut watch, &s), [("events_dropped", true)]);
        assert!(
            watch.active["events_dropped"]
                .summary
                .starts_with("3 events")
        );
        // A restart clears the eviction counter as well.
        s.measured = 110;
        s.limits.as_mut().unwrap().started = Some(108);
        s.limits.as_mut().unwrap().evicted = Some(0);
        assert_eq!(changes(&mut watch, &s), [("quota_reset", true)]);
        s.measured = 115;
        s.limits.as_mut().unwrap().evicted = Some(1);
        assert_eq!(changes(&mut watch, &s), [("quota_evictions", true)]);
        s.measured = 405;
        s.collection.as_mut().unwrap().probe = Some(405);
        assert_eq!(changes(&mut watch, &s), [("events_dropped", false)]);
    }

    #[test]
    fn each_dependency_has_its_own_warning() {
        let mut watch = Watch::default();
        let mut s = healthy(100);
        (s.cache, s.limits, s.buffer, s.collection) = (None, None, None, None);
        watch.step(&s);
        watch.step(&s);
        assert_eq!(
            changes(&mut watch, &s),
            [
                ("ban_store", true),
                ("collector", true),
                ("quota_store", true)
            ]
        );
        let text = metrics(&watch.active.values().cloned().collect::<Vec<_>>());
        assert!(text.contains("waf_warning{condition=\"quota_store\"} 1\n"));
    }

    #[test]
    fn a_held_list_warns_until_someone_decides() {
        let mut s = healthy(100);
        assert!(lasting(&s).is_empty());
        s.feeds_waiting = vec!["CINS Army".into()];
        let found = lasting(&s);
        assert_eq!(found[0].0, "ip_lists");
        assert!(found[0].1.contains("review: CINS Army."));
        s.feeds_waiting.clear();
        s.feeds_expired = vec!["Tor exits".into()];
        let found = lasting(&s);
        assert_eq!(found[0].0, "ip_lists_expired");
        assert!(found[0].1.contains("no visitor: Tor exits."));
    }

    #[test]
    fn a_certificate_warns_two_weeks_before_it_ends() {
        let summary = |left: i64| {
            let mut s = healthy(2_000_000);
            s.certificate_ends = Some(s.measured.saturating_add_signed(left));
            let found = lasting(&s);
            found.into_iter().map(|(_, text)| text).next()
        };
        let day = 86400;
        assert_eq!(summary(14 * day), None);
        for (left, text) in [
            (14 * day - 1, "ends in 13 days"),
            (day, "ends in a day"),
            (day - 1, "ends today"),
            (0, "has ended"),
            (-9 * day, "has ended"),
        ] {
            let summary = summary(left).unwrap();
            assert!(summary.contains(text), "{summary}");
        }
    }

    #[test]
    fn exceptions_that_are_behind_warn_unless_the_gateway_is_away() {
        let behind = |at, ready| {
            let mut s = healthy(at);
            s.collection.as_mut().unwrap().ready = Some(ready);
            s.agent = Some(Sample {
                at,
                enforcement: Some(Enforcement {
                    exceptions_behind: true,
                    ..Default::default()
                }),
                ..Default::default()
            });
            s
        };
        for (ready, condition) in [(true, "crs_exceptions"), (false, "gateway")] {
            let mut watch = Watch::default();
            changes(&mut watch, &behind(100, ready));
            changes(&mut watch, &behind(105, ready));
            assert_eq!(
                changes(&mut watch, &behind(110, ready)),
                [(condition, true)]
            );
        }
    }

    #[tokio::test]
    async fn the_webhook_receives_the_warning() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (tx, mut received) = mpsc::channel(2);
        let receiver = Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<Value>| {
                let tx = tx.clone();
                async move { tx.send(body).await.unwrap() }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, receiver).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (queue, rx) = mpsc::channel(2);
        tokio::spawn(send((client, url.parse().unwrap()), rx));
        let change = Change {
            firing: true,
            warning: Warning {
                condition: "postgres",
                since: 105,
                summary: "PostgreSQL does not answer.".into(),
            },
        };
        queue.send(payload(&change, 0)).await.unwrap();
        assert_eq!(
            received.recv().await.unwrap(),
            json!({
                "event":"waf.system","id":"postgres-105","condition":"postgres","state":"firing",
                "at":"1970-01-01T00:00:00+00:00","summary":"PostgreSQL does not answer."
            })
        );
    }
}
