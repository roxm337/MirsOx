//! Container scope only. Missing cgroup v2 counters stay unknown.
use serde::{Deserialize, Serialize};
use std::{
    fs,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Sample {
    pub at: u64,
    pub cpu_cores: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<Enforcement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Gateway>,
}

/// Upper bounds of the histogram, in microseconds. Slower observations only count in total.
pub const BOUNDS: [u64; 12] = [
    250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 300_000, 1_000_000, 5_000_000,
];

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Timing {
    pub count: u64,
    pub micros: u64,
    /// Observations per bound, not cumulative.
    #[serde(default)]
    pub buckets: [u64; BOUNDS.len()],
}

impl Timing {
    pub fn add(&mut self, duration: std::time::Duration) {
        let micros = duration.as_micros() as u64;
        self.count += 1;
        self.micros = self.micros.saturating_add(micros);
        if let Some(i) = BOUNDS.iter().position(|bound| micros <= *bound) {
            self.buckets[i] += 1;
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Enforcement {
    pub limit: usize,
    pub queue_limit: usize,
    pub active: usize,
    pub queued: usize,
    pub wait: Timing,
    pub execution: Timing,
    pub redis: Timing,
    // The same calls for each store. Both run at once on most routes.
    #[serde(default)]
    pub cache: Timing,
    #[serde(default)]
    pub limits: Timing,
    #[serde(default)]
    pub cache_errors: u64,
    #[serde(default)]
    pub limits_errors: u64,
    /// The gateway still runs former CRS exceptions, long after the policy changed.
    #[serde(default)]
    pub exceptions_behind: bool,
    pub full: u64,
    pub queue_timeouts: u64,
    pub timeouts: u64,
    pub redis_errors: u64,
    pub invalid: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Gateway {
    pub request: Timing,
    pub authorization: Timing,
    pub outside_agent: Timing,
    pub origin: Timing,
    pub remaining: Timing,
    pub timeouts: u64,
    pub connection_errors: u64,
}

#[derive(Default)]
pub struct Meter(Option<(Instant, u64)>);

fn counter(file: &str) -> Option<u64> {
    fs::read_to_string(file).ok()?.trim().parse().ok()
}

impl Meter {
    fn rate(&mut self, now: Instant, usage: u64) -> Option<f64> {
        let (before, previous) = self.0.replace((now, usage))?;
        let micros = now.checked_duration_since(before)?.as_micros();
        if micros == 0 {
            return None;
        }
        Some(usage.checked_sub(previous)? as f64 / micros as f64)
    }
    pub fn sample(&mut self) -> Sample {
        let cpu_cores = fs::read_to_string("/sys/fs/cgroup/cpu.stat")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("usage_usec ")?.parse().ok())
            })
            .and_then(|usage| self.rate(Instant::now(), usage));
        Sample {
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            cpu_cores,
            memory_bytes: counter("/sys/fs/cgroup/memory.current"),
            limit_bytes: counter("/sys/fs/cgroup/memory.max"),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn handles_multiple_cores_and_reset() {
        let mut meter = Meter::default();
        let t = Instant::now();
        assert_eq!(meter.rate(t, 500), None);
        assert_eq!(meter.rate(t + Duration::from_secs(2), 3_000_500), Some(1.5));
        assert_eq!(meter.rate(t + Duration::from_secs(4), 1), None);
        assert_eq!(meter.rate(t + Duration::from_secs(6), 1), Some(0.0));
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BufferStatus {
    pub at: u64,
    pub bytes: u64,
    pub limit: u64,
    pub files: u64,
    pub file_limit: u64,
    pub pending: u64,
    pub replayed: u64,
    pub dropped: u64,
    pub errors: u64,
    /// When the oldest waiting event happened.
    pub oldest: Option<u64>,
    /// Estimated time until the buffer is full. Unknown while it is draining.
    pub seconds_left: Option<u64>,
}

/// A period with traffic that is missing from the stored events.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Gap {
    pub from: u64,
    pub to: u64,
    pub cause: Cause,
    /// Zero when the number is unknown.
    pub events: u64,
    /// Empty when any site can be affected.
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// nginx finished these requests, but their records never reached the collector.
    NotReceived,
    /// The collector was away while the gateway restarted, so nothing can be compared.
    Unverified,
    BufferFull,
    DiskError,
    Expired,
    Unreadable,
    Refused,
}

/// Records that reached the collector and were not stored.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Discarded {
    pub oversized: u64,
    pub malformed: u64,
    pub unknown_site: u64,
    pub duplicate: u64,
}

/// How complete the stored events are. The collector writes this to the buffer volume, so
/// it stays readable while PostgreSQL is down.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Collection {
    pub probe: Option<u64>,
    pub ready: Option<bool>,
    pub coverage: Coverage,
    pub discarded: Discarded,
    pub evidence_pending: u64,
    pub evidence_dropped: u64,
    /// Requests refused by CRS inspection and stored without the rule that refused them.
    pub evidence_missing: u64,
    pub gateway_errors: u64,
    /// The heartbeat sample, for when PostgreSQL cannot carry it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample: Option<Sample>,
    pub gaps: Vec<Gap>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CollectorStatus {
    #[serde(flatten)]
    pub buffer: BufferStatus,
    /// Absent in files from earlier versions.
    #[serde(default)]
    pub collection: Option<Collection>,
}

/// Compares nginx's own request counter with the records received. nginx keeps the counter
/// in memory and the readiness probe carries it, so a lost record cannot hide itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coverage {
    /// Finished requests according to nginx, over all gateway restarts.
    pub requests: u64,
    pub received: u64,
    pub missing: u64,
    epoch: u64,
    counted: u64,
    seen: u64,
    seen_at_probe: u64,
    behind: u64,
    lost: u64,
    clean: u64,
    noticed: u64,
    last: u64,
    // Not saved, so that a restarted collector knows that it was away.
    #[serde(skip)]
    present: bool,
}

// Longer than any normal pause between probes, including a gateway restart.
const SILENCE: u64 = 30;

impl Coverage {
    pub fn record(&mut self) {
        self.seen += 1;
        self.received += 1;
    }

    /// `epoch` identifies the nginx process, whose counter starts at zero.
    pub fn probe(&mut self, epoch: u64, count: u64, now: u64) -> Option<Gap> {
        let mut gap = None;
        // nginx updates its totals one after another, so the same process can report a little
        // less than before. Taking that for a restart would count its requests twice.
        let count = if epoch == self.epoch {
            count.max(self.counted)
        } else {
            count
        };
        if epoch != self.epoch {
            // While this process was here, a silent gateway means that there were no requests.
            if self.last > 0 && !self.present && now.saturating_sub(self.last) > SILENCE {
                gap = Some(Gap {
                    from: self.last,
                    to: now,
                    cause: Cause::Unverified,
                    events: 0,
                    sites: Vec::new(),
                });
            }
            // Records since the last probe can belong to either process.
            self.seen = (self.seen - self.seen_at_probe).min(count);
            (self.epoch, self.counted, self.behind, self.lost) = (epoch, 0, 0, 0);
            self.clean = if self.last > 0 { self.last } else { now };
        }
        self.requests += count - self.counted;
        self.counted = count;
        self.seen_at_probe = self.seen;
        self.last = now;
        self.present = true;
        let behind = count.saturating_sub(self.seen);
        // A record can still be on its way. Only a shortfall that lasts is a loss.
        let confirmed = behind.min(self.behind);
        if confirmed > self.lost {
            gap = Some(Gap {
                from: self.clean,
                to: self.noticed,
                cause: Cause::NotReceived,
                events: confirmed - self.lost,
                sites: Vec::new(),
            });
            self.missing += confirmed - self.lost;
            self.lost = confirmed;
            self.clean = self.noticed;
        }
        if behind <= self.lost {
            self.clean = now;
        } else if self.behind <= self.lost {
            self.noticed = now;
        }
        self.behind = behind;
        gap
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn receive(c: &mut Coverage, n: u64) {
        (0..n).for_each(|_| c.record());
    }

    #[test]
    fn lost_records_are_counted_with_their_time_range() {
        let mut c = Coverage::default();
        assert_eq!(c.probe(7, 0, 100), None);
        receive(&mut c, 10);
        assert_eq!(c.probe(7, 10, 105), None);
        // Four of ten records are lost between these probes.
        receive(&mut c, 6);
        assert_eq!(c.probe(7, 20, 110), None);
        let gap = c.probe(7, 20, 115).unwrap();
        assert_eq!((gap.from, gap.to, gap.events), (105, 110, 4));
        assert_eq!(gap.cause, Cause::NotReceived);
        assert_eq!(c.probe(7, 20, 120), None);
        assert_eq!((c.requests, c.received, c.missing), (20, 16, 4));
        // Continuous losses extend from the end of the previous range.
        for (count, at) in [(21, 125), (22, 130), (22, 135)] {
            c.probe(7, count, at);
        }
        assert_eq!(c.missing, 6);
    }

    #[test]
    fn late_records_and_new_ones_are_not_losses() {
        let mut c = Coverage::default();
        c.probe(7, 0, 100);
        assert_eq!(c.probe(7, 5, 105), None);
        receive(&mut c, 5);
        assert_eq!(c.probe(7, 5, 110), None);
        // More records than nginx had counted when the probe was sent.
        receive(&mut c, 8);
        assert_eq!(c.probe(7, 10, 115), None);
        assert_eq!(c.probe(7, 13, 120), None);
        assert_eq!(c.missing, 0);
    }

    #[test]
    fn a_lower_count_of_the_same_process_is_not_a_restart() {
        let mut c = Coverage::default();
        c.probe(7, 0, 100);
        receive(&mut c, 50);
        assert_eq!(c.probe(7, 50, 105), None);
        assert_eq!(c.probe(7, 48, 110), None);
        receive(&mut c, 2);
        assert_eq!(c.probe(7, 52, 115), None);
        assert_eq!(c.probe(7, 52, 120), None);
        assert_eq!((c.requests, c.received, c.missing), (52, 52, 0));
        // A loss after that still shows.
        assert_eq!(c.probe(7, 55, 125), None);
        assert_eq!(c.probe(7, 55, 130).unwrap().events, 3);
    }

    #[test]
    fn restarts_start_a_new_comparison() {
        let mut c = Coverage::default();
        c.probe(7, 0, 100);
        receive(&mut c, 50);
        c.probe(7, 50, 105);
        receive(&mut c, 3);
        assert_eq!(c.probe(8, 3, 112), None);
        assert_eq!(c.probe(8, 3, 117), None);
        assert_eq!((c.requests, c.missing), (53, 0));
        // The collector missed 20 requests while it was away, then restored its state.
        let saved = serde_json::to_vec(&c).unwrap();
        let mut c: Coverage = serde_json::from_slice(&saved).unwrap();
        assert_eq!(c.probe(8, 23, 200), None);
        let gap = c.probe(8, 23, 205).unwrap();
        assert_eq!((gap.from, gap.to, gap.events), (117, 200, 20));
        // Only the gateway was away, so there was nothing to miss.
        assert_eq!(c.probe(9, 0, 300), None);
        // Both were away. The old counter is gone, so only the period is known.
        let saved = serde_json::to_vec(&c).unwrap();
        let mut c: Coverage = serde_json::from_slice(&saved).unwrap();
        let gap = c.probe(10, 0, 400).unwrap();
        assert_eq!((gap.from, gap.to, gap.events), (300, 400, 0));
        assert_eq!(gap.cause, Cause::Unverified);
    }
}
