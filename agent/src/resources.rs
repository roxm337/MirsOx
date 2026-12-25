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

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Timing {
    pub count: u64,
    pub micros: u64,
}

impl Timing {
    pub fn add(&mut self, duration: std::time::Duration) {
        self.count += 1;
        self.micros = self.micros.saturating_add(duration.as_micros() as u64);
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
pub struct BufferStatus {
    pub at: u64,
    pub bytes: u64,
    pub limit: u64,
    pub pending: u64,
    pub replayed: u64,
    pub dropped: u64,
    pub errors: u64,
}
