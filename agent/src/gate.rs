//! Bound enforcement work independently of readiness and management requests.
use mirsox_agent::resources::Enforcement;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::timeout,
};

/// One call to a Redis store. A cancelled call has no result to record.
#[derive(Default)]
pub struct Call {
    elapsed: Option<Duration>,
    failed: bool,
}

impl Call {
    pub async fn time<T, E>(&mut self, call: impl Future<Output = Result<T, E>>) -> Result<T, E> {
        let start = Instant::now();
        let result = call.await;
        self.elapsed = Some(start.elapsed());
        self.failed = result.is_err();
        result
    }
}

#[derive(Default)]
pub struct Calls {
    pub total: Option<Duration>,
    pub cache: Call,
    pub limits: Call,
}

pub struct Gate {
    slots: Semaphore,
    waiting: Semaphore,
    totals: Mutex<Enforcement>,
}

impl Gate {
    pub fn configured() -> Result<Self, mirsox_agent::ServiceError> {
        fn limit(
            name: &str,
            default: usize,
            min: usize,
        ) -> Result<usize, mirsox_agent::ServiceError> {
            let n = match std::env::var(name) {
                Ok(raw) => raw.parse()?,
                Err(std::env::VarError::NotPresent) => default,
                Err(e) => return Err(e.into()),
            };
            if !(min..=65536).contains(&n) {
                return Err(format!("{name} must be between {min} and 65536").into());
            }
            Ok(n)
        }
        Ok(Self::new(
            limit("WAF_CHECK_LIMIT", 256, 1)?,
            limit("WAF_QUEUE_LIMIT", 64, 0)?,
        ))
    }

    fn new(limit: usize, queue_limit: usize) -> Self {
        Self {
            slots: Semaphore::new(limit),
            waiting: Semaphore::new(queue_limit),
            totals: Mutex::new(Enforcement {
                limit,
                queue_limit,
                ..Default::default()
            }),
        }
    }

    pub fn saturated(&self) -> bool {
        self.slots.available_permits() == 0
    }

    pub async fn enter(&self) -> Result<SemaphorePermit<'_>, &'static str> {
        if let Ok(permit) = self.slots.try_acquire() {
            return Ok(permit);
        }
        // Both permits release automatically on cancellation or timeout.
        let _place = self.waiting.try_acquire().map_err(|_| "queue-full")?;
        timeout(Duration::from_millis(10), self.slots.acquire())
            .await
            .map_err(|_| "queue-timeout")?
            .map_err(|_| "queue-full")
    }

    pub fn record(
        &self,
        started: Instant,
        entered: Option<Instant>,
        calls: &Calls,
        failure: Option<&str>,
    ) {
        let end = Instant::now();
        let mut s = self.totals.lock().unwrap();
        if let Some(at) = entered {
            s.wait.add(at.duration_since(started));
            s.execution.add(end.duration_since(at));
        }
        if let Some(elapsed) = calls.total {
            s.redis.add(elapsed);
        }
        if let Some(elapsed) = calls.cache.elapsed {
            s.cache.add(elapsed);
        }
        if let Some(elapsed) = calls.limits.elapsed {
            s.limits.add(elapsed);
        }
        s.cache_errors += u64::from(calls.cache.failed);
        s.limits_errors += u64::from(calls.limits.failed);
        match failure {
            Some("queue-full") => s.full += 1,
            Some("queue-timeout") => s.queue_timeouts += 1,
            Some("agent-timeout") => s.timeouts += 1,
            Some("redis-error") => s.redis_errors += 1,
            Some("invalid-check") => s.invalid += 1,
            _ => {}
        }
    }

    pub fn snapshot(&self) -> Enforcement {
        let mut s = self.totals.lock().unwrap().clone();
        s.active = s.limit - self.slots.available_permits();
        s.queued = s.queue_limit - self.waiting.available_permits();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_queue_and_cancellation_release_capacity() {
        let gate = Gate::new(1, 1);
        let slot = gate.enter().await.unwrap();
        let mut queued = Box::pin(gate.enter());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(queued.as_mut().poll(&mut cx).is_pending());
        assert_eq!(gate.snapshot().queued, 1);
        assert_eq!(gate.enter().await.unwrap_err(), "queue-full");
        drop(queued);
        assert_eq!(gate.snapshot().queued, 0);
        assert_eq!(gate.enter().await.unwrap_err(), "queue-timeout");
        assert_eq!(gate.snapshot().queued, 0);
        drop(slot);
        let _next = gate.enter().await.unwrap();
        assert_eq!(gate.snapshot().active, 1);
    }

    #[tokio::test]
    async fn stores_are_measured_separately() {
        let gate = Gate::new(1, 0);
        let mut calls = Calls::default();
        calls.cache.time(async { Ok::<_, ()>(1) }).await.unwrap();
        calls
            .limits
            .time(async { Err::<(), _>(()) })
            .await
            .unwrap_err();
        let now = Instant::now();
        gate.record(now, Some(now), &calls, Some("redis-error"));
        gate.record(now, None, &Calls::default(), Some("queue-full"));
        let s = gate.snapshot();
        assert_eq!((s.cache.count, s.limits.count, s.redis.count), (1, 1, 0));
        assert_eq!((s.cache_errors, s.limits_errors, s.redis_errors), (0, 1, 1));
    }

    #[tokio::test]
    async fn zero_queue_fails_closed_when_busy() {
        let gate = Gate::new(1, 0);
        let _slot = gate.enter().await.unwrap();
        assert_eq!(gate.enter().await.unwrap_err(), "queue-full");
    }
}
