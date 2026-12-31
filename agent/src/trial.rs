//! Only aggregate counts leave the agent. Never wait for a statistics reader.
use mirsox_agent::rules::Rule;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

#[derive(Deserialize)]
pub struct Trial {
    #[serde(default)]
    pub canary: bool,
    pub token: String,
    pub ends: u64,
    pub rules: Vec<Rule>,
    #[serde(skip)]
    pub counts: Arc<Counts>,
}

#[derive(Default, Serialize)]
struct Totals {
    sampled: u64,
    matches: BTreeMap<String, u64>,
    routes: BTreeMap<String, u64>,
}

#[derive(Default)]
pub struct Counts {
    until: AtomicU64,
    paused: std::sync::OnceLock<&'static str>,
    enforced: AtomicU64,
    skipped: AtomicU64,
    totals: Mutex<Totals>,
}

impl Trial {
    pub fn record(&self, route: &str, result: Option<Option<&Rule>>) {
        let (Some(found), Ok(mut totals)) = (result, self.counts.totals.try_lock()) else {
            self.counts.skipped.fetch_add(1, Relaxed);
            return;
        };
        totals.sampled += 1;
        if let Some(rule) = found {
            *totals.matches.entry(rule.id.clone()).or_default() += 1;
            *totals.routes.entry(route.to_owned()).or_default() += 1;
        }
    }

    pub fn pause(&self, reason: &'static str) {
        if self.canary {
            let _ = self.counts.paused.set(reason);
        }
    }

    pub fn active(&self, now: u64) -> bool {
        let until = self.counts.until.load(Relaxed);
        self.canary && self.counts.paused.get().is_none() && now < self.ends && now < until
    }

    pub fn enforce(&self) {
        self.counts.enforced.fetch_add(1, Relaxed);
    }

    // A lease can only narrow a signed canary. Never read files in a request.
    pub async fn refresh(&self, now: u64) {
        if !self.canary || self.counts.paused.get().is_some() || self.ends <= now {
            return;
        }
        let old = self.counts.until.load(Relaxed);
        if old != 0 && old <= now {
            self.pause("Health lease expired");
            return;
        }
        let path = format!("/state/canary-{}.json", self.token);
        let until = tokio::fs::read(path)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<u64>(&bytes).ok())
            .unwrap_or(0);
        if until <= now || until > now + 10 {
            self.pause("Health checks failed or stopped");
        } else {
            self.counts.until.store(until, Relaxed);
        }
    }

    pub fn report(&self, now: u64) -> Value {
        json!({"at":now,"active":self.active(now),"paused":self.counts.paused.get(),"enforced":self.counts.enforced.load(Relaxed),"token":self.token,"skipped":self.counts.skipped.load(Relaxed),
            "totals":*self.counts.totals.lock().unwrap()})
    }
}
