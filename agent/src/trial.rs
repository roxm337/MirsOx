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

    pub fn report(&self) -> Value {
        json!({"token":self.token,"skipped":self.counts.skipped.load(Relaxed),
            "totals":*self.counts.totals.lock().unwrap()})
    }
}
