//! Which IP lists match the visitors of each site. Counts only, since the agent started.
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

#[derive(Clone, Copy, Default)]
struct Count {
    matched: u64,
    alone: u64,
}

#[derive(Default)]
pub struct Hits(Mutex<HashMap<String, BTreeMap<String, Count>>>);

impl Hits {
    /// `groups` holds the lists that matched one request, one entry per filter.
    pub fn record(&self, site: &str, groups: &[Vec<&str>]) {
        if groups.is_empty() {
            return;
        }
        let mut sites = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let counts = sites.entry(site.into()).or_default();
        for group in groups {
            for name in group {
                let count = counts.entry((*name).into()).or_default();
                count.matched += 1;
                count.alone += u64::from(group.len() == 1);
            }
        }
    }

    pub fn report(&self, site: &str, since: u64) -> Value {
        let sites = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let counts = sites.get(site).into_iter().flatten();
        let sources: BTreeMap<_, _> = counts
            .map(|(name, c)| (name, json!({"matched":c.matched,"alone":c.alone})))
            .collect();
        json!({"since":since,"sources":sources})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_are_counted_per_site_and_filter() {
        let hits = Hits::default();
        hits.record("shop", &[vec!["tor"], vec!["cins", "ipsum"]]);
        hits.record("shop", &[vec!["cins"]]);
        hits.record("blog", &[]);
        assert_eq!(
            hits.report("shop", 7),
            json!({"since":7,"sources":{
                "cins":{"matched":2,"alone":1},
                "ipsum":{"matched":1,"alone":0},
                "tor":{"matched":1,"alone":1}
            }})
        );
        assert_eq!(hits.report("blog", 7)["sources"], json!({}));
    }
}
