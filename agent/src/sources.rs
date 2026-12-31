//! The registry of public IP lists. The control service downloads them, and the agent
//! needs to know which of them only repeat another one.
use crate::Group;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub label: String,
    pub group: Group,
    pub url: String,
    pub interval: u64,
    pub minimum: usize,
    pub family: Option<u8>,
    pub format: String,
    pub publisher: String,
    pub home: String,
    /// Only where the publisher names one next to the data.
    pub license: Option<String>,
    /// Registered lists that this one republishes.
    pub includes: Vec<String>,
}

pub static SOURCES: LazyLock<BTreeMap<String, Source>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../sources.json")).expect("valid feed registry")
});

/// How many publishers list an address on their own. A list that republishes another
/// match adds nothing, and neither does a second list of the same publisher.
pub fn publishers(names: &[&str]) -> usize {
    let mut found = BTreeSet::new();
    for name in names {
        match SOURCES.get(*name) {
            Some(s) if s.includes.iter().any(|copy| names.contains(&copy.as_str())) => {}
            Some(s) => {
                found.insert(s.publisher.as_str());
            }
            None => {
                found.insert(name);
            }
        }
    }
    found.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_names_only_its_own_lists() {
        for (name, source) in SOURCES.iter() {
            for copy in &source.includes {
                assert_eq!(SOURCES[copy].group, source.group, "{name}");
                assert!(SOURCES[copy].includes.is_empty(), "{name}");
            }
            assert!(source.home.starts_with("https://") && !source.publisher.is_empty());
        }
    }

    #[test]
    fn copies_are_not_confirmations() {
        for (names, count) in [
            (&[][..], 0),
            (&["ipsum"], 1),
            (&["ipsum", "blocklist"], 1),
            (&["ipsum", "blocklist", "et"], 2),
            (&["ipsum", "abusers"], 2),
            (&["socks", "web"], 1),
            (&["greensnow", "cins", "unregistered"], 3),
        ] {
            assert_eq!(publishers(names), count, "{names:?}");
        }
    }
}
