//! Intended ingress contract. This describes configuration, never live decisions.
use super::{Origin, Site};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn manifest(generation: &str, nginx: &str, sites: Vec<Value>) -> Value {
    json!({
        "schema": 1,
        "generation": generation,
        "sites_conf_sha256": format!("{:x}", Sha256::digest(nginx.as_bytes())),
        "listeners": [
            {"bind":"8443", "class":"default_reject", "owner":"gateway", "action":"reject_handshake_or_421"},
            {"bind":"[::]:8443", "class":"default_reject", "owner":"gateway", "action":"reject_handshake_or_421", "requires":"ipv6"},
            {"bind":"127.0.0.1:8090", "match":"= /ready", "class":"health", "owner":"agent", "action":"check_generation"},
            {"bind":"127.0.0.1:8090", "match":"/", "class":"local_reject", "owner":"gateway", "action":"404"}
        ],
        "protocols": ["http/1.1", "h2"],
        "per_site": [
            {"match":"= /_waf_check", "class":"internal", "owner":"agent", "action":"policy_decision"},
            {"match":"= /_waf_verify", "class":"verification", "owner":"agent", "action":"verify_ticket", "checks":["post","burst","1k_limit"]},
            {"match":"@refused", "class":"error", "owner":"gateway", "action":"refuse_or_challenge"},
            {"match":"@unavailable", "class":"error", "owner":"gateway", "action":"503"},
            {"match":"@unverified", "class":"error", "owner":"gateway", "action":"403"}
        ],
        "sites":sites
    })
}

pub fn binding(site: &Site, origin: &Origin, parameters: bool, locations: Vec<Value>) -> Value {
    let mut value = json!({
        "site":site.id, "host":site.host,
        "origin":origin.describe(),
        "client_identity":if site.client_ip.is_some() {"trusted_proxy"} else {"peer"},
        "path_parameters":parameters,
        "checks":["sni","host","path"],
        "locations":locations
    });
    if let Some(limits) = site.client_limits {
        value["client_limits"] = json!(limits);
    }
    if !site.paths.is_default() {
        value["paths"] = json!(site.paths);
    }
    value
}
