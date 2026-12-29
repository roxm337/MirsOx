//! Intended ingress contract. This describes configuration, never live decisions.
use super::{Origin, Site};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// The unit test below compares these lists with the gateway files. The image has no
// copy of them, and demo/ingress_config.py checks the running gateway.
pub const FORWARD: &[&str] = &["burst", "connections", "crs", "agent"];
const VERIFICATION: &[&str] = &["post", "burst", "1k_limit", "crs"];
const SITE: &[&str] = &["sni", "host", "path"];

pub fn manifest(generation: &str, nginx: &str, sites: Vec<Value>) -> Value {
    json!({
        "schema": 1,
        "generation": generation,
        "sites_conf_sha256": format!("{:x}", Sha256::digest(nginx.as_bytes())),
        "listeners": [
            {"bind":"8443", "class":"default_reject", "owner":"gateway", "action":"reject_handshake_or_421"},
            {"bind":"[::]:8443", "class":"default_reject", "owner":"gateway", "action":"reject_handshake_or_421", "requires":"ipv6"},
            {"bind":"8080", "match":"^~ /.well-known/acme-challenge/", "class":"certificate_challenge", "owner":"gateway", "action":"static_file"},
            {"bind":"8080", "match":"/", "class":"local_reject", "owner":"gateway", "action":"421"},
            {"bind":"[::]:8080", "class":"default_reject", "owner":"gateway", "action":"421", "requires":"ipv6"},
            {"bind":"127.0.0.1:8090", "match":"= /ready", "class":"health", "owner":"agent", "action":"check_generation"},
            {"bind":"127.0.0.1:8090", "match":"= /status", "class":"health", "owner":"gateway", "action":"request_counter"},
            {"bind":"127.0.0.1:8090", "match":"/", "class":"local_reject", "owner":"gateway", "action":"404"}
        ],
        "protocols": ["http/1.1", "h2"],
        // Port 80 of each site. No request there reaches an application.
        "http": [
            {"match":"^~ /.well-known/acme-challenge/", "class":"certificate_challenge", "owner":"gateway", "action":"static_file"},
            {"match":"/", "class":"redirect", "owner":"gateway", "action":"308"}
        ],
        "per_site": [
            {"match":"= /_waf_check", "class":"internal", "owner":"agent", "action":"policy_decision"},
            {"match":"= /_waf_verify", "class":"verification", "owner":"agent", "action":"verify_ticket", "checks":VERIFICATION},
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
        "checks":SITE,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn read(name: &str) -> String {
        std::fs::read_to_string(format!("{}/../gateway/{name}", env!("CARGO_MANIFEST_DIR")))
            .unwrap()
    }

    // Lines from the opening line to the closing brace at the same depth.
    fn block<'a>(text: &'a str, open: &str) -> &'a str {
        let start = text.find(open).unwrap_or_else(|| panic!("{open}"));
        let mut depth = 0;
        for (i, c) in text[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' if depth == 1 => return &text[start..start + i],
                '}' => depth -= 1,
                _ => {}
            }
        }
        panic!("Unclosed {open}")
    }

    fn controls(text: &str) -> Vec<&'static str> {
        [
            ("if ($request_method != POST) ", "post"),
            ("limit_req zone=visitor", "burst"),
            ("limit_conn connections ", "connections"),
            ("client_max_body_size 1k;", "1k_limit"),
            ("auth_request /_waf_check;", "agent"),
            ("if ($ssl_server_name != ", "sni"),
            ("if ($http_host !~* ", "host"),
            ("if ($ambiguous) ", "path"),
        ]
        .into_iter()
        .filter(|(directive, _)| text.lines().any(|l| l.trim_start().starts_with(directive)))
        .map(|(_, name)| name)
        // Inspection is on unless a block turns it off.
        .chain((!text.contains("modsecurity off;")).then_some("crs"))
        .collect()
    }

    fn same(declared: &[&str], text: &str) {
        let (mut declared, mut actual) = (declared.to_vec(), controls(text));
        declared.sort();
        actual.sort();
        assert_eq!(declared, actual);
    }

    #[test]
    fn declared_controls_match_the_gateway_files() {
        let (route, site) = (include_str!("route.conf"), include_str!("site.conf"));
        same(FORWARD, &format!("{route}{}", read("forward.inc")));
        same(VERIFICATION, block(site, "location = /_waf_verify"));
        let guard = &site[site.find("listen 8443").unwrap()..site.find("location ").unwrap()];
        same(&[SITE, &["crs"]].concat(), guard);
    }

    #[test]
    fn declared_handlers_match_the_gateway_files() {
        let manifest = manifest("", "", Vec::new());
        let names = |text: &str| -> Vec<String> {
            text.lines()
                .filter_map(|l| l.trim_start().strip_prefix("location "))
                .filter_map(|l| Some(l.split_once(" {")?.0.into()))
                .collect()
        };
        let declared = |key: &str, bind: Option<&str>| -> Vec<String> {
            let entries = manifest[key].as_array().unwrap().iter();
            entries
                .filter(|e| bind.is_none_or(|b| e["bind"] == b))
                .filter_map(|e| Some(e["match"].as_str()?.into()))
                .collect()
        };
        let site = format!("{}{}", include_str!("site.conf"), read("refused.inc"));
        assert_eq!(names(&site), declared("per_site", None));
        let health = include_str!("health.conf");
        assert!(health.contains("listen 127.0.0.1:8090;"));
        assert_eq!(names(health), declared("listeners", Some("127.0.0.1:8090")));
        let template = read("default.conf.template");
        let default = block(&template, "server {\n    listen 8443 ssl default_server;");
        assert!(default.contains("ssl_reject_handshake on;"));
        assert!(default.contains("return 421;") && names(default).is_empty());
        let plain = block(&template, "server {\n    listen 8080 default_server;");
        assert_eq!(names(plain), declared("listeners", Some("8080")));
        assert_eq!(template.matches("server {\n").count(), 2);
        assert_eq!(names(include_str!("http.conf")), declared("http", None));
    }
}
