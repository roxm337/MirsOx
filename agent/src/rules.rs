//! Ordered, site-local firewall rules. Only metadata is evaluated.
use crate::{Group, Site};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::LazyLock};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Observe,
    Monitor,
    Block,
    Except,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub action: Action,
    pub route: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub network: Option<IpNet>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept: Option<String>,
    pub user_agent: Option<String>,
    pub bot_source: Option<String>,
    pub except: Option<Group>,
    pub owner: Option<String>,
    pub expires: Option<u64>,
}

impl Rule {
    pub fn applies_to(&self, route: &str, method: &str, now: u64) -> bool {
        self.expires.is_none_or(|end| now < end)
            && self.route.as_deref().is_none_or(|r| r == route)
            && self.method.as_deref().is_none_or(|m| m == method)
    }
}

static IDS: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[a-z][a-z0-9-]{0,31}$").unwrap());
static SOURCES: LazyLock<serde_json::Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../sources.json")).unwrap());

pub fn is_crawler(name: &str) -> bool {
    !name.is_empty() && name != "-" && SOURCES[name]["group"] == "bots"
}

pub fn validate(rules: &[Rule], site: &Site) -> Result<(), &'static str> {
    if rules.len() > 64 {
        return Err("Maximum 64 firewall rules per site");
    }
    let mut seen = HashSet::new();
    for rule in rules {
        if !IDS.is_match(&rule.id) || !seen.insert(&rule.id) {
            return Err("Use unique lowercase rule IDs up to 32 characters");
        }
        if rule
            .route
            .as_ref()
            .is_some_and(|r| !site.routes.iter().any(|route| &route.id == r))
        {
            return Err("Unknown firewall rule route");
        }
        if rule.method.as_deref().is_some_and(|m| {
            !matches!(
                m,
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            )
        }) {
            return Err("Unknown firewall rule method");
        }
        if rule
            .path
            .as_ref()
            .is_some_and(|p| p.ends_with('/') || !crate::paths::valid(p))
        {
            return Err("Use a path like /admin without a query or trailing slash");
        }
        if rule.network.is_some_and(|n| {
            n.addr() != n.network() || n.addr() != n.addr().to_canonical() || n.prefix_len() == 0
        }) {
            return Err("Use a canonical client network with a nonzero prefix");
        }
        if rule
            .bot_source
            .as_ref()
            .is_some_and(|name| !is_crawler(name))
        {
            return Err("Unknown crawler IP source");
        }
        if let Some(code) = &rule.country {
            if !site.geo.country {
                return Err("Country database unavailable");
            }
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err("Use a two-letter uppercase country code");
            }
        }
        if let Some(asn) = rule.asn {
            if !site.geo.asn {
                return Err("ASN database unavailable");
            }
            if asn == 0 {
                return Err("ASN must be positive");
            }
        }
        if rule.user_agent.as_ref().is_some_and(|v| {
            v.trim().is_empty() || v.len() > 128 || !v.bytes().all(|c| (32..=126).contains(&c))
        }) {
            return Err("Use 1–128 printable ASCII characters for User-Agent");
        }
        if rule.action == Action::Monitor && (rule.network.is_none() || rule.user_agent.is_none()) {
            return Err("Monitoring identities require a client CIDR and User-Agent");
        }
        for media in [&rule.content_type, &rule.accept].into_iter().flatten() {
            let valid = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
            };
            if media.len() > 128
                || !media
                    .split_once('/')
                    .is_some_and(|(a, b)| valid(a) && valid(b))
            {
                return Err("Use an explicit media type such as application/json");
            }
        }
        if rule.route.is_none()
            && rule.content_type.is_none()
            && rule.accept.is_none()
            && rule.method.is_none()
            && rule.country.is_none()
            && rule.asn.is_none()
            && rule.network.is_none()
            && rule.path.is_none()
            && rule.user_agent.is_none()
            && rule.bot_source.is_none()
        {
            return Err("Specify at least one firewall condition");
        }
        if rule.expires.is_some_and(|t| t == 0 || t > 253402300799) {
            return Err("Invalid expiration time");
        }
        if rule.action == Action::Except {
            if rule.except.is_none()
                || rule.route.is_none()
                || rule.expires.is_none()
                || rule.owner.as_ref().is_none_or(|s| {
                    s.trim().is_empty() || s.len() > 100 || s.chars().any(char::is_control)
                })
                || (rule.network.is_none()
                    && !(rule.bot_source.is_some() && rule.except == Some(Group::Bots)))
            {
                return Err(
                    "Exceptions require a route, filter, owner, expiry and client CIDR or a published crawler range for bots",
                );
            }
        } else if rule.except.is_some() || rule.owner.is_some() {
            return Err("Only an exception can specify an excluded filter and owner");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_paths_can_name_files() {
        let site: Site =
            serde_json::from_str(r#"{"id":"shop","host":"shop.test","routes":[]}"#).unwrap();
        let check = |path: &str| {
            let rule = serde_json::json!({"id":"a","action":"block","path":path});
            validate(&[serde_json::from_value(rule).unwrap()], &site)
        };
        for path in ["/admin", "/xmlrpc.php", "/.git", "/api/v1.2"] {
            assert!(check(path).is_ok(), "{path}");
        }
        for path in ["/", "/admin/", "/../x", "/a/./b", "/a;b", "/a\"b"] {
            assert!(check(path).is_err(), "{path}");
        }
    }
}
