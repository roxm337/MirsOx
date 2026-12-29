//! Which nginx location serves which route, including the aliases of a site.
use super::inventory;
use mirsox_agent::{Route, Site};
use serde_json::{Value, json};

/// A path prefix that leads to a route, or to 404 without one.
struct Target<'a> {
    path: String,
    route: Option<&'a Route>,
    alias: Option<&'a str>,
}

pub struct Location<'a> {
    pub pattern: String,
    pub route: Option<&'a Route>,
    class: &'static str,
    alias: Option<&'a str>,
}

fn targets(site: &Site) -> Vec<Target<'_>> {
    let mut targets: Vec<_> = site
        .routes
        .iter()
        .map(|route| Target {
            path: route.path.trim_end_matches('/').into(),
            route: Some(route),
            alias: None,
        })
        .collect();
    if !targets.iter().any(|t| t.path.is_empty()) {
        targets.push(Target {
            path: String::new(),
            route: None,
            alias: None,
        });
    }
    for (alias, base) in &site.paths.aliases {
        let base = base.trim_end_matches('/');
        let mut nearest: Option<&Route> = None;
        for route in &site.routes {
            let path = route.path.trim_end_matches('/');
            if site.paths.covers(path, base.as_bytes()) {
                if nearest.is_none_or(|r| r.path.trim_end_matches('/').len() < path.len()) {
                    nearest = Some(route);
                }
            } else if site.paths.covers(base, path.as_bytes()) {
                targets.push(Target {
                    path: format!("{alias}{}", &path[base.len()..]),
                    route: Some(route),
                    alias: Some(alias),
                });
            }
        }
        targets.push(Target {
            path: alias.clone(),
            route: nearest,
            alias: Some(alias),
        });
    }
    targets
}

pub fn locations(site: &Site) -> Vec<Location<'_>> {
    let mut targets = targets(site);
    if site.paths.ignore_case {
        // nginx takes the first matching pattern, so the longest path goes first.
        targets.sort_by_key(|t| std::cmp::Reverse(t.path.len()));
    }
    let mut locations = Vec::new();
    for Target { path, route, alias } in targets {
        let mut add = |pattern: String, class| {
            locations.push(Location {
                pattern,
                route,
                class: if route.is_some() {
                    class
                } else {
                    "local_reject"
                },
                alias,
            });
        };
        if path.is_empty() {
            add("/".into(), "fallback");
        } else if site.paths.ignore_case {
            let escaped = path.replace('.', "[.]");
            add(format!(r#"~* "^{escaped}(?:/|\z)""#), "pattern");
        } else {
            add(format!("= {path}"), "exact");
            add(format!("^~ {path}/"), "prefix");
        }
    }
    locations
}

impl Location<'_> {
    pub fn describe(&self, site: &Site) -> Value {
        let mut record = match self.route {
            Some(route) => json!({
                "match":self.pattern, "class":self.class, "route":route.id,
                "owner":"gateway", "action":"forward", "websocket_handshake":route.websocket,
                "body_limit":site.body_limit(route).bytes(),
                "checks":inventory::FORWARD
            }),
            None => json!({
                "match":self.pattern, "class":self.class, "owner":"gateway", "action":"404"
            }),
        };
        if let Some(alias) = self.alias {
            record["alias"] = json!(alias);
        }
        record
    }
}
