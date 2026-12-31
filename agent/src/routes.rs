//! Carry a stored policy over to the current route IDs of its site.
use crate::{Budget, Policy, Route, Site};
use std::collections::{HashMap, HashSet};

/// The rules and protection that name a route.
pub fn uses(policy: &Policy, id: &str) -> Vec<String> {
    let rules = policy
        .rules
        .iter()
        .filter(|r| r.route.as_deref() == Some(id));
    let mut uses: Vec<_> = rules.map(|r| format!("rule {}", r.id)).collect();
    if policy.defense.routes.iter().any(|route| route == id) {
        uses.push("browser protection".into());
    }
    uses
}

fn prefix(route: &Route) -> &str {
    route.path.trim_end_matches('/')
}

/// The route among `ids` that had the paths of an added route until now.
fn former<'a>(site: &'a Site, added: &Route, ids: &HashSet<String>) -> Option<&'a Route> {
    let covers = |route: &Route| site.paths.covers(prefix(route), prefix(added).as_bytes());
    let routes = site.routes.iter();
    routes
        .filter(|route| ids.contains(&route.id) && covers(route))
        .max_by_key(|route| prefix(route).len())
}

/// Rename, add and drop route limits so that the policy fits the site. `limits` supplies
/// the limits of added routes. Returns what changed. A rule or browser check on a removed
/// route is an error, because dropping it here could open a path without notice.
pub fn adapt(
    policy: &mut Policy,
    site: &Site,
    limits: &HashMap<String, Budget>,
) -> Result<Vec<String>, String> {
    let mut changes = Vec::new();
    for route in &site.routes {
        let Some(old) = &route.renamed_from else {
            continue;
        };
        if let Some(limit) = policy.quotas.remove(old) {
            policy.quotas.entry(route.id.clone()).or_insert(limit);
            changes.push(format!("{old} renamed to {}", route.id));
        }
        let rules = policy.rules.iter_mut().filter_map(|r| r.route.as_mut());
        let observed = policy.crs.observe.iter_mut();
        let observed = observed.filter_map(|o| o.route.as_mut());
        for id in rules.chain(&mut policy.defense.routes).chain(observed) {
            if id == old {
                id.clone_from(&route.id);
            }
        }
    }
    let known = |id: &String| site.routes.iter().any(|r| &r.id == id);
    let mut removed: Vec<_> = policy.quotas.keys().filter(|id| !known(id)).collect();
    removed.sort();
    for id in removed {
        let uses = uses(policy, id);
        if !uses.is_empty() {
            return Err(format!(
                "Route {id} is gone but still used by {}. Publish a policy without that first, \
                 or set renamed_from = \"{id}\" on the route that replaces it",
                uses.join(", ")
            ));
        }
        changes.push(format!("{id} removed"));
    }
    policy.quotas.retain(|id, _| known(id));
    // Without its route, this protects more and not less, so it needs no decision.
    let observe = &mut policy.crs.observe;
    observe.retain(|o| o.route.as_ref().is_none_or(known));
    let kept: HashSet<_> = policy.quotas.keys().cloned().collect();
    for route in &site.routes {
        if !policy.quotas.contains_key(&route.id) {
            let limit = limits
                .get(&route.id)
                .ok_or_else(|| format!("Set a limit for the new route {}", route.id))?;
            policy.quotas.insert(route.id.clone(), *limit);
            let mut change = format!(
                "{} added with {} requests per {} s",
                route.id, limit.requests, limit.seconds
            );
            if let Some(former) = former(site, route, &kept) {
                let lost = uses(policy, &former.id).join(" and ");
                if !lost.is_empty() {
                    change += &format!(" without the {lost} of {}", former.id);
                }
            }
            changes.push(change);
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn site(routes: Value) -> Site {
        serde_json::from_value(json!({"id":"shop","host":"shop.test","routes":routes})).unwrap()
    }

    // A policy with a rule and browser protection on the login route.
    fn change(routes: Value) -> Result<(Value, Vec<String>), String> {
        let mut policy: Policy = serde_json::from_value(json!({
            "filters":{}, "defense":{"mode":"observe","routes":["login"]},
            "rules":[{"id":"deny","action":"block","route":"login"}],
            "quotas":{"login":{"requests":3,"seconds":30},"old":{"requests":9,"seconds":60}}
        }))
        .unwrap();
        let limits = serde_json::from_value(json!({
            "login":{"requests":1,"seconds":1},"signin":{"requests":1,"seconds":1},
            "search":{"requests":20,"seconds":60}
        }))
        .unwrap();
        let site = site(routes);
        let changes = adapt(&mut policy, &site, &limits)?;
        Ok((crate::validate(policy, &site).unwrap(), changes))
    }

    #[test]
    fn renamed_routes_keep_limits_rules_and_protection() {
        let (policy, changes) = change(json!([
            {"id":"signin","path":"/login","renamed_from":"login"}, {"id":"search","path":"/s"}
        ]))
        .unwrap();
        assert_eq!(policy["quotas"]["signin"]["requests"], 3);
        assert_eq!(policy["quotas"]["search"]["requests"], 20);
        assert_eq!(policy["quotas"].as_object().unwrap().len(), 2);
        assert_eq!(policy["rules"][0]["route"], "signin");
        assert_eq!(policy["defense"]["routes"], json!(["signin"]));
        assert_eq!(
            changes,
            [
                "login renamed to signin",
                "old removed",
                "search added with 20 requests per 60 s"
            ]
        );
    }

    #[test]
    fn an_added_route_names_the_controls_it_leaves() {
        let added = |path: &str| {
            let routes = json!([
                {"id":"login","path":"/login"}, {"id":"old","path":"/"},
                {"id":"signin","path":"/login/new/"}, {"id":"search","path":path}
            ]);
            change(routes).unwrap().1
        };
        let limit = "search added with 20 requests per 60 s";
        let lost = " without the rule deny and browser protection of login";
        assert_eq!(added("/login/new/sso")[1], format!("{limit}{lost}"));
        assert_eq!(added("/loginx")[1], limit);
    }

    #[test]
    fn matching_routes_change_nothing() {
        let routes = json!([
            {"id":"login","path":"/signin"}, {"id":"old","path":"/","renamed_from":"older"}
        ]);
        let (policy, changes) = change(routes).unwrap();
        assert!(changes.is_empty());
        assert_eq!(policy["quotas"]["login"]["requests"], 3);
    }

    #[test]
    fn a_used_route_cannot_disappear() {
        let error = change(json!([{"id":"old","path":"/"}])).unwrap_err();
        assert!(error.contains("rule deny, browser protection"), "{error}");
        let error = change(json!([{"id":"signin","path":"/"}])).unwrap_err();
        assert!(error.contains("renamed_from = \"login\""), "{error}");
        let new = json!([{"id":"login","path":"/"},{"id":"new","path":"/new"}]);
        assert!(change(new).unwrap_err().contains("new route new"));
    }
}
