//! Carry a stored policy over to the current route IDs of its site.
use crate::{Budget, Policy, Site};
use std::collections::HashMap;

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
        for id in rules.chain(&mut policy.defense.routes) {
            if id == old {
                id.clone_from(&route.id);
            }
        }
    }
    let known = |id: &String| site.routes.iter().any(|r| &r.id == id);
    let mut removed: Vec<_> = policy.quotas.keys().filter(|id| !known(id)).collect();
    removed.sort();
    for id in removed {
        let rules = policy.rules.iter().filter(|r| r.route.as_ref() == Some(id));
        let mut uses: Vec<_> = rules.map(|r| format!("rule {}", r.id)).collect();
        if policy.defense.routes.contains(id) {
            uses.push("browser protection".into());
        }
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
    for route in &site.routes {
        if !policy.quotas.contains_key(&route.id) {
            let limit = limits
                .get(&route.id)
                .ok_or_else(|| format!("Set a limit for the new route {}", route.id))?;
            policy.quotas.insert(route.id.clone(), *limit);
            changes.push(format!(
                "{} added with {} requests per {} s",
                route.id, limit.requests, limit.seconds
            ));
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
