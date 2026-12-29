//! Fit stored policies to changed routes. Each change is a new revision, so the history
//! stays complete and the signed checkpoint accepts it.
use super::*;
use mirsox_agent::routes::{adapt, uses};
use std::fmt;
use tokio_postgres::Transaction;

pub struct Change {
    site: String,
    revision: i64,
    policy: Value,
    routes: Vec<String>,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}   revision {}   {}",
            self.site,
            self.revision,
            self.routes.join(", ")
        )
    }
}

impl Change {
    pub async fn save(&self, tx: &Transaction<'_>) -> Result<(), ServiceError> {
        tx.execute(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,$2,$3)",
            &[&self.site, &self.revision, &self.policy],
        )
        .await?;
        tx.execute(
            "INSERT INTO audit(site,operation,subject,detail) VALUES($1,'Policy saved',$2,$3)",
            &[
                &self.site,
                &format!("Revision {}", self.revision),
                &format!(
                    "Routes changed in the site file: {}",
                    self.routes.join(", ")
                ),
            ],
        )
        .await?;
        Ok(())
    }
}

pub async fn changes(tx: &Transaction<'_>, plan: &Plan) -> Result<Vec<Change>, ServiceError> {
    let mut changes = Vec::new();
    for (site, initial) in plan.deployment.sites.iter().zip(&plan.initial) {
        let Some(row) = tx
            .query_opt(
                "SELECT revision,policy FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 1",
                &[&site.id],
            )
            .await?
        else {
            continue;
        };
        let named = |error: String| format!("Site {}: {error}", site.id);
        let mut policy: Policy = serde_json::from_value(row.get(1))?;
        let initial: Policy = serde_json::from_value(initial.clone())?;
        let routes = adapt(&mut policy, site, &initial.quotas).map_err(named)?;
        let policy = validate(policy, site).map_err(|error| named(error.into()))?;
        if !routes.is_empty() {
            changes.push(Change {
                site: site.id.clone(),
                revision: row.get::<_, i64>(0) + 1,
                policy,
                routes,
            });
        }
    }
    Ok(changes)
}

/// Return to an earlier site file. Each policy that no longer fits it gets a new revision, so
/// the history only grows and the signed checkpoint holds.
#[tokio::main(flavor = "current_thread")]
pub async fn revert() -> Result<(), ServiceError> {
    let plan = mounted()?;
    let (mut db, conn) = database("waf")?.connect(tokio_postgres::NoTls).await?;
    tokio::spawn(conn);
    let tx = db.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[])
        .await?;
    for (site, initial) in plan.deployment.sites.iter().zip(&plan.initial) {
        let rows = tx
            .query(
                "SELECT revision,policy FROM revisions WHERE site=$1 ORDER BY revision DESC",
                &[&site.id],
            )
            .await?;
        let stored: Vec<(i64, Value)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
        let initial: Policy = serde_json::from_value(initial.clone())?;
        let Some((policy, detail)) = returned(&stored, site, initial)? else {
            continue;
        };
        let revision = stored[0].0 + 1;
        tx.execute(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,$2,$3)",
            &[&site.id, &revision, &policy],
        )
        .await?;
        tx.execute(
            "INSERT INTO audit(site,operation,subject,detail) VALUES($1,'Policy saved',$2,$3)",
            &[&site.id, &format!("Revision {revision}"), &detail],
        )
        .await?;
        println!("{}   revision {revision}   {detail}", site.id);
    }
    tx.commit().await?;
    Ok(())
}

/// The policy for an earlier site file, or None if the newest one fits as it is. The newest
/// policy is kept where possible. A route that returns gets the last limit that it had, and
/// rules that it had then are named, because they do not return.
fn returned(
    stored: &[(i64, Value)],
    site: &Site,
    initial: Policy,
) -> Result<Option<(Value, String)>, ServiceError> {
    let history: Vec<(i64, Policy)> = stored
        .iter()
        .filter_map(|(revision, raw)| Some((*revision, serde_json::from_value(raw.clone()).ok()?)))
        .collect();
    let Some((newest, _)) = stored.first() else {
        return Ok(None);
    };
    let mut limits = initial.quotas;
    for (_, policy) in history.iter().rev() {
        limits.extend(policy.quotas.iter().map(|(id, limit)| (id.clone(), *limit)));
    }
    if let Some((revision, present)) = history.first()
        && revision == newest
    {
        let mut lost = Vec::new();
        for route in &site.routes {
            let had = |(_, policy): &&(i64, Policy)| policy.quotas.contains_key(&route.id);
            if !present.quotas.contains_key(&route.id)
                && let Some((revision, former)) = history.iter().find(had)
            {
                let uses = uses(former, &route.id).join(" and ");
                if !uses.is_empty() {
                    lost.push(format!(
                        "{} returns without the {uses} of revision {revision}",
                        route.id
                    ));
                }
            }
        }
        let mut policy: Policy = serde_json::from_value(stored[0].1.clone())?;
        if let Ok(mut changes) = adapt(&mut policy, site, &limits)
            && let Ok(policy) = validate(policy, site)
        {
            changes.extend(lost);
            let detail = format!("Earlier site file: {}", changes.join(", "));
            return Ok((!changes.is_empty()).then_some((policy, detail)));
        }
    }
    // Rules or browser protection of a route that is gone. Use the last policy that fits.
    for (revision, policy) in history {
        let exact = policy.quotas.len() == site.routes.len();
        if exact && let Ok(policy) = validate(policy, site) {
            let detail = format!("Restored from revision {revision}, to fit the earlier site file");
            return Ok(Some((policy, detail)));
        }
    }
    Err(format!(
        "Site {}: no stored policy fits this site file. Publish one without the rules of the \
         changed routes first",
        site.id
    )
    .into())
}

/// Report what the mounted site file would change. Writes nothing.
#[tokio::main(flavor = "current_thread")]
pub async fn plan() -> Result<(), ServiceError> {
    let plan = mounted()?;
    let (mut db, conn) = database("waf")?.connect(tokio_postgres::NoTls).await?;
    tokio::spawn(conn);
    let tx = db.build_transaction().read_only(true).start().await?;
    let stored: bool = tx
        .query_one("SELECT to_regclass('public.revisions') IS NOT NULL", &[])
        .await?
        .get(0);
    let changes = if stored {
        changes(&tx, &plan).await?
    } else {
        Vec::new()
    };
    for change in &changes {
        println!("{change}");
    }
    println!(
        "Validated {} sites. {} stored policies would change. Nothing was written",
        plan.deployment.sites.len(),
        changes.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn site() -> Site {
        serde_json::from_value(json!({"id":"shop","host":"shop.test",
            "routes":[{"id":"login","path":"/login"},{"id":"pages","path":"/"}]}))
        .unwrap()
    }

    /// A policy with one route besides `pages`, and a rule on it.
    fn policy(route: &str, requests: u32, rule: bool) -> Value {
        let rules = json!([{"id":"deny","action":"block","route":route}]);
        json!({"filters":{},"rules":if rule {rules} else {json!([])},"quotas":{
            route:{"requests":requests,"seconds":60},"pages":{"requests":100,"seconds":60}}})
    }

    fn find(stored: &[(i64, Value)]) -> Result<Option<(Value, String)>, ServiceError> {
        let initial = serde_json::from_value(policy("login", 50, false)).unwrap();
        returned(stored, &site(), initial)
    }

    #[test]
    fn a_renamed_route_with_rules_gets_the_last_policy_that_fits() {
        let renamed = (4, policy("signin", 9, true));
        let former = (3, policy("login", 7, true));
        let first = (1, policy("login", 5, false));
        let (restored, detail) = find(&[renamed.clone(), former.clone(), first])
            .unwrap()
            .unwrap();
        assert!(detail.starts_with("Restored from revision 3"), "{detail}");
        assert_eq!(restored["quotas"]["login"]["requests"], 7);
        assert_eq!(restored["rules"][0]["route"], "login");
        assert!(find(&[former]).unwrap().is_none());
        assert!(find(&[]).unwrap().is_none());
        assert!(find(&[renamed]).is_err());
    }

    #[test]
    fn a_returning_route_keeps_its_last_limit_and_names_lost_rules() {
        let renamed = (4, policy("signin", 9, false));
        let strict = (3, policy("login", 5, true));
        let loose = (2, policy("login", 60, false));
        let (adapted, detail) = find(&[renamed.clone(), strict, loose]).unwrap().unwrap();
        assert_eq!(adapted["quotas"]["login"]["requests"], 5);
        assert_eq!(adapted["quotas"].as_object().unwrap().len(), 2);
        for text in [
            "signin removed",
            "login added with 5 requests per 60 s",
            "login returns without the rule deny of revision 3",
        ] {
            assert!(detail.contains(text), "{detail}");
        }
        // A route that never had a policy gets the limit in the site file.
        let (adapted, _) = find(&[renamed]).unwrap().unwrap();
        assert_eq!(adapted["quotas"]["login"]["requests"], 50);
    }
}
