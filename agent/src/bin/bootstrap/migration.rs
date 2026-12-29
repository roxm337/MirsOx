//! Fit stored policies to changed routes. Each change is a new revision, so the history
//! stays complete and the signed checkpoint accepts it.
use super::*;
use mirsox_agent::routes::adapt;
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

/// Return to an earlier site file. Where the current policy no longer fits it, publish the
/// latest earlier policy that does. The history only grows, so the signed checkpoint holds.
#[tokio::main(flavor = "current_thread")]
pub async fn revert() -> Result<(), ServiceError> {
    let plan = mounted()?;
    let (mut db, conn) = database("waf")?.connect(tokio_postgres::NoTls).await?;
    tokio::spawn(conn);
    let tx = db.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[])
        .await?;
    for (site, initial) in plan.deployment.sites.iter().zip(&plan.initial) {
        let initial: Policy = serde_json::from_value(initial.clone())?;
        let rows = tx
            .query(
                "SELECT revision,policy FROM revisions WHERE site=$1 ORDER BY revision DESC",
                &[&site.id],
            )
            .await?;
        let stored = rows.iter().map(|row| (row.get(0), row.get(1)));
        let Some((latest, found, policy)) = fitting(stored, site, &initial)? else {
            continue;
        };
        let detail = format!("Restored from revision {found}, to fit the earlier site file");
        tx.execute(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,$2,$3)",
            &[&site.id, &(latest + 1), &policy],
        )
        .await?;
        tx.execute(
            "INSERT INTO audit(site,operation,subject,detail) VALUES($1,'Policy saved',$2,$3)",
            &[&site.id, &format!("Revision {}", latest + 1), &detail],
        )
        .await?;
        println!("{}   revision {}   {detail}", site.id, latest + 1);
    }
    tx.commit().await?;
    Ok(())
}

/// The latest revision, and the newest one that fits the routes of the site exactly.
/// None if the latest can be adapted, because bootstrap does that itself.
fn fitting(
    stored: impl Iterator<Item = (i64, Value)>,
    site: &Site,
    initial: &Policy,
) -> Result<Option<(i64, i64, Value)>, ServiceError> {
    let mut latest = None;
    for (revision, raw) in stored {
        let newest = *latest.get_or_insert(revision);
        let Ok(mut policy) = serde_json::from_value::<Policy>(raw) else {
            continue;
        };
        let Ok(changes) = adapt(&mut policy, site, &initial.quotas) else {
            continue;
        };
        if revision == newest {
            return Ok(None);
        }
        if changes.is_empty()
            && let Ok(policy) = validate(policy, site)
        {
            return Ok(Some((newest, revision, policy)));
        }
    }
    match latest {
        // A new site gets its initial policy.
        None => Ok(None),
        Some(_) => Err(format!(
            "Site {}: no stored policy fits this site file. Publish one without the rules \
             of the changed routes first",
            site.id
        )
        .into()),
    }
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

    #[test]
    fn an_earlier_site_file_gets_the_newest_policy_that_fits() {
        let policy = |route: &str, requests: u32, rule: Option<&str>| {
            let rules: Vec<_> = rule
                .iter()
                .map(|route| json!({"id":"deny","action":"block","route":route}))
                .collect();
            json!({"filters":{},"rules":rules,
                "quotas":{route:{"requests":requests,"seconds":60}}})
        };
        let site: Site = serde_json::from_value(json!({
            "id":"shop","host":"shop.test","routes":[{"id":"login","path":"/"}]
        }))
        .unwrap();
        let initial: Policy = serde_json::from_value(policy("login", 1, None)).unwrap();
        let find = |stored: Vec<(i64, Value)>| fitting(stored.into_iter(), &site, &initial);
        // The route is called signin now, and a rule uses that name.
        let renamed = (4, policy("signin", 9, Some("signin")));
        let former = (3, policy("login", 7, Some("login")));
        let first = (1, policy("login", 5, None));
        let history = vec![renamed.clone(), former.clone(), first];
        let (latest, found, restored) = find(history).unwrap().unwrap();
        assert_eq!((latest, found), (4, 3));
        assert_eq!(restored["quotas"]["login"]["requests"], 7);
        assert_eq!(restored["rules"][0]["route"], "login");
        // Bootstrap can adapt or keep these by itself.
        assert!(
            find(vec![(4, policy("signin", 9, None))])
                .unwrap()
                .is_none()
        );
        assert!(find(vec![former]).unwrap().is_none());
        assert!(find(vec![]).unwrap().is_none());
        assert!(find(vec![renamed]).is_err());
    }
}
