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
