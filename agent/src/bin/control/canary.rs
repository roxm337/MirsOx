//! Short-lived canaries require both signed authorization and fresh health.
use super::trials::telemetry;
use super::*;
use mirsox_agent::{Policy, validate};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    token: String,
    note: String,
}

// Only what shows an overload or a fault. Any visitor can send a malformed request or break
// off a TLS handshake, and must not be able to end a canary with that.
#[derive(PartialEq, Eq)]
struct Health {
    missing: u64,
    failures: u64,
}

async fn health(app: &App) -> Option<Health> {
    let snapshot = resources::snapshot(app).await;
    if snapshot.gateway_ready() != Some(true)
        || snapshot.collector.is_none()
        || snapshot.postgres_seconds.is_none()
        || snapshot.cache.is_none()
        || snapshot.limits.is_none()
    {
        return None;
    }
    let c = snapshot.collection?;
    let e = snapshot.agent?.enforcement?;
    if e.exceptions_behind {
        return None;
    }
    Some(Health {
        missing: c.coverage.missing + c.evidence_dropped,
        failures: e.timeouts + e.redis_errors + e.queue_timeouts + e.full,
    })
}

fn lease(token: &str) -> String {
    format!("/state/canary-{token}.json")
}

async fn renew(token: &str) -> bool {
    let path = lease(token);
    tokio::task::spawn_blocking(move || publish(&path, &(now() + 8)))
        .await
        .is_ok_and(|r| r.is_ok())
}

async fn lease_end(token: &str) -> Option<u64> {
    tokio::fs::read(lease(token))
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<u64>(&b).ok())
        .filter(|until| *until > now() && *until <= now() + 10)
}

async fn monitor(app: App, site: String, token: String, ends: u64, baseline: Health) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Ok(db) = app.db().await else { break };
        let current = db
            .query_opt(
                "SELECT 1 FROM rule_trials WHERE site=$1 AND token=$2 AND canary
             AND base=(SELECT max(revision) FROM revisions WHERE site=$1)",
                &[&site, &token],
            )
            .await;
        drop(db);
        if !matches!(current, Ok(Some(_)))
            || now() >= ends
            || health(&app).await.as_ref() != Some(&baseline)
            || lease_end(&token).await.is_none()
            || !renew(&token).await
        {
            break;
        }
    }
    let _ = tokio::fs::remove_file(lease(&token)).await;
}

pub async fn stage(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<Approval>,
) -> Api {
    approve(app, id, input, false).await
}

pub async fn promote(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<Approval>,
) -> Api {
    approve(app, id, input, true).await
}

async fn approve(app: App, id: String, input: Approval, promote: bool) -> Api {
    let actor = accounts::actor();
    if input.token.len() > 20
        || input.note.trim().is_empty()
        || input.note.chars().count() > 240
        || input.token.is_empty()
        || !input.token.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(INVALID);
    }
    tokio::spawn(apply(app, id, input, promote, actor))
        .await
        .map_err(|_| STORAGE)?
}

// Never approve from a cached pre-click heartbeat. Wait outside the publisher
// lock and recheck the trial ID, generation and revision inside the transaction.
async fn confirm(app: &App, id: &str, token: &str, promote: bool) -> Option<Health> {
    let submitted = now();
    let baseline = health(app).await?;
    loop {
        let report = telemetry(app, id, token).await?;
        if !report["paused"].is_null()
            || report["totals"]["sampled"].as_u64().unwrap_or(0) == 0
            || report["active"] != promote
        {
            return None;
        }
        let snapshot = resources::snapshot(app).await;
        if snapshot.collector?.at > submitted
            && snapshot.agent?.at > submitted
            && report["at"].as_u64()? > submitted
            && (!promote || lease_end(token).await? > submitted + 8)
        {
            return (health(app).await? == baseline).then_some(baseline);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

async fn apply(app: App, id: String, input: Approval, promote: bool, actor: Option<String>) -> Api {
    let site = app.site(&id)?;
    let unhealthy = || {
        Error(
            StatusCode::CONFLICT,
            "Fresh health and live trial evidence required",
        )
    };
    let baseline = tokio::time::timeout(
        Duration::from_secs(7),
        confirm(&app, &id, &input.token, promote),
    )
    .await
    .ok()
    .flatten()
    .ok_or_else(unhealthy)?;
    let _guard = app.0.publication.lock().await;
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[])
        .await?;
    let row = tx.query_opt(
        "SELECT t.base,t.rules,r.policy,txid_current()::text FROM rule_trials t
         JOIN revisions r ON r.site=t.site AND r.revision=t.base
         WHERE t.site=$1 AND t.token=$2 AND t.canary=$3 AND t.generation=$4
         AND t.ends>extract(epoch FROM now()) AND t.base=(SELECT max(revision) FROM revisions WHERE site=$1)",
        &[&id,&input.token,&promote,&app.0.config.generation]).await?
        .ok_or(Error(StatusCode::CONFLICT,"Trial or revision changed"))?;
    let base: i64 = row.get(0);
    let rules: Value = row.get(1);
    let mut policy: Value = row.get(2);
    let token: String = row.get(3);
    let additions = rules.as_array().ok_or(STORAGE)?;
    if additions.is_empty()
        || additions.len() > 8
        || additions.iter().any(|r| {
            r["action"] != "block" || r["expires"].as_u64().is_some_and(|end| end <= now())
        })
    {
        return Err(Error(
            StatusCode::CONFLICT,
            "Start a new trial with active block rules",
        ));
    }
    policy
        .as_object_mut()
        .ok_or(STORAGE)?
        .entry("rules")
        .or_insert(json!([]))
        .as_array_mut()
        .ok_or(STORAGE)?
        .extend(additions.iter().cloned());
    let policy = validate(
        serde_json::from_value::<Policy>(policy).map_err(|_| INVALID)?,
        site,
    )
    .map_err(|s| Error(StatusCode::UNPROCESSABLE_ENTITY, s))?;
    let report = tokio::time::timeout(Duration::from_secs(1), telemetry(&app, &id, &input.token))
        .await
        .ok()
        .flatten()
        .ok_or_else(unhealthy)?;
    if report["paused"] != Value::Null
        || report["totals"]["sampled"].as_u64().unwrap_or(0) == 0
        || (promote && (report["active"] != true || lease_end(&input.token).await.is_none()))
    {
        return Err(unhealthy());
    }
    let next = base + 1;
    let ends = now() + 900;
    let operation = if promote {
        tx.execute(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,$2,$3)",
            &[&id, &next, &policy],
        )
        .await?;
        tx.execute("DELETE FROM rule_trials WHERE site=$1", &[&id])
            .await?;
        tx.execute("INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'Policy saved',$2,$3,$4)",
            &[&id,&format!("Revision {next}"),&input.note,&actor]).await?;
        "Canary promoted"
    } else {
        tx.execute(
            "UPDATE rule_trials SET token=$2,canary=true,ends=$3 WHERE site=$1",
            &[&id, &token, &(ends as i64)],
        )
        .await?;
        "Canary started"
    };
    let target = if promote {
        format!("Revision {next}")
    } else {
        format!("Trial {token}")
    };
    tx.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,$2,$3,$4,$5)",
        &[
            &id,
            &operation,
            &target,
            &format!("From trial {} · {}", input.token, input.note),
            &actor,
        ],
    )
    .await?;
    if tx.commit().await.is_err() {
        app.0.republish.notify_one();
        return Err(STORAGE);
    }
    if !promote && renew(&token).await {
        tokio::spawn(monitor(app.clone(), id, token.clone(), ends, baseline));
    }
    if policies::write_snapshot(&app, &db).await.is_err() {
        app.0.republish.notify_one();
        return Err(Error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publication pending. Refresh before retrying",
        ));
    }
    Ok(Json(if promote {
        json!({"revision":next})
    } else {
        json!({"token":token})
    }))
}
