use super::*;
use mirsox_agent::{Policy, Site, inspection::Inspection, snapshot, validate};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    expected_revision: i64,
    policy: Policy,
    #[serde(default)]
    note: String,
}

pub(super) fn normalize(data: Value, site: &Site) -> Api<Value> {
    validate(serde_json::from_value(data).map_err(|_| STORAGE)?, site).map_err(|_| STORAGE)
}

pub async fn get_site(State(app): State<App>, Path(id): Path<String>) -> Api {
    let site = app.site(&id)?;
    let db = app.db().await?;
    let row = db
        .query_one(
            "SELECT revision,policy,(SELECT to_jsonb(p) FROM site_profiles p WHERE site=$1) FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 1",
            &[&id],
        )
        .await?;
    let revision: i64 = row.get(0);
    let policy = normalize(row.get(1), site)?;
    type Stats = (Option<i64>, Option<i64>, Option<String>, Option<String>);
    let stats: redis::RedisResult<Stats> = redis::pipe()
        .get(format!("waf:v1:{id}:applied"))
        .cmd("ZCOUNT")
        .arg(format!("waf:v1:{id}:active"))
        .arg(bans::seconds())
        .arg("+inf")
        .get("waf:v1:system:exceptions")
        .get("waf:v1:system:certificates")
        .query_async(&mut app.0.cache.clone())
        .await;
    let (agent_revision, active_bans, exceptions, ends) = stats.unwrap_or_default();
    let ends = resources::certificate_ends(ends);
    let exception_state = exception_state(exceptions, &id, &policy);
    Ok(Json(
        json!({"profile":row.get::<_,Option<Value>>(2),"revision":revision,"generation":app.0.config.generation.get(..16),"policy":policy,"agent_revision":agent_revision,"active_bans":active_bans,"exceptions":exception_state,"certificate_ends":ends.get(&id)}),
    ))
}

// What nginx confirmed through the agent. Without a recent report, nothing is confirmed.
fn exception_state(report: Option<String>, site: &str, policy: &Value) -> Value {
    let report: Value = report
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let state = report["sites"][site].as_str().unwrap_or("unknown");
    // The gateway names rules of all sites. Show only those of this one.
    let exceptions = policy["crs"]["exceptions"].as_array();
    let used = |rule: &&Value| {
        exceptions
            .into_iter()
            .flatten()
            .any(|e| e["rule"] == **rule)
    };
    let unknown = report["unknown_rules"].as_array().into_iter().flatten();
    let unknown: Vec<_> = unknown.filter(used).collect();
    json!({"state":state,"unknown_rules":unknown})
}

pub async fn history(State(app): State<App>, Path(id): Path<String>) -> Api {
    app.site(&id)?;
    app.list(
        "SELECT json_build_object('revision',revision,'created_at',created_at)
        FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 50",
        &[&id],
    )
    .await
}
pub async fn version(State(app): State<App>, Path((id, rev)): Path<(String, i64)>) -> Api {
    let site = app.site(&id)?;
    let row = app
        .db()
        .await?
        .query_opt(
            "SELECT to_json(r.created_at),r.policy,(SELECT policy FROM revisions WHERE site=$1
                ORDER BY revision DESC LIMIT 1) FROM revisions r WHERE r.site=$1 AND r.revision=$2",
            &[&id, &rev],
        )
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "Unknown revision"))?;
    let stored: Value = row.get(1);
    let parse = |data: Value| serde_json::from_value::<Policy>(data).map_err(|_| STORAGE);
    let (mut policy, current) = (parse(stored.clone())?, parse(row.get(2))?);
    // An older revision can come from before a route was added, renamed or removed.
    let adapted = mirsox_agent::routes::adapt(&mut policy, site, &current.quotas)
        .and_then(|changes| Ok((validate(policy, site)?, changes)));
    let (policy, changes, restorable) = match adapted {
        Ok((policy, changes)) => (policy, changes, true),
        Err(reason) => (stored, vec![reason], false),
    };
    Ok(Json(json!({
        "revision":rev,"created_at":row.get::<_,Value>(0),"policy":policy,
        "route_changes":changes,"restorable":restorable
    })))
}

// Hold the single publisher lock until the committed snapshot is on disk.
// Startup and repair() write the file if publication was interrupted after a commit.
pub async fn sync(app: &App) -> Api<()> {
    let _guard = app.0.publication.lock().await;
    let db = app.enforcement().await?;
    write_snapshot(app, &db).await
}

// Retry a failed or uncertain publication until the stored revisions are on disk.
pub async fn repair(app: App) {
    loop {
        app.0.republish.notified().await;
        while sync(&app).await.is_err() {
            eprintln!("Policy publication delayed");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

// Use the caller's connection. Waiting for a second one could fail after a commit.
pub(super) async fn write_snapshot(app: &App, db: &tokio_postgres::Client) -> Api<()> {
    let snapshot = snapshot(db, &app.0.config).await.map_err(|_| STORAGE)?;
    let (sites, revisions): (Vec<_>, Vec<_>) = app
        .0
        .config
        .sites
        .iter()
        .map(|site| {
            let revision = &snapshot["sites"][&site.id]["revision"];
            (site.id.clone(), format!("Revision {revision}"))
        })
        .unzip();
    let tracking = app
        .0
        .config
        .sites
        .iter()
        .map(|site| {
            let defense = &snapshot["sites"][&site.id]["defense"];
            let until = if site.crs_bans.is_some() || defense["mode"] != "off" {
                u64::MAX
            } else {
                defense["attack_until"].as_u64().unwrap_or_default()
            };
            (site.id.clone(), until)
        })
        .collect();
    tokio::task::spawn_blocking(move || mirsox_agent::signed_policy::write(&snapshot))
        .await
        .map_err(|_| STORAGE)?
        .map_err(|_| STORAGE)?;
    *app.0.tracking.lock().await = tracking;
    // The policy is on disk even if this record fails. The next publication adds it.
    if let Err(error) = db
        .execute(include_str!("published.sql"), &[&sites, &revisions])
        .await
    {
        eprintln!("Policy publication audit failed ({:?})", error.code());
    }
    Ok(())
}

pub(super) fn candidate(data: Update, site: &Site) -> Api<(i64, Value, String)> {
    if data.expected_revision < 1 || data.note.chars().count() > 240 {
        return Err(INVALID);
    }
    if data.policy.defense.attack_until > now() + 86400 {
        return Err(Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Under Attack mode must expire within 24 hours",
        ));
    }
    data.policy
        .crs
        .ends_in_time(now())
        .map_err(|detail| Error(StatusCode::UNPROCESSABLE_ENTITY, detail))?;
    // Stored policies keep working, so only a new one is refused.
    if data.policy.covers_everyone() {
        return Err(Error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "An extra IP range of /0 covers every visitor. Use the mode of the filter instead",
        ));
    }
    let policy = validate(data.policy, site)
        .map_err(|detail| Error(StatusCode::UNPROCESSABLE_ENTITY, detail))?;
    Ok((data.expected_revision, policy, data.note))
}

pub async fn update(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(data): Json<Update>,
) -> Api {
    let crs = data.policy.crs.clone();
    let (expected_revision, policy, note) = candidate(data, app.site(&id)?)?;
    // Finish publication even if the HTTP client goes away.
    let actor = accounts::actor();
    tokio::spawn(async move {
        let _guard = app.0.publication.lock().await;
        let mut db = app.enforcement().await?;
        let tx = db.transaction().await?;
        tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[])
            .await?;
        let row = tx
            .query_one(
                "SELECT revision,policy->'crs' FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 1",
                &[&id],
            )
            .await?;
        let rev: i64 = row.get(0);
        let former: Inspection = row
            .get::<_, Option<Value>>(1)
            .and_then(|crs| serde_json::from_value(crs).ok())
            .unwrap_or_default();
        if rev != expected_revision {
            return Err(Error(
                StatusCode::CONFLICT,
                "Policy changed, fetch latest revision",
            ));
        }
        let next = rev + 1;
        tx.execute(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,$2,$3)",
            &[&id, &next, &policy],
        )
        .await?;
        tx.execute(
            "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'Policy saved',$2,$3,$4)",
            &[&id, &format!("Revision {next}"), &note, &actor],
        )
        .await?;
        // These reduce protection, so each one gets an entry of its own.
        let mut entries = Vec::new();
        for (operation, these, those) in [
            ("CRS exception added", &crs, &former),
            ("CRS exception removed", &former, &crs),
        ] {
            let changed = these.exceptions.iter().filter(|e| !those.exceptions.contains(e));
            entries.extend(changed.map(|e| (operation, format!("Rule {}", e.rule), e.describe())));
        }
        for (operation, these, those) in [
            ("CRS observation started", &crs, &former),
            ("CRS observation ended", &former, &crs),
        ] {
            let changed = these.observe.iter().filter(|o| !those.observe.contains(o));
            entries.extend(changed.map(|o| (operation, o.scope(), o.describe())));
        }
        for (operation, subject, detail) in entries {
            tx.execute(
                "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,$2,$3,$4,$5)",
                &[&id, &operation, &subject, &detail, &actor],
            )
            .await?;
        }
        if let Err(error) = tx.commit().await {
            // The commit can succeed even if its reply was lost.
            app.0.republish.notify_one();
            return Err(error.into());
        }
        if write_snapshot(&app, &db).await.is_err() {
            app.0.republish.notify_one();
            return Err(Error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Policy saved but not applied yet. Retrying automatically. Check the applied revision",
            ));
        }
        Ok(Json(json!({"revision":next})))
    })
    .await
    .map_err(|_| STORAGE)?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    revision: i64,
    name: String,
    team: String,
}

pub async fn profile(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(p): Json<Profile>,
) -> Api {
    app.site(&id)?;
    if [&p.name, &p.team]
        .iter()
        .any(|s| s.chars().count() > 80 || s.chars().any(char::is_control))
    {
        return Err(INVALID);
    }
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    tx.execute(
        "INSERT INTO site_profiles VALUES ($1,'','',0) ON CONFLICT DO NOTHING",
        &[&id],
    )
    .await?;
    let row = tx
        .query_opt(
            "UPDATE site_profiles SET name=$2, team=$3, revision=revision+1
            WHERE site=$1 AND revision=$4 RETURNING revision",
            &[&id, &p.name.trim(), &p.team.trim(), &p.revision],
        )
        .await?
        .ok_or(Error(
            StatusCode::CONFLICT,
            "Site profile changed. Refresh and try again.",
        ))?;
    let revision: i64 = row.get(0);
    tx.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES ($1,'Site profile updated',$1,$2,$3)",
        &[&id, &format!("Revision {revision}"), &accounts::actor()],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"revision":revision})))
}
