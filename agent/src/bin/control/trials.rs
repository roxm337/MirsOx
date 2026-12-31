//! Site-scoped trial management. A normal policy save supersedes its trial.
use super::*;
use redis::AsyncCommands;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Change {
    Start { draft: Box<policies::Update> },
    Stop { token: String },
}

pub async fn status(State(app): State<App>, Path(id): Path<String>) -> Api {
    app.site(&id)?;
    let Some(row) = app.db().await?.query_opt(
        "SELECT token,base,ends,rules,canary FROM rule_trials WHERE site=$1 AND generation=$2
         AND ends>extract(epoch FROM now()) AND base=(SELECT max(revision) FROM revisions WHERE site=$1)",
        &[&id,&app.0.config.generation]).await? else {
        return Ok(Json(Value::Null));
    };
    let token: String = row.get(0);
    let report = telemetry(&app, &id, &token).await;
    Ok(Json(
        json!({"canary":row.get::<_,bool>(4),"token":token,"revision":row.get::<_,i64>(1),"ends":row.get::<_,i64>(2),
        "rules":row.get::<_,Value>(3),"report":report}),
    ))
}

pub(super) async fn telemetry(app: &App, id: &str, token: &str) -> Option<Value> {
    let raw: String = app
        .0
        .cache
        .clone()
        .get(format!("waf:v1:system:trial:{id}"))
        .await
        .ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    (value["token"] == token).then_some(value)
}

pub async fn change(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(change): Json<Change>,
) -> Api {
    let actor = accounts::actor();
    let site = app.site(&id)?;
    let (draft, stop) = match change {
        Change::Start { draft } => (Some(policies::candidate(*draft, site)?), None),
        Change::Stop { token } => (None, Some(token)),
    };
    tokio::spawn(async move {
        let _guard = app.0.publication.lock().await;
        let mut db = app.enforcement().await?;
        let tx = db.transaction().await?;
        tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[]).await?;
        let conflict = Error(StatusCode::CONFLICT,"Trial or policy changed. Refresh before retrying");
        let (operation,token,detail) = if let Some((base,mut draft,_)) = draft {
            let row = tx.query_one(
                "SELECT revision,policy,txid_current()::text FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 1",
                &[&id]).await?;
            if row.get::<_,i64>(0) != base {return Err(conflict);}
            let current = policies::normalize(row.get(1),app.site(&id)?)?;
            let token: String = row.get(2);
            let rules = draft["rules"].as_array_mut().ok_or(INVALID)?;
            let existing = current["rules"].as_array().ok_or(STORAGE)?;
            if !rules.starts_with(existing) || rules.len() == existing.len() {
                return Err(Error(StatusCode::UNPROCESSABLE_ENTITY,"Append new block rules without editing existing rules"));
            }
            let additions = rules.split_off(existing.len());
            if draft != current || additions.len() > 8 || additions.iter().any(|r| r["action"] != "block") {
                return Err(Error(StatusCode::UNPROCESSABLE_ENTITY,"Only one to eight additional block rules can be trialled"));
            }
            let generation = &app.0.config.generation;
            tx.execute("DELETE FROM rule_trials WHERE site=$1 AND (base<>$2 OR generation<>$3 OR ends<=extract(epoch FROM now()))",
                &[&id,&base,generation]).await?;
            let ends = now() as i64 + 900;
            if tx.execute("INSERT INTO rule_trials(site,generation,base,token,ends,rules)
                VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
                &[&id,generation,&base,&token,&ends,&json!(additions)]).await? == 0 {
                return Err(Error(StatusCode::CONFLICT,"Stop the current trial first"));
            }
            let names = additions.iter().filter_map(|r|r["id"].as_str()).collect::<Vec<_>>().join(", ");
            ("Shadow started",token,format!("Revision {base} · {names}"))
        } else {
            let token = stop.ok_or(INVALID)?;
            if tx.execute("DELETE FROM rule_trials WHERE site=$1 AND token=$2",&[&id,&token]).await? != 1 {
                return Err(conflict);
            }
            ("Trial stopped",token,String::new())
        };
        tx.execute("INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,$2,$3,$4,$5)",
            &[&id,&operation,&format!("Trial {token}"),&detail,&actor]).await?;
        if tx.commit().await.is_err() || policies::write_snapshot(&app,&db).await.is_err() {
            app.0.republish.notify_one();
            return Err(Error(StatusCode::SERVICE_UNAVAILABLE,"Trial publication uncertain. Refresh to check its state"));
        }
        Ok(Json(json!({"token":token})))
    }).await.map_err(|_|STORAGE)?
}
