use super::*;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Filters {
    window: Option<String>,
    compact: bool,
    action: Option<String>,
    before: Option<i64>,
    route: String,
    reason: String,
    crawler: String,
    country: String,
    q: String,
    min_ms: Option<i64>,
    bucket_end: Option<i64>,
    limit: Option<i64>,
    resolved: bool,
    offset: u32,
}
impl Filters {
    pub(super) fn seconds(&self) -> Api<i64> {
        match self.window.as_deref().unwrap_or("1h") {
            "15m" => Ok(900),
            "1h" => Ok(3600),
            "24h" => Ok(86400),
            "7d" => Ok(604800),
            _ => Err(INVALID),
        }
    }
    pub(super) fn cursor(&self) -> Api<i64> {
        let cursor = self.before.unwrap_or(i64::MAX);
        if cursor < 1 {
            return Err(INVALID);
        }
        Ok(cursor)
    }
}

pub async fn overview(
    State(app): State<App>,
    Extension(user): Extension<accounts::Identity>,
    Path(id): Path<String>,
    Query(f): Query<Filters>,
) -> Api {
    app.site(&id)?;
    let seconds = f.seconds()?;
    let mut db = app.db().await?;
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let mut result:Value=tx.query_one("SELECT json_build_object(
        'health',(SELECT row_to_json(h) FROM (SELECT beat,probe,ready,invalid,beat>now()-interval '10 seconds' AS collecting,probe>now()-interval '20 seconds' AS probing FROM receiver WHERE id=1) h),
        'open',(SELECT count(*) FROM investigations WHERE site=$1 AND state!='resolved'),
        'cutoff',(SELECT discarded_through FROM traffic_cutoffs WHERE site=$1 AND discarded_through>now()-$2::bigint*interval '1 second'))",&[&id,&seconds]).await?.get(0);
    if !f.compact {
        // The planner overestimates the two fractional edges per chart bin.
        // JIT compilation alone cost >100 ms for 250k retained events.
        tx.batch_execute("SET LOCAL jit=off").await?;
        let args: &[&(dyn ToSql + Sync)] = &[&id, &seconds];
        let mut series = vec![json!({"total":0,"blocked":0,"limited":0,"error":0}); 60];
        let mut counts = json!({});
        let mut reasons = json!({});
        fn add(obj: &mut Value, key: &str, n: i64) {
            obj[key] = json!(obj[key].as_i64().unwrap_or(0) + n);
        }
        for row in tx.query(include_str!("series.sql"), args).await? {
            let sample = &mut series[59 - row.get::<_, i32>(0) as usize];
            let action: &str = row.get(1);
            let n = row.get(3);
            add(sample, "total", n);
            add(&mut counts, action, n);
            if matches!(action, "blocked" | "limited" | "error") {
                add(sample, action, n)
            }
            if matches!(action, "blocked" | "limited") {
                add(&mut reasons, row.get(2), n)
            }
        }
        let row=tx.query_one("SELECT to_json(date_trunc('milliseconds',now())),percentile_disc(0.95) WITHIN GROUP (ORDER BY ms),count(DISTINCT client)
            FROM traffic WHERE site=$1 AND at>date_trunc('milliseconds',now())-$2::bigint*interval '1 second'
            AND at<=date_trunc('milliseconds',now())
            AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')",args).await?;
        result["measured"] = row.get(0);
        result["p95"] = json!(row.get::<_, Option<i64>>(1));
        result["clients"] = json!(row.get::<_, i64>(2));
        let mut rankings = json!({"route":[],"client":[]});
        if reasons.as_object().is_some_and(|v| !v.is_empty()) {
            for r in tx.query(include_str!("rankings.sql"), args).await? {
                let kind: &str = r.get(0);
                rankings[kind].as_array_mut().unwrap().push(json!({"id":r.get::<_,&str>(1),"total":r.get::<_,i64>(2),"blocked":r.get::<_,i64>(3)}));
            }
        }
        result["rankings"] = rankings;
        result["series"] = Value::Array(series);
        result["seconds"] = json!(seconds);
        result["counts"] = counts;
        result["reasons"] = reasons;
    }
    tx.commit().await?;
    result["gaps"] = resources::gaps(&id, seconds).await;
    // Warnings describe the whole deployment, like the resources page.
    if user.all_sites(&app) {
        result["warnings"] = json!(*app.0.warnings.borrow());
    }
    Ok(Json(result))
}

// Visitors choose the names of form and JSON fields. Only operators need them.
fn hide_fields(event: &mut Value) {
    let rules = event.pointer_mut("/crs/rules");
    for rule in rules
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        rule.remove("fields");
    }
}

pub async fn events(
    State(app): State<App>,
    Path(id): Path<String>,
    Extension(role): Extension<Role>,
    Query(f): Query<Filters>,
) -> Api {
    app.site(&id)?;
    let limit = f.limit.unwrap_or(30);
    let min = f.min_ms.unwrap_or(0);
    if !(1..=500).contains(&limit)
        || !(0..=9007199254740991).contains(&min)
        || f.bucket_end
            .is_some_and(|t| !(0..=253402300799999).contains(&t))
        || f.route.len() > 32
        || f.reason.len() > 24
        || !(matches!(f.country.as_str(), "" | "unknown")
            || (f.country.len() == 2 && f.country.bytes().all(|c| c.is_ascii_uppercase())))
        || !(matches!(f.crawler.as_str(), "" | "unlisted" | "listed" | "all")
            || mirsox_agent::rules::is_crawler(&f.crawler))
        || f.q.chars().count() > 64
        || !matches!(
            f.action.as_deref(),
            None | Some(
                "denied" | "blocked" | "allowed" | "observed" | "limited" | "error" | "rejected"
            )
        )
    {
        return Err(INVALID);
    }
    let width = if f.bucket_end.is_some() {
        f.seconds()? / 60
    } else {
        f.seconds()?
    };
    let q = f.q.trim().to_lowercase();
    let db = app.db().await?;
    let rows = db
        .query(
            include_str!("events.sql"),
            &[
                &id,
                &role.operator,
                &f.cursor()?,
                &width,
                &f.bucket_end,
                &min,
                &f.action,
                &f.route,
                &f.reason,
                &q,
                &(limit + 1),
                &f.crawler,
                &f.country,
            ],
        )
        .await?;
    let more = rows.len() > limit as usize;
    let mut events: Vec<Value> = rows.iter().take(limit as usize).map(|r| r.get(0)).collect();
    if !role.operator {
        events.iter_mut().for_each(hide_fields);
    }
    Ok(Json(json!({"events":events,"more":more})))
}

pub async fn audit(
    State(app): State<App>,
    Extension(role): Extension<Role>,
    Path(id): Path<String>,
    Query(f): Query<Filters>,
) -> Api {
    if !role.operator {
        return Err(FORBIDDEN);
    }
    app.site(&id)?;
    app.list(
        "SELECT row_to_json(a) FROM (SELECT seq,at,operation,subject,detail,actor FROM audit
        WHERE site=$1 AND seq<$2 ORDER BY seq DESC LIMIT 51) a",
        &[&id, &f.cursor()?],
    )
    .await
}
pub async fn cases(
    State(app): State<App>,
    Extension(role): Extension<Role>,
    Path(id): Path<String>,
    Query(f): Query<Filters>,
) -> Api {
    app.site(&id)?;
    let Json(mut cases) = app.list("SELECT row_to_json(c) FROM (SELECT i.request_id,i.updated,i.note,i.state,i.revision AS incident_revision,e.at,e.action,e.reason,e.route,
        e.client,e.status,e.method,e.ms,e.crs,e.rule_id,e.bot_source,e.risk,e.revision,e.generation,e.engine FROM investigations i LEFT JOIN traffic e ON i.site=e.site AND i.request_id=e.request_id
        WHERE i.site=$1 AND (i.state='resolved')=$2 ORDER BY i.updated DESC,i.request_id LIMIT 51 OFFSET $3) c",
        &[&id,&f.resolved,&i64::from(f.offset)]).await?;
    if !role.operator {
        cases
            .as_array_mut()
            .into_iter()
            .flatten()
            .for_each(hide_fields);
    }
    Ok(Json(cases))
}

/// What each CRS rule blocked or would have blocked, by route and field.
pub async fn inspection(
    State(app): State<App>,
    Extension(role): Extension<Role>,
    Path(id): Path<String>,
    Query(f): Query<Filters>,
) -> Api {
    app.site(&id)?;
    app.list(
        include_str!("inspection.sql"),
        &[&id, &f.seconds()?, &role.operator],
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Triage {
    state: String,
    #[serde(default)]
    note: String,
    /// The `incident_revision` this edit started from, or 0 to open a new incident.
    expected_revision: Option<i64>,
}
pub async fn triage(
    State(app): State<App>,
    Path((id, req)): Path<(String, String)>,
    Json(t): Json<Triage>,
) -> Api {
    app.site(&id)?;
    if !matches!(t.state.as_str(), "open" | "reviewing" | "resolved")
        || t.note.chars().count() > 500
        || t.expected_revision.is_some_and(|r| r < 0)
    {
        return Err(INVALID);
    }
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    if tx
        .query_opt(
            "SELECT 1 FROM traffic WHERE site=$1 AND request_id=$2 UNION ALL
        SELECT 1 FROM investigations WHERE site=$1 AND request_id=$2 LIMIT 1",
            &[&id, &req],
        )
        .await?
        .is_none()
    {
        return Err(Error(StatusCode::NOT_FOUND, "Unknown event"));
    }
    let revision = tx
        .query_opt(
            "INSERT INTO investigations(site,request_id,state,note) VALUES($1,$2,$3,$4)
        ON CONFLICT(site,request_id) DO UPDATE SET state=excluded.state,note=excluded.note,
            updated=now(),revision=investigations.revision+1
        WHERE $5::bigint IS NULL OR investigations.revision=$5 RETURNING revision",
            &[&id, &req, &t.state, &t.note, &t.expected_revision],
        )
        .await?
        .map(|row| row.get::<_, i64>(0))
        .filter(|new| t.expected_revision.is_none_or(|old| *new == old + 1))
        .ok_or(Error(
            StatusCode::CONFLICT,
            "Incident changed. Copy your note, then reopen the incident to see the latest version.",
        ))?;
    tx.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'Incident updated',$2,$3,$4)",
        &[&id, &req, &t.state, &accounts::actor()],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"state":t.state,"incident_revision":revision})))
}
#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    denied: i32,
    errors: i32,
}
impl Default for Thresholds {
    fn default() -> Self {
        Self {
            denied: 20,
            errors: 5,
        }
    }
}
pub async fn thresholds(State(app): State<App>, Path(id): Path<String>) -> Api {
    app.site(&id)?;
    let row=app.db().await?.query_opt("SELECT json_build_object('denied',denied,'errors',errors) FROM alert_rules WHERE site=$1",&[&id]).await?;
    Ok(Json(
        row.map(|r| r.get(0))
            .unwrap_or_else(|| json!(Thresholds::default())),
    ))
}
pub async fn configure(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(t): Json<Thresholds>,
) -> Api {
    app.site(&id)?;
    if !(0..=1000000).contains(&t.denied) || !(0..=1000000).contains(&t.errors) {
        return Err(INVALID);
    }
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    tx.execute(
        "INSERT INTO alert_rules(site,denied,errors) VALUES($1,$2,$3)
        ON CONFLICT(site) DO UPDATE SET denied=excluded.denied,errors=excluded.errors",
        &[&id, &t.denied, &t.errors],
    )
    .await?;
    tx.execute("INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'Alert thresholds changed','60 seconds',$2,$3)",
        &[&id,&format!("{} denials, {} errors",t.denied,t.errors), &accounts::actor()]).await?;
    tx.commit().await?;
    Ok(Json(json!(t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewers_see_rules_without_field_names() {
        let mut event = json!({"crs":{"score":8,"rules":[{"id":942100,"fields":["comment"]}]}});
        hide_fields(&mut event);
        assert_eq!(event, json!({"crs":{"score":8,"rules":[{"id":942100}]}}));
        for other in [json!({"crs":null}), json!({"id":1})] {
            let mut event = other.clone();
            hide_fields(&mut event);
            assert_eq!(event, other);
        }
    }
}
