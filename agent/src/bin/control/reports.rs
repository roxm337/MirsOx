use super::*;

pub async fn geography(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(f): Query<operations::Filters>,
) -> Api {
    app.site(&id)?;
    app.list(
        "SELECT row_to_json(r) FROM (
        SELECT coalesce(country,'unknown') code,count(*) total,
            count(*) FILTER (WHERE action='blocked') blocked,
            count(*) FILTER (WHERE reason='inspection' AND crs IS NOT NULL) confirmed
        FROM traffic WHERE site=$1 AND at>now()-$2::bigint*interval '1 second' AND at<=now()
        AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')
        AND action IN ('blocked','limited') GROUP BY 1 ORDER BY total DESC,code) r",
        &[&id, &f.seconds()?],
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    cadence: String,
    deliver: bool,
}

pub async fn schedule(State(app): State<App>, Path(id): Path<String>) -> Api {
    app.site(&id)?;
    let row=app.db().await?.query_one("SELECT json_build_object(
        'schedule',(SELECT json_build_object('cadence',cadence,'deliver',deliver,'due',due)
                    FROM report_schedule WHERE site=$1),
        'archive',(SELECT json_agg(r) FROM (SELECT seq,created,cadence,delivery FROM report_archive
                   WHERE site=$1 AND created>now()-interval '30 days' ORDER BY seq DESC LIMIT 60) r))",
        &[&id]).await?;
    let mut data: Value = row.get(0);
    data["webhook"] = json!(app.0.report_hook.is_some());
    Ok(Json(data))
}

pub async fn configure(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(s): Json<Schedule>,
) -> Api {
    app.site(&id)?;
    if !matches!(s.cadence.as_str(), "daily" | "weekly" | "off")
        || (s.deliver && (app.0.report_hook.is_none() || s.cadence == "off"))
    {
        return Err(INVALID);
    }
    let mut db = app.enforcement().await?;
    let tx = db.transaction().await?;
    if s.cadence == "off" {
        tx.execute("DELETE FROM report_schedule WHERE site=$1", &[&id])
            .await?;
    } else {
        tx.execute("INSERT INTO report_schedule(site,cadence,deliver,due) VALUES($1,$2,$3,now())
            ON CONFLICT(site) DO UPDATE SET cadence=excluded.cadence,deliver=excluded.deliver,
            due=CASE WHEN report_schedule.cadence=excluded.cadence THEN report_schedule.due ELSE now() END",
            &[&id,&s.cadence,&s.deliver]).await?;
    }
    let delivery = if s.deliver {
        "Webhook enabled"
    } else {
        "Local only"
    };
    tx.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,'Report schedule',$2,$3,$4)",
        &[&id, &s.cadence, &delivery, &accounts::actor()],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"saved":true})))
}

pub async fn archive(State(app): State<App>, Path((id, seq)): Path<(String, i64)>) -> Api {
    app.site(&id)?;
    let row = app
        .db()
        .await?
        .query_opt(
            "SELECT snapshot FROM report_archive
        WHERE site=$1 AND seq=$2 AND created>now()-interval '30 days'",
            &[&id, &seq],
        )
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND, "Report unavailable"))?;
    Ok(Json(row.get(0)))
}

// One site whose report cannot be built must not hold up the others.
async fn generate(app: &App, sites: &[String]) -> Api<bool> {
    let mut db = app.db().await?;
    let tx = db.transaction().await?;
    let Some(job) = tx
        .query_opt(
            "SELECT site,cadence,deliver FROM report_schedule
        WHERE site=ANY($1::text[]) AND due<=now() ORDER BY due LIMIT 1 FOR UPDATE SKIP LOCKED",
            &[&sites],
        )
        .await?
    else {
        return Ok(false);
    };
    let site: String = job.get(0);
    if let Err(error) = write(app, &tx, &job).await {
        tx.rollback().await?;
        db.execute(
            "UPDATE report_schedule SET due=now()+interval '10 minutes' WHERE site=$1",
            &[&site],
        )
        .await?;
        eprintln!("The scheduled report of {site} failed. Next attempt in 10 minutes");
        return Err(error);
    }
    tx.commit().await?;
    Ok(true)
}

// Keep schedule advancement and snapshot creation atomic. Release the database
// connection before attempting optional delivery.
async fn write(
    app: &App,
    tx: &tokio_postgres::Transaction<'_>,
    job: &tokio_postgres::Row,
) -> Api<()> {
    let site: &str = job.get(0);
    let cadence: &str = job.get(1);
    let send: bool = job.get(2);
    let seconds: i64 = if cadence == "daily" { 86400 } else { 604800 };
    // Scheduled reports may outlast the limit for interactive reads.
    tx.batch_execute("SET LOCAL statement_timeout='60s'")
        .await?;
    let mut report: Value = tx
        .query_one(include_str!("report.sql"), &[&site, &seconds])
        .await?
        .get(0);
    report["gaps"] = resources::gaps(site, seconds).await;
    let status = match (send, app.0.report_hook.is_some()) {
        (false, _) => "local",
        (true, false) => "unconfigured",
        (true, true) => "pending",
    };
    let seq: i64 = tx
        .query_one(
            "INSERT INTO report_archive(site,cadence,snapshot,delivery)
        VALUES($1,$2,$3,$4) RETURNING seq",
            &[&site, &cadence, &report, &status],
        )
        .await?
        .get(0);
    tx.execute(
        "UPDATE report_schedule SET due=now()+$2::bigint*interval '1 second' WHERE site=$1",
        &[&site, &seconds],
    )
    .await?;
    if send && let Some((_, url)) = &app.0.report_hook {
        tx.execute(
            "INSERT INTO deliveries(kind,event_id,site,target) VALUES ('report',$1,$2,$3)",
            &[&seq, &site, &monitoring::fingerprint(url)],
        )
        .await?;
    }
    Ok(())
}

pub async fn worker(app: App) {
    let sites: Vec<_> = app.0.config.sites.iter().map(|s| s.id.clone()).collect();
    loop {
        match generate(&app, &sites).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => eprintln!("Scheduled report processing delayed"),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
