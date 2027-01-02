use super::*;
use redis::AsyncCommands;
use std::net::IpAddr;

pub async fn bots(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(f): Query<operations::Filters>,
) -> Api {
    app.site(&id)?;
    let rows=app.db().await?.query("SELECT coalesce(bot_source,'unlisted'),count(*),
        count(*) FILTER (WHERE action IN ('blocked','limited')),count(DISTINCT client),to_json(max(at))
        FROM traffic WHERE site=$1 AND at>now()-$2::bigint*interval '1 second' AND at<=now()
        AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')
        AND (bot_source IS NOT NULL OR reason='bots')
        GROUP BY 1 ORDER BY 2 DESC,1",&[&id,&f.seconds()?]).await?;
    let groups:Vec<_>=rows.iter().map(|r|{
        let key:&str=r.get(0);
        let ai=matches!(key,"gpt"|"oaisearch"|"oaiads"|"chatgpt"|"claude"|"perplexity"|"perplexityuser");
        json!({"source":key,"label":feeds::label(key),"ai_provider":ai,
            "total":r.get::<_,i64>(1),"denied":r.get::<_,i64>(2),"clients":r.get::<_,i64>(3),"last":r.get::<_,Value>(4)})
    }).collect();
    Ok(Json(json!({"groups":groups})))
}

#[derive(Deserialize)]
struct Evidence {
    active: usize,
    sources: Vec<String>,
    country: Option<String>,
    asn: Option<u32>,
    organization: Option<String>,
    databases: mirsox_agent::geo::Availability,
    checked: u64,
}

async fn evidence(app: &App, ip: IpAddr) -> Option<Evidence> {
    let res = app
        .0
        .intel
        .post("http://localhost/lookup")
        .header("content-type", "application/json")
        .body(serde_json::to_string(&ip).ok()?)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    serde_json::from_slice(&res.bytes().await.ok()?).ok()
}

/// The lists that contain an address, as the agent has them loaded.
pub(super) async fn listed(app: &App, ip: IpAddr) -> Option<Vec<String>> {
    Some(evidence(app, ip).await?.sources)
}

async fn intelligence(app: &App, ip: IpAddr) -> Option<Value> {
    let info = evidence(app, ip).await?;
    let sources: Vec<_> = info
        .sources
        .iter()
        .map(|key| json!({"id":key,"label":feeds::label(key)}))
        .collect();
    Some(
        json!({"active":info.active,"sources":sources,"country":info.country,"asn":info.asn,"organization":info.organization,"databases":info.databases,"checked":info.checked}),
    )
}

async fn enrich(app: &App, id: &str, ip: IpAddr, result: &mut Value) {
    let mut cache = app.0.cache.clone();
    let (intel, ttl) = tokio::join!(
        intelligence(app, ip),
        cache.ttl::<_, i64>(format!(
            "waf:v1:{id}:ban:{}",
            mirsox_agent::client_subject(ip)
        ))
    );
    result["intel"] = json!(intel);
    result["ban_seconds"] = json!(ttl.ok().map(|t| t.max(0)));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    address: IpAddr,
}

/// The client that an address belonged to in the last hour.
pub(super) async fn reference(
    db: &impl deadpool_postgres::GenericClient,
    site: &str,
    ip: IpAddr,
) -> Api<Option<String>> {
    // Activity is recorded per client, which is a whole /64 for IPv6.
    let first = mirsox_agent::client_subject(ip);
    let last = match first {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) | u128::from(u64::MAX)).into()),
        v4 => v4,
    };
    let row = db
        .query_opt(
            "SELECT client FROM recent_clients
        WHERE site=$1 AND address BETWEEN $2 AND $3 AND seen>now()-interval '1 hour' ORDER BY seen DESC LIMIT 1",
            &[&site, &first, &last],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

pub async fn lookup(
    State(app): State<App>,
    Path(id): Path<String>,
    Extension(role): Extension<Role>,
    Json(input): Json<Lookup>,
) -> Api {
    if !role.operator {
        return Err(FORBIDDEN);
    }
    app.site(&id)?;
    let ip = input.address.to_canonical();
    let db = app.db().await?;
    let reference = reference(&db, &id, ip).await?;
    let mut result = json!({"address":ip,"reference":reference});
    enrich(&app, &id, ip, &mut result).await;
    Ok(Json(result))
}

pub async fn client(
    State(app): State<App>,
    Path((id, reference)): Path<(String, String)>,
    Extension(role): Extension<Role>,
) -> Api {
    app.site(&id)?;
    if reference.len() != 20 || !reference.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(INVALID);
    }
    let mut result: Value = app
        .db()
        .await?
        .query_opt(
            include_str!("client.sql"),
            &[&id, &reference, &role.operator],
        )
        .await?
        .ok_or(Error(
            StatusCode::NOT_FOUND,
            "No retained activity for this client",
        ))?
        .get(0);
    if role.operator
        && let Some(ip) = result["address"].as_str().and_then(|s| s.parse().ok())
    {
        enrich(&app, &id, ip, &mut result).await;
    }
    Ok(Json(result))
}
