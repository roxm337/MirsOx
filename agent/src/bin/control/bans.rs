use super::*;
use mirsox_agent::{client_subject, subject_label};
use redis::AsyncCommands;
use std::net::IpAddr;

pub fn seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub async fn migrate(app: &App) -> redis::RedisResult<()> {
    let mut cache = app.0.cache.clone();
    for site in &app.0.config.sites {
        let prefix = format!("waf:v1:{}", site.id);
        let mut cursor = 0u64;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(format!("{prefix}:ban:*"))
                .arg("COUNT")
                .arg(500)
                .query_async(&mut cache)
                .await?;
            for key in keys {
                let ttl: i64 = cache.pttl(&key).await?;
                let member = &key[prefix.len() + 5..];
                if ttl > 0
                    && let Ok(ip) = member.parse::<IpAddr>()
                    && client_subject(ip) != ip
                {
                    widen(&mut cache, &prefix, member, client_subject(ip), ttl).await?;
                } else if ttl > 0 {
                    redis::cmd("ZADD")
                        .arg(format!("{prefix}:active"))
                        .arg("NX")
                        .arg(seconds() + ttl as f64 / 1000.)
                        .arg(member)
                        .query_async::<()>(&mut cache)
                        .await?;
                }
            }
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
    }
    Ok(())
}

// Earlier versions banned one IPv6 address. Move the ban to its /64 and keep the
// longest remaining time if several addresses shared it.
async fn widen(
    cache: &mut ConnectionManager,
    prefix: &str,
    old: &str,
    subject: IpAddr,
    ttl: i64,
) -> redis::RedisResult<()> {
    let (from, to) = (
        format!("{prefix}:ban:{old}"),
        format!("{prefix}:ban:{subject}"),
    );
    let note: Option<String> = cache.get(&from).await?;
    let current: i64 = cache.pttl(&to).await?;
    if let Some(note) = note
        && ttl > current
    {
        redis::pipe()
            .atomic()
            .cmd("SET")
            .arg(&to)
            .arg(note)
            .arg("PX")
            .arg(ttl)
            .ignore()
            .zadd(
                format!("{prefix}:active"),
                subject.to_string(),
                seconds() + ttl as f64 / 1000.,
            )
            .ignore()
            .query_async::<()>(cache)
            .await?;
    }
    redis::pipe()
        .atomic()
        .del(&from)
        .ignore()
        .zrem(format!("{prefix}:active"), old)
        .ignore()
        .query_async(cache)
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ban {
    address: IpAddr,
    seconds: u32,
    #[serde(default)]
    note: String,
}

async fn audit(
    db: &tokio_postgres::Client,
    id: &str,
    op: &str,
    address: &str,
    note: &str,
) -> Api<()> {
    db.execute(
        "INSERT INTO audit(site,operation,subject,detail,actor) VALUES($1,$2,$3,$4,$5)",
        &[&id, &op, &address, &note, &accounts::actor()],
    )
    .await?;
    Ok(())
}
pub async fn ban(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(data): Json<Ban>,
) -> Api<StatusCode> {
    app.site(&id)?;
    if !(1..=2592000).contains(&data.seconds) || data.note.chars().count() > 160 {
        return Err(INVALID);
    }
    let address = client_subject(data.address);
    let label = subject_label(address);
    let index = format!("waf:v1:{id}:active");
    let db = app.enforcement().await?;
    audit(
        &db,
        &id,
        "Ban requested",
        &label,
        &format!("{}s · {}", data.seconds, data.note),
    )
    .await?;
    redis::pipe()
        .atomic()
        .cmd("ZREMRANGEBYSCORE")
        .arg(&index)
        .arg("-inf")
        .arg(seconds())
        .ignore()
        .set_ex(
            format!("waf:v1:{id}:ban:{address}"),
            &data.note,
            data.seconds.into(),
        )
        .ignore()
        .zadd(index, address.to_string(), seconds() + data.seconds as f64)
        .ignore()
        .query_async::<()>(&mut app.0.cache.clone())
        .await?;
    audit(&db, &id, "Ban applied", &label, &data.note).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn lift(
    State(app): State<App>,
    Path((id, raw)): Path<(String, String)>,
) -> Api<StatusCode> {
    app.site(&id)?;
    let address = client_subject(raw.parse().map_err(|_| INVALID)?);
    let label = subject_label(address);
    let db = app.enforcement().await?;
    audit(&db, &id, "Lift requested", &label, "").await?;
    let (removed, _): (i64, i64) = redis::pipe()
        .atomic()
        .del(format!("waf:v1:{id}:ban:{address}"))
        .zrem(format!("waf:v1:{id}:active"), address.to_string())
        .query_async(&mut app.0.cache.clone())
        .await?;
    audit(
        &db,
        &id,
        if removed > 0 {
            "Ban lifted"
        } else {
            "No active ban"
        },
        &label,
        "",
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize, Default)]
pub struct Page {
    #[serde(default)]
    offset: u32,
}

pub async fn list(
    State(app): State<App>,
    Extension(role): Extension<Role>,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> Api {
    if !role.operator {
        return Err(FORBIDDEN);
    }
    app.site(&id)?;
    let mut cache = app.0.cache.clone();
    let index = format!("waf:v1:{id}:active");
    let start = page.offset as isize;
    let (rows,): (Vec<(String, f64)>,) = redis::pipe()
        .atomic()
        .cmd("ZREMRANGEBYSCORE")
        .arg(&index)
        .arg("-inf")
        .arg(seconds())
        .ignore()
        .zrange_withscores(index, start, start + 50)
        .query_async(&mut cache)
        .await?;
    if rows.is_empty() {
        return Ok(Json(json!([])));
    }
    let keys: Vec<_> = rows
        .iter()
        .map(|(address, _)| format!("waf:v1:{id}:ban:{address}"))
        .collect();
    let notes: Vec<Option<String>> = cache.mget(keys).await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .zip(notes)
            .filter_map(|((address, expires), note)| {
                let network = address.parse().map(subject_label).unwrap_or_default();
                note.map(|note| json!({"address":address,"network":network,"expires":expires,"note":note}))
            })
            .collect(),
    )))
}

// A successful manual ban always wins. An existing ban is never extended
// by delayed telemetry. Both the exact key and listing index use Redis time.
const AUTO: &str = r#"
local now=redis.call('TIME')
local t=tonumber(now[1])+tonumber(now[2])/1000000
if not redis.call('SET',KEYS[1],ARGV[1],'NX','EX',ARGV[2]) then return 0 end
redis.call('ZREMRANGEBYSCORE',KEYS[2],'-inf',t)
redis.call('ZADD',KEYS[2],t+tonumber(ARGV[2]),ARGV[3])
return 1
"#;

// Pages of blocks in one round. Under an attack they arrive faster than one page every two
// seconds, and a block that waits for 30 seconds no longer counts.
const PAGES: usize = 16;

// Redis answers this to PTTL for a key that does not exist.
const MISSING: i64 = -2;

/// Handle one page. Returns whether more blocks may be waiting.
async fn process_blocks(
    app: &App,
    sites: &[String],
    cursor: &mut Option<i64>,
    script: &redis::Script,
) -> Api<bool> {
    let db = app.enforcement().await?;
    let Some(after) = *cursor else {
        // Do not replay historical decisions on startup or a config change.
        *cursor = Some(
            db.query_one("SELECT coalesce(max(seq),0) FROM traffic", &[])
                .await?
                .get(0),
        );
        return Ok(false);
    };
    let mut more = false;
    let stmt = db.prepare_cached(include_str!("strikes.sql")).await?;
    for row in db.query(&stmt, &[&after, &sites]).await? {
        let site: &str = row.get(1);
        let request: &str = row.get(2);
        let hits: i64 = row.get(4);
        more = row.get(5);
        let Some(address) = row.get::<_, Option<&str>>(3) else {
            *cursor = Some(row.get(0));
            continue;
        };
        let subject = client_subject(address.parse().map_err(|_| STORAGE)?);
        let (address, label) = (subject.to_string(), subject_label(subject));
        app.0
            .cache
            .clone()
            .set_ex::<_, _, ()>(format!("waf:v1:{site}:recent-crs:{address}"), 1, 300)
            .await?;
        let Some(ttl) = app
            .site(site)?
            .crs_bans
            .as_ref()
            .and_then(|b| b.duration(hits as u64))
        else {
            *cursor = Some(row.get(0));
            continue;
        };
        // A ban in force needs no new decision. Recording one for every further block would
        // let a banned client fill the audit log.
        let key = format!("waf:v1:{site}:ban:{address}");
        if app.0.cache.clone().pttl::<_, i64>(&key).await? != MISSING {
            *cursor = Some(row.get(0));
            continue;
        }
        let note = format!("CRS · {hits} confirmed blocks in 15 min · {ttl}s · {request}");
        audit(&db, site, "Automatic ban requested", &label, &note).await?;
        let applied: i32 = script
            .key(&key)
            .key(format!("waf:v1:{site}:active"))
            .arg(&note)
            .arg(ttl)
            .arg(&address)
            .invoke_async(&mut app.0.cache.clone())
            .await?;
        *cursor = Some(row.get(0));
        audit(
            &db,
            site,
            if applied == 1 {
                "Automatic ban applied"
            } else {
                "Active ban preserved"
            },
            &label,
            &note,
        )
        .await?;
    }
    Ok(more)
}

pub async fn watch_blocks(app: App) {
    let mut cursor = None;
    let script = redis::Script::new(AUTO);
    loop {
        let t = now();
        let sites: Vec<_> = app
            .0
            .tracking
            .lock()
            .await
            .iter()
            .filter(|(_, until)| t < *until)
            .map(|(id, _)| id.clone())
            .collect();
        if sites.is_empty() {
            cursor = None;
        } else {
            for _ in 0..PAGES {
                match process_blocks(&app, &sites, &mut cursor, &script).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        eprintln!("CRS ban processing delayed");
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use mirsox_agent::CrsBans;
    #[test]
    fn escalation_has_a_ceiling() {
        let mut policy = CrsBans {
            threshold: 3,
            seconds: 30,
            max_seconds: 100,
        };
        assert_eq!(policy.duration(2), None);
        assert_eq!(policy.duration(3), Some(30));
        assert_eq!(policy.duration(6), Some(60));
        assert_eq!(policy.duration(u64::MAX), Some(100));
        policy.threshold = 0;
        assert!(!policy.valid());
    }
}
