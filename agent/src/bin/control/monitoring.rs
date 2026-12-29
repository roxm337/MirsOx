use super::*;
use axum::response::sse::{Event, Sse};
use std::{collections::HashMap, convert::Infallible};
use tokio::sync::watch;

// One latest snapshot per site. Slow readers skip old samples without queuing.
pub type Streams = HashMap<String, watch::Sender<String>>;
pub fn streams(config: &Deployment) -> Streams {
    config
        .sites
        .iter()
        .map(|s| (s.id.clone(), watch::channel(String::new()).0))
        .collect()
}

async fn sample(app: &App, id: &str) -> Api<String> {
    let db = app.db().await?;
    let stmt = db.prepare_cached(include_str!("live.sql")).await?;
    let snapshot: Value = db.query_one(&stmt, &[&id]).await?.get(0);
    Ok(snapshot.to_string())
}

pub async fn snapshot(State(app): State<App>, Path(id): Path<String>) -> Api<Response> {
    app.site(&id)?;
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        sample(&app, &id).await?,
    )
        .into_response())
}

pub async fn live(
    Extension(identity): Extension<accounts::Identity>,
    State(app): State<App>,
    Path(id): Path<String>,
) -> Api<Response> {
    let tx = app.0.streams.get(&id).ok_or(UNKNOWN)?;
    let rx = tx.subscribe();
    let events =
        futures_util::stream::unfold((rx, app, identity), |(mut rx, app, identity)| async move {
            rx.changed().await.ok()?;
            if !identity.active(&app).await {
                return None;
            }
            let data = rx.borrow_and_update().clone();
            Some((
                Ok::<_, Infallible>(Event::default().data(data)),
                (rx, app, identity),
            ))
        });
    Ok(Sse::new(events).into_response())
}

#[derive(Deserialize)]
pub struct Period {
    window: String,
}
pub async fn report(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(period): Query<Period>,
) -> Api {
    app.site(&id)?;
    let seconds: i64 = match period.window.as_str() {
        "24h" => 86400,
        "7d" => 604800,
        _ => return Err(INVALID),
    };
    let db = app.db().await?;
    let row = db
        .query_one(include_str!("report.sql"), &[&id, &seconds])
        .await?;
    let mut report: Value = row.get(0);
    report["gaps"] = resources::gaps(&id, seconds).await;
    Ok(Json(report))
}

pub type Hook = (reqwest::Client, reqwest::Url);
pub fn webhook(name: &str) -> Result<Option<Hook>, Box<dyn std::error::Error>> {
    let target = std::env::var(name).unwrap_or_default();
    if !target.is_empty() {
        let url = reqwest::Url::parse(&target).map_err(|_| "Invalid webhook")?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err("Webhook requires HTTPS without credentials or fragments".into());
        }
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        return Ok(Some((client, url)));
    }
    Ok(None)
}
pub async fn start(app: App) -> Result<(), Box<dyn std::error::Error>> {
    let alert = webhook("WAF_ALERT_WEBHOOK")?;
    let mut db = app.0.pool.get().await?;
    let tx = db.transaction().await?;
    tx.execute("DELETE FROM hook_targets", &[]).await?;
    if let Some((_, url)) = &alert {
        tx.execute(
            "INSERT INTO hook_targets VALUES ('incident',$1)",
            &[&fingerprint(url)],
        )
        .await?;
    }
    tx.commit().await?;
    for (kind, hook) in [("incident", alert), ("report", app.0.report_hook.clone())] {
        if let Some(hook) = hook {
            tokio::spawn(notify(app.clone(), kind, hook));
        }
    }
    for id in app.0.streams.keys().cloned().collect::<Vec<_>>() {
        let app = app.clone();
        tokio::spawn(async move {
            let tx = &app.0.streams[&id];
            loop {
                if tx.receiver_count() > 0 {
                    tx.send_replace(
                        sample(&app, &id)
                            .await
                            .unwrap_or_else(|_| r#"{"collecting":false}"#.to_string()),
                    );
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    Ok(())
}

pub(super) fn fingerprint(url: &reqwest::Url) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(url.as_str()).to_vec()
}

// The database lease outlasts all three HTTP attempts. Never hold a connection
// while waiting on a receiver. A crash after acceptance can repeat an event ID.
async fn dispatch(app: &App, kind: &str, hook: &Hook, sites: &[String]) -> Api<bool> {
    let (client, url) = hook;
    let Some(row) = app
        .db()
        .await?
        .query_opt(
            include_str!("claim.sql"),
            &[&kind, &fingerprint(url), &sites],
        )
        .await?
    else {
        return Ok(false);
    };
    let id: i64 = row.get(0);
    let attempts: i32 = row.get(1);
    let payload: Option<Value> = row.get(2);
    let sent = if let Some(ref body) = payload {
        deliver(client, url, &body.to_string()).await
    } else {
        false
    };
    let mut db = app.db().await?;
    let tx = db.transaction().await?;
    if !sent && attempts < 6 && payload.is_some() {
        tx.execute(
            "UPDATE deliveries SET due=now()+interval '30 seconds' * (1 << ($3::integer-1))
            WHERE kind=$1 AND event_id=$2 AND attempts=$3",
            &[&kind, &id, &attempts],
        )
        .await?;
    } else {
        let removed = tx
            .execute(
                "DELETE FROM deliveries WHERE kind=$1 AND event_id=$2 AND attempts=$3",
                &[&kind, &id, &attempts],
            )
            .await?;
        if removed == 1 && kind == "report" {
            let status = if sent { "sent" } else { "failed" };
            tx.execute(
                "UPDATE report_archive SET delivery=$2 WHERE seq=$1",
                &[&id, &status],
            )
            .await?;
        }
        if !sent {
            eprintln!("Delivery failed for {kind} {id}");
        }
    }
    tx.commit().await?;
    Ok(true)
}

async fn notify(app: App, kind: &'static str, hook: Hook) {
    let sites: Vec<_> = app.0.streams.keys().cloned().collect();
    loop {
        match dispatch(&app, kind, &hook, &sites).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => eprintln!("Delivery queue delayed for {kind}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

pub(super) async fn deliver(client: &reqwest::Client, url: &reqwest::Url, payload: &str) -> bool {
    for attempt in 1..=3 {
        let response = client
            .post(url.clone())
            .header("Content-Type", "application/json")
            .body(payload.to_owned())
            .send()
            .await;
        if response.is_ok_and(|r| r.status().is_success()) {
            return true;
        }
        if attempt < 3 {
            tokio::time::sleep(Duration::from_secs(attempt * 2)).await
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    #[tokio::test]
    async fn notification_retries_with_same_event() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(3);
        let receiver = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let tx = tx.clone();
                async move {
                    tx.send(body).await.unwrap();
                    if tx.capacity() == 2 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let payload = json!({"event":"waf.incident","id":42});
        assert!(deliver(&client, &url, &payload.to_string()).await);
        assert_eq!(rx.try_recv().unwrap(), payload);
        assert_eq!(rx.try_recv().unwrap(), payload);
        assert!(rx.try_recv().is_err());
        server.abort();
    }
}
