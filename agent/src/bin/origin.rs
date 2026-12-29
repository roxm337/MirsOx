//! Disposable, isolated demo sites. Neither has access to MirsOx configuration.
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::ws::{Message, WebSocketUpgrade},
    http::{HeaderMap, StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use std::{convert::Infallible, time::Duration};

// Read each body to the end. Answering early can break a large upload.
async fn catalog(uri: Uri, request: HeaderMap, _body: Bytes) -> Response {
    if uri.path() == "/old-page" {
        return (StatusCode::FOUND, [(header::LOCATION, "/new-page")]).into_response();
    }
    if uri.path().ends_with("/slow") {
        return slow(uri.query());
    }
    let mut response = HeaderMap::new();
    if let Some(peer) = request.get("x-forwarded-for") {
        response.insert("demo-peer", peer.clone());
    }
    (response, "Catalog\n").into_response()
}

// One line per second, so a client can hold a request open: /slow?seconds=5
fn slow(query: Option<&str>) -> Response {
    let seconds = query
        .and_then(|q| q.strip_prefix("seconds=")?.parse::<u8>().ok())
        .map_or(5, |n| n.min(30));
    let lines = futures_util::stream::unfold(0, move |sent| async move {
        if sent > seconds {
            return None;
        }
        if sent > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Some((Ok::<_, Infallible>("tick\n"), sent + 1))
    });
    // Ask nginx to pass each line on as it arrives.
    ([("x-accel-buffering", "no")], Body::from_stream(lines)).into_response()
}

// A page that CRS response inspection stops. The long version starts to reach the
// visitor before the rules run.
fn listing(padding: usize) -> Html<String> {
    Html(format!(
        "<html><head><title>Index of /</title></head><body><h1>Index of /</h1>{}</body></html>",
        "<p>entry</p>\n".repeat(padding)
    ))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let app = match std::env::args().nth(1).as_deref() {
        Some("catalog") => Router::new()
            .route("/listing", get(|| async { listing(0) }))
            .route("/listing/long", get(|| async { listing(20_000) }))
            .fallback(get(catalog).post(catalog)),
        Some("forum") => Router::new()
            .route("/", get(|| async { Json(json!({"origin":"forum"})) }))
            .route(
                "/chat",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        let _ = socket.send(Message::Text("Welcome".into())).await;
                        let _ = socket.send(Message::Close(None)).await;
                    })
                }),
            )
            // Stays open and repeats each text message.
            .route(
                "/chat/room",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        while let Some(Ok(message)) = socket.recv().await {
                            if matches!(message, Message::Text(_))
                                && socket.send(message).await.is_err()
                            {
                                break;
                            }
                        }
                    })
                }),
            ),
        _ => return Err(std::io::Error::other("Specify catalog or forum")),
    };
    // Only the isolated evidence overlay enables receipts. Record arrival even
    // when the origin later returns an error or switches protocols.
    let app = if std::env::var("MIRSOX_DEMO_RECEIPTS").as_deref() == Ok("1") {
        let service = std::env::args().nth(1).unwrap();
        app.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let id = req
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .filter(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                    .unwrap_or("invalid");
                // The gateway buffers each body and sends its length.
                let body = req.headers().get(header::TRANSFER_ENCODING).is_some()
                    || req
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .is_some_and(|v| v != "0");
                println!(
                    "MIRSOX_RECEIPT {}",
                    json!({"id":id,"source":"origin","service":service,"body":body})
                );
                next.run(req)
            },
        ))
    } else {
        app
    };
    axum::serve(tokio::net::TcpListener::bind("0.0.0.0:8000").await?, app).await
}
