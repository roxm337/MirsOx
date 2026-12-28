//! Disposable, isolated demo sites. Neither has access to MirsOx configuration.
use axum::{
    Json, Router,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
    response::Html,
    routing::get,
};
use serde_json::json;

async fn catalog(request: HeaderMap) -> (HeaderMap, &'static str) {
    let mut response = HeaderMap::new();
    if let Some(peer) = request.get("x-forwarded-for") {
        response.insert("demo-peer", peer.clone());
    }
    (response, "Catalog\n")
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
                println!(
                    "MIRSOX_RECEIPT {}",
                    json!({"id":id,"source":"origin","service":service})
                );
                next.run(req)
            },
        ))
    } else {
        app
    };
    axum::serve(tokio::net::TcpListener::bind("0.0.0.0:8000").await?, app).await
}
