//! Disposable, isolated demo sites. Neither has access to MirsOx configuration.
use axum::{
    Json, Router,
    extract::ws::{Message, WebSocketUpgrade},
    http::HeaderMap,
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let app = match std::env::args().nth(1).as_deref() {
        Some("catalog") => Router::new().fallback(get(catalog).post(catalog)),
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
    axum::serve(tokio::net::TcpListener::bind("0.0.0.0:8000").await?, app).await
}
