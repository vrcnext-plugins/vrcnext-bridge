//! Which routes exist, and which only exist when they were asked for.
//!
//! The plugin system reaches the bridge over `/v1/ws` and opens with `/v1/health`; that pair is
//! the whole of normal operation. Everything else is a second way into the same services, and a
//! default bridge must not answer on it — which is a property of the router, not of a handler,
//! so it is checked here by asking the router itself.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a failing assertion is how a test reports; panicking here is the point"
)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use clap::Parser as _;
use tower::ServiceExt as _;
use vrcnext_bridge_core::{NullLogWriter, ServiceRegistry};

use super::{AppState, router};
use crate::broadcast::Broadcaster;
use crate::config::Config;
use crate::http::guard::Guard;

const TOKEN: &str = "test-token";

fn app(rest: bool) -> axum::Router {
    let config = Config::parse_from(["vrcnext-bridge"]);
    let guard = Arc::new(Guard::new(&config, TOKEN.to_owned()));
    let state = Arc::new(AppState {
        guard: Arc::clone(&guard),
        services: Arc::new(ServiceRegistry::new()),
        log_writer: Arc::new(NullLogWriter),
        broadcaster: Broadcaster::detached(),
    });
    router(rest, state, guard)
}

fn call(method: &str, path: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("request")
}

async fn status(rest: bool, method: &str, path: &str) -> StatusCode {
    app(rest)
        .oneshot(call(method, path))
        .await
        .expect("response")
        .status()
}

async fn body_of(rest: bool, method: &str, path: &str) -> String {
    let response = app(rest)
        .oneshot(call(method, path))
        .await
        .expect("response");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn the_socket_and_the_probe_are_always_served() {
    for rest in [false, true] {
        assert_eq!(
            status(rest, "GET", "/v1/health").await,
            StatusCode::OK,
            "rest={rest}"
        );
        // A plain GET on the socket route is a failed upgrade, not a missing route: 400, never 404.
        assert_ne!(
            status(rest, "GET", "/v1/ws").await,
            StatusCode::NOT_FOUND,
            "rest={rest}"
        );
    }
}

#[tokio::test]
async fn a_default_bridge_does_not_answer_on_the_rest_surface() {
    assert_eq!(
        status(false, "POST", "/v1/plugins/build").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(false, "POST", "/v1/remote/eval").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(false, "GET", "/v1/describe").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn with_rest_the_surface_is_there_and_reaches_the_registry() {
    assert_eq!(status(true, "GET", "/v1/describe").await, StatusCode::OK);
    // The registry is empty, so the call lands on "unknown_service" — a sentence only the `call`
    // handler produces. Both answers are 404; which one came back is what says the route exists.
    let reached = body_of(true, "POST", "/v1/plugins/build").await;
    assert!(reached.contains("unknown_service"), "{reached}");
    let missing = body_of(false, "POST", "/v1/plugins/build").await;
    assert!(missing.contains("not_found"), "{missing}");
}

#[tokio::test]
async fn the_refusal_names_the_flag_rather_than_looking_like_a_typo() {
    let text = body_of(false, "POST", "/v1/plugins/build").await;
    assert!(text.contains("--dev"), "{text}");
}

#[tokio::test]
async fn the_probe_names_no_services_without_a_token() {
    let response = app(false)
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(body["ok"], true);
    assert!(body["version"].is_string());
    assert_eq!(
        body.as_object().map(serde_json::Map::len),
        Some(2),
        "{body}"
    );
}

/// Serve the default router on an ephemeral loopback port; the address to reach it at.
async fn serve() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app(false)).await });
    addr
}

/// Open `/v1/ws` as VRCNext's `file://` page does, with `Origin: null`, present `token`, and
/// return the first frame the bridge answers with.
async fn null_origin_hello(
    addr: std::net::SocketAddr,
    token: &str,
) -> tokio_tungstenite::tungstenite::Message {
    opaque_origin_hello(addr, "null", token).await
}

/// Open `/v1/ws` with `origin`, present `token`, and return the first frame answered.
async fn opaque_origin_hello(
    addr: std::net::SocketAddr,
    origin: &str,
    token: &str,
) -> tokio_tungstenite::tungstenite::Message {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};

    let mut request = format!("ws://{addr}/v1/ws")
        .into_client_request()
        .expect("request");
    request
        .headers_mut()
        .insert("origin", origin.parse().expect("header"));
    let (mut socket, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("an opaque origin may open the socket");
    let hello = serde_json::json!({"type": "hello", "token": token, "client": "test"});
    socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .expect("send");
    socket.next().await.expect("a frame").expect("not an error")
}

#[tokio::test]
async fn a_null_origin_pairs_over_the_socket_with_the_token() {
    let addr = serve().await;
    let reply = null_origin_hello(addr, TOKEN).await;
    let text = reply.into_text().expect("text");
    assert!(text.as_str().contains("\"type\":\"welcome\""), "{text}");
}

#[tokio::test]
async fn a_null_origin_with_a_wrong_token_is_closed() {
    use tokio_tungstenite::tungstenite::Message;
    let addr = serve().await;
    let reply = null_origin_hello(addr, "not-the-token").await;
    let Message::Close(Some(frame)) = reply else {
        panic!("expected a close, got {reply:?}");
    };
    assert_eq!(u16::from(frame.code), 1008);
    assert_eq!(frame.reason.as_str(), "unauthorized");
}

#[tokio::test]
async fn a_file_origin_pairs_over_the_socket_with_the_token() {
    use tokio_tungstenite::tungstenite::Message;
    let addr = serve().await;
    let reply = opaque_origin_hello(addr, "file://", TOKEN).await;
    let text = reply.into_text().expect("text");
    assert!(text.as_str().contains("\"type\":\"welcome\""), "{text}");

    let reply = opaque_origin_hello(addr, "file://", "not-the-token").await;
    let Message::Close(Some(frame)) = reply else {
        panic!("expected a close, got {reply:?}");
    };
    assert_eq!(u16::from(frame.code), 1008);
    assert_eq!(frame.reason.as_str(), "unauthorized");
}

#[tokio::test]
async fn file_origin_variants_cannot_open_the_socket() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let addr = serve().await;
    for origin in ["file://x", "FILE://", "file:///"] {
        let mut request = format!("ws://{addr}/v1/ws")
            .into_client_request()
            .expect("request");
        request
            .headers_mut()
            .insert("origin", origin.parse().expect("header"));
        assert!(
            tokio_tungstenite::connect_async(request).await.is_err(),
            "{origin} should be refused"
        );
    }
}

#[tokio::test]
async fn opaque_origins_are_refused_on_every_unauthenticated_route() {
    for origin in ["null", "file://"] {
        for (method, path) in [
            ("GET", "/v1/health"),
            ("OPTIONS", "/v1/health"),
            ("OPTIONS", "/v1/ws"),
            ("GET", "/v1/ws"),
        ] {
            let response = app(false)
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("origin", origin)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{origin} {method} {path}"
            );
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin"),
                "{method} {path}"
            );
        }
        // The REST surface too, even with the token: a page with an opaque origin gets the socket
        // and nothing else.
        let response = app(true)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/plugins/list")
                    .header("origin", origin)
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
    }
}

#[tokio::test]
async fn a_probe_that_closes_without_a_hello_costs_only_its_upgrade() {
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let addr = serve().await;
    // Burst 10: eight probes at one token each leave room for the real hello; at two each
    // (upgrade plus a penalty) the hello's upgrade would be refused.
    for _ in 0..8 {
        let mut request = format!("ws://{addr}/v1/ws")
            .into_client_request()
            .expect("request");
        request
            .headers_mut()
            .insert("origin", "file://".parse().expect("header"));
        let (mut socket, _) = tokio_tungstenite::connect_async(request)
            .await
            .expect("probe opens");
        socket.close(None).await.expect("close");
        while socket.next().await.is_some() {}
        let _ = socket.flush().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let reply = opaque_origin_hello(addr, "file://", TOKEN).await;
    let text = reply.into_text().expect("text");
    assert!(text.as_str().contains("\"type\":\"welcome\""), "{text}");
}
