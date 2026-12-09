//! Local web UI and wallet API (axum). Binds to 127.0.0.1 only: the transfer
//! endpoint signs with wallets in the data directory, so it must not be
//! exposed to a network. Node-to-node traffic uses gRPC (see `ql-node`).

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use ql_core::SignedTransfer;

use crate::BoxResult;
use crate::bench::bench_all;
use crate::service::Service;

const INDEX_HTML: &str = include_str!("web/index.html");
const MAX_BENCH_ITERS: u32 = 50;
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct TransferReq {
    from: String,
    password: Zeroizing<String>,
    to: String,
    amount: u64,
    /// Default: the currently suggested fee for the wallet's scheme.
    #[serde(default)]
    fee: Option<u64>,
}

#[derive(Deserialize)]
struct BenchReq {
    iterations: u32,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

/// Run blocking or CPU-heavy work (key unlocking, signing, file reads) off the
/// async workers and turn the result into a JSON response.
async fn blocking<T, F>(f: F) -> Response
where
    T: Serialize + Send + 'static,
    F: FnOnce() -> BoxResult<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn block(State(svc): State<Arc<Service>>, axum::extract::Path(height): axum::extract::Path<u64>) -> Response {
    blocking(move || svc.block(height)).await
}

async fn state(State(svc): State<Arc<Service>>) -> Response {
    blocking(move || svc.snapshot()).await
}

/// Signed by the wallet elsewhere; the node never sees a password or key.
async fn submit(State(svc): State<Arc<Service>>, Json(st): Json<SignedTransfer>) -> Response {
    blocking(move || svc.submit(st)).await
}

/// Local convenience for the web UI: the node unlocks the wallet and signs.
async fn transfer(State(svc): State<Arc<Service>>, Json(r): Json<TransferReq>) -> Response {
    blocking(move || svc.transfer_with_password(&r.from, &r.password, &r.to, r.amount, r.fee)).await
}

async fn fee(State(svc): State<Arc<Service>>) -> Response {
    blocking(move || Ok(svc.fee_quote())).await
}

async fn bench(Json(r): Json<BenchReq>) -> Response {
    blocking(move || bench_all(r.iterations.clamp(1, MAX_BENCH_ITERS))).await
}

/// True when a browser request comes from a page other than this UI.
fn is_cross_origin(headers: &HeaderMap, port: u16) -> bool {
    let allowed = [format!("http://127.0.0.1:{port}"), format!("http://localhost:{port}")];
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|origin| !allowed.iter().any(|a| a == origin))
}

/// POST endpoints sign with local keys; refuse cross-origin browser requests
/// so another web page cannot trigger transfers through this server.
async fn same_origin_posts(State(port): State<u16>, req: Request, next: Next) -> Response {
    if req.method() == Method::POST && is_cross_origin(req.headers(), port) {
        return error(StatusCode::FORBIDDEN, "cross-origin request refused");
    }
    next.run(req).await
}

pub fn router(svc: Arc<Service>, port: u16) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/state", get(state))
        .route("/api/block/{height}", get(block))
        .route("/api/fee", get(fee))
        .route("/api/submit", post(submit))
        .route("/api/transfer", post(transfer))
        .route("/api/bench", post(bench))
        .with_state(svc)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(port, same_origin_posts))
}

pub async fn serve(svc: Arc<Service>, port: u16) -> BoxResult<()> {
    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| format!("cannot bind {addr}: {e}"))?;
    println!("web UI and wallet API at http://{addr}");
    axum::serve(listener, router(svc, port)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn origin_check() {
        let mut h = HeaderMap::new();
        assert!(!is_cross_origin(&h, 8787), "no Origin header (CLI, curl) is allowed");
        h.insert(header::ORIGIN, HeaderValue::from_static("http://127.0.0.1:8787"));
        assert!(!is_cross_origin(&h, 8787));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://localhost:8787"));
        assert!(!is_cross_origin(&h, 8787));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://evil.example"));
        assert!(is_cross_origin(&h, 8787));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://127.0.0.1:9999"));
        assert!(is_cross_origin(&h, 8787));
    }
}
