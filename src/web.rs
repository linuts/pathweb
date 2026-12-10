//! Local dashboard and JSON API.
//!
//! The binary embeds `web/` at compile time (`include_dir`) so `pathweb` does
//! not depend on the working directory or a Node build. The page is static
//! HTML plus Cytoscape; this module only serves bytes and reads the store.
//!
//! Filters (target, family, protocol, time window) are query parameters, not
//! server-side sessions, so two browser tabs can look at different slices of
//! the same database.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use futures_core::Stream;
use include_dir::{include_dir, Dir};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::events::{LiveHub, PathEvent};
use crate::model::{now_ms, validate_host, GraphQuery, Protocol, Target};
use crate::store::{LatencySubject, SqliteStore, TargetUpdate};

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<SqliteStore>,
    pub stale_after_ms: i64,
    pub default_bucket_ms: i64,
    pub demo: bool,
    pub hub: LiveHub,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/live", get(live))
        .route("/api/origins", get(list_origins))
        .route("/api/targets", get(list_targets).post(add_target))
        .route(
            "/api/targets/:host",
            patch(patch_target).delete(delete_target),
        )
        .route("/api/targets/:host/pause", post(pause_target))
        .route("/api/targets/:host/resume", post(resume_target))
        .route("/api/targets/:host/scan", post(scan_target))
        .route("/api/graph", get(graph))
        .route("/api/nodes/:id", get(node))
        .route("/api/nodes/:id/latency", get(node_latency))
        .route("/api/edges/:id/latency", get(edge_latency))
        .route("/api/events", get(events))
        .route("/assets/*path", get(asset))
        .with_state(state)
}

async fn live(State(st): State<AppState>) -> Sse<LiveStream> {
    let mut rx = st.hub.bus().subscribe_live();
    let (tx, out) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let event = match rx.recv().await {
                Ok(event) => {
                    let data = serde_json::to_string(&event).unwrap_or_else(|_| "{}".into());
                    Event::default().data(data)
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    Event::default().data(json!({"kind": "resync", "skipped": skipped}).to_string())
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            if tx.send(Ok(event)).await.is_err() {
                break;
            }
        }
    });
    Sse::new(LiveStream { rx: out }).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

struct LiveStream {
    rx: tokio::sync::mpsc::Receiver<Result<Event, Infallible>>,
}

impl Stream for LiveStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

async fn index() -> Response {
    match WEB.get_file("index.html") {
        Some(file) => html(file.contents()),
        None => (StatusCode::NOT_FOUND, "index.html missing from the binary").into_response(),
    }
}

async fn asset(Path(path): Path<String>) -> Response {
    let rel = path.trim_start_matches('/');
    match WEB.get_file(rel) {
        Some(file) => {
            let mut res = Response::new(axum::body::Body::from(file.contents()));
            res.headers_mut()
                .insert(header::CONTENT_TYPE, content_type(rel).parse().unwrap());
            res.headers_mut()
                .insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
            res
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn health(State(st): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "demo": st.demo,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn list_origins(State(st): State<AppState>) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!({ "origins": st.store.list_origins()? })))
}

async fn list_targets(State(st): State<AppState>) -> Result<Json<Value>, ApiError> {
    let targets: Vec<Value> = st.store.list_targets()?.iter().map(target_value).collect();
    Ok(Json(json!({ "targets": targets })))
}

fn target_value(target: &Target) -> Value {
    let mut value = serde_json::to_value(target).unwrap_or_else(|_| json!({}));
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "next_probe_at_ms".into(),
            json!(target.next_probe_at_ms(now_ms())),
        );
    }
    value
}

fn publish(st: &AppState, event: &PathEvent) -> Result<(), ApiError> {
    st.store.record_event(event)?;
    st.hub.sync(&st.store)?;
    Ok(())
}

#[derive(Deserialize)]
struct NewTarget {
    host: String,
    interval_secs: Option<i64>,
}

async fn add_target(
    State(st): State<AppState>,
    Json(body): Json<NewTarget>,
) -> Result<Json<Value>, ApiError> {
    let host = validate_host(&body.host).map_err(ApiError::bad)?;
    let interval = body.interval_secs.unwrap_or(120);
    if !(5..=86_400).contains(&interval) {
        return Err(ApiError::bad("interval_secs must be between 5 and 86400"));
    }
    let target = st.store.add_target(host, interval)?;
    publish(
        &st,
        &PathEvent::ProbeRequested {
            ts_ms: now_ms(),
            target: target.host.clone(),
            summary: format!("queued a probe of {}", target.host),
        },
    )?;
    Ok(Json(json!({ "target": target_value(&target) })))
}

#[derive(Deserialize, Default)]
struct PatchBody {
    interval_secs: Option<i64>,
    protocols: Option<String>,
    ip_versions: Option<String>,
    flows: Option<Option<i64>>,
    max_ttl: Option<Option<i64>>,
    timeout_ms: Option<Option<i64>>,
}

async fn patch_target(
    State(st): State<AppState>,
    Path(host): Path<String>,
    Json(body): Json<PatchBody>,
) -> Result<Json<Value>, ApiError> {
    let host = validate_host(&host).map_err(ApiError::bad)?.to_string();
    let update = TargetUpdate {
        interval_secs: body.interval_secs,
        protocols: body.protocols,
        ip_versions: body.ip_versions,
        flows: body.flows,
        max_ttl: body.max_ttl,
        timeout_ms: body.timeout_ms,
    };
    if update.is_empty() {
        return Err(ApiError::bad("no fields to change"));
    }
    let update = update.normalized().map_err(ApiError::bad)?;
    let Some(target) = st.store.update_target(&host, &update)? else {
        return Err(ApiError::not_found("no such target"));
    };
    publish(
        &st,
        &PathEvent::TargetUpdated {
            ts_ms: now_ms(),
            target: host,
            summary: format!("updated {}: every {}s", target.host, target.interval_secs),
        },
    )?;
    Ok(Json(json!({ "target": target_value(&target) })))
}

#[derive(Deserialize)]
struct DeleteQuery {
    /// `true` deletes paths that only this target used. `false` keeps them.
    purge: Option<bool>,
}

async fn delete_target(
    State(st): State<AppState>,
    Path(host): Path<String>,
    Query(q): Query<DeleteQuery>,
) -> Result<Json<Value>, ApiError> {
    let host = validate_host(&host).map_err(ApiError::bad)?.to_string();
    let Some(purge) = q.purge else {
        return Err(ApiError::bad(
            "pass purge=true to delete history or purge=false to keep it",
        ));
    };
    let removed = if purge {
        st.store.purge_target(&host)?
    } else {
        st.store.archive_target(&host)?
    };
    if !removed {
        return Err(ApiError::not_found("no such target"));
    }
    let summary = if purge {
        format!("removed {host} and deleted paths that only it used")
    } else {
        format!("stopped probing {host}. History stays in the graph")
    };
    publish(
        &st,
        &PathEvent::TargetRemoved {
            ts_ms: now_ms(),
            target: host.clone(),
            purged: purge,
            summary,
        },
    )?;
    Ok(Json(json!({ "removed": host, "purged": purge })))
}

async fn pause_target(
    State(st): State<AppState>,
    Path(host): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_pause(&st, &host, true).await
}

async fn resume_target(
    State(st): State<AppState>,
    Path(host): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_pause(&st, &host, false).await
}

async fn set_pause(st: &AppState, host: &str, paused: bool) -> Result<Json<Value>, ApiError> {
    let host = validate_host(host).map_err(ApiError::bad)?.to_string();
    if !st.store.set_paused(&host, paused)? {
        return Err(ApiError::not_found("no such target"));
    }
    let event = if paused {
        PathEvent::TargetPaused {
            ts_ms: now_ms(),
            target: host.clone(),
            summary: format!("paused {host}"),
        }
    } else {
        PathEvent::TargetResumed {
            ts_ms: now_ms(),
            target: host.clone(),
            summary: format!("resumed {host}"),
        }
    };
    publish(st, &event)?;
    Ok(Json(json!({ "host": host, "paused": paused })))
}

async fn scan_target(
    State(st): State<AppState>,
    Path(host): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let host = validate_host(&host).map_err(ApiError::bad)?.to_string();
    if !st.store.request_probe(&host)? {
        return Err(ApiError::not_found("no such target"));
    }
    publish(
        &st,
        &PathEvent::ProbeRequested {
            ts_ms: now_ms(),
            target: host.clone(),
            summary: format!("scan now {host}"),
        },
    )?;
    Ok(Json(json!({ "host": host, "probe_requested": true })))
}

#[derive(Deserialize)]
struct GraphParams {
    target: Option<String>,
    ip_version: Option<u8>,
    protocol: Option<String>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    origin: Option<i64>,
}

async fn graph(
    State(st): State<AppState>,
    Query(p): Query<GraphParams>,
) -> Result<Json<crate::model::GraphDto>, ApiError> {
    let q = graph_query(&st, &p);
    Ok(Json(st.store.graph(&q)?))
}

async fn node(State(st): State<AppState>, Path(id): Path<i64>) -> Result<Json<Value>, ApiError> {
    match st.store.node(id)? {
        Some(node) => Ok(Json(json!({ "node": node }))),
        None => Err(ApiError::not_found("no such hop")),
    }
}

#[derive(Deserialize)]
struct LatencyParams {
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    bucket_secs: Option<i64>,
}

async fn node_latency(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(p): Query<LatencyParams>,
) -> Result<Json<crate::model::LatencyReport>, ApiError> {
    Ok(Json(latency(&st, LatencySubject::Node(id), &p)?))
}

async fn edge_latency(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(p): Query<LatencyParams>,
) -> Result<Json<crate::model::LatencyReport>, ApiError> {
    Ok(Json(latency(&st, LatencySubject::Edge(id), &p)?))
}

#[derive(Deserialize)]
struct EventParams {
    limit: Option<i64>,
}

async fn events(
    State(st): State<AppState>,
    Query(p): Query<EventParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = p.limit.unwrap_or(20).clamp(1, 200);
    let events = st.store.recent_events(limit)?;
    Ok(Json(json!({ "events": events })))
}

fn latency(
    st: &AppState,
    subject: LatencySubject,
    p: &LatencyParams,
) -> Result<crate::model::LatencyReport, ApiError> {
    let now = now_ms();
    let since = p.since_ms.unwrap_or(now - 6 * 60 * 60 * 1000);
    let until = p.until_ms.unwrap_or(now);
    let bucket_ms = p
        .bucket_secs
        .unwrap_or(st.default_bucket_ms / 1000)
        .clamp(1, 86_400)
        * 1000;
    Ok(st.store.latency(subject, since, until, bucket_ms)?)
}

fn graph_query(st: &AppState, p: &GraphParams) -> GraphQuery {
    let now = now_ms();
    let target = p.target.clone().filter(|s| !s.is_empty() && s != "all");
    let protocol = p.protocol.as_deref().and_then(Protocol::parse);
    GraphQuery {
        target_host: target,
        ip_version: p.ip_version.filter(|v| *v == 4 || *v == 6),
        protocol,
        since_ms: p.since_ms.unwrap_or(now - 6 * 60 * 60 * 1000),
        until_ms: p.until_ms.unwrap_or(now),
        stale_after_ms: st.stale_after_ms,
        origin_id: p.origin.filter(|id| *id > 0),
    }
}

fn html(body: &'static [u8]) -> Response {
    let mut res = Response::new(axum::body::Body::from(body));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    res
}

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl From<crate::error::Error> for ApiError {
    fn from(err: crate::error::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: err.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventBus, LiveHub};
    use crate::probe::mock::MockProber;
    use crate::store::IngestOpts;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tower::ServiceExt;

    fn state_with_mock() -> AppState {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pathweb-web-{}-{}.db",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let store = Arc::new(SqliteStore::open(&path).unwrap());
        let g = store.upsert_target("google.com", 30, true).unwrap();
        let y = store.upsert_target("yahoo.com", 30, true).unwrap();
        let prober = MockProber { peer_shift_ms: 0 };
        let opts = IngestOpts {
            record_events: true,
            detect_spikes: false,
            ..IngestOpts::default()
        };
        for trace in prober.traces_for(
            g.id,
            "google.com",
            50_000,
            &[4],
            &[crate::model::Protocol::Udp],
            2,
        ) {
            store.ingest(&trace, &opts).unwrap();
        }
        for trace in prober.traces_for(
            y.id,
            "yahoo.com",
            50_000,
            &[4],
            &[crate::model::Protocol::Udp],
            2,
        ) {
            store.ingest(&trace, &opts).unwrap();
        }
        let cursor = store.max_event_id().unwrap();
        AppState {
            store,
            stale_after_ms: 60_000,
            default_bucket_ms: 300_000,
            demo: true,
            hub: LiveHub::new(EventBus::new(), cursor),
        }
    }

    async fn body_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn health_and_graph_show_a_merged_web() {
        let app = router(state_with_mock());
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let health: Value = body_json(health).await;
        assert_eq!(health["demo"], true);

        let graph = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/graph?since_ms=0&until_ms=60000&ip_version=4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(graph.status(), StatusCode::OK);
        let graph: Value = body_json(graph).await;
        let nodes = graph["nodes"].as_array().unwrap();
        let cpe: Vec<_> = nodes.iter().filter(|n| n["ip"] == "192.0.2.1").collect();
        assert_eq!(cpe.len(), 1);
        assert!(cpe[0]["targets"].as_array().unwrap().len() == 2);
        assert!(nodes.iter().any(|n| n["kind"] == "placeholder"));
        assert!(nodes.iter().any(|n| n["is_target"] == true));

        let id = cpe[0]["id"].as_i64().unwrap();
        let latency = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/nodes/{id}/latency?since_ms=0&until_ms=60000&bucket_secs=60"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(latency.status(), StatusCode::OK);
        let latency: Value = body_json(latency).await;
        assert!(latency["summary"]["samples"].as_u64().unwrap() >= 1);
        assert!(latency["summary"]["p90_us"].is_number() || latency["summary"]["p90_us"].is_null());
    }

    #[tokio::test]
    async fn target_edits_pause_scan_and_delete_are_explicit() {
        let app = router(state_with_mock());
        let patched = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/targets/google.com")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"interval_secs":45,"protocols":"udp","ip_versions":"4","flows":3,"max_ttl":16,"timeout_ms":500}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patched.status(), StatusCode::OK);
        let patched: Value = body_json(patched).await;
        assert_eq!(patched["target"]["interval_secs"], 45);
        assert_eq!(patched["target"]["protocols"], "udp");
        assert_eq!(patched["target"]["ip_versions"], "4");
        assert_eq!(patched["target"]["flows"], 3);

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/targets/yahoo.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

        let paused = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/targets/yahoo.com/pause")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paused.status(), StatusCode::OK);

        let scan = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/targets/yahoo.com/scan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scan.status(), StatusCode::OK);
        let scan: Value = body_json(scan).await;
        assert_eq!(scan["probe_requested"], true);

        let kept = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/targets/yahoo.com?purge=false")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(kept.status(), StatusCode::OK);
        let kept: Value = body_json(kept).await;
        assert_eq!(kept["purged"], false);
    }
}
