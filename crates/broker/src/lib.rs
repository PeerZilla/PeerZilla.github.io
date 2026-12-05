//! Optional ephemeral PeerZilla signaling broker (profile A1).
//!
//! Memory-only routing of invitation aliases/QR routes to the owning sender
//! socket, plus relay of PAKE public values and AEAD-sealed signaling. It never
//! receives file bytes, file names, sizes, pairing passwords, QR secrets or keys.
//! No database, no disk, no payload logging. Restart drops every lease.

pub mod admission;
pub mod config;
pub mod registry;
pub mod session;
pub mod wire;

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub use config::Config;

#[derive(Clone)]
pub struct Shared {
    pub registry: Arc<Mutex<registry::Registry>>,
    pub peers: Arc<Mutex<HashMap<registry::SocketId, mpsc::Sender<wire::ServerMsg>>>>,
    next_id: Arc<AtomicU64>,
    config: Arc<Config>,
}

impl Shared {
    pub fn new(config: Config) -> Self {
        Self {
            registry: Arc::new(Mutex::new(registry::Registry::new(config.max_live_shares))),
            peers: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            config: Arc::new(config),
        }
    }
}

async fn ws_handler(
    State(shared): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    if !shared.config.origin_allowed(origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if shared.peers.lock().expect("peers lock").len() >= shared.config.max_sockets {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let ip = admission::ip_key(addr.ip());
    ws.max_message_size(wire::MAX_BROKER_MESSAGE)
        .max_frame_size(wire::MAX_BROKER_MESSAGE)
        .on_upgrade(move |socket| session::run(shared, socket, id, ip))
}

async fn health() -> &'static str {
    "ok"
}

pub fn router(shared: Shared) -> Router {
    Router::new()
        .route("/ws", get(ws_handler))
        .route("/healthz", get(health))
        .with_state(shared)
}

/// Runs the sweeper and server until the listener fails or the future is dropped.
pub async fn serve(listener: tokio::net::TcpListener, config: Config) -> std::io::Result<()> {
    let shared = Shared::new(config);
    let sweeper = shared.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let out = sweeper
                .registry
                .lock()
                .expect("registry lock")
                .sweep(Instant::now());
            session::deliver(&sweeper, out);
        }
    });
    axum::serve(
        listener,
        router(shared).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}
