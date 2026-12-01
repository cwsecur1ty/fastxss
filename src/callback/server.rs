//! FastXSS's own blind-XSS callback listener.
//!
//! Decision a (Cameron, 2026-11-30): the listener runs only in blind mode
//! without `--oast-domain`, and it binds [`CALLBACK_BIND_IP`], loopback only.
//! There is deliberately no option to bind anywhere else.
//!
//! [`CallbackServer::start`] binds before it returns, so the caller knows the
//! real address (port 0 picks a free port) and a bind failure is reported
//! rather than lost in a background task. [`CallbackServer::shutdown`] drops
//! the server's findings sender first, so the findings channel closes even if
//! a client still holds a connection open.

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::HeaderMap,
    routing::get,
    Router,
};
use chrono::Utc;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::callback::token::{CallbackHit, TokenTracker};
use crate::scanner::traits::*;

/// The only address the listener binds: loopback.
pub const CALLBACK_BIND_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// How long [`CallbackServer::shutdown`] waits for open connections to
/// finish before it stops the server anyway.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct AppState {
    tracker: Arc<TokenTracker>,
    /// Taken (set to `None`) at shutdown, so a connection task that outlives
    /// the server can't keep the findings channel open.
    finding_tx: Arc<Mutex<Option<mpsc::Sender<Finding>>>>,
}

pub struct CallbackServer {
    local_addr: SocketAddr,
    finding_tx: Arc<Mutex<Option<mpsc::Sender<Finding>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: JoinHandle<()>,
}

impl CallbackServer {
    /// Binds `127.0.0.1:<port>` (0 picks a free port) and starts serving
    /// `GET /c/<canary>` in the background.
    pub async fn start(
        port: u16,
        tracker: Arc<TokenTracker>,
        finding_tx: mpsc::Sender<Finding>,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((CALLBACK_BIND_IP, port))).await?;
        let local_addr = listener.local_addr()?;
        info!("Callback server listening on {}", local_addr);

        let finding_tx = Arc::new(Mutex::new(Some(finding_tx)));
        let state = AppState {
            tracker,
            finding_tx: finding_tx.clone(),
        };
        // axum 0.7 (matchit 0.7) path parameters are `:name`.
        let app = Router::new()
            .route("/c/:token", get(handle_callback))
            .with_state(state);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let served = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
            if let Err(e) = served {
                debug!("Callback server stopped with an error: {}", e);
            }
        });

        Ok(Self {
            local_addr,
            finding_tx,
            shutdown_tx: Some(shutdown_tx),
            handle,
        })
    }

    /// The address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the listener. The findings sender is dropped first, so the
    /// findings channel can close whatever the open connections do.
    pub async fn shutdown(mut self) {
        if let Ok(mut tx) = self.finding_tx.lock() {
            tx.take();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if tokio::time::timeout(SHUTDOWN_GRACE, &mut self.handle)
            .await
            .is_err()
        {
            self.handle.abort();
        }
    }
}

async fn handle_callback(
    Path(token): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> &'static str {
    debug!("Callback received for token: {}", token);

    if let Some(record) = state.tracker.lookup(&token) {
        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let query_str = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&");

        let hit = CallbackHit {
            canary: token.clone(),
            source_ip: addr.ip().to_string(),
            user_agent: user_agent.clone(),
            timestamp: Utc::now(),
            query_params: query_str.clone(),
            record: record.clone(),
        };

        state.tracker.record_hit(hit);

        let evidence = format!(
            "Blind XSS callback received! Source IP: {}, User-Agent: {}, Params: {}",
            addr.ip(),
            user_agent.as_deref().unwrap_or("unknown"),
            if query_str.is_empty() { "none" } else { &query_str }
        );

        let finding = Finding::new(
            ScannerType::Blind,
            Severity::Critical,
            Confidence::Confirmed,
            record.url.clone(),
            record.injection_point.clone(),
            record.payload.clone(),
            evidence,
            RequestRecord {
                method: "GET".to_string(),
                url: format!("/c/{}", token),
                headers: Vec::new(),
                body: None,
            },
            200,
            None,
        );

        // Clone the sender out of the lock; never hold the lock across await.
        let tx = state.finding_tx.lock().ok().and_then(|g| g.clone());
        if let Some(tx) = tx {
            let _ = tx.send(finding).await;
        }

        info!(
            "BLIND XSS CONFIRMED! Callback from {} for injection at {}",
            addr.ip(),
            record.url
        );
    }

    // An empty 200 response
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::blind::BlindInjectionRecord;
    use dashmap::DashMap;

    const TOKEN: &str = "fxsstest0001";

    fn tracker_with_token() -> Arc<TokenTracker> {
        let map = Arc::new(DashMap::new());
        map.insert(
            TOKEN.to_string(),
            BlindInjectionRecord {
                url: "http://192.0.2.10/feedback".to_string(),
                injection_point: InjectionPoint {
                    name: "comment".to_string(),
                    location: ParamLocation::Body,
                    original_value: None,
                    context: None,
                },
                payload: format!("<img src=\"http://127.0.0.1:8844/c/{TOKEN}\">"),
            },
        );
        Arc::new(TokenTracker::new(map))
    }

    fn loopback_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    /// Decision a: the listener binds loopback, never every interface.
    #[tokio::test]
    async fn listener_binds_loopback_only() {
        let (tx, _rx) = mpsc::channel(8);
        let server = CallbackServer::start(0, tracker_with_token(), tx)
            .await
            .expect("bind 127.0.0.1:0");
        let addr = server.local_addr();
        assert_eq!(addr.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), "{addr}");
        assert!(addr.ip().is_loopback(), "{addr}");
        assert!(!addr.ip().is_unspecified(), "{addr}");
        assert_ne!(addr.port(), 0);
        server.shutdown().await;
    }

    /// A callback for a known canary becomes a Blind finding; shutdown then
    /// closes the findings channel even with a client's connection still
    /// pooled (kept alive).
    #[tokio::test]
    async fn callback_becomes_a_finding_and_shutdown_closes_the_channel() {
        let (tx, mut rx) = mpsc::channel(8);
        let server = CallbackServer::start(0, tracker_with_token(), tx)
            .await
            .expect("bind 127.0.0.1:0");
        let client = loopback_client();

        let url = format!("http://{}/c/{TOKEN}?c=x", server.local_addr());
        let resp = client.get(&url).send().await.expect("callback request");
        assert_eq!(resp.status(), 200);

        let finding = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a finding within 5 s")
            .expect("the channel is open");
        assert_eq!(finding.scanner_type, ScannerType::Blind);
        assert_eq!(finding.injection_point.name, "comment");

        // An unknown canary is ignored.
        let other = format!("http://{}/c/fxssunknown0", server.local_addr());
        client.get(&other).send().await.expect("unknown-canary request");

        server.shutdown().await;
        let closed = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the channel closes within 5 s of shutdown");
        assert!(closed.is_none(), "no finding for an unknown canary");
        drop(client);
    }
}
