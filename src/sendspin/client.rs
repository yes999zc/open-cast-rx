//! Sendspin v1 WebSocket receiver supporting both client-initiated and server-initiated modes.
//!
//! Enforces `Sendspin/spec/connection.md` & `messaging.md`:
//! - Client-initiated connections (`ws://<host>:8927/sendspin`) with exponential backoff + jitter,
//! - Server-initiated listener (`_sendspin._tcp`) strictly rejecting browser `Origin` headers,
//! - Shared per-connection protocol runner in [`crate::sendspin::session`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::{accept_hdr_async, connect_async, WebSocketStream};

use crate::sendspin::noise::{PairingStore, StaticKeypair, HANDSHAKE_TIMEOUT};
use crate::sendspin::pairing::PairingHandler;
use crate::sendspin::roles::{
    default_supported_formats, derive_buffer_budget, ArtworkChannelConfig, AudioFormatSpec,
};
use crate::sendspin::session::run_session;
use crate::{
    CastCancelToken, CastError, CastSink, CastStateFeedbackReceiver, MonotonicClock, UrlGuard,
    UrlPolicy,
};

/// Optional device metadata advertised in `client/hello` (`messaging.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Device model/product name (`<= 64` UTF-8 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Manufacturer name (`<= 64` UTF-8 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    /// Client software version (`<= 64` UTF-8 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    /// Lowercase colon-separated MAC address (`aa:bb:cc:dd:ee:ff`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
}

/// Configuration for a Sendspin v1 receiver instance.
#[derive(Debug, Clone)]
pub struct SendspinConfig {
    /// Friendly name of the receiver (`<= 64` UTF-8 bytes).
    pub client_name: String,
    /// Optional device metadata for `client/hello`.
    pub device_info: Option<DeviceInfo>,
    /// Persistent Curve25519 static keypair (`client_id`).
    pub keypair: StaticKeypair,
    /// Whether this receiver admits unpaired Sentinel-keyed playback (`pairing.md`).
    pub unpaired_access: bool,
    /// Prioritized audio formats advertised in `player@v1_support`.
    pub supported_formats: Vec<AudioFormatSpec>,
    /// RAM budget in bytes used to derive `buffer_capacity`.
    pub ram_budget_bytes: usize,
    /// Requested minimum ongoing buffer duration in milliseconds (`0..=5000`).
    pub min_buffer_ms: u32,
    /// Minimum startup lead time hint in milliseconds.
    pub required_lead_time_ms: u32,
    /// Advertise `metadata@v1`.
    pub enable_metadata: bool,
    /// Advertise `artwork@v1`.
    pub enable_artwork: bool,
    /// Advertise `controller@v1`.
    pub enable_controller: bool,
    /// Artwork channel preferences when `enable_artwork` is `true`.
    pub artwork_channels: Vec<ArtworkChannelConfig>,
    /// Handshake timeout (normative SHOULD: 30 seconds).
    pub handshake_timeout: Duration,
    /// Interval between consecutive `client/time` bursts (MUST be `<= 10 s`).
    pub time_sync_interval: Duration,
    /// Maximum wait for a single `server/time` reply before timing out and retiring the burst.
    pub time_sync_reply_timeout: Duration,
    /// URL guard for client-initiated connections.
    pub url_guard: UrlGuard,
}

impl SendspinConfig {
    /// Create a default configuration with 48 kHz / 44.1 kHz stereo PCM16 priority.
    #[must_use]
    pub fn new(client_name: impl Into<String>, keypair: StaticKeypair) -> Self {
        Self {
            client_name: client_name.into(),
            device_info: None,
            keypair,
            unpaired_access: true,
            supported_formats: default_supported_formats(),
            ram_budget_bytes: 256 * 1024,
            min_buffer_ms: 160,
            required_lead_time_ms: 320,
            enable_metadata: true,
            enable_artwork: true,
            enable_controller: true,
            artwork_channels: vec![ArtworkChannelConfig::default_album_jpeg()],
            handshake_timeout: HANDSHAKE_TIMEOUT,
            time_sync_interval: Duration::from_secs(5),
            time_sync_reply_timeout: Duration::from_millis(1_000),
            url_guard: UrlGuard::new(UrlPolicy::PublicOrLan),
        }
    }

    pub(crate) fn effective_buffer_capacity(&self) -> usize {
        let (sr, ch) = self
            .supported_formats
            .first()
            .map_or((48_000, 2), |f| (f.sample_rate, f.channels));
        derive_buffer_budget(self.ram_budget_bytes, sr, ch).0
    }

    pub(crate) fn supported_roles(&self) -> Vec<String> {
        let mut roles = vec!["player@v1".to_owned()];
        if self.enable_metadata {
            roles.push("metadata@v1".to_owned());
        }
        if self.enable_artwork {
            roles.push("artwork@v1".to_owned());
        }
        if self.enable_controller {
            roles.push("controller@v1".to_owned());
        }
        roles
    }
}

/// Bound server-initiated Sendspin WebSocket listener (`_sendspin._tcp`).
pub struct SendspinServerListener {
    listener: TcpListener,
    endpoint_path: String,
}

impl SendspinServerListener {
    /// Bind a TCP listener for server-initiated Sendspin connections.
    pub async fn bind(
        bind_addr: SocketAddr,
        endpoint_path: impl Into<String>,
    ) -> Result<Self, CastError> {
        let listener = TcpListener::bind(bind_addr).await?;
        Ok(Self {
            listener,
            endpoint_path: endpoint_path.into(),
        })
    }

    /// Actual local socket address (useful when binding port `0`).
    pub fn local_addr(&self) -> Result<SocketAddr, CastError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one incoming server WebSocket upgrade, strictly rejecting any request that carries
    /// a browser `Origin` header (`connection.md` §Server-initiated connections) or wrong path.
    pub async fn accept_one(
        &self,
    ) -> Result<(WebSocketStream<tokio::net::TcpStream>, SocketAddr), CastError> {
        let (tcp, peer) = self.listener.accept().await?;
        let expected_path = self.endpoint_path.clone();
        let ws = accept_hdr_async(tcp, move |req: &Request, resp: Response| {
            // Normative connection.md: client MUST reject any upgrade carrying an Origin header.
            if req.headers().contains_key("origin") {
                let mut err = ErrorResponse::new(Some("Origin header forbidden".to_owned()));
                *err.status_mut() = StatusCode::FORBIDDEN;
                return Err(err);
            }
            if req.uri().path() != expected_path {
                let mut err = ErrorResponse::new(Some("Not Found".to_owned()));
                *err.status_mut() = StatusCode::NOT_FOUND;
                return Err(err);
            }
            Ok(resp)
        })
        .await
        .map_err(|e| CastError::Transport(format!("server-initiated ws accept failed: {e}")))?;
        Ok((ws, peer))
    }

    /// Run the server-initiated accept loop until `cancel` is triggered.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, C, P, H>(
        self,
        config: SendspinConfig,
        sink: Arc<S>,
        feedback_rx: CastStateFeedbackReceiver,
        clock: Arc<C>,
        store: Arc<P>,
        pairing_handler: Arc<H>,
        cancel: CastCancelToken,
    ) -> Result<(), CastError>
    where
        S: CastSink,
        C: MonotonicClock + 'static,
        P: PairingStore + 'static,
        H: PairingHandler,
    {
        let (mut lifecycle_rx, mut volume_rx, mut delay_rx) = feedback_rx.into_parts();
        loop {
            let accept_res = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = self.accept_one() => res,
            };
            let (ws, peer) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::debug!(error = %err, "rejected incoming sendspin connection");
                    continue;
                }
            };
            tracing::info!(%peer, "accepted server-initiated sendspin connection");
            let session_res = run_session(
                ws,
                &config,
                sink.as_ref(),
                &mut lifecycle_rx,
                &mut volume_rx,
                &mut delay_rx,
                clock.as_ref(),
                store.as_ref(),
                pairing_handler.as_ref(),
                &cancel,
            )
            .await;
            if cancel.is_cancelled() {
                return Ok(());
            }
            if let Err(err) = session_res {
                tracing::warn!(%peer, error = %err, "sendspin server-initiated session ended");
            }
        }
    }
}

/// Sendspin v1 receiver runner.
pub struct SendspinClient;

impl SendspinClient {
    /// Run a client-initiated Sendspin receiver (`ws://<host>:8927/sendspin`) with exponential
    /// backoff + CSPRNG jitter until `cancel` is triggered.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_client_initiated<S, C, P, H>(
        ws_url: &str,
        config: SendspinConfig,
        sink: Arc<S>,
        feedback_rx: CastStateFeedbackReceiver,
        clock: Arc<C>,
        store: Arc<P>,
        pairing_handler: Arc<H>,
        cancel: CastCancelToken,
    ) -> Result<(), CastError>
    where
        S: CastSink,
        C: MonotonicClock + 'static,
        P: PairingStore + 'static,
        H: PairingHandler,
    {
        let validated = config.url_guard.validate(ws_url)?;
        let (mut lifecycle_rx, mut volume_rx, mut delay_rx) = feedback_rx.into_parts();
        let mut backoff_ms: u64 = 500;
        const MAX_BACKOFF_MS: u64 = 30_000;

        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }

            let connect_res = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = timeout(config.handshake_timeout, connect_async(validated.as_str())) => res,
            };

            match connect_res {
                Ok(Ok((ws, _resp))) => {
                    backoff_ms = 500;
                    let session_res = run_session(
                        ws,
                        &config,
                        sink.as_ref(),
                        &mut lifecycle_rx,
                        &mut volume_rx,
                        &mut delay_rx,
                        clock.as_ref(),
                        store.as_ref(),
                        pairing_handler.as_ref(),
                        &cancel,
                    )
                    .await;
                    if cancel.is_cancelled() {
                        return Ok(());
                    }
                    if let Err(err) = session_res {
                        tracing::warn!(error = %err, "sendspin session disconnected; scheduling reconnect");
                    }
                }
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "sendspin ws connect failed");
                }
                Err(_) => {
                    tracing::warn!("sendspin ws connect timed out");
                }
            }

            let jitter = csprng_jitter_ms(backoff_ms / 4);
            let sleep_dur = Duration::from_millis(backoff_ms.saturating_add(jitter));
            backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    }

    /// Bind and run a server-initiated Sendspin listener (`_sendspin._tcp`) until `cancel`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_server_initiated<S, C, P, H>(
        bind_addr: SocketAddr,
        endpoint_path: impl Into<String>,
        config: SendspinConfig,
        sink: Arc<S>,
        feedback_rx: CastStateFeedbackReceiver,
        clock: Arc<C>,
        store: Arc<P>,
        pairing_handler: Arc<H>,
        cancel: CastCancelToken,
    ) -> Result<(), CastError>
    where
        S: CastSink,
        C: MonotonicClock + 'static,
        P: PairingStore + 'static,
        H: PairingHandler,
    {
        let listener = SendspinServerListener::bind(bind_addr, endpoint_path).await?;
        listener
            .run(
                config,
                sink,
                feedback_rx,
                clock,
                store,
                pairing_handler,
                cancel,
            )
            .await
    }

    /// Run a single Sendspin v1 session over an already-connected WebSocket stream (shared by
    /// client-initiated, server-initiated, and loopback test harnesses).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_single_session<T, S, C, P, H>(
        ws: WebSocketStream<T>,
        config: &SendspinConfig,
        sink: &S,
        feedback_rx: &mut CastStateFeedbackReceiver,
        clock: &C,
        store: &P,
        pairing_handler: &H,
        cancel: &CastCancelToken,
    ) -> Result<(), CastError>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        S: CastSink,
        C: MonotonicClock,
        P: PairingStore,
        H: PairingHandler,
    {
        let (l_rx, v_rx, d_rx) = feedback_rx.split_mut();
        run_session(
            ws,
            config,
            sink,
            l_rx,
            v_rx,
            d_rx,
            clock,
            store,
            pairing_handler,
            cancel,
        )
        .await
    }
}

fn csprng_jitter_ms(max_jitter_ms: u64) -> u64 {
    if max_jitter_ms == 0 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return 0;
    }
    u64::from_le_bytes(bytes) % max_jitter_ms
}
