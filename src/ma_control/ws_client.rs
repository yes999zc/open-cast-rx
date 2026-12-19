//! Music Assistant `2.11.1+` WebSocket & HTTP JSON-RPC control client.
//!
//! - Validates endpoints through [`crate::UrlGuard`].
//! - Handles unsolicited `server_info`, authenticates via Bearer `auth` command, correlates
//!   `message_id` responses with bounded timeouts, streams `player_updated` / `queue_updated`
//!   push events, auto-reconnects on drop, and supports `POST :8095/api` fallback.
//! - Redacts Bearer tokens across `Debug`, logs, and error strings.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot, RwLock};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::ma_control::types::{
    MaControlConfig, MaMediaItem, MaMediaType, MaPlayer, MaPushEvent, MaQueueCommand,
    MaQueueOption, MaSearchResults, MaServerInfo,
};
use crate::{BoxFuture, CastCancelToken, CastControl, CastControlCmd, CastError};

/// Upper bound on concurrent in-flight WS RPC entries to prevent unbounded memory growth.
const MAX_PENDING_RPCS: usize = 256;

/// Upper bound on items requested per `music/radios/library_items` RPC.
const MAX_RADIO_LIBRARY_ITEMS_LIMIT: usize = 500;

enum SupervisorMsg {
    Rpc(OutgoingRpc),
    CancelRpc(String),
}

struct OutgoingRpc {
    message_id: String,
    command: String,
    args: Value,
    reply_tx: oneshot::Sender<Result<Value, CastError>>,
}

/// Lightweight Music Assistant WS/HTTP control client.
///
/// Cloning shares the same underlying WS connection, reconnect supervisor, and push-event bus.
#[derive(Clone)]
pub struct MaControlClient {
    config: Arc<MaControlConfig>,
    cmd_tx: mpsc::Sender<SupervisorMsg>,
    events_tx: broadcast::Sender<MaPushEvent>,
    server_info: Arc<RwLock<Option<MaServerInfo>>>,
    next_id: Arc<AtomicU64>,
    pending_count: Arc<AtomicUsize>,
    http_client: reqwest::Client,
    cancel: CastCancelToken,
}

impl std::fmt::Debug for MaControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaControlClient")
            .field("config", &self.config)
            .field(
                "connected_info_cached",
                &self.server_info.try_read().is_ok_and(|g| g.is_some()),
            )
            .finish()
    }
}

impl MaControlClient {
    /// Validate configuration, connect to `ws://<host>:8095/ws` (waiting for initial `server_info`
    /// and `auth` handshake), and spawn the auto-reconnecting background supervisor.
    pub async fn connect(
        config: MaControlConfig,
        cancel: CastCancelToken,
    ) -> Result<Self, CastError> {
        let validated_ws = config.url_guard.validate(&config.ws_url)?;
        if let Some(ref api_url) = config.http_fallback_url {
            let _ = config.url_guard.validate(api_url)?;
        }

        let http_client = reqwest::Client::builder()
            .timeout(config.rpc_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CastError::Transport(format!("http client init failed: {e}")))?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<SupervisorMsg>(64);
        let (events_tx, _) = broadcast::channel(config.event_capacity.max(16));
        let server_info = Arc::new(RwLock::new(None));
        let pending_count = Arc::new(AtomicUsize::new(0));
        let config_arc = Arc::new(config);

        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), CastError>>();

        let sup_cfg = Arc::clone(&config_arc);
        let sup_url = validated_ws.to_string();
        let sup_events = events_tx.clone();
        let sup_info = Arc::clone(&server_info);
        let sup_pending = Arc::clone(&pending_count);
        let sup_cancel = cancel.clone();

        tokio::spawn(async move {
            run_ws_supervisor(
                sup_url,
                sup_cfg,
                cmd_rx,
                sup_events,
                sup_info,
                sup_pending,
                sup_cancel,
                Some(ready_tx),
            )
            .await;
        });

        let init_timeout = config_arc.rpc_timeout;
        match timeout(init_timeout, ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(Self {
                config: config_arc,
                cmd_tx,
                events_tx,
                server_info,
                next_id: Arc::new(AtomicU64::new(10)),
                pending_count,
                http_client,
                cancel,
            }),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err(CastError::Transport(
                "ma ws supervisor exited before ready".to_owned(),
            )),
            Err(_) => Err(CastError::Timeout(
                "ma ws connect/auth handshake timed out".to_owned(),
            )),
        }
    }

    /// Create an HTTP-only or lazily-reconnecting client (useful when testing HTTP `POST /api`
    /// fallback directly without a live WS server).
    pub fn new_with_http_fallback(
        config: MaControlConfig,
        cancel: CastCancelToken,
    ) -> Result<Self, CastError> {
        let _ = config.url_guard.validate(&config.ws_url)?;
        let api_url = config.http_fallback_url.as_deref().ok_or_else(|| {
            CastError::InvalidUrl("http_fallback_url must be configured".to_owned())
        })?;
        let _ = config.url_guard.validate(api_url)?;

        let http_client = reqwest::Client::builder()
            .timeout(config.rpc_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CastError::Transport(format!("http client init failed: {e}")))?;

        let (cmd_tx, _cmd_rx) = mpsc::channel::<SupervisorMsg>(1);
        let (events_tx, _) = broadcast::channel(config.event_capacity.max(16));

        Ok(Self {
            config: Arc::new(config),
            cmd_tx,
            events_tx,
            server_info: Arc::new(RwLock::new(None)),
            next_id: Arc::new(AtomicU64::new(10)),
            pending_count: Arc::new(AtomicUsize::new(0)),
            http_client,
            cancel,
        })
    }

    /// Current number of in-flight WS RPC entries tracked by the supervisor (observability).
    #[must_use]
    pub fn pending_rpc_count(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    /// Subscribe to bounded push events (`player_updated`, `queue_updated`, etc.).
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<MaPushEvent> {
        self.events_tx.subscribe()
    }

    /// Return the cached `server_info` received upon WS connect (or query `info` over RPC).
    pub async fn server_info(&self) -> Result<MaServerInfo, CastError> {
        if let Some(info) = self.server_info.read().await.clone() {
            return Ok(info);
        }
        let val = self.send_rpc("info", json!({})).await?;
        serde_json::from_value(val)
            .map_err(|e| CastError::Protocol(format!("malformed ma server_info: {e}")))
    }

    /// List all Music Assistant players (`players/all`).
    pub async fn list_players(&self) -> Result<Vec<MaPlayer>, CastError> {
        let val = self.send_rpc("players/all", json!({})).await?;
        serde_json::from_value(val)
            .map_err(|e| CastError::Protocol(format!("malformed players/all response: {e}")))
    }

    /// Search Music Assistant across configured providers (`music/search`).
    pub async fn search(
        &self,
        query: &str,
        media_types: &[MaMediaType],
        limit: u32,
    ) -> Result<MaSearchResults, CastError> {
        let mut args = serde_json::Map::new();
        args.insert("search_query".to_owned(), Value::String(query.to_owned()));
        args.insert("limit".to_owned(), json!(limit.max(1)));
        args.insert("library_only".to_owned(), json!(false));
        if !media_types.is_empty() {
            args.insert(
                "media_types".to_owned(),
                serde_json::to_value(media_types)
                    .map_err(|e| CastError::Protocol(format!("serialize media_types: {e}")))?,
            );
        }
        let val = self.send_rpc("music/search", Value::Object(args)).await?;
        serde_json::from_value(val)
            .map_err(|e| CastError::Protocol(format!("malformed music/search response: {e}")))
    }

    /// List radio stations from the Music Assistant library (`music/radios/library_items`).
    ///
    /// `limit` is clamped to `1..=500` to keep responses bounded.
    pub async fn radio_library_items(&self, limit: usize) -> Result<Vec<MaMediaItem>, CastError> {
        let bounded_limit = limit.clamp(1, MAX_RADIO_LIBRARY_ITEMS_LIMIT);
        let val = self
            .send_rpc(
                "music/radios/library_items",
                json!({ "limit": bounded_limit }),
            )
            .await?;
        serde_json::from_value(val).map_err(|e| {
            CastError::Protocol(format!(
                "malformed music/radios/library_items response: {e}"
            ))
        })
    }

    /// Play a media URI on `player_id`'s queue (`player_queues/play_media`).
    pub async fn play_media(
        &self,
        player_id: &str,
        uri: &str,
        option: MaQueueOption,
    ) -> Result<(), CastError> {
        let _ = self
            .send_rpc(
                "player_queues/play_media",
                json!({
                    "queue_id": player_id,
                    "media": [uri],
                    "option": option,
                }),
            )
            .await?;
        Ok(())
    }

    /// Issue a queue transport command (`player_queues/*`).
    pub async fn queue_command(
        &self,
        player_id: &str,
        cmd: MaQueueCommand,
    ) -> Result<(), CastError> {
        let (command, args) = match cmd {
            MaQueueCommand::Play => ("player_queues/play", json!({ "queue_id": player_id })),
            MaQueueCommand::Pause => ("player_queues/pause", json!({ "queue_id": player_id })),
            MaQueueCommand::Stop => ("player_queues/stop", json!({ "queue_id": player_id })),
            MaQueueCommand::Next => ("player_queues/next", json!({ "queue_id": player_id })),
            MaQueueCommand::Previous => {
                ("player_queues/previous", json!({ "queue_id": player_id }))
            }
            MaQueueCommand::Clear => ("player_queues/clear", json!({ "queue_id": player_id })),
            MaQueueCommand::SeekSeconds(pos) => (
                "player_queues/seek",
                json!({ "queue_id": player_id, "position": pos }),
            ),
        };
        let _ = self.send_rpc(command, args).await?;
        Ok(())
    }

    /// Set a player's volume percentage (`0..=100`, `players/cmd/volume_set`).
    pub async fn set_volume(&self, player_id: &str, pct: u8) -> Result<(), CastError> {
        let _ = self
            .send_rpc(
                "players/cmd/volume_set",
                json!({
                    "player_id": player_id,
                    "volume_level": pct.min(100),
                }),
            )
            .await?;
        Ok(())
    }

    /// Set a player's mute state (`players/cmd/volume_mute`).
    pub async fn set_mute(&self, player_id: &str, muted: bool) -> Result<(), CastError> {
        let _ = self
            .send_rpc(
                "players/cmd/volume_mute",
                json!({
                    "player_id": player_id,
                    "muted": muted,
                }),
            )
            .await?;
        Ok(())
    }

    /// Bind a [`CastControl`] handle targeting a specific Music Assistant `player_id`.
    #[must_use]
    pub fn player_control(&self, player_id: impl Into<String>) -> MaPlayerControl {
        MaPlayerControl {
            client: self.clone(),
            player_id: player_id.into(),
        }
    }

    /// Execute a raw JSON-RPC command over WS, falling back to `POST :8095/api` if configured
    /// and the WS transport is currently unavailable.
    pub async fn send_rpc(&self, command: &str, args: Value) -> Result<Value, CastError> {
        if self.cancel.is_cancelled() {
            return Err(CastError::Cancelled);
        }
        let message_id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let (reply_tx, reply_rx) = oneshot::channel();
        let rpc = OutgoingRpc {
            message_id: message_id.clone(),
            command: command.to_owned(),
            args: args.clone(),
            reply_tx,
        };

        let ws_result = if self.cmd_tx.send(SupervisorMsg::Rpc(rpc)).await.is_ok() {
            // RAII guard ensures outer caller timeouts/drops always cancel the in-flight RPC
            // instead of leaving an orphaned entry in the supervisor's `pending` map.
            struct PendingRpcGuard<'a> {
                cmd_tx: &'a mpsc::Sender<SupervisorMsg>,
                message_id: Option<String>,
            }
            impl Drop for PendingRpcGuard<'_> {
                fn drop(&mut self) {
                    if let Some(id) = self.message_id.take() {
                        let _ = self.cmd_tx.try_send(SupervisorMsg::CancelRpc(id));
                    }
                }
            }
            let mut cancel_guard = PendingRpcGuard {
                cmd_tx: &self.cmd_tx,
                message_id: Some(message_id.clone()),
            };
            let res = match timeout(self.config.rpc_timeout, reply_rx).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => Err(CastError::Transport("ma ws rpc channel dropped".to_owned())),
                Err(_) => Err(CastError::Timeout(format!(
                    "ma ws rpc '{command}' timed out"
                ))),
            };
            // On inner timeout, drop guard sends CancelRpc; on completed reply, disarm first.
            if !matches!(res, Err(CastError::Timeout(_))) {
                cancel_guard.message_id = None;
            }
            res
        } else {
            Err(CastError::Transport(
                "ma ws supervisor unavailable".to_owned(),
            ))
        };

        match ws_result {
            Ok(val) => Ok(val),
            Err(err @ CastError::Transport(_)) if self.config.http_fallback_url.is_some() => {
                tracing::debug!(
                    command,
                    error = %err,
                    "ws rpc failed; falling back to MA HTTP /api"
                );
                self.send_rpc_http(&message_id, command, args).await
            }
            Err(err) => Err(err),
        }
    }

    async fn send_rpc_http(
        &self,
        message_id: &str,
        command: &str,
        args: Value,
    ) -> Result<Value, CastError> {
        let api_url =
            self.config.http_fallback_url.as_deref().ok_or_else(|| {
                CastError::Transport("no http_fallback_url configured".to_owned())
            })?;
        let mut req = self.http_client.post(api_url).json(&json!({
            "message_id": message_id,
            "command": command,
            "args": args,
        }));
        if let Some(ref tok) = self.config.bearer_token {
            req = req.bearer_auth(tok.expose_secret());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CastError::Transport(format!("ma http /api request failed: {e}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(CastError::InvalidUrl(format!(
                "ma http /api redirect (HTTP {}) blocked",
                status.as_u16()
            )));
        }
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err(CastError::Auth(format!(
                "ma http /api unauthorized (HTTP {})",
                status.as_u16()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| CastError::Protocol(format!("ma http /api invalid json: {e}")))?;
        parse_rpc_response_value(&body, status.is_success())
    }
}

/// [`CastControl`] adapter binding a [`MaControlClient`] to a specific `player_id`.
#[derive(Debug, Clone)]
pub struct MaPlayerControl {
    client: MaControlClient,
    player_id: String,
}

impl CastControl for MaPlayerControl {
    fn send_command<'a>(&'a self, cmd: CastControlCmd) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async move {
            let qcmd = match cmd {
                CastControlCmd::Play => MaQueueCommand::Play,
                CastControlCmd::Pause => MaQueueCommand::Pause,
                CastControlCmd::Stop => MaQueueCommand::Stop,
                CastControlCmd::Next => MaQueueCommand::Next,
                CastControlCmd::Previous => MaQueueCommand::Previous,
                CastControlCmd::SeekMs(ms) => MaQueueCommand::SeekSeconds(ms / 1_000),
            };
            self.client.queue_command(&self.player_id, qcmd).await
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_supervisor(
    ws_url: String,
    config: Arc<MaControlConfig>,
    mut cmd_rx: mpsc::Receiver<SupervisorMsg>,
    events_tx: broadcast::Sender<MaPushEvent>,
    server_info_slot: Arc<RwLock<Option<MaServerInfo>>>,
    pending_count: Arc<AtomicUsize>,
    cancel: CastCancelToken,
    mut initial_ready_tx: Option<oneshot::Sender<Result<(), CastError>>>,
) {
    let mut backoff_ms: u64 = 500;
    const MAX_BACKOFF_MS: u64 = 30_000;

    loop {
        if cancel.is_cancelled() || cmd_rx.is_closed() {
            return;
        }

        let conn_res = tokio::select! {
            _ = cancel.cancelled() => return,
            res = connect_and_auth(&ws_url, &config, &server_info_slot) => res,
        };

        let mut ws = match conn_res {
            Ok(ws) => {
                backoff_ms = 500;
                if let Some(tx) = initial_ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
                ws
            }
            Err(err) => {
                let is_auth = matches!(err, CastError::Auth(_));
                if let Some(tx) = initial_ready_tx.take() {
                    // Initial connect() returns Err to caller and drops cmd_tx; exit cleanly
                    // so failed connects never orphan a background reconnect task.
                    let _ = tx.send(Err(err));
                    return;
                }
                tracing::warn!(error = %err, "ma ws reconnect failed");
                if is_auth || cmd_rx.is_closed() {
                    return;
                }
                // Drain any pending commands with Transport error so HTTP fallback can trigger immediately.
                while let Ok(msg) = cmd_rx.try_recv() {
                    if let SupervisorMsg::Rpc(pending) = msg {
                        let _ = pending
                            .reply_tx
                            .send(Err(CastError::Transport("ma ws disconnected".to_owned())));
                    }
                }
                if cmd_rx.is_closed() {
                    return;
                }
                let sleep_dur = Duration::from_millis(backoff_ms);
                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(sleep_dur) => continue,
                }
            }
        };

        let mut pending: HashMap<String, oneshot::Sender<Result<Value, CastError>>> =
            HashMap::new();
        pending_count.store(0, Ordering::Release);

        let disconnect_err = loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = ws.close(None).await;
                    fail_all_pending(&mut pending, &pending_count, "client cancelled");
                    return;
                }
                maybe_msg = cmd_rx.recv() => {
                    let Some(sup_msg) = maybe_msg else {
                        let _ = ws.close(None).await;
                        fail_all_pending(&mut pending, &pending_count, "client dropped");
                        return;
                    };
                    match sup_msg {
                        SupervisorMsg::CancelRpc(id) => {
                            pending.remove(&id);
                            pending.retain(|_, tx| !tx.is_closed());
                            pending_count.store(pending.len(), Ordering::Release);
                        }
                        SupervisorMsg::Rpc(rpc) => {
                            pending.retain(|_, tx| !tx.is_closed());
                            if pending.len() >= MAX_PENDING_RPCS {
                                pending_count.store(pending.len(), Ordering::Release);
                                let _ = rpc.reply_tx.send(Err(CastError::Control(
                                    "too many concurrent music assistant RPCs in flight".to_owned(),
                                )));
                                continue;
                            }
                            let body = json!({
                                "message_id": rpc.message_id,
                                "command": rpc.command,
                                "args": rpc.args,
                            });
                            let txt = match serde_json::to_string(&body) {
                                Ok(s) => s,
                                Err(e) => {
                                    let _ = rpc.reply_tx.send(Err(CastError::Protocol(format!("serialize rpc: {e}"))));
                                    continue;
                                }
                            };
                            pending.insert(rpc.message_id.clone(), rpc.reply_tx);
                            pending_count.store(pending.len(), Ordering::Release);
                            if let Err(e) = ws.send(Message::Text(txt.into())).await {
                                if let Some(tx) = pending.remove(&rpc.message_id) {
                                    let _ = tx.send(Err(CastError::Transport(format!("ws send failed: {e}"))));
                                }
                                pending_count.store(pending.len(), Ordering::Release);
                                break format!("ws send failed: {e}");
                            }
                        }
                    }
                }
                maybe_msg = ws.next() => {
                    let Some(msg_res) = maybe_msg else {
                        break "ws closed by peer".to_owned();
                    };
                    match msg_res {
                        Ok(Message::Text(txt)) => {
                            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                dispatch_incoming_ws_json(val, &mut pending, &events_tx, &server_info_slot).await;
                                pending.retain(|_, tx| !tx.is_closed());
                                pending_count.store(pending.len(), Ordering::Release);
                            }
                        }
                        Ok(Message::Ping(p)) => {
                            if let Err(e) = ws.send(Message::Pong(p)).await {
                                break format!("ws pong failed: {e}");
                            }
                        }
                        Ok(Message::Close(_)) => break "ws close frame".to_owned(),
                        Ok(_) => {}
                        Err(e) => break format!("ws read error: {e}"),
                    }
                }
            }
        };

        tracing::debug!(reason = %disconnect_err, "ma ws session ended; will reconnect");
        fail_all_pending(&mut pending, &pending_count, &disconnect_err);
    }
}

async fn connect_and_auth(
    ws_url: &str,
    config: &MaControlConfig,
    server_info_slot: &RwLock<Option<MaServerInfo>>,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    CastError,
> {
    let (mut ws, _resp) = timeout(config.rpc_timeout, connect_async(ws_url))
        .await
        .map_err(|_| CastError::Timeout("ma ws connect timed out".to_owned()))?
        .map_err(|e| CastError::Transport(format!("ma ws connect failed: {e}")))?;

    // Expect unsolicited initial `server_info` JSON frame.
    let first_val = timeout(config.rpc_timeout, recv_next_json_text(&mut ws))
        .await
        .map_err(|_| CastError::Timeout("waiting for ma server_info".to_owned()))??;
    if first_val.get("server_id").is_some() || first_val.get("server_version").is_some() {
        let info: MaServerInfo = serde_json::from_value(first_val)
            .map_err(|e| CastError::Protocol(format!("malformed ma server_info: {e}")))?;
        *server_info_slot.write().await = Some(info);
    }

    // Authenticate using Bearer token if provided.
    if let Some(ref token) = config.bearer_token {
        let auth_id = "auth-0";
        let auth_payload = json!({
            "message_id": auth_id,
            "command": "auth",
            "args": {
                "token": token.expose_secret(),
            },
        });
        let auth_text = serde_json::to_string(&auth_payload)
            .map_err(|e| CastError::Protocol(format!("serialize auth command: {e}")))?;
        ws.send(Message::Text(auth_text.into()))
            .await
            .map_err(|e| CastError::Transport(format!("send ma auth failed: {e}")))?;

        let reply = timeout(config.rpc_timeout, recv_matching_reply(&mut ws, auth_id))
            .await
            .map_err(|_| CastError::Timeout("ma auth response timed out".to_owned()))??;
        let parsed = parse_rpc_response_value(&reply, true).map_err(|err| {
            // Never propagate raw server echo that might reflect secrets.
            match err {
                CastError::Auth(_) => err,
                _ => CastError::Auth("music assistant bearer authentication rejected".to_owned()),
            }
        })?;
        // MA returns `{"authenticated": true}` or truthy result; explicit `false` is auth failure.
        if parsed == Value::Bool(false)
            || parsed.get("authenticated").and_then(Value::as_bool) == Some(false)
        {
            return Err(CastError::Auth(
                "music assistant authentication returned authenticated=false".to_owned(),
            ));
        }
    }

    Ok(ws)
}

async fn recv_next_json_text(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Result<Value, CastError> {
    loop {
        let Some(next) = ws.next().await else {
            return Err(CastError::Transport(
                "ma ws closed before receiving json".to_owned(),
            ));
        };
        match next.map_err(|e| CastError::Transport(format!("ma ws read: {e}")))? {
            Message::Text(txt) => {
                return serde_json::from_str::<Value>(&txt)
                    .map_err(|e| CastError::Protocol(format!("invalid ma json: {e}")));
            }
            Message::Ping(p) => {
                ws.send(Message::Pong(p))
                    .await
                    .map_err(|e| CastError::Transport(format!("ma ws pong: {e}")))?;
            }
            Message::Close(_) => {
                return Err(CastError::Transport("ma ws closed by server".to_owned()));
            }
            _ => {}
        }
    }
}

async fn recv_matching_reply(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    expected_id: &str,
) -> Result<Value, CastError> {
    loop {
        let val = recv_next_json_text(ws).await?;
        let matches = val
            .get("message_id")
            .and_then(|v| {
                v.as_str()
                    .map(ToOwned::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .is_some_and(|id| id == expected_id);
        if matches {
            return Ok(val);
        }
    }
}

async fn dispatch_incoming_ws_json(
    val: Value,
    pending: &mut HashMap<String, oneshot::Sender<Result<Value, CastError>>>,
    events_tx: &broadcast::Sender<MaPushEvent>,
    server_info_slot: &RwLock<Option<MaServerInfo>>,
) {
    if let Some(msg_id) = val.get("message_id").and_then(|v| {
        v.as_str()
            .map(ToOwned::to_owned)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    }) {
        if let Some(tx) = pending.remove(&msg_id) {
            let _ = tx.send(parse_rpc_response_value(&val, true));
        }
        return;
    }

    if let Some(event_name) = val.get("event").and_then(Value::as_str) {
        let object_id = val
            .get("object_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let data = val.get("data").cloned().unwrap_or(Value::Null);
        let push = match event_name {
            "player_updated" => {
                let player = serde_json::from_value::<MaPlayer>(data.clone()).ok();
                MaPushEvent::PlayerUpdated {
                    object_id,
                    player,
                    raw: data,
                }
            }
            "queue_updated" => MaPushEvent::QueueUpdated {
                object_id,
                raw: data,
            },
            other => MaPushEvent::Other {
                event: other.to_owned(),
                object_id,
                data,
            },
        };
        let _ = events_tx.send(push);
        return;
    }

    if val.get("server_id").is_some() && val.get("server_version").is_some() {
        if let Ok(info) = serde_json::from_value::<MaServerInfo>(val) {
            *server_info_slot.write().await = Some(info);
        }
    }
}

fn parse_rpc_response_value(val: &Value, http_ok: bool) -> Result<Value, CastError> {
    if let Some(code) = val.get("error_code").and_then(Value::as_i64) {
        if code == 20 || code == 21 {
            // Redact raw server `details` so an echoing peer can never reflect a Bearer token.
            return Err(CastError::Auth(format!(
                "music assistant authentication rejected (code {code})"
            )));
        }
        let details = val
            .get("details")
            .and_then(Value::as_str)
            .unwrap_or("music assistant rpc error");
        return Err(CastError::Control(format!(
            "music assistant error (code {code}): {details}"
        )));
    }
    if !http_ok {
        return Err(CastError::Control(
            "music assistant http api error".to_owned(),
        ));
    }
    if let Some(result) = val.get("result") {
        return Ok(result.clone());
    }
    Ok(val.clone())
}

fn fail_all_pending(
    pending: &mut HashMap<String, oneshot::Sender<Result<Value, CastError>>>,
    pending_count: &AtomicUsize,
    reason: &str,
) {
    for (_, tx) in pending.drain() {
        let _ = tx.send(Err(CastError::Transport(reason.to_owned())));
    }
    pending_count.store(0, Ordering::Release);
}
