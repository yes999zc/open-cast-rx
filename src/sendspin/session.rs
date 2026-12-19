//! Sendspin v1 per-connection session state, handshake I/O, and main select loop.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, timeout, Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::sendspin::client::SendspinConfig;
use crate::sendspin::dispatch::{
    apply_server_activate, handle_decoded_frame, handle_host_lifecycle_event,
};
use crate::sendspin::framing::{
    fragment_message, DecodedFrame, Defragmenter, JsonEnvelope, DEFAULT_MAX_REASSEMBLED_BYTES,
    MSG_TYPE_JSON,
};
use crate::sendspin::kalman::{TimeBurstCollector, TimeFilter, MAX_TIME_SYNC_BURST_INTERVAL_SECS};
use crate::sendspin::noise::{
    decode_b64url_32, ClientInitPayload, NoiseHandshakePayload, NoiseResponderHandshake,
    NoiseSession, PairingStore, PskCategory, ServerErrorPayload, ServerInitPayload,
    NOISE_MAX_MESSAGE_LEN, SENDSPIN_PROTOCOL_VERSION, SUITE_CHACHA20_SHA256,
};
use crate::sendspin::pairing::{PairingHandler, PendingPairingPskAttempt};
use crate::sendspin::roles::{
    ActiveAudioDecoder, ArtworkReassembler, ControllerState, PcmPacketizer, PlayerBufferAccounting,
    PlayerStatePayload, PlayerSupport, ScheduledMetadataTracker, DEFAULT_MAX_ARTWORK_BYTES,
    MAX_PLAYER_DELAY_MS,
};
use crate::{
    CastCancelToken, CastError, CastProtocolKind, CastSink, HostLifecycleEvent, MonotonicClock,
};

const MAX_PEER_NAME_CHARS: usize = 64;

/// Total upper bound for sending `client/goodbye` and completing the WebSocket close handshake
/// on graceful shutdown so a stalled peer cannot wedge teardown or skip `on_session_disconnected`.
pub(crate) const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) async fn send_goodbye_and_close<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    reason: &str,
) where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(goodbye) = JsonEnvelope::new("client/goodbye", &json!({ "reason": reason })) else {
        return;
    };
    let _ = timeout(GRACEFUL_CLOSE_TIMEOUT, async {
        let _ = send_encrypted_json(ws, noise, &goodbye).await;
        let _ = ws.close(None).await;
    })
    .await;
}

fn extract_server_hello_name(payload: &Value) -> String {
    let cleaned: String = payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PEER_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "sendspin-server".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn disconnect_reason(res: &Result<(), CastError>) -> &'static str {
    match res {
        Ok(()) => "shutdown",
        Err(CastError::Cancelled) => "cancelled",
        Err(CastError::Protocol(_)) => "protocol_error",
        Err(CastError::Crypto(_)) => "crypto_error",
        Err(CastError::Transport(_)) => "transport_closed",
        Err(CastError::Codec(_)) => "codec_error",
        Err(CastError::Auth(_)) => "auth_rejected",
        Err(CastError::Timeout(_)) => "timeout",
        Err(CastError::InvalidUrl(_)) => "invalid_url",
        Err(CastError::Sink(_)) => "sink_error",
        Err(CastError::Control(_)) => "control_error",
        Err(CastError::Mdns(_)) => "mdns_error",
        Err(CastError::Io(_)) => "io_error",
    }
}

pub(crate) struct SessionState {
    pub(crate) client_name: String,
    pub(crate) server_public: [u8; 32],
    pub(crate) supported_roles: Vec<String>,
    pub(crate) active_roles: Vec<String>,
    pub(crate) activities: Vec<String>,
    pub(crate) available: bool,
    pub(crate) volume: u8,
    pub(crate) muted: bool,
    pub(crate) output_delay_ms: u32,
    pub(crate) next_stream_id: u64,
    pub(crate) active_stream_id: Option<u64>,
    pub(crate) decoder: Option<ActiveAudioDecoder>,
    pub(crate) packetizer: Option<PcmPacketizer>,
    pub(crate) pending_hard_resync: bool,
    pub(crate) buffer_accounting: PlayerBufferAccounting,
    pub(crate) metadata_tracker: ScheduledMetadataTracker,
    pub(crate) artwork_reassembler: ArtworkReassembler,
    pub(crate) artwork_stream_active: bool,
    pub(crate) controller: ControllerState,
    pub(crate) time_filter: TimeFilter,
    pub(crate) active_burst: Option<TimeBurstCollector>,
    pub(crate) active_burst_deadline: Option<Instant>,
    pub(crate) initial_state_sent: bool,
    pub(crate) pairing_index: u32,
    pub(crate) pending_pairing_psk: Option<PendingPairingPskAttempt>,
}

impl SessionState {
    pub(crate) fn has_role(&self, prefix: &str) -> bool {
        self.active_roles
            .iter()
            .any(|r| r == prefix || r.starts_with(&format!("{prefix}@")))
    }

    pub(crate) fn has_activity(&self, act: &str) -> bool {
        self.activities.iter().any(|a| a == act)
    }

    /// Normative `roles/player/v1.md`: a client holding pairing records MUST NOT offer or accept
    /// `set_output_delay` on an unpaired session; paired (`LongTerm`) or unpaired-without-records
    /// sessions allow it.
    pub(crate) fn allows_set_output_delay(
        matched_category: PskCategory,
        paired_records_exist: bool,
    ) -> bool {
        matched_category == PskCategory::LongTerm || !paired_records_exist
    }

    pub(crate) fn build_client_state_envelope(
        &self,
        config: &SendspinConfig,
        matched_category: PskCategory,
        paired_records_exist: bool,
    ) -> Result<JsonEnvelope, CastError> {
        let mut payload = serde_json::Map::new();
        payload.insert("available".to_owned(), Value::Bool(self.available));
        if self.has_role("player") {
            let mut cmds = vec!["volume".to_owned(), "mute".to_owned()];
            if Self::allows_set_output_delay(matched_category, paired_records_exist) {
                cmds.push("set_output_delay".to_owned());
            }
            let player_state = PlayerStatePayload {
                volume: Some(self.volume),
                muted: Some(self.muted),
                output_delay_ms: self.output_delay_ms.min(MAX_PLAYER_DELAY_MS),
                required_lead_time_ms: config.required_lead_time_ms,
                min_buffer_ms: config.min_buffer_ms.min(MAX_PLAYER_DELAY_MS),
                supported_commands: cmds,
                format: None,
            };
            payload.insert(
                "player".to_owned(),
                serde_json::to_value(&player_state)
                    .map_err(|e| CastError::Protocol(format!("serialize player state: {e}")))?,
            );
        }
        if self.has_role("artwork") {
            payload.insert(
                "artwork".to_owned(),
                json!({ "channels": config.artwork_channels }),
            );
        }
        Ok(JsonEnvelope {
            msg_type: "client/state".to_owned(),
            payload: Value::Object(payload),
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_session<T, S, C, P, H>(
    mut ws: WebSocketStream<T>,
    config: &SendspinConfig,
    sink: &S,
    lifecycle_rx: &mut mpsc::Receiver<HostLifecycleEvent>,
    volume_rx: &mut watch::Receiver<(u8, bool)>,
    delay_rx: &mut watch::Receiver<u32>,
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
    let (mut noise, server_public) = timeout(
        config.handshake_timeout,
        perform_initial_handshake(&mut ws, config, store),
    )
    .await
    .map_err(|_| CastError::Timeout("sendspin initial handshake timed out".to_owned()))??;

    let mut defrag = Defragmenter::new(DEFAULT_MAX_REASSEMBLED_BYTES);

    let server_hello = timeout(
        config.handshake_timeout,
        recv_expected_json(&mut ws, &mut noise, &mut defrag, "server/hello"),
    )
    .await
    .map_err(|_| CastError::Timeout("waiting for server/hello".to_owned()))??;
    tracing::debug!(server_hello = ?server_hello.payload, "received server/hello");

    let peer_name = extract_server_hello_name(&server_hello.payload);
    sink.on_session_connected(CastProtocolKind::Sendspin, &peer_name)
        .await;

    let res = run_connected_session(
        ws,
        noise,
        defrag,
        server_public,
        config,
        sink,
        lifecycle_rx,
        volume_rx,
        delay_rx,
        clock,
        store,
        pairing_handler,
        cancel,
    )
    .await;

    sink.on_session_disconnected(CastProtocolKind::Sendspin, disconnect_reason(&res))
        .await;
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_connected_session<T, S, C, P, H>(
    mut ws: WebSocketStream<T>,
    mut noise: NoiseSession,
    mut defrag: Defragmenter,
    server_public: [u8; 32],
    config: &SendspinConfig,
    sink: &S,
    lifecycle_rx: &mut mpsc::Receiver<HostLifecycleEvent>,
    volume_rx: &mut watch::Receiver<(u8, bool)>,
    delay_rx: &mut watch::Receiver<u32>,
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
    let supported_roles = config.supported_roles();
    let client_hello = build_client_hello(config, &supported_roles, pairing_handler)?;
    send_encrypted_json(&mut ws, &mut noise, &client_hello).await?;

    let initial_activate_env = tokio::select! {
        _ = cancel.cancelled() => {
            send_goodbye_and_close(&mut ws, &mut noise, "shutdown").await;
            return Ok(());
        }
        res = timeout(
            config.handshake_timeout,
            recv_expected_json(&mut ws, &mut noise, &mut defrag, "server/activate"),
        ) => {
            res.map_err(|_| CastError::Timeout("waiting for initial server/activate".to_owned()))??
        }
    };

    let (init_vol, init_muted) = *volume_rx.borrow_and_update();
    let init_delay = (*delay_rx.borrow_and_update()).min(MAX_PLAYER_DELAY_MS);
    let mut state = SessionState {
        client_name: config.client_name.clone(),
        server_public,
        supported_roles,
        active_roles: Vec::new(),
        activities: Vec::new(),
        available: true,
        volume: init_vol.min(100),
        muted: init_muted,
        output_delay_ms: init_delay,
        next_stream_id: 1,
        active_stream_id: None,
        decoder: None,
        packetizer: None,
        pending_hard_resync: true,
        buffer_accounting: PlayerBufferAccounting::new(
            config.effective_buffer_capacity(),
            init_delay,
        ),
        metadata_tracker: ScheduledMetadataTracker::default(),
        artwork_reassembler: ArtworkReassembler::new(DEFAULT_MAX_ARTWORK_BYTES),
        artwork_stream_active: false,
        controller: ControllerState::default(),
        time_filter: TimeFilter::default(),
        active_burst: None,
        active_burst_deadline: None,
        initial_state_sent: false,
        pairing_index: 0,
        pending_pairing_psk: None,
    };

    apply_server_activate(
        &mut ws,
        &mut noise,
        &mut state,
        config,
        sink,
        store,
        pairing_handler,
        initial_activate_env.payload,
        true,
    )
    .await?;

    let reply_timeout = config
        .time_sync_reply_timeout
        .max(Duration::from_millis(50));

    if state.has_role("player") {
        let burst = TimeBurstCollector::new();
        send_client_time(&mut ws, &mut noise, clock.now_us() as i64).await?;
        state.active_burst = Some(burst);
        state.active_burst_deadline = Some(Instant::now() + reply_timeout);
    } else if !state.active_roles.is_empty() {
        let env = state.build_client_state_envelope(
            config,
            noise.matched_psk_category(),
            store.has_any_pairing_records(),
        )?;
        send_encrypted_json(&mut ws, &mut noise, &env).await?;
        state.initial_state_sent = true;
    }

    let sync_secs = config
        .time_sync_interval
        .as_secs()
        .clamp(1, MAX_TIME_SYNC_BURST_INTERVAL_SECS);
    let mut sync_tick = interval(Duration::from_secs(sync_secs));
    sync_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    sync_tick.tick().await;

    loop {
        if let Some(due_meta) = state.metadata_tracker.poll_due(clock.now_us()) {
            sink.on_metadata(due_meta).await;
        }

        let burst_deadline = state.active_burst_deadline;

        tokio::select! {
            _ = cancel.cancelled() => {
                send_goodbye_and_close(&mut ws, &mut noise, "shutdown").await;
                return Ok(());
            }
            _ = async {
                match burst_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                // Dropped server/time reply: mark current burst timed out & clear so future
                // sync ticks (and immediate startup retries) never wedge permanently.
                if let Some(mut burst) = state.active_burst.take() {
                    burst.mark_timeout();
                }
                state.active_burst_deadline = None;
                if state.has_role("player") && !state.initial_state_sent {
                    state.active_burst = Some(TimeBurstCollector::new());
                    state.active_burst_deadline = Some(Instant::now() + reply_timeout);
                    send_client_time(&mut ws, &mut noise, clock.now_us() as i64).await?;
                }
            }
            _ = sync_tick.tick() => {
                if state.has_role("player") && state.active_burst.is_none() {
                    state.active_burst = Some(TimeBurstCollector::new());
                    state.active_burst_deadline = Some(Instant::now() + reply_timeout);
                    send_client_time(&mut ws, &mut noise, clock.now_us() as i64).await?;
                }
            }
            vol_res = volume_rx.changed() => {
                if vol_res.is_ok() {
                    let (v, m) = *volume_rx.borrow_and_update();
                    state.volume = v.min(100);
                    state.muted = m;
                    if state.initial_state_sent && state.has_role("player") {
                        let env = state.build_client_state_envelope(
                            config,
                            noise.matched_psk_category(),
                            store.has_any_pairing_records(),
                        )?;
                        send_encrypted_json(&mut ws, &mut noise, &env).await?;
                    }
                }
            }
            delay_res = delay_rx.changed() => {
                if delay_res.is_ok() {
                    let d = (*delay_rx.borrow_and_update()).min(MAX_PLAYER_DELAY_MS);
                    state.output_delay_ms = d;
                    state.buffer_accounting.set_output_delay_ms(d);
                    if state.initial_state_sent && state.has_role("player") {
                        let env = state.build_client_state_envelope(
                            config,
                            noise.matched_psk_category(),
                            store.has_any_pairing_records(),
                        )?;
                        send_encrypted_json(&mut ws, &mut noise, &env).await?;
                    }
                }
            }
            maybe_ev = lifecycle_rx.recv() => {
                if let Some(ev) = maybe_ev {
                    handle_host_lifecycle_event(&mut ws, &mut noise, &state, ev).await?;
                }
            }
            maybe_msg = ws.next() => {
                let Some(msg_res) = maybe_msg else {
                    return Err(CastError::Transport("sendspin websocket closed by peer".to_owned()));
                };
                let msg = msg_res.map_err(|e| CastError::Transport(format!("ws read error: {e}")))?;
                match msg {
                    Message::Binary(ciphertext) => {
                        let rx_local_us = clock.now_us();
                        let plaintext = noise.decrypt(&ciphertext)?;
                        let Some(frame) = defrag.push_plaintext(&plaintext)? else {
                            continue;
                        };
                        handle_decoded_frame(
                            &mut ws,
                            &mut noise,
                            &mut state,
                            config,
                            sink,
                            clock,
                            store,
                            pairing_handler,
                            frame,
                            rx_local_us,
                        )
                        .await?;
                    }
                    Message::Text(_) => {
                        return Err(CastError::Protocol(
                            "unexpected cleartext websocket message in noise transport mode".to_owned(),
                        ));
                    }
                    Message::Ping(payload) => {
                        ws.send(Message::Pong(payload))
                            .await
                            .map_err(|e| CastError::Transport(format!("ws pong failed: {e}")))?;
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => {
                        return Err(CastError::Transport("sendspin peer closed websocket".to_owned()));
                    }
                    Message::Frame(_) => {}
                }
            }
        }
    }
}

async fn perform_initial_handshake<T, P>(
    ws: &mut WebSocketStream<T>,
    config: &SendspinConfig,
    store: &P,
) -> Result<(NoiseSession, [u8; 32]), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    P: PairingStore,
{
    let client_init = JsonEnvelope::new(
        "client/init",
        &ClientInitPayload {
            client_id: config.keypair.id(),
            version: SENDSPIN_PROTOCOL_VERSION,
            suite: SUITE_CHACHA20_SHA256.to_owned(),
        },
    )?;
    let client_init_raw = client_init.to_bytes()?;
    let client_init_text = String::from_utf8(client_init_raw.clone())
        .map_err(|e| CastError::Protocol(format!("client/init utf8: {e}")))?;
    ws.send(Message::Text(client_init_text.into()))
        .await
        .map_err(|e| CastError::Transport(format!("send client/init failed: {e}")))?;

    let server_init_raw = recv_cleartext_text(ws).await?;
    let server_env = JsonEnvelope::parse_bytes(&server_init_raw)?;
    if server_env.msg_type == "server/error" {
        let err_payload: ServerErrorPayload =
            serde_json::from_value(server_env.payload).unwrap_or(ServerErrorPayload {
                reason: "unknown".to_owned(),
            });
        return Err(CastError::Protocol(format!(
            "server rejected client/init: {}",
            err_payload.reason
        )));
    }
    if server_env.msg_type != "server/init" {
        return Err(CastError::Protocol(format!(
            "expected server/init, got '{}'",
            server_env.msg_type
        )));
    }
    let server_init: ServerInitPayload = serde_json::from_value(server_env.payload)
        .map_err(|e| CastError::Protocol(format!("malformed server/init: {e}")))?;
    if server_init.version != SENDSPIN_PROTOCOL_VERSION {
        return Err(CastError::Protocol(format!(
            "unsupported server/init version {}",
            server_init.version
        )));
    }
    let server_public = decode_b64url_32(&server_init.server_id)?;

    let msg1_raw = recv_cleartext_text(ws).await?;
    let msg1_env = JsonEnvelope::parse_bytes(&msg1_raw)?;
    if msg1_env.msg_type != "noise/handshake" {
        return Err(CastError::Protocol(format!(
            "expected noise/handshake msg1, got '{}'",
            msg1_env.msg_type
        )));
    }
    let msg1_payload: NoiseHandshakePayload = serde_json::from_value(msg1_env.payload)
        .map_err(|e| CastError::Protocol(format!("malformed noise/handshake msg1: {e}")))?;
    if msg1_payload.data.len() > NOISE_MAX_MESSAGE_LEN.div_ceil(3) * 4 {
        return Err(CastError::Crypto(format!(
            "noise msg1 base64 length {} exceeds max Noise message bound",
            msg1_payload.data.len()
        )));
    }
    let msg1_bytes = URL_SAFE_NO_PAD
        .decode(&msg1_payload.data)
        .map_err(|e| CastError::Crypto(format!("invalid base64url in noise msg1: {e}")))?;
    if msg1_bytes.len() > NOISE_MAX_MESSAGE_LEN {
        return Err(CastError::Crypto(format!(
            "noise msg1 length {} exceeds max {NOISE_MAX_MESSAGE_LEN}",
            msg1_bytes.len()
        )));
    }

    let responder = NoiseResponderHandshake::new_initial(
        &config.keypair,
        &server_public,
        &client_init_raw,
        &server_init_raw,
    )?;
    let (msg2_bytes, session) = responder.process_msg1_and_finish(&msg1_bytes, store)?;

    let msg2_env = JsonEnvelope::new(
        "noise/handshake",
        &NoiseHandshakePayload {
            data: URL_SAFE_NO_PAD.encode(&msg2_bytes),
        },
    )?;
    let msg2_text = String::from_utf8(msg2_env.to_bytes()?)
        .map_err(|e| CastError::Protocol(format!("noise msg2 utf8: {e}")))?;
    ws.send(Message::Text(msg2_text.into()))
        .await
        .map_err(|e| CastError::Transport(format!("send noise msg2 failed: {e}")))?;

    Ok((session, server_public))
}

async fn recv_cleartext_text<T>(ws: &mut WebSocketStream<T>) -> Result<Vec<u8>, CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(next) = ws.next().await else {
            return Err(CastError::Transport(
                "websocket closed during cleartext handshake".to_owned(),
            ));
        };
        match next.map_err(|e| CastError::Transport(format!("ws handshake read: {e}")))? {
            Message::Text(txt) => return Ok(txt.as_bytes().to_vec()),
            Message::Ping(p) => {
                ws.send(Message::Pong(p))
                    .await
                    .map_err(|e| CastError::Transport(format!("ws pong: {e}")))?;
            }
            Message::Pong(_) => {}
            Message::Close(_) => {
                return Err(CastError::Transport(
                    "peer closed during cleartext handshake".to_owned(),
                ));
            }
            other => {
                return Err(CastError::Protocol(format!(
                    "unexpected non-text websocket message during cleartext handshake: {other:?}"
                )));
            }
        }
    }
}

async fn recv_expected_json<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    defrag: &mut Defragmenter,
    expected_type: &str,
) -> Result<JsonEnvelope, CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(next) = ws.next().await else {
            return Err(CastError::Transport(format!(
                "websocket closed waiting for '{expected_type}'"
            )));
        };
        match next.map_err(|e| CastError::Transport(format!("ws read: {e}")))? {
            Message::Binary(ct) => {
                let pt = noise.decrypt(&ct)?;
                let Some(frame) = defrag.push_plaintext(&pt)? else {
                    continue;
                };
                match frame {
                    DecodedFrame::Json(env) if env.msg_type == expected_type => return Ok(env),
                    DecodedFrame::Json(env) => {
                        return Err(CastError::Protocol(format!(
                            "expected '{expected_type}', got '{}'",
                            env.msg_type
                        )));
                    }
                    other => {
                        return Err(CastError::Protocol(format!(
                            "expected json '{expected_type}', got {other:?}"
                        )));
                    }
                }
            }
            Message::Ping(p) => {
                ws.send(Message::Pong(p))
                    .await
                    .map_err(|e| CastError::Transport(format!("ws pong: {e}")))?;
            }
            Message::Pong(_) => {}
            Message::Text(_) => {
                return Err(CastError::Protocol(
                    "unexpected cleartext text message after noise handshake".to_owned(),
                ));
            }
            Message::Close(_) => {
                return Err(CastError::Transport(format!(
                    "peer closed waiting for '{expected_type}'"
                )));
            }
            Message::Frame(_) => {}
        }
    }
}

pub(crate) async fn send_encrypted_json<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    env: &JsonEnvelope,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let json_bytes = env.to_bytes()?;
    let frames = fragment_message(MSG_TYPE_JSON, &json_bytes)?;
    for pt in frames {
        let ct = noise.encrypt(&pt)?;
        ws.send(Message::Binary(ct.into()))
            .await
            .map_err(|e| CastError::Transport(format!("ws send failed: {e}")))?;
    }
    Ok(())
}

pub(crate) async fn send_client_time<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    client_transmitted_us: i64,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let env = JsonEnvelope::new(
        "client/time",
        &json!({ "client_transmitted": client_transmitted_us }),
    )?;
    send_encrypted_json(ws, noise, &env).await
}

fn build_client_hello<H: PairingHandler>(
    config: &SendspinConfig,
    supported_roles: &[String],
    pairing_handler: &H,
) -> Result<JsonEnvelope, CastError> {
    let player_support = PlayerSupport {
        supported_formats: config.supported_formats.clone(),
        buffer_capacity: config.effective_buffer_capacity(),
    };
    let mut payload = serde_json::Map::new();
    payload.insert("name".to_owned(), Value::String(config.client_name.clone()));
    if let Some(info) = &config.device_info {
        payload.insert(
            "device_info".to_owned(),
            serde_json::to_value(info)
                .map_err(|e| CastError::Protocol(format!("serialize device_info: {e}")))?,
        );
    }
    payload.insert(
        "supported_roles".to_owned(),
        serde_json::to_value(supported_roles)
            .map_err(|e| CastError::Protocol(format!("serialize supported_roles: {e}")))?,
    );
    payload.insert(
        "player@v1_support".to_owned(),
        serde_json::to_value(&player_support)
            .map_err(|e| CastError::Protocol(format!("serialize player@v1_support: {e}")))?,
    );
    payload.insert(
        "supported_pair_methods".to_owned(),
        pairing_handler.supported_methods().to_json(),
    );
    payload.insert(
        "unpaired_access".to_owned(),
        json!({ "enabled": config.unpaired_access }),
    );
    Ok(JsonEnvelope {
        msg_type: "client/hello".to_owned(),
        payload: Value::Object(payload),
    })
}
