//! Sendspin v1 per-session message and host-lifecycle event dispatch handlers.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;

use crate::sendspin::client::SendspinConfig;
use crate::sendspin::framing::{DecodedFrame, JsonEnvelope};
use crate::sendspin::kalman::MIN_TIME_SYNC_BURST_SAMPLES;
use crate::sendspin::noise::{
    decode_b64url_32, NoiseHandshakePayload, NoiseResponderHandshake, NoiseSession, PairingStore,
    PskCategory, NOISE_MAX_MESSAGE_LEN,
};
use crate::sendspin::pairing::{DynamicCodeFormat, PairingHandler, PendingPairingPskAttempt};
use crate::sendspin::roles::{
    ActiveAudioDecoder, ArtworkChannelConfig, ControllerState, PcmPacketizer, SendspinMetadata,
    ServerPlayerCommand, StreamStartPlayer, MAX_PLAYER_DELAY_MS,
};
use crate::sendspin::session::{send_client_time, send_encrypted_json, SessionState};
use crate::{
    CastClockAnchor, CastError, CastProtocolKind, CastSink, CastTimeSyncSample, HostLifecycleEvent,
    MonotonicClock, PauseReason, StopReason,
};

#[derive(Debug, Deserialize)]
struct ServerActivatePayload {
    #[serde(default)]
    activities: Vec<String>,
    #[serde(default)]
    active_roles: Option<Vec<String>>,
    #[serde(default)]
    pairing: Option<ServerActivatePairing>,
}

#[derive(Debug, Deserialize)]
struct ServerActivatePairing {
    method: String,
    #[serde(default)]
    format: Option<DynamicCodeFormat>,
}

#[derive(Debug, Deserialize)]
struct ServerTimePayload {
    client_transmitted: i64,
    server_received: i64,
    server_transmitted: i64,
}

#[derive(Debug, Deserialize)]
struct GroupUpdatePayload {
    playback_state: String,
    group_id: String,
    group_name: String,
}

fn is_activity_set_allowed(
    category: PskCategory,
    unpaired_access: bool,
    activities: &[String],
) -> bool {
    let has_playback = activities.iter().any(|a| a == "playback");
    let has_pairing = activities.iter().any(|a| a == "pairing");
    let unknown = activities.iter().any(|a| a != "playback" && a != "pairing");
    if unknown {
        return false;
    }
    match category {
        PskCategory::LongTerm => !has_pairing,
        PskCategory::Pairing | PskCategory::Sentinel => {
            if has_playback {
                unpaired_access
            } else {
                true
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_server_activate<T, S, P, H>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    state: &mut SessionState,
    config: &SendspinConfig,
    sink: &S,
    store: &P,
    pairing_handler: &H,
    payload: Value,
    is_initial: bool,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: CastSink,
    P: PairingStore,
    H: PairingHandler,
{
    let act: ServerActivatePayload = serde_json::from_value(payload)
        .map_err(|e| CastError::Protocol(format!("malformed server/activate: {e}")))?;

    let category = noise.matched_psk_category();
    let allowed_now = is_activity_set_allowed(category, config.unpaired_access, &act.activities);
    let mut playback_extended = act.activities.clone();
    if !playback_extended.iter().any(|a| a == "playback") {
        playback_extended.push("playback".to_owned());
    }
    let playback_capable =
        is_activity_set_allowed(category, config.unpaired_access, &playback_extended);

    let next_roles = match act.active_roles {
        Some(ref roles) => roles.clone(),
        None if is_initial => Vec::new(),
        None if !playback_capable => Vec::new(),
        None => state.active_roles.clone(),
    };

    let roles_subset_ok = next_roles
        .iter()
        .all(|r| state.supported_roles.iter().any(|s| s == r));
    let roles_permitted = next_roles.is_empty() || playback_capable;

    if !allowed_now || !roles_subset_ok || !roles_permitted {
        let allowed_if_unpaired = is_activity_set_allowed(category, true, &act.activities)
            && roles_subset_ok
            && (next_roles.is_empty()
                || is_activity_set_allowed(category, true, &playback_extended));
        let reason = if category != PskCategory::LongTerm
            && !config.unpaired_access
            && allowed_if_unpaired
        {
            "pairing_required"
        } else {
            "unauthorized"
        };
        let goodbye = JsonEnvelope::new("client/goodbye", &json!({ "reason": reason }))?;
        let _ = send_encrypted_json(ws, noise, &goodbye).await;
        let _ = ws.close(None).await;
        return Err(CastError::Auth(format!(
            "rejected inadmissible server/activate ({reason})"
        )));
    }

    let had_player = state.has_role("player");
    let had_artwork = state.has_role("artwork");
    let had_metadata = state.has_role("metadata");
    let had_controller = state.has_role("controller");

    state.activities = act.activities;
    state.active_roles = next_roles;

    if had_player && !state.has_role("player") {
        if let Some(sid) = state.active_stream_id.take() {
            let _ = sink.on_stream_end(sid).await;
        }
        state.decoder = None;
        state.packetizer = None;
        state.buffer_accounting.clear(None);
    }
    if had_artwork && !state.has_role("artwork") {
        state.artwork_reassembler.reset();
        state.artwork_stream_active = false;
    }
    if had_metadata && !state.has_role("metadata") {
        state.metadata_tracker.clear();
    }
    if had_controller && !state.has_role("controller") {
        state.controller = ControllerState::default();
    }

    if state.has_activity("pairing") {
        state.pairing_index = state.pairing_index.saturating_add(1);
        let Some(p) = act.pairing else {
            return Err(CastError::Protocol(
                "server/activate with 'pairing' missing pairing object".to_owned(),
            ));
        };
        let method_ok = pairing_handler
            .supported_methods()
            .supports(&p.method, p.format);
        let psk_binding_ok = (p.method == "pairing_psk") == (category == PskCategory::Pairing);
        if !method_ok || !psk_binding_ok {
            let abort =
                JsonEnvelope::new("pair/abort", &json!({ "reason": "method_not_supported" }))?;
            send_encrypted_json(ws, noise, &abort).await?;
            return Ok(());
        }

        if p.method == "pairing_psk" {
            let (attempt, encoded_lt_psk) =
                PendingPairingPskAttempt::start(noise.peer_id(), category, store)?;
            state.pending_pairing_psk = Some(attempt);
            let pair_init = JsonEnvelope::new(
                "client/pair-init",
                &json!({ "pairing_index": state.pairing_index }),
            )?;
            let pair_fin = JsonEnvelope::new(
                "client/pair-finalize",
                &json!({ "long_term_psk": encoded_lt_psk }),
            )?;
            send_encrypted_json(ws, noise, &pair_init).await?;
            send_encrypted_json(ws, noise, &pair_fin).await?;
        } else if !pairing_handler.is_pairing_window_open() {
            let mut pending_obj = serde_json::Map::new();
            pending_obj.insert("pairing_index".to_owned(), json!(state.pairing_index));
            if let Some(msg) = pairing_handler.pending_message(noise.peer_id()) {
                pending_obj.insert("message".to_owned(), Value::String(msg));
            }
            send_encrypted_json(
                ws,
                noise,
                &JsonEnvelope {
                    msg_type: "client/pair-pending".to_owned(),
                    payload: Value::Object(pending_obj),
                },
            )
            .await?;
        }
    } else {
        state.pending_pairing_psk = None;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_decoded_frame<T, S, C, P, H>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    state: &mut SessionState,
    config: &SendspinConfig,
    sink: &S,
    clock: &C,
    store: &P,
    pairing_handler: &H,
    frame: DecodedFrame,
    rx_local_us: u64,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: CastSink,
    C: MonotonicClock,
    P: PairingStore,
    H: PairingHandler,
{
    match frame {
        DecodedFrame::Json(env) => match env.msg_type.as_str() {
            "server/time" => {
                let t: ServerTimePayload = serde_json::from_value(env.payload)
                    .map_err(|e| CastError::Protocol(format!("malformed server/time: {e}")))?;
                if let Some(burst) = state.active_burst.as_mut() {
                    burst.push_exchange(
                        t.client_transmitted,
                        t.server_received,
                        t.server_transmitted,
                        rx_local_us as i64,
                    );
                    if burst.len() >= MIN_TIME_SYNC_BURST_SAMPLES {
                        let completed = state.active_burst.take();
                        state.active_burst_deadline = None;
                        if let Some(b) = completed {
                            if let Some((_best, rtt_us)) =
                                state.time_filter.update_from_burst_with_rtt(&b)
                            {
                                let sample = CastTimeSyncSample {
                                    offset_us: state.time_filter.offset_us().round() as i64,
                                    uncertainty_us: u64::from(state.time_filter.uncertainty_us()),
                                    rtt_us,
                                    synced: state.time_filter.is_ready(),
                                };
                                sink.on_time_sync(sample).await;
                            }
                        }
                        if !state.initial_state_sent && state.time_filter.is_ready() {
                            let cs = state.build_client_state_envelope(
                                config,
                                noise.matched_psk_category(),
                                store.has_any_pairing_records(),
                            )?;
                            send_encrypted_json(ws, noise, &cs).await?;
                            state.initial_state_sent = true;
                        }
                    } else {
                        let reply_timeout = config
                            .time_sync_reply_timeout
                            .max(Duration::from_millis(50));
                        state.active_burst_deadline = Some(Instant::now() + reply_timeout);
                        send_client_time(ws, noise, clock.now_us() as i64).await?;
                    }
                }
            }
            "noise/handshake" => {
                let payload: NoiseHandshakePayload =
                    serde_json::from_value(env.payload).map_err(|e| {
                        CastError::Protocol(format!("malformed re-handshake msg1: {e}"))
                    })?;
                if payload.data.len() > NOISE_MAX_MESSAGE_LEN.div_ceil(3) * 4 {
                    return Err(CastError::Crypto(format!(
                        "re-handshake msg1 base64 length {} exceeds max Noise bound",
                        payload.data.len()
                    )));
                }
                let msg1_bytes = URL_SAFE_NO_PAD
                    .decode(&payload.data)
                    .map_err(|e| CastError::Crypto(format!("re-handshake msg1 b64url: {e}")))?;
                if msg1_bytes.len() > NOISE_MAX_MESSAGE_LEN {
                    return Err(CastError::Crypto(format!(
                        "re-handshake msg1 length {} exceeds max {NOISE_MAX_MESSAGE_LEN}",
                        msg1_bytes.len()
                    )));
                }
                let responder = NoiseResponderHandshake::new_rehandshake(
                    &config.keypair,
                    &state.server_public,
                    noise.handshake_hash(),
                )?;
                let (msg2_bytes, new_session) =
                    responder.process_msg1_and_finish(&msg1_bytes, store)?;
                let reply = JsonEnvelope::new(
                    "noise/handshake",
                    &NoiseHandshakePayload {
                        data: URL_SAFE_NO_PAD.encode(&msg2_bytes),
                    },
                )?;
                send_encrypted_json(ws, noise, &reply).await?;
                *noise = new_session;
                state.pairing_index = 0;
            }
            "server/activate" => {
                apply_server_activate(
                    ws,
                    noise,
                    state,
                    config,
                    sink,
                    store,
                    pairing_handler,
                    env.payload,
                    false,
                )
                .await?;
            }
            "server/pair-finalize" => {
                if let Some(attempt) = state.pending_pairing_psk.take() {
                    let record = attempt.commit(store)?;
                    pairing_handler.on_pairing_complete(&record.server_id).await;
                }
            }
            "pair/abort" => {
                state.pending_pairing_psk = None;
                let reason = env
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                pairing_handler
                    .on_pairing_aborted(noise.peer_id(), reason)
                    .await;
            }
            "server/unpair" => {
                if noise.matched_psk_category() == PskCategory::LongTerm {
                    let _ = store.remove_pairing_record(noise.peer_id());
                    let goodbye =
                        JsonEnvelope::new("client/goodbye", &json!({ "reason": "unpaired" }))?;
                    let _ = send_encrypted_json(ws, noise, &goodbye).await;
                    let _ = ws.close(None).await;
                    return Err(CastError::Auth("server unpaired this client".to_owned()));
                }
            }
            "stream/start" => {
                handle_stream_start(state, config, sink, env.payload, rx_local_us).await?;
            }
            "stream/clear" => {
                handle_stream_clear(state, sink, env.payload).await?;
            }
            "stream/end" => {
                handle_stream_end(state, sink, env.payload).await?;
            }
            "server/state" => {
                handle_server_state(state, sink, env.payload, rx_local_us).await?;
            }
            "server/command" => {
                handle_server_command(ws, noise, state, config, sink, store, env.payload).await?;
            }
            "group/update" => {
                let gu: GroupUpdatePayload = serde_json::from_value(env.payload)
                    .map_err(|e| CastError::Protocol(format!("malformed group/update: {e}")))?;
                let _ = decode_b64url_32(&gu.group_id)?;
                if gu.playback_state != "playing" && gu.playback_state != "stopped" {
                    return Err(CastError::Protocol(format!(
                        "invalid group/update playback_state '{}'",
                        gu.playback_state
                    )));
                }
                if gu.group_name.len() > 64 {
                    return Err(CastError::Protocol(format!(
                        "group/update group_name exceeds 64 UTF-8 bytes ({})",
                        gu.group_name.len()
                    )));
                }
            }
            _ => {}
        },
        DecodedFrame::PlayerAudio(chunk) => {
            if !state.has_role("player") || !state.has_activity("playback") || !state.available {
                return Ok(());
            }
            let Some(decoder) = state.decoder.as_mut() else {
                return Ok(());
            };
            let decoded = decoder.decode_chunk(&chunk.encoded_audio)?;
            let frames = if decoded.channels == 0 {
                0
            } else {
                decoded.samples.len() / usize::from(decoded.channels)
            };
            let dur_us = (frames as u64)
                .saturating_mul(1_000_000)
                .checked_div(u64::from(decoded.sample_rate_hz.max(1)))
                .unwrap_or(0);
            state.buffer_accounting.record_chunk(
                chunk.encoded_audio.len(),
                chunk.timestamp_us,
                dur_us,
            );
            if state.time_filter.is_ready() {
                let now_server = state.time_filter.compute_server_time(rx_local_us as i64);
                state.buffer_accounting.prune_completed(now_server);
            }

            let delay_us = i64::from(state.output_delay_ms) * 1_000;
            let local_play_at_i64 = if state.time_filter.is_ready() {
                state
                    .time_filter
                    .compute_client_time(chunk.timestamp_us)
                    .saturating_sub(delay_us)
            } else {
                rx_local_us as i64
            };
            let anchor = CastClockAnchor {
                local_play_at_us: local_play_at_i64.max(0) as u64,
                source_timestamp_us: chunk.timestamp_us,
                rx_local_us,
                uncertainty_us: state.time_filter.uncertainty_us(),
                hard_resync: state.pending_hard_resync,
            };
            state.pending_hard_resync = false;

            if let Some(pktz) = state.packetizer.as_mut() {
                let packets = pktz.push_decoded(&decoded, Some(anchor));
                for pkt in packets {
                    if let Some(a) = pkt.clock_anchor {
                        sink.on_clock_anchor(pkt.stream_id, a).await;
                    }
                    sink.push_audio(pkt).await?;
                }
            }
        }
        DecodedFrame::Artwork(art_frame) => {
            if !state.has_role("artwork") || !state.artwork_stream_active {
                return Ok(());
            }
            if let Some(art) = state.artwork_reassembler.push_frame(art_frame)? {
                if state.available {
                    sink.on_artwork(art).await;
                }
            }
        }
        DecodedFrame::Unknown { .. } => {}
    }
    Ok(())
}

async fn handle_stream_start<S: CastSink>(
    state: &mut SessionState,
    config: &SendspinConfig,
    sink: &S,
    payload: Value,
    rx_local_us: u64,
) -> Result<(), CastError> {
    if let Some(player_val) = payload.get("player") {
        if state.has_role("player") && state.has_activity("playback") {
            let p: StreamStartPlayer = serde_json::from_value(player_val.clone())
                .map_err(|e| CastError::Protocol(format!("malformed stream/start.player: {e}")))?;
            let spec = p.as_format_spec();
            let supported = config
                .supported_formats
                .iter()
                .any(|f| f.matches_spec(&spec));
            if !supported {
                return Err(CastError::Protocol(format!(
                    "server selected unsupported player format: {spec:?}"
                )));
            }
            let decoder = ActiveAudioDecoder::from_stream_start(&p)?;
            let stream_id = match state.active_stream_id {
                Some(existing) => existing,
                None => {
                    let id = state.next_stream_id;
                    state.next_stream_id = state.next_stream_id.saturating_add(1);
                    state.active_stream_id = Some(id);
                    id
                }
            };
            state.decoder = Some(decoder);
            state.packetizer = Some(PcmPacketizer::new(stream_id, p.sample_rate, p.channels));
            state.pending_hard_resync = true;

            let initial_anchor = payload
                .get("server_transmitted")
                .and_then(Value::as_i64)
                .map(|server_tx| {
                    let local_play = if state.time_filter.is_ready() {
                        state
                            .time_filter
                            .compute_client_time(server_tx)
                            .saturating_sub(i64::from(state.output_delay_ms) * 1_000)
                            .max(0) as u64
                    } else {
                        rx_local_us
                    };
                    CastClockAnchor {
                        local_play_at_us: local_play,
                        source_timestamp_us: server_tx,
                        rx_local_us,
                        uncertainty_us: state.time_filter.uncertainty_us(),
                        hard_resync: true,
                    }
                });
            sink.on_stream_start(
                CastProtocolKind::Sendspin,
                stream_id,
                p.sample_rate,
                p.channels,
                initial_anchor,
            )
            .await?;
        }
    }

    if let Some(art_val) = payload.get("artwork") {
        if state.has_role("artwork") {
            let channels_val = art_val.get("channels").cloned().ok_or_else(|| {
                CastError::Protocol("stream/start.artwork missing channels".to_owned())
            })?;
            let channels: Vec<ArtworkChannelConfig> = serde_json::from_value(channels_val)
                .map_err(|e| CastError::Protocol(format!("malformed artwork.channels: {e}")))?;
            state.artwork_reassembler.configure(channels)?;
            state.artwork_stream_active = true;
        }
    }

    Ok(())
}

async fn handle_stream_clear<S: CastSink>(
    state: &mut SessionState,
    sink: &S,
    payload: Value,
) -> Result<(), CastError> {
    let roles: Option<Vec<String>> = payload
        .get("roles")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let targets_player = roles
        .as_ref()
        .is_none_or(|r| r.iter().any(|name| name == "player"));
    if targets_player {
        let from_server_us = payload.get("from_timestamp").and_then(Value::as_i64);
        let from_local_us = from_server_us.map(|ts| {
            let raw = if state.time_filter.is_ready() {
                state.time_filter.compute_client_time(ts)
            } else {
                ts
            };
            raw.saturating_sub(i64::from(state.output_delay_ms) * 1_000)
                .max(0) as u64
        });
        state.buffer_accounting.clear(from_server_us);
        if let Some(pktz) = state.packetizer.as_mut() {
            pktz.clear();
        }
        state.pending_hard_resync = from_server_us.is_none();
        if let Some(stream_id) = state.active_stream_id {
            sink.on_stream_clear(stream_id, from_local_us).await?;
        }
    }
    Ok(())
}

async fn handle_stream_end<S: CastSink>(
    state: &mut SessionState,
    sink: &S,
    payload: Value,
) -> Result<(), CastError> {
    let roles: Option<Vec<String>> = payload
        .get("roles")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let ends_player = roles
        .as_ref()
        .is_none_or(|r| r.iter().any(|name| name == "player"));
    let ends_artwork = roles
        .as_ref()
        .is_none_or(|r| r.iter().any(|name| name == "artwork"));

    if ends_player {
        if let Some(pktz) = state.packetizer.as_mut() {
            if let Some(final_pkt) = pktz.flush(true) {
                let _ = sink.push_audio(final_pkt).await;
            }
        }
        state.decoder = None;
        state.packetizer = None;
        state.buffer_accounting.clear(None);
        if let Some(stream_id) = state.active_stream_id.take() {
            sink.on_stream_end(stream_id).await?;
        }
    }
    if ends_artwork {
        state.artwork_reassembler.reset();
        state.artwork_stream_active = false;
    }
    Ok(())
}

async fn handle_server_state<S: CastSink>(
    state: &mut SessionState,
    sink: &S,
    payload: Value,
    rx_local_us: u64,
) -> Result<(), CastError> {
    if state.has_role("metadata") {
        if let Some(meta_val) = payload.get("metadata") {
            let meta: SendspinMetadata = serde_json::from_value(meta_val.clone()).map_err(|e| {
                CastError::Protocol(format!("malformed server/state.metadata: {e}"))
            })?;
            if let Some(cast_meta) =
                state
                    .metadata_tracker
                    .ingest(meta, &state.time_filter, rx_local_us)
            {
                sink.on_metadata(cast_meta).await;
            }
        }
    }
    if state.has_role("controller") {
        if let Some(ctrl_val) = payload.get("controller") {
            let ctrl: ControllerState = serde_json::from_value(ctrl_val.clone()).map_err(|e| {
                CastError::Protocol(format!("malformed server/state.controller: {e}"))
            })?;
            state.controller = ctrl;
        }
    }
    Ok(())
}

async fn handle_server_command<T, S, P>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    state: &mut SessionState,
    config: &SendspinConfig,
    sink: &S,
    store: &P,
    payload: Value,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: CastSink,
    P: PairingStore,
{
    let mut state_changed = false;

    if let Some(client_val) = payload.get("client") {
        if client_val.get("command").and_then(Value::as_str) == Some("set_name") {
            if let Some(name) = client_val.get("name").and_then(Value::as_str) {
                if name.len() <= 64 {
                    state.client_name = name.to_owned();
                    state_changed = true;
                }
            }
        }
    }

    if state.has_role("player") {
        if let Some(player_val) = payload.get("player") {
            let cmd: ServerPlayerCommand =
                serde_json::from_value(player_val.clone()).map_err(|e| {
                    CastError::Protocol(format!("malformed server/command.player: {e}"))
                })?;
            match cmd.command.as_str() {
                "volume" => {
                    if let Some(vol) = cmd.volume {
                        if vol > 100 {
                            return Err(CastError::Protocol(format!(
                                "server/command volume {vol} out of range 0..=100"
                            )));
                        }
                        let (actual_vol, actual_muted) =
                            sink.on_remote_volume(Some(vol), None).await?;
                        state.volume = actual_vol.min(100);
                        state.muted = actual_muted;
                        state_changed = true;
                    }
                }
                "mute" => {
                    if let Some(muted) = cmd.mute {
                        let (actual_vol, actual_muted) =
                            sink.on_remote_volume(None, Some(muted)).await?;
                        state.volume = actual_vol.min(100);
                        state.muted = actual_muted;
                        state_changed = true;
                    }
                }
                "set_output_delay" => {
                    // Normative roles/player/v1.md: ignore commands absent from supported_commands.
                    if SessionState::allows_set_output_delay(
                        noise.matched_psk_category(),
                        store.has_any_pairing_records(),
                    ) {
                        if let Some(delay_ms) = cmd.output_delay_ms {
                            if delay_ms > MAX_PLAYER_DELAY_MS {
                                return Err(CastError::Protocol(format!(
                                    "server/command output_delay_ms {delay_ms} exceeds {MAX_PLAYER_DELAY_MS}"
                                )));
                            }
                            state.output_delay_ms = delay_ms;
                            state.buffer_accounting.set_output_delay_ms(delay_ms);
                            state_changed = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if state_changed && state.initial_state_sent {
        let env = state.build_client_state_envelope(
            config,
            noise.matched_psk_category(),
            store.has_any_pairing_records(),
        )?;
        send_encrypted_json(ws, noise, &env).await?;
    }

    Ok(())
}

pub(crate) async fn handle_host_lifecycle_event<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut NoiseSession,
    state: &SessionState,
    event: HostLifecycleEvent,
) -> Result<(), CastError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    match event {
        HostLifecycleEvent::LocalPaused {
            reason: PauseReason::RemoteCommand,
            ..
        }
        | HostLifecycleEvent::LocalStopped {
            reason: StopReason::RemoteCommand | StopReason::EndOfStream,
            ..
        } => Ok(()),
        HostLifecycleEvent::LocalPaused { .. } => {
            if state.has_role("controller") {
                if let Some(payload) = state
                    .controller
                    .encode_control_cmd(crate::CastControlCmd::Pause)
                {
                    send_encrypted_json(
                        ws,
                        noise,
                        &JsonEnvelope {
                            msg_type: "client/command".to_owned(),
                            payload,
                        },
                    )
                    .await?;
                }
            }
            Ok(())
        }
        HostLifecycleEvent::LocalResumed { .. } => {
            if state.has_role("controller") {
                if let Some(payload) = state
                    .controller
                    .encode_control_cmd(crate::CastControlCmd::Play)
                {
                    send_encrypted_json(
                        ws,
                        noise,
                        &JsonEnvelope {
                            msg_type: "client/command".to_owned(),
                            payload,
                        },
                    )
                    .await?;
                }
            }
            Ok(())
        }
        HostLifecycleEvent::LocalStopped { reason, .. } => {
            if state.has_role("controller") {
                if let Some(payload) = state
                    .controller
                    .encode_control_cmd(crate::CastControlCmd::Stop)
                {
                    send_encrypted_json(
                        ws,
                        noise,
                        &JsonEnvelope {
                            msg_type: "client/command".to_owned(),
                            payload,
                        },
                    )
                    .await?;
                    return Ok(());
                }
            }
            if matches!(reason, StopReason::Retreat | StopReason::VoicePreempt) {
                send_encrypted_json(ws, noise, &JsonEnvelope::empty("client/leave")).await?;
            }
            Ok(())
        }
        HostLifecycleEvent::TransportCommand(cmd) => {
            if state.has_role("controller") {
                if let Some(payload) = state.controller.encode_control_cmd(cmd) {
                    send_encrypted_json(
                        ws,
                        noise,
                        &JsonEnvelope {
                            msg_type: "client/command".to_owned(),
                            payload,
                        },
                    )
                    .await?;
                }
            }
            Ok(())
        }
    }
}
