//! Authoritative UPnP DMR playback, session, and volume state machine plus
//! [`CastStateFeedbackReceiver`] reverse host feedback bridge.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, Mutex};
use tokio::time::timeout;
use url::Url;

use crate::dlna::gena::{GenaHub, GenaService};
use crate::dlna::player::{
    open_validated_audio_stream, run_playback_stream, PlaybackOutcome, PlaybackProgress,
};
use crate::dlna::xml::{
    build_avtransport_last_change, build_renderingcontrol_last_change, format_upnp_time,
    parse_didl_lite, parse_upnp_time, AvTransportLastChange, DidlMetadata, SoapFault,
};
use crate::{
    BoxFuture, CastCancelToken, CastControlCmd, CastError, CastMetadata, CastProtocolKind,
    CastSink, CastStateFeedbackReceiver, HostLifecycleEvent, StopReason, UrlGuard,
};

/// Bounded wait when stopping an active playback task during `Stop`, `Seek`, or shutdown.
const STOP_TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Authoritative UPnP `AVTransport:1` transport state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportState {
    /// No media URI has been loaded yet.
    NoMediaPresent,
    /// Media URI is loaded (or playback stopped).
    Stopped,
    /// Preparing or transitioning to a new track / seek position.
    Transitioning,
    /// Actively decoding and pushing PCM audio to [`CastSink`].
    Playing,
    /// Playback is paused while retaining stream position.
    PausedPlayback,
}

impl TransportState {
    /// UPnP `TransportState` wire representation.
    #[must_use]
    pub const fn as_upnp_str(self) -> &'static str {
        match self {
            Self::NoMediaPresent => "NO_MEDIA_PRESENT",
            Self::Stopped => "STOPPED",
            Self::Transitioning => "TRANSITIONING",
            Self::Playing => "PLAYING",
            Self::PausedPlayback => "PAUSED_PLAYBACK",
        }
    }
}

/// Snapshot returned for `GetPositionInfo`.
#[derive(Debug, Clone)]
pub(crate) struct PositionSnapshot {
    pub(crate) has_media: bool,
    pub(crate) position_ms: u64,
    pub(crate) duration_ms: u64,
    pub(crate) uri: String,
    pub(crate) metadata: String,
}

/// Snapshot returned for `GetMediaInfo`.
#[derive(Debug, Clone)]
pub(crate) struct MediaSnapshot {
    pub(crate) has_media: bool,
    pub(crate) duration_ms: u64,
    pub(crate) current_uri: String,
    pub(crate) current_metadata: String,
    pub(crate) next_uri: String,
    pub(crate) next_metadata: String,
}

struct ActivePlayback {
    stream_id: u64,
    cancel: CastCancelToken,
    pause_tx: watch::Sender<bool>,
    progress: Arc<PlaybackProgress>,
    task: tokio::task::JoinHandle<()>,
}

struct TransportInner {
    state: TransportState,
    status: &'static str,
    current_uri: Option<String>,
    current_uri_metadata: String,
    parsed_metadata: Option<DidlMetadata>,
    next_uri: Option<String>,
    next_uri_metadata: String,
    volume: u8,
    muted: bool,
    play_gen: u64,
    next_stream_id: u64,
    session_connected: bool,
    active: Option<ActivePlayback>,
    last_position_ms: u64,
    last_duration_ms: u64,
    last_seekable: bool,
}

/// Shared UPnP DMR transport, volume, and session controller.
#[derive(Clone)]
pub struct DlnaTransport {
    inner: Arc<Mutex<TransportInner>>,
    sink: Arc<dyn CastSink>,
    gena: GenaHub,
    http_client: reqwest::Client,
    media_guard: Arc<UrlGuard>,
    listen_port: u16,
}

impl DlnaTransport {
    /// Construct a new transport controller wired to `sink` and `gena`.
    pub fn new(
        sink: Arc<dyn CastSink>,
        gena: GenaHub,
        media_guard: UrlGuard,
        listen_port: u16,
        initial_volume: u8,
        initial_muted: bool,
    ) -> Result<Self, CastError> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| {
                CastError::Transport(format!("DLNA media HTTP client init failed: {e}"))
            })?;

        let effective_guard = if listen_port != 0 {
            media_guard.block_self_port(listen_port)
        } else {
            media_guard
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(TransportInner {
                state: TransportState::NoMediaPresent,
                status: "OK",
                current_uri: None,
                current_uri_metadata: String::new(),
                parsed_metadata: None,
                next_uri: None,
                next_uri_metadata: String::new(),
                volume: initial_volume.min(100),
                muted: initial_muted,
                play_gen: 0,
                next_stream_id: 1,
                session_connected: false,
                active: None,
                last_position_ms: 0,
                last_duration_ms: 0,
                last_seekable: false,
            })),
            sink,
            gena,
            http_client,
            media_guard: Arc::new(effective_guard),
            listen_port,
        })
    }

    /// Snapshot initial AVTransport `LastChange` XML before starting GENA.
    #[must_use]
    pub fn initial_avtransport_xml() -> String {
        build_avtransport_last_change(&AvTransportLastChange {
            transport_state: TransportState::NoMediaPresent.as_upnp_str(),
            transport_status: "OK",
            current_uri: "",
            current_uri_metadata: "",
            track_duration: "0:00:00",
        })
    }

    /// Read current `(TransportState, TransportStatus)`.
    pub(crate) async fn transport_info(&self) -> (TransportState, &'static str) {
        let g = self.inner.lock().await;
        (g.state, g.status)
    }

    /// Read current track position snapshot.
    pub(crate) async fn position_info(&self) -> PositionSnapshot {
        let g = self.inner.lock().await;
        let (position_ms, duration_ms) = match &g.active {
            Some(act) => (
                act.progress.position_ms.load(Ordering::Relaxed),
                act.progress.duration_ms.load(Ordering::Relaxed),
            ),
            None => (g.last_position_ms, g.last_duration_ms),
        };
        PositionSnapshot {
            has_media: g.current_uri.is_some(),
            position_ms,
            duration_ms,
            uri: g.current_uri.clone().unwrap_or_default(),
            metadata: g.current_uri_metadata.clone(),
        }
    }

    /// Read current loaded media snapshot.
    pub(crate) async fn media_info(&self) -> MediaSnapshot {
        let g = self.inner.lock().await;
        let duration_ms = g.active.as_ref().map_or(g.last_duration_ms, |a| {
            a.progress.duration_ms.load(Ordering::Relaxed)
        });
        MediaSnapshot {
            has_media: g.current_uri.is_some(),
            duration_ms,
            current_uri: g.current_uri.clone().unwrap_or_default(),
            current_metadata: g.current_uri_metadata.clone(),
            next_uri: g.next_uri.clone().unwrap_or_default(),
            next_metadata: g.next_uri_metadata.clone(),
        }
    }

    /// Read current volume percentage (`0..=100`).
    pub(crate) async fn volume(&self) -> u8 {
        self.inner.lock().await.volume
    }

    /// Read current mute flag.
    pub(crate) async fn muted(&self) -> bool {
        self.inner.lock().await.muted
    }

    /// Apply remote volume change through [`CastSink::on_remote_volume`].
    pub(crate) async fn set_remote_volume(&self, desired: u8) -> Result<(), SoapFault> {
        let (actual_vol, actual_muted) = self
            .sink
            .on_remote_volume(Some(desired.min(100)), None)
            .await
            .map_err(|e| SoapFault::action_failed(e.to_string()))?;
        {
            let mut g = self.inner.lock().await;
            g.volume = actual_vol.min(100);
            g.muted = actual_muted;
        }
        self.publish_rendering_change().await;
        Ok(())
    }

    /// Apply remote mute change through [`CastSink::on_remote_volume`].
    pub(crate) async fn set_remote_mute(&self, desired: bool) -> Result<(), SoapFault> {
        let (actual_vol, actual_muted) = self
            .sink
            .on_remote_volume(None, Some(desired))
            .await
            .map_err(|e| SoapFault::action_failed(e.to_string()))?;
        {
            let mut g = self.inner.lock().await;
            g.volume = actual_vol.min(100);
            g.muted = actual_muted;
        }
        self.publish_rendering_change().await;
        Ok(())
    }

    /// Cleanly abort active playback and fire `on_session_disconnected` once if connected.
    pub async fn shutdown(&self) {
        self.stop("cancelled").await;
    }

    /// Run the reverse [`CastStateFeedbackReceiver`] consumer loop until `cancel` triggers.
    pub async fn run_feedback_loop(
        &self,
        mut feedback_rx: CastStateFeedbackReceiver,
        cancel: CastCancelToken,
    ) {
        let (lifecycle_rx, volume_rx, _delay_rx) = feedback_rx.split_mut();
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                changed = volume_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let (vol, muted) = *volume_rx.borrow_and_update();
                    {
                        let mut g = self.inner.lock().await;
                        g.volume = vol.min(100);
                        g.muted = muted;
                    }
                    self.publish_rendering_change().await;
                }
                maybe_ev = lifecycle_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    self.handle_host_event(ev).await;
                }
            }
        }
    }

    async fn handle_host_event(&self, ev: HostLifecycleEvent) {
        match ev {
            HostLifecycleEvent::LocalPaused { .. } => {
                let _ = self.pause().await;
            }
            HostLifecycleEvent::LocalResumed { .. } => {
                let _ = self.play().await;
            }
            HostLifecycleEvent::LocalStopped { reason, .. } => {
                let label = match reason {
                    StopReason::Retreat => "retreat",
                    StopReason::VoicePreempt => "voice_preempt",
                    StopReason::RemoteCommand => "remote_stop",
                    StopReason::EndOfStream => "end_of_stream",
                    StopReason::Error => "error",
                };
                self.stop(label).await;
            }
            HostLifecycleEvent::TransportCommand(cmd) => match cmd {
                CastControlCmd::Play => {
                    let _ = self.play().await;
                }
                CastControlCmd::Pause => {
                    let _ = self.pause().await;
                }
                CastControlCmd::Stop => {
                    self.stop("host_stop").await;
                }
                CastControlCmd::SeekMs(ms) => {
                    let target = format_upnp_time(ms);
                    let _ = self.seek("REL_TIME", &target).await;
                }
                CastControlCmd::Next | CastControlCmd::Previous => {}
            },
        }
    }

    pub(crate) async fn set_av_transport_uri(
        &self,
        uri: String,
        meta_xml: String,
    ) -> Result<(), SoapFault> {
        if uri.is_empty() {
            self.stop("cleared").await;
            {
                let mut g = self.inner.lock().await;
                g.current_uri = None;
                g.current_uri_metadata.clear();
                g.parsed_metadata = None;
                g.state = TransportState::NoMediaPresent;
                g.last_position_ms = 0;
                g.last_duration_ms = 0;
                g.last_seekable = false;
            }
            self.publish_avtransport_change().await;
            return Ok(());
        }

        self.media_guard
            .validate(&uri)
            .map_err(|e| SoapFault::resource_not_found(format!("blocked or invalid URI: {e}")))?;

        let mut parsed = parse_didl_lite(&meta_xml)
            .map_err(|e| SoapFault::invalid_args(format!("invalid DIDL-Lite metadata: {e}")))?;
        if let Some(ref art_uri) = parsed.album_art_uri {
            if self.media_guard.validate(art_uri).is_err() {
                parsed.album_art_uri = None;
            }
        }

        let prev = {
            let mut g = self.inner.lock().await;
            g.play_gen = g.play_gen.wrapping_add(1);
            let prev = g.active.take();
            g.current_uri = Some(uri);
            g.current_uri_metadata = meta_xml;
            g.last_duration_ms = parsed.duration_ms.unwrap_or(0);
            g.last_position_ms = 0;
            g.last_seekable = parsed.duration_ms.is_some_and(|d| d > 0);
            g.parsed_metadata = Some(parsed.clone());
            g.state = TransportState::Stopped;
            g.status = "OK";
            prev
        };
        cancel_and_join(prev).await;

        self.sink
            .on_metadata(CastMetadata {
                title: parsed.title,
                artist: parsed.artist,
                album: parsed.album,
                track_id: None,
                duration_ms: parsed.duration_ms,
                position_ms: Some(0),
                playback_speed_milli: 0,
            })
            .await;

        self.publish_avtransport_change().await;
        Ok(())
    }

    pub(crate) async fn set_next_av_transport_uri(
        &self,
        uri: String,
        meta_xml: String,
    ) -> Result<(), SoapFault> {
        if !uri.is_empty() {
            self.media_guard
                .validate(&uri)
                .map_err(|e| SoapFault::resource_not_found(format!("blocked NextURI: {e}")))?;
            let _ = parse_didl_lite(&meta_xml)
                .map_err(|e| SoapFault::invalid_args(format!("invalid NextURIMetaData: {e}")))?;
        }
        let mut g = self.inner.lock().await;
        g.next_uri = if uri.is_empty() { None } else { Some(uri) };
        g.next_uri_metadata = meta_xml;
        Ok(())
    }

    pub(crate) async fn play(&self) -> Result<(), SoapFault> {
        {
            let mut g = self.inner.lock().await;
            if g.state == TransportState::PausedPlayback {
                if let Some(ref act) = g.active {
                    act.pause_tx.send_replace(false);
                    g.state = TransportState::Playing;
                    g.status = "OK";
                    drop(g);
                    self.publish_avtransport_change().await;
                    return Ok(());
                }
            }
            if g.state == TransportState::Playing && g.active.is_some() {
                return Ok(());
            }
        }
        self.start_stream_at(0).await
    }

    async fn start_stream_at(&self, start_offset_ms: u64) -> Result<(), SoapFault> {
        let (uri, initial_dur_ms, prev, expected_gen) = {
            let mut g = self.inner.lock().await;
            let Some(uri) = g.current_uri.clone() else {
                return Err(SoapFault::transition_not_available("no media loaded"));
            };
            g.play_gen = g.play_gen.wrapping_add(1);
            let prev = g.active.take();
            let dur = g
                .parsed_metadata
                .as_ref()
                .and_then(|m| m.duration_ms)
                .unwrap_or(g.last_duration_ms);
            g.state = TransportState::Transitioning;
            g.status = "OK";
            (uri, dur, prev, g.play_gen)
        };
        cancel_and_join(prev).await;

        let opened = match open_validated_audio_stream(
            &self.http_client,
            &uri,
            &self.media_guard,
            self.listen_port,
            false,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                let need_disconnect = {
                    let mut g = self.inner.lock().await;
                    if g.play_gen == expected_gen {
                        g.state = TransportState::Stopped;
                        g.status = "ERROR_OCCURRED";
                        std::mem::replace(&mut g.session_connected, false)
                    } else {
                        false
                    }
                };
                if need_disconnect {
                    self.sink
                        .on_session_disconnected(CastProtocolKind::Dlna, "open_failed")
                        .await;
                }
                self.publish_avtransport_change().await;
                return Err(map_open_error_to_soap_fault(err));
            }
        };

        let peer_label = sanitize_peer_label(&opened.final_url);
        let seekable = opened.seekable || initial_dur_ms > 0;
        let progress = Arc::new(PlaybackProgress::new(
            start_offset_ms,
            initial_dur_ms,
            seekable,
        ));
        let stream_cancel = CastCancelToken::new();
        let (pause_tx, pause_rx) = watch::channel(false);

        let (stream_id, need_connect, superseded_disconnect) = {
            let mut g = self.inner.lock().await;
            if g.play_gen != expected_gen {
                let no_replacement = g.active.is_none() && g.state != TransportState::Transitioning;
                let disc = if no_replacement {
                    std::mem::replace(&mut g.session_connected, false)
                } else {
                    false
                };
                (0, false, Some(disc))
            } else {
                let sid = g.next_stream_id;
                g.next_stream_id = g.next_stream_id.saturating_add(1);
                let need_connect = !g.session_connected;
                g.session_connected = true;
                g.state = TransportState::Playing;
                g.status = "OK";
                g.last_seekable = seekable;
                g.last_position_ms = start_offset_ms;
                (sid, need_connect, None)
            }
        };
        if let Some(need_disconnect) = superseded_disconnect {
            if need_disconnect {
                self.sink
                    .on_session_disconnected(CastProtocolKind::Dlna, "superseded")
                    .await;
            }
            return Err(SoapFault::transition_not_available("play superseded"));
        }

        if need_connect {
            self.sink
                .on_session_connected(CastProtocolKind::Dlna, &peer_label)
                .await;
        }

        let transport_clone = self.clone();
        let sink_clone = Arc::clone(&self.sink);
        let prog_clone = Arc::clone(&progress);
        let cancel_clone = stream_cancel.clone();
        let task = tokio::spawn(async move {
            let outcome = run_playback_stream(
                opened,
                stream_id,
                start_offset_ms,
                sink_clone,
                pause_rx,
                prog_clone,
                cancel_clone,
            )
            .await;
            transport_clone
                .on_playback_finished(expected_gen, stream_id, outcome)
                .await;
        });

        let race_abort = {
            let mut g = self.inner.lock().await;
            if g.play_gen == expected_gen {
                g.active = Some(ActivePlayback {
                    stream_id,
                    cancel: stream_cancel.clone(),
                    pause_tx,
                    progress,
                    task,
                });
                None
            } else {
                stream_cancel.cancel();
                let no_replacement = g.active.is_none() && g.state != TransportState::Transitioning;
                let disc = if no_replacement {
                    std::mem::replace(&mut g.session_connected, false)
                } else {
                    false
                };
                Some((task, disc))
            }
        };
        if let Some((aborted_task, race_disconnect)) = race_abort {
            let _ = timeout(STOP_TASK_JOIN_TIMEOUT, aborted_task).await;
            if race_disconnect {
                self.sink
                    .on_session_disconnected(CastProtocolKind::Dlna, "superseded")
                    .await;
            }
            return Err(SoapFault::transition_not_available("play superseded"));
        }

        self.publish_avtransport_change().await;
        Ok(())
    }

    pub(crate) async fn pause(&self) -> Result<(), SoapFault> {
        {
            let mut g = self.inner.lock().await;
            match g.state {
                TransportState::Playing => {
                    if let Some(ref act) = g.active {
                        act.pause_tx.send_replace(true);
                        g.last_position_ms = act.progress.position_ms.load(Ordering::Relaxed);
                        g.state = TransportState::PausedPlayback;
                    } else {
                        return Err(SoapFault::transition_not_available("no active playback"));
                    }
                }
                TransportState::PausedPlayback => return Ok(()),
                _ => return Err(SoapFault::transition_not_available("not playing")),
            }
        }
        self.publish_avtransport_change().await;
        Ok(())
    }

    pub(crate) async fn seek(&self, unit: &str, target: &str) -> Result<(), SoapFault> {
        if !unit.eq_ignore_ascii_case("REL_TIME") {
            return Err(SoapFault::seek_mode_not_supported());
        }
        let target_ms = parse_upnp_time(target).ok_or_else(SoapFault::illegal_seek_target)?;
        let (seekable, duration_ms, was_paused, cur_stream_id) = {
            let g = self.inner.lock().await;
            if g.current_uri.is_none() {
                return Err(SoapFault::transition_not_available("no media loaded"));
            }
            let (s, d, sid) = match &g.active {
                Some(a) => (
                    a.progress.seekable.load(Ordering::Relaxed),
                    a.progress.duration_ms.load(Ordering::Relaxed),
                    Some(a.stream_id),
                ),
                None => (g.last_seekable, g.last_duration_ms, None),
            };
            (s, d, g.state == TransportState::PausedPlayback, sid)
        };
        if !seekable {
            return Err(SoapFault::transition_not_available(
                "stream is not seekable",
            ));
        }
        if duration_ms > 0 && target_ms > duration_ms {
            return Err(SoapFault::illegal_seek_target());
        }
        if let Some(sid) = cur_stream_id {
            let _ = self.sink.on_stream_clear(sid, None).await;
        }
        self.sink.on_seek(target_ms).await;
        self.start_stream_at(target_ms).await?;
        if was_paused {
            let _ = self.pause().await;
        }
        Ok(())
    }

    pub(crate) async fn stop(&self, reason: &str) {
        let (prev, need_disconnect) = {
            let mut g = self.inner.lock().await;
            g.play_gen = g.play_gen.wrapping_add(1);
            let prev = g.active.take();
            g.state = if g.current_uri.is_some() {
                TransportState::Stopped
            } else {
                TransportState::NoMediaPresent
            };
            g.last_position_ms = 0;
            let disc = std::mem::replace(&mut g.session_connected, false);
            (prev, disc)
        };
        cancel_and_join(prev).await;
        if need_disconnect {
            self.sink
                .on_session_disconnected(CastProtocolKind::Dlna, reason)
                .await;
        }
        self.publish_avtransport_change().await;
    }

    fn on_playback_finished(
        &self,
        gen: u64,
        _stream_id: u64,
        outcome: PlaybackOutcome,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (advance_meta, need_disconnect, disc_reason) = {
                let mut g = self.inner.lock().await;
                if g.play_gen != gen {
                    return;
                }
                if let Some(act) = g.active.take() {
                    g.last_position_ms = act.progress.position_ms.load(Ordering::Relaxed);
                    g.last_duration_ms = act.progress.duration_ms.load(Ordering::Relaxed);
                }
                match outcome {
                    PlaybackOutcome::EndOfStream => {
                        if let Some(next_uri) = g.next_uri.take() {
                            let next_meta = std::mem::take(&mut g.next_uri_metadata);
                            let mut parsed = parse_didl_lite(&next_meta).unwrap_or_default();
                            if let Some(ref art_uri) = parsed.album_art_uri {
                                if self.media_guard.validate(art_uri).is_err() {
                                    parsed.album_art_uri = None;
                                }
                            }
                            g.current_uri = Some(next_uri);
                            g.current_uri_metadata = next_meta;
                            g.last_duration_ms = parsed.duration_ms.unwrap_or(0);
                            g.last_seekable = parsed.duration_ms.is_some_and(|d| d > 0);
                            g.parsed_metadata = Some(parsed.clone());
                            g.last_position_ms = 0;
                            g.state = TransportState::Stopped;
                            g.status = "OK";
                            (Some(parsed), false, "")
                        } else {
                            g.state = TransportState::Stopped;
                            g.status = "OK";
                            g.last_position_ms = 0;
                            let disc = std::mem::replace(&mut g.session_connected, false);
                            (None, disc, "end_of_stream")
                        }
                    }
                    PlaybackOutcome::Cancelled => {
                        g.state = if g.current_uri.is_some() {
                            TransportState::Stopped
                        } else {
                            TransportState::NoMediaPresent
                        };
                        let disc = std::mem::replace(&mut g.session_connected, false);
                        (None, disc, "cancelled")
                    }
                    PlaybackOutcome::Failed(_) => {
                        g.state = TransportState::Stopped;
                        g.status = "ERROR_OCCURRED";
                        let disc = std::mem::replace(&mut g.session_connected, false);
                        (None, disc, "playback_error")
                    }
                }
            };

            if let Some(parsed) = advance_meta {
                self.sink
                    .on_metadata(CastMetadata {
                        title: parsed.title,
                        artist: parsed.artist,
                        album: parsed.album,
                        track_id: None,
                        duration_ms: parsed.duration_ms,
                        position_ms: Some(0),
                        playback_speed_milli: 0,
                    })
                    .await;
                let next_transport = self.clone();
                tokio::spawn(async move {
                    if next_transport.start_stream_at(0).await.is_err() {
                        next_transport.stop("next_track_failed").await;
                    }
                });
                return;
            }
            if need_disconnect {
                self.sink
                    .on_session_disconnected(CastProtocolKind::Dlna, disc_reason)
                    .await;
            }
            self.publish_avtransport_change().await;
        })
    }

    async fn publish_avtransport_change(&self) {
        let xml = {
            let g = self.inner.lock().await;
            let dur_ms = g.active.as_ref().map_or(g.last_duration_ms, |a| {
                a.progress.duration_ms.load(Ordering::Relaxed)
            });
            let dur_str = format_upnp_time(dur_ms);
            build_avtransport_last_change(&AvTransportLastChange {
                transport_state: g.state.as_upnp_str(),
                transport_status: g.status,
                current_uri: g.current_uri.as_deref().unwrap_or(""),
                current_uri_metadata: &g.current_uri_metadata,
                track_duration: &dur_str,
            })
        };
        self.gena.publish(GenaService::AvTransport, xml).await;
    }

    async fn publish_rendering_change(&self) {
        let (vol, muted) = {
            let g = self.inner.lock().await;
            (g.volume, g.muted)
        };
        let xml = build_renderingcontrol_last_change(vol, muted);
        self.gena.publish(GenaService::RenderingControl, xml).await;
    }
}

async fn cancel_and_join(prev: Option<ActivePlayback>) {
    if let Some(act) = prev {
        act.cancel.cancel();
        let _ = timeout(STOP_TASK_JOIN_TIMEOUT, act.task).await;
    }
}

fn map_open_error_to_soap_fault(err: CastError) -> SoapFault {
    match err {
        CastError::Protocol(msg) => SoapFault::illegal_mime_type(msg),
        CastError::InvalidUrl(msg) | CastError::Transport(msg) | CastError::Timeout(msg) => {
            SoapFault::resource_not_found(msg)
        }
        other => SoapFault::action_failed(other.to_string()),
    }
}

fn sanitize_peer_label(url: &Url) -> String {
    let raw = url.host_str().unwrap_or("dlna-controller");
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(64).collect();
    if clean.is_empty() {
        "dlna-controller".to_owned()
    } else {
        clean
    }
}
