//! Normative Sendspin v1 role state machines, wire schemas, packetizer, and optional decoders.
//!
//! Covers:
//! - `player@v1`: format negotiation, 40 ms PCM packetizer (`LCM(20, 10, 8) = 40 ms`), buffer
//!   accounting, PCM16/PCM24 + optional `codec-flac` / `codec-opus` decoding.
//! - `metadata@v1`: scheduled metadata tracker and track-position extrapolation.
//! - `artwork@v1`: strict single-in-flight artwork transfer reassembler across channels `0..=3`.
//! - `controller@v1`: group state tracking and `CastControlCmd` -> `client/command` encoding.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub use crate::sendspin::audio::{
    ActiveAudioDecoder, DecodedPcmChunk, PcmPacketizer, ValidatedFlacHeader,
};
use crate::sendspin::framing::{ArtworkFrame, PLAYER_AUDIO_HEADER_LEN};
use crate::sendspin::kalman::TimeFilter;
use crate::{CastArtwork, CastControlCmd, CastError, CastMetadata};

/// Normative audio packet cadence: `LCM(Opus 20 ms, TCP 0x1D 10 ms, Legacy 16 kHz 8 ms) = 40 ms`.
pub const PACKET_DURATION_MS: u32 = 40;

/// Exact duration of a default packet in microseconds (`40_000 µs`).
pub const PACKET_DURATION_US: u64 = (PACKET_DURATION_MS as u64) * 1_000;

/// Normative maximum `output_delay_ms` / `min_buffer_ms` (`roles/player/v1.md`).
pub const MAX_PLAYER_DELAY_MS: u32 = 5_000;

/// Default maximum artwork image size accepted by [`ArtworkReassembler`] (4 MiB).
pub const DEFAULT_MAX_ARTWORK_BYTES: usize = 4 * 1024 * 1024;

/// Normative audio codec identifiers (`roles/player/v1.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SendspinCodec {
    /// Uncompressed little-endian signed integer PCM.
    Pcm,
    /// Free Lossless Audio Codec (requires 42-byte `codec_header`).
    Flac,
    /// RFC 6716 Opus (single packet per chunk).
    Opus,
}

/// Normative audio format entry in `player@v1_support.supported_formats` & `stream/start`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AudioFormatSpec {
    /// Codec identifier.
    pub codec: SendspinCodec,
    /// Channel count (`1..=8`, `1..=2` for Opus).
    pub channels: u8,
    /// Sample rate in Hz (`44100`, `48000`, etc.).
    pub sample_rate: u32,
    /// Bit depth (`16` or `24` for PCM/FLAC; ignored for Opus).
    pub bit_depth: u8,
}

impl AudioFormatSpec {
    /// Spec equality rule (`roles/player/v1.md`): bit depth is compared for PCM/FLAC, ignored for Opus.
    #[must_use]
    pub fn matches_spec(&self, other: &Self) -> bool {
        self.codec == other.codec
            && self.channels == other.channels
            && self.sample_rate == other.sample_rate
            && (self.codec == SendspinCodec::Opus || self.bit_depth == other.bit_depth)
    }

    /// Bytes per uncompressed frame for PCM (or nominal PCM equivalent for buffer sizing).
    #[must_use]
    pub fn pcm_bytes_per_frame(&self) -> usize {
        usize::from(self.channels) * usize::from(self.bit_depth / 8).max(2)
    }
}

/// Default prioritized `supported_formats` list with 48 kHz / 44.1 kHz stereo `pcm_s16le` on top.
#[must_use]
pub fn default_supported_formats() -> Vec<AudioFormatSpec> {
    #[allow(unused_mut)]
    let mut formats = vec![
        AudioFormatSpec {
            codec: SendspinCodec::Pcm,
            channels: 2,
            sample_rate: 48_000,
            bit_depth: 16,
        },
        AudioFormatSpec {
            codec: SendspinCodec::Pcm,
            channels: 2,
            sample_rate: 44_100,
            bit_depth: 16,
        },
        AudioFormatSpec {
            codec: SendspinCodec::Pcm,
            channels: 1,
            sample_rate: 48_000,
            bit_depth: 16,
        },
        AudioFormatSpec {
            codec: SendspinCodec::Pcm,
            channels: 1,
            sample_rate: 44_100,
            bit_depth: 16,
        },
    ];

    #[cfg(feature = "codec-flac")]
    {
        formats.push(AudioFormatSpec {
            codec: SendspinCodec::Flac,
            channels: 2,
            sample_rate: 48_000,
            bit_depth: 16,
        });
        formats.push(AudioFormatSpec {
            codec: SendspinCodec::Flac,
            channels: 2,
            sample_rate: 44_100,
            bit_depth: 16,
        });
    }

    #[cfg(feature = "codec-opus")]
    {
        formats.push(AudioFormatSpec {
            codec: SendspinCodec::Opus,
            channels: 2,
            sample_rate: 48_000,
            bit_depth: 16,
        });
    }

    formats
}

/// Derive a RAM-budgeted `buffer_capacity` (bytes) and bounded ingress packet channel depth
/// from first-principles formulas (zero magic constants).
#[must_use]
pub fn derive_buffer_budget(
    ram_budget_bytes: usize,
    sample_rate_hz: u32,
    channels: u8,
) -> (usize, usize) {
    let frames_per_pkt = (sample_rate_hz as usize * PACKET_DURATION_MS as usize) / 1_000;
    let bytes_per_pkt = (frames_per_pkt * usize::from(channels.max(1)) * 2).max(1);
    let effective_bytes = ram_budget_bytes.max(bytes_per_pkt * 4);
    let channel_depth = effective_bytes.div_ceil(bytes_per_pkt).max(4);
    (effective_bytes, channel_depth)
}

/// `player@v1_support` object inside `client/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerSupport {
    /// Supported formats in descending priority order.
    pub supported_formats: Vec<AudioFormatSpec>,
    /// Maximum outstanding encoded audio bytes (`roles/player/v1.md` §Player buffer accounting).
    pub buffer_capacity: usize,
}

/// `player` object inside `client/state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerStatePayload {
    /// Perceived volume (`0..=100`), required when `"volume"` is in `supported_commands`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<u8>,
    /// Orthogonal mute state, required when `"mute"` is in `supported_commands`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub muted: Option<bool>,
    /// Downstream speaker delay beyond audio port (`0..=5000` ms).
    pub output_delay_ms: u32,
    /// Minimum startup lead time hint in milliseconds.
    pub required_lead_time_ms: u32,
    /// Requested minimum ongoing buffer duration in milliseconds (`0..=5000`).
    pub min_buffer_ms: u32,
    /// Player commands accepted by this client (`"volume"`, `"mute"`, `"set_output_delay"`, ...).
    pub supported_commands: Vec<String>,
    /// Optional preferred format override (must match an entry in `supported_formats`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<AudioFormatSpec>,
}

/// `player` object inside `stream/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamStartPlayer {
    /// Selected codec.
    pub codec: SendspinCodec,
    /// Selected sample rate in Hz.
    pub sample_rate: u32,
    /// Selected channel count.
    pub channels: u8,
    /// Selected bit depth (ignored for Opus).
    pub bit_depth: u8,
    /// Standard Base64 codec header (required 42-byte `fLaC`+STREAMINFO for FLAC).
    #[serde(default)]
    pub codec_header: Option<String>,
}

impl StreamStartPlayer {
    /// Convert into an [`AudioFormatSpec`] for matching against `supported_formats`.
    #[must_use]
    pub fn as_format_spec(&self) -> AudioFormatSpec {
        AudioFormatSpec {
            codec: self.codec,
            channels: self.channels,
            sample_rate: self.sample_rate,
            bit_depth: self.bit_depth,
        }
    }
}

/// `player` object inside `server/command`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServerPlayerCommand {
    /// Command name (`"volume"`, `"mute"`, `"set_output_delay"`, `"set_multichannel_group"`).
    pub command: String,
    /// Volume percentage (`0..=100`) for `"volume"`.
    pub volume: Option<u8>,
    /// Mute flag for `"mute"`.
    pub mute: Option<bool>,
    /// Output delay (`0..=5000` ms) for `"set_output_delay"`.
    pub output_delay_ms: Option<u32>,
}

/// Normative `player@v1` buffer accounting tracker (`roles/player/v1.md` §Player buffer accounting).
#[derive(Debug, Default)]
pub struct PlayerBufferAccounting {
    capacity_bytes: usize,
    output_delay_ms: u32,
    entries: VecDeque<TrackedAudioChunk>,
    outstanding_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct TrackedAudioChunk {
    wire_bytes: usize,
    timestamp_server_us: i64,
    duration_us: u64,
}

impl PlayerBufferAccounting {
    /// Create a new buffer accounting tracker with `capacity_bytes` cap.
    #[must_use]
    pub fn new(capacity_bytes: usize, output_delay_ms: u32) -> Self {
        Self {
            capacity_bytes,
            output_delay_ms,
            entries: VecDeque::new(),
            outstanding_bytes: 0,
        }
    }

    /// Configured `buffer_capacity` in bytes.
    #[must_use]
    pub fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Current outstanding wire bytes (`13 B header + encoded payload`).
    #[must_use]
    pub fn outstanding_bytes(&self) -> usize {
        self.outstanding_bytes
    }

    /// Record an incoming audio chunk.
    pub fn record_chunk(&mut self, encoded_len: usize, timestamp_server_us: i64, duration_us: u64) {
        let wire_bytes = PLAYER_AUDIO_HEADER_LEN + encoded_len;
        self.entries.push_back(TrackedAudioChunk {
            wire_bytes,
            timestamp_server_us,
            duration_us,
        });
        self.outstanding_bytes = self.outstanding_bytes.saturating_add(wire_bytes);
    }

    /// Prune chunks whose completion time (`timestamp + duration - output_delay_us`) has passed
    /// on the server's clock.
    pub fn prune_completed(&mut self, now_server_us: i64) {
        let delay_us = i64::from(self.output_delay_ms) * 1_000;
        while let Some(front) = self.entries.front() {
            let completion = front
                .timestamp_server_us
                .saturating_add(front.duration_us as i64)
                .saturating_sub(delay_us);
            if completion <= now_server_us {
                if let Some(popped) = self.entries.pop_front() {
                    self.outstanding_bytes =
                        self.outstanding_bytes.saturating_sub(popped.wire_bytes);
                }
            } else {
                break;
            }
        }
    }

    /// Update `output_delay_ms` cleanly.
    pub fn set_output_delay_ms(&mut self, delay_ms: u32) {
        self.output_delay_ms = delay_ms.min(MAX_PLAYER_DELAY_MS);
    }

    /// Clear all tracked chunks (or only chunks with `timestamp >= from_server_us`).
    pub fn clear(&mut self, from_server_us: Option<i64>) {
        match from_server_us {
            None => {
                self.entries.clear();
                self.outstanding_bytes = 0;
            }
            Some(cutoff) => {
                self.entries.retain(|e| e.timestamp_server_us < cutoff);
                self.outstanding_bytes = self.entries.iter().map(|e| e.wire_bytes).sum();
            }
        }
    }
}

/// Normative `metadata` progress object (`roles/metadata/v1.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataProgress {
    /// Position in milliseconds at `timestamp`.
    pub track_progress: u64,
    /// Total length in milliseconds (`0` = live / unknown).
    pub track_duration: u64,
    /// Speed multiplier * 1000 (`1000` = 1.0x, `0` = paused).
    pub playback_speed: i32,
}

/// Normative `server/state` `metadata` object (`roles/metadata/v1.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendspinMetadata {
    /// Effective server timestamp in microseconds.
    pub timestamp: i64,
    /// Track title.
    pub title: Option<String>,
    /// Primary artist(s).
    pub artist: Option<String>,
    /// Album artist(s).
    pub album_artist: Option<String>,
    /// Album name.
    pub album: Option<String>,
    /// Release year.
    pub year: Option<i32>,
    /// Track number (>= 1).
    pub track: Option<u32>,
    /// Optional progress object.
    pub progress: Option<MetadataProgress>,
}

impl SendspinMetadata {
    /// Convert into protocol-agnostic [`CastMetadata`].
    #[must_use]
    pub fn to_cast_metadata(&self) -> CastMetadata {
        CastMetadata {
            title: self.title.clone(),
            artist: self.artist.clone(),
            album: self.album.clone(),
            track_id: None,
            duration_ms: self.progress.as_ref().and_then(|p| {
                if p.track_duration == 0 {
                    None
                } else {
                    Some(p.track_duration)
                }
            }),
            position_ms: self.progress.as_ref().map(|p| p.track_progress),
            playback_speed_milli: self.progress.as_ref().map_or(0, |p| p.playback_speed),
        }
    }
}

/// Tracks current and at-most-one pending scheduled metadata update (`roles/metadata/v1.md`).
#[derive(Debug, Default)]
pub struct ScheduledMetadataTracker {
    current: Option<SendspinMetadata>,
    pending: Option<(i64, SendspinMetadata)>, // (effective_local_us, metadata)
}

impl ScheduledMetadataTracker {
    /// Ingest a `server/state` `metadata` object. Returns `Some(CastMetadata)` if it takes effect
    /// immediately (past or present timestamp); otherwise stores it as the sole pending update.
    pub fn ingest(
        &mut self,
        meta: SendspinMetadata,
        filter: &TimeFilter,
        now_local_us: u64,
    ) -> Option<CastMetadata> {
        let effective_local_us = if filter.is_ready() {
            filter.compute_client_time(meta.timestamp)
        } else {
            now_local_us as i64
        };
        if effective_local_us <= now_local_us as i64 {
            let cast = meta.to_cast_metadata();
            self.current = Some(meta);
            self.pending = None;
            Some(cast)
        } else {
            self.pending = Some((effective_local_us, meta));
            None
        }
    }

    /// Promote the pending scheduled metadata if `now_local_us` has reached its effective timestamp.
    pub fn poll_due(&mut self, now_local_us: u64) -> Option<CastMetadata> {
        let due = self
            .pending
            .as_ref()
            .is_some_and(|(ts, _)| *ts <= now_local_us as i64);
        if due {
            if let Some((_, meta)) = self.pending.take() {
                let cast = meta.to_cast_metadata();
                self.current = Some(meta);
                return Some(cast);
            }
        }
        None
    }

    /// Extrapolate current track position in milliseconds per `roles/metadata/v1.md`.
    #[must_use]
    pub fn current_position_ms(&self, filter: &TimeFilter, now_local_us: u64) -> Option<u64> {
        let meta = self.current.as_ref()?;
        let progress = meta.progress.as_ref()?;
        let current_server_us = if filter.is_ready() {
            filter.compute_server_time(now_local_us as i64)
        } else {
            meta.timestamp
        };
        let elapsed_us = current_server_us.saturating_sub(meta.timestamp) as f64;
        let calculated = (progress.track_progress as f64)
            + elapsed_us * (f64::from(progress.playback_speed)) / 1_000_000.0;
        let clamped = if progress.track_duration != 0 {
            calculated.clamp(0.0, progress.track_duration as f64)
        } else {
            calculated.max(0.0)
        };
        Some(clamped.round() as u64)
    }

    /// Clear state when `metadata` role is removed.
    pub fn clear(&mut self) {
        self.current = None;
        self.pending = None;
    }
}

/// Artwork source type (`roles/artwork/v1.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtworkSource {
    /// Album cover art.
    Album,
    /// Artist image.
    Artist,
    /// Disabled channel.
    None,
}

/// Artwork image encoding format (`roles/artwork/v1.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtworkFormat {
    /// JPEG image (`"image/jpeg"`).
    Jpeg,
    /// PNG image (`"image/png"`).
    Png,
}

impl ArtworkFormat {
    /// Corresponding MIME string for [`CastArtwork`].
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
        }
    }
}

/// Normative per-channel configuration in `client/state` and `stream/start` `artwork.channels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtworkChannelConfig {
    /// Artwork source (`album`, `artist`, or `none`).
    pub source: ArtworkSource,
    /// Image format (required when `source != none`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<ArtworkFormat>,
    /// Requested or announced width in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u16>,
    /// Requested or announced height in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u16>,
}

impl ArtworkChannelConfig {
    /// Standard album JPEG channel (`512x512`, mandatory baseline in `roles/artwork/v1.md`).
    #[must_use]
    pub const fn default_album_jpeg() -> Self {
        Self {
            source: ArtworkSource::Album,
            format: Some(ArtworkFormat::Jpeg),
            width: Some(512),
            height: Some(512),
        }
    }
}

/// Strict `artwork@v1` single-in-flight reassembler across channels `0..=3` (`roles/artwork/v1.md`).
#[derive(Debug)]
pub struct ArtworkReassembler {
    max_image_bytes: usize,
    channels: Vec<ArtworkChannelConfig>,
    in_flight: Option<InFlightArtwork>,
}

#[derive(Debug)]
struct InFlightArtwork {
    channel: u8,
    total_size: usize,
    discard_oversized: bool,
    received: usize,
    bytes: Vec<u8>,
}

impl ArtworkReassembler {
    /// Create a reassembler capping stored images at `max_image_bytes`.
    #[must_use]
    pub fn new(max_image_bytes: usize) -> Self {
        Self {
            max_image_bytes,
            channels: Vec::new(),
            in_flight: None,
        }
    }

    /// Update channel configurations from `stream/start` `artwork.channels`.
    pub fn configure(&mut self, channels: Vec<ArtworkChannelConfig>) -> Result<(), CastError> {
        if channels.len() > 4 {
            return Err(CastError::Protocol(format!(
                "artwork stream/start has {} channels (max 4)",
                channels.len()
            )));
        }
        self.channels = channels;
        Ok(())
    }

    /// Reset all state on `stream/end` for `artwork`.
    pub fn reset(&mut self) {
        self.in_flight = None;
        self.channels.clear();
    }

    /// Process one decoded [`ArtworkFrame`]. Returns `Ok(Some(CastArtwork))` when an image transfer
    /// completes or an empty clear (`total_size == 0`) arrives.
    pub fn push_frame(&mut self, frame: ArtworkFrame) -> Result<Option<CastArtwork>, CastError> {
        match frame {
            ArtworkFrame::Announce {
                channel,
                timestamp_us: _,
                total_size,
            } => {
                if self.in_flight.is_some() {
                    return Err(CastError::Protocol(
                        "artwork announce received while another transfer is in flight".to_owned(),
                    ));
                }
                let total = total_size as usize;
                if total == 0 {
                    return Ok(Some(self.build_cast_artwork(channel, Vec::new())));
                }
                let discard_oversized = total > self.max_image_bytes;
                let bytes = if discard_oversized {
                    Vec::new()
                } else {
                    Vec::with_capacity(total)
                };
                self.in_flight = Some(InFlightArtwork {
                    channel,
                    total_size: total,
                    discard_oversized,
                    received: 0,
                    bytes,
                });
                Ok(None)
            }
            ArtworkFrame::Part { channel, data } => {
                let state = self.in_flight.as_mut().ok_or_else(|| {
                    CastError::Protocol(
                        "artwork part received with no transfer in flight".to_owned(),
                    )
                })?;
                if state.channel != channel {
                    return Err(CastError::Protocol(format!(
                        "artwork part channel {} != in-flight channel {}",
                        channel, state.channel
                    )));
                }
                let next_received = state.received.checked_add(data.len()).ok_or_else(|| {
                    CastError::Protocol("artwork byte counter overflow".to_owned())
                })?;
                let total_size = state.total_size;
                if next_received > total_size {
                    self.in_flight = None;
                    return Err(CastError::Protocol(format!(
                        "artwork part extends past total_size ({next_received} > {total_size})"
                    )));
                }
                state.received = next_received;
                if !state.discard_oversized {
                    state.bytes.extend_from_slice(&data);
                }
                if state.received == state.total_size {
                    let done = self.in_flight.take().ok_or_else(|| {
                        CastError::Protocol("artwork in-flight state missing".to_owned())
                    })?;
                    if done.discard_oversized {
                        return Ok(None);
                    }
                    return Ok(Some(self.build_cast_artwork(done.channel, done.bytes)));
                }
                Ok(None)
            }
            ArtworkFrame::Cancel { channel } => {
                if let Some(in_flight) = &self.in_flight {
                    if in_flight.channel == channel {
                        self.in_flight = None;
                    }
                }
                Ok(None)
            }
        }
    }

    fn build_cast_artwork(&self, channel: u8, bytes: Vec<u8>) -> CastArtwork {
        let cfg = self.channels.get(usize::from(channel));
        let mime = cfg
            .and_then(|c| c.format)
            .map_or("image/jpeg", ArtworkFormat::mime);
        let width = cfg.and_then(|c| c.width).unwrap_or(0);
        let height = cfg.and_then(|c| c.height).unwrap_or(0);
        CastArtwork {
            channel,
            mime,
            width,
            height,
            bytes,
        }
    }
}

/// Normative `server/state` `controller` object (`roles/controller/v1.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerState {
    /// Commands currently supported by the server for this group.
    #[serde(default)]
    pub supported_commands: Vec<String>,
    /// Group volume (`0..=100`).
    #[serde(default)]
    pub volume: u8,
    /// Group mute state.
    #[serde(default)]
    pub muted: bool,
    /// Repeat mode (`"off"`, `"one"`, `"all"`).
    #[serde(default)]
    pub repeat: String,
    /// Shuffle enabled flag.
    #[serde(default)]
    pub shuffle: bool,
    /// Maximum seekable position in milliseconds (required when `"seek"` is supported).
    #[serde(default)]
    pub seek_max_ms: Option<u64>,
}

impl ControllerState {
    /// Check whether the server currently accepts a command name.
    #[must_use]
    pub fn supports(&self, cmd: &str) -> bool {
        self.supported_commands.iter().any(|c| c == cmd)
    }

    /// Encode a [`CastControlCmd`] into the normative `client/command` `payload` JSON if supported
    /// by the server's latest `controller` state.
    #[must_use]
    pub fn encode_control_cmd(&self, cmd: CastControlCmd) -> Option<Value> {
        match cmd {
            CastControlCmd::Play if self.supports("play") => {
                Some(json!({ "controller": { "command": "play" } }))
            }
            CastControlCmd::Pause if self.supports("pause") => {
                Some(json!({ "controller": { "command": "pause" } }))
            }
            CastControlCmd::Stop if self.supports("stop") => {
                Some(json!({ "controller": { "command": "stop" } }))
            }
            CastControlCmd::Next if self.supports("next") => {
                Some(json!({ "controller": { "command": "next" } }))
            }
            CastControlCmd::Previous if self.supports("previous") => {
                Some(json!({ "controller": { "command": "previous" } }))
            }
            CastControlCmd::SeekMs(pos) if self.supports("seek") => {
                let clamped = self.seek_max_ms.map_or(pos, |max_ms| pos.min(max_ms));
                Some(json!({
                    "controller": {
                        "command": "seek",
                        "position_ms": clamped,
                    }
                }))
            }
            _ => None,
        }
    }
}
