//! Protocol-agnostic audio sink, clock anchor, metadata, and artwork contracts.

use std::future::Future;
use std::pin::Pin;

use crate::CastError;

/// Heap-allocated `Send` future alias used by object-safe async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Cast receiver protocol family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CastProtocolKind {
    /// Sendspin v1 synchronized audio protocol.
    Sendspin,
    /// DLNA Digital Media Renderer (Phase 2).
    Dlna,
    /// AirPlay 1 / RAOP receiver (Phase 3).
    AirPlay1,
}

/// Time-synchronized playback anchor translated into the consumer's [`crate::MonotonicClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CastClockAnchor {
    /// Target local playback timestamp in consumer monotonic microseconds.
    pub local_play_at_us: u64,
    /// Source-native server timestamp in microseconds (e.g., `T_ma_play_at`).
    pub source_timestamp_us: i64,
    /// Local monotonic timestamp when the packet was received from transport (e.g., `T_hub_rx`).
    pub rx_local_us: u64,
    /// Estimated offset standard deviation `sigma_o = sqrt(P_oo)` in microseconds.
    pub uncertainty_us: u32,
    /// Whether the downstream pipeline should hard-resync (stream start, seek/clear, or large step).
    pub hard_resync: bool,
}

/// Time-synchronization status sample reported by a cast session's clock filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CastTimeSyncSample {
    /// Estimated clock offset (`server_clock - client_clock`) in microseconds.
    pub offset_us: i64,
    /// Estimated offset standard deviation (`sigma_o = sqrt(P_oo)`), rounded up to integer
    /// microseconds (consistent with [`CastClockAnchor::uncertainty_us`]).
    pub uncertainty_us: u64,
    /// Measured network round-trip time of the selected sync exchange in microseconds.
    pub rtt_us: u64,
    /// `true` once the session clock filter has accepted at least one valid sync sample.
    pub synced: bool,
}

/// Decoded interleaved `pcm_s16le` audio packet pushed into a [`CastSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioStreamPacket {
    /// Monotonic identifier of the active stream.
    pub stream_id: u64,
    /// Actual decoded sample rate in Hz (explicitly carried for HE-AAC/SBR safety).
    pub sample_rate_hz: u32,
    /// Channel count (`1` = mono, `2` = stereo; interleaved `i16` samples).
    pub channels: u8,
    /// Interleaved signed 16-bit PCM samples (`samples.len() % channels == 0`).
    pub samples: Vec<i16>,
    /// Optional clock synchronization anchor for the first frame in `samples`.
    pub clock_anchor: Option<CastClockAnchor>,
    /// Set to `true` on the final packet of a stream.
    pub end_of_stream: bool,
}

impl AudioStreamPacket {
    /// Number of multi-channel audio frames in this packet.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        if self.channels == 0 {
            0
        } else {
            self.samples.len() / usize::from(self.channels)
        }
    }

    /// Exact integer duration of this packet in microseconds (truncated).
    #[must_use]
    pub fn duration_us(&self) -> u64 {
        if self.sample_rate_hz == 0 {
            return 0;
        }
        (self.frame_count() as u64)
            .saturating_mul(1_000_000)
            .checked_div(u64::from(self.sample_rate_hz))
            .unwrap_or(0)
    }
}

/// Track and playback progress metadata delivered by a cast source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CastMetadata {
    /// Track title.
    pub title: Option<String>,
    /// Primary artist(s).
    pub artist: Option<String>,
    /// Album title.
    pub album: Option<String>,
    /// Protocol-specific track identifier, if available.
    pub track_id: Option<String>,
    /// Total track duration in milliseconds (`None` or `0` for live/unknown).
    pub duration_ms: Option<u64>,
    /// Track position in milliseconds at the metadata effective timestamp.
    pub position_ms: Option<u64>,
    /// Playback speed multiplier scaled by 1000 (`1000` = 1.0x, `0` = paused).
    pub playback_speed_milli: i32,
}

/// Encoded artwork image pushed by a cast source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastArtwork {
    /// Artwork channel index (Sendspin channels `0..=3`).
    pub channel: u8,
    /// MIME type (`"image/jpeg"` or `"image/png"`).
    pub mime: &'static str,
    /// Image width in pixels.
    pub width: u16,
    /// Image height in pixels.
    pub height: u16,
    /// Encoded image bytes (empty clears the channel display).
    pub bytes: Vec<u8>,
}

/// Async push audio and lifecycle sink with bounded backpressure.
///
/// Non-audio hooks default to no-ops for slim or headless consumers.
pub trait CastSink: Send + Sync + 'static {
    /// Called when a stream starts or changes decoded format.
    fn on_stream_start<'a>(
        &'a self,
        protocol: CastProtocolKind,
        stream_id: u64,
        sample_rate_hz: u32,
        channels: u8,
        initial_anchor: Option<CastClockAnchor>,
    ) -> BoxFuture<'a, Result<(), CastError>>;

    /// Push a decoded PCM packet. Implementations SHOULD apply bounded async backpressure.
    fn push_audio<'a>(&'a self, packet: AudioStreamPacket) -> BoxFuture<'a, Result<(), CastError>>;

    /// Clear buffered audio (`from_local_us = None` clears all; `Some(t)` clears at/after `t`).
    fn on_stream_clear<'a>(
        &'a self,
        stream_id: u64,
        from_local_us: Option<u64>,
    ) -> BoxFuture<'a, Result<(), CastError>>;

    /// Called when the upstream stream ends.
    fn on_stream_end<'a>(&'a self, stream_id: u64) -> BoxFuture<'a, Result<(), CastError>>;

    /// Apply a remote volume (`0..=100`) and/or mute change (orthogonal) and return the actual
    /// consumer-applied `(volume_percent, muted)` after any hardware `volume_cap` clamping.
    fn on_remote_volume<'a>(
        &'a self,
        volume_percent: Option<u8>,
        muted: Option<bool>,
    ) -> BoxFuture<'a, Result<(u8, bool), CastError>>;

    /// Optional hook receiving updated clock synchronization anchors.
    fn on_clock_anchor<'a>(
        &'a self,
        _stream_id: u64,
        _anchor: CastClockAnchor,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook receiving updated track metadata.
    fn on_metadata<'a>(&'a self, _meta: CastMetadata) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook receiving artwork updates or clears.
    fn on_artwork<'a>(&'a self, _art: CastArtwork) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook receiving explicit seek notifications.
    fn on_seek<'a>(&'a self, _position_ms: u64) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook called once a cast protocol session handshake completes (for example after
    /// encrypted `server/hello`), including while idle before any audio stream starts.
    fn on_session_connected<'a>(
        &'a self,
        _protocol: CastProtocolKind,
        _peer_name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook called when a previously connected cast session terminates (clean goodbye,
    /// cancellation, socket EOF, or error).
    ///
    /// Guaranteed to fire at most once per session on all returning session exit paths (including
    /// bounded graceful shutdown on cancellation) and only when [`Self::on_session_connected`]
    /// fired for that session. Callers SHOULD shut down receivers via [`crate::CastCancelToken`]
    /// rather than `JoinHandle::abort()` or an outer timeout; if a caller ever force-aborts the
    /// session task, it MUST clear its own connected state in teardown as defense-in-depth.
    fn on_session_disconnected<'a>(
        &'a self,
        _protocol: CastProtocolKind,
        _reason: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional hook receiving session clock-synchronization updates from the time filter,
    /// including while idle with no active audio stream.
    ///
    /// Implementations SHOULD keep this hook lightweight and non-blocking so it never stalls the
    /// transport event loop.
    fn on_time_sync<'a>(&'a self, _sample: CastTimeSyncSample) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}
