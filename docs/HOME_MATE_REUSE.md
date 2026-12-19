# Consuming `open-cast-rx` from Slim / Constrained Downstream Hosts (Home Mate Reuse Guide)

`open-cast-rx` (`Apache-2.0 OR MIT`) is designed for one-way downstream consumption by both commercial hubs and resource-constrained embedded / mobile hosts (such as `armv7` Android 5.1 devices with a 32 MiB OTA budget or `aarch64-unknown-linux-musl` speakers with 256–512 MiB RAM).

## 1. Cargo Dependency Selection

Enable only the protocol features you need. On LAN, Sendspin v1 mandates 48 kHz / 44.1 kHz `pcm_s16le`, so neither `codec-flac` nor `codec-opus` is required:

```toml
[dependencies]
# Slim target (e.g., armv7 Android 5.1 or headless aarch64-musl speaker):
# Pure Rust, rustls (ring + webpki-roots), zero C audio/TLS dependencies.
open-cast-rx = { version = "0.1", default-features = false, features = ["sendspin"] }

# Optional: add mDNS discovery or Music Assistant control plane when needed:
# open-cast-rx = { version = "0.1", default-features = false, features = ["sendspin", "sendspin-mdns", "ma-control"] }
```

Cross-build examples:

```bash
# Minimal pure-Rust Sendspin receiver for armv7 Android 5.1 / aarch64-musl:
cargo build --release --no-default-features --features sendspin --target aarch64-unknown-linux-musl
cargo build --release --no-default-features --features sendspin --target armv7-linux-androideabi
```

## 2. Thin Adapter Pattern (~175 LOC)

The adapter below demonstrates:
- **Zero HTTP loopback & zero double decoding**: decoded `AudioStreamPacket`s flow directly into a bounded async audio channel.
- **Stereo-to-mono downmix** (`(L + R) / 2` in `i32` without overflow) for single-speaker devices.
- **`volume_cap`-clamped bidirectional volume**: hardware `volume_cap_percent` stays orthogonal to `muted`, and physical knob bursts use `CastStateFeedback::report_volume` (`watch`) so they never block or drop `HostLifecycleEvent::LocalStopped { reason: StopReason::Retreat, .. }`.
- **Optional idle session & time-sync hooks**: `CastSink::on_session_connected`, `on_session_disconnected`, and `on_time_sync` (reporting [`CastTimeSyncSample`]) default to no-ops, so slim adapters compile unchanged while hubs/consoles can observe connection status and Kalman clock-sync telemetry even before audio streams. Always shut down receivers via `CastCancelToken` (rather than `JoinHandle::abort()` or an outer timeout) so bounded graceful close returns through `on_session_disconnected`, and clear `connected = false` in caller teardown if you ever force-abort the task as defense-in-depth.

```rust
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use open_cast_rx::sendspin::{
    DefaultPairingHandler, InMemoryPairingStore, SendspinClient, SendspinConfig, StaticKeypair,
};
use open_cast_rx::{
    AudioStreamPacket, BoxFuture, CastCancelToken, CastClockAnchor, CastError, CastProtocolKind,
    CastSink, CastStateFeedback, HostLifecycleEvent, StdMonotonicClock, StopReason,
};

/// Mono PCM16 chunk handed straight to the host's hardware playback ring (zero HTTP loopback).
pub struct MonoAudioFrame {
    pub sample_rate_hz: u32,
    pub samples: Vec<i16>,
    pub anchor: Option<CastClockAnchor>,
}

/// Thin host adapter implementing `CastSink` (~100 LOC).
pub struct SlimMonoCastAdapter {
    audio_tx: mpsc::Sender<MonoAudioFrame>,
    feedback: CastStateFeedback,
    volume_cap_pct: u8,
    volume_pct: AtomicU8,
    muted: AtomicBool,
}

impl SlimMonoCastAdapter {
    pub fn new(
        audio_tx: mpsc::Sender<MonoAudioFrame>,
        feedback: CastStateFeedback,
        volume_cap_pct: u8,
        initial_vol: u8,
        initial_muted: bool,
    ) -> Self {
        let clamped = initial_vol.min(volume_cap_pct).min(100);
        Self {
            audio_tx,
            feedback,
            volume_cap_pct: volume_cap_pct.min(100),
            volume_pct: AtomicU8::new(clamped),
            muted: AtomicBool::new(initial_muted),
        }
    }

    /// Called by physical volume button / local UI: clamps to `volume_cap` and updates `watch`.
    pub fn on_local_volume_changed(&self, requested_pct: u8, muted: bool) {
        let clamped = requested_pct.min(self.volume_cap_pct);
        self.volume_pct.store(clamped, Ordering::Relaxed);
        self.muted.store(muted, Ordering::Relaxed);
        self.feedback.report_volume(clamped, muted);
    }

    /// Called on human immediate-stop ("retreat"): never blocked by volume knob bursts.
    pub fn on_local_retreat(&self, now_us: u64) {
        let _ = self
            .feedback
            .try_send_lifecycle(HostLifecycleEvent::LocalStopped {
                reason: StopReason::Retreat,
                at_local_us: now_us,
            });
    }
}

fn downmix_to_mono(samples: &[i16], channels: u8) -> Vec<i16> {
    match channels {
        0 => Vec::new(),
        1 => samples.to_vec(),
        2 => samples
            .chunks_exact(2)
            .map(|lr| ((i32::from(lr[0]) + i32::from(lr[1])) / 2) as i16)
            .collect(),
        ch => {
            let n = usize::from(ch);
            samples
                .chunks_exact(n)
                .map(|frame| {
                    let sum: i32 = frame.iter().map(|&s| i32::from(s)).sum();
                    (sum / n as i32) as i16
                })
                .collect()
        }
    }
}

impl CastSink for SlimMonoCastAdapter {
    fn on_stream_start<'a>(
        &'a self,
        _protocol: CastProtocolKind,
        _stream_id: u64,
        _sample_rate_hz: u32,
        _channels: u8,
        _initial_anchor: Option<CastClockAnchor>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn push_audio<'a>(&'a self, packet: AudioStreamPacket) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async move {
            let mono = downmix_to_mono(&packet.samples, packet.channels);
            // Bounded async send applies natural backpressure to the receiver loop.
            self.audio_tx
                .send(MonoAudioFrame {
                    sample_rate_hz: packet.sample_rate_hz,
                    samples: mono,
                    anchor: packet.clock_anchor,
                })
                .await
                .map_err(|_| CastError::Sink("audio consumer closed".to_owned()))
        })
    }

    fn on_stream_clear<'a>(
        &'a self,
        _stream_id: u64,
        _from_local_us: Option<u64>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_stream_end<'a>(&'a self, _stream_id: u64) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_remote_volume<'a>(
        &'a self,
        volume_percent: Option<u8>,
        muted: Option<bool>,
    ) -> BoxFuture<'a, Result<(u8, bool), CastError>> {
        Box::pin(async move {
            let vol = match volume_percent {
                Some(v) => {
                    let clamped = v.min(self.volume_cap_pct);
                    self.volume_pct.store(clamped, Ordering::Relaxed);
                    clamped
                }
                None => self.volume_pct.load(Ordering::Relaxed),
            };
            // Normative: volume changes NEVER alter mute state.
            let is_muted = match muted {
                Some(m) => {
                    self.muted.store(m, Ordering::Relaxed);
                    m
                }
                None => self.muted.load(Ordering::Relaxed),
            };
            Ok((vol, is_muted))
        })
    }
}

/// Wire everything together on startup (persist `StaticKeypair::private_bytes()` at `0o600`).
pub async fn spawn_sendspin_receiver(
    ma_sendspin_url: String,
    keypair: StaticKeypair,
    audio_tx: mpsc::Sender<MonoAudioFrame>,
    cancel: CastCancelToken,
) -> Result<(Arc<SlimMonoCastAdapter>, tokio::task::JoinHandle<Result<(), CastError>>), CastError> {
    let (feedback_tx, feedback_rx) = CastStateFeedback::channel(50, false, 0, 32);
    let adapter = Arc::new(SlimMonoCastAdapter::new(audio_tx, feedback_tx, 85, 50, false));

    let mut cfg = SendspinConfig::new("Bedroom Speaker", keypair);
    cfg.ram_budget_bytes = 192 * 1024; // ~1.0 s @ 48 kHz stereo PCM16
    cfg.enable_artwork = false; // Headless speaker: omit unused role

    let clock = Arc::new(StdMonotonicClock::new());
    let store = Arc::new(InMemoryPairingStore::new_random(5)?);
    let pairing = Arc::new(DefaultPairingHandler);

    let sink = Arc::clone(&adapter);
    let handle = tokio::spawn(async move {
        SendspinClient::run_client_initiated(
            &ma_sendspin_url,
            cfg,
            sink,
            feedback_rx,
            clock,
            store,
            pairing,
            cancel,
        )
        .await
    });

    Ok((adapter, handle))
}
```

## 3. Mounting `DlnaRenderer` with Zero Extra Adapter Types (`features = ["dlna"]`)

Both Vesta and Home Mate mount the Phase 2 clean-room DLNA DMR receiver (`open_cast_rx::dlna::{DlnaRenderer, DlnaRendererConfig}`) onto the **exact same** `CastSink` + `CastStateFeedback` pair used by Sendspin — zero extra adapter traits or glue types are required:

- Enable `features = ["dlna"]` (or `features = ["sendspin", "dlna"]`) in `Cargo.toml`. Default features remain `default = []`.
- Decoded `MP3` / `FLAC` / `WAV` / `PCM` / `OGG` / `Vorbis` / `M4A` / `AAC` / `audio/L16` audio flows directly into `CastSink::push_audio` as 40 ms `pcm_s16le` packets (`CastProtocolKind::Dlna`), with `on_session_connected` / `on_session_disconnected` fired cleanly on playback start, stop, natural EOF, host `Retreat` preemption, or `CastCancelToken` shutdown.
- Physical volume/mute updates via `CastStateFeedback::report_volume` and `HostLifecycleEvent::LocalStopped { reason: StopReason::Retreat, .. }` propagate directly to `RenderingControl` / `AVTransport` and emit coalesced GENA `LastChange` notifications without fighting local human controls.
- `DlnaRendererConfig::new(...)` enforces strict SSRF defaults (`PublicOrLan`, `http`/`https` only, blocking cloud IMDS, link-local, loopback, self-listen-port, non-audio MIME/HTML/JSON/HLS, and `> 3` redirect hops with a monotonic `PublicOnly` latch).

```rust
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use tokio::sync::mpsc;

use open_cast_rx::dlna::{DlnaRenderer, DlnaRendererConfig};
use open_cast_rx::{CastCancelToken, CastError, CastStateFeedback};

/// Mount `DlnaRenderer` on the exact same `SlimMonoCastAdapter` + `CastStateFeedback` pair.
pub async fn spawn_dlna_receiver(
    audio_tx: mpsc::Sender<MonoAudioFrame>,
    cancel: CastCancelToken,
) -> Result<(Arc<SlimMonoCastAdapter>, open_cast_rx::dlna::DlnaRendererHandle), CastError> {
    let (feedback_tx, feedback_rx) = CastStateFeedback::channel(50, false, 0, 32);
    let adapter = Arc::new(SlimMonoCastAdapter::new(audio_tx, feedback_tx, 85, 50, false));

    let mut cfg = DlnaRendererConfig::new("Bedroom Speaker");
    // Persist `cfg.udn` across reboots so DLNA controllers recognize the same renderer.
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 49152));
    // Optional: set explicit LAN advertise IP (RFC 5737 example below); omit to auto-detect.
    cfg.advertise_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)));

    let handle = DlnaRenderer::start(cfg, Arc::clone(&adapter), feedback_rx, cancel).await?;
    Ok((adapter, handle))
}
```
