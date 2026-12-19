# open-cast-rx

Clean-room, dual-licensed (`Apache-2.0 OR MIT`) pure-Rust audio cast receiver library.

`open-cast-rx` provides protocol-agnostic sink, feedback, clock, cancellation, and URL-guard contracts alongside modular protocol implementations:

- **Phase 1 (`sendspin`, `sendspin-mdns`)**: Sendspin-compatible receiver implementing the Sendspin v1 protocol (`Noise_KKpsk2_25519_ChaChaPoly_SHA256`, AEAD message framing & fragmentation, 2D Kalman clock synchronization, `player@v1`, `metadata@v1`, `artwork@v1`, `controller@v1`, client-initiated and server-initiated WebSocket modes, and pure-Rust mDNS discovery/advertisement).
- **Phase 1 (`ma-control`)**: Lightweight Music Assistant (`2.11.1+`) WebSocket & HTTP JSON-RPC control plane client with Bearer token redaction and push event subscription.
- **Phase 2 (`dlna`)**: Clean-room UPnP / DLNA Digital Media Renderer (DMR) receiver (`SSDP` multicast `M-SEARCH` & `NOTIFY alive`/`byebye`, `SOAP` `AVTransport:1`/`RenderingControl:1`/`ConnectionManager:1`, coalesced `GENA` `LastChange` eventing, SSRF-hardened HTTP audio streaming with `<= 3` redirect hops and monotonic `PublicOnly` latch, and pure-Rust `symphonia` decoding for `MP3`/`FLAC`/`WAV`/`PCM`/`OGG`/`Vorbis`/`M4A`/`AAC` + `audio/L16`).
- **Optional decoders (`codec-flac`, `codec-opus`)**: Pure-Rust FLAC (`symphonia`, unmodified MPL-2.0) and Opus (`opus-decoder`) decoding; LAN `pcm_s16le` 48 kHz / 44.1 kHz playback requires neither.
- **Planned**: Phase 3 (`airplay1` RAOP receiver).

## Design Guarantees

- **Minimal default footprint (`default = []`)**: Core traits, clock/cancel primitives, feedback channels, and `UrlGuard` compile with zero network, TLS, audio device, or C dependencies.
- **Pure Rust TLS & Crypto**: Uses `rustls` (`ring` + `webpki-roots`) and `snow` (`ChaChaPoly`/`Curve25519`/`SHA-256`). Zero `openssl-sys`, zero `native-tls`, zero `cpal`/ALSA/FFmpeg C libraries, zero `io-uring`.
- **Orthogonal Feedback Channels**: Separates latest-wins `watch` state (`(volume_percent, muted)` and `output_delay_ms`) from bounded ordered lifecycle events (`mpsc<HostLifecycleEvent>`) so hardware knob bursts never stall or drop high-priority stop/retreat signals.

## Feature Flags

| Feature | Purpose |
| :--- | :--- |
| *(default)* | Core traits (`CastSink`, `CastStateFeedback`, `CastControl`, `MonotonicClock`, `CastCancelToken`, `UrlGuard`) |
| `sendspin` | Sendspin v1 protocol receiver (Noise `KKpsk2`, framing, 2D Kalman filter, roles, WS client & listener) |
| `sendspin-mdns` | Pure-Rust `mdns-sd` discovery (`_sendspin-server._tcp.local.`) and advertisement (`_sendspin._tcp.local.`) |
| `ma-control` | Lightweight Music Assistant WS (`:8095/ws`) and HTTP (`:8095/api`) control client |
| `dlna` | Clean-room UPnP/DLNA DMR receiver (SSDP + SOAP + GENA + pure-Rust `symphonia` decoder) |
| `codec-flac` | Optional pure-Rust FLAC decoding via `symphonia` (unmodified `MPL-2.0`) |
| `codec-opus` | Optional pure-Rust RFC 6716 Opus decoding via `opus-decoder` |

## Trademark Notice

`open-cast-rx` is an independent, clean-room implementation that is compatible with the Sendspin protocol specification. "Sendspin" is a trademark of the Open Home Foundation; this project is not affiliated with, endorsed by, or certified by the Open Home Foundation.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
