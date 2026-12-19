//! # open-cast-rx
//!
//! Clean-room, dual-licensed (`Apache-2.0 OR MIT`) pure-Rust audio cast receiver library.
//!
//! - Default features (`default = []`) provide pure protocol-agnostic contracts only:
//!   [`MonotonicClock`], [`CastCancelToken`], [`CastSink`], [`CastStateFeedback`],
//!   [`CastControl`], [`CastError`], and [`UrlGuard`].
//! - Feature `sendspin` enables the Sendspin v1 protocol receiver (`Noise_KKpsk2`, framing,
//!   2D Kalman clock synchronization, `player@v1`/`metadata@v1`/`artwork@v1`/`controller@v1`).
//! - Feature `sendspin-mdns` enables pure-Rust mDNS discovery & advertisement via `mdns-sd`.
//! - Feature `ma-control` enables the lightweight Music Assistant `2.11.1+` WS/HTTP control client.
//! - Feature `dlna` enables the clean-room UPnP / DLNA Digital Media Renderer (DMR) receiver
//!   (SSDP discovery, SOAP `AVTransport`/`RenderingControl`/`ConnectionManager`, GENA eventing,
//!   and SSRF-guarded `symphonia` HTTP audio streaming).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cancel;
pub mod clock;
pub mod control;
pub mod error;
pub mod feedback;
pub mod sink;
pub mod url_guard;

#[cfg(feature = "sendspin")]
pub mod sendspin;

#[cfg(feature = "ma-control")]
pub mod ma_control;

#[cfg(feature = "dlna")]
pub mod dlna;

pub use cancel::CastCancelToken;
pub use clock::{MonotonicClock, StdMonotonicClock};
pub use control::{CastControl, CastControlCmd};
pub use error::CastError;
pub use feedback::{
    CastStateFeedback, CastStateFeedbackReceiver, HostLifecycleEvent, PauseReason, StopReason,
};
pub use sink::{
    AudioStreamPacket, BoxFuture, CastArtwork, CastClockAnchor, CastMetadata, CastProtocolKind,
    CastSink, CastTimeSyncSample,
};
pub use url_guard::{is_rfc3986_path_absolute, UrlGuard, UrlPolicy};
