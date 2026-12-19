//! Error types for `open-cast-rx`.

use thiserror::Error;

/// Unified error type returned by core traits and protocol receivers.
#[derive(Debug, Error)]
pub enum CastError {
    /// Operation was cancelled via [`crate::CastCancelToken`].
    #[error("operation cancelled")]
    Cancelled,

    /// Wire-protocol violation or malformed frame/message.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Cryptographic handshake, AEAD, or key-validation failure.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Network, WebSocket, or HTTP transport error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Audio decoding error.
    #[error("codec error: {0}")]
    Codec(String),

    /// Authentication or authorization error (never includes secret token values).
    #[error("authentication error: {0}")]
    Auth(String),

    /// Operation timed out.
    #[error("timeout: {0}")]
    Timeout(String),

    /// URL or peer address rejected by [`crate::UrlGuard`].
    #[error("invalid or blocked url: {0}")]
    InvalidUrl(String),

    /// Downstream [`crate::CastSink`] rejected or failed to consume data.
    #[error("sink error: {0}")]
    Sink(String),

    /// Upstream control command failed or is unsupported.
    #[error("control error: {0}")]
    Control(String),

    /// mDNS discovery or advertisement error.
    #[error("mdns error: {0}")]
    Mdns(String),

    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
