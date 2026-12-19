//! Upstream transport control commands and trait.

use crate::{BoxFuture, CastError};

/// Transport control command issued from the host toward a cast sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CastControlCmd {
    /// Start or resume playback.
    Play,
    /// Pause playback.
    Pause,
    /// Stop playback.
    Stop,
    /// Skip to next track.
    Next,
    /// Skip to previous track.
    Previous,
    /// Seek to an absolute position in milliseconds.
    SeekMs(u64),
}

/// Async control interface implemented by cast protocol sessions or external controllers.
pub trait CastControl: Send + Sync {
    /// Send a transport command upstream.
    fn send_command<'a>(&'a self, cmd: CastControlCmd) -> BoxFuture<'a, Result<(), CastError>>;
}
