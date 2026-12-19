//! Cancel-safe cancellation token without `Sender` drop false-cancellation hazards.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// Cheaply clonable, cancel-safe cancellation token.
///
/// Unlike channel-drop cancellation patterns, dropping clones of [`CastCancelToken`]
/// never triggers cancellation; only an explicit call to [`CastCancelToken::cancel`]
/// transitions the token to the cancelled state.
#[derive(Debug, Clone)]
pub struct CastCancelToken {
    inner: Arc<(AtomicBool, Notify)>,
}

impl CastCancelToken {
    /// Create a fresh, uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new((AtomicBool::new(false), Notify::new())),
        }
    }

    /// Transition this token and all of its clones to the cancelled state and wake waiters.
    pub fn cancel(&self) {
        if !self.inner.0.swap(true, Ordering::Release) {
            self.inner.1.notify_waiters();
        }
    }

    /// Returns `true` if [`CastCancelToken::cancel`] has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.0.load(Ordering::Acquire)
    }

    /// Resolves once the token is cancelled. Cancel-safe for use in `tokio::select!`.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.inner.1.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

impl Default for CastCancelToken {
    fn default() -> Self {
        Self::new()
    }
}
