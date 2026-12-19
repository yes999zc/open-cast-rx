//! Monotonic microsecond clock abstraction.

use std::time::Instant;

/// Monotonic clock returning elapsed microseconds from an arbitrary process-local origin.
pub trait MonotonicClock: Send + Sync {
    /// Current monotonic timestamp in microseconds.
    fn now_us(&self) -> u64;
}

/// Standard `std::time::Instant`-backed monotonic clock.
#[derive(Debug, Clone)]
pub struct StdMonotonicClock {
    origin: Instant,
}

impl StdMonotonicClock {
    /// Create a new monotonic clock anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for StdMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for StdMonotonicClock {
    fn now_us(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}
