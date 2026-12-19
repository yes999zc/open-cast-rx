//! Orthogonal host-to-protocol reverse feedback channels.
//!
//! Separates latest-wins `watch` state (`(volume_percent, muted)` and `output_delay_ms`)
//! from bounded ordered lifecycle events (`mpsc<HostLifecycleEvent>`) so rapid physical
//! volume knob bursts can never stall or drop a high-priority Retreat stop event.

use tokio::sync::{mpsc, watch};

use crate::{CastControlCmd, CastError};

/// Reason a host locally paused cast playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PauseReason {
    /// Triggered by a remote command.
    RemoteCommand,
    /// Paused due to local voice interaction takeover.
    VoiceTakeover,
    /// Paused manually via physical button or local UI.
    ManualLocal,
}

/// Reason a host locally stopped cast playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopReason {
    /// Stopped by a remote command.
    RemoteCommand,
    /// Preempted by another local voice/media session.
    VoicePreempt,
    /// Tier-1 immediate stop / retreat by human user.
    Retreat,
    /// Natural end of stream.
    EndOfStream,
    /// Stopped due to playback or sink error.
    Error,
}

/// Ordered discrete lifecycle and transport events reported from the host to the cast protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostLifecycleEvent {
    /// Host paused local output.
    LocalPaused {
        /// Why playback was paused.
        reason: PauseReason,
        /// Local monotonic timestamp in microseconds.
        at_local_us: u64,
    },
    /// Host resumed local output.
    LocalResumed {
        /// Local monotonic timestamp in microseconds.
        at_local_us: u64,
    },
    /// Host stopped local output.
    LocalStopped {
        /// Why playback was stopped.
        reason: StopReason,
        /// Local monotonic timestamp in microseconds.
        at_local_us: u64,
    },
    /// Host requests an upstream transport command (play/pause/stop/next/previous/seek).
    TransportCommand(CastControlCmd),
}

/// Sender half of the host-to-protocol reverse feedback channel.
#[derive(Clone, Debug)]
pub struct CastStateFeedback {
    lifecycle_tx: mpsc::Sender<HostLifecycleEvent>,
    volume_tx: watch::Sender<(u8, bool)>,
    delay_tx: watch::Sender<u32>,
}

/// Receiver half consumed by a protocol client task.
#[derive(Debug)]
pub struct CastStateFeedbackReceiver {
    lifecycle_rx: mpsc::Receiver<HostLifecycleEvent>,
    volume_rx: watch::Receiver<(u8, bool)>,
    delay_rx: watch::Receiver<u32>,
}

impl CastStateFeedback {
    /// Create a linked sender/receiver pair with orthogonal `watch` state and bounded `mpsc`
    /// lifecycle event queue.
    ///
    /// `initial_volume` is clamped to `0..=100`. `lifecycle_capacity` is floored to `1`.
    #[must_use]
    pub fn channel(
        initial_volume: u8,
        initial_muted: bool,
        initial_delay_ms: u32,
        lifecycle_capacity: usize,
    ) -> (Self, CastStateFeedbackReceiver) {
        let cap = lifecycle_capacity.max(1);
        let (lifecycle_tx, lifecycle_rx) = mpsc::channel(cap);
        let (volume_tx, volume_rx) = watch::channel((initial_volume.min(100), initial_muted));
        let (delay_tx, delay_rx) = watch::channel(initial_delay_ms);
        (
            Self {
                lifecycle_tx,
                volume_tx,
                delay_tx,
            },
            CastStateFeedbackReceiver {
                lifecycle_rx,
                volume_rx,
                delay_rx,
            },
        )
    }

    /// Publish latest `(volume_percent, muted)` state. Coalesces automatically (latest-wins) and
    /// never blocks or competes with ordered lifecycle events.
    pub fn report_volume(&self, volume_percent: u8, muted: bool) {
        self.volume_tx
            .send_replace((volume_percent.min(100), muted));
    }

    /// Read the most recently reported `(volume_percent, muted)` pair.
    #[must_use]
    pub fn current_volume(&self) -> (u8, bool) {
        *self.volume_tx.borrow()
    }

    /// Publish latest `output_delay_ms` state (latest-wins).
    pub fn report_output_delay_ms(&self, delay_ms: u32) {
        self.delay_tx.send_replace(delay_ms);
    }

    /// Read the most recently reported `output_delay_ms`.
    #[must_use]
    pub fn current_output_delay_ms(&self) -> u32 {
        *self.delay_tx.borrow()
    }

    /// Asynchronously enqueue an ordered lifecycle event with bounded backpressure.
    pub async fn send_lifecycle(&self, event: HostLifecycleEvent) -> Result<(), CastError> {
        self.lifecycle_tx
            .send(event)
            .await
            .map_err(|_| CastError::Cancelled)
    }

    /// Non-blocking enqueue of an ordered lifecycle event.
    pub fn try_send_lifecycle(
        &self,
        event: HostLifecycleEvent,
    ) -> Result<(), mpsc::error::TrySendError<HostLifecycleEvent>> {
        self.lifecycle_tx.try_send(event)
    }

    /// Subscribe to volume updates (useful for observers or reconnect loops).
    #[must_use]
    pub fn subscribe_volume(&self) -> watch::Receiver<(u8, bool)> {
        self.volume_tx.subscribe()
    }

    /// Subscribe to output-delay updates.
    #[must_use]
    pub fn subscribe_delay(&self) -> watch::Receiver<u32> {
        self.delay_tx.subscribe()
    }
}

impl CastStateFeedbackReceiver {
    /// Receive the next ordered host lifecycle event.
    pub async fn recv_lifecycle(&mut self) -> Option<HostLifecycleEvent> {
        self.lifecycle_rx.recv().await
    }

    /// Wait for the next `(volume_percent, muted)` change and return the latest value.
    pub async fn volume_changed(&mut self) -> Result<(u8, bool), watch::error::RecvError> {
        self.volume_rx.changed().await?;
        Ok(*self.volume_rx.borrow_and_update())
    }

    /// Wait for the next `output_delay_ms` change and return the latest value.
    pub async fn delay_changed(&mut self) -> Result<u32, watch::error::RecvError> {
        self.delay_rx.changed().await?;
        Ok(*self.delay_rx.borrow_and_update())
    }

    /// Current `(volume_percent, muted)` value without marking unseen changes as seen.
    #[must_use]
    pub fn current_volume(&self) -> (u8, bool) {
        *self.volume_rx.borrow()
    }

    /// Current `output_delay_ms` value without marking unseen changes as seen.
    #[must_use]
    pub fn current_delay_ms(&self) -> u32 {
        *self.delay_rx.borrow()
    }

    /// Split into the three orthogonal channel receivers for direct `tokio::select!` usage.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        mpsc::Receiver<HostLifecycleEvent>,
        watch::Receiver<(u8, bool)>,
        watch::Receiver<u32>,
    ) {
        (self.lifecycle_rx, self.volume_rx, self.delay_rx)
    }

    /// Borrow all three orthogonal channel receivers mutably for direct `tokio::select!` usage.
    #[must_use]
    pub fn split_mut(
        &mut self,
    ) -> (
        &mut mpsc::Receiver<HostLifecycleEvent>,
        &mut watch::Receiver<(u8, bool)>,
        &mut watch::Receiver<u32>,
    ) {
        (
            &mut self.lifecycle_rx,
            &mut self.volume_rx,
            &mut self.delay_rx,
        )
    }
}
