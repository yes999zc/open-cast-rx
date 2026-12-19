//! Normative Sendspin v1 2D Kalman clock synchronization filter.
//!
//! Implements the exact equations and default parameters from `Sendspin/spec/messaging.md`
//! §Clock synchronization, plus first-principles deadband, soft-slip, and hard-snap classifiers
//! derived directly from `sigma_o = sqrt(P_oo)` and `roles/player/v1.md` §Playback synchronization.

/// Minimum number of non-timed-out `client/time` exchanges required for a valid burst (`messaging.md`).
pub const MIN_TIME_SYNC_BURST_SAMPLES: usize = 8;

/// Maximum interval between consecutive clock-sync bursts (`messaging.md`: <= 10 seconds).
pub const MAX_TIME_SYNC_BURST_INTERVAL_SECS: u64 = 10;

/// Normative floor deadband in microseconds (`roles/player/v1.md` §Suggested correction strategy).
pub const SPEC_DEADBAND_FLOOR_US: f64 = 100.0;

/// Normative target soft-slip step duration in seconds (`21 µs` -> 1 frame @ 44.1/48 kHz).
pub const SPEC_SOFT_SLIP_STEP_SECS: f64 = 21.0e-6;

/// Normative maximum continuous playback speed deviation (`±0.5%`, `roles/player/v1.md`).
pub const SPEC_MAX_SPEED_DEVIATION: f64 = 0.005;

/// Normative 2D Kalman time filter parameters (`Sendspin/spec/messaging.md`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KalmanParams {
    /// Offset random-walk diffusion in `µs / sqrt(µs)` (default `0.0`).
    pub process_std_dev: f64,
    /// Drift random-walk diffusion in `1 / sqrt(µs)` (default `1e-11`).
    pub drift_process_std_dev: f64,
    /// Factor `> 1` whose square scales covariances on a large residual (default `2.0`).
    pub forget_factor: f64,
    /// Multiple of `max_error` above which a residual triggers forgetting (default `3.0`).
    pub adaptive_cutoff: f64,
    /// Minimum sample count before adaptive forgetting applies (default `100`).
    pub min_samples: u64,
    /// Signal-to-noise threshold `drift` must exceed before conversions apply it (default `2.0`).
    pub drift_significance_threshold: f64,
    /// Scale factor from `max_error` to measurement standard deviation (default `0.5`).
    pub max_error_scale: f64,
}

impl Default for KalmanParams {
    fn default() -> Self {
        Self {
            process_std_dev: 0.0,
            drift_process_std_dev: 1e-11,
            forget_factor: 2.0,
            adaptive_cutoff: 3.0,
            min_samples: 100,
            drift_significance_threshold: 2.0,
            max_error_scale: 0.5,
        }
    }
}

/// Single parsed clock measurement computed from `(T1, T2, T3, T4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeMeasurement {
    /// Observed `server_clock - client_clock` offset in microseconds.
    pub measurement_us: i64,
    /// Half round-trip delay in microseconds (worst-case asymmetry bound).
    pub max_error_us: i64,
    /// Local client receive timestamp `T4` in microseconds.
    pub time_added_us: i64,
}

impl TimeMeasurement {
    /// Compute measurement from the four exchange timestamps using exact truncating integer division.
    ///
    /// - `t1`: `client_transmitted`
    /// - `t2`: `server_received`
    /// - `t3`: `server_transmitted`
    /// - `t4`: client receive timestamp of `server/time`
    #[must_use]
    pub fn from_exchange(t1: i64, t2: i64, t3: i64, t4: i64) -> Self {
        let measurement_us = ((t2.saturating_sub(t1)).saturating_add(t3.saturating_sub(t4))) / 2;
        let max_error_us = ((t4.saturating_sub(t1)).saturating_sub(t3.saturating_sub(t2))) / 2;
        Self {
            measurement_us,
            max_error_us,
            time_added_us: t4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BurstExchange {
    measurement: TimeMeasurement,
    rtt_us: u64,
}

/// Collects a burst of at least [`MIN_TIME_SYNC_BURST_SAMPLES`] exchanges and selects the single
/// measurement with the lowest `max_error_us > 0` (`messaging.md`).
#[derive(Debug, Default)]
pub struct TimeBurstCollector {
    samples: Vec<BurstExchange>,
    timed_out: bool,
}

impl TimeBurstCollector {
    /// Create an empty burst collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one completed `client/time` <-> `server/time` exchange.
    pub fn push_exchange(&mut self, t1: i64, t2: i64, t3: i64, t4: i64) {
        if !self.timed_out {
            let measurement = TimeMeasurement::from_exchange(t1, t2, t3, t4);
            let rtt_us = (t4.saturating_sub(t1))
                .saturating_sub(t3.saturating_sub(t2))
                .max(0) as u64;
            self.samples.push(BurstExchange {
                measurement,
                rtt_us,
            });
        }
    }

    /// Mark this burst as invalidated by a reply timeout.
    pub fn mark_timeout(&mut self) {
        self.timed_out = true;
    }

    /// Number of collected replies in this burst.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` if no replies have been collected yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Finalize the burst: if valid (`>= 8` replies and zero timeouts), returns the measurement
    /// with the lowest `max_error_us > 0`.
    #[must_use]
    pub fn finish(&self) -> Option<TimeMeasurement> {
        self.finish_with_rtt().map(|(m, _)| m)
    }

    /// Finalize the burst and return both the selected measurement and its exact network RTT
    /// `(T4 - T1) - (T3 - T2)` in microseconds.
    #[must_use]
    pub fn finish_with_rtt(&self) -> Option<(TimeMeasurement, u64)> {
        if self.timed_out || self.samples.len() < MIN_TIME_SYNC_BURST_SAMPLES {
            return None;
        }
        self.samples
            .iter()
            .copied()
            .filter(|s| s.measurement.max_error_us > 0)
            .min_by_key(|s| (s.measurement.max_error_us, s.rtt_us))
            .map(|s| (s.measurement, s.rtt_us))
    }
}

/// Clock-skew action derived from [`TimeFilter`] uncertainty and packet geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncCorrectionAction {
    /// Error is within `max(100 µs, 3 * sigma_o)` deadband: output unchanged.
    InDeadband,
    /// Soft-correct by `frames` (`< 0` drops frames to catch up; `> 0` duplicates frames to wait).
    SoftSlip {
        /// Signed frame delta (magnitude bounded by `<= floor(0.005 * frames_per_packet)`).
        frames: isize,
    },
    /// Error exceeds `max(T_pkt / 2, 10 * sigma_o)`: snap in one shot.
    HardSnap {
        /// Signed timing error in microseconds (`actual_local_us - predicted_local_us`).
        error_us: i64,
    },
}

/// Normative 2D Kalman clock offset + drift filter (`Sendspin/spec/messaging.md`).
#[derive(Debug, Clone)]
pub struct TimeFilter {
    params: KalmanParams,
    offset: f64,
    drift: f64,
    p_oo: f64,
    p_od: f64,
    p_dd: f64,
    last_update: i64,
    count: u64,
    use_drift: bool,
}

impl Default for TimeFilter {
    fn default() -> Self {
        Self::new(KalmanParams::default())
    }
}

impl TimeFilter {
    /// Initialize a fresh time filter (`P_oo = +inf`, `use_drift = false`, all else `0`).
    #[must_use]
    pub fn new(params: KalmanParams) -> Self {
        Self {
            params,
            offset: 0.0,
            drift: 0.0,
            p_oo: f64::INFINITY,
            p_od: 0.0,
            p_dd: 0.0,
            last_update: 0,
            count: 0,
            use_drift: false,
        }
    }

    /// Feed a [`TimeMeasurement`] into the filter following steps 1-8 of `messaging.md`.
    /// Returns `true` if the measurement was accepted and updated the state.
    pub fn update(&mut self, sample: TimeMeasurement) -> bool {
        // Step 1: discard non-positive max_error or non-monotonic timestamp after first sample.
        if sample.max_error_us <= 0 || (self.count > 0 && sample.time_added_us <= self.last_update)
        {
            return false;
        }
        let dt = (sample.time_added_us - self.last_update) as f64;
        self.last_update = sample.time_added_us;

        let measurement = sample.measurement_us as f64;
        let max_error = sample.max_error_us as f64;

        // Step 2: measurement variance R = (max_error_scale * max_error)^2.
        let std_meas = self.params.max_error_scale * max_error;
        let r = std_meas * std_meas;

        // Step 3: first sample.
        if self.count == 0 {
            self.offset = measurement;
            self.p_oo = r;
            self.drift = 0.0;
            self.count = 1;
            return true;
        }

        // Step 4: second sample initializes drift and P_dd.
        if self.count == 1 {
            self.drift = (measurement - self.offset) / dt;
            self.p_dd = (self.p_oo + r) / (dt * dt);
            self.offset = measurement;
            self.p_oo = r;
            self.count = 2;
            return true;
        }

        // Step 5: predict.
        let offset_p = self.offset + self.drift * dt;
        let mut p_oo_p = self.p_oo
            + 2.0 * self.p_od * dt
            + self.p_dd * dt * dt
            + self.params.process_std_dev * self.params.process_std_dev * dt;
        let mut p_od_p = self.p_od + self.p_dd * dt;
        let mut p_dd_p =
            self.p_dd + self.params.drift_process_std_dev * self.params.drift_process_std_dev * dt;

        // Step 6: residual & adaptive forgetting.
        let y = measurement - offset_p;
        if self.count < self.params.min_samples {
            self.count += 1;
        } else if y.abs() > self.params.adaptive_cutoff * max_error {
            let ff2 = self.params.forget_factor * self.params.forget_factor;
            p_oo_p *= ff2;
            p_od_p *= ff2;
            p_dd_p *= ff2;
        }

        // Step 7: Kalman gain and state update.
        let s = p_oo_p + r;
        if !s.is_finite() || s <= 0.0 {
            return false;
        }
        let k_o = p_oo_p / s;
        let k_d = p_od_p / s;

        self.offset = offset_p + k_o * y;
        self.drift += k_d * y;
        self.p_oo = (p_oo_p - k_o * p_oo_p).max(0.0);
        self.p_od = p_od_p - k_d * p_oo_p;
        self.p_dd = (p_dd_p - k_d * p_od_p).max(0.0);

        // Step 8: drift significance test.
        let thresh = self.params.drift_significance_threshold;
        self.use_drift = (self.drift * self.drift) > (thresh * thresh * self.p_dd);

        true
    }

    /// Feed a completed [`TimeBurstCollector`]; returns the selected measurement if valid & applied.
    pub fn update_from_burst(&mut self, burst: &TimeBurstCollector) -> Option<TimeMeasurement> {
        let best = burst.finish()?;
        self.update(best).then_some(best)
    }

    /// Feed a completed [`TimeBurstCollector`]; returns the selected measurement and its exact
    /// network round-trip time in microseconds if valid and applied.
    pub fn update_from_burst_with_rtt(
        &mut self,
        burst: &TimeBurstCollector,
    ) -> Option<(TimeMeasurement, u64)> {
        let (best, rtt_us) = burst.finish_with_rtt()?;
        self.update(best).then_some((best, rtt_us))
    }

    /// Translate a client timestamp (local µs) into the server's clock domain (µs).
    #[must_use]
    pub fn compute_server_time(&self, t_client_us: i64) -> i64 {
        let d = if self.use_drift { self.drift } else { 0.0 };
        let dt = (t_client_us - self.last_update) as f64;
        t_client_us.saturating_add((self.offset + d * dt).round() as i64)
    }

    /// Translate a server timestamp (µs) into the client's local monotonic clock domain (µs).
    #[must_use]
    pub fn compute_client_time(&self, t_server_us: i64) -> i64 {
        let d = if self.use_drift { self.drift } else { 0.0 };
        let denom = 1.0 + d;
        if !denom.is_finite() || denom.abs() < 1e-6 {
            return ((t_server_us as f64) - self.offset).round() as i64;
        }
        let numerator = (t_server_us as f64) - self.offset + d * (self.last_update as f64);
        (numerator / denom).round() as i64
    }

    /// Number of accepted measurements (capped at `min_samples` once adaptive forgetting activates).
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// `true` once at least 1 measurement has been accepted (normative prerequisite for initial `client/state`).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.count >= 1
    }

    /// Current estimated clock offset (`server - client`) in microseconds.
    #[must_use]
    pub fn offset_us(&self) -> f64 {
        self.offset
    }

    /// Current estimated relative clock drift (dimensionless `d(offset)/dt`).
    #[must_use]
    pub fn drift(&self) -> f64 {
        self.drift
    }

    /// Current estimated relative clock drift in parts-per-million (`drift * 1e6`).
    #[must_use]
    pub fn drift_ppm(&self) -> f64 {
        self.drift * 1_000_000.0
    }

    /// Whether drift is statistically significant and active in conversions.
    #[must_use]
    pub fn use_drift(&self) -> bool {
        self.use_drift
    }

    /// Offset standard deviation `sigma_o = sqrt(P_oo)` in microseconds.
    #[must_use]
    pub fn sigma_o_us(&self) -> f64 {
        if self.p_oo.is_finite() {
            self.p_oo.max(0.0).sqrt()
        } else {
            f64::INFINITY
        }
    }

    /// Offset standard deviation rounded up to `u32` microseconds (saturated at `u32::MAX`).
    #[must_use]
    pub fn uncertainty_us(&self) -> u32 {
        let s = self.sigma_o_us();
        if !s.is_finite() || s >= u32::MAX as f64 {
            u32::MAX
        } else {
            s.ceil().max(0.0) as u32
        }
    }

    /// Last client update timestamp in microseconds.
    #[must_use]
    pub fn last_update_us(&self) -> i64 {
        self.last_update
    }

    /// Derived clock-skew deadband: `max(100 µs, 3 * sigma_o)`.
    #[must_use]
    pub fn deadband_us(&self) -> f64 {
        let s = self.sigma_o_us();
        if s.is_finite() {
            SPEC_DEADBAND_FLOOR_US.max(3.0 * s)
        } else {
            f64::INFINITY
        }
    }

    /// Derived hard-snap threshold: `max(T_pkt / 2, 10 * sigma_o)`.
    #[must_use]
    pub fn hard_snap_threshold_us(&self, packet_duration_us: u64) -> f64 {
        let half_pkt = (packet_duration_us as f64) * 0.5;
        let s = self.sigma_o_us();
        if s.is_finite() {
            half_pkt.max(10.0 * s)
        } else {
            half_pkt
        }
    }

    /// Derived soft-slip step size in frames:
    /// `N_slip = min(max(1, round(21 µs * sample_rate_hz)), max(1, floor(0.005 * frames_per_packet)))`.
    #[must_use]
    pub fn soft_slip_step_frames(sample_rate_hz: u32, frames_per_packet: usize) -> usize {
        let target = (SPEC_SOFT_SLIP_STEP_SECS * f64::from(sample_rate_hz))
            .round()
            .max(1.0) as usize;
        let cap = ((SPEC_MAX_SPEED_DEVIATION * frames_per_packet as f64).floor() as usize).max(1);
        target.min(cap)
    }

    /// Classify a signed playback timing error (`actual_local_us - predicted_local_us`):
    /// positive = running late (drop frames to catch up), negative = running early (duplicate frames).
    #[must_use]
    pub fn classify_error(
        &self,
        error_us: i64,
        sample_rate_hz: u32,
        frames_per_packet: usize,
        packet_duration_us: u64,
    ) -> SyncCorrectionAction {
        let abs_err = (error_us as f64).abs();
        let deadband = self.deadband_us();
        if abs_err <= deadband {
            return SyncCorrectionAction::InDeadband;
        }
        let hard_snap = self.hard_snap_threshold_us(packet_duration_us);
        if abs_err > hard_snap {
            return SyncCorrectionAction::HardSnap { error_us };
        }
        let step = Self::soft_slip_step_frames(sample_rate_hz, frames_per_packet) as isize;
        let signed = if error_us > 0 { -step } else { step };
        SyncCorrectionAction::SoftSlip { frames: signed }
    }
}
