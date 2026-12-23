//! Device-clock → host-clock mapping (pure, no I/O).
//!
//! The Mid-360 stamps each packet with a device timestamp (`timestamp_ns`). When
//! the device is disciplined by PTP/GPS that timestamp is meaningful wall-clock
//! time; otherwise it is just nanoseconds since power-on. [`DeviceClock`] maps a
//! device timestamp onto the host clock (any monotonic
//! nanosecond clock; Copper's in the tasks) with a **monotonic clamp**, so downstream consumers never see time run backwards.
//!
//! Two config-selected choices (defaults = the original behaviour):
//!
//! * **Synced** packets ([`SyncedMode`]):
//!   * `anchor` (default; also both batch tasks' default) — anchor
//!     `(device_ns0, host0)` on the first synced packet, then
//!     `host0 + (device_ns − device_ns0)`. `host0` is that packet's receive
//!     time when it has a usable receive stamp, else host now. Each task
//!     anchors on its own, so two tasks' timelines can differ by the transit
//!     difference of their first packets. When the lidar's clock steps, it
//!     anchors again: a Mid-360 reports PTP sync about a second before its
//!     clock jumps from time since boot to the master's time.
//!   * `passthrough` — the device stamp is already in the copper timebase (the
//!     lidar and the copper clock follow the same PTP master), so it is used as
//!     it is.
//!   * `host_now` — ignore the device stamp and use host time, as for unsynced
//!     packets (the plain IMU task's default; in a batch, every packet gets the
//!     cycle's time).
//! * **Unsynced** packets ([`UnsyncedMode`]):
//!   * `host_now` (default) — the host clock at processing time; the anchor and
//!     clamp are untouched (device uptime is not mappable to wall time).
//!   * `min_offset` (the batch tasks' default) — `device_ns + offset`, where
//!     the offset comes from a [`MinOffsetFilter`] fed with the packet's
//!     receive time (its receive stamp converted to host time when present,
//!     else host now; an implausible stamp feeds nothing once there is an
//!     estimate). Every packet maps as its device stamp plus the estimate, so
//!     packets are spaced by their own device stamps.
//!
//! Every mapped (non-`host_now`) value goes through the same non-decreasing
//! clamp, which counts the device-stamp steps back it absorbs
//! ([`DeviceClock::backward_glitches`]).
//! All times are `u64` nanoseconds.

use crate::ingest::{RxStamp, RxStampKind};

/// How a **synced** (PTP/GPS) packet's device stamp is mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum SyncedMode {
    /// Anchor on the first synced packet and follow device deltas (default).
    #[default]
    Anchor,
    /// Use the device stamp as copper time directly (still clamped monotonic).
    Passthrough,
    /// Ignore the device stamp: host time at processing, like an unsynced
    /// packet in `host_now` mode (the plain IMU task's default).
    HostNow,
}

/// How an **unsynced** packet's device stamp is mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum UnsyncedMode {
    /// Host time at processing (default).
    #[default]
    HostNow,
    /// Device stamp plus a [`MinOffsetFilter`] estimate of host − device.
    MinOffset,
}

/// Default [`MinOffsetFilter`] window: 2 s.
pub const DEFAULT_MIN_OFFSET_WINDOW_NS: u64 = 2_000_000_000;
/// Default [`MinOffsetFilter`] drift allowance: 50 ppm (crystal oscillators are
/// typically within ±50 ppm; the two captures in this repo show < 15 ppm).
pub const DEFAULT_MIN_OFFSET_DRIFT_PPM: u32 = 50;

/// Number of sub-windows (buckets) the sliding window is split into.
const MIN_OFFSET_BUCKETS: usize = 8;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Index of the sub-window this bucket holds (`t_rel / bucket_ns`).
    slot: u64,
    /// Minimum of `offset − drift·t_rel` seen in that sub-window.
    min: i128,
}

/// Sliding-window minimum of `host − device` with a bounded drift allowance —
/// the classic one-way-delay offset estimator, reusable for any device that
/// stamps its own data (lidars, USB cameras). Pure plain-nanosecond API.
///
/// **Model.** Each observation is `o = host − device = true_offset + delay`,
/// with `delay ≥ 0` (transport/queueing jitter only ever *adds*). So each `o`
/// is an upper bound on the true offset at its time. Allowing the two clocks to
/// drift apart by at most `max_drift_ppm`, a sample of age `a` bounds the
/// *current* offset by `o + drift·a`. The estimate is the tightest such bound
/// over the window: `min(o_i + drift·(now − t_i))`. With a zero-delay (or
/// near-minimal-delay) sample in the window it equals the true offset; a slow
/// drift within the allowance is followed.
///
/// **Bounded memory, allocation-free.** Storing `o_i − drift·t_i` makes the
/// aging term common to all samples, so the window minimum is a plain sliding
/// minimum, kept in 8 fixed sub-window buckets: O(1) state, O(8) per update, no
/// heap. The window's resolution is one bucket (`window / 8`).
#[derive(Debug, Clone)]
pub struct MinOffsetFilter {
    bucket_ns: u64,
    drift_ppb: i128,
    buckets: [Option<Bucket>; MIN_OFFSET_BUCKETS],
    /// Host time of the first observation (all times are relative to it).
    t0: Option<u64>,
    /// Latest relative host time seen (host time is treated as non-decreasing).
    last_rel: u64,
}

impl Default for MinOffsetFilter {
    fn default() -> Self {
        Self::new(DEFAULT_MIN_OFFSET_WINDOW_NS, DEFAULT_MIN_OFFSET_DRIFT_PPM)
    }
}

impl MinOffsetFilter {
    /// A filter over a `window_ns` sliding window (resolution `window_ns / 8`)
    /// allowing the clocks to drift apart by at most `max_drift_ppm`.
    #[must_use]
    pub fn new(window_ns: u64, max_drift_ppm: u32) -> Self {
        Self {
            bucket_ns: (window_ns / MIN_OFFSET_BUCKETS as u64).max(1),
            drift_ppb: i128::from(max_drift_ppm) * 1_000,
            buckets: [None; MIN_OFFSET_BUCKETS],
            t0: None,
            last_rel: 0,
        }
    }

    /// Feed one observation — the device stamp and the host time it was
    /// received — and return the updated estimate of `host − device`, ns
    /// (saturated to `i64`). Map a device stamp to host time by adding it.
    pub fn update(&mut self, device_ns: u64, host_ns: u64) -> i64 {
        let t0 = *self.t0.get_or_insert(host_ns);
        // Host time is treated as non-decreasing (a step back is held).
        let rel = host_ns.saturating_sub(t0).max(self.last_rel);
        self.last_rel = rel;
        let drift = i128::from(rel) * self.drift_ppb / 1_000_000_000;
        let key = i128::from(host_ns) - i128::from(device_ns) - drift;
        let slot = rel / self.bucket_ns;
        let b = &mut self.buckets[(slot % MIN_OFFSET_BUCKETS as u64) as usize];
        match b {
            Some(bk) if bk.slot == slot => bk.min = bk.min.min(key),
            _ => *b = Some(Bucket { slot, min: key }),
        }
        // Window = the current bucket (which holds `key`) and the 7 before it.
        let oldest = slot.saturating_sub(MIN_OFFSET_BUCKETS as u64 - 1);
        let min_key = self
            .buckets
            .iter()
            .flatten()
            .filter(|bk| (oldest..=slot).contains(&bk.slot))
            .fold(key, |m, bk| m.min(bk.min));
        saturate_i64(min_key + drift)
    }
}

/// Default limit on the age of a live software/thread receive stamp: 5 s,
/// well above the default capture rings' holding times (points 1,024 slots ≈
/// 0.5 s, IMU 256 ≈ 1.3 s). A task with a larger `ring_slots` raises it (see
/// `Mid360Config::rx_max_age_ns`).
pub const DEFAULT_RX_MAX_AGE_NS: u64 = 5_000_000_000;
/// How far after the paired wall-clock reading a receive stamp may be and
/// still be believed: 100 ms. A batch task reads the wall clock once before
/// its drain, so a datagram stamped during the drain is a little later than
/// that reading; anything far beyond is a wall-clock step.
pub const MAX_RX_FUTURE_NS: u64 = 100_000_000;

/// A synced lidar clock that moved back by more than this, or that puts a packet
/// this far after host now, has stepped: 100 ms.
const CLOCK_STEP_NS: u64 = 100_000_000;

/// Wall-clock now, ns since the Unix epoch (0 if the clock is before 1970).
pub fn wall_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// `v` clamped into `u32`.
pub(crate) fn saturate_u32(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// `v` clamped into `i64`.
pub(crate) fn saturate_i64(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// What a datagram's receive stamp says about when it arrived, in copper time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RxHost {
    /// It arrived at this copper time (ns).
    At(u64),
    /// No usable stamp: none, a hardware stamp in a clock that is not
    /// copper's, or an unpaced replay. The cycle's host time is the only
    /// evidence left.
    Unusable,
    /// A live wall-clock stamp too old or too far in the future to believe
    /// (a wall-clock step): no evidence at all about its arrival.
    #[cfg_attr(
        not(feature = "copper"),
        allow(dead_code, reason = "used by the Copper tasks")
    )]
    Implausible,
}

impl RxHost {
    fn from_option(rx_host_ns: Option<u64>) -> Self {
        rx_host_ns.map_or(Self::Unusable, Self::At)
    }
}

/// How a stream's receive stamps turn into copper time — the one place that
/// knows which clock each [`RxStampKind`] is in.
#[cfg_attr(
    not(feature = "copper"),
    allow(dead_code, reason = "used by the Copper tasks")
)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct RxTimebase {
    /// The source is a live socket (not a replay or a script).
    pub(crate) live: bool,
    /// `rx_hardware_is_copper_time`: the NIC's PTP clock *is* the copper
    /// timebase, so hardware stamps are copper time as they are.
    pub(crate) hardware_is_copper: bool,
    /// Oldest live software/thread stamp believed, ns. Must exceed how long a
    /// datagram can wait in the capture ring (the default,
    /// [`DEFAULT_RX_MAX_AGE_NS`], does for the default ring sizes).
    pub(crate) max_age_ns: u64,
}

impl Default for RxTimebase {
    fn default() -> Self {
        Self {
            live: false,
            hardware_is_copper: false,
            max_age_ns: DEFAULT_RX_MAX_AGE_NS,
        }
    }
}

#[cfg_attr(
    not(feature = "copper"),
    allow(dead_code, reason = "used by the Copper tasks")
)]
impl RxTimebase {
    /// Copper time of a datagram's receive stamp ([`RxHost::At`]), or why it
    /// cannot be placed:
    ///
    /// * live `Software` (kernel `CLOCK_REALTIME`) or `Thread` (the capture
    ///   thread's `CLOCK_REALTIME`): by its signed age against the wall clock
    ///   ([`rx_stamp_to_host`]); [`RxHost::Implausible`] past the limits;
    /// * live `Hardware` (NIC clock: often TAI or free-running): as it is when
    ///   `hardware_is_copper`, otherwise [`RxHost::Unusable`];
    /// * replayed (any kind): `host_now − replay_lag_ns`, i.e. through the paced
    ///   replay's own anchor; unusable when the replay is unpaced (no lag).
    ///
    /// `wall_now` reads the wall clock (`CLOCK_REALTIME`, ns) paired with
    /// `host_now`; called only for a live software or thread stamp.
    pub(crate) fn to_copper(
        self,
        rx: Option<RxStamp>,
        replay_lag_ns: Option<u64>,
        host_now: u64,
        wall_now: impl FnOnce() -> u64,
    ) -> RxHost {
        let Some(rx) = rx else {
            return RxHost::Unusable;
        };
        if !self.live {
            return RxHost::from_option(replay_lag_ns.map(|lag| host_now.saturating_sub(lag)));
        }
        match rx.kind {
            RxStampKind::Software | RxStampKind::Thread => {
                rx_stamp_within(rx.ns, wall_now(), host_now, self.max_age_ns)
                    .map_or(RxHost::Implausible, RxHost::At)
            }
            RxStampKind::Hardware => RxHost::from_option(self.hardware_is_copper.then_some(rx.ns)),
        }
    }
}

/// Convert a wall-clock receive stamp to host (copper) time by its signed
/// age: `host_now + (rx_ns − wall_now)`, where `wall_now` and `host_now` were
/// read together. A stamp later than that reading (a datagram stamped while a
/// batch drains) maps after `host_now`. Returns `None` when the stamp is
/// implausible: more than [`MAX_RX_FUTURE_NS`] after the reading, or older
/// than [`DEFAULT_RX_MAX_AGE_NS`] (a wall-clock step, or a historical stamp).
#[must_use]
pub fn rx_stamp_to_host(rx_ns: u64, wall_now_ns: u64, host_now_ns: u64) -> Option<u64> {
    rx_stamp_within(rx_ns, wall_now_ns, host_now_ns, DEFAULT_RX_MAX_AGE_NS)
}

/// [`rx_stamp_to_host`] with an explicit age limit.
fn rx_stamp_within(rx_ns: u64, wall_now_ns: u64, host_now_ns: u64, max_age_ns: u64) -> Option<u64> {
    if rx_ns > wall_now_ns {
        let ahead = rx_ns - wall_now_ns;
        return (ahead <= MAX_RX_FUTURE_NS).then(|| host_now_ns.saturating_add(ahead));
    }
    let age = wall_now_ns - rx_ns;
    (age <= max_age_ns).then(|| host_now_ns.saturating_sub(age))
}

/// Maps Mid-360 device timestamps (ns since the device epoch) onto host
/// time, monotonically. Pure: no I/O, no logging, no allocation.
///
/// Mapping a packet is two steps, which a batch task runs as two passes:
/// *observe* every packet of the batch (anchoring on the first synced one,
/// feeding the `min_offset` filter), then *map* each (device stamp plus the
/// anchor or the estimate). So every packet of a batch is placed with the same
/// estimate, spaced by its own lidar stamp.
#[derive(Debug, Default)]
pub struct DeviceClock {
    synced_mode: SyncedMode,
    unsynced_mode: UnsyncedMode,
    /// `(device_ns0, host0)` captured on the first synced packet, and again
    /// when the lidar's clock steps (anchor mode).
    anchor: Option<(u64, u64)>,
    /// Device stamp of the latest synced packet observed (anchor mode).
    last_synced: Option<u64>,
    /// Offset estimator for unsynced packets (`min_offset` mode).
    filter: MinOffsetFilter,
    /// The filter's latest estimate of host − device, ns (`min_offset` mode).
    estimate: Option<i64>,
    /// Last value returned for a mapped packet, for the monotonic clamp.
    last_ns: u64,
    /// Highest device stamp mapped so far, per sync state (unsynced, synced):
    /// a stamp below it is a device-clock step back.
    max_device: [Option<u64>; 2],
    /// How many times the clamp suppressed a backwards device step. Surfaced to
    /// the health/observability layer; the task rate-limits any warning.
    backward_glitches: u64,
}

impl DeviceClock {
    /// A fresh, un-anchored mapper with the default modes (`anchor`, `host_now`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A mapper with explicit modes and the `min_offset` filter to use.
    #[must_use]
    pub fn with_modes(synced: SyncedMode, unsynced: UnsyncedMode, filter: MinOffsetFilter) -> Self {
        Self {
            synced_mode: synced,
            unsynced_mode: unsynced,
            filter,
            ..Self::default()
        }
    }

    /// Map one packet's `device_ns` to host time, ns, given the host clock now
    /// (`host_now`) and whether the packet is clock-synced (PTP/GPS). Same as
    /// [`map_with_rx`](Self::map_with_rx) with no receive time.
    pub fn map(&mut self, device_ns: u64, host_now: u64, is_synced: bool) -> u64 {
        self.map_with_rx(device_ns, host_now, None, is_synced)
    }

    /// Whether mapping a packet with this sync state would use its receive
    /// time: unsynced packets in `min_offset` mode, and the synced packet that
    /// sets the anchor (`anchor` mode, see [`needs_anchor`](Self::needs_anchor)).
    /// Converting a receive stamp can cost a wall-clock read, so callers skip it
    /// otherwise.
    #[cfg_attr(
        not(feature = "copper"),
        allow(dead_code, reason = "used by the Copper tasks")
    )]
    pub(crate) fn wants_rx(&self, device_ns: u64, host_now: u64, is_synced: bool) -> bool {
        if is_synced {
            self.synced_mode == SyncedMode::Anchor && self.needs_anchor(device_ns, host_now)
        } else {
            self.unsynced_mode == UnsyncedMode::MinOffset
        }
    }

    /// Whether a synced packet must set the anchor: there is none, or the
    /// lidar's clock stepped. A packet that maps *before* host now is no sign of
    /// a step: it may have waited in a queue.
    fn needs_anchor(&self, device_ns: u64, host_now: u64) -> bool {
        let Some(anchor) = self.anchor else {
            return true;
        };
        let back = self
            .last_synced
            .is_some_and(|last| last.saturating_sub(device_ns) > CLOCK_STEP_NS);
        back || Self::from_anchor(anchor, device_ns) > host_now.saturating_add(CLOCK_STEP_NS)
    }

    /// `host0 + (device_ns − device_ns0)`, saturating, so an adversarial
    /// `device_ns` can neither underflow nor overflow.
    fn from_anchor((d0, h0): (u64, u64), device_ns: u64) -> u64 {
        h0.saturating_add(device_ns.saturating_sub(d0))
    }

    /// Map one packet's `device_ns` to host time, ns.
    ///
    /// * **Unsynced, `host_now`**: returns `host_now` unchanged and does **not**
    ///   touch the anchor or the monotonic clamp.
    /// * **Unsynced, `min_offset`**: feeds the filter with `(device_ns,
    ///   rx_host_ns or host_now)` and returns `device_ns + offset`, clamped.
    /// * **Synced, `anchor`**: anchors on the first such call, and again when
    ///   the lidar's clock steps — on `(device_ns, rx_host_ns or host_now)` —
    ///   then returns
    ///   `host0 + (device_ns − device_ns0)`, clamped.
    /// * **Synced, `passthrough`**: returns `device_ns`, clamped.
    /// * **Synced, `host_now`**: like unsynced `host_now`.
    ///
    /// "Clamped" = never below the previous mapped value; a step back of the
    /// device stamp itself is counted
    /// ([`backward_glitches`](Self::backward_glitches)).
    pub fn map_with_rx(
        &mut self,
        device_ns: u64,
        host_now: u64,
        rx_host_ns: Option<u64>,
        is_synced: bool,
    ) -> u64 {
        self.map_rx(
            device_ns,
            host_now,
            RxHost::from_option(rx_host_ns),
            is_synced,
        )
    }

    /// [`observe`](Self::observe) then [`map_observed`](Self::map_observed):
    /// one packet on its own.
    pub(crate) fn map_rx(
        &mut self,
        device_ns: u64,
        host_now: u64,
        rx: RxHost,
        is_synced: bool,
    ) -> u64 {
        self.observe(device_ns, host_now, rx, is_synced);
        self.map_observed(device_ns, host_now, is_synced)
    }

    /// Take one packet's evidence about the clocks, without mapping it:
    ///
    /// * synced, `anchor`, not yet anchored or after a step of the lidar's clock:
    ///   anchor on `(device_ns, arrival)`;
    /// * unsynced, `min_offset`: feed the filter with `(device_ns, arrival)`.
    ///
    /// The arrival is the receive time when there is one
    /// ([`RxHost::At`]), else `host_now` (an over-estimate the minimum filter
    /// drops once better samples exist). An implausible stamp
    /// ([`RxHost::Implausible`]) is no evidence: it feeds nothing once the
    /// filter has an estimate, so it cannot drag the mapping forward.
    pub(crate) fn observe(&mut self, device_ns: u64, host_now: u64, rx: RxHost, is_synced: bool) {
        let arrival = match rx {
            RxHost::At(ns) => Some(ns),
            RxHost::Unusable => Some(host_now),
            RxHost::Implausible => None,
        };
        if is_synced {
            if self.synced_mode == SyncedMode::Anchor {
                if self.needs_anchor(device_ns, host_now) {
                    self.anchor = Some((device_ns, arrival.unwrap_or(host_now)));
                }
                self.last_synced = Some(device_ns);
            }
        } else if self.unsynced_mode == UnsyncedMode::MinOffset {
            let sample = match arrival {
                Some(ns) => Some(ns),
                // Nothing better yet: the cycle's host time, as a last resort.
                None if self.estimate.is_none() => Some(host_now),
                None => None,
            };
            if let Some(host_ns) = sample {
                self.estimate = Some(self.filter.update(device_ns, host_ns));
            }
        }
    }

    /// Map one packet with what has been [`observe`](Self::observe)d so far:
    /// `device_ns` plus the anchor or the current `min_offset` estimate (or
    /// `host_now` in the `host_now` modes), clamped monotonic.
    pub(crate) fn map_observed(&mut self, device_ns: u64, host_now: u64, is_synced: bool) -> u64 {
        let mapped_ns = if is_synced {
            match self.synced_mode {
                SyncedMode::Anchor => {
                    let anchor = *self.anchor.get_or_insert((device_ns, host_now));
                    // A packet from before a step back in the same batch would
                    // land far in the future, and the clamp would hold it there.
                    match Self::from_anchor(anchor, device_ns) {
                        t if t > host_now.saturating_add(CLOCK_STEP_NS) => host_now,
                        t => t,
                    }
                }
                SyncedMode::Passthrough => device_ns,
                SyncedMode::HostNow => return host_now,
            }
        } else {
            match self.unsynced_mode {
                UnsyncedMode::HostNow => return host_now,
                UnsyncedMode::MinOffset => match self.estimate {
                    Some(offset) => (i128::from(device_ns) + i128::from(offset))
                        .clamp(0, i128::from(u64::MAX)) as u64,
                    None => host_now,
                },
            }
        };
        // Only a step back of the device stamp itself is a glitch: a mapped
        // value can also fall back because the offset estimate improved.
        let max = &mut self.max_device[usize::from(is_synced)];
        let device_back = max.is_some_and(|m| device_ns < m);
        *max = Some(max.map_or(device_ns, |m| m.max(device_ns)));
        if mapped_ns < self.last_ns && device_back {
            self.backward_glitches += 1;
        }
        self.last_ns = mapped_ns.max(self.last_ns);
        self.last_ns
    }

    /// Number of backwards device-clock steps the monotonic clamp has absorbed.
    #[must_use]
    pub fn backward_glitches(&self) -> u64 {
        self.backward_glitches
    }

    /// Whether the mapper has anchored on a synced packet yet.
    #[must_use]
    pub fn is_anchored(&self) -> bool {
        self.anchor.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t(ns: u64) -> u64 {
        ns
    }

    #[test]
    fn unsynced_passes_host_time_through_and_never_anchors() {
        let mut c = DeviceClock::new();
        // Device timestamps are wild, but unsynced → we just echo host_now.
        assert_eq!(c.map(999_999, t(1_000), false), t(1_000));
        assert_eq!(c.map(0, t(2_000), false), t(2_000));
        assert!(!c.is_anchored(), "unsynced packets must not anchor");
        assert_eq!(c.backward_glitches(), 0);
    }

    #[test]
    fn synced_anchors_then_maps_by_device_delta() {
        let mut c = DeviceClock::new();
        // First synced packet anchors: device 5_000 ↔ host 100_000.
        assert_eq!(c.map(5_000, t(100_000), true), t(100_000));
        assert!(c.is_anchored());
        // +2_000 device ns → +2_000 host ns from the anchor.
        assert_eq!(c.map(7_000, t(100_500), true), t(102_000));
        assert_eq!(c.map(8_000, t(100_700), true), t(103_000));
        assert_eq!(
            c.backward_glitches(),
            0,
            "forward-only sequence, no glitches"
        );
    }

    #[test]
    fn backwards_device_step_is_clamped_and_counted() {
        let mut c = DeviceClock::new();
        c.map(10_000, t(0), true); // anchor
        let a = c.map(20_000, t(0), true); // +10_000
        let b = c.map(15_000, t(0), true); // device jumped back 5_000
        assert_eq!(a, t(10_000));
        assert_eq!(b, t(10_000), "clamped: never goes below the prior value");
        assert_eq!(c.backward_glitches(), 1);
    }

    #[test]
    fn saturates_instead_of_overflowing_on_extreme_input() {
        let mut c = DeviceClock::new();
        c.map(0, t(u64::MAX - 10), true); // anchor near the top of the range
        // A huge forward device delta saturates rather than wrapping.
        let r = c.map(u64::MAX, t(u64::MAX - 5), true);
        assert_eq!(r, t(u64::MAX));
        assert_eq!(c.backward_glitches(), 0);
    }

    #[test]
    fn passthrough_uses_device_stamp_and_clamps() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Passthrough,
            UnsyncedMode::HostNow,
            MinOffsetFilter::default(),
        );
        assert_eq!(c.map(5_000, t(1), true), t(5_000));
        assert_eq!(c.map(6_000, t(2), true), t(6_000));
        assert_eq!(c.map(5_500, t(3), true), t(6_000), "clamped");
        assert_eq!(c.backward_glitches(), 1);
        assert!(!c.is_anchored(), "passthrough never anchors");
        // Unsynced still host_now.
        assert_eq!(c.map(1, t(42), false), t(42));
    }

    #[test]
    fn synced_host_now_ignores_the_device_stamp() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::HostNow,
            UnsyncedMode::HostNow,
            MinOffsetFilter::default(),
        );
        assert_eq!(c.map(5_000, t(9), true), t(9));
        assert_eq!(c.map(6_000, t(3), true), t(3), "not clamped, like unsynced");
        assert!(!c.is_anchored());
        assert_eq!(c.backward_glitches(), 0);
    }

    #[test]
    fn min_offset_maps_unsynced_by_the_minimum_observed_delay() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Anchor,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::new(1_000_000_000, 0),
        );
        // True offset 1_000_000; delays 300, 0, 500 ns.
        assert_eq!(
            c.map_with_rx(10_000, t(0), Some(1_010_300), false),
            t(1_010_300)
        );
        assert_eq!(
            c.map_with_rx(20_000, t(0), Some(1_020_000), false),
            t(1_020_000)
        );
        // The later, delayed packet is placed by the best (zero-delay) offset.
        assert_eq!(
            c.map_with_rx(30_000, t(0), Some(1_030_500), false),
            t(1_030_000)
        );
        // Without a receive time, host_now feeds the filter.
        assert_eq!(
            c.map_with_rx(40_000, t(1_040_000), None, false),
            t(1_040_000)
        );
    }

    #[test]
    fn min_offset_filter_window_forgets_an_old_low_outlier() {
        // 0 ppm drift, 800 ns window → 100 ns buckets.
        let mut f = MinOffsetFilter::new(800, 0);
        assert_eq!(f.update(0, 100), 100); // offset 100 (an outlier low)
        assert_eq!(f.update(0, 300), 100); // offset 300
        // ≥ 8 buckets later the 100 sample has left the window.
        assert_eq!(f.update(0, 1_200), 1_200);
        // Offset 1_150 — lower, adopted at once.
        assert_eq!(f.update(100, 1_250), 1_150);
    }

    #[test]
    fn min_offset_filter_ages_old_minima_by_the_drift_allowance() {
        // 1000 ppm (exaggerated) over a 10 s window.
        let mut f = MinOffsetFilter::new(10_000_000_000, 1_000);
        f.update(0, 1_000_000_000); // offset 1e9 at t_rel 0
        // 1.005 s later the clocks may have drifted ≤ 1.005 ms apart, so the old
        // sample bounds the offset by 1e9 + 1.005e6 — tighter than the noisy
        // fresh sample (offset 1.005e9).
        assert_eq!(f.update(1_000_000_000, 2_005_000_000), 1_001_005_000);
    }

    #[test]
    fn rx_stamp_to_host_converts_by_age_and_rejects_implausible() {
        assert_eq!(rx_stamp_to_host(9_000, 10_000, 50_000), Some(49_000));
        // A stamp after the reading keeps its distance (signed age).
        assert_eq!(rx_stamp_to_host(10_500, 10_000, 50_000), Some(50_500));
        let wall = 10_000_000_000;
        assert_eq!(
            rx_stamp_to_host(wall + MAX_RX_FUTURE_NS, wall, 50_000),
            Some(50_000 + MAX_RX_FUTURE_NS)
        );
        assert_eq!(
            rx_stamp_to_host(wall + MAX_RX_FUTURE_NS + 1, wall, 50_000),
            None
        );
        // Older than the IMU ring holds (1.28 s) is still believed; beyond the
        // limit it is not.
        assert_eq!(
            rx_stamp_to_host(wall - 1_500_000_000, wall, 5_000_000_000),
            Some(3_500_000_000)
        );
        assert_eq!(
            rx_stamp_to_host(wall - DEFAULT_RX_MAX_AGE_NS - 1, wall, 9_000_000_000),
            None
        );
    }

    /// An implausible stamp is no evidence: once the filter has an estimate the
    /// packet maps by it, and it neither drags the mapping to host now nor
    /// counts as a device-clock step (finding 5).
    #[test]
    fn implausible_stamps_map_by_the_estimate_and_feed_nothing() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Anchor,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::new(2_000_000_000, 0),
        );
        // Before any estimate the cycle's time is the last resort.
        assert_eq!(
            c.map_rx(1_000, t(5_000), RxHost::Implausible, false),
            t(5_000)
        );
        assert_eq!(
            c.map_rx(2_000, t(9_000), RxHost::At(6_000), false),
            t(6_000)
        );
        // Host now (99_000) would put this packet far later; the estimate (4_000)
        // keeps it at device + 4_000.
        assert_eq!(
            c.map_rx(3_000, t(99_000), RxHost::Implausible, false),
            t(7_000)
        );
        assert_eq!(
            c.map_rx(4_000, t(99_000), RxHost::At(8_000), false),
            t(8_000)
        );
        assert_eq!(c.backward_glitches(), 0);
    }

    /// An improving `min_offset` estimate can pull a mapped value back; the
    /// clamp holds it, but only a device stamp going back counts as a glitch.
    #[test]
    fn only_device_steps_back_count_as_glitches() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Anchor,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::new(2_000_000_000, 0),
        );
        assert_eq!(c.map_rx(1_000, t(0), RxHost::At(11_000), false), t(11_000));
        // Offset 10_000 → 5_000: mapped 7_000 < 11_000, clamped, not a glitch.
        assert_eq!(c.map_rx(2_000, t(0), RxHost::At(7_000), false), t(11_000));
        assert_eq!(c.backward_glitches(), 0);
        // The device stamp itself goes back: a glitch.
        assert_eq!(c.map_rx(1_500, t(0), RxHost::At(6_500), false), t(11_000));
        assert_eq!(c.backward_glitches(), 1);
    }

    /// A batch observes all its packets, then maps each with the final
    /// estimate: spaced exactly by the device stamps, the last at its arrival.
    #[test]
    fn observing_a_batch_first_spaces_it_by_the_device_stamps() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Anchor,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::default(),
        );
        let now = t(1_000_000_000);
        let devices = [100_000u64, 580_000, 1_060_000];
        for d in devices {
            c.observe(d, now, RxHost::Unusable, false);
        }
        let mapped: Vec<u64> = devices
            .iter()
            .map(|&d| c.map_observed(d, now, false))
            .collect();
        assert_eq!(mapped, vec![999_040_000, 999_520_000, 1_000_000_000]);
    }

    #[test]
    fn anchor_is_taken_at_the_receive_time() {
        let mut c = DeviceClock::new();
        assert!(c.wants_rx(0, 0, true) && !c.wants_rx(0, 0, false));
        assert_eq!(
            c.map_rx(5_000, t(900_000), RxHost::At(500_000), true),
            t(500_000)
        );
        assert!(
            !c.wants_rx(7_000, t(900_100), true),
            "anchored: no receive time needed"
        );
        assert_eq!(
            c.map_rx(7_000, t(900_100), RxHost::Unusable, true),
            t(502_000)
        );
    }

    #[test]
    fn rx_timebase_converts_each_stamp_kind_in_its_own_clock() {
        let live = RxTimebase {
            live: true,
            ..RxTimebase::default()
        };
        let now = t(5_000_000_000);
        // A software stamp taken just now is placed (by its age) near host now.
        let RxHost::At(sw) = live.to_copper(
            Some(RxStamp::software(wall_now_ns())),
            None,
            now,
            wall_now_ns,
        ) else {
            panic!("fresh software stamp");
        };
        assert!(sw <= now && now - sw < 1_000_000_000);
        // One older than the limit is implausible.
        assert_eq!(
            live.to_copper(Some(RxStamp::thread(1)), None, now, wall_now_ns),
            RxHost::Implausible
        );
        // A hardware stamp is not in copper time unless configured so.
        assert_eq!(
            live.to_copper(Some(RxStamp::hardware(42)), None, now, wall_now_ns),
            RxHost::Unusable
        );
        let hw_copper = RxTimebase {
            hardware_is_copper: true,
            ..live
        };
        assert_eq!(
            hw_copper.to_copper(Some(RxStamp::hardware(42)), None, now, wall_now_ns),
            RxHost::At(42)
        );
        assert_eq!(
            live.to_copper(None, None, now, wall_now_ns),
            RxHost::Unusable
        );
        // Replayed stamps: placed by the paced replay's lag, else unusable.
        let replay = RxTimebase::default();
        let old = Some(RxStamp::software(7));
        assert_eq!(
            replay.to_copper(old, Some(1_000), now, wall_now_ns),
            RxHost::At(4_999_999_000)
        );
        assert_eq!(
            replay.to_copper(old, None, now, wall_now_ns),
            RxHost::Unusable,
            "unpaced replay"
        );
    }

    /// A batch reads the wall clock once, before its drain; a datagram the
    /// kernel stamped during the drain is *later* than that reading. It must
    /// map to its true arrival (no early bias), and a `min_offset` clock fed
    /// such samples must land on the true offset (finding 4).
    #[test]
    fn stamps_after_the_cycle_reading_keep_their_true_offset() {
        let live = RxTimebase {
            live: true,
            ..RxTimebase::default()
        };
        let (wall, now) = (1_700_000_000_000_000_000u64, 50_000_000_000u64);
        for after in [15_000u64, 5_000_000] {
            assert_eq!(
                live.to_copper(Some(RxStamp::software(wall + after)), None, t(now), || wall),
                RxHost::At(now + after),
                "stamped {after} ns after the reading"
            );
        }
        // True offset 1 s: each packet arrives (zero delay) at device + 1 s, all
        // after the cycle's reading at `now`.
        let offset = 1_000_000_000u64;
        let mut c = DeviceClock::with_modes(
            SyncedMode::Anchor,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::new(2_000_000_000, 0),
        );
        for i in 0..20u64 {
            let device = now - offset + 15_000 + i * 480_000;
            let arrival = device + offset;
            let rx = Some(RxStamp::software(wall + (arrival - now)));
            let mapped = c.map_rx(
                device,
                t(now),
                live.to_copper(rx, None, t(now), || wall),
                false,
            );
            assert_eq!(mapped, t(arrival), "packet {i}");
        }
    }

    /// Recorded on a Mid-360 when PTP came on: it reports sync, and about a
    /// second later its clock jumps from time since boot to the master's time.
    const BOOT_NS: u64 = 38_769_480_781_940;
    const EPOCH_NS: u64 = 1_797_992_320_252_506_222;
    const PACKET_NS: u64 = 480_000;

    #[test]
    fn anchor_follows_a_clock_step_after_sync() {
        for (before, after) in [(BOOT_NS, EPOCH_NS), (EPOCH_NS, BOOT_NS)] {
            let mut c = DeviceClock::new();
            let mut host = 5_000_000_000;
            for start in [before, after] {
                for i in 0..2_000 {
                    host += PACKET_NS;
                    assert_eq!(c.map(start + i * PACKET_NS, host, true), host);
                }
            }
            assert_eq!(c.backward_glitches(), 0);
        }
    }

    #[test]
    fn a_step_inside_a_batch_never_maps_into_the_future() {
        for (before, after) in [(BOOT_NS, EPOCH_NS), (EPOCH_NS, BOOT_NS)] {
            let mut c = DeviceClock::new();
            let now = 5_000_000_000;
            assert_eq!(c.map(before, now - 10_000_000, true), now - 10_000_000);
            let batch = [before + PACKET_NS, after, after + PACKET_NS];
            for (i, d) in (0u64..).zip(batch) {
                let arrival = RxHost::At(now - 3_000_000 + i * PACKET_NS);
                c.observe(d, now, arrival, true);
            }
            for d in batch {
                assert!(c.map_observed(d, now, true) <= now);
            }
            let next = now + 10_000_000;
            assert!(c.map(after + 20 * PACKET_NS, next, true) <= next);
        }
    }

    /// Packets that waited in a queue, or were lost there, are no clock step.
    #[test]
    fn a_stalled_loop_does_not_move_the_anchor() {
        let mut c = DeviceClock::new();
        assert_eq!(c.map(EPOCH_NS, 1_000_000_000, true), 1_000_000_000);
        // 3 s later: the queue holds the first second, the rest was dropped.
        let now = 4_000_000_000;
        for i in 1..2_000 {
            let t = i * PACKET_NS;
            assert_eq!(c.map(EPOCH_NS + t, now, true), 1_000_000_000 + t);
        }
        assert_eq!(c.map(EPOCH_NS + 3_000_000_000, now, true), now);
    }
}
