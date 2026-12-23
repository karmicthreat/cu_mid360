//! Device-clock → host-clock mapping (pure, no I/O).
//!
//! The Mid-360 stamps each packet with a device timestamp (`timestamp_ns`). When
//! the device is disciplined by PTP/GPS that timestamp is meaningful wall-clock
//! time; otherwise it is just nanoseconds since power-on. [`DeviceClock`] maps a
//! device timestamp onto the host clock (any monotonic
//! nanosecond clock; Copper's in the tasks) with a **monotonic clamp**, so downstream consumers never see time run backwards.
//!
//! Two config-selected choices:
//!
//! * **Synced** packets ([`SyncedMode`]):
//!   * `min_offset` (default; also both batch tasks' default) — as for unsynced
//!     packets below.
//!   * `passthrough` — the device stamp is already in the copper timebase (the
//!     lidar and the copper clock follow the same PTP master), so it is used as
//!     it is. While it cannot be (see [`DeviceClock::passthrough_refused`]), the
//!     packet is mapped as with `min_offset`: a Mid-360 reports PTP sync about a
//!     second before its clock jumps from time since boot to the master's time.
//!   * `wall_clock` — the device stamp is this computer's wall clock (a PTP
//!     service here serves it to the lidar). It is moved by the difference
//!     between the wall clock and the host clock, read together, so no delay
//!     enters. The estimate of `min_offset` checks it, and is used instead while
//!     the two do not agree.
//!   * `host_now` — ignore the device stamp and use host time (the plain IMU
//!     task's default; in a batch, every packet gets the cycle's time).
//! * **Unsynced** packets ([`UnsyncedMode`]):
//!   * `host_now` (default) — the host clock at processing time.
//!   * `min_offset` (the batch tasks' default) — `device_ns + offset`, where
//!     the offset follows the smallest (receive time − device time), with the
//!     measured difference between the two clock rates taken out. The receive
//!     time is the packet's receive stamp converted to host time when present,
//!     else host now; an implausible stamp feeds nothing once there is an
//!     estimate. Packets are spaced by their own device stamps.
//!
//! The offset belongs to the lidar, not to the stream: the point and IMU tasks of
//! an application share it, whatever mode each uses. When the lidar's clock
//! steps, the offset starts over.
//!
//! Every mapped (non-`host_now`) value goes through the same non-decreasing
//! clamp, which counts the device-stamp steps back it absorbs
//! ([`DeviceClock::backward_glitches`]).
//! All times are `u64` nanoseconds.

use std::net::{IpAddr, Ipv4Addr};

use crate::ingest::{RxStamp, RxStampKind};
use crate::offset::{CLOCK_STEP_NS, Evidence, SharedOffsets, WallCheck};

/// How a **synced** (PTP/GPS) packet's device stamp is mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum SyncedMode {
    /// Device stamp plus the lidar's estimated host − device offset (default).
    /// `anchor`, its former name in a configuration, is still accepted.
    #[default]
    #[cfg_attr(feature = "copper", serde(alias = "anchor"))]
    MinOffset,
    /// Use the device stamp as copper time directly (still clamped monotonic).
    Passthrough,
    /// The device stamp is this computer's wall clock, served to the lidar over
    /// PTP: device stamp plus host − wall time, checked against the estimate.
    WallClock,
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
    /// Device stamp plus the lidar's estimated host − device offset.
    MinOffset,
}

/// How a packet's host time was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        cu29::bincode::Encode,
        cu29::bincode::Decode
    )
)]
pub enum TimeSource {
    /// The host clock at processing.
    #[default]
    HostNow,
    /// The lidar's stamp plus the offset estimated from arrivals.
    Estimate,
    /// The lidar's stamp as it is (`passthrough`).
    Device,
    /// The lidar's stamp plus host − wall time (`wall_clock`).
    WallClock,
}

/// Default largest difference between the wall clock and the estimate at which
/// `wall_clock` uses the wall clock: 1 ms.
pub const DEFAULT_WALL_CLOCK_LIMIT_NS: u64 = 1_000_000;

/// For [`DeviceClock::set_wall_offset`], with the two clocks' readings in ns:
/// host − wall time, ns, from the tightest of a few pairs of readings: wrong by
/// at most half the time the pair took.
#[must_use]
pub fn host_minus_wall(host: impl Fn() -> u64, wall: impl Fn() -> u64) -> i64 {
    const TRIES: usize = 10;
    const TIGHT_NS: u64 = 1_000;
    let mut best = (u64::MAX, 0);
    for _ in 0..TRIES {
        let before = host();
        let wall = wall();
        let width = host().saturating_sub(before);
        if width < best.0 {
            let middle = i128::from(before) + i128::from(width / 2);
            best = (width, saturate_i64(middle - i128::from(wall)));
        }
        if width <= TIGHT_NS {
            break;
        }
    }
    best.1
}

/// Default [`MinOffsetFilter`] window: 2 s.
pub const DEFAULT_MIN_OFFSET_WINDOW_NS: u64 = 2_000_000_000;
/// Default [`MinOffsetFilter`] drift allowance: 50 ppm (crystal oscillators are
/// typically within ±50 ppm; the two captures in this repo show < 15 ppm).
pub const DEFAULT_MIN_OFFSET_DRIFT_PPM: u32 = 50;

/// Number of sub-windows (buckets) the sliding window is split into.
const MIN_OFFSET_BUCKETS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Largest offset between the lidar's clock and copper's at which `passthrough`
/// takes the lidar's time as copper's: the lidar at most 100 ms ahead (a packet
/// cannot arrive before it was stamped) and at most 1 s behind (its delay).
const PASSTHROUGH_OFFSET_NS: std::ops::RangeInclusive<i64> =
    -(CLOCK_STEP_NS as i64)..=1_000_000_000;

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
    /// Whether converting this stamp takes a reading of the wall clock.
    pub(crate) fn uses_wall_clock(self, rx: Option<RxStamp>) -> bool {
        self.live && rx.is_some_and(|rx| rx.kind != RxStampKind::Hardware)
    }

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

/// Notices when the wall clock was set, or when a task was held up between
/// reading it and copper's: receive stamps from before then cannot be converted
/// with the readings after it.
#[cfg_attr(
    not(feature = "copper"),
    allow(dead_code, reason = "used by the Copper tasks")
)]
#[derive(Debug, Default)]
pub(crate) struct WallWatch {
    /// The latest paired readings: copper time and wall time, ns.
    last: Option<(u64, u64)>,
    stepped: bool,
}

#[cfg_attr(
    not(feature = "copper"),
    allow(dead_code, reason = "used by the Copper tasks")
)]
impl WallWatch {
    /// Whether the two clocks moved apart since the previous pair by more than
    /// 100 µs and 1 % of the time between: more than any difference in rate.
    pub(crate) fn stepped(&mut self, host_now: u64, wall_now: u64) -> bool {
        match self.last {
            Some((host, _)) if host == host_now => return self.stepped,
            Some((host, wall)) => {
                let host = i128::from(host_now) - i128::from(host);
                let wall = i128::from(wall_now) - i128::from(wall);
                self.stepped = (wall - host).abs() > 100_000 + host.abs() / 100;
            }
            None => {}
        }
        self.last = Some((host_now, wall_now));
        self.stepped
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
/// time, monotonically. No I/O, no logging.
///
/// Mapping a packet is two steps, which a batch task runs as two passes:
/// *observe* every packet of the batch (feeding the lidar's offset), then *map*
/// each (device stamp plus the offset). So every packet of a batch is placed with
/// the same offset, spaced by its own lidar stamp.
#[derive(Debug)]
pub struct DeviceClock {
    synced_mode: SyncedMode,
    unsynced_mode: UnsyncedMode,
    /// The offsets, shared with the other tasks that read the same lidar.
    offsets: SharedOffsets,
    /// Where the packets come from.
    lidar: IpAddr,
    /// Device stamp of the latest packet observed.
    last_device: Option<u64>,
    /// Host − device as of that packet, ns.
    offset: Option<i64>,
    /// Last value returned for a mapped packet, for the monotonic clamp.
    last_ns: u64,
    /// Highest device stamp mapped so far, per sync state (unsynced, synced):
    /// a stamp below it is a device-clock step back.
    max_device: [Option<u64>; 2],
    /// How many times the clamp suppressed a backwards device step. Surfaced to
    /// the health/observability layer; the task rate-limits any warning.
    backward_glitches: u64,
    passthrough_refused: u64,
    /// The packets come from a stream that can wait in the lidar.
    can_wait: bool,
    /// Host − wall time of this cycle, ns; `None` when there is no wall clock to
    /// speak of (a replay).
    wall_offset: Option<i64>,
    wall_limit_ns: i64,
    wall_check: Option<WallCheck>,
    source: TimeSource,
    /// The latest packet mapped was synced.
    last_synced: bool,
}

impl Default for DeviceClock {
    fn default() -> Self {
        Self::with_modes(
            SyncedMode::default(),
            UnsyncedMode::default(),
            MinOffsetFilter::default(),
        )
    }
}

impl DeviceClock {
    /// A fresh mapper with the default modes (`min_offset`, `host_now`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A mapper with explicit modes and the `min_offset` filter to use.
    #[must_use]
    pub fn with_modes(synced: SyncedMode, unsynced: UnsyncedMode, filter: MinOffsetFilter) -> Self {
        Self::with_offsets(synced, unsynced, SharedOffsets::private(filter))
    }

    pub(crate) fn with_offsets(
        synced_mode: SyncedMode,
        unsynced_mode: UnsyncedMode,
        offsets: SharedOffsets,
    ) -> Self {
        Self {
            synced_mode,
            unsynced_mode,
            offsets,
            lidar: Ipv4Addr::UNSPECIFIED.into(),
            last_device: None,
            offset: None,
            last_ns: 0,
            max_device: [None; 2],
            backward_glitches: 0,
            passthrough_refused: 0,
            can_wait: true,
            wall_offset: None,
            wall_limit_ns: saturate_i64(i128::from(DEFAULT_WALL_CLOCK_LIMIT_NS)),
            wall_check: None,
            source: TimeSource::HostNow,
            last_synced: false,
        }
    }

    /// Set the largest difference between the wall clock and the estimate at
    /// which `wall_clock` uses the wall clock.
    #[must_use]
    pub fn with_wall_limit(mut self, limit_ns: u64) -> Self {
        self.wall_limit_ns = saturate_i64(i128::from(limit_ns));
        self
    }

    /// Whether [`set_wall_offset`](Self::set_wall_offset) is of use.
    pub(crate) fn uses_wall_clock(&self) -> bool {
        self.synced_mode == SyncedMode::WallClock
    }

    /// For `wall_clock`: host − wall time now, ns. Set it every cycle, before the
    /// cycle's packets; without it the estimate is used.
    pub fn set_wall_offset(&mut self, host_minus_wall_ns: Option<i64>) {
        self.wall_offset = host_minus_wall_ns;
    }

    /// How the latest packet's time was made.
    #[must_use]
    pub fn time_source(&self) -> TimeSource {
        self.source
    }

    /// `wall_clock`: how much later the wall clock puts the packets than the
    /// estimate does, ns. A small negative value is the smallest delay. `None`
    /// for a lidar that is not synced.
    #[must_use]
    pub fn wall_difference_ns(&self) -> Option<i64> {
        self.wall_check
            .filter(|_| self.last_synced)
            .map(|c| c.difference_ns)
    }

    /// The address the next packets come from: which lidar's offset they use;
    /// and whether their stream can wait in the lidar (points).
    #[cfg_attr(
        not(feature = "copper"),
        allow(dead_code, reason = "used by the Copper tasks")
    )]
    pub(crate) fn set_lidar(&mut self, lidar: IpAddr, can_wait: bool) {
        self.lidar = lidar;
        self.can_wait = can_wait;
    }

    /// Map one packet's `device_ns` to host time, ns, given the host clock now
    /// (`host_now`) and whether the packet is clock-synced (PTP/GPS). Same as
    /// [`map_with_rx`](Self::map_with_rx) with no receive time.
    pub fn map(&mut self, device_ns: u64, host_now: u64, is_synced: bool) -> u64 {
        self.map_with_rx(device_ns, host_now, None, is_synced)
    }

    /// Map one packet's `device_ns` to host time, ns.
    ///
    /// Whatever the mode, the packet feeds the lidar's offset with `(device_ns,
    /// rx_host_ns or host_now)`. Then:
    ///
    /// * **`host_now`**: returns `host_now` unchanged and does **not** touch the
    ///   monotonic clamp.
    /// * **`min_offset`**: returns `device_ns + offset`, clamped.
    /// * **Synced, `passthrough`**: returns `device_ns`, clamped; or as
    ///   `min_offset` while the lidar's time cannot be copper's.
    /// * **Synced, `wall_clock`**: returns `device_ns` plus host − wall time
    ///   ([`set_wall_offset`](Self::set_wall_offset)), clamped; or as `min_offset`
    ///   while the two do not agree, and for 1 s after.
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
        self.observe(device_ns, host_now, rx);
        self.check_wall(host_now);
        self.map_observed(device_ns, host_now, is_synced)
    }

    /// Feed the lidar's offset with one packet's `(device_ns, arrival)`, without
    /// mapping it.
    ///
    /// The arrival is the receive time when there is one
    /// ([`RxHost::At`]), else `host_now` (an over-estimate the minimum filter
    /// drops once better samples exist). An implausible stamp
    /// ([`RxHost::Implausible`]) is no evidence: it feeds nothing once there is
    /// an estimate, so it cannot drag the mapping forward.
    pub(crate) fn observe(&mut self, device_ns: u64, host_now: u64, rx: RxHost) {
        let arrival = match rx {
            RxHost::At(ns) => Some(ns),
            RxHost::Unusable => Some(host_now),
            RxHost::Implausible => None,
        };
        let went_back = self
            .last_device
            .is_some_and(|last| last.saturating_sub(device_ns) > CLOCK_STEP_NS);
        self.last_device = Some(device_ns);
        self.offset = Some(self.offsets.update(
            self.lidar,
            Evidence {
                device_ns,
                arrival,
                host_now,
                went_back,
                can_wait: self.can_wait,
            },
        ));
    }

    /// Once the packets of a cycle are observed: may `wall_clock` use the wall
    /// clock for them?
    pub(crate) fn check_wall(&mut self, host_now: u64) {
        self.wall_check = match self.wall_offset {
            Some(offset) if self.uses_wall_clock() => {
                self.offsets
                    .check_wall(self.lidar, offset, self.wall_limit_ns, host_now)
            }
            _ => None,
        };
    }

    /// Map one packet with what has been [`observe`](Self::observe)d so far,
    /// clamped monotonic.
    pub(crate) fn map_observed(&mut self, device_ns: u64, host_now: u64, is_synced: bool) -> u64 {
        self.last_synced = is_synced;
        let passthrough = is_synced && self.synced_mode == SyncedMode::Passthrough;
        if is_synced && self.synced_mode == SyncedMode::HostNow
            || !is_synced && self.unsynced_mode == UnsyncedMode::HostNow
        {
            self.source = TimeSource::HostNow;
            return host_now;
        }
        let refused = passthrough
            && self
                .offset
                .is_some_and(|o| !PASSTHROUGH_OFFSET_NS.contains(&o));
        self.passthrough_refused += u64::from(refused);
        let wall = self
            .wall_offset
            .filter(|_| is_synced && self.wall_check.is_some_and(|c| c.agrees));
        let (source, offset) = if passthrough && !refused {
            (TimeSource::Device, 0)
        } else if let Some(offset) = wall {
            (TimeSource::WallClock, offset)
        } else {
            (TimeSource::Estimate, self.offset.unwrap_or(0))
        };
        self.source = source;
        let mapped_ns =
            (i128::from(device_ns) + i128::from(offset)).clamp(0, i128::from(u64::MAX)) as u64;
        // A packet from the other side of a clock step in the same batch can land
        // far in the future, and the clamp would hold every later one there.
        let mapped_ns = if mapped_ns > host_now.saturating_add(CLOCK_STEP_NS) {
            host_now
        } else {
            mapped_ns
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

    /// Number of packets `passthrough` mapped as `min_offset` instead, because
    /// the lidar's time was more than 100 ms ahead of the host's or more than 1 s
    /// behind it.
    #[must_use]
    pub fn passthrough_refused(&self) -> u64 {
        self.passthrough_refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t(ns: u64) -> u64 {
        ns
    }

    #[test]
    fn unsynced_passes_host_time_through() {
        let mut c = DeviceClock::new();
        // Device timestamps are wild, but unsynced → we just echo host_now.
        assert_eq!(c.map(999_999, t(1_000), false), t(1_000));
        assert_eq!(c.map(0, t(2_000), false), t(2_000));
        assert_eq!(c.backward_glitches(), 0);
    }

    /// `wall_clock` through what can happen to the lidar and to the wall clock.
    /// Packets are 5 ms apart and take 0.2 ms.
    fn wall_clock_run(set_ns: i64) -> Vec<(u64, TimeSource, i64)> {
        const MS: u64 = 1_000_000;
        const WALL_AHEAD: i64 = 1_800_000_000_000_000_000;
        let mut c = DeviceClock::with_modes(
            SyncedMode::WallClock,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::default(),
        );
        c.set_lidar(IpAddr::from([192, 168, 1, 3]), false);
        (0..3_200)
            .map(|n| {
                let at_ms = n * 5;
                let taken = (100_000 + at_ms) * MS;
                let set = |from_ms| if at_ms >= from_ms { set_ns } else { 0 };
                let on_ptp = (taken as i64 + WALL_AHEAD + set(12_000)) as u64;
                let (device, synced) = match at_ms {
                    // It starts again at 3 s, says that it is synced at 5 s, and
                    // its clock jumps at 6 s.
                    3_000..6_000 => ((at_ms - 2_990) * MS, at_ms >= 5_000),
                    _ => (on_ptp, true),
                };
                // The wall clock is set at 10 s; the lidar follows at 12 s.
                c.set_wall_offset(Some(-WALL_AHEAD - set(10_000)));
                let host = taken + MS / 5;
                let mapped = c.map_with_rx(device, host, None, synced);
                (at_ms, c.time_source(), mapped as i64 - taken as i64)
            })
            .collect()
    }

    #[test]
    fn a_lidar_restart_and_a_set_wall_clock_fall_back_and_return() {
        for set_ns in [
            50_000_000,
            -50_000_000,
            3_600_000_000_000,
            -3_600_000_000_000,
        ] {
            for (at_ms, source, error_ns) in wall_clock_run(set_ns) {
                let what = format!("{set_ns} at {at_ms} ms: {source:?}, {error_ns} ns");
                match at_ms {
                    1_000..3_000 | 7_000..10_000 | 15_500.. => {
                        assert_eq!((source, error_ns), (TimeSource::WallClock, 0), "{what}");
                    }
                    3_000..7_000 | 10_000..13_000 | 0..1_000 => {
                        assert_eq!(source, TimeSource::Estimate, "{what}");
                    }
                    _ => {}
                }
                // A step back of the lidar's clock by less than 100 ms takes up
                // to 0.4 s to be seen.
                if !(set_ns == -50_000_000 && (12_000..12_410).contains(&at_ms)) {
                    assert!((0..=250_000).contains(&error_ns), "{what}");
                }
            }
        }
    }

    #[test]
    fn synced_packets_are_spaced_by_the_device_stamps() {
        let mut c = DeviceClock::new();
        assert_eq!(c.map(5_000, t(100_000), true), t(100_000));
        // The second arrives with less delay than its spacing: a better offset.
        assert_eq!(c.map(7_000, t(102_500), true), t(102_000));
        assert_eq!(c.map(8_000, t(103_900), true), t(103_000));
        assert_eq!(c.backward_glitches(), 0, "forward-only sequence");
    }

    #[test]
    fn backwards_device_step_is_clamped_and_counted() {
        let mut c = DeviceClock::new();
        c.map(10_000, t(0), true);
        let a = c.map(20_000, t(10_000), true); // +10_000
        let b = c.map(15_000, t(10_000), true); // device jumped back 5_000
        assert_eq!(a, t(10_000));
        assert_eq!(b, t(10_000), "clamped: never goes below the prior value");
        assert_eq!(c.backward_glitches(), 1);
    }

    #[test]
    fn extreme_stamps_neither_overflow_nor_hold_later_times() {
        for mode in [SyncedMode::MinOffset, SyncedMode::Passthrough] {
            let mut c =
                DeviceClock::with_modes(mode, UnsyncedMode::HostNow, MinOffsetFilter::default());
            let now = t(5_000_000_000);
            for (i, d) in (0..).zip([1, u64::MAX, 0, u64::MAX, 7]) {
                let mapped = c.map(d, now + i, true);
                assert!(mapped <= now + i, "{mode:?}: stamp {d} mapped to {mapped}");
            }
            let mapped = c.map(1_000, now + 1_000, true);
            assert!(mapped.abs_diff(now + 1_000) < 10, "{mode:?}: {mapped}");
        }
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
        assert_eq!(c.backward_glitches(), 0);
    }

    #[test]
    fn min_offset_maps_unsynced_by_the_minimum_observed_delay() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::MinOffset,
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
            SyncedMode::MinOffset,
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
            SyncedMode::MinOffset,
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
            SyncedMode::MinOffset,
            UnsyncedMode::MinOffset,
            MinOffsetFilter::default(),
        );
        let now = t(1_000_000_000);
        let devices = [100_000u64, 580_000, 1_060_000];
        for d in devices {
            c.observe(d, now, RxHost::Unusable);
        }
        let mapped: Vec<u64> = devices
            .iter()
            .map(|&d| c.map_observed(d, now, false))
            .collect();
        assert_eq!(mapped, vec![999_040_000, 999_520_000, 1_000_000_000]);
    }

    #[test]
    fn synced_packets_are_placed_by_their_receive_time() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::MinOffset,
            UnsyncedMode::HostNow,
            MinOffsetFilter::new(2_000_000_000, 0),
        );
        assert_eq!(
            c.map_rx(5_000, t(900_000), RxHost::At(500_000), true),
            t(500_000)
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
            SyncedMode::MinOffset,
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
    fn mapping_follows_a_clock_step_after_sync() {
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
                c.observe(d, now, arrival);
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
    fn a_stalled_loop_does_not_move_the_offset() {
        let mut c = DeviceClock::new();
        assert_eq!(c.map(EPOCH_NS, 1_000_000_000, true), 1_000_000_000);
        // 1.5 s later: the queue holds the first half second, the rest was dropped.
        let now = 2_500_000_000;
        for i in 1..1_000 {
            let t = i * PACKET_NS;
            let mapped = c.map(EPOCH_NS + t, now, true);
            // 50 ppm of 1.5 s.
            assert!(mapped.abs_diff(1_000_000_000 + t) <= 75_000, "{mapped}");
        }
        let mapped = c.map(EPOCH_NS + 1_500_000_000, now, true);
        assert!(mapped.abs_diff(now) <= 75_000, "{mapped}");
    }

    #[test]
    fn a_wall_clock_step_is_noticed_for_one_pair_of_readings() {
        let mut w = WallWatch::default();
        let (mut host, mut wall) = (1_000_000_000, EPOCH_NS);
        let mut cycle = |w: &mut WallWatch, step: i64| {
            host += 10_000_000;
            // Rates 3,000 ppm apart.
            wall = (wall + 10_030_000).strict_add_signed(step);
            let first = w.stepped(host, wall);
            assert_eq!(first, w.stepped(host, wall), "every packet of a cycle");
            first
        };
        for (step, noticed) in [(0, false), (0, false), (530_000, true), (0, false)] {
            assert_eq!(cycle(&mut w, step), noticed);
        }
        assert!(cycle(&mut w, -530_000));
        assert!(!cycle(&mut w, 0));
    }

    /// Copper on the lidar's master clock, from before the lidar's clock has
    /// followed it: never the time since boot, never a time held by the clamp.
    #[test]
    fn passthrough_waits_for_the_lidar_to_be_on_coppers_clock() {
        let mut c = DeviceClock::with_modes(
            SyncedMode::Passthrough,
            UnsyncedMode::HostNow,
            MinOffsetFilter::default(),
        );
        let (mut now, delay) = (EPOCH_NS, 300_000);
        let hour = 3_600_000_000_000_i128;
        let mut run = |c: &mut DeviceClock, shift: i128, n: u64| {
            for _ in 0..n {
                now += PACKET_NS;
                let device = (i128::from(now) + shift) as u64;
                let mapped = c.map(device, now + delay, true);
                let want = if shift == 0 { now } else { now + delay };
                assert!(mapped.abs_diff(want) <= delay, "{mapped}, not {want}");
            }
        };
        run(&mut c, i128::from(BOOT_NS) - i128::from(EPOCH_NS), 2_000);
        assert_eq!(c.passthrough_refused(), 2_000);
        run(&mut c, 0, 100);
        run(&mut c, hour, 1);
        run(&mut c, 0, 100);
        assert_eq!(c.passthrough_refused(), 2_001);
    }
}
