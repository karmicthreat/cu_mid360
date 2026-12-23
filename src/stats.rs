//! Per-stream watchdog statistics (pure, no I/O, allocation-free).
//!
//! One [`StreamStatsAccumulator`] per stream (lidar points, IMU) counts what
//! the stream did over a window of host time (default ~1 s) and, when the window
//! closes, yields a [`Mid360StreamStats`] — counts, sequence events, sync state,
//! transit latency, device-stamp regularity, and a `breaches` bitmask of the
//! configured [`StatsLimits`] that were broken.
//!
//! Hot path: [`record`](StreamStatsAccumulator::record) is O(1) with fixed
//! state — no allocation, no logging. The transit median is computed from a
//! fixed 128-entry reservoir sample (see [`RESERVOIR`]); the only non-O(1) work
//! is one `select_nth_unstable` over that array when a window closes.

#[cfg(feature = "copper")]
use cu29::bincode::{Decode, Encode};
#[cfg(feature = "copper")]
use cu29::prelude::*;

use crate::ingest::{CaptureCounts, RxStamp, RxStampKind};
use crate::protocol::{Header, SeqEvent};
use crate::timebase::{saturate_i64, saturate_u32};

/// Default window length: 1 s of host time.
pub const DEFAULT_WINDOW_NS: u64 = 1_000_000_000;
/// Default tolerance on device-stamp spacing before a packet counts as a
/// `stamp_gap_error`: 100 µs. A healthy lidar's clock can step by 20 µs, and
/// sometimes 40 µs, between packets; a missing packet moves it by 480 µs.
pub const DEFAULT_STAMP_GAP_TOLERANCE_NS: u64 = 100_000;
/// Points per CartesianHigh packet on a healthy Mid-360.
pub const EXPECTED_DOT_NUM: u16 = 96;

/// Transit-median reservoir size. Design choice for the "approximate, bounded,
/// allocation-free" median: a uniform reservoir sample (Algorithm R, xorshift
/// PRNG) of the window's transit values, medianed at window close. Exact when a
/// window has ≤ 128 samples (the ~200 Hz IMU nearly so); for the ~2,083 pkt/s
/// point stream the median of 128 uniform samples has a rank error of about
/// ±4.4 percentile points (1σ). Chosen over P² because it is simpler to verify
/// and its error is purely statistical (no marker-interpolation bias on the
/// bursty, multi-modal arrival pattern a sensor on a moving vehicle shows).
pub const RESERVOIR: usize = 128;

/// `breaches` bit: `expect_synced` is set and an unsynced packet arrived.
pub const BREACH_NOT_SYNCED: u32 = 1 << 0;
/// `breaches` bit: a transit exceeded `max_transit_ns`.
pub const BREACH_TRANSIT: u32 = 1 << 1;
/// `breaches` bit: transit max − min exceeded `max_transit_spread_ns`.
pub const BREACH_TRANSIT_SPREAD: u32 = 1 << 2;
/// `breaches` bit: more than `max_lost_per_window` packets were lost.
pub const BREACH_LOST: u32 = 1 << 3;
/// `breaches` bit: fewer than `min_packets_per_window` packets arrived.
pub const BREACH_LOW_RATE: u32 = 1 << 4;
/// `breaches` bit (batch tasks, always on): the copper loop drains the stream
/// more slowly than it arrives — the backlog grew for several cycles in a row
/// or reached half the capture ring — so the ring will overwrite (counted in
/// `ring_dropped`) unless the loop speeds up. A batch takes at most 64
/// datagrams, so the minimum loop rate is the stream's rate / 64: ≈ 33 Hz for
/// the ~2,083 pkt/s point stream, ≈ 3.1 Hz for the 200 Hz IMU.
pub const BREACH_SLOW_LOOP: u32 = 1 << 5;

/// Watchdog limits; every one is off (`false`/`None`) by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatsLimits {
    /// Every packet is expected to carry a PTP/GPS-synced stamp.
    pub expect_synced: bool,
    /// Max allowed transit (receive stamp − device stamp), ns.
    pub max_transit_ns: Option<u64>,
    /// Max allowed transit spread (max − min) within a window, ns.
    pub max_transit_spread_ns: Option<u64>,
    /// Max allowed lost packets per window.
    pub max_lost_per_window: Option<u64>,
    /// Min expected packets per window.
    pub min_packets_per_window: Option<u64>,
}

impl StatsLimits {
    /// Whether any limit is set (so a watch is worth keeping without a
    /// statistics output).
    #[must_use]
    pub fn any(&self) -> bool {
        *self != Self::default()
    }
}

/// One window of stream statistics. The batch tasks emit it as their
/// second output, once per window.
///
/// Transit fields are `receive stamp − device stamp` in ns, present only when
/// receive stamps are (`transit_samples > 0`), and taken from one stamp kind per
/// window ([`transit_kind`](Self::transit_kind): the first stamp's kind; other
/// kinds and unstamped datagrams are counted in `transit_skipped`). They are a
/// *latency* only when the device and the receive clock share an epoch
/// (PTP-synced lidar + PTP-disciplined host/NIC); for an unsynced lidar they are
/// a large constant (receive clock − device uptime) whose **spread** is still
/// meaningful.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "copper",
    derive(serde::Serialize, serde::Deserialize, Encode, Decode, Reflect)
)]
pub struct Mid360StreamStats {
    /// Host (copper) time the window opened, ns.
    pub window_start_ns: u64,
    /// Host (copper) time the window closed, ns.
    pub window_end_ns: u64,
    /// Parseable packets received in the window.
    pub packets: u32,
    /// Points (lidar) or IMU samples, summed from the headers' `dot_num`.
    pub points: u32,
    /// Packets lost, from `udp_cnt` gaps.
    pub lost: u32,
    /// Duplicate `udp_cnt`s.
    pub duplicate: u32,
    /// Reordered (old) `udp_cnt`s.
    pub reordered: u32,
    /// Packets with a PTP/GPS-synced `time_type`.
    pub synced_packets: u32,
    /// Packets with any other `time_type`.
    pub unsynced_packets: u32,
    /// Receive-stamp kind the transit fields were taken from (`None` when no
    /// packet in the window carried a stamp).
    pub transit_kind: Option<RxStampKind>,
    /// Packets that carried a stamp of `transit_kind` (transit samples).
    pub transit_samples: u32,
    /// Packets left out of the transit fields: no receive stamp, or a stamp of
    /// another kind than `transit_kind`.
    pub transit_skipped: u32,
    /// Min transit, ns (0 when `transit_samples == 0`).
    pub transit_min_ns: i64,
    /// Approximate median transit, ns (see [`RESERVOIR`]).
    pub transit_median_ns: i64,
    /// Max transit, ns.
    pub transit_max_ns: i64,
    /// Consecutive in-order packets whose device stamp went backwards.
    pub stamp_backward: u32,
    /// Consecutive in-order packets whose stamp spacing differs from the nominal
    /// spacing by more than the tolerance (skipped when the header's
    /// `time_interval` is 0, as on the IMU stream).
    pub stamp_gap_errors: u32,
    /// Packets whose `dot_num` is not 96 (lidar only; always 0 for the IMU).
    pub dot_num_other: u32,
    /// Min header `time_interval`, ns (0 when no packets).
    pub time_interval_min_ns: u32,
    /// Max header `time_interval`, ns.
    pub time_interval_max_ns: u32,
    /// Min spacing between consecutive in-order device stamps with no loss
    /// between them, ns (0 when the window has fewer than two such packets).
    /// Nothing is assumed about the spacing: on the IMU stream it is the real
    /// sample interval (4.2–5.9 ms around 5 ms on a moving vehicle).
    pub stamp_interval_min_ns: u32,
    /// Max of that spacing, ns.
    pub stamp_interval_max_ns: u32,
    /// Jitter of that spacing: its standard deviation over the window, ns.
    pub stamp_interval_jitter_ns: u32,
    /// Datagrams overwritten in the capture ring before the task read them
    /// (capture thread or buffered replay only).
    pub ring_dropped: u32,
    /// Datagrams the kernel dropped on a full socket buffer (`SO_RXQ_OVFL`;
    /// capture thread on Linux only).
    pub kernel_dropped: u32,
    /// Datagrams refused: short, of another data type, larger than a ring slot
    /// or unparseable — by the capture thread or a batch task. (A single-packet
    /// task flags its own refusals in the message status instead; it still
    /// counts a parseable wrong-type packet in `packets`.)
    pub rejected: u32,
    /// `BREACH_*` bits of the limits broken in this window, plus
    /// [`BREACH_SLOW_LOOP`] from a batch task whose loop is too slow.
    pub breaches: u32,
}

/// Nominal device-stamp spacing to the *next* packet: the packet's span plus
/// one point period (the next packet's first point follows the last point by
/// one period) — e.g. 475 µs + 5 µs = 480 µs for 96 points. Real spacing is
/// that, or a little more (see [`DEFAULT_STAMP_GAP_TOLERANCE_NS`]). `None` when the header gives no span (`time_interval == 0`).
fn nominal_spacing_ns(h: &Header) -> Option<u64> {
    let span = h.time_interval_ns();
    if span == 0 {
        return None;
    }
    Some(if h.dot_num >= 2 {
        span + h.point_step_ns()
    } else {
        span
    })
}

/// Accumulates one stream's statistics; see the module docs.
#[derive(Debug, Clone)]
pub struct StreamStatsAccumulator {
    window_ns: u64,
    gap_tolerance_ns: u64,
    expect_dot_num: Option<u16>,
    limits: StatsLimits,
    window_start: Option<u64>,
    cur: Mid360StreamStats,
    /// Previous in-order packet: `(device stamp, nominal spacing to next)`.
    prev: Option<(u64, Option<u64>)>,
    reservoir: [i64; RESERVOIR],
    res_len: usize,
    res_seen: u64,
    rng: u64,
    /// Stamp-interval count, sum and sum of squares (ns, ns²) this window.
    iv_n: u64,
    iv_sum: u128,
    iv_sumsq: u128,
}

impl StreamStatsAccumulator {
    /// A new accumulator. `expect_dot_num` = `Some(96)` for the point stream
    /// (counts `dot_num_other`), `None` for the IMU.
    #[must_use]
    pub fn new(
        window_ns: u64,
        gap_tolerance_ns: u64,
        expect_dot_num: Option<u16>,
        limits: StatsLimits,
    ) -> Self {
        Self {
            window_ns: window_ns.max(1),
            gap_tolerance_ns,
            expect_dot_num,
            limits,
            window_start: None,
            cur: Self::empty(),
            prev: None,
            reservoir: [0; RESERVOIR],
            res_len: 0,
            res_seen: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
            iv_n: 0,
            iv_sum: 0,
            iv_sumsq: 0,
        }
    }

    fn empty() -> Mid360StreamStats {
        Mid360StreamStats {
            transit_min_ns: i64::MAX,
            transit_max_ns: i64::MIN,
            time_interval_min_ns: u32::MAX,
            stamp_interval_min_ns: u32::MAX,
            ..Mid360StreamStats::default()
        }
    }

    /// Account one parsed packet received at host time `now_ns`, classified
    /// against the previous `udp_cnt` as `seq`, with its receive stamp if any.
    pub fn record(&mut self, now_ns: u64, h: &Header, seq: SeqEvent, rx: Option<RxStamp>) {
        self.window_start.get_or_insert(now_ns);
        let c = &mut self.cur;
        c.packets = c.packets.saturating_add(1);
        c.points = c.points.saturating_add(u32::from(h.dot_num));
        if h.time_type.is_synced() {
            c.synced_packets = c.synced_packets.saturating_add(1);
        } else {
            c.unsynced_packets = c.unsynced_packets.saturating_add(1);
        }
        if self.expect_dot_num.is_some_and(|n| n != h.dot_num) {
            c.dot_num_other = c.dot_num_other.saturating_add(1);
        }
        let ti = saturate_u32(h.time_interval_ns());
        c.time_interval_min_ns = c.time_interval_min_ns.min(ti);
        c.time_interval_max_ns = c.time_interval_max_ns.max(ti);

        // Sequence accounting; only in-order packets feed the stamp checks.
        let lost_before = match seq {
            SeqEvent::Gap(n) => {
                c.lost = c.lost.saturating_add(u32::from(n));
                Some(u64::from(n))
            }
            SeqEvent::Dup => {
                c.duplicate = c.duplicate.saturating_add(1);
                None
            }
            SeqEvent::Reordered => {
                c.reordered = c.reordered.saturating_add(1);
                None
            }
            _ => Some(0),
        };
        if let Some(lost) = lost_before {
            let ts = h.timestamp_ns;
            if let Some((prev_ts, nominal)) = self.prev {
                if ts >= prev_ts && lost == 0 {
                    let iv = ts - prev_ts;
                    let iv32 = saturate_u32(iv);
                    c.stamp_interval_min_ns = c.stamp_interval_min_ns.min(iv32);
                    c.stamp_interval_max_ns = c.stamp_interval_max_ns.max(iv32);
                    self.iv_n += 1;
                    self.iv_sum += u128::from(iv);
                    self.iv_sumsq += u128::from(iv) * u128::from(iv);
                }
                if ts < prev_ts {
                    c.stamp_backward = c.stamp_backward.saturating_add(1);
                } else if let Some(nom) = nominal {
                    // A gap of `lost` packets stretches the spacing accordingly.
                    let expected = nom.saturating_mul(lost + 1);
                    if (ts - prev_ts).abs_diff(expected) > self.gap_tolerance_ns {
                        c.stamp_gap_errors = c.stamp_gap_errors.saturating_add(1);
                    }
                }
            }
            self.prev = Some((ts, nominal_spacing_ns(h)));
        }

        // Transit from one stamp kind per window: stamps from different clocks
        // are not comparable.
        match rx {
            Some(s) if *c.transit_kind.get_or_insert(s.kind) == s.kind => {
                let t = saturate_i64(i128::from(s.ns) - i128::from(h.timestamp_ns));
                c.transit_samples = c.transit_samples.saturating_add(1);
                c.transit_min_ns = c.transit_min_ns.min(t);
                c.transit_max_ns = c.transit_max_ns.max(t);
                self.reservoir_add(t);
            }
            _ => c.transit_skipped = c.transit_skipped.saturating_add(1),
        }
    }

    /// Add one cycle's capture-layer losses and refusals (see
    /// [`CaptureCounts`]) to the window.
    pub fn record_capture(&mut self, d: &CaptureCounts) {
        let c = &mut self.cur;
        let add = |v: u32, d: u64| v.saturating_add(saturate_u32(d));
        c.ring_dropped = add(c.ring_dropped, d.ring_dropped);
        c.kernel_dropped = add(c.kernel_dropped, d.kernel_dropped);
        c.rejected = add(c.rejected, d.rejected.saturating_add(d.oversize));
    }

    /// Set `BREACH_*` condition bits (not limits: e.g. [`BREACH_SLOW_LOOP`])
    /// in the current window.
    pub fn flag(&mut self, bits: u32) {
        self.cur.breaches |= bits;
    }

    /// Forget the previous packet, so the next one starts the stamp-spacing
    /// checks afresh (the task dropped queued datagrams in between).
    pub fn restart_sequence(&mut self) {
        self.prev = None;
    }

    fn reservoir_add(&mut self, t: i64) {
        self.res_seen += 1;
        if self.res_len < RESERVOIR {
            self.reservoir[self.res_len] = t;
            self.res_len += 1;
        } else {
            // xorshift64
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            let j = self.rng % self.res_seen;
            if (j as usize) < RESERVOIR {
                self.reservoir[j as usize] = t;
            }
        }
    }

    /// Call once per cycle with host time `now_ns` (also when idle, so a silent
    /// stream still closes windows). Returns the closed window's statistics when
    /// at least `window_ns` has elapsed since it opened.
    pub fn poll(&mut self, now_ns: u64) -> Option<Mid360StreamStats> {
        let start = *self.window_start.get_or_insert(now_ns);
        if now_ns.saturating_sub(start) < self.window_ns {
            return None;
        }
        let mut s = std::mem::replace(&mut self.cur, Self::empty());
        s.window_start_ns = start;
        s.window_end_ns = now_ns;
        if s.transit_samples == 0 {
            s.transit_min_ns = 0;
            s.transit_max_ns = 0;
        } else {
            let res = &mut self.reservoir[..self.res_len];
            let mid = res.len() / 2;
            s.transit_median_ns = *res.select_nth_unstable(mid).1;
        }
        if s.packets == 0 {
            s.time_interval_min_ns = 0;
        }
        if self.iv_n == 0 {
            s.stamp_interval_min_ns = 0;
        } else {
            let n = self.iv_n as f64;
            let mean = self.iv_sum as f64 / n;
            let var = (self.iv_sumsq as f64 / n - mean * mean).max(0.0);
            s.stamp_interval_jitter_ns = var.sqrt().round().min(f64::from(u32::MAX)) as u32;
        }
        (self.iv_n, self.iv_sum, self.iv_sumsq) = (0, 0, 0);
        s.breaches |= evaluate(&s, &self.limits);
        self.res_len = 0;
        self.res_seen = 0;
        self.window_start = Some(now_ns);
        Some(s)
    }
}

/// The `BREACH_*` bits `s` earns against `l`.
fn evaluate(s: &Mid360StreamStats, l: &StatsLimits) -> u32 {
    let mut b = 0;
    if l.expect_synced && s.unsynced_packets > 0 {
        b |= BREACH_NOT_SYNCED;
    }
    if s.transit_samples > 0 {
        if l.max_transit_ns
            .is_some_and(|m| i128::from(s.transit_max_ns) > i128::from(m))
        {
            b |= BREACH_TRANSIT;
        }
        let spread = (i128::from(s.transit_max_ns) - i128::from(s.transit_min_ns)).max(0);
        if l.max_transit_spread_ns
            .is_some_and(|m| spread > i128::from(m))
        {
            b |= BREACH_TRANSIT_SPREAD;
        }
    }
    if l.max_lost_per_window.is_some_and(|m| u64::from(s.lost) > m) {
        b |= BREACH_LOST;
    }
    if l.min_packets_per_window
        .is_some_and(|m| u64::from(s.packets) < m)
    {
        b |= BREACH_LOW_RATE;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::classify_seq;

    /// Feed a sequence of (udp_cnt, device ts, rx) at 1 ms host steps.
    fn feed(acc: &mut StreamStatsAccumulator, pkts: &[(u16, u64, Option<u64>)]) {
        let mut last = None;
        for (i, &(cnt, ts, rx)) in pkts.iter().enumerate() {
            let h = Header::for_test(cnt, ts, 96, 4750, false);
            let seq = classify_seq(last, cnt);
            if !matches!(seq, SeqEvent::Reordered) {
                last = Some(cnt);
            }
            acc.record(i as u64 * 1_000_000, &h, seq, rx.map(RxStamp::software));
        }
    }

    /// Packets of 96 points at each rate of the Mid-360L are evenly spaced.
    #[test]
    fn no_gap_errors_at_the_mid360l_rates() {
        for rate in [50_000u64, 80_000, 100_000] {
            let step_ns = 1_000_000_000 / rate;
            let interval = u16::try_from(95 * step_ns / 100).unwrap();
            let mut acc = StreamStatsAccumulator::new(
                DEFAULT_WINDOW_NS,
                DEFAULT_STAMP_GAP_TOLERANCE_NS,
                Some(EXPECTED_DOT_NUM),
                StatsLimits::default(),
            );
            for i in 0..100u16 {
                let ts = u64::from(i) * 96 * step_ns;
                let h = Header::for_test(i, ts, 96, interval, false);
                let seq = if i == 0 {
                    SeqEvent::First
                } else {
                    SeqEvent::Ok
                };
                acc.record(ts, &h, seq, None);
            }
            let s = acc.poll(2 * DEFAULT_WINDOW_NS).expect("window closed");
            assert_eq!((s.packets, s.stamp_gap_errors), (100, 0), "{rate} points/s");
        }
    }

    #[test]
    fn healthy_stream_counts_cleanly() {
        let mut acc = StreamStatsAccumulator::new(
            DEFAULT_WINDOW_NS,
            DEFAULT_STAMP_GAP_TOLERANCE_NS,
            Some(96),
            StatsLimits::default(),
        );
        let pkts: Vec<_> = (0..100u16)
            .map(|i| (i, 1_000_000 + u64::from(i) * 480_000, None))
            .collect();
        feed(&mut acc, &pkts);
        assert!(acc.poll(500_000_000).is_none(), "window still open");
        let s = acc.poll(1_000_000_000).expect("window closes");
        assert_eq!(s.packets, 100);
        assert_eq!(s.points, 9_600);
        assert_eq!(s.unsynced_packets, 100);
        assert_eq!(
            (s.lost, s.duplicate, s.reordered, s.stamp_backward),
            (0, 0, 0, 0)
        );
        assert_eq!(s.stamp_gap_errors, 0, "480 µs spacing is nominal");
        assert_eq!(s.dot_num_other, 0);
        assert_eq!(
            (s.time_interval_min_ns, s.time_interval_max_ns),
            (475_000, 475_000)
        );
        assert_eq!(s.transit_samples, 0);
        assert_eq!((s.transit_kind, s.transit_skipped), (None, 100));
        assert_eq!((s.transit_min_ns, s.transit_max_ns), (0, 0));
        assert_eq!(s.breaches, 0);
        assert_eq!((s.window_start_ns, s.window_end_ns), (0, 1_000_000_000));
    }

    #[test]
    fn loss_dup_reorder_backward_and_gap_are_classified() {
        let mut acc = StreamStatsAccumulator::new(
            DEFAULT_WINDOW_NS,
            DEFAULT_STAMP_GAP_TOLERANCE_NS,
            Some(96),
            StatsLimits::default(),
        );
        let p = 480_000u64;
        feed(
            &mut acc,
            &[
                (10, 0, None),
                (11, p, None),
                (13, 3 * p, None), // 1 lost; spacing 2p matches → no gap error
                (13, 3 * p, None), // duplicate
                (12, 2 * p, None), // reordered (old)
                (14, 4 * p + 200_000, None), // +200 µs → gap error
                (15, 4 * p, None), // backwards
            ],
        );
        let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(s.lost, 1);
        assert_eq!(s.duplicate, 1);
        assert_eq!(s.reordered, 1);
        assert_eq!(s.stamp_gap_errors, 1);
        assert_eq!(s.stamp_backward, 1);
    }

    /// A healthy lidar's clock steps by 20 or 40 µs; a packet missing without a
    /// gap in `udp_cnt` is a fault.
    #[test]
    fn small_clock_steps_are_not_gap_errors() {
        let p = 480_000u64;
        for (step, errors) in [(20_000, 0), (40_000, 0), (p, 1)] {
            let mut acc = StreamStatsAccumulator::new(
                DEFAULT_WINDOW_NS,
                DEFAULT_STAMP_GAP_TOLERANCE_NS,
                Some(96),
                StatsLimits::default(),
            );
            feed(
                &mut acc,
                &[(0, 0, None), (1, p + step, None), (2, 2 * p + step, None)],
            );
            let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
            assert_eq!(s.stamp_gap_errors, errors, "step of {step} ns");
        }
    }

    #[test]
    fn transit_min_median_max_and_breaches() {
        let limits = StatsLimits {
            expect_synced: true,
            max_transit_ns: Some(1_000),
            max_transit_spread_ns: Some(500),
            max_lost_per_window: Some(0),
            min_packets_per_window: Some(10),
        };
        let mut acc = StreamStatsAccumulator::new(
            DEFAULT_WINDOW_NS,
            DEFAULT_STAMP_GAP_TOLERANCE_NS,
            Some(96),
            limits,
        );
        // transit = rx - ts: 100, 200, 300, 400, 1500.
        let p = 480_000u64;
        feed(
            &mut acc,
            &[
                (0, 0, Some(100)),
                (1, p, Some(p + 200)),
                (2, 2 * p, Some(2 * p + 300)),
                (3, 3 * p, Some(3 * p + 400)),
                (5, 5 * p, Some(5 * p + 1_500)),
            ],
        );
        let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(s.transit_samples, 5);
        assert_eq!(
            (s.transit_min_ns, s.transit_median_ns, s.transit_max_ns),
            (100, 300, 1_500)
        );
        assert_eq!(
            s.breaches,
            BREACH_NOT_SYNCED
                | BREACH_TRANSIT
                | BREACH_TRANSIT_SPREAD
                | BREACH_LOST
                | BREACH_LOW_RATE
        );
    }

    #[test]
    fn transit_uses_one_stamp_kind_per_window() {
        let mut acc = StreamStatsAccumulator::new(1_000, 0, None, StatsLimits::default());
        let h = Header::for_test(0, 1_000, 96, 4750, false);
        acc.record(0, &h, SeqEvent::First, None);
        acc.record(1, &h, SeqEvent::Ok, Some(RxStamp::hardware(1_100)));
        acc.record(2, &h, SeqEvent::Ok, Some(RxStamp::software(9_999_999)));
        acc.record(3, &h, SeqEvent::Ok, Some(RxStamp::hardware(1_300)));
        let s = acc.poll(1_000).unwrap();
        assert_eq!(
            s.transit_kind,
            Some(RxStampKind::Hardware),
            "first stamp's kind"
        );
        assert_eq!((s.transit_samples, s.transit_skipped), (2, 2));
        assert_eq!((s.transit_min_ns, s.transit_max_ns), (100, 300));
        // The next window starts over.
        acc.record(1_001, &h, SeqEvent::Ok, Some(RxStamp::software(2_000)));
        let s = acc.poll(2_000).unwrap();
        assert_eq!(s.transit_kind, Some(RxStampKind::Software));
        assert_eq!((s.transit_samples, s.transit_skipped), (1, 0));
    }

    #[test]
    fn silent_stream_closes_empty_windows_and_breaches_low_rate() {
        let limits = StatsLimits {
            min_packets_per_window: Some(1),
            ..StatsLimits::default()
        };
        let mut acc = StreamStatsAccumulator::new(1_000, 0, None, limits);
        assert!(acc.poll(0).is_none(), "first poll opens the window");
        let s = acc.poll(1_000).expect("closes");
        assert_eq!(s.packets, 0);
        assert_eq!(s.time_interval_min_ns, 0);
        assert_eq!(s.breaches, BREACH_LOW_RATE);
        assert!(acc.poll(1_500).is_none());
        assert!(acc.poll(2_000).is_some());
    }

    #[test]
    fn imu_stream_skips_gap_check_and_dot_num() {
        let mut acc = StreamStatsAccumulator::new(
            DEFAULT_WINDOW_NS,
            DEFAULT_STAMP_GAP_TOLERANCE_NS,
            None,
            StatsLimits::default(),
        );
        // IMU: dot_num 1, time_interval 0, irregular ~5 ms spacing.
        for (i, ts) in [0u64, 4_181_070, 9_923_430, 14_200_000].iter().enumerate() {
            let h = Header::for_test(i as u16, *ts, 1, 0, false);
            acc.record(
                i as u64,
                &h,
                classify_seq(i.checked_sub(1).map(|p| p as u16), i as u16),
                None,
            );
        }
        let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(s.points, 4);
        assert_eq!(s.stamp_gap_errors, 0);
        assert_eq!(s.dot_num_other, 0);
    }

    #[test]
    fn stamp_interval_min_max_jitter_skip_gaps() {
        let mut acc =
            StreamStatsAccumulator::new(DEFAULT_WINDOW_NS, 0, None, StatsLimits::default());
        // IMU-like: 4.2, 5.9, 5.0 ms steps, then a lost packet (skipped), then 4.9.
        let ts = [
            0u64, 4_200_000, 10_100_000, 15_100_000, 25_000_000, 29_900_000,
        ];
        let cnt = [0u16, 1, 2, 3, 5, 6];
        let mut last = None;
        for (i, (&t, &n)) in ts.iter().zip(&cnt).enumerate() {
            let h = Header::for_test(n, t, 1, 0, false);
            let seq = classify_seq(last, n);
            last = Some(n);
            acc.record(i as u64, &h, seq, None);
        }
        acc.record_capture(&CaptureCounts {
            ring_dropped: 2,
            kernel_dropped: 3,
            rejected: 4,
            ..CaptureCounts::default()
        });
        let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(
            (s.stamp_interval_min_ns, s.stamp_interval_max_ns),
            (4_200_000, 5_900_000)
        );
        // Intervals 4.2, 5.9, 5.0, 4.9 ms: mean 5.0, std dev ≈ 0.604 ms.
        assert!(
            (s.stamp_interval_jitter_ns as i64 - 604_152).abs() < 2,
            "{}",
            s.stamp_interval_jitter_ns
        );
        assert_eq!((s.ring_dropped, s.kernel_dropped, s.rejected), (2, 3, 4));
        let s = acc.poll(2 * DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(
            (s.stamp_interval_min_ns, s.stamp_interval_jitter_ns),
            (0, 0)
        );
        assert_eq!(s.ring_dropped, 0);
    }

    #[test]
    fn reservoir_median_is_close_on_a_large_window() {
        let mut acc = StreamStatsAccumulator::new(
            DEFAULT_WINDOW_NS,
            DEFAULT_STAMP_GAP_TOLERANCE_NS,
            Some(96),
            StatsLimits::default(),
        );
        // 2,083 packets with transit uniformly 0..2083 µs (shuffled order).
        let n = 2_083u64;
        for i in 0..n {
            let transit = (i * 769) % n * 1_000; // a permutation of 0..n
            let h = Header::for_test(i as u16, i * 480_000, 96, 4750, false);
            acc.record(
                i,
                &h,
                SeqEvent::Ok,
                Some(RxStamp::software(i * 480_000 + transit)),
            );
        }
        let s = acc.poll(DEFAULT_WINDOW_NS).unwrap();
        assert_eq!(s.transit_samples as u64, n);
        assert_eq!(
            (s.transit_min_ns, s.transit_max_ns),
            (0, (n as i64 - 1) * 1_000)
        );
        let true_median = (n as i64 / 2) * 1_000;
        let err = (s.transit_median_ns - true_median).abs();
        assert!(
            err <= 250_000,
            "median {} vs {true_median}",
            s.transit_median_ns
        );
    }
}
