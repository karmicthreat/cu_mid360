//! One estimate of host − lidar time per lidar, shared by the tasks that read it.
//!
//! The point and IMU streams are stamped by the same lidar clock, but point
//! packets can wait several milliseconds in a buffer inside the lidar, and IMU
//! packets do not. With an estimate per task, that wait would move the points
//! against the IMU samples. With one estimate fed by both streams, the smallest
//! delay wins, and the difference between two mapped times is the difference
//! between their lidar stamps.

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::timebase::{MinOffsetFilter, saturate_i64};

/// An arrival this much earlier than the estimate allows, or a stream's stamp
/// this far back, means that the lidar's clock stepped: 100 ms.
pub(crate) const CLOCK_STEP_NS: u64 = 100_000_000;

/// The rate is measured between the smallest offsets of three consecutive blocks:
/// twice, because a step of the lidar's clock looks like a rate between two.
/// The first blocks are short, so that a wrong clock rate is corrected soon.
const FIRST_BLOCK_NS: u64 = 1_000_000_000;
const BLOCK_NS: u64 = 5_000_000_000;
const SHORT_BLOCKS: u32 = 6;
/// Largest correction from long blocks: 50 ppm. By then the rate is
/// known and changes slowly; a larger difference is a changed delay.
const MAX_CORRECTION_PPB: i128 = 50_000;
/// Largest rate difference followed: 20,000 ppm. A Copper clock measured over
/// 10 ms on a busy machine has been 12,000 ppm off.
const MAX_RATE_PPB: i128 = 20_000_000;
const BILLION: i128 = 1_000_000_000;

/// Longest wait of a point packet in the lidar, about: 5 ms.
const POINT_WAIT_NS: i64 = 5_000_000;
/// How long the wall clock has to agree with the estimate before it is used, and
/// how long an IMU packet vouches for the estimate: 1 s.
const AGREE_NS: u64 = 1_000_000_000;

/// The estimate starts over when the smallest offset of this long is above it by
/// more than [`BEHIND_NS`]: the lidar's clock stepped back, or its rate is not
/// known yet. Judged from IMU packets only, which do not wait in the lidar.
const RECENT_NS: u64 = 200_000_000;
const RECENT_PACKETS: u32 = 10;
const BEHIND_NS: i128 = 500_000;

/// The smallest rate-corrected offset since `since`, and its packet.
#[derive(Debug, Clone, Copy)]
struct Recent {
    since: u64,
    packets: u32,
    offset: i128,
    device_ns: u64,
    corrected_host: u64,
}

/// One packet, as evidence of the lidar's clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Evidence {
    pub(crate) device_ns: u64,
    /// `None` when nothing is known about its arrival; `host_now` then serves
    /// until there is an estimate.
    pub(crate) arrival: Option<u64>,
    pub(crate) host_now: u64,
    /// The stream's own stamps went back by more than [`CLOCK_STEP_NS`].
    pub(crate) went_back: bool,
    /// Its stream can wait in the lidar (points).
    pub(crate) can_wait: bool,
}

/// Whether the wall clock is the lidar's clock, judged against the estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WallCheck {
    /// It has agreed for [`AGREE_NS`].
    pub(crate) agrees: bool,
    /// Offset by the wall clock less the estimate, ns.
    pub(crate) difference_ns: i64,
}

/// The smallest rate-corrected offset of a block, and when it was seen.
#[derive(Debug, Clone, Copy)]
struct BlockMin {
    offset: i128,
    host_ns: u64,
}

/// Follows host − lidar time: a [`MinOffsetFilter`] over offsets corrected by a
/// measured difference between the two clock rates.
#[derive(Debug, Clone)]
pub(crate) struct LidarOffset {
    empty: MinOffsetFilter,
    filter: MinOffsetFilter,
    /// Host clock rate − lidar clock rate, parts per billion.
    rate_ppb: i128,
    /// What the rate has added since the last step, in 1e-9 ns.
    corr: i128,
    last_host: Option<u64>,
    block_start: u64,
    blocks: u32,
    block: Option<BlockMin>,
    /// The first of three blocks, and the slope from it to the second, ppb.
    previous: Option<BlockMin>,
    slope: Option<i128>,
    estimate: Option<i64>,
    recent: Option<Recent>,
    /// Host time of the latest packet that cannot have waited in the lidar.
    last_prompt: Option<u64>,
    /// Since when the wall clock has agreed with the estimate.
    wall_since: Option<u64>,
    wall_agrees: bool,
}

impl LidarOffset {
    pub(crate) fn new(filter: MinOffsetFilter) -> Self {
        Self {
            empty: filter.clone(),
            filter,
            rate_ppb: 0,
            corr: 0,
            last_host: None,
            block_start: 0,
            blocks: 0,
            block: None,
            previous: None,
            slope: None,
            estimate: None,
            recent: None,
            last_prompt: None,
            wall_since: None,
            wall_agrees: false,
        }
    }

    /// Forget the offset. The rate still serves until it is measured again: a
    /// lidar that begins to follow a master changes its rate too.
    fn restart(&mut self) {
        *self = Self {
            rate_ppb: self.rate_ppb,
            ..Self::new(self.empty.clone())
        };
    }

    /// Compare `wall_offset`, host − wall time, with the estimate. The estimate
    /// is late by the smallest delay seen, which without an IMU stream can
    /// include a wait in the lidar.
    fn check_wall(&mut self, wall_offset: i64, limit_ns: i64, host_now: u64) -> Option<WallCheck> {
        let difference_ns = wall_offset.saturating_sub(self.estimate?);
        let prompt = self
            .last_prompt
            .is_some_and(|t| host_now.saturating_sub(t) <= AGREE_NS);
        let wait = if prompt { 0 } else { POINT_WAIT_NS };
        if (-(limit_ns + wait)..=limit_ns).contains(&difference_ns) {
            let since = *self.wall_since.get_or_insert(host_now);
            self.wall_agrees |= host_now.saturating_sub(since) >= AGREE_NS;
        } else {
            self.wall_since = None;
            self.wall_agrees = false;
        }
        Some(WallCheck {
            agrees: self.wall_agrees,
            difference_ns,
        })
    }

    /// Take one packet's stamp and arrival, and return host − lidar time, ns.
    fn update(&mut self, packet: Evidence) -> i64 {
        let Evidence {
            device_ns,
            arrival,
            host_now,
            went_back,
            can_wait,
        } = packet;
        if went_back {
            self.restart();
        }
        let host = match (arrival, self.estimate) {
            (Some(ns), _) => ns,
            (None, Some(estimate)) => return estimate,
            (None, None) => host_now,
        };
        let offset = i128::from(host) - i128::from(device_ns);
        // A delay cannot be negative: the lidar's clock stepped forward.
        if self
            .estimate
            .is_some_and(|e| offset < i128::from(e) - i128::from(CLOCK_STEP_NS))
        {
            self.restart();
        }
        if !can_wait {
            self.last_prompt = Some(host_now);
        }
        let last = *self.last_host.get_or_insert(host);
        self.corr += self.rate_ppb * i128::from(host.saturating_sub(last));
        self.last_host = Some(host.max(last));
        let corr = self.corr / BILLION;
        self.measure_rate(host, offset - corr);
        let corrected = u64::try_from(i128::from(host) - corr).unwrap_or(0);
        if !can_wait {
            self.catch_up(host, device_ns, corrected, offset - corr, corr);
        }
        let estimate = saturate_i64(i128::from(self.filter.update(device_ns, corrected)) + corr);
        self.estimate = Some(estimate);
        estimate
    }

    /// Start the filter over from the recent packets if it is far behind them.
    fn catch_up(
        &mut self,
        host: u64,
        device_ns: u64,
        corrected_host: u64,
        offset: i128,
        corr: i128,
    ) {
        let recent = self.recent.get_or_insert(Recent {
            since: host,
            packets: 0,
            offset,
            device_ns,
            corrected_host,
        });
        recent.packets += 1;
        if offset <= recent.offset {
            (recent.offset, recent.device_ns, recent.corrected_host) =
                (offset, device_ns, corrected_host);
        }
        if host.saturating_sub(recent.since) < RECENT_NS {
            return;
        }
        let recent = *recent;
        self.recent = None;
        let behind = self
            .estimate
            .is_some_and(|e| recent.offset > i128::from(e) - corr + BEHIND_NS);
        if behind && recent.packets >= RECENT_PACKETS {
            self.filter = self.empty.clone();
            self.filter.update(recent.device_ns, recent.corrected_host);
        }
    }

    /// Take the smaller of two slopes, or none if they differ in direction.
    fn correct_rate(&mut self, first: i128, second: i128) {
        let mut error = if first.signum() != second.signum() {
            0
        } else if first.abs() < second.abs() {
            first
        } else {
            second
        };
        if self.blocks >= SHORT_BLOCKS {
            error = error.clamp(-MAX_CORRECTION_PPB, MAX_CORRECTION_PPB);
        }
        self.rate_ppb = (self.rate_ppb + error).clamp(-MAX_RATE_PPB, MAX_RATE_PPB);
    }

    /// What is left of the drift after the correction is the rate's error. The
    /// blocks of a measurement are seen with the same rate: new blocks follow
    /// each correction.
    fn measure_rate(&mut self, host_ns: u64, offset: i128) {
        let length = if self.blocks < SHORT_BLOCKS {
            FIRST_BLOCK_NS
        } else {
            BLOCK_NS
        };
        match self.block {
            None => self.block_start = host_ns,
            Some(done) if host_ns.saturating_sub(self.block_start) >= length => {
                let slope = self.previous.replace(done).map(|before| {
                    let apart = i128::from(done.host_ns.saturating_sub(before.host_ns)).max(1);
                    (done.offset - before.offset).saturating_mul(BILLION) / apart
                });
                if let (Some(first), Some(second)) = (self.slope, slope) {
                    self.correct_rate(first, second);
                    (self.previous, self.slope) = (None, None);
                } else {
                    self.slope = slope;
                }
                self.blocks = self.blocks.saturating_add(1);
                self.block = None;
                self.block_start = host_ns;
            }
            Some(_) => {}
        }
        if self.block.is_none_or(|b| offset < b.offset) {
            self.block = Some(BlockMin { offset, host_ns });
        }
    }
}

/// Most lidars followed by one set of tasks; the oldest is forgotten beyond it.
const MAX_LIDARS: usize = 8;

type Lidars = Mutex<Vec<(IpAddr, LidarOffset)>>;

/// The offsets of the lidars a set of tasks reads, by source address.
#[derive(Debug, Clone)]
pub(crate) struct SharedOffsets {
    filter: MinOffsetFilter,
    lidars: Arc<Lidars>,
}

thread_local! {
    /// The offsets of the tasks built on this thread, while any of them lives.
    /// Copper builds an application's tasks one after the other on one thread,
    /// so they find each other here, and other applications do not.
    static BUILT_HERE: RefCell<Vec<(MinOffsetFilter, Weak<Lidars>)>> = const { RefCell::new(Vec::new()) };
}

impl SharedOffsets {
    /// Offsets of its own.
    pub(crate) fn private(filter: MinOffsetFilter) -> Self {
        Self {
            filter,
            lidars: Arc::default(),
        }
    }

    /// The offsets of the tasks built on this thread with the same filter.
    #[cfg_attr(
        not(feature = "copper"),
        allow(dead_code, reason = "used by the Copper tasks")
    )]
    pub(crate) fn of_this_thread(filter: MinOffsetFilter) -> Self {
        BUILT_HERE.with_borrow_mut(|known| {
            known.retain(|(_, lidars)| lidars.strong_count() > 0);
            if let Some(lidars) = known
                .iter()
                .find_map(|(f, l)| (*f == filter).then(|| l.upgrade()).flatten())
            {
                return Self { filter, lidars };
            }
            let new = Self::private(filter);
            known.push((new.filter.clone(), Arc::downgrade(&new.lidars)));
            new
        })
    }

    /// See [`LidarOffset::update`].
    pub(crate) fn update(&self, lidar: IpAddr, packet: Evidence) -> i64 {
        let mut lidars = self.lidars.lock().unwrap_or_else(PoisonError::into_inner);
        let i = match lidars.iter().position(|(ip, _)| *ip == lidar) {
            Some(i) => i,
            None => {
                if lidars.len() == MAX_LIDARS {
                    lidars.remove(0);
                }
                lidars.push((lidar, LidarOffset::new(self.filter.clone())));
                lidars.len() - 1
            }
        };
        lidars[i].1.update(packet)
    }

    /// See [`LidarOffset::check_wall`]; `None` before the lidar's first packet.
    pub(crate) fn check_wall(
        &self,
        lidar: IpAddr,
        wall_offset: i64,
        limit_ns: i64,
        host_now: u64,
    ) -> Option<WallCheck> {
        let mut lidars = self.lidars.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, offset) = lidars.iter_mut().find(|(ip, _)| *ip == lidar)?;
        offset.check_wall(wall_offset, limit_ns, host_now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POINT_NS: u64 = 480_000;
    const IMU_NS: u64 = 5_000_000;
    const UPTIME: u64 = 500_000_000_000;
    const HOST0: u64 = 10_000_000_000;

    fn packet(device_ns: u64, arrival: u64, host_now: u64, went_back: bool) -> Evidence {
        Evidence {
            device_ns,
            arrival: Some(arrival),
            host_now,
            went_back,
            can_wait: false,
        }
    }

    /// The wall clock is the lidar's, but for `error_ns(t)`. Packets take 0.2 ms;
    /// points (`can_wait`) wait up to 4 ms more.
    fn wall_checks(
        can_wait: bool,
        seconds: u64,
        error_ns: impl Fn(u64) -> i64,
    ) -> Vec<(u64, WallCheck)> {
        const TRUE_OFFSET: i64 = 7_000_000_000;
        let mut o = LidarOffset::new(MinOffsetFilter::default());
        (0..seconds * 200)
            .map(|n| {
                let t = n * IMU_NS;
                let host_now = HOST0 + t;
                let device = (host_now as i64 - TRUE_OFFSET + error_ns(t)) as u64;
                let wait = if can_wait { 4_000_000 } else { 0 };
                o.update(Evidence {
                    can_wait,
                    ..packet(device, host_now + 200_000 + wait, host_now, false)
                });
                let check = o.check_wall(TRUE_OFFSET, 1_000_000, host_now);
                (t, check.expect("an estimate"))
            })
            .collect()
    }

    #[test]
    fn the_wall_clock_is_used_after_it_agreed_for_a_second() {
        for can_wait in [false, true] {
            for (t, c) in wall_checks(can_wait, 10, |_| 0) {
                assert_eq!(c.agrees, t >= AGREE_NS, "{can_wait} {t}: {c:?}");
            }
        }
    }

    #[test]
    fn a_host_clock_of_any_usual_rate_does_not_end_the_agreement() {
        for ppm in [-1_200, -600, 600, 1_200] {
            let mut o = LidarOffset::new(MinOffsetFilter::default());
            for n in 0..2_000 {
                let t = n * IMU_NS;
                let now = host(t, ppm);
                o.update(packet(UPTIME + t, now + 200_000, now, false));
                let wall_offset = now as i64 - (UPTIME + t) as i64;
                let check = o.check_wall(wall_offset, 1_000_000, now).unwrap();
                assert_eq!(
                    check.agrees,
                    now - HOST0 >= AGREE_NS,
                    "{ppm} ppm, {t}: {check:?}"
                );
            }
        }
    }

    #[test]
    fn a_lidar_off_the_wall_clock_is_noticed_at_once_and_taken_back_later() {
        let (from, to) = (3_000_000_000, 5_000_000_000);
        let wrong = |t| {
            if (from..to).contains(&t) {
                3_000_000
            } else {
                0
            }
        };
        for (t, c) in wall_checks(false, 10, wrong) {
            match t {
                _ if t < AGREE_NS || (from..to + AGREE_NS).contains(&t) => {
                    assert!(!c.agrees, "{t}: {c:?}");
                }
                _ if t < from || t > to + 4 * AGREE_NS => assert!(c.agrees, "{t}: {c:?}"),
                _ => {}
            }
        }
    }

    #[test]
    fn a_lidar_that_drifts_off_the_wall_clock_is_noticed_at_the_limit() {
        // 100 ppm: the 1 ms limit less the 0.2 ms delay, or plus it.
        for sign in [-1, 1] {
            let checks = wall_checks(false, 20, |t| sign * t as i64 / 10_000);
            let lost = checks
                .iter()
                .find(|(t, c)| *t > AGREE_NS && !c.agrees)
                .expect("noticed");
            let off_ns = lost.0 / 10_000;
            assert!(
                (700_000..1_400_000).contains(&off_ns),
                "{sign}: {off_ns} ns"
            );
        }
    }

    /// Host time of the lidar's `t`, for a host clock `ppm` fast.
    fn host(t: u64, ppm: i64) -> u64 {
        HOST0 + (i128::from(t) * i128::from(1_000_000 + ppm) / 1_000_000) as u64
    }

    fn jitter(state: &mut u64, max: u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state % max
    }

    /// Two minutes of both streams, the lidar's buffer filling and emptying
    /// every 30 s: the largest error of a mapped point time after 5 s, against
    /// the IMU's smallest transport delay, ns.
    fn worst_error(ppm: i64) -> i64 {
        let mut offset = LidarOffset::new(MinOffsetFilter::default());
        let mut rng = 88_172_645_463_325_252;
        let (mut worst, mut next_imu) = (0i64, 0);
        for i in 0..120_000_000_000 / POINT_NS {
            let t = i * POINT_NS;
            while next_imu <= t {
                let arrival = host(next_imu, ppm) + 110_000 + jitter(&mut rng, 100_000);
                offset.update(packet(UPTIME + next_imu, arrival, arrival, false));
                next_imu += IMU_NS;
            }
            let wait = if t / 30_000_000_000 % 2 == 1 {
                4_200_000
            } else {
                0
            };
            let arrival = host(t, ppm) + 600_000 + wait + jitter(&mut rng, 1_900_000);
            let e = offset.update(packet(UPTIME + t, arrival, arrival, false));
            if t > 5_000_000_000 {
                let error = (UPTIME + t) as i64 + e - (host(t, ppm) + 110_000) as i64;
                worst = if error.abs() > worst.abs() {
                    error
                } else {
                    worst
                };
            }
        }
        worst
    }

    #[test]
    fn follows_any_clock_rate_through_a_changing_point_delay() {
        for ppm in [-12_000, -3_061, -230, 0, 230, 3_061, 12_000] {
            let worst = worst_error(ppm);
            assert!(worst.abs() < 150_000, "{ppm} ppm: {worst} ns");
        }
    }

    #[test]
    fn a_clock_step_restarts_the_offset_but_keeps_the_rate() {
        let mut o = LidarOffset::new(MinOffsetFilter::default());
        let mut t = 0;
        let mut run = |o: &mut LidarOffset, base: u64, n: u64, back: bool| {
            for i in 0..n {
                t += IMU_NS;
                let h = host(t, 1_000);
                let e = o.update(packet(base + t, h, h, back && i == 0));
                if i == 0 || t > 10_000_000_000 {
                    let error = (base + t) as i64 + e - h as i64;
                    assert!(error.abs() < 100_000, "at {t}: {error} ns");
                }
            }
        };
        run(&mut o, UPTIME, 4_000, false);
        let rate = o.rate_ppb;
        assert!((990_000..1_010_000).contains(&rate), "{rate} ppb");
        run(&mut o, 1_800_000_000_000_000_000, 200, false);
        run(&mut o, UPTIME, 200, true);
        assert_eq!(o.rate_ppb, rate);
    }

    #[test]
    fn tasks_built_on_one_thread_share_until_the_last_is_gone() {
        let ip = IpAddr::from([192, 168, 1, 3]);
        let shared = || SharedOffsets::of_this_thread(MinOffsetFilter::default());
        let (points, imu) = (shared(), shared());
        assert_eq!(imu.update(ip, packet(0, 1_000, 0, false)), 1_000);
        assert_eq!(points.update(ip, packet(0, 5_000, 0, false)), 1_000);
        // Another lidar, another filter and another thread are separate.
        assert_eq!(
            points.update(IpAddr::from([192, 168, 1, 4]), packet(0, 5_000, 0, false)),
            5_000
        );
        let other = SharedOffsets::of_this_thread(MinOffsetFilter::new(1_000, 0));
        assert_eq!(other.update(ip, packet(0, 5_000, 0, false)), 5_000);
        std::thread::scope(|s| {
            s.spawn(|| assert_eq!(shared().update(ip, packet(0, 5_000, 0, false)), 5_000));
        });
        drop((points, imu));
        assert_eq!(shared().update(ip, packet(0, 5_000, 0, false)), 5_000);
    }

    #[test]
    fn the_number_of_lidars_is_bounded() {
        let s = SharedOffsets::private(MinOffsetFilter::default());
        for i in 0..100 {
            s.update(IpAddr::from([10, 0, 0, i]), packet(0, 1, 1, false));
        }
        assert_eq!(s.lidars.lock().unwrap().len(), MAX_LIDARS);
    }
}
