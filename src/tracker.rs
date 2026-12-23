//! Per-stream bookkeeping shared by the lidar and IMU tasks.
//!
//! [`StreamTracker`] owns everything a data stream needs besides its payload
//! decoding: `udp_cnt` loss accounting (with a rate-limited warning), what the
//! source lost or refused before the task saw it ([`CaptureCounts`], warned
//! about and added to the statistics), the [`DeviceClock`] that stamps the
//! stream, and — only when something will read it — a [`StreamWatch`] of
//! per-window statistics. Each task calls [`observe`](StreamTracker::observe)
//! once per parsed packet, [`stamp`](StreamTracker::stamp) once per accepted
//! packet, and [`poll`](StreamTracker::poll) once per cycle with its source's
//! counts.
//!
//! [`BatchSource`] is the task that drains a stream into batches and publishes
//! those statistics as a second output.

use cu29::prelude::*;

use crate::batch::{BatchClock, BatchCounts};
use crate::ingest::{CaptureCounts, Datagram, PacketSource};
use crate::protocol::{DataType, Header, SeqEvent, classify_seq};
use crate::ratelimit::RateLimiter;
use crate::source::log_events;
use crate::stats::{BREACH_SLOW_LOOP, Mid360StreamStats, StreamStatsAccumulator};
use crate::timebase::{
    DeviceClock, RxHost, RxTimebase, TimeSource, WallWatch, host_minus_wall, wall_now_ns,
};

/// An accumulator plus the rate limiter for its breach warning.
#[derive(Debug)]
pub(crate) struct StreamWatch {
    acc: StreamStatsAccumulator,
    breach_rl: RateLimiter,
}

impl StreamWatch {
    pub(crate) fn new(acc: StreamStatsAccumulator) -> Self {
        Self {
            acc,
            breach_rl: RateLimiter::warn_default(),
        }
    }
}

/// See the module docs.
#[derive(Debug)]
pub struct StreamTracker {
    /// `"lidar"` / `"imu"`, for log lines.
    who: &'static str,
    last_udp_cnt: Option<u16>,
    lost_total: u64,
    loss_rl: RateLimiter,
    clock: DeviceClock,
    rx: RxTimebase,
    wall: WallWatch,
    last_clock_glitches: u64,
    clock_rl: RateLimiter,
    last_refused: u64,
    refused_rl: RateLimiter,
    last_source: TimeSource,
    wall_rl: RateLimiter,
    /// The source's cumulative counts at the previous poll.
    capture_last: CaptureCounts,
    capture_loss_rl: RateLimiter,
    capture_reject_rl: RateLimiter,
    /// Datagrams the task itself refused since the previous poll (batch tasks).
    task_refused: u64,
    /// Refused datagrams (short or wrong type), capture thread and task.
    rejected_total: u64,
    /// The batch backlog after the previous drain, and for how many
    /// consecutive drains it has grown.
    last_backlog: usize,
    backlog_growth: u32,
    backlog_rl: RateLimiter,
    /// Drains on which the loop was found too slow for the stream.
    #[cfg(test)]
    slow_loop_drains: u64,
    /// [`restart`](Self::restart) ran and the next cycle has not begun: that
    /// cycle discards again before it delivers anything.
    restart_pending: bool,
    /// Discard from any source on a restart, a socket read directly included
    /// (the batch tasks). Otherwise only a buffering source (one that reports
    /// [`PacketSource::ring_slots`]: a capture ring) is emptied, so a plain
    /// task on a socket keeps its kernel buffer.
    discards_any_source: bool,
    /// `None` unless a limit is configured or the task publishes statistics, so
    /// the default path costs one branch.
    watch: Option<StreamWatch>,
}

/// Consecutive drains of a growing backlog after which a batch task's loop
/// counts as too slow for its stream.
const SLOW_LOOP_GROWTH_DRAINS: u32 = 8;

impl StreamTracker {
    pub(crate) fn new(
        who: &'static str,
        clock: DeviceClock,
        rx: RxTimebase,
        watch: Option<StreamWatch>,
        discards_any_source: bool,
    ) -> Self {
        Self {
            who,
            last_udp_cnt: None,
            lost_total: 0,
            loss_rl: RateLimiter::warn_default(),
            clock,
            rx,
            wall: WallWatch::default(),
            last_clock_glitches: 0,
            clock_rl: RateLimiter::warn_default(),
            last_refused: 0,
            refused_rl: RateLimiter::warn_default(),
            last_source: TimeSource::HostNow,
            wall_rl: RateLimiter::warn_default(),
            capture_last: CaptureCounts::default(),
            capture_loss_rl: RateLimiter::warn_default(),
            capture_reject_rl: RateLimiter::warn_default(),
            task_refused: 0,
            rejected_total: 0,
            last_backlog: 0,
            backlog_growth: 0,
            backlog_rl: RateLimiter::warn_default(),
            #[cfg(test)]
            slow_loop_drains: 0,
            restart_pending: false,
            discards_any_source,
            watch,
        }
    }

    /// `"lidar"` / `"imu"`, for log lines.
    pub(crate) fn who(&self) -> &'static str {
        self.who
    }

    /// Packets lost so far, from `udp_cnt` gaps.
    #[cfg(test)]
    pub(crate) fn lost_total(&self) -> u64 {
        self.lost_total
    }

    /// As if the packet before the next one was `cnt`.
    #[cfg(test)]
    pub(crate) fn set_last_udp_cnt(&mut self, cnt: u16) {
        self.last_udp_cnt = Some(cnt);
    }

    /// The source's counts as of the last poll or restart.
    #[cfg(test)]
    pub(crate) fn capture_last(&self) -> CaptureCounts {
        self.capture_last
    }

    /// Whether a statistics window is kept.
    #[cfg(test)]
    pub(crate) fn has_watch(&self) -> bool {
        self.watch.is_some()
    }

    /// Start the stream over on `src`: drop everything it holds queued (what
    /// arrived during bring-up or a blocking re-provision, now stale) and take
    /// its counters as the new baseline, so the next cycle reports neither the
    /// discarded datagrams nor what was lost meanwhile. When anything was
    /// dropped, the sequence restarts too (the next packet is the first), so
    /// the gap it leaves is not counted as loss.
    ///
    /// The task's next cycle does it again before it delivers anything
    /// ([`begin_cycle`](Self::begin_cycle)): other tasks' bring-up can block
    /// for seconds between this task's `start()` and its first cycle. That
    /// cycle may therefore deliver nothing.
    ///
    /// Only a buffering source is emptied, unless `discards_any_source`.
    pub(crate) fn restart(&mut self, src: &mut dyn PacketSource) {
        self.rebase(src);
        self.restart_pending = true;
    }

    /// At the top of every cycle, before anything is delivered: after a
    /// [`restart`](Self::restart), discard and re-baseline once more. Returns
    /// whether this is that first cycle.
    pub(crate) fn begin_cycle(&mut self, src: &mut dyn PacketSource) -> bool {
        let first = std::mem::take(&mut self.restart_pending);
        if first {
            self.rebase(src);
        }
        first
    }

    /// The work of [`restart`](Self::restart).
    fn rebase(&mut self, src: &mut dyn PacketSource) {
        let discarded = if self.discards_any_source || src.ring_slots().is_some() {
            src.discard_queued()
        } else {
            0
        };
        self.capture_last = src.capture_counts();
        self.task_refused = 0;
        self.last_backlog = 0;
        self.backlog_growth = 0;
        if discarded > 0 {
            self.last_udp_cnt = None;
            if let Some(w) = self.watch.as_mut() {
                w.acc.restart_sequence();
            }
        }
    }

    /// After a batch drain: warn (rate-limited) and flag the statistics window
    /// with [`BREACH_SLOW_LOOP`] when the loop is too slow for the stream —
    /// the backlog has grown for [`SLOW_LOOP_GROWTH_DRAINS`] drains in a row
    /// or holds half the ring. Left alone, the ring then overwrites.
    pub(crate) fn watch_backlog(
        &mut self,
        ctx: &CuContext,
        now: CuTime,
        backlog: Option<usize>,
        ring_slots: Option<usize>,
        per_drain: usize,
    ) {
        let Some(backlog) = backlog else {
            return;
        };
        if backlog > 0 && backlog > self.last_backlog {
            self.backlog_growth = self.backlog_growth.saturating_add(1);
        } else {
            self.backlog_growth = 0;
        }
        self.last_backlog = backlog;
        let half_full = ring_slots.is_some_and(|slots| backlog > 0 && 2 * backlog >= slots);
        if self.backlog_growth < SLOW_LOOP_GROWTH_DRAINS && !half_full {
            return;
        }
        #[cfg(test)]
        {
            self.slow_loop_drains += 1;
        }
        if let Some(w) = self.watch.as_mut() {
            w.acc.flag(BREACH_SLOW_LOOP);
        }
        if self.backlog_rl.allow(now) {
            warning!(
                ctx,
                "mid360 {}: backlog {} datagrams (ring {}) and growing: the copper loop is too slow for the stream ({} per cycle at most; points need >= 33 Hz, IMU >= 4 Hz), the ring will overwrite",
                self.who,
                backlog,
                ring_slots.unwrap_or(0),
                per_drain
            );
        }
    }

    /// Drains on which the loop was found too slow.
    #[cfg(test)]
    pub(crate) fn slow_loop_drains(&self) -> u64 {
        self.slow_loop_drains
    }

    /// Count a datagram the task refused (a batch task: short, wrong type or
    /// unparseable). Reported with the capture thread's refusals at the next
    /// [`poll`](Self::poll), so each refusal is warned about once.
    pub(crate) fn refuse(&mut self) {
        self.task_refused += 1;
    }

    /// Once per cycle, also when idle: take the source's cumulative `counts`
    /// (what it lost or refused before the task saw it; all zero for a plain
    /// socket) plus the task's own refusals, warn about any change
    /// (rate-limited) and add it to the statistics, then close the statistics
    /// window if due (warning, rate-limited, when it breached a limit).
    pub(crate) fn poll(&mut self, ctx: &CuContext, now: CuTime, counts: CaptureCounts) -> Polled {
        let capture = self.account_capture(ctx, now, counts);
        Polled {
            stats: self.close_window(ctx, now),
            capture,
        }
    }

    fn close_window(&mut self, ctx: &CuContext, now: CuTime) -> Option<Mid360StreamStats> {
        let w = self.watch.as_mut()?;
        let s = w.acc.poll(now.as_nanos())?;
        if s.breaches != 0 && w.breach_rl.allow(now) {
            warning!(
                ctx,
                "mid360 {}: watchdog limits breached (bits {}): packets {}, lost {}, unsynced {}, transit max {} ns, spread {} ns",
                self.who,
                s.breaches,
                s.packets,
                s.lost,
                s.unsynced_packets,
                s.transit_max_ns,
                s.transit_max_ns.saturating_sub(s.transit_min_ns)
            );
        }
        Some(s)
    }

    /// The change in the source's cumulative `counts` since the previous call,
    /// warned about and added to the statistics window.
    fn account_capture(
        &mut self,
        ctx: &CuContext,
        now: CuTime,
        counts: CaptureCounts,
    ) -> CaptureCounts {
        let mut d = counts.since(&self.capture_last);
        self.capture_last = counts;
        d.rejected += std::mem::take(&mut self.task_refused);
        if d == CaptureCounts::default() {
            return d;
        }
        self.rejected_total += d.rejected;
        if d.ring_dropped + d.kernel_dropped + d.recv_errors > 0 && self.capture_loss_rl.allow(now)
        {
            warning!(
                ctx,
                "mid360 {}: datagrams lost before delivery: ring {} (total {}), kernel {} (total {}), receive errors {}",
                self.who,
                d.ring_dropped,
                counts.ring_dropped,
                d.kernel_dropped,
                counts.kernel_dropped,
                counts.recv_errors
            );
        }
        if d.rejected + d.oversize > 0 && self.capture_reject_rl.allow(now) {
            warning!(
                ctx,
                "mid360 {}: refused {} short or wrong-type and {} oversize datagram(s) (totals {}, {})",
                self.who,
                d.rejected,
                d.oversize,
                self.rejected_total,
                counts.oversize
            );
        }
        if let Some(w) = self.watch.as_mut() {
            w.acc.record_capture(&d);
        }
        d
    }

    /// Sequence-account one parsed packet (any data type) and feed the
    /// statistics; returns the packet's sequence event. A reordered/old packet
    /// is neither counted as loss nor allowed to rewind the counter.
    pub(crate) fn observe(
        &mut self,
        ctx: &CuContext,
        now: CuTime,
        h: &Header,
        dg: &Datagram<'_>,
    ) -> SeqEvent {
        let seq = classify_seq(self.last_udp_cnt, h.udp_cnt);
        match seq {
            SeqEvent::Gap(lost) => {
                self.lost_total += u64::from(lost);
                if self.loss_rl.allow(now) {
                    warning!(
                        ctx,
                        "mid360 {}: udp_cnt gap, {} packet(s) lost (total {})",
                        self.who,
                        lost,
                        self.lost_total
                    );
                }
                self.last_udp_cnt = Some(h.udp_cnt);
            }
            SeqEvent::Reordered => {}
            _ => self.last_udp_cnt = Some(h.udp_cnt),
        }
        if let Some(w) = self.watch.as_mut() {
            w.acc.record(now.as_nanos(), h, seq, dg.rx_stamp);
        }
        seq
    }

    /// The receive time of an accepted packet, in copper time.
    ///
    /// `wall_ns` is the wall clock paired with `now`: the batch tasks read it
    /// once per cycle next to `ctx.now()`; `None` reads it here on first use
    /// (only a live software/thread stamp needs it).
    fn rx_host(&mut self, now: CuTime, wall_ns: &mut Option<u64>, dg: &Datagram<'_>) -> RxHost {
        let now = now.as_nanos();
        if self.rx.uses_wall_clock(dg.rx_stamp) {
            let wall = *wall_ns.get_or_insert_with(wall_now_ns);
            if self.wall.stepped(now, wall) {
                return RxHost::Implausible;
            }
        }
        self.rx.to_copper(dg.rx_stamp, dg.replay_lag_ns, now, || {
            *wall_ns.get_or_insert_with(wall_now_ns)
        })
    }

    /// Map an accepted packet's device stamp to copper time through the
    /// stream's [`DeviceClock`] (a single-packet task: the packet on its own),
    /// warning (rate-limited) when the monotonic clamp absorbed a backwards
    /// device step.
    pub(crate) fn stamp(
        &mut self,
        ctx: &CuContext,
        now: CuTime,
        wall_ns: &mut Option<u64>,
        h: &Header,
        dg: &Datagram<'_>,
    ) -> CuTime {
        let synced = h.time_type.is_synced();
        let rx = self.rx_host(now, wall_ns, dg);
        self.read_wall(ctx);
        self.clock
            .set_lidar(dg.src.ip(), h.data_type != DataType::Imu);
        let t = CuTime::from_nanos(
            self.clock
                .map_rx(h.timestamp_ns, now.as_nanos(), rx, synced),
        );
        self.warn_clock(ctx, now);
        t
    }

    /// A batch task's first pass, per accepted packet: hand the packet's
    /// evidence (its device stamp and receive time) to the clock. The packet is
    /// mapped by [`settle`](Self::settle) once the whole batch is observed.
    pub(crate) fn note(
        &mut self,
        now: CuTime,
        wall_ns: &mut Option<u64>,
        h: &Header,
        dg: &Datagram<'_>,
    ) {
        let rx = self.rx_host(now, wall_ns, dg);
        self.clock
            .set_lidar(dg.src.ip(), h.data_type != DataType::Imu);
        self.clock.observe(h.timestamp_ns, now.as_nanos(), rx);
    }

    /// A batch task's second pass: map every entry of `batch` with what the
    /// whole batch told the clock, so each is its device stamp plus one
    /// estimate, and no entry is pinned to the cycle's time.
    pub(crate) fn settle<B: BatchPayload>(&mut self, ctx: &CuContext, now: CuTime, batch: &mut B) {
        if !batch.is_empty() {
            self.read_wall(ctx);
            self.clock.check_wall(now.as_nanos());
        }
        let clock = &mut self.clock;
        batch.for_each_time(&mut |device_ns, synced, time| {
            *time = CuTime::from_nanos(clock.map_observed(device_ns, now.as_nanos(), synced));
        });
        batch.set_clock(BatchClock {
            source: clock.time_source(),
            wall_difference_ns: clock.wall_difference_ns(),
        });
        self.warn_clock(ctx, now);
    }

    /// For `clock_synced: wall_clock` on a live source: copper's clock against the
    /// wall clock, as of now.
    fn read_wall(&mut self, ctx: &CuContext) {
        if self.rx.live && self.clock.uses_wall_clock() {
            let offset = host_minus_wall(|| ctx.now().as_nanos(), wall_now_ns);
            self.clock.set_wall_offset(Some(offset));
        }
    }

    fn warn_clock(&mut self, ctx: &CuContext, now: CuTime) {
        let glitches = self.clock.backward_glitches();
        if glitches > self.last_clock_glitches {
            self.last_clock_glitches = glitches;
            if self.clock_rl.allow(now) {
                warning!(
                    ctx,
                    "mid360 {}: device clock stepped backwards (clamped; {} total)",
                    self.who,
                    glitches
                );
            }
        }
        let refused = self.clock.passthrough_refused();
        if refused > self.last_refused {
            self.last_refused = refused;
            if self.refused_rl.allow(now) {
                warning!(
                    ctx,
                    "mid360 {}: clock_synced is passthrough, but the lidar's time is not copper's; estimating the offset instead ({} packets)",
                    self.who,
                    refused
                );
            }
        }
        let source = self.clock.time_source();
        if self.clock.uses_wall_clock() && source != self.last_source {
            let lost = self.last_source == TimeSource::WallClock;
            self.last_source = source;
            let off = self.clock.wall_difference_ns().filter(|_| lost);
            if let Some(off) = off
                && self.wall_rl.allow(now)
            {
                warning!(
                    ctx,
                    "mid360 {}: clock_synced is wall_clock, but the lidar's time is not the wall clock's ({} ns from the estimate); estimating the offset instead",
                    self.who,
                    off
                );
            }
        }
    }
}

/// What one [`StreamTracker::poll`] found.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Polled {
    /// The statistics window, if it closed.
    pub(crate) stats: Option<Mid360StreamStats>,
    /// What the source lost or refused since the previous poll.
    pub(crate) capture: CaptureCounts,
}

/// Set `out` to a closed statistics window (time of validity: its end), or
/// clear it.
fn publish_stats(out: &mut CuMsg<Mid360StreamStats>, window: Option<Mid360StreamStats>) {
    match window {
        Some(s) => {
            out.tov = Tov::Time(CuTime::from_nanos(s.window_end_ns));
            out.set_payload(s);
        }
        None => out.clear_payload(),
    }
}

/// What [`BatchSource`] needs from a batch payload.
pub trait BatchPayload: CuMsgPayload + Default {
    /// Empty the batch (entries and counts), keeping its storage.
    fn reset(&mut self);
    /// The batch's delivery counts.
    fn counts_mut(&mut self) -> &mut BatchCounts;
    /// Say how the entries' times were made.
    fn set_clock(&mut self, clock: BatchClock);
    /// No entries.
    fn is_empty(&self) -> bool;
    /// Copper-time span of the entries.
    fn time_range(&self) -> Option<CuTimeRange>;
    /// Each entry's device stamp, sync flag and copper time, oldest first, so
    /// the time can be set once the whole batch is known.
    fn for_each_time(&mut self, f: &mut dyn FnMut(u64, bool, &mut CuTime));
}

/// The stream-specific half of a batch task: the inner task of
/// [`BatchSource`]. Implemented by `Mid360Lidar` (points) and `Mid360Imu`.
pub trait BatchTask: CuSrcTask + Send + Sync + Sized + 'static {
    /// The task's public name and its path, for reflection.
    const NAME: &'static str;
    const PATH: &'static str;
    /// The batch payload.
    type Batch: BatchPayload;
    /// Datagrams taken per cycle (the batch's capacity).
    const CAPACITY: usize;

    /// Build from config with the batch defaults, around `source` or (if
    /// `None`) the source the config names.
    fn build_batch(
        config: Option<&ComponentConfig>,
        source: Option<Box<dyn PacketSource>>,
    ) -> CuResult<Self>;

    /// The source (`None` once stopped) and the stream's tracker.
    fn parts(&mut self) -> (Option<&mut Box<dyn PacketSource>>, &mut StreamTracker);

    /// Add one drained datagram to `batch` (accounting it in `tracker` and
    /// handing its time evidence to [`StreamTracker::note`]; its copper time
    /// is set after the drain), or refuse it: `false`.
    fn take(
        tracker: &mut StreamTracker,
        ctx: &CuContext,
        now: CuTime,
        wall_ns: &mut Option<u64>,
        dg: &Datagram<'_>,
        batch: &mut Self::Batch,
    ) -> bool;

    /// After each drain; `alive`: a datagram was taken, or this is the first
    /// cycle after a start.
    fn after_drain(&mut self, _ctx: &CuContext, _now: CuTime, _alive: bool) {}
}

/// A batch task: each cycle it drains up to `T::CAPACITY` datagrams from its
/// source (a capture ring by default) into one batch, and publishes the
/// stream's [`Mid360StreamStats`] once per window as a second output. Use it
/// through the `Mid360PointBatchSource` / `Mid360ImuBatchSource` aliases.
///
/// Everything else is the inner task's (`Mid360Lidar` / `Mid360Imu`): the same
/// config keys, bring-up, stall self-heal, stop, sequence accounting and
/// `DeviceClock` mapping, applied to every datagram. Both outputs must be
/// connected (or `__nc__`). On a quiet cycle (nothing received, lost or
/// refused) the batch output holds an empty batch with no time of validity.
#[derive(Reflect)]
#[reflect(no_field_bounds, from_reflect = false, type_path = false)]
pub struct BatchSource<T: BatchTask> {
    #[reflect(ignore)]
    inner: T,
}

impl<T: BatchTask> TypePath for BatchSource<T> {
    fn type_path() -> &'static str {
        T::PATH
    }

    fn short_type_path() -> &'static str {
        T::NAME
    }

    fn type_ident() -> Option<&'static str> {
        Some(T::NAME)
    }

    fn crate_name() -> Option<&'static str> {
        Some("cu_mid360")
    }

    fn module_path() -> Option<&'static str> {
        Some("cu_mid360")
    }
}

impl<T: BatchTask> Freezable for BatchSource<T> {}

impl<T: BatchTask> BatchSource<T> {
    /// Construct around an injected [`PacketSource`] (tests, simulation, a
    /// buffered [`crate::PcapReplaySource`]) instead of the configured one.
    pub fn with_source(
        config: Option<&ComponentConfig>,
        source: Box<dyn PacketSource>,
    ) -> CuResult<Self> {
        Ok(Self {
            inner: T::build_batch(config, Some(source))?,
        })
    }

    /// Backwards device-clock steps the stream's clock has counted.
    #[cfg(test)]
    pub(crate) fn clock_glitches(&mut self) -> u64 {
        self.inner.parts().1.clock.backward_glitches()
    }

    /// Drains on which the loop was found too slow for the stream.
    #[cfg(test)]
    pub(crate) fn slow_loop_drains(&mut self) -> u64 {
        self.inner.parts().1.slow_loop_drains()
    }
}

impl<T: BatchTask> CuSrcTask for BatchSource<T> {
    type Resources<'r> = ();
    type Output<'m> = output_msg!(T::Batch, Mid360StreamStats);

    fn new(config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Ok(Self {
            inner: T::build_batch(config, None)?,
        })
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        self.inner.start(ctx)
    }

    fn process(&mut self, ctx: &CuContext, new_msg: &mut Self::Output<'_>) -> CuResult<()> {
        let (msg, stats) = new_msg;
        let now = ctx.now();
        // The wall clock, read once per cycle with copper's: every receive
        // stamp drained this cycle maps through the same pair.
        let mut wall_ns = Some(wall_now_ns());
        let (Some(src), tracker) = self.inner.parts() else {
            msg.clear_payload();
            stats.clear_payload();
            return Ok(());
        };
        // After a start or re-provision, nothing queued before this cycle.
        let first = tracker.begin_cycle(src.as_mut());
        let batch = msg.payload_mut().get_or_insert_with(T::Batch::default);
        batch.reset();
        let mut accepted = false;
        let drained = src
            .drain(T::CAPACITY, &mut |dg| {
                if T::take(tracker, ctx, now, &mut wall_ns, dg, batch) {
                    accepted = true;
                } else {
                    tracker.refuse();
                }
            })
            .map_err(|e| CuError::new_with_cause("mid360: batch drain", e))?;
        log_events(ctx, tracker.who(), src.as_mut());
        tracker.settle(ctx, now, batch);
        tracker.watch_backlog(ctx, now, drained.backlog, src.ring_slots(), T::CAPACITY);
        let polled = tracker.poll(ctx, now, src.capture_counts());
        publish_stats(stats, polled.stats);
        let counts = BatchCounts::new(drained.backlog, &polled.capture);
        *batch.counts_mut() = counts;
        let quiet = batch.is_empty() && counts.is_quiet();
        let range = batch.time_range();
        self.inner.after_drain(ctx, now, accepted || first);
        // A quiet cycle leaves the (now empty) batch in place rather than
        // clearing it: it encodes to a few bytes, and the ~100 KiB payload is
        // built once instead of again after every quiet cycle.
        msg.tov = if quiet {
            Tov::None
        } else {
            range.map_or(Tov::Time(now), Tov::Range)
        };
        Ok(())
    }

    fn stop(&mut self, ctx: &CuContext) -> CuResult<()> {
        self.inner.stop(ctx)
    }
}
