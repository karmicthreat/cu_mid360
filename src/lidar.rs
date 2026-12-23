//! Mid-360 point-cloud source task.

use std::net::Ipv4Addr;
use std::ops::{Deref, DerefMut};
use std::time::Duration;

use cu_sensor_payloads::{PointCloud, PointCloudSoa};
use cu29::bincode::de::Decoder;
use cu29::bincode::enc::Encoder;
use cu29::bincode::error::{DecodeError, EncodeError};
use cu29::bincode::{Decode, Encode};
use cu29::prelude::*;

use crate::capture::Stream;
use crate::config::{Mid360Config, parse_bind};
use crate::control::{self, Applied, ConfigureOptions, HostEndpoints};
use crate::ingest::PacketSource;
use crate::protocol::{
    CartesianHighPoint, HEADER_LEN, Reject, cartesian_high_points, classify_data, point_drop_reason,
};
use crate::ratelimit::RateLimiter;
use crate::source::{TaskSource, log_events};
use crate::stats::StreamStatsAccumulator;
use crate::timebase::RxTimebase;
use crate::tracker::{StreamTracker, StreamWatch};

mod batch;
pub use batch::Mid360PointBatchSource;

/// Max points carried per emitted message. A Mid-360 CartesianHigh UDP packet
/// holds 96 points; downstream tasks accumulate packets into a full scan.
pub const MAX_POINTS: usize = 96;

/// How long device bring-up commands wait for the lidar during `start()`.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-command timeout for the stall **self-heal** re-provision. Much shorter
/// than [`CONTROL_TIMEOUT`] because the self-heal runs on the `process()` thread
/// (see [`Mid360Lidar::maybe_self_heal`]); a short timeout bounds how long the copper
/// loop stalls.
const SELF_HEAL_TIMEOUT: Duration = Duration::from_secs(1);

/// Per-command timeout for the graceful stop-streaming on shutdown. Short on
/// purpose: a missed reply is harmless and `stop()` runs on the sequential
/// `stop_all_tasks` shutdown path, so an unreachable lidar shouldn't hang Ctrl-C
/// for the full self-heal budget.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// Points per CartesianHigh packet on a healthy Mid-360 (the statistics count
/// packets with any other `dot_num`).
const EXPECTED_DOT_NUM: u16 = 96;

/// No point packet for this long ⇒ the stream is considered stalled. At the
/// ~2,100 pkt/s steady-state rate a 2 s gap is ~4,000 missed packets — well past
/// any normal jitter.
const STALL_TIMEOUT_NANOS: u64 = 2_000_000_000;
/// Minimum spacing between stall self-heal attempts. Kept safely above the
/// self-heal's worst-case blocking time (3 s) so attempts
/// never run back-to-back — the copperlist's blocked duty cycle stays well under
/// 50% even against a fully dead lidar.
const STALL_RETRY_NANOS: u64 = 10_000_000_000;

/// A wire point as copper's standard point at copper time `t` (metres,
/// reflectivity %): the one conversion, used by [`Mid360Lidar`] and
/// [`Mid360PointBatch::fill_point_cloud`](crate::Mid360PointBatch::fill_point_cloud).
pub(crate) fn to_point_cloud(p: &CartesianHighPoint, t: CuTime) -> PointCloud {
    PointCloud::new(t, p.x_m(), p.y_m(), p.z_m(), p.reflectivity_percent(), None)
}

/// Whether `now` is more than `timeout_ns` past `last`. Newtype-correct: it
/// subtracts the inner `u64` nanoseconds with `saturating_sub`, so a `now` that
/// went backwards yields `0` (never stalls, never underflows) — `CuTime` minus
/// `CuTime` is not otherwise defined.
fn is_stalled(now: CuTime, last: CuTime, timeout_ns: u64) -> bool {
    now.as_nanos().saturating_sub(last.as_nanos()) > timeout_ns
}

/// Copper message payload: a point cloud (newtype around `PointCloudSoa`, the
/// same pattern copper's own LiDAR drivers use, so it satisfies `CuMsgPayload`).
#[derive(Default, Clone, Debug, serde::Serialize, serde::Deserialize, Reflect)]
#[reflect(opaque, from_reflect = false)]
pub struct Mid360PointCloud(pub PointCloudSoa<MAX_POINTS>);

impl Deref for Mid360PointCloud {
    type Target = PointCloudSoa<MAX_POINTS>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl DerefMut for Mid360PointCloud {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Encode for Mid360PointCloud {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.encode(encoder)
    }
}
impl Decode<()> for Mid360PointCloud {
    fn decode<D: Decoder<Context = ()>>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(PointCloudSoa::<MAX_POINTS>::decode(decoder)?))
    }
}

/// Source task that listens for Mid-360 point-cloud UDP packets and emits a
/// [`Mid360PointCloud`] per received packet.
///
/// If `auto_configure` is set, this task also owns device bring-up in `start()`:
/// it discovers the lidar (unless `lidar_ip` is given), points the point-cloud
/// **and** IMU streams at this host (`host_ip` + the configured bind ports), and
/// optionally starts streaming. The IMU task stays a passive listener.
#[derive(Reflect)]
#[reflect(from_reflect = false)]
pub struct Mid360Lidar {
    #[reflect(ignore)]
    cfg: Mid360Config,
    #[reflect(ignore)]
    source: TaskSource,
    /// The inner task of [`Mid360PointBatchSource`]: it publishes statistics
    /// and begins on fresh data from any source.
    batch: bool,
    /// Whether this task may send control frames at all: `auto_configure` or
    /// `start_streaming` is set **and** the source is live. Every control path
    /// (start, stall self-heal, stop) checks it, so a replay or scripted source
    /// never touches a real device, however it was configured or injected.
    #[reflect(ignore)]
    owns_device: bool,
    // --- runtime stream state (not part of the reflected config) ---
    /// Sequence accounting, device-clock mapping and statistics.
    #[reflect(ignore)]
    tracker: StreamTracker,
    #[reflect(ignore)]
    dtype_rl: RateLimiter,
    // --- stall watchdog / self-heal ---
    /// The lidar IP we last provisioned, so a self-heal re-provision can skip
    /// re-discovery (and thus the fixed `0.0.0.0:56000` bind).
    #[reflect(ignore)]
    known_lidar_ip: Option<Ipv4Addr>,
    #[reflect(ignore)]
    last_point_at: Option<CuTime>,
    #[reflect(ignore)]
    stall_rl: RateLimiter,
}

impl Freezable for Mid360Lidar {}

impl Mid360Lidar {
    /// Build around `source` or (if `None`) the source the config names.
    fn assemble(
        cfg: Mid360Config,
        source: Option<Box<dyn PacketSource>>,
        batch: bool,
    ) -> CuResult<Self> {
        let mut source = TaskSource::new(&cfg, Stream::Points, source)?;
        let wants_control = cfg.auto_configure || cfg.start_streaming;
        let owns_device = wants_control && source.is_live();
        if wants_control && !owns_device {
            warning!(
                "mid360 lidar: source is not live (replay/scripted); ignoring auto_configure/start_streaming"
            );
        }
        Ok(Self {
            tracker: Self::new_tracker(&cfg, source.is_live(), batch),
            known_lidar_ip: cfg.lidar_ip,
            cfg,
            source,
            batch,
            owns_device,
            dtype_rl: RateLimiter::warn_default(),
            last_point_at: None,
            stall_rl: RateLimiter::new(CuDuration::from_nanos(STALL_RETRY_NANOS)),
        })
    }

    /// The stream state a start begins with. Statistics are kept when something
    /// reads them: the batch task's second output, or a configured limit.
    fn new_tracker(cfg: &Mid360Config, live: bool, batch: bool) -> StreamTracker {
        let watch = (batch || cfg.stats_limits.any()).then(|| {
            StreamWatch::new(StreamStatsAccumulator::new(
                cfg.stats_window_ns,
                cfg.stamp_gap_tolerance_ns,
                Some(EXPECTED_DOT_NUM),
                cfg.stats_limits,
            ))
        });
        let rx = RxTimebase {
            live,
            hardware_is_copper: cfg.rx_hardware_is_copper_time,
            max_age_ns: cfg.rx_max_age_ns(Stream::Points),
        };
        StreamTracker::new("lidar", cfg.task_clock(live), rx, watch, batch)
    }

    /// Construct with an injected [`PacketSource`] instead of binding a real UDP
    /// socket — the public seam for **out-of-crate integration tests** that drive
    /// the task graph headlessly (pair with [`crate::ingest::ScriptedSource`]).
    /// Does no device bring-up unless the source is live; `start()`/`process()`
    /// behave as usual against the injected source. `stop()` keeps it, as it
    /// cannot be reopened, so a later `start()` carries on with it.
    pub fn with_source(
        config: Option<&ComponentConfig>,
        source: Box<dyn PacketSource>,
    ) -> CuResult<Self> {
        Self::assemble(Mid360Config::from_component(config)?, Some(source), false)
    }

    /// Discover (if needed) + set this host as the point-cloud / IMU / state
    /// destination + optionally start streaming. Stores the resolved lidar IP so
    /// a later self-heal can re-provision without re-discovering. `timeout` is the
    /// per-command budget (long for `start()`, short for the self-heal path).
    fn provision(&mut self, timeout: Duration) -> std::io::Result<Ipv4Addr> {
        let host_ip = self
            .cfg
            .host_ip
            .ok_or_else(|| std::io::Error::other("auto_configure requires host_ip"))?;
        let point_port = parse_bind(&self.cfg.point_bind)?.port();
        let imu_port = parse_bind(&self.cfg.imu_bind)?.port();
        let state_port = parse_bind(&self.cfg.state_bind)?.port();
        let host = HostEndpoints {
            ip: host_ip,
            point_port,
            imu_port,
            state_port,
        };
        let mut o = ConfigureOptions::new(host);
        // An already known IP (from the config or an earlier provision) skips
        // the discovery.
        o.lidar_ip = self.known_lidar_ip;
        o.host_prefix_len = self.cfg.host_prefix_len;
        o.cmd_port = self.cfg.cmd_port;
        o.start = self.cfg.start_streaming;
        o.enable_imu = self.cfg.enable_imu;
        let (ip, applied) = control::configure(&o, timeout)?;
        self.known_lidar_ip = Some(ip);
        warn_if_reboot_needed("the configuration", applied);
        debug!(
            "mid360: configured lidar {} -> host {} (point {}, imu {}, state {})",
            ip, host_ip, point_port, imu_port, state_port
        );
        Ok(ip)
    }

    /// Whether this task is the provisioning owner: it re-provisions a stalled
    /// stream.
    fn provisions(&self) -> bool {
        self.owns_device && self.cfg.auto_configure
    }

    /// The lidar to put in idle on `stop()`, if `idle_on_stop` asks for it: only
    /// one this task started, as only then does the next `start()` wake it again.
    fn stop_target(&self) -> Option<Ipv4Addr> {
        self.known_lidar_ip
            .filter(|_| self.cfg.idle_on_stop && self.provisions() && self.cfg.start_streaming)
    }

    /// Bring the lidar up as configured. Best-effort: a failure is logged, as
    /// the lidar may already be streaming to this host.
    fn bring_up(&mut self, ctx: &CuContext, timeout: Duration) {
        if !self.owns_device {
            // Passive listener, or a replay/scripted source: no control frames.
        } else if self.cfg.auto_configure {
            match self.provision(timeout) {
                Ok(ip) => {
                    self.source.pin(ip);
                    self.apply_settings(ctx, ip, timeout);
                }
                Err(e) => error!(
                    ctx,
                    "mid360: auto-configure failed (continuing): {}",
                    e.to_string()
                ),
            }
        } else if self.cfg.start_streaming {
            let Some(ip) = self.known_lidar_ip else {
                warning!(ctx, "mid360: start_streaming set but no lidar_ip; skipping");
                return;
            };
            self.source.pin(ip);
            match control::start_streaming(ip, self.cfg.cmd_port, self.cfg.enable_imu, timeout) {
                Ok(applied) => warn_if_reboot_needed("the start", applied),
                Err(e) => warning!(
                    ctx,
                    "mid360: start-streaming failed (continuing): {}",
                    e.to_string()
                ),
            }
        }
    }

    /// Send the configured motor speed and point rate, each on its own. A model
    /// without the setting rejects it: that is logged, and the lidar runs on.
    fn apply_settings(&self, ctx: &CuContext, ip: Ipv4Addr, timeout: Duration) {
        let port = self.cfg.cmd_port;
        let speed = self
            .cfg
            .motor_speed
            .map(|v| control::set_motor_speed(ip, port, v, timeout));
        let rate = self
            .cfg
            .point_rate
            .map(|v| control::set_point_rate(ip, port, v, timeout));
        for (what, sent) in [("motor_speed", speed), ("point_rate", rate)] {
            match sent {
                None => {}
                Some(Ok(applied)) => warn_if_reboot_needed(what, applied),
                Some(Err(e)) => warning!(
                    ctx,
                    "mid360 lidar: {} not set (continuing): {}",
                    what,
                    e.to_string()
                ),
            }
        }
    }

    /// [`CuSrcTask::start`], waiting up to `timeout` for each command.
    fn start_within(&mut self, ctx: &CuContext, timeout: Duration) -> CuResult<()> {
        if self.source.start(&self.cfg)? {
            self.tracker = Self::new_tracker(&self.cfg, self.source.is_live(), self.batch);
        }
        self.bring_up(ctx, timeout);
        // The stall clock starts on the first cycle, not here: the bring-up
        // above, and other tasks' `start()`, can take longer than the stall
        // timeout.
        self.last_point_at = None;
        // A capture thread has been filling its ring since the source opened
        // (and through any bring-up above): start the first cycle clean.
        self.restart_stream();
        debug!(ctx, "mid360 lidar: listening on {}", &self.cfg.point_bind);
        Ok(())
    }

    /// Stall watchdog: if this task owns bring-up and no
    /// point packet has arrived for [`STALL_TIMEOUT_NANOS`], re-run the blocking
    /// `configure()` (rate-limited to [`STALL_RETRY_NANOS`]). Only the provisioning
    /// owner self-heals — a passive listener has no host IP to act on.
    ///
    /// **This blocks the copper loop**, for up to [`SELF_HEAL_TIMEOUT`] (1 s) per
    /// unanswered step: 1 s when the lidar's IP is known but it does not answer,
    /// at most 3 s when it is found and then stops answering. It runs only on a
    /// stream that is already dead, at most every [`STALL_RETRY_NANOS`].
    fn maybe_self_heal(&mut self, ctx: &CuContext, now: CuTime) {
        if !should_self_heal(
            self.provisions(),
            self.last_point_at,
            now,
            &mut self.stall_rl,
        ) {
            return;
        }
        warning!(
            ctx,
            "mid360 lidar: point stream stalled (>{} s with no packet); re-provisioning",
            STALL_TIMEOUT_NANOS / 1_000_000_000
        );
        match self.provision(SELF_HEAL_TIMEOUT) {
            // Re-pin the (possibly newly discovered) lidar.
            Ok(ip) => self.source.pin(ip),
            Err(e) => warning!(
                ctx,
                "mid360 lidar: stall re-provision failed: {}",
                e.to_string()
            ),
        }
        // What queued during the blocking attempt is stale.
        self.restart_stream();
        // Restart the stall clock from *after* the (blocking) attempt so the next
        // window is measured from real elapsed time, not the pre-block instant.
        self.last_point_at = Some(ctx.now());
    }

    /// Begin on fresh data: drop what the source holds queued (a capture
    /// ring's backlog) and re-baseline its counters (see
    /// [`StreamTracker::restart`]). A socket read directly is left as it is.
    fn restart_stream(&mut self) {
        if let Some(src) = self.source.get() {
            self.tracker.restart(src.as_mut());
        }
    }
}

/// Tell the user when the lidar keeps `what` for after its next restart.
fn warn_if_reboot_needed(what: &str, applied: Applied) {
    if applied == Applied::AfterReboot {
        warning!(
            "mid360 lidar: {} takes effect after the lidar restarts; power-cycle it",
            what
        );
    }
}

/// Decide whether the stall watchdog should fire this cycle, and (as a side
/// effect) consume a rate-limiter token if so. Pure decision logic, factored out
/// of [`Mid360Lidar::maybe_self_heal`] so it can be unit-tested without the
/// blocking re-provision: fires only for a provisioning owner whose point stream
/// has been silent past [`STALL_TIMEOUT_NANOS`], and at most once per
/// `rl` window.
fn should_self_heal(
    auto_configure: bool,
    last_point_at: Option<CuTime>,
    now: CuTime,
    rl: &mut RateLimiter,
) -> bool {
    auto_configure
        && last_point_at.is_some_and(|t| is_stalled(now, t, STALL_TIMEOUT_NANOS))
        && rl.allow(now)
}

impl CuSrcTask for Mid360Lidar {
    type Resources<'r> = ();
    type Output<'m> = output_msg!(Mid360PointCloud);

    fn new(config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Self::assemble(Mid360Config::from_component(config)?, None, false)
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        self.start_within(ctx, CONTROL_TIMEOUT)
    }

    fn process(&mut self, ctx: &CuContext, new_msg: &mut Self::Output<'_>) -> CuResult<()> {
        self.step(ctx, new_msg)
    }

    fn stop(&mut self, ctx: &CuContext) -> CuResult<()> {
        // The lidar keeps running, so the next start has data at once. With
        // `idle_on_stop`, best-effort tell it to stop. Blocking is acceptable here
        // (the hot loop is done); bounded by SHUTDOWN_TIMEOUT (short: a missed
        // reply is harmless).
        if let Some(ip) = self.stop_target()
            && let Err(e) = control::stop_streaming(ip, self.cfg.cmd_port, SHUTDOWN_TIMEOUT)
        {
            warning!(
                ctx,
                "mid360 lidar: stop-streaming on shutdown failed (continuing): {}",
                e.to_string()
            );
        }
        // Releases the port and finishes a recording; `start()` opens it again.
        self.source.stop(ctx);
        debug!(ctx, "mid360 lidar: stopped");
        Ok(())
    }
}

impl Mid360Lidar {
    fn step(&mut self, ctx: &CuContext, new_msg: &mut CuMsg<Mid360PointCloud>) -> CuResult<()> {
        let pc = new_msg.payload_mut().insert(Mid360PointCloud::default());

        // Scope the source borrow to the recv itself so the stall watchdog (and
        // the per-stream state below) can take `&mut self` afterwards. The
        // returned `Datagram` borrows `buf`, not `self`, so the source borrow is
        // released as soon as recv returns.
        let mut buf = [0u8; 1500];
        let (first, recv, counts) = match self.source.get() {
            Some(src) => {
                log_events(ctx, "lidar", src.as_mut());
                (
                    // After a start or re-provision, nothing queued before this
                    // cycle (from a capture ring; a socket is left as it is).
                    self.tracker.begin_cycle(src.as_mut()),
                    src.recv(&mut buf),
                    src.capture_counts(),
                )
            }
            None => {
                new_msg.clear_payload();
                return Ok(());
            }
        };
        let now = ctx.now();
        if first {
            self.last_point_at = Some(now);
        }
        self.tracker.poll(ctx, now, counts);
        let dg = match recv {
            Ok(Some(dg)) => dg,
            // No datagram this cycle (WouldBlock / connect-refused on a wrong IP):
            // give the stall watchdog a chance to fire, then idle.
            Ok(None) => {
                self.maybe_self_heal(ctx, now);
                new_msg.clear_payload();
                return Ok(());
            }
            Err(e) => return Err(CuError::new_with_cause("mid360: point recv", e)),
        };
        // NOTE: do *not* reset the stall clock just because a datagram arrived. A
        // datagram proves the socket sees traffic, but only an accepted
        // CartesianHigh packet (below) proves the *point* stream is useful — a
        // device stuck in CartesianLow/Spherical at line rate would otherwise keep
        // the clock fresh forever and silently defeat the stall watchdog.

        // We consume CartesianHigh (the Mid-360 default). Other formats are
        // skipped — flagged (rate-limited) so a mis-moded device is diagnosable.
        let header = match classify_data(dg.data, point_drop_reason) {
            Ok(h) => h,
            Err(reject) => {
                if let Reject::WrongType { header, .. } = reject {
                    // A wrong-type packet still counts in the stream's sequence.
                    let _ = self.tracker.observe(ctx, now, &header, &dg);
                    if self.dtype_rl.allow(now) {
                        warning!(
                            ctx,
                            "mid360 lidar: ignoring non-CartesianHigh packet (data_type {:?}); configure the device to CartesianHigh",
                            header.data_type
                        );
                    }
                }
                new_msg.metadata.set_status(reject.status());
                // A stream of unparseable or mis-moded datagrams (e.g.
                // CartesianLow at line rate) delivers no usable points; without
                // this the stall clock below never advances and self-heal could
                // never fire (rate-limited; only a provisioning owner acts).
                // (Re-provision does not force the data format, but it re-asserts the host
                // destination and makes the mis-mode observable.)
                self.maybe_self_heal(ctx, now);
                new_msg.clear_payload();
                return Ok(());
            }
        };

        // Per-stream sequence accounting (rate-limited loss warning) + statistics.
        let _ = self.tracker.observe(ctx, now, &header, &dg);

        // An accepted CartesianHigh packet is the only proof the point stream is
        // *useful* → reset the stall clock here, not on any datagram above.
        self.last_point_at = Some(now);

        // Map the device timestamp onto host time (monotonic). For an unsynced
        // stream this returns `ctx.now()`; once a PTP
        // master disciplines the device, `base` becomes device-mapped time —
        // fully one or the other, never half-adopted.
        // With `clock_unsynced = min_offset`, an unsynced packet's receive stamp
        // feeds the offset filter.
        let base = self.tracker.stamp(ctx, now, &mut None, &header, &dg);

        // Stamp each point with its intra-packet offset: the 475 µs span is
        // shared across `dot_num` points (≈ 5 µs/point for a 96-point packet).
        let step_ns = header.point_step_ns();
        let data = &dg.data[HEADER_LEN..];
        for (i, p) in cartesian_high_points(data, header.dot_num as usize)
            .take(MAX_POINTS)
            .enumerate()
        {
            pc.push(to_point_cloud(
                &p,
                base + CuDuration::from(i as u64 * step_ns),
            ));
        }
        // Message-level span: [first point, last point] of this packet.
        new_msg.tov = Tov::Range(CuTimeRange {
            start: base,
            end: base + CuDuration::from(header.time_interval_ns()),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::ScriptedSource;
    use crate::protocol::DataType;
    use crate::test_support::{datagram, imu_header, point_packet};

    fn t(ns: u64) -> CuTime {
        CuTime::from_nanos(ns)
    }

    /// A passive lidar task wired to a mock source (no real socket).
    fn task_with(frames: Vec<Vec<u8>>) -> Mid360Lidar {
        Mid360Lidar::with_source(None, Box::new(ScriptedSource::new(frames))).expect("defaults")
    }

    fn drive(task: &mut Mid360Lidar) -> CuMsg<Mid360PointCloud> {
        let (ctx, _mock) = CuContext::new_mock_clock();
        let mut msg = CuMsg::<Mid360PointCloud>::default();
        task.process(&ctx, &mut msg)
            .expect("process never errors on these inputs");
        msg
    }

    /// Like [`drive`] but against a caller-owned clock, so a test can advance time
    /// across `process()` calls (for the stall-watchdog behaviour).
    fn drive_with(task: &mut Mid360Lidar, ctx: &CuContext) -> CuMsg<Mid360PointCloud> {
        let mut msg = CuMsg::<Mid360PointCloud>::default();
        task.process(ctx, &mut msg)
            .expect("process never errors on these inputs");
        msg
    }

    #[test]
    fn mock_happy_path_pushes_points_and_sets_range_tov() {
        // 96 points over a 4750-unit (475 µs) interval → 95 gaps → 5000 ns/point.
        let mut task = task_with(vec![point_packet(0, 0, 96)]);
        let msg = drive(&mut task);
        let pc = msg.payload().expect("happy path emits a payload");
        assert_eq!(pc.len(), 96, "all 96 points pushed");

        // Per-point intra-packet offset is applied: each point is exactly
        // point_step_ns (5000) past the previous — strictly increasing.
        for i in 1..96 {
            assert_eq!(
                pc.tov[i].as_nanos() - pc.tov[i - 1].as_nanos(),
                5_000,
                "point {i} should be 5000 ns after point {}",
                i - 1
            );
        }
        match msg.tov {
            Tov::Range(r) => {
                // The message span equals time_interval_ns (475 µs), independent
                // of the (mock) base clock, and starts at the first point.
                assert_eq!(
                    r.end.as_nanos() - r.start.as_nanos(),
                    475_000,
                    "Tov::Range span == time_interval_ns"
                );
                assert_eq!(r.start, pc.tov[0], "range starts at the first point");
            }
            other => panic!("expected Tov::Range, got {other:?}"),
        }
    }

    #[test]
    fn mock_single_point_packet_stamps_at_base_with_nonneg_range() {
        // dot_num = 1 exercises the point_step_ns divide-by-zero guard through the
        // real process() loop (not just the standalone accessor test).
        let mut task = task_with(vec![point_packet(0, 0, 1)]);
        let msg = drive(&mut task);
        let pc = msg.payload().expect("payload");
        assert_eq!(pc.len(), 1);
        match msg.tov {
            Tov::Range(r) => {
                assert!(r.end.as_nanos() >= r.start.as_nanos(), "end >= start");
                assert_eq!(r.start, pc.tov[0], "single point sits at the range start");
            }
            other => panic!("expected Tov::Range, got {other:?}"),
        }
    }

    #[test]
    fn mock_zero_point_packet_is_ok_and_empty_with_nonneg_range() {
        // dot_num = 0: no points, but still a valid (empty) emission with a sane
        // Range — the divisor clamp must keep end >= start, not divide by zero.
        let mut task = task_with(vec![point_packet(0, 0, 0)]);
        let msg = drive(&mut task);
        let pc = msg.payload().expect("payload present even when empty");
        assert_eq!(pc.len(), 0);
        match msg.tov {
            Tov::Range(r) => assert!(r.end.as_nanos() >= r.start.as_nanos(), "end >= start"),
            other => panic!("expected Tov::Range, got {other:?}"),
        }
    }

    #[test]
    fn mock_wouldblock_clears_payload() {
        let mut task = task_with(vec![]); // empty queue → recv returns None
        let msg = drive(&mut task);
        assert!(
            msg.payload().is_none(),
            "no data this cycle → payload cleared"
        );
    }

    #[test]
    fn mock_wrong_data_type_clears_and_flags() {
        // A 36-byte header with data_type = IMU (0) on the point socket.
        // An IMU header only: data_type = Imu
        let imu_hdr = datagram(imu_header(0, 0), &[]);
        let mut task = task_with(vec![imu_hdr]);
        let msg = drive(&mut task);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "wrong data_type");
    }

    #[test]
    fn mock_short_packet_clears_and_flags() {
        let mut task = task_with(vec![vec![0u8; 10]]); // < HEADER_LEN
        let msg = drive(&mut task);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "short packet");
    }

    #[test]
    fn mock_passive_task_never_self_heals() {
        // auto_configure = false ⇒ a stalled passive task must NOT try to
        // re-provision (it has no host IP); repeated idle cycles stay Ok.
        let mut task = task_with(vec![]);
        for _ in 0..3 {
            let msg = drive(&mut task);
            assert!(msg.payload().is_none());
        }
    }

    #[test]
    fn is_stalled_fires_only_past_the_timeout() {
        // Exactly at the timeout is not yet stalled; one ns past is.
        assert!(!is_stalled(
            t(STALL_TIMEOUT_NANOS),
            t(0),
            STALL_TIMEOUT_NANOS
        ));
        assert!(is_stalled(
            t(STALL_TIMEOUT_NANOS + 1),
            t(0),
            STALL_TIMEOUT_NANOS
        ));
        // Fresh data (now == last) is never stalled.
        assert!(!is_stalled(t(5_000), t(5_000), STALL_TIMEOUT_NANOS));
    }

    #[test]
    fn is_stalled_is_newtype_safe_when_clock_goes_backwards() {
        // A backwards clock must saturate to 0, not underflow or falsely stall.
        assert!(!is_stalled(t(1_000), t(9_999_999_999), STALL_TIMEOUT_NANOS));
    }

    #[test]
    fn should_self_heal_fires_once_per_window_only_for_provisioning_owner() {
        let mut rl = RateLimiter::new(CuDuration::from_nanos(STALL_RETRY_NANOS));
        let stalled_now = t(STALL_TIMEOUT_NANOS + 1);
        let last = Some(t(0));

        // Passive listener (auto_configure = false) never self-heals, even stalled.
        assert!(!should_self_heal(false, last, stalled_now, &mut rl));
        // No prior packet → not stalled yet → no heal.
        assert!(!should_self_heal(true, None, stalled_now, &mut rl));
        // Within the stall timeout → no heal.
        assert!(!should_self_heal(
            true,
            last,
            t(STALL_TIMEOUT_NANOS),
            &mut rl
        ));

        // Provisioning owner, stalled → fires once, then rate-limited within the
        // retry window, then allowed again once the window elapses.
        assert!(should_self_heal(true, last, stalled_now, &mut rl));
        assert!(!should_self_heal(
            true,
            last,
            t(STALL_TIMEOUT_NANOS + 2),
            &mut rl
        ));
        assert!(should_self_heal(
            true,
            last,
            t(STALL_TIMEOUT_NANOS + 1 + STALL_RETRY_NANOS),
            &mut rl
        ));
    }

    #[test]
    fn point_drop_reason_flags_non_cartesian_high() {
        assert_eq!(point_drop_reason(DataType::CartesianHigh), None);
        assert_eq!(point_drop_reason(DataType::Imu), Some("wrong data_type"));
        assert_eq!(
            point_drop_reason(DataType::CartesianLow),
            Some("wrong data_type")
        );
        assert_eq!(
            point_drop_reason(DataType::Unknown(9)),
            Some("wrong data_type")
        );
    }

    #[test]
    fn mock_oversize_packet_caps_at_max_points_without_panic() {
        // dot_num = 100 > MAX_POINTS (96): the `.take(MAX_POINTS)` guard must cap
        // the push into PointCloudSoa<96> at exactly 96 — a 97th push would panic.
        let mut task = task_with(vec![point_packet(0, 0, 100)]);
        let msg = drive(&mut task);
        let pc = msg.payload().expect("payload");
        assert_eq!(pc.len(), MAX_POINTS, "oversize packet capped at MAX_POINTS");
    }

    #[test]
    fn point_cloud_bincode_round_trips() {
        // Mid360PointCloud's hand-written Encode/Decode is the on-log wire ABI;
        // pin it so a change to the delegation (or the inner SoA) is caught.
        let mut pc = Mid360PointCloud::default();
        for i in 0..MAX_POINTS as u64 {
            pc.push(PointCloud::new(
                CuTime::from_nanos(i * 1000),
                i as f32,
                -(i as f32),
                0.5,
                12.5,
                None,
            ));
        }
        let cfg = cu29::bincode::config::standard();
        let bytes = cu29::bincode::encode_to_vec(&pc, cfg).expect("encode");
        let (decoded, _len): (Mid360PointCloud, usize) =
            cu29::bincode::decode_from_slice(&bytes, cfg).expect("decode");
        assert_eq!(
            decoded.len(),
            MAX_POINTS,
            "all points survive the round-trip"
        );
        assert_eq!(decoded.tov[0], CuTime::from_nanos(0));
        assert_eq!(decoded.tov[95].as_nanos(), 95_000);
        // decode∘encode is byte-stable — a strong ABI check without reaching into
        // the inner SoA's field names.
        let reencoded = cu29::bincode::encode_to_vec(&decoded, cfg).expect("re-encode");
        assert_eq!(
            bytes, reencoded,
            "encode is deterministic across the round-trip"
        );
    }

    #[test]
    fn stall_clock_advances_only_on_accepted_cartesian_high() {
        let (ctx, mock) = CuContext::new_mock_clock();
        // Queue: a wrong-type (IMU) packet on the point socket, then a good one.
        // An IMU header only: data_type = Imu (wrong on the point socket)
        let imu_hdr = datagram(imu_header(0, 0), &[]);
        let mut task = task_with(vec![imu_hdr, point_packet(0, 0, 96)]);
        // Seed the stall clock at t=1000 (as start() would).
        task.last_point_at = Some(t(1000));

        // t=2000: wrong-data-type packet → must NOT advance the useful-point clock.
        mock.set_value(2000);
        let _ = drive_with(&mut task, &ctx);
        assert_eq!(
            task.last_point_at,
            Some(t(1000)),
            "wrong data_type must not reset the stall clock"
        );

        // t=3000: accepted CartesianHigh → resets the stall clock to now.
        mock.set_value(3000);
        let _ = drive_with(&mut task, &ctx);
        assert_eq!(
            task.last_point_at,
            Some(t(3000)),
            "accepted CartesianHigh resets the stall clock"
        );
    }

    #[test]
    fn mismoded_stream_trips_self_heal_on_wrong_data_type_path() {
        // A provisioning owner stuck receiving the wrong data type at line rate
        // must still be able to trip the stall watchdog (the bug this fixes). Using
        // host_ip = None makes the re-provision fail fast with no network I/O, but
        // maybe_self_heal still resets last_point_at when it fires — observable
        // proof the heal was reached from the wrong-type path.
        let (ctx, mock) = CuContext::new_mock_clock();
        // An IMU header only: wrong data_type on the point socket
        let imu_hdr = datagram(imu_header(0, 0), &[]);
        let mut task = task_with(vec![imu_hdr.clone(), imu_hdr]);
        task.cfg.auto_configure = true; // provisioning owner
        task.owns_device = true; // as if the scripted source were a live socket
        task.cfg.host_ip = None; // provision() errors immediately (no network)
        task.last_point_at = Some(t(0));

        // Within the stall window: no heal, clock unchanged.
        mock.set_value(1_000);
        let _ = drive_with(&mut task, &ctx);
        assert_eq!(task.last_point_at, Some(t(0)), "not stalled yet → no heal");

        // Past the stall window: heal fires from the wrong-type path → clock reset.
        mock.set_value(STALL_TIMEOUT_NANOS + 1);
        let _ = drive_with(&mut task, &ctx);
        assert_eq!(
            task.last_point_at,
            Some(t(STALL_TIMEOUT_NANOS + 1)),
            "stalled mis-moded stream trips self-heal from the wrong-type path"
        );
    }

    #[test]
    fn statistics_are_kept_only_when_something_reads_them() {
        assert!(!task_with(vec![]).tracker.has_watch(), "default: no watch");
        let limited = Mid360Config {
            stats_limits: crate::stats::StatsLimits {
                max_lost_per_window: Some(0),
                ..Default::default()
            },
            ..Mid360Config::from_component(None).unwrap()
        };
        let src = Box::new(ScriptedSource::new(vec![]));
        assert!(
            Mid360Lidar::assemble(limited, Some(src), false)
                .unwrap()
                .tracker
                .has_watch()
        );
        let src = Box::new(ScriptedSource::new(vec![]));
        let cfg = Mid360Config::from_component(None).unwrap();
        let with_stats = Mid360Lidar::assemble(cfg, Some(src), true).unwrap();
        assert!(with_stats.tracker.has_watch());
    }

    #[test]
    fn plain_task_reports_what_its_capture_ring_lost() {
        // A plain task reading a ring (as with `capture_thread: true`) sees the
        // ring's overwrites, like the batch tasks.
        let (mut p, c) = crate::ring::ring(2, 1500);
        let from = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56300);
        for _ in 0..5 {
            assert!(p.push(&point_packet(0, 0, 96), from, None, None));
        }
        let mut task =
            Mid360Lidar::with_source(None, Box::new(crate::capture::RingSource::new(c))).unwrap();
        assert!(drive(&mut task).payload().is_some());
        assert_eq!(task.tracker.capture_last().ring_dropped, 3);
    }

    /// A plain task reading the socket directly delivers what sat in the kernel
    /// buffer before `start()`; only the batch tasks discard it. Loopback.
    #[test]
    fn plain_task_on_a_socket_keeps_what_queued_before_start() {
        use std::time::{Duration, Instant};
        let src = crate::ingest::AfInetSource::bind("127.0.0.1:0").expect("bind");
        let to = src.local_addr().expect("local addr");
        let mut task = Mid360Lidar::with_source(None, Box::new(src)).unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        tx.send_to(&point_packet(7, 0, 96), to).expect("send");
        std::thread::sleep(Duration::from_millis(50));
        let deadline = Instant::now() + Duration::from_secs(2);
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        loop {
            let msg = drive_with(&mut task, &ctx);
            if let Some(pc) = msg.payload() {
                assert_eq!(pc.len(), 96, "the datagram sent before start");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the queued datagram is delivered"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn non_live_source_never_owns_the_device() {
        // Even configured to provision, a scripted (or replay) source must not
        // send control frames: start() would otherwise block on discovery.
        let cfg = Mid360Config {
            auto_configure: true,
            start_streaming: true,
            host_ip: Some(Ipv4Addr::new(192, 0, 2, 1)),
            lidar_ip: Some(Ipv4Addr::new(192, 0, 2, 3)),
            ..Mid360Config::from_component(None).unwrap()
        };
        let mut task =
            Mid360Lidar::assemble(cfg, Some(Box::new(ScriptedSource::new(vec![]))), false).unwrap();
        assert!(!task.owns_device);
        assert!(!task.provisions());
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start is a no-op for the device");
        task.stop(&ctx).expect("stop sends nothing");
    }

    /// A task on a loopback socket that brings up the lidar at `cmd_port`.
    fn owner(start_streaming: bool, cmd_port: u16) -> Mid360Lidar {
        let cfg = Mid360Config {
            point_bind: "127.0.0.1:0".to_string(),
            auto_configure: true,
            start_streaming,
            host_ip: Some(Ipv4Addr::new(127, 0, 0, 1)),
            lidar_ip: Some(Ipv4Addr::new(127, 0, 0, 1)),
            cmd_port,
            ..Mid360Config::from_component(None).unwrap()
        };
        Mid360Lidar::assemble(cfg, None, false).unwrap()
    }

    type Settings = std::sync::Arc<std::sync::Mutex<Vec<(u16, u8)>>>;

    /// A lidar on loopback, like a Mid-360: it accepts every command but the
    /// motor speed and point rate. Also the single-byte settings it was sent.
    fn fake_lidar() -> (u16, Settings) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind lidar");
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let settings = Settings::default();
        let seen = settings.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let f = control::parse_frame(&buf[..n]).expect("a valid command");
                // {key, len, value} entries after key_num and reserved.
                let mut p = &f.payload[4..];
                let mut reply = [0, 0, 0];
                while p.len() >= 4 {
                    let len = usize::from(u16::from_le_bytes([p[2], p[3]]));
                    let key = u16::from_le_bytes([p[0], p[1]]);
                    if len == 1 {
                        seen.lock().unwrap().push((key, p[4]));
                    }
                    if matches!(key, 0x21 | 0x29) {
                        reply = [0x20, p[0], p[1]];
                    }
                    p = &p[4 + len..];
                }
                let ack = control::build_frame(f.seq, f.cmd_id, 1, &reply);
                sock.send_to(&ack, from).expect("ack");
            }
        });
        (port, settings)
    }

    #[test]
    fn stop_idles_the_lidar_only_when_asked_and_started_here() {
        let (ctx, _mock) = CuContext::new_mock_clock();
        for (start_streaming, idle_on_stop, want) in [
            (true, true, vec![1, 2, 1]),
            (true, false, vec![1, 1]),
            (false, true, vec![]),
        ] {
            let (port, settings) = fake_lidar();
            let mut task = owner(start_streaming, port);
            task.cfg.idle_on_stop = idle_on_stop;
            task.start(&ctx).unwrap();
            task.stop(&ctx).unwrap();
            task.start(&ctx).unwrap();
            let settings = settings.lock().unwrap();
            let modes: Vec<u8> = settings
                .iter()
                .filter(|(key, _)| *key == 0x1A)
                .map(|(_, mode)| *mode)
                .collect();
            assert_eq!(modes, want, "work modes sent");
        }
    }

    #[test]
    fn motor_speed_and_point_rate_follow_the_start_and_may_be_rejected() {
        let (port, settings) = fake_lidar();
        let mut task = owner(true, port);
        task.cfg.motor_speed = Some(crate::protocol::MotorSpeed::High);
        task.cfg.point_rate = Some(crate::protocol::PointRate::P50k);
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("a rejected setting is not fatal");
        let want = [(0x1A, 1), (0x1C, 1), (0x21, 2), (0x29, 1)];
        assert_eq!(*settings.lock().unwrap(), want);
        // Recovery from a stall leaves them alone.
        settings.lock().unwrap().clear();
        task.provision(Duration::from_secs(5)).expect("recovered");
        assert_eq!(*settings.lock().unwrap(), want[..2]);
    }

    #[test]
    fn a_failed_bring_up_does_not_stall_the_first_cycle() {
        // Bound but silent: every command times out.
        let lidar = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut task = owner(true, lidar.local_addr().unwrap().port());
        let (ctx, mock) = CuContext::new_mock_clock();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                mock.set_value(5_000_000_000); // the bring-up took 5 s
            });
            task.start_within(&ctx, Duration::from_millis(100)).unwrap();
        });
        assert_eq!(ctx.now(), t(5_000_000_000));
        // Another task's start() takes 5 s more.
        mock.set_value(10_000_000_000);
        let _ = drive_with(&mut task, &ctx);
        assert!(
            task.stall_rl.allow(ctx.now()),
            "the first cycle did not re-provision"
        );
        assert_eq!(task.last_point_at, Some(t(10_000_000_000)));
    }

    #[test]
    fn stop_releases_the_port_and_start_opens_it_again() {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        for capture_thread in [false, true] {
            let cfg = Mid360Config {
                point_bind: addr.to_string(),
                capture_thread,
                ..Mid360Config::from_component(None).unwrap()
            };
            let mut task = Mid360Lidar::assemble(cfg, None, false).unwrap();
            let (ctx, _mock) = CuContext::new_mock_clock();
            task.start(&ctx).unwrap();
            task.tracker.set_last_udp_cnt(9);
            task.stop(&ctx).unwrap();
            drop(std::net::UdpSocket::bind(addr).expect("the port is free"));
            task.start(&ctx).unwrap();
            assert!(drive_with(&mut task, &ctx).payload().is_none());
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            tx.send_to(&point_packet(500, 0, 96), addr).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while drive_with(&mut task, &ctx).payload().is_none() {
                assert!(std::time::Instant::now() < deadline, "data after a restart");
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(task.tracker.lost_total(), 0, "the pause is not loss");
        }
    }

    #[test]
    fn stop_keeps_an_injected_source() {
        let mut task = task_with(vec![point_packet(0, 0, 96), point_packet(9, 0, 96)]);
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).unwrap();
        assert!(drive_with(&mut task, &ctx).payload().is_some());
        task.stop(&ctx).unwrap();
        task.start(&ctx).unwrap();
        assert!(drive_with(&mut task, &ctx).payload().is_some());
        assert_eq!(task.tracker.lost_total(), 0, "a new sequence after a stop");
    }
}
