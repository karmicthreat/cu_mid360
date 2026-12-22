//! Mid-360 point-cloud source task.

use std::net::{Ipv4Addr, SocketAddr};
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
use crate::control;
use crate::ingest::{PacketSource, open_source};
use crate::protocol::{
    CartesianHighPoint, HEADER_LEN, Reject, cartesian_high_points, classify_data, point_drop_reason,
};
use crate::ratelimit::RateLimiter;
use crate::stats::{Mid360StreamStats, StreamStatsAccumulator};
use crate::timebase::RxTimebase;
use crate::tracker::{StatsTask, StreamTracker, StreamWatch, WithStats};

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
/// purpose: a missed WAKEUP ACK is harmless and `stop()` runs on the sequential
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
/// self-heal's worst-case blocking time (~4 s) so attempts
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
pub struct Mid360Lidar {
    #[reflect(ignore)]
    source: Option<Box<dyn PacketSource>>,
    point_bind: String,
    imu_bind: String,
    state_bind: String,
    // control-plane options (used in start())
    auto_configure: bool,
    start_streaming: bool,
    enable_imu: bool,
    lidar_ip: Option<String>,
    host_ip: Option<String>,
    host_prefix_len: u8,
    cmd_port: u16,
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
    /// Assemble the task around an already-constructed [`PacketSource`]. Shared by
    /// [`new`](CuSrcTask::new) (real `AfInetSource`) and [`with_source`](Self::with_source)
    /// (injected source). Parses `known_lidar_ip` from config so a self-heal can
    /// re-provision without re-discovery.
    ///
    /// `with_stats`: keep a statistics window even when no limit is configured
    /// (the [`Mid360LidarWithStats`] task publishes it).
    fn from_config(cfg: Mid360Config, source: Box<dyn PacketSource>, with_stats: bool) -> Self {
        let wants_control = cfg.auto_configure || cfg.start_streaming;
        let owns_device = wants_control && source.is_live();
        if wants_control && !owns_device {
            warning!(
                "mid360 lidar: source is not live (replay/scripted); ignoring auto_configure/start_streaming"
            );
        }
        let known_lidar_ip = cfg
            .lidar_ip
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let watch = (with_stats || cfg.stats_limits.any()).then(|| {
            StreamWatch::new(StreamStatsAccumulator::new(
                cfg.stats_window_ns,
                cfg.stamp_gap_tolerance_ns,
                Some(EXPECTED_DOT_NUM),
                cfg.stats_limits,
            ))
        });
        let tracker = StreamTracker::new(
            "lidar",
            cfg.device_clock(),
            RxTimebase {
                live: source.is_live(),
                hardware_is_copper: cfg.rx_hardware_is_copper_time,
                max_age_ns: cfg.rx_max_age_ns(Stream::Points),
            },
            watch,
        );
        Self {
            source: Some(source),
            point_bind: cfg.point_bind,
            imu_bind: cfg.imu_bind,
            state_bind: cfg.state_bind,
            auto_configure: cfg.auto_configure,
            start_streaming: cfg.start_streaming,
            enable_imu: cfg.enable_imu,
            lidar_ip: cfg.lidar_ip,
            host_ip: cfg.host_ip,
            host_prefix_len: cfg.host_prefix_len,
            cmd_port: cfg.cmd_port,
            owns_device,
            tracker,
            dtype_rl: RateLimiter::warn_default(),
            known_lidar_ip,
            last_point_at: None,
            stall_rl: RateLimiter::new(CuDuration::from_nanos(STALL_RETRY_NANOS)),
        }
    }

    /// Construct with an injected [`PacketSource`] instead of binding a real UDP
    /// socket — the public seam for **out-of-crate integration tests** that drive
    /// the task graph headlessly (pair with [`crate::ingest::ScriptedSource`]).
    /// Does no device bring-up; `start()`/`process()` behave as usual against the
    /// injected source.
    pub fn with_source(
        config: Option<&ComponentConfig>,
        source: Box<dyn PacketSource>,
    ) -> CuResult<Self> {
        <Self as StatsTask>::build(config, Some(source), false)
    }

    fn parsed_lidar_ip(&self) -> Option<Ipv4Addr> {
        self.lidar_ip.as_deref().and_then(|s| s.parse().ok())
    }

    /// Discover (if needed) + set this host as the point-cloud / IMU / state
    /// destination + optionally start streaming. Stores the resolved lidar IP so
    /// a later self-heal can re-provision without re-discovering. `timeout` is the
    /// per-command budget (long for `start()`, short for the self-heal path).
    fn provision(&mut self, timeout: Duration) -> std::io::Result<()> {
        let host_ip: Ipv4Addr = self
            .host_ip
            .as_deref()
            .ok_or_else(|| std::io::Error::other("auto_configure requires host_ip"))?
            .parse()
            .map_err(|_| std::io::Error::other("invalid host_ip"))?;
        let point_port = parse_bind(&self.point_bind)?.port();
        let imu_port = parse_bind(&self.imu_bind)?.port();
        let state_port = parse_bind(&self.state_bind)?.port();
        // Prefer an already-known IP (from config or a prior provision) so a
        // self-heal re-provision skips broadcast discovery entirely.
        let lidar_hint = self.known_lidar_ip.or_else(|| self.parsed_lidar_ip());
        let ip = control::configure(
            host_ip,
            point_port,
            imu_port,
            state_port,
            lidar_hint,
            self.host_prefix_len,
            self.cmd_port,
            self.start_streaming,
            self.enable_imu,
            timeout,
        )?;
        self.known_lidar_ip = Some(ip);
        debug!(
            "mid360: configured lidar {} -> host {} (point {}, imu {}, state {})",
            ip, host_ip, point_port, imu_port, state_port
        );
        Ok(())
    }

    /// Pin the point source to the lidar's 5-tuple (`ip:56300`) for kernel-side
    /// source filtering. Best-effort: a failure leaves the socket unconnected
    /// (still functional, just unfiltered) rather than failing the task.
    fn connect_source(&mut self, ip: Ipv4Addr) {
        if let Some(src) = self.source.as_mut() {
            let peer = SocketAddr::from((ip, control::LIDAR_POINT_PORT));
            match src.connect(peer) {
                Ok(()) => debug!("mid360 lidar: source pinned to {}", peer),
                Err(e) => warning!(
                    "mid360 lidar: connect() to {} failed (continuing unconnected): {}",
                    peer,
                    e.to_string()
                ),
            }
        }
    }

    /// Whether this task is the provisioning owner: it re-provisions a stalled
    /// stream and stops the device on shutdown.
    fn provisions(&self) -> bool {
        self.owns_device && self.auto_configure
    }

    /// Stall watchdog: if this task owns bring-up and no
    /// point packet has arrived for [`STALL_TIMEOUT_NANOS`], re-run the blocking
    /// `configure()` (rate-limited to [`STALL_RETRY_NANOS`]). Only the provisioning
    /// owner self-heals — a passive listener has no host IP to act on.
    ///
    /// **This blocks the copper loop.** Each command waits up to
    /// [`SELF_HEAL_TIMEOUT`] plus one socket timeout (~1.3 s): about 3 s when the
    /// lidar's IP is known, about 4 s when it must also be discovered. It runs
    /// only on a stream that is already dead, at most every [`STALL_RETRY_NANOS`].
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
        // Not yet checked against a real stalled lidar.
        match self.provision(SELF_HEAL_TIMEOUT) {
            Ok(()) => {
                // Re-pin the (possibly newly discovered) lidar 5-tuple.
                if let Some(ip) = self.known_lidar_ip {
                    self.connect_source(ip);
                }
            }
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
        if let Some(src) = self.source.as_mut() {
            self.tracker.restart(src.as_mut());
        }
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

/// The lidar IP to send the graceful stop-streaming command to on shutdown, if
/// any: only a provisioning owner that resolved a lidar IP sends one — a passive
/// listener (or an owner that never resolved an IP) sends nothing. Pure, so the
/// send-gate is unit-testable without the blocking control I/O (mirrors
/// [`should_self_heal`]). Note: `known_lidar_ip` may come straight from config
/// (no successful handshake), so a best-effort, idempotent WAKEUP is intentional.
fn stop_target(auto_configure: bool, known_lidar_ip: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    if auto_configure { known_lidar_ip } else { None }
}

impl CuSrcTask for Mid360Lidar {
    type Resources<'r> = ();
    type Output<'m> = output_msg!(Mid360PointCloud);

    fn new(config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        <Self as StatsTask>::build(config, None, false)
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        // Seed the stall clock so a stream that never starts eventually triggers
        // the self-heal watchdog rather than waiting forever.
        self.last_point_at = Some(ctx.now());
        // Optional device bring-up. Best-effort: a failure here doesn't stop the
        // driver (the lidar may already be configured to stream to this host).
        if !self.owns_device {
            // Passive listener, or a replay/scripted source: no control frames.
        } else if self.auto_configure {
            match self.provision(CONTROL_TIMEOUT) {
                // Pin the source to the (possibly just-discovered) lidar 5-tuple.
                Ok(()) => {
                    if let Some(ip) = self.known_lidar_ip {
                        self.connect_source(ip);
                    }
                }
                Err(e) => error!(
                    ctx,
                    "mid360: auto-configure failed (continuing): {}",
                    e.to_string()
                ),
            }
        } else if self.start_streaming {
            if let Some(ip) = self.parsed_lidar_ip() {
                self.connect_source(ip);
                if let Err(e) =
                    control::start_streaming(ip, self.cmd_port, self.enable_imu, CONTROL_TIMEOUT)
                {
                    warning!(
                        ctx,
                        "mid360: start-streaming failed (continuing): {}",
                        e.to_string()
                    );
                }
            } else {
                warning!(
                    ctx,
                    "mid360: start_streaming set but no/invalid lidar_ip; skipping"
                );
            }
        }
        // A capture thread has been filling its ring since the task was built
        // (and through any bring-up above): start the first cycle clean.
        self.restart_stream();
        debug!(ctx, "mid360 lidar: listening on {}", &self.point_bind);
        Ok(())
    }

    fn process(&mut self, ctx: &CuContext, new_msg: &mut Self::Output<'_>) -> CuResult<()> {
        self.step(ctx, new_msg).map(|_| ())
    }

    fn stop(&mut self, ctx: &CuContext) -> CuResult<()> {
        // If this task owns bring-up and resolved a lidar, best-effort tell it to
        // stop sampling so it doesn't keep blasting UDP at a host port we're about
        // to release. Blocking is acceptable here (the hot loop is done); bounded by
        // SHUTDOWN_TIMEOUT (short — a missed WAKEUP ACK is harmless).
        if let Some(ip) = stop_target(self.provisions(), self.known_lidar_ip)
            && let Err(e) = control::stop_streaming(ip, self.cmd_port, SHUTDOWN_TIMEOUT)
        {
            warning!(
                ctx,
                "mid360 lidar: stop-streaming on shutdown failed (continuing): {}",
                e.to_string()
            );
        }
        // Drop the socket so the bound port is released promptly, not only on Drop.
        self.source = None;
        debug!(ctx, "mid360 lidar: stopped");
        Ok(())
    }
}

/// [`Mid360Lidar`] with a second output: the point stream's watchdog
/// statistics ([`Mid360StreamStats`]), set once per statistics window (about
/// once a second) and empty on every other cycle. See [`WithStats`] for why
/// this is a separate task type.
///
/// ```ron
/// (id: "lidar", type: "cu_mid360::Mid360LidarWithStats", config: { ... }),
/// cnx: [
///     (src: "lidar", dst: "mapper", msg: "cu_mid360::Mid360PointCloud"),
///     (src: "lidar", dst: "monitor", msg: "cu_mid360::Mid360StreamStats"),
/// ]
/// ```
pub type Mid360LidarWithStats = WithStats<Mid360Lidar>;

impl StatsTask for Mid360Lidar {
    type Payload = Mid360PointCloud;

    /// Build from config, around `source` or (if `None`) the source the config
    /// names, keeping a statistics window if `with_stats`.
    fn build(
        config: Option<&ComponentConfig>,
        source: Option<Box<dyn PacketSource>>,
        with_stats: bool,
    ) -> CuResult<Self> {
        Self::assemble(Mid360Config::from_component(config)?, source, with_stats)
    }

    /// One cycle: receive and convert at most one point packet into `new_msg`,
    /// and return the statistics window if it closed this cycle.
    fn step(
        &mut self,
        ctx: &CuContext,
        new_msg: &mut CuMsg<Self::Payload>,
    ) -> CuResult<Option<Mid360StreamStats>> {
        self.step_one(ctx, new_msg)
    }
}

impl Mid360Lidar {
    /// [`StatsTask::build`] for an already-read config (the batch task reads it
    /// with its own defaults).
    fn assemble(
        cfg: Mid360Config,
        source: Option<Box<dyn PacketSource>>,
        with_stats: bool,
    ) -> CuResult<Self> {
        let Some(source) = source else {
            let source = open_source(&cfg, &cfg.point_bind, cfg.rx_timestamping, Stream::Points)
                .map_err(|e| CuError::new_with_cause("mid360: open point source", e))?;
            let mut task = Self::from_config(cfg, source, with_stats);
            // If the lidar IP is already known (configured), pin the 5-tuple now;
            // discovery-mode tasks pin after start()/self-heal resolves the IP.
            if let Some(ip) = task.known_lidar_ip {
                task.connect_source(ip);
            }
            return Ok(task);
        };
        Ok(Self::from_config(cfg, source, with_stats))
    }

    fn step_one(
        &mut self,
        ctx: &CuContext,
        new_msg: &mut CuMsg<Mid360PointCloud>,
    ) -> CuResult<Option<Mid360StreamStats>> {
        let pc = new_msg.payload_mut().insert(Mid360PointCloud::default());

        // Scope the source borrow to the recv itself so the stall watchdog (and
        // the per-stream state below) can take `&mut self` afterwards. The
        // returned `Datagram` borrows `buf`, not `self`, so the source borrow is
        // released as soon as recv returns.
        let mut buf = [0u8; 1500];
        let (recv, counts) = match self.source.as_mut() {
            Some(src) => {
                // After a start or re-provision, nothing queued before this
                // cycle (from a capture ring; a socket is left as it is).
                self.tracker.begin_cycle(src.as_mut());
                (src.recv(&mut buf), src.capture_counts())
            }
            None => {
                new_msg.clear_payload();
                return Ok(None);
            }
        };
        let now = ctx.now();
        let closed = self.tracker.poll(ctx, now, counts).stats;
        let dg = match recv {
            Ok(Some(dg)) => dg,
            // No datagram this cycle (WouldBlock / connect-refused on a wrong IP):
            // give the stall watchdog a chance to fire, then idle.
            Ok(None) => {
                self.maybe_self_heal(ctx, now);
                new_msg.clear_payload();
                return Ok(closed);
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
                return Ok(closed);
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
        Ok(closed)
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
        task.auto_configure = true; // provisioning owner
        task.owns_device = true; // as if the scripted source were a live socket
        task.host_ip = None; // provision() errors immediately (no network)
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
            Mid360Lidar::from_config(limited, src, false)
                .tracker
                .has_watch()
        );
        let src = Box::new(ScriptedSource::new(vec![]));
        let with_stats = <Mid360Lidar as StatsTask>::build(None, Some(src), true).unwrap();
        assert!(with_stats.tracker.has_watch());
    }

    #[test]
    fn plain_task_reports_what_its_capture_ring_lost() {
        // A plain task reading a ring (as with `capture_thread: true`) sees the
        // ring's overwrites in its statistics, like the batch tasks.
        let (mut p, c) = crate::ring::ring(2, 1500);
        let from = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 56300);
        for _ in 0..5 {
            assert!(p.push(&point_packet(0, 0, 96), from, None, None));
        }
        let mut task =
            Mid360LidarWithStats::with_source(None, Box::new(crate::capture::RingSource::new(c)))
                .unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = (
            CuMsg::<Mid360PointCloud>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        task.process(&ctx, &mut out).unwrap();
        mock.set_value(2_000_000_000);
        task.process(&ctx, &mut out).unwrap();
        let s = out.1.payload().expect("window closed");
        assert_eq!(
            (s.packets, s.ring_dropped),
            (1, 3),
            "the second packet opens the next window"
        );
    }

    /// A plain task reading the socket directly keeps `main`'s behaviour: what
    /// sat in the kernel buffer before `start()` is delivered, nothing is
    /// discarded (follow-up 3 applies to the batch tasks only). Loopback.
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
            host_ip: Some("192.0.2.1".to_string()),
            lidar_ip: Some("192.0.2.3".to_string()),
            ..Mid360Config::from_component(None).unwrap()
        };
        let mut task = Mid360Lidar::from_config(cfg, Box::new(ScriptedSource::new(vec![])), false);
        assert!(!task.owns_device);
        assert!(!task.provisions());
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start is a no-op for the device");
        task.stop(&ctx).expect("stop sends nothing");
    }

    #[test]
    fn stop_target_only_for_provisioning_owner_with_known_ip() {
        let ip = Ipv4Addr::new(192, 168, 1, 3);
        assert_eq!(
            stop_target(false, Some(ip)),
            None,
            "passive listener: no send"
        );
        assert_eq!(
            stop_target(true, None),
            None,
            "owner without a resolved IP: no send"
        );
        assert_eq!(
            stop_target(true, Some(ip)),
            Some(ip),
            "provisioning owner with a resolved IP sends the WAKEUP"
        );
    }

    #[test]
    fn stop_releases_socket_without_sending_for_passive_task() {
        // A passive task (auto_configure = false) must release its socket on stop()
        // and attempt no (blocking) device command — if it tried, this test would
        // hang on a network timeout rather than returning instantly.
        let mut task = task_with(vec![]);
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.stop(&ctx).expect("stop ok");
        assert!(task.source.is_none(), "stop() releases the bound socket");
    }
}
