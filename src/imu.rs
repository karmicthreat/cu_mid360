//! Mid-360 built-in IMU source task.

use cu_sensor_payloads::ImuPayload;
use cu29::prelude::*;

use crate::capture::Stream;
use crate::config::Mid360Config;
use crate::ingest::PacketSource;
use crate::protocol::{HEADER_LEN, Reject, classify_data, imu_drop_reason, parse_imu};
use crate::ratelimit::RateLimiter;
use crate::source::{TaskSource, log_events};
use crate::stats::StreamStatsAccumulator;
use crate::timebase::RxTimebase;
use crate::tracker::{StreamTracker, StreamWatch};

mod batch;
pub use batch::Mid360ImuBatchSource;

/// Source task that listens for Mid-360 IMU UDP packets and emits an
/// [`ImuPayload`] (copper's standard IMU type) per received sample.
///
/// The Mid-360 IMU reports gyro in rad/s and acceleration in units of g
/// (converted to m/s² here). The packet carries no temperature, so temperature
/// is reported as 0 °C.
///
/// Time of validity: through a [`DeviceClock`](crate::DeviceClock) whose modes
/// default to `host_now` for both synced and unsynced packets — i.e. host now
/// (`ctx.now()`), as before. Setting `clock_synced` / `clock_unsynced` in this
/// task's config changes only that mode (so e.g. `clock_synced: "passthrough"`
/// puts lidar and IMU on the same PTP timebase).
#[derive(Reflect)]
#[reflect(from_reflect = false)]
pub struct Mid360Imu {
    #[reflect(ignore)]
    cfg: Mid360Config,
    #[reflect(ignore)]
    source: TaskSource,
    /// The inner task of [`Mid360ImuBatchSource`]: it publishes statistics and
    /// begins on fresh data from any source.
    batch: bool,
    // --- runtime stream state (not part of the reflected config) ---
    /// Sequence accounting, device-clock mapping and statistics.
    #[reflect(ignore)]
    tracker: StreamTracker,
    #[reflect(ignore)]
    dtype_rl: RateLimiter,
}

impl Freezable for Mid360Imu {}

impl Mid360Imu {
    /// Build around `source` or (if `None`) the source the config names.
    fn assemble(
        cfg: Mid360Config,
        source: Option<Box<dyn PacketSource>>,
        batch: bool,
    ) -> CuResult<Self> {
        let mut source = TaskSource::new(&cfg, Stream::Imu, source)?;
        Ok(Self {
            tracker: Self::new_tracker(&cfg, source.is_live(), batch),
            cfg,
            source,
            batch,
            dtype_rl: RateLimiter::warn_default(),
        })
    }

    /// The stream state a start begins with. Statistics are kept when something
    /// reads them: the batch task's second output, or a configured limit.
    fn new_tracker(cfg: &Mid360Config, live: bool, batch: bool) -> StreamTracker {
        let watch = (batch || cfg.stats_limits.any()).then(|| {
            StreamWatch::new(StreamStatsAccumulator::new(
                cfg.stats_window_ns,
                cfg.stamp_gap_tolerance_ns,
                None,
                cfg.stats_limits,
            ))
        });
        let rx = RxTimebase {
            live,
            hardware_is_copper: cfg.rx_hardware_is_copper_time,
            max_age_ns: cfg.rx_max_age_ns(Stream::Imu),
        };
        StreamTracker::new("imu", cfg.task_clock(live), rx, watch, batch)
    }

    /// Construct with an injected [`PacketSource`] instead of a real socket — the
    /// public seam for out-of-crate integration tests (pair with
    /// [`crate::ingest::ScriptedSource`]). Like `new`, this is a passive listener
    /// and does no device bring-up; it just `recv`s from the injected source.
    /// `stop()` keeps it, as it cannot be reopened.
    pub fn with_source(
        config: Option<&ComponentConfig>,
        source: Box<dyn PacketSource>,
    ) -> CuResult<Self> {
        Self::assemble(
            Mid360Config::imu_from_component(config)?,
            Some(source),
            false,
        )
    }
}

impl CuSrcTask for Mid360Imu {
    type Resources<'r> = ();
    type Output<'m> = output_msg!(ImuPayload);

    fn new(config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Self::assemble(Mid360Config::imu_from_component(config)?, None, false)
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        if self.source.start(&self.cfg)? {
            self.tracker = Self::new_tracker(&self.cfg, self.source.is_live(), self.batch);
        }
        // A capture thread has been filling its ring since the source opened:
        // drop that backlog and re-baseline the counters (see
        // `StreamTracker::restart`). A socket read directly is left as it is.
        if let Some(src) = self.source.get() {
            self.tracker.restart(src.as_mut());
        }
        debug!(ctx, "mid360 imu: listening on {}", &self.cfg.imu_bind);
        Ok(())
    }

    fn process(&mut self, ctx: &CuContext, new_msg: &mut Self::Output<'_>) -> CuResult<()> {
        self.step(ctx, new_msg)
    }

    fn stop(&mut self, ctx: &CuContext) -> CuResult<()> {
        // Passive listener: no device command to send. This releases the port and
        // finishes a recording; `start()` opens it again.
        self.source.stop(ctx);
        debug!(ctx, "mid360 imu: stopped");
        Ok(())
    }
}

impl Mid360Imu {
    fn step(&mut self, ctx: &CuContext, new_msg: &mut CuMsg<ImuPayload>) -> CuResult<()> {
        let mut buf = [0u8; 256];
        let (recv, counts) = match self.source.get() {
            Some(src) => {
                log_events(ctx, "imu", src.as_mut());
                // After a start or re-provision, nothing queued before this
                // cycle (from a capture ring; a socket is left as it is).
                self.tracker.begin_cycle(src.as_mut());
                (src.recv(&mut buf), src.capture_counts())
            }
            None => {
                new_msg.clear_payload();
                return Ok(());
            }
        };
        let now = ctx.now();
        self.tracker.poll(ctx, now, counts);
        let dg = match recv {
            Ok(Some(dg)) => dg,
            Ok(None) => {
                new_msg.clear_payload();
                return Ok(());
            }
            Err(e) => return Err(CuError::new_with_cause("mid360: imu recv", e)),
        };

        let header = match classify_data(dg.data, imu_drop_reason) {
            Ok(h) => h,
            Err(reject) => {
                if let Reject::WrongType { header, .. } = reject {
                    // A wrong-type packet still counts in the stream's sequence.
                    let _ = self.tracker.observe(ctx, now, &header, &dg);
                    if self.dtype_rl.allow(now) {
                        warning!(
                            ctx,
                            "mid360 imu: ignoring non-IMU packet (data_type {:?})",
                            header.data_type
                        );
                    }
                }
                new_msg.metadata.set_status(reject.status());
                new_msg.clear_payload();
                return Ok(());
            }
        };

        // Per-stream sequence accounting (rate-limited loss warning) + statistics.
        let _ = self.tracker.observe(ctx, now, &header, &dg);

        let sample = match parse_imu(&dg.data[HEADER_LEN..]) {
            Ok(s) => s,
            Err(_) => {
                new_msg.metadata.set_status("parse error");
                new_msg.clear_payload();
                return Ok(());
            }
        };

        new_msg.tov = Tov::Time(self.tracker.stamp(ctx, now, &mut None, &header, &dg));
        new_msg.set_payload(ImuPayload::from_raw(
            sample.acc_mps2(),
            sample.gyro_rad_s,
            0.0,
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::ScriptedSource;
    use crate::protocol::{DataType, TimeType};
    use crate::test_support::{datagram, imu_header, imu_packet, imu_sample, point_header};

    /// A passive IMU task wired to a scripted source (no real socket).
    fn task_with(frames: Vec<Vec<u8>>) -> Mid360Imu {
        Mid360Imu::with_source(None, Box::new(ScriptedSource::new(frames))).expect("defaults")
    }

    fn drive(task: &mut Mid360Imu) -> CuMsg<ImuPayload> {
        let (ctx, _mock) = CuContext::new_mock_clock();
        let mut msg = CuMsg::<ImuPayload>::default();
        task.process(&ctx, &mut msg)
            .expect("process never errors on these inputs");
        msg
    }

    #[test]
    fn imu_drop_reason_flags_non_imu() {
        assert_eq!(imu_drop_reason(DataType::Imu), None);
        assert_eq!(
            imu_drop_reason(DataType::CartesianHigh),
            Some("wrong data_type")
        );
        assert_eq!(
            imu_drop_reason(DataType::Unknown(3)),
            Some("wrong data_type")
        );
    }

    #[test]
    fn mock_happy_path_emits_imu_payload_with_tov() {
        let mut task = task_with(vec![imu_packet(0, 0, 1.0)]);
        let msg = drive(&mut task);
        assert!(msg.payload().is_some(), "valid IMU frame emits a payload");
        assert!(
            matches!(msg.tov, Tov::Time(_)),
            "IMU plane sets a Tov::Time, got {:?}",
            msg.tov
        );
    }

    #[test]
    fn default_tov_is_host_now_even_for_a_synced_sample() {
        let mut h = imu_header(0, 123_456_789);
        h.time_type = TimeType::Ptp;
        let mut task = task_with(vec![datagram(h, &imu_sample(1.0))]);
        let (ctx, mock) = CuContext::new_mock_clock();
        mock.set_value(1_234);
        let mut msg = CuMsg::<ImuPayload>::default();
        task.process(&ctx, &mut msg).expect("process");
        assert_eq!(msg.tov, Tov::Time(CuTime::from_nanos(1_234)));
    }

    #[test]
    fn mock_wouldblock_clears_payload() {
        let mut task = task_with(vec![]);
        let msg = drive(&mut task);
        assert!(msg.payload().is_none());
    }

    #[test]
    fn mock_wrong_data_type_clears_and_flags() {
        // A CartesianHigh header (data_type = 1) on the IMU socket.
        let mut task = task_with(vec![datagram(point_header(0, 0, 0), &[])]);
        let msg = drive(&mut task);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "wrong data_type");
    }

    #[test]
    fn mock_short_packet_clears_and_flags() {
        let mut task = task_with(vec![vec![0u8; 10]]);
        let msg = drive(&mut task);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "short packet");
    }

    /// A plain task on a capture ring drops what queued between `start()` and
    /// its first cycle, and re-baselines the counters.
    #[test]
    fn plain_task_on_a_capture_ring_discards_on_its_first_cycle() {
        let (mut p, c) = crate::ring::ring(4, 256);
        let mut task =
            Mid360Imu::with_source(None, Box::new(crate::capture::RingSource::with_slots(c, 4)))
                .unwrap();
        let (ctx, _mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        let from = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 56400);
        for i in 0..10u16 {
            p.push(
                &imu_packet(i, u64::from(i) * 5_000_000, 1.0),
                from,
                None,
                None,
            );
        }
        let mut out = CuMsg::<ImuPayload>::default();
        task.process(&ctx, &mut out).unwrap();
        assert!(
            out.payload().is_none(),
            "nothing from before the first cycle"
        );
        p.push(&imu_packet(500, 2_500_000_000, 1.0), from, None, None);
        task.process(&ctx, &mut out).unwrap();
        assert!(out.payload().is_some(), "what arrived after it");
        assert_eq!(
            task.tracker.lost_total(),
            0,
            "the discarded gap is not loss"
        );
        assert_eq!(
            task.tracker.capture_last().ring_dropped,
            6,
            "only what was lost before the first cycle, taken as the baseline"
        );
    }
}
