//! [`Mid360ImuBatchSource`]: every IMU sample since the previous cycle.

use cu29::prelude::*;
use cu29::units::si::acceleration::meter_per_second_squared;
use cu29::units::si::angular_velocity::radian_per_second;
use cu29::units::si::f32::{Acceleration, AngularVelocity};

use super::Mid360Imu;
use crate::batch::{IMU_BATCH_CAPACITY, Mid360ImuBatch, Mid360ImuSample};
use crate::config::Mid360Config;
use crate::ingest::{Datagram, PacketSource};
use crate::protocol::{HEADER_LEN, classify_data, imu_drop_reason, parse_imu};
use crate::tracker::{BatchSource, BatchTask, StreamTracker};

/// Source task that drains the IMU stream each cycle into one
/// [`Mid360ImuBatch`] (up to 64 samples; the rest waits for the next cycle and
/// is reported as `counts.backlog`), plus the stream's
/// [`Mid360StreamStats`](crate::Mid360StreamStats) once per window as a second
/// output (with the IMU interval minimum, maximum and jitter).
///
/// By default it reads the socket through a capture thread (see
/// [`crate::capture`]; `rx_timestamping` then defaults to `software`); an
/// explicit `capture_thread: false` reads the socket directly (backlog
/// unknown). Everything else is [`Mid360Imu`]'s: the same config keys, passive
/// listener, sequence accounting and `DeviceClock` mapping, except the clock
/// defaults, which are the point batch's: `clock_synced: min_offset` and
/// `clock_unsynced: min_offset`, so each sample's `time` is its lidar stamp
/// mapped through the clock and the samples of a batch are spaced by their
/// lidar stamps (the plain `Mid360Imu` keeps `host_now`). Set
/// `clock_synced: passthrough` when copper runs on the lidar's PTP master; an
/// explicit `host_now` gives every sample of a batch the cycle's time. A
/// different type from `Mid360Imu`, whose output is unchanged.
/// Tests and simulation can inject a source with `with_source`.
///
/// ```ron
/// (id: "imu", type: "cu_mid360::Mid360ImuBatchSource",
///  config: { "imu_bind": "0.0.0.0:56401" }),
/// cnx: [
///     (src: "imu", dst: "localiser", msg: "cu_mid360::Mid360ImuBatch"),
///     (src: "imu", dst: "monitor", msg: "cu_mid360::Mid360StreamStats"),
/// ]
/// ```
pub type Mid360ImuBatchSource = BatchSource<Mid360Imu>;

impl BatchTask for Mid360Imu {
    const NAME: &'static str = "Mid360ImuBatchSource";
    const PATH: &'static str = "cu_mid360::Mid360ImuBatchSource";
    type Batch = Mid360ImuBatch;
    const CAPACITY: usize = IMU_BATCH_CAPACITY;

    fn build_batch(
        config: Option<&ComponentConfig>,
        source: Option<Box<dyn PacketSource>>,
    ) -> CuResult<Self> {
        Self::assemble(
            Mid360Config::imu_batch_from_component(config)?,
            source,
            true,
        )
    }

    fn parts(&mut self) -> (Option<&mut Box<dyn PacketSource>>, &mut StreamTracker) {
        (self.source.get(), &mut self.tracker)
    }

    fn take(
        tracker: &mut StreamTracker,
        ctx: &CuContext,
        now: CuTime,
        wall_ns: &mut Option<u64>,
        dg: &Datagram<'_>,
        batch: &mut Mid360ImuBatch,
    ) -> bool {
        // Live or replayed, a refused datagram reaches neither the sequence
        // accounting nor the clock.
        let (Ok(h), Ok(s)) = (
            classify_data(dg.data, imu_drop_reason),
            parse_imu(dg.data.get(HEADER_LEN..).unwrap_or(&[])),
        ) else {
            return false;
        };
        let seq = tracker.observe(ctx, now, &h, dg);
        tracker.note(now, wall_ns, &h, dg);
        // Never full: at most CAPACITY datagrams per drain.
        let _ = batch.push(Mid360ImuSample {
            gyro: s.gyro_rad_s.map(AngularVelocity::new::<radian_per_second>),
            accel: s
                .acc_mps2()
                .map(Acceleration::new::<meter_per_second_squared>),
            device_ns: h.timestamp_ns,
            // Set once the whole batch is observed (`StreamTracker::settle`).
            time: CuTime::default(),
            rx_ns: dg.rx_stamp.map_or(0, |s| s.ns),
            rx_kind: dg.rx_stamp.map(|s| s.kind),
            udp_cnt: h.udp_cnt,
            seq,
            synced: h.time_type.is_synced(),
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mid360StreamStats;
    use crate::capture::RingSource;
    use crate::ingest::{RxStamp, ScriptedSource};
    use crate::protocol::TimeType;
    use crate::ring::ring;
    use crate::test_support::{Live, datagram, imu_header, imu_packet, imu_sample};
    use crate::timebase::wall_now_ns;

    #[test]
    fn imu_burst_is_batched_with_backlog_and_units() {
        let frames: Vec<_> = (0..100u16)
            .map(|i| imu_packet(i, u64::from(i) * 5_000_000, 1.0))
            .collect();
        let mut task =
            Mid360ImuBatchSource::with_source(None, Box::new(ScriptedSource::new(frames))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut seen = Vec::new();
        let mut out = (
            CuMsg::<Mid360ImuBatch>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        // The first cycle sees samples 0..=63 (the newest just in); the second,
        // 180 ms later, the 36 that followed.
        let t0 = 10_000_000_000u64;
        for (n, backlog, now) in [(64, 36, t0), (36, 0, t0 + 180_000_000)] {
            mock.set_value(now);
            task.process(&ctx, &mut out).unwrap();
            let b = out.0.payload().expect("batch");
            assert_eq!((b.count(), b.counts.backlog as usize), (n, backlog));
            for s in b.samples() {
                assert!((s.accel[2].raw() - 9.806_65).abs() < 1e-5, "g → m/s²");
                assert_eq!(s.device_ns, u64::from(s.udp_cnt) * 5_000_000);
                // Unsynced, no receive stamps (`min_offset`, the batch
                // default): device stamp + one estimate, the newest sample of
                // the first batch at that cycle's time.
                assert_eq!(
                    s.time.as_nanos(),
                    t0 - 63 * 5_000_000 + s.device_ns,
                    "{s:?}"
                );
                seen.push(s.udp_cnt);
            }
        }
        assert_eq!(seen, (0..100).collect::<Vec<_>>());
    }

    /// A synced (PTP) IMU stream at 200 Hz drained by a 100 Hz loop, two
    /// samples a cycle, with `config`: each batch's `(copper time, lidar
    /// stamp)` pairs and the cycle's copper time.
    fn synced_imu_batches(config: Option<&ComponentConfig>) -> Vec<(u64, Vec<(u64, u64)>)> {
        let (mut p, c) = ring(256, 256);
        let mut task =
            Mid360ImuBatchSource::with_source(config, Box::new(RingSource::new(c))).expect("task");
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = (
            CuMsg::<Mid360ImuBatch>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        let lidar: std::net::SocketAddrV4 = "192.168.1.3:56400".parse().unwrap();
        let d0 = 1_700_000_000_000_000_000u64; // PTP time, ns
        let mut batches = Vec::new();
        for k in 0..10u16 {
            for i in 2 * k..2 * k + 2 {
                let mut h = imu_header(i, d0 + u64::from(i) * 5_000_000);
                h.time_type = TimeType::Ptp;
                assert!(p.push(&datagram(h, &imu_sample(1.0)), lidar, None, None));
            }
            // Copper on the lidar's master clock, just after the newer sample.
            let now = d0 + 5_100_000 + u64::from(k) * 10_000_000;
            mock.set_value(now);
            task.process(&ctx, &mut out).expect("process");
            let b = out.0.payload().expect("batch");
            assert_eq!(b.count(), 2, "cycle {k}");
            assert!(b.samples().iter().all(|s| s.synced));
            let s = b.samples().iter();
            batches.push((now, s.map(|s| (s.time.as_nanos(), s.device_ns)).collect()));
        }
        batches
    }

    /// Times strictly increase, within a batch and across batches, and are
    /// spaced exactly by the lidar stamps.
    fn assert_spaced_by_lidar_stamps(batches: &[(u64, Vec<(u64, u64)>)]) {
        let all: Vec<(u64, u64)> = batches.iter().flat_map(|(_, b)| b.clone()).collect();
        for (i, w) in all.windows(2).enumerate() {
            let ((t0, d0), (t1, d1)) = (w[0], w[1]);
            assert!(t1 > t0, "sample {}: {t0} then {t1}", i + 1);
            assert_eq!(t1 - t0, d1 - d0, "sample {}", i + 1);
        }
    }

    /// Synced samples in an IMU batch are placed by their lidar stamps by
    /// default (`min_offset`, as the point batch), not all at the cycle's time.
    #[test]
    fn synced_imu_batch_is_spaced_by_the_lidar_stamps_by_default() {
        assert_spaced_by_lidar_stamps(&synced_imu_batches(None));
    }

    #[test]
    fn synced_imu_batch_in_passthrough_is_the_lidar_time() {
        let mut cc = ComponentConfig::new();
        cc.set("clock_synced", "passthrough".to_string());
        let batches = synced_imu_batches(Some(&cc));
        assert_spaced_by_lidar_stamps(&batches);
        for (_, b) in &batches {
            assert!(b.iter().all(|&(t, d)| t == d), "{b:?}");
        }
    }

    /// An explicit `host_now` is honoured: one time per cycle, the cycle's.
    #[test]
    fn synced_imu_batch_with_explicit_host_now_gets_the_cycle_time() {
        let mut cc = ComponentConfig::new();
        cc.set("clock_synced", "host_now".to_string());
        for (now, b) in synced_imu_batches(Some(&cc)) {
            assert!(b.iter().all(|&(t, _)| t == now), "{now}: {b:?}");
        }
    }

    /// A full IMU ring (256 samples, ~1.28 s at 200 Hz) drained after a 1.5 s
    /// stall: every sample is placed by its own receive stamp and lidar stamp,
    /// so the times strictly increase, spaced by the lidar stamps, and nothing
    /// is clamped (finding 5).
    #[test]
    fn a_stalled_imu_ring_drains_without_dragging_times_forward() {
        let (mut p, c) = ring(256, 256);
        let mut cc = ComponentConfig::new();
        cc.set("clock_unsynced", "min_offset".to_string());
        let mut task =
            Mid360ImuBatchSource::with_source(Some(&cc), Box::new(Live(RingSource::new(c))))
                .unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        let mut out = (
            CuMsg::<Mid360ImuBatch>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        // The first cycle (quiet), then the loop stalls.
        mock.set_value(wall_now_ns());
        task.process(&ctx, &mut out).unwrap();
        let lidar: std::net::SocketAddrV4 = "192.168.1.3:56400".parse().unwrap();
        // Received 1.5 s .. 0.225 s ago, 5 ms apart.
        let w0 = wall_now_ns() - 1_500_000_000;
        for i in 0..256u16 {
            let step = u64::from(i) * 5_000_000;
            let stamp = Some(RxStamp::software(w0 + step));
            assert!(p.push(
                &imu_packet(i, 9_000_000_000 + step, 1.0),
                lidar,
                stamp,
                None
            ));
        }
        let mut s: Vec<(u64, u64)> = Vec::new();
        for _ in 0..4 {
            mock.set_value(wall_now_ns());
            task.process(&ctx, &mut out).unwrap();
            let b = out.0.payload().expect("batch");
            s.extend(b.samples().iter().map(|x| (x.time.as_nanos(), x.device_ns)));
        }
        assert_eq!(s.len(), 256);
        for (i, w) in s.windows(2).enumerate() {
            let ((t0, d0), (t1, d1)) = (w[0], w[1]);
            assert!(t1 > t0, "sample {}: {t0} then {t1}", i + 1);
            let spacing = i128::from(t1 - t0) - i128::from(d1 - d0);
            assert!(
                spacing.abs() < 100_000,
                "sample {}: off by {spacing} ns",
                i + 1
            );
        }
        assert_eq!(task.clock_glitches(), 0);
    }
}
