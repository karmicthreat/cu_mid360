//! Test support shared by the unit tests (as `crate::test_support`) and the
//! integration tests (`#[path = "../src/test_support.rs"]`). It uses only the
//! public API, through `cu_mid360::` paths (the crate names itself that way
//! for its own tests).
//!
//! Every test target uses a different subset of it, and outside the crate
//! `Header` (`#[non_exhaustive]`) can only be built from `Default` and then
//! assigned.
#![allow(dead_code, clippy::field_reassign_with_default)]

use cu_mid360::protocol::{CART_HIGH_LEN, DataType, HEADER_LEN, Header, IMU_LEN};
use cu_mid360::{CaptureCounts, Datagram, Drained, PacketSource};

/// A datagram: `h` in its wire layout, with `length` set to the total, then
/// `data`.
pub fn datagram(mut h: Header, data: &[u8]) -> Vec<u8> {
    h.length = u16::try_from(HEADER_LEN + data.len()).expect("datagram fits a u16 length");
    let mut b = h.to_bytes().to_vec();
    b.extend_from_slice(data);
    b
}

/// An unsynced CartesianHigh header: `udp_cnt`, device stamp `ts`, `dot_num`
/// points over the Mid-360's 475 µs.
pub fn point_header(udp_cnt: u16, ts: u64, dot_num: u16) -> Header {
    let mut h = Header::default();
    h.data_type = DataType::CartesianHigh;
    h.time_interval = 4750;
    h.dot_num = dot_num;
    h.udp_cnt = udp_cnt;
    h.timestamp_ns = ts;
    h
}

/// An unsynced IMU header: `udp_cnt`, device stamp `ts`, one sample.
pub fn imu_header(udp_cnt: u16, ts: u64) -> Header {
    let mut h = Header::default();
    h.data_type = DataType::Imu;
    h.dot_num = 1;
    h.udp_cnt = udp_cnt;
    h.timestamp_ns = ts;
    h
}

/// A CartesianHigh packet of `dot_num` origin points (all fields zero).
pub fn point_packet(udp_cnt: u16, ts: u64, dot_num: u16) -> Vec<u8> {
    datagram(
        point_header(udp_cnt, ts, dot_num),
        &vec![0; usize::from(dot_num) * CART_HIGH_LEN],
    )
}

/// An IMU sample reading `acc_z_g` on z (everything else 0).
pub fn imu_sample(acc_z_g: f32) -> [u8; IMU_LEN] {
    let mut sample = [0u8; IMU_LEN];
    // Sample layout: gyro x, y, z then acc x, y, z, each an f32 LE.
    sample[20..24].copy_from_slice(&acc_z_g.to_le_bytes());
    sample
}

/// An IMU packet whose one sample reads `acc_z_g` on z (everything else 0).
pub fn imu_packet(udp_cnt: u16, ts: u64, acc_z_g: f32) -> Vec<u8> {
    datagram(imu_header(udp_cnt, ts), &imu_sample(acc_z_g))
}

/// Run `f` on a thread with a 64 MiB stack, for the few tests that still need
/// it: a point batch is ~100 KiB, and unoptimised builds (bincode decoding in
/// particular) keep several copies on the stack of the 2 MiB test thread.
pub fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .expect("spawn")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

/// Wraps a source so a task treats it as live: its software and thread
/// receive stamps are converted by their age against the wall clock, as from a
/// socket. (No control frames follow from it: the tests using it leave
/// `auto_configure` and `start_streaming` off.)
pub struct Live<S>(pub S);

impl<S: PacketSource> PacketSource for Live<S> {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> std::io::Result<Option<Datagram<'b>>> {
        self.0.recv(buf)
    }

    fn drain(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&Datagram<'_>),
    ) -> std::io::Result<Drained> {
        self.0.drain(max, sink)
    }

    fn capture_counts(&self) -> CaptureCounts {
        self.0.capture_counts()
    }

    fn discard_queued(&mut self) -> usize {
        self.0.discard_queued()
    }

    fn ring_slots(&self) -> Option<usize> {
        self.0.ring_slots()
    }
}

#[cfg(feature = "copper")]
#[allow(unused_imports)]
pub use copper_run::*;

#[cfg(feature = "copper")]
mod copper_run {
    use std::net::SocketAddr;

    use cu_mid360::config::{DEFAULT_IMU_BIND, DEFAULT_POINT_BIND};
    use cu_mid360::{
        Mid360ImuBatch, Mid360ImuBatchSource, Mid360PointBatch, Mid360PointBatchSource,
        Mid360StreamStats, PcapReplaySource, Stream,
    };
    use cu29::bincode::Encode;
    use cu29::prelude::*;

    /// The port of a bind address (where the lidar sends).
    pub fn port(bind: &str) -> u16 {
        bind.parse::<SocketAddr>().expect("bind address").port()
    }

    /// What a run of both batch tasks delivered.
    #[derive(Debug, Default)]
    pub struct BatchRun {
        /// `udp_cnt` of every point packet delivered, in order.
        pub point_cnts: Vec<u16>,
        /// `udp_cnt` of every IMU sample delivered, in order.
        pub imu_cnts: Vec<u16>,
        pub points: u64,
        /// Ring + kernel drops reported by the batches.
        pub point_dropped: u64,
        pub imu_dropped: u64,
        /// Refused datagrams reported by either batch.
        pub rejected: u64,
        pub point_backlog_peak: u32,
        pub imu_backlog_peak: u32,
        pub point_batch_peak: usize,
        pub imu_batch_peak: usize,
        /// `udp_cnt` loss from the statistics windows.
        pub point_lost: u64,
        pub imu_lost: u64,
        /// Bytes copper would log for each task's two outputs (`CuMsg`s, bincode
        /// standard config, every cycle).
        pub point_bytes: u64,
        pub point_stats_bytes: u64,
        pub imu_bytes: u64,
    }

    /// Bytes copper would log for `m` (bincode, standard config).
    fn logged_len(m: &impl Encode) -> u64 {
        let cfg = cu29::bincode::config::standard();
        cu29::bincode::encode_to_vec(m, cfg).expect("encode").len() as u64
    }

    /// Run `Mid360PointBatchSource` and `Mid360ImuBatchSource` with the copper
    /// loop at `period_ns` until mock time `end_ns`. `open(dst_port)` opens the
    /// capture for one stream; it is replayed paced against the mock clock and
    /// buffered in a capture ring of the stream's default size, so the tasks
    /// drain exactly as from a live capture. Each task reuses one output pair,
    /// as copper reuses its message slots.
    pub fn run_batches(
        open: impl Fn(u16) -> PcapReplaySource,
        period_ns: u64,
        end_ns: u64,
    ) -> BatchRun {
        let (ctx, mock) = CuContext::new_mock_clock();
        let replay = |bind: &str, stream: Stream| {
            Box::new(
                open(port(bind))
                    .paced({
                        let c = ctx.clock.clone();
                        move || c.now().as_nanos()
                    })
                    .buffered(stream.default_ring_slots()),
            )
        };
        let mut points =
            Mid360PointBatchSource::with_source(None, replay(DEFAULT_POINT_BIND, Stream::Points))
                .expect("point batch task");
        let mut imu =
            Mid360ImuBatchSource::with_source(None, replay(DEFAULT_IMU_BIND, Stream::Imu))
                .expect("imu batch task");
        let mut p = (
            CuMsg::<Mid360PointBatch>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        let mut i = (
            CuMsg::<Mid360ImuBatch>::default(),
            CuMsg::<Mid360StreamStats>::default(),
        );
        // Started first, as copper does. The start and first-cycle discards find
        // nothing: a paced replay enters its ring only as the task drains.
        mock.set_value(1_000);
        points.start(&ctx).expect("start points");
        imu.start(&ctx).expect("start imu");
        let mut r = BatchRun::default();
        let mut now = 1_000u64;
        while now < end_ns {
            mock.set_value(now);
            points.process(&ctx, &mut p).expect("points");
            r.point_bytes += logged_len(&p.0);
            r.point_stats_bytes += logged_len(&p.1);
            if let Some(b) = p.0.payload() {
                r.point_cnts.extend(b.packets().iter().map(|h| h.udp_cnt));
                r.points += b.point_count() as u64;
                r.point_dropped += u64::from(b.counts.ring_dropped + b.counts.kernel_dropped);
                r.rejected += u64::from(b.counts.rejected);
                r.point_backlog_peak = r.point_backlog_peak.max(b.counts.backlog);
                r.point_batch_peak = r.point_batch_peak.max(b.count());
            }
            r.point_lost += p.1.payload().map_or(0, |s| u64::from(s.lost));
            imu.process(&ctx, &mut i).expect("imu");
            r.imu_bytes += logged_len(&i.0) + logged_len(&i.1);
            if let Some(b) = i.0.payload() {
                r.imu_cnts.extend(b.samples().iter().map(|s| s.udp_cnt));
                r.imu_dropped += u64::from(b.counts.ring_dropped + b.counts.kernel_dropped);
                r.rejected += u64::from(b.counts.rejected);
                r.imu_backlog_peak = r.imu_backlog_peak.max(b.counts.backlog);
                r.imu_batch_peak = r.imu_batch_peak.max(b.count());
            }
            r.imu_lost += i.1.payload().map_or(0, |s| u64::from(s.lost));
            now += period_ns;
        }
        r
    }
}
