//! Batch messages: every IMU sample and every point packet received since the
//! previous copper cycle, in one fixed-capacity message.
//!
//! Produced by [`Mid360ImuBatchSource`](crate::Mid360ImuBatchSource) and
//! [`Mid360PointBatchSource`](crate::Mid360PointBatchSource). Both are backed by
//! copper's [`CuArrayVec`], which logs only the filled entries, so the bytes
//! logged follow the data rate, not the capacity.
//!
//! **Times.** Each sample / packet carries the lidar's own time (`device_ns`),
//! the same time mapped to copper time by the stream's `DeviceClock` (`time`,
//! exactly as the single-packet tasks map it; with `clock_synced: passthrough`
//! and a PTP-locked lidar it is the lidar time itself), and its arrival stamp
//! (`rx_ns` in the clock `rx_kind` names). A point's time is its packet's start
//! time plus its index × `point_step_ns`, so it is exact and stored once per
//! packet.
//!
//! **Logging.** A copper task's logging switch (`logging: (enabled: false)`)
//! covers all its outputs. The batch tasks publish their stream statistics as a
//! second output; to keep the statistics in the log while the (large) point
//! batches are not logged, route them through [`Mid360StatsRelay`], whose own
//! output is logged.

use cu_sensor_payloads::PointCloudSoa;
use cu29::bincode::{Decode, Encode};
use cu29::prelude::*;
use cu29::units::si::f32::{Acceleration, AngularVelocity};

use crate::ingest::{CaptureCounts, RxStampKind};
use crate::lidar::{MAX_POINTS, to_point_cloud};
use crate::protocol::{CartesianHighPoint, SeqEvent};
use crate::stats::Mid360StreamStats;
use crate::timebase::{TimeSource, saturate_u32};
use crate::tracker::BatchPayload;

pub use crate::capture::{IMU_BATCH_CAPACITY, POINT_BATCH_PACKETS};
/// Most points in one [`Mid360PointBatch`] (64 packets × 96 points).
pub const POINT_BATCH_POINTS: usize = POINT_BATCH_PACKETS * MAX_POINTS;

/// How a packet's `udp_cnt` followed the previous one on its stream.
pub type Mid360Seq = SeqEvent;

/// One point in the compact layout: the wire's raw millimetres, reflectivity
/// (0–255) and tag.
pub type Mid360Point = CartesianHighPoint;

/// What happened to a stream's datagrams around one batch. The counters are
/// the change since the previous batch and mean the same as the like-named
/// fields of [`Mid360StreamStats`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, Encode, Decode,
)]
pub struct BatchCounts {
    /// Datagrams still waiting in the source after this batch was taken.
    /// Meaningful only when `backlog_known` (a capture ring or a buffered
    /// replay); 0 otherwise.
    pub backlog: u32,
    /// The source can tell its backlog (`false` for a socket read directly,
    /// `capture_thread: false`, or an unbuffered replay).
    pub backlog_known: bool,
    /// Datagrams overwritten in the capture ring before they were read (it was
    /// full), oldest first.
    pub ring_dropped: u32,
    /// Datagrams the kernel dropped on a full socket buffer (`SO_RXQ_OVFL`,
    /// capture thread on Linux).
    pub kernel_dropped: u32,
    /// Datagrams refused: short, of another data type, larger than a ring slot
    /// or unparseable — by the capture thread or the task.
    pub rejected: u32,
}

impl BatchCounts {
    pub(crate) fn new(backlog: Option<usize>, d: &CaptureCounts) -> Self {
        Self {
            backlog: saturate_u32(backlog.unwrap_or(0) as u64),
            backlog_known: backlog.is_some(),
            ring_dropped: saturate_u32(d.ring_dropped),
            kernel_dropped: saturate_u32(d.kernel_dropped),
            rejected: saturate_u32(d.rejected.saturating_add(d.oversize)),
        }
    }

    /// Nothing lost or refused.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.ring_dropped == 0 && self.kernel_dropped == 0 && self.rejected == 0
    }
}

/// How the times of a batch were made, as of its newest entry.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, Encode, Decode,
)]
pub struct BatchClock {
    /// With `clock_synced: wall_clock`, [`TimeSource::WallClock`] while the
    /// lidar follows the wall clock, else [`TimeSource::Estimate`].
    pub source: TimeSource,
    /// `wall_clock` only: how much later the wall clock puts the lidar's stamps
    /// than the estimate does, ns. A small negative value is the smallest delay.
    pub wall_difference_ns: Option<i64>,
}

/// One IMU sample of a [`Mid360ImuBatch`].
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize, Encode, Decode)]
pub struct Mid360ImuSample {
    /// Angular rate (x, y, z), in the IMU frame (see
    /// [`crate::protocol::GRAVITY_MPS2`] for the frame).
    pub gyro: [AngularVelocity; 3],
    /// Acceleration (x, y, z).
    pub accel: [Acceleration; 3],
    /// Lidar time of the sample, ns (epoch per `synced`).
    pub device_ns: u64,
    /// `device_ns` mapped to copper time by the stream's `DeviceClock`.
    pub time: CuTime,
    /// Arrival stamp, ns, in the clock `rx_kind` names (0 when `None`).
    pub rx_ns: u64,
    /// Which clock `rx_ns` is in.
    pub rx_kind: Option<RxStampKind>,
    /// The packet's `udp_cnt`.
    pub udp_cnt: u16,
    /// Its sequence result.
    pub seq: Mid360Seq,
    /// The lidar time is PTP/GPS-synced.
    pub synced: bool,
}

/// All IMU samples received since the previous cycle (at most
/// [`IMU_BATCH_CAPACITY`]; anything beyond waits for the next cycle and is
/// reported in `backlog`). Samples are in arrival order; their spacing is not
/// assumed — integrate over the real `device_ns` intervals.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, Encode, Decode, Reflect)]
#[bincode(decode_context = "()")]
#[reflect(opaque, from_reflect = false)]
pub struct Mid360ImuBatch {
    samples: CuArrayVec<Mid360ImuSample, IMU_BATCH_CAPACITY>,
    /// Backlog, losses and refusals around this batch.
    pub counts: BatchCounts,
    /// How the times were made (the last batch's, when this one is empty).
    pub clock: BatchClock,
}

impl Mid360ImuBatch {
    /// The samples, oldest first.
    #[must_use]
    pub fn samples(&self) -> &[Mid360ImuSample] {
        &self.samples.0
    }

    /// Number of samples.
    #[must_use]
    pub fn count(&self) -> usize {
        self.samples.0.len()
    }

    /// No samples.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.0.is_empty()
    }

    /// Copper-time span from the first to the last sample.
    #[must_use]
    pub fn time_range(&self) -> Option<CuTimeRange> {
        let (first, last) = (self.samples.0.first()?, self.samples.0.last()?);
        Some(CuTimeRange {
            start: first.time,
            end: last.time.max(first.time),
        })
    }

    /// Append a sample; `false` when full.
    pub(crate) fn push(&mut self, s: Mid360ImuSample) -> bool {
        self.samples.0.try_push(s).is_ok()
    }
}

/// The per-packet header of a [`Mid360PointBatch`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, Encode, Decode,
)]
pub struct Mid360PacketInfo {
    /// Lidar time of the packet's first point, ns.
    pub device_ns: u64,
    /// `device_ns` mapped to copper time by the stream's `DeviceClock`.
    pub time: CuTime,
    /// Time between consecutive points, ns (`time_interval / (dot_num − 1)`).
    pub point_step_ns: u32,
    /// Index of the packet's first point in [`Mid360PointBatch::points`].
    pub first_point: u16,
    /// Points the packet contributed.
    pub point_count: u16,
    /// Arrival stamp, ns, in the clock `rx_kind` names (0 when `None`).
    pub rx_ns: u64,
    /// Which clock `rx_ns` is in.
    pub rx_kind: Option<RxStampKind>,
    /// The packet's `udp_cnt`.
    pub udp_cnt: u16,
    /// Its sequence result.
    pub seq: Mid360Seq,
    /// The lidar time is PTP/GPS-synced.
    pub synced: bool,
}

/// All point packets received since the previous cycle (at most
/// [`POINT_BATCH_PACKETS`]; anything beyond waits for the next cycle and is
/// reported in `backlog`), points stored flat in the compact layout with one
/// [`Mid360PacketInfo`] per packet.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, Encode, Decode, Reflect)]
#[bincode(decode_context = "()")]
#[reflect(opaque, from_reflect = false)]
pub struct Mid360PointBatch {
    packets: CuArrayVec<Mid360PacketInfo, POINT_BATCH_PACKETS>,
    points: CuArrayVec<Mid360Point, POINT_BATCH_POINTS>,
    /// Backlog, losses and refusals around this batch.
    pub counts: BatchCounts,
    /// How the times were made (the last batch's, when this one is empty).
    pub clock: BatchClock,
}

impl Mid360PointBatch {
    /// The packet headers, oldest first.
    #[must_use]
    pub fn packets(&self) -> &[Mid360PacketInfo] {
        &self.packets.0
    }

    /// Every point of the batch, packet after packet.
    #[must_use]
    pub fn points(&self) -> &[Mid360Point] {
        &self.points.0
    }

    /// The points of packet `i` (empty if out of range).
    #[must_use]
    pub fn packet_points(&self, i: usize) -> &[Mid360Point] {
        self.packets.0.get(i).map_or(&[], |p| {
            let start = usize::from(p.first_point);
            &self.points.0[start..start + usize::from(p.point_count)]
        })
    }

    /// Number of packets.
    #[must_use]
    pub fn count(&self) -> usize {
        self.packets.0.len()
    }

    /// Number of points.
    #[must_use]
    pub fn point_count(&self) -> usize {
        self.points.0.len()
    }

    /// No packets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.0.is_empty()
    }

    /// Every point with its copper time (packet `time` + index ×
    /// `point_step_ns`), in order.
    pub fn timed_points(&self) -> impl Iterator<Item = (CuTime, &Mid360Point)> + '_ {
        self.packets.0.iter().enumerate().flat_map(move |(i, p)| {
            self.packet_points(i)
                .iter()
                .enumerate()
                .map(move |(j, pt)| {
                    (
                        p.time + CuDuration::from(j as u64 * u64::from(p.point_step_ns)),
                        pt,
                    )
                })
        })
    }

    /// Copper-time span from the first point of the first packet to the last
    /// point of the last.
    #[must_use]
    pub fn time_range(&self) -> Option<CuTimeRange> {
        let (first, last) = (self.packets.0.first()?, self.packets.0.last()?);
        let span = u64::from(last.point_count.saturating_sub(1)) * u64::from(last.point_step_ns);
        Some(CuTimeRange {
            start: first.time,
            end: (last.time + CuDuration::from(span)).max(first.time),
        })
    }

    /// Convert points into copper's standard `PointCloudSoa` (metres,
    /// reflectivity %, per-point copper time), starting at point index `from`
    /// and stopping when `out` is full. Returns the index of the first point
    /// not written (`point_count()` when all were), so a large batch can be
    /// split over several clouds. Points are appended to what `out` holds.
    pub fn fill_point_cloud<const N: usize>(
        &self,
        from: usize,
        out: &mut PointCloudSoa<N>,
    ) -> usize {
        let packets = &self.packets.0;
        // The packet holding point `from`: the first that ends after it.
        let first = packets
            .partition_point(|p| usize::from(p.first_point) + usize::from(p.point_count) <= from);
        let mut next = from;
        for p in &packets[first..] {
            let start = usize::from(p.first_point);
            let end = start + usize::from(p.point_count);
            let step = CuDuration::from(u64::from(p.point_step_ns));
            let mut t =
                p.time + CuDuration::from((next - start) as u64 * u64::from(p.point_step_ns));
            for point in &self.points.0[next..end] {
                if out.len() >= N {
                    return next;
                }
                out.push(to_point_cloud(point, t));
                t += step;
                next += 1;
            }
        }
        next
    }

    /// Append one packet and its points (at most [`MAX_POINTS`]); `false`, and
    /// nothing appended, when the batch is full.
    pub(crate) fn push_packet(
        &mut self,
        mut info: Mid360PacketInfo,
        points: impl ExactSizeIterator<Item = CartesianHighPoint>,
    ) -> bool {
        if self.packets.0.is_full() || self.points.0.remaining_capacity() < MAX_POINTS {
            return false;
        }
        let first = self.points.0.len();
        // Room for MAX_POINTS was checked above.
        self.points.0.extend(points.take(MAX_POINTS));
        info.first_point = u16::try_from(first).unwrap_or(u16::MAX);
        info.point_count = (self.points.0.len() - first) as u16;
        self.packets.0.push(info);
        true
    }
}

impl BatchPayload for Mid360ImuBatch {
    fn reset(&mut self) {
        self.samples.0.clear();
        self.counts = BatchCounts::default();
    }
    fn counts_mut(&mut self) -> &mut BatchCounts {
        &mut self.counts
    }
    fn set_clock(&mut self, clock: BatchClock) {
        self.clock = clock;
    }
    fn is_empty(&self) -> bool {
        Self::is_empty(self)
    }
    fn time_range(&self) -> Option<CuTimeRange> {
        Self::time_range(self)
    }
    fn for_each_time(&mut self, f: &mut dyn FnMut(u64, bool, &mut CuTime)) {
        for s in self.samples.0.iter_mut() {
            f(s.device_ns, s.synced, &mut s.time);
        }
    }
}

impl BatchPayload for Mid360PointBatch {
    fn reset(&mut self) {
        self.packets.0.clear();
        self.points.0.clear();
        self.counts = BatchCounts::default();
    }
    fn counts_mut(&mut self) -> &mut BatchCounts {
        &mut self.counts
    }
    fn set_clock(&mut self, clock: BatchClock) {
        self.clock = clock;
    }
    fn is_empty(&self) -> bool {
        Self::is_empty(self)
    }
    fn time_range(&self) -> Option<CuTimeRange> {
        Self::time_range(self)
    }
    fn for_each_time(&mut self, f: &mut dyn FnMut(u64, bool, &mut CuTime)) {
        for p in self.packets.0.iter_mut() {
            f(p.device_ns, p.synced, &mut p.time);
        }
    }
}

/// Passes a stream's statistics through unchanged, so they are logged under
/// this task even when the producing task's logging is switched off (copper's
/// logging switch is per task, not per output).
///
/// ```ron
/// (id: "points", type: "cu_mid360::Mid360PointBatchSource", logging: (enabled: false)),
/// (id: "point_stats", type: "cu_mid360::Mid360StatsRelay"),
/// cnx: [
///     (src: "points", dst: "mapper", msg: "cu_mid360::Mid360PointBatch"),
///     (src: "points", dst: "point_stats", msg: "cu_mid360::Mid360StreamStats"),
///     (src: "point_stats", dst: "__nc__", msg: "cu_mid360::Mid360StreamStats"),
/// ]
/// ```
#[derive(Debug, Default, Reflect)]
pub struct Mid360StatsRelay;

impl Freezable for Mid360StatsRelay {}

impl CuTask for Mid360StatsRelay {
    type Resources<'r> = ();
    type Input<'m> = input_msg!(Mid360StreamStats);
    type Output<'m> = output_msg!(Mid360StreamStats);

    fn new(_config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Ok(Self)
    }

    fn process(
        &mut self,
        _ctx: &CuContext,
        input: &Self::Input<'_>,
        output: &mut Self::Output<'_>,
    ) -> CuResult<()> {
        match input.payload() {
            Some(s) => {
                output.tov = input.tov;
                output.set_payload(*s);
            }
            None => output.clear_payload(),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cu29::units::si::acceleration::meter_per_second_squared;
    use cu29::units::si::angular_velocity::radian_per_second;

    fn info(t: u64, step: u32) -> Mid360PacketInfo {
        Mid360PacketInfo {
            device_ns: t,
            time: CuTime::from_nanos(t + 1_000),
            point_step_ns: step,
            ..Mid360PacketInfo::default()
        }
    }

    fn pts(n: usize, base: i32) -> impl ExactSizeIterator<Item = CartesianHighPoint> {
        (0..n as i32).map(move |i| CartesianHighPoint {
            x_mm: base + i,
            y_mm: -(base + i),
            z_mm: 1_000,
            reflectivity: 255,
            tag: 0,
        })
    }

    #[test]
    fn point_batch_times_points_and_caps_capacity() {
        let mut b = Mid360PointBatch::default();
        assert!(b.push_packet(info(0, 5_000), pts(96, 0)));
        assert!(b.push_packet(info(480_000, 5_000), pts(3, 1_000)));
        assert_eq!((b.count(), b.point_count()), (2, 99));
        assert_eq!(b.packet_points(1)[2].x_mm, 1_002);
        let times: Vec<u64> = b.timed_points().map(|(t, _)| t.as_nanos()).collect();
        assert_eq!(times[1] - times[0], 5_000);
        assert_eq!(times[96], 481_000, "second packet starts at its own time");
        assert_eq!(times[98], 491_000);
        let r = b.time_range().unwrap();
        assert_eq!((r.start.as_nanos(), r.end.as_nanos()), (1_000, 491_000));
        // Fill to capacity.
        let mut c = Mid360PointBatch::default();
        for i in 0..POINT_BATCH_PACKETS as u64 {
            assert!(
                c.push_packet(info(i, 1), pts(200, 0)),
                "capped at 96 points"
            );
        }
        assert_eq!(c.point_count(), POINT_BATCH_POINTS);
        assert!(!c.push_packet(info(0, 1), pts(1, 0)), "full");
        c.reset();
        assert!(c.is_empty() && c.point_count() == 0);
    }

    #[test]
    fn point_batch_converts_to_point_cloud_soa_in_chunks() {
        let mut b = Mid360PointBatch::default();
        b.push_packet(info(0, 5_000), pts(96, 0));
        b.push_packet(info(480_000, 5_000), pts(96, 0));
        let mut cloud = PointCloudSoa::<100>::default();
        let next = b.fill_point_cloud(0, &mut cloud);
        assert_eq!((next, cloud.len()), (100, 100));
        assert_eq!(cloud.tov[99].as_nanos(), 481_000 + 3 * 5_000);
        assert!((cloud.x[5].value - 0.005).abs() < 1e-6, "mm → m");
        assert!(
            (cloud.i[0].value - 1.0).abs() < 1e-6,
            "255 → 100 % (ratio 1.0)"
        );
        let mut rest = PointCloudSoa::<100>::default();
        assert_eq!(b.fill_point_cloud(next, &mut rest), 192);
        assert_eq!(rest.len(), 92);
    }

    #[test]
    fn batches_round_trip_through_bincode_and_log_only_filled_entries() {
        // Unoptimised bincode decoding keeps several ~100 KiB copies on the stack.
        crate::test_support::on_big_stack(round_trip_body);
    }

    fn round_trip_body() {
        let cfg = cu29::bincode::config::standard();
        let mut b = Mid360PointBatch::default();
        b.push_packet(info(7, 5_000), pts(96, 3));
        b.counts.backlog = 4;
        let bytes = cu29::bincode::encode_to_vec(&b, cfg).unwrap();
        let (d, _): (Mid360PointBatch, usize) =
            cu29::bincode::decode_from_slice(&bytes, cfg).unwrap();
        assert_eq!(
            (d.packets(), d.points(), d.counts.backlog),
            (b.packets(), b.points(), 4)
        );
        assert!(
            bytes.len() < 96 * 16 + 64,
            "only the filled entries: {} B",
            bytes.len()
        );
        let empty = cu29::bincode::encode_to_vec(Mid360PointBatch::default(), cfg).unwrap();
        assert!(empty.len() < 16, "an empty batch is a few bytes");

        let mut i = Mid360ImuBatch::default();
        i.push(Mid360ImuSample {
            gyro: [0.1, 0.2, 0.3].map(AngularVelocity::new::<radian_per_second>),
            accel: [0.0, 0.0, 9.8].map(Acceleration::new::<meter_per_second_squared>),
            device_ns: 5,
            time: CuTime::from_nanos(6),
            rx_ns: 7,
            rx_kind: Some(RxStampKind::Thread),
            udp_cnt: 9,
            seq: SeqEvent::Gap(2),
            synced: true,
        });
        let bytes = cu29::bincode::encode_to_vec(&i, cfg).unwrap();
        let (d, _): (Mid360ImuBatch, usize) =
            cu29::bincode::decode_from_slice(&bytes, cfg).unwrap();
        assert_eq!(d.samples(), i.samples());
    }

    #[test]
    fn message_sizes_in_memory() {
        let (imu, pts) = (
            std::mem::size_of::<Mid360ImuBatch>(),
            std::mem::size_of::<Mid360PointBatch>(),
        );
        eprintln!(
            "size_of: Mid360ImuBatch {imu} B (sample {} B), Mid360PointBatch {pts} B (point {} B, packet info {} B)",
            std::mem::size_of::<Mid360ImuSample>(),
            std::mem::size_of::<Mid360Point>(),
            std::mem::size_of::<Mid360PacketInfo>(),
        );
        assert_eq!(std::mem::size_of::<Mid360Point>(), 16);
        assert!(imu < 8 * 1024, "{imu}");
        assert!(pts < 110 * 1024, "{pts}");
    }
}
