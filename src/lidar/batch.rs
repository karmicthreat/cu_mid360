//! [`Mid360PointBatchSource`]: every point packet since the previous cycle.

use cu29::prelude::*;

use super::Mid360Lidar;
use crate::batch::{Mid360PacketInfo, Mid360PointBatch, POINT_BATCH_PACKETS};
use crate::config::Mid360Config;
use crate::ingest::{Datagram, PacketSource};
use crate::protocol::{HEADER_LEN, cartesian_high_points, classify_data, point_drop_reason};
use crate::timebase::saturate_u32;
use crate::tracker::{BatchSource, BatchTask, StreamTracker};

/// Source task that drains the point stream each cycle into one
/// [`Mid360PointBatch`] (up to 64 packets / 6,144 points; the rest waits for
/// the next cycle and is reported as `counts.backlog`), plus the stream's
/// [`Mid360StreamStats`](crate::Mid360StreamStats) once per window as a second
/// output.
///
/// By default it reads the socket through a capture thread (see
/// [`crate::capture`]; `rx_timestamping` then defaults to `software`), so no
/// packet waits on the copper loop and each carries its own arrival stamp. An
/// explicit `capture_thread: false` reads the socket directly instead (backlog
/// unknown). Everything else is [`Mid360Lidar`]'s: the same config keys,
/// `auto_configure` bring-up, stall self-heal, stop, sequence accounting and
/// `DeviceClock` mapping, applied to every packet. A different type from
/// `Mid360Lidar`, whose output is unchanged. Tests and simulation can inject a
/// source with `with_source`.
///
/// To log the statistics while the point batches are not logged, connect the
/// statistics to a [`Mid360StatsRelay`](crate::Mid360StatsRelay).
///
/// ```ron
/// (id: "points", type: "cu_mid360::Mid360PointBatchSource",
///  config: { "point_bind": "0.0.0.0:56301" }),
/// cnx: [
///     (src: "points", dst: "mapper", msg: "cu_mid360::Mid360PointBatch"),
///     (src: "points", dst: "monitor", msg: "cu_mid360::Mid360StreamStats"),
/// ]
/// ```
pub type Mid360PointBatchSource = BatchSource<Mid360Lidar>;

impl BatchTask for Mid360Lidar {
    const NAME: &'static str = "Mid360PointBatchSource";
    const PATH: &'static str = "cu_mid360::Mid360PointBatchSource";
    type Batch = Mid360PointBatch;
    const CAPACITY: usize = POINT_BATCH_PACKETS;

    fn build_batch(
        config: Option<&ComponentConfig>,
        source: Option<Box<dyn PacketSource>>,
    ) -> CuResult<Self> {
        Self::assemble(
            Mid360Config::point_batch_from_component(config)?,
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
        batch: &mut Mid360PointBatch,
    ) -> bool {
        // Live or replayed, a refused datagram reaches neither the sequence
        // accounting nor the clock.
        let Ok(h) = classify_data(dg.data, point_drop_reason) else {
            return false;
        };
        let seq = tracker.observe(ctx, now, &h, dg);
        tracker.note(now, wall_ns, &h, dg);
        let info = Mid360PacketInfo {
            device_ns: h.timestamp_ns,
            // Set once the whole batch is observed (`StreamTracker::settle`).
            time: CuTime::default(),
            point_step_ns: saturate_u32(h.point_step_ns()),
            first_point: 0,
            point_count: 0,
            rx_ns: dg.rx_stamp.map_or(0, |s| s.ns),
            rx_kind: dg.rx_stamp.map(|s| s.kind),
            udp_cnt: h.udp_cnt,
            seq,
            synced: h.time_type.is_synced(),
        };
        // Never full: at most CAPACITY packets of ≤ 96 points.
        let _ = batch.push_packet(
            info,
            cartesian_high_points(&dg.data[HEADER_LEN..], usize::from(h.dot_num)),
        );
        true
    }

    fn after_drain(&mut self, ctx: &CuContext, now: CuTime, alive: bool) {
        // Only an accepted CartesianHigh packet proves the point stream useful;
        // a start gets the full stall timeout.
        if alive {
            self.last_point_at = Some(now);
        } else {
            self.maybe_self_heal(ctx, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mid360StreamStats;
    use crate::batch::Mid360Seq;
    use crate::capture::RingSource;
    use crate::ingest::{RxStamp, ScriptedSource};
    use crate::protocol::{CART_HIGH_LEN, Header, TimeType};
    use crate::ring::ring;
    use crate::test_support::{Live, datagram, imu_packet, point_header};
    use crate::timebase::wall_now_ns;

    /// An unsynced CartesianHigh header for `udp_cnt` at device stamp `ts`.
    fn header(cnt: u16, ts: u64) -> Header {
        point_header(cnt, ts, 96)
    }

    /// A packet with `h`'s header and 96 points whose x encodes `udp_cnt`.
    fn packet_with(h: Header) -> Vec<u8> {
        let mut data = vec![0u8; 96 * CART_HIGH_LEN];
        for point in data.as_chunks_mut::<CART_HIGH_LEN>().0 {
            point[..4].copy_from_slice(&i32::from(h.udp_cnt).to_le_bytes());
        }
        datagram(h, &data)
    }

    fn packet(cnt: u16, ts: u64) -> Vec<u8> {
        packet_with(header(cnt, ts))
    }

    type Out = (CuMsg<Mid360PointBatch>, CuMsg<Mid360StreamStats>);

    /// One cycle into `out` (allocated once per test and reused, as copper
    /// reuses its message slots).
    fn cycle<'o>(
        task: &mut Mid360PointBatchSource,
        ctx: &CuContext,
        out: &'o mut Out,
    ) -> &'o Mid360PointBatch {
        task.process(ctx, out).expect("process");
        out.0.payload().expect("a batch, empty on a quiet cycle")
    }

    #[test]
    fn burst_larger_than_capacity_carries_backlog_in_order() {
        let frames: Vec<_> = (0..150u16)
            .map(|i| {
                (
                    packet(i, u64::from(i) * 480_000),
                    Some(RxStamp::software(u64::from(i))),
                )
            })
            .collect();
        let mut task = Mid360PointBatchSource::with_source(
            None,
            Box::new(ScriptedSource::with_stamps(frames)),
        )
        .unwrap();
        let (ctx, _mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let mut seen = Vec::new();
        for (want_n, want_backlog) in [(64, 86), (64, 22), (22, 0)] {
            let b = cycle(&mut task, &ctx, &mut out);
            assert_eq!(
                (b.count(), b.counts.backlog as usize),
                (want_n, want_backlog)
            );
            assert!(b.counts.backlog_known, "a script knows what it holds");
            assert_eq!(b.point_count(), want_n * 96);
            for (i, p) in b.packets().iter().enumerate() {
                assert_eq!(b.packet_points(i)[0].x_mm, i32::from(p.udp_cnt));
                assert_eq!(p.point_step_ns, 5_000);
                assert_eq!(p.rx_ns, u64::from(p.udp_cnt));
                seen.push(p.udp_cnt);
            }
            assert!(matches!(out.0.tov, Tov::Range(_)));
        }
        assert_eq!(
            seen,
            (0..150).collect::<Vec<_>>(),
            "each exactly once, in order"
        );
        assert!(
            cycle(&mut task, &ctx, &mut out).is_empty(),
            "idle → an empty batch"
        );
        assert_eq!(out.0.tov, Tov::None);
    }

    #[test]
    fn per_point_times_follow_the_device_clock_and_sequence_is_reported() {
        // Synced packets, passthrough: copper time = lidar time.
        let sync = |cnt: u16, ts: u64| {
            let mut h = header(cnt, ts);
            h.time_type = TimeType::Ptp;
            packet_with(h)
        };
        let frames = vec![
            sync(10, 1_000_000),
            sync(11, 1_480_000),
            sync(14, 2_920_000),
        ];
        let mut cc = ComponentConfig::new();
        cc.set("clock_synced", "passthrough".to_string());
        let mut task =
            Mid360PointBatchSource::with_source(Some(&cc), Box::new(ScriptedSource::new(frames)))
                .unwrap();
        let (ctx, _mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let b = cycle(&mut task, &ctx, &mut out);
        let seqs: Vec<_> = b.packets().iter().map(|p| p.seq).collect();
        assert_eq!(
            seqs,
            vec![Mid360Seq::First, Mid360Seq::Ok, Mid360Seq::Gap(2)]
        );
        let t: Vec<u64> = b.timed_points().map(|(t, _)| t.as_nanos()).collect();
        assert_eq!(
            (t[0], t[95], t[96], t[287]),
            (1_000_000, 1_475_000, 1_480_000, 3_395_000)
        );
        match out.0.tov {
            Tov::Range(r) => assert_eq!(
                (r.start.as_nanos(), r.end.as_nanos()),
                (1_000_000, 3_395_000)
            ),
            other => panic!("{other:?}"),
        }
    }

    /// The lidar's source address, for packets pushed into a test ring.
    fn lidar() -> std::net::SocketAddrV4 {
        "192.168.1.3:56300".parse().unwrap()
    }

    /// Packets in one batch are placed by their own lidar stamps: strictly
    /// increasing and spaced exactly as the lidar stamped them, not all at the
    /// cycle's clock reading (finding 1). `stamped`: the packets carry software
    /// receive stamps from a live capture; otherwise none.
    fn unsynced_batch_follows_the_lidar_stamps(stamped: bool) {
        let (mut p, c) = ring(1024, 1500);
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(Live(RingSource::new(c)))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let d0 = 7_000_000_000; // lidar uptime, ns
        // Arrivals 200 ms ago (well inside any age limit), 30 µs after the lidar
        // stamped each packet.
        let w0 = wall_now_ns() - 200_000_000;
        let mut last = 0u64;
        // A 100 Hz loop against the 2,083 pkt/s stream: 21 packets per cycle.
        for k in 0..5u16 {
            for i in k * 21..(k + 1) * 21 {
                let stamp =
                    stamped.then(|| RxStamp::software(w0 + u64::from(i) * 480_000 + 30_000));
                assert!(p.push(
                    &packet(i, d0 + u64::from(i) * 480_000),
                    lidar(),
                    stamp,
                    None
                ));
            }
            // With live stamps copper time follows the wall clock, as on a host
            // whose copper clock is the system clock.
            mock.set_value(if stamped {
                wall_now_ns()
            } else {
                10_000_000_000 + u64::from(k) * 10_000_000
            });
            let b = cycle(&mut task, &ctx, &mut out);
            assert_eq!(b.count(), 21);
            let pk = b.packets();
            for w in pk.windows(2) {
                let (t0, t1) = (w[0].time.as_nanos(), w[1].time.as_nanos());
                assert!(t1 > t0, "cycle {k}: packet times {t0} then {t1}");
                assert_eq!(t1 - t0, w[1].device_ns - w[0].device_ns, "cycle {k}");
            }
            assert!(
                pk[0].time.as_nanos() >= last,
                "cycle {k}: earlier than the last batch"
            );
            last = pk[pk.len() - 1].time.as_nanos();
            let t: Vec<u64> = b.timed_points().map(|(t, _)| t.as_nanos()).collect();
            assert!(t.windows(2).all(|w| w[1] > w[0]), "cycle {k}: point times");
            match out.0.tov {
                Tov::Range(r) => assert_eq!(
                    (r.start.as_nanos(), r.end.as_nanos()),
                    (t[0], t[t.len() - 1]),
                    "cycle {k}: the message spans the whole batch"
                ),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn unsynced_batch_with_receive_stamps_is_spaced_by_the_lidar_stamps() {
        unsynced_batch_follows_the_lidar_stamps(true);
    }

    #[test]
    fn unsynced_batch_without_receive_stamps_is_spaced_by_the_lidar_stamps() {
        unsynced_batch_follows_the_lidar_stamps(false);
    }

    /// Synced packets with the default `min_offset`: like unsynced ones, placed by
    /// their lidar stamps, strictly increasing within and across batches
    /// (the point batch's synced path, checked).
    #[test]
    fn synced_batch_is_spaced_by_the_lidar_stamps_by_default() {
        let (mut p, c) = ring(1024, 1500);
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(RingSource::new(c))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let d0 = 1_700_000_000_000_000_000u64; // PTP time, ns
        let mut all: Vec<(u64, u64)> = Vec::new();
        for k in 0..5u16 {
            for i in k * 21..(k + 1) * 21 {
                let mut h = header(i, d0 + u64::from(i) * 480_000);
                h.time_type = TimeType::Ptp;
                assert!(p.push(&packet_with(h), lidar(), None, None));
            }
            mock.set_value(10_000_000_000 + u64::from(k) * 21 * 480_000);
            let b = cycle(&mut task, &ctx, &mut out);
            assert_eq!(b.count(), 21);
            all.extend(b.packets().iter().map(|p| (p.time.as_nanos(), p.device_ns)));
            let t: Vec<u64> = b.timed_points().map(|(t, _)| t.as_nanos()).collect();
            assert!(t.windows(2).all(|w| w[1] > w[0]), "cycle {k}: point times");
        }
        for (i, w) in all.windows(2).enumerate() {
            let ((t0, d0), (t1, d1)) = (w[0], w[1]);
            assert!(t1 > t0, "packet {}: {t0} then {t1}", i + 1);
            assert_eq!(t1 - t0, d1 - d0, "packet {}", i + 1);
        }
    }

    /// What queued in the ring before `start()` (during bring-up) is dropped
    /// there, with the counters re-baselined: the first batches hold only what
    /// arrived after start and report no loss (finding 2). (The first cycle
    /// discards again, see the next test; it is quiet here.)
    #[test]
    fn start_discards_what_queued_during_bring_up() {
        let (mut p, c) = ring(1024, 1500);
        // Overflow the ring before start: 476 of these are overwritten.
        for i in 0..1_500u16 {
            p.push(&packet(i, u64::from(i) * 480_000), lidar(), None, None);
        }
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(Live(RingSource::new(c)))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        let mut out = Out::default();
        let b = cycle(&mut task, &ctx, &mut out);
        assert!(b.is_empty() && b.counts.is_quiet(), "{:?}", b.counts);
        for i in 3_000..3_010u16 {
            p.push(&packet(i, u64::from(i) * 480_000), lidar(), None, None);
        }
        mock.set_value(1_000_000);
        let b = cycle(&mut task, &ctx, &mut out);
        let cnts: Vec<u16> = b.packets().iter().map(|p| p.udp_cnt).collect();
        assert_eq!(
            cnts,
            (3_000..3_010).collect::<Vec<_>>(),
            "only post-start data"
        );
        assert_eq!((b.counts.ring_dropped, b.counts.backlog), (0, 0));
        assert_eq!(b.packets()[0].seq, Mid360Seq::First);
        mock.set_value(2_000_000_000);
        cycle(&mut task, &ctx, &mut out);
        let s = out.1.payload().expect("window closed");
        assert_eq!((s.packets, s.lost, s.ring_dropped), (10, 0, 0));
        assert_eq!(s.stamp_gap_errors, 0);
    }

    /// Other tasks' bring-up can block for seconds after this task's
    /// `start()` and before its first cycle. What queued meanwhile (here
    /// enough to overwrite the ring) is dropped at the top of the first cycle,
    /// with the counters re-baselined: the first batch reports no loss and
    /// holds nothing from before that cycle.
    #[test]
    fn first_cycle_discards_what_queued_after_start() {
        let (mut p, c) = ring(1024, 1500);
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(Live(RingSource::new(c)))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        // A deep backlog between start() and the first process(): 476 of
        // these are overwritten.
        for i in 0..1_500u16 {
            p.push(&packet(i, u64::from(i) * 480_000), lidar(), None, None);
        }
        mock.set_value(1_000_000);
        let mut out = Out::default();
        let b = cycle(&mut task, &ctx, &mut out);
        assert!(b.is_empty(), "nothing from before the first cycle");
        assert_eq!((b.counts.ring_dropped, b.counts.backlog), (0, 0));
        assert_eq!(out.0.tov, Tov::None, "a quiet first cycle");
        for i in 3_000..3_010u16 {
            p.push(&packet(i, u64::from(i) * 480_000), lidar(), None, None);
        }
        mock.set_value(11_000_000);
        let b = cycle(&mut task, &ctx, &mut out);
        let cnts: Vec<u16> = b.packets().iter().map(|p| p.udp_cnt).collect();
        assert_eq!(cnts, (3_000..3_010).collect::<Vec<_>>());
        assert_eq!(b.counts.ring_dropped, 0);
        assert_eq!(b.packets()[0].seq, Mid360Seq::First);
        mock.set_value(2_000_000_000);
        cycle(&mut task, &ctx, &mut out);
        let s = out.1.payload().expect("window closed");
        assert_eq!((s.packets, s.lost, s.ring_dropped), (10, 0, 0));
    }

    /// A batch task reading the socket directly (`capture_thread: false`)
    /// does not deliver what sat in the kernel buffer before it started; what
    /// is sent after its first cycle arrives. Loopback.
    #[test]
    fn direct_socket_batch_drops_what_was_sent_before_start() {
        use std::net::UdpSocket;
        use std::time::{Duration, Instant};
        let src = crate::ingest::AfInetSource::bind("127.0.0.1:0").expect("bind");
        let to = src.local_addr().expect("local addr");
        let mut task = Mid360PointBatchSource::with_source(None, Box::new(src)).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        for i in 0..50u16 {
            tx.send_to(&packet(i, u64::from(i) * 480_000), to)
                .expect("send");
        }
        // Loopback queues on send; the pause only makes sure of it.
        std::thread::sleep(Duration::from_millis(100));
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        let mut out = Out::default();
        let mut got: Vec<u16> = cycle(&mut task, &ctx, &mut out)
            .packets()
            .iter()
            .map(|p| p.udp_cnt)
            .collect();
        for i in 3_000..3_005u16 {
            tx.send_to(&packet(i, u64::from(i) * 480_000), to)
                .expect("send");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut now = 1_000_000u64;
        while got.len() < 5 && Instant::now() < deadline {
            now += 10_000_000;
            mock.set_value(now);
            let b = cycle(&mut task, &ctx, &mut out);
            got.extend(b.packets().iter().map(|p| p.udp_cnt));
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(got, (3_000..3_005).collect::<Vec<_>>());
    }

    /// With `min_offset` (the point batch default for synced packets) a packet is
    /// placed by its own receive time, not on the clock of the cycle that
    /// drained it (finding 2).
    #[test]
    fn min_offset_places_a_queued_packet_at_its_receive_time() {
        let (mut p, c) = ring(16, 1500);
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(Live(RingSource::new(c)))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        let mut out = Out::default();
        cycle(&mut task, &ctx, &mut out); // the first cycle, quiet
        let mut h = header(0, 5_000_000_000);
        h.time_type = TimeType::Ptp;
        // Received 0.4 s before the cycle that drains it.
        let rx = wall_now_ns() - 400_000_000;
        p.push(&packet_with(h), lidar(), Some(RxStamp::software(rx)), None);
        let now = 100_000_000_000u64;
        mock.set_value(now);
        let t = cycle(&mut task, &ctx, &mut out).packets()[0]
            .time
            .as_nanos();
        let want = now - 400_000_000;
        assert!(t.abs_diff(want) < 50_000_000, "mapped {t}, want ≈ {want}");
    }

    /// A 25 Hz loop drains at most 64 × 25 = 1,600 packets a second from a
    /// ~2,083 pkt/s stream: the backlog grows and the ring eventually
    /// overwrites. The statistics flag it before the first overwrite, and the
    /// counters then report the loss (finding 3).
    #[test]
    fn a_slow_loop_is_flagged_before_the_ring_overflows() {
        let (mut p, c) = ring(1024, 1500);
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(RingSource::new(c))).unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let (mut sent, mut ring_dropped, mut stats_dropped) = (0u64, 0u64, 0u64);
        let (mut flagged_at, mut warned_at, mut first_drop) = (None, None, None);
        for k in 0..100u64 {
            let now = (k + 1) * 40_000_000;
            while sent * 480_000 < now {
                p.push(&packet(sent as u16, sent * 480_000), lidar(), None, None);
                sent += 1;
            }
            mock.set_value(now);
            ring_dropped += u64::from(cycle(&mut task, &ctx, &mut out).counts.ring_dropped);
            if ring_dropped > 0 {
                first_drop.get_or_insert(k);
            }
            if task.slow_loop_drains() > 0 {
                warned_at.get_or_insert(k);
            }
            if let Some(s) = out.1.payload() {
                stats_dropped += u64::from(s.ring_dropped);
                if s.breaches & crate::stats::BREACH_SLOW_LOOP != 0 {
                    flagged_at.get_or_insert(k);
                }
            }
        }
        let first_drop = first_drop.expect("the ring overflowed");
        let flagged_at = flagged_at.expect("the slow loop was flagged");
        let warned_at = warned_at.expect("the slow loop was warned about");
        assert!(
            warned_at <= flagged_at && flagged_at < first_drop,
            "warned at cycle {warned_at}, flagged at {flagged_at}, first overwrite at {first_drop}"
        );
        assert!(stats_dropped > 0, "the statistics report the loss");
    }

    #[test]
    fn statistics_see_every_accepted_packet_and_refusals_are_counted() {
        let imu = imu_packet(0, 0, 1.0);
        let frames = vec![packet(0, 0), imu, vec![1, 2], packet(1, 480_000)];
        let mut task =
            Mid360PointBatchSource::with_source(None, Box::new(ScriptedSource::new(frames)))
                .unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        let mut out = Out::default();
        let b = cycle(&mut task, &ctx, &mut out);
        assert_eq!((b.count(), b.counts.rejected), (2, 2));
        mock.set_value(2_000_000_000);
        cycle(&mut task, &ctx, &mut out);
        let s = out.1.payload().expect("window closed");
        assert_eq!(
            s.packets, 2,
            "the point packets only: refused ones are not tracked"
        );
        assert_eq!(
            s.duplicate, 0,
            "the IMU-typed packet (udp_cnt 0) did not count"
        );
        assert_eq!(s.rejected, 2, "the same count as the batch");
        assert_eq!(s.stamp_interval_min_ns, 480_000);
    }
}
