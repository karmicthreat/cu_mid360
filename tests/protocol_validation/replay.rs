//! Run-time replay of the bundled capture through the real tasks, plus the
//! `udp_cnt` semantics check.
//!
//! * `PcapReplaySource` reads `tests/data/mid360.pcap` (an ordinary Wireshark
//!   capture) and the `*WithStats` tasks turn it into clouds / IMU samples and
//!   per-window watchdog statistics; the totals must match the capture facts.
//! * `udp_cnt` is checked to be a **free-running per-stream `u16`** (it does not
//!   restart per frame): consecutive packets step by exactly +1 across the whole
//!   capture while `frame_cnt` never changes — which is what
//!   `protocol::classify_seq` assumes (wrapping +1 = in order).
//!
//! An extra capture can be checked the same way, read-only, without copying it
//! into the repo: `CU_MID360_EXTRA_PCAP=/path/to/capture.pcap cargo test
//! extra_capture -- --nocapture` (skipped when the variable is unset).

use cu_mid360::config::{DEFAULT_IMU_BIND, DEFAULT_POINT_BIND};
use cu_mid360::protocol::{HEADER_LEN, SeqEvent, classify_seq, parse_header};
use cu_mid360::{
    Mid360ImuWithStats, Mid360LidarWithStats, Mid360StreamStats, PacketSource, PcapReplaySource,
    RxStampKind,
};
use cu29::prelude::*;

use crate::capture::{self, PCAP_PATH, facts};
use crate::test_support::{BatchRun, port, run_batches};

/// Totals over a replay: summed window statistics plus what the task emitted.
#[derive(Debug, Default)]
struct Totals {
    windows: Vec<Mid360StreamStats>,
    emitted: u64,
    points: u64,
}

impl Totals {
    fn sum(&self, f: impl Fn(&Mid360StreamStats) -> u32) -> u64 {
        self.windows.iter().map(|w| u64::from(f(w))).sum()
    }
}

/// Drive a `*WithStats` task (`T`, emitting `P`) over the whole capture at
/// `path`, stepping the mock clock by `step_ns` per cycle, counting `size(p)`
/// per emitted payload, and flush the final window.
fn replay<T, P>(path: &str, step_ns: u64, size: impl Fn(&P) -> u64) -> Totals
where
    T: for<'r> CuSrcTask<Resources<'r> = ()>,
    T: for<'m> CuSrcTask<Output<'m> = (CuMsg<P>, CuMsg<Mid360StreamStats>)>,
    P: CuMsgPayload,
{
    let mut cfg = ComponentConfig::new();
    cfg.set("replay_pcap", path.to_string());
    cfg.set("stats_window_ms", 100u64);
    let mut task = T::new(Some(&cfg), ()).expect("replay task");
    let (ctx, mock) = CuContext::new_mock_clock();
    let mut t = Totals::default();
    let mut now = 0u64;
    let mut idle = 0;
    let cycle = |task: &mut T, t: &mut Totals| {
        let mut out = (CuMsg::<P>::default(), CuMsg::<Mid360StreamStats>::default());
        task.process(&ctx, &mut out).expect("process");
        t.windows.extend(out.1.payload().copied());
        out.0.payload().map(&size)
    };
    while idle < 3 {
        match cycle(&mut task, &mut t) {
            Some(n) => {
                t.emitted += 1;
                t.points += n;
                idle = 0;
            }
            None => idle += 1,
        }
        now += step_ns;
        mock.set_value(now);
    }
    // Close the last (partial) window.
    mock.set_value(now + 2_000_000_000);
    cycle(&mut task, &mut t);
    t
}

/// The lidar task over the capture at the nominal 480 µs per cycle.
fn replay_lidar(path: &str) -> Totals {
    replay::<Mid360LidarWithStats, _>(path, 480_000, |pc| pc.len() as u64)
}

/// The IMU task over the capture at 5 ms per cycle.
fn replay_imu(path: &str) -> Totals {
    replay::<Mid360ImuWithStats, _>(path, 5_000_000, |_| 1)
}

#[test]
fn replay_source_yields_every_point_datagram_with_capture_stamps() {
    let mut src =
        PcapReplaySource::open(PCAP_PATH, Some(port(DEFAULT_POINT_BIND))).expect("open fixture");
    let mut buf = [0u8; 1500];
    let mut n = 0usize;
    let mut last_ts = 0u64;
    let mut expected = capture::point_datagrams();
    while let Some(dg) = src.recv(&mut buf).expect("recv") {
        let want = expected.next().expect("fixture has as many");
        assert_eq!(dg.data, want.payload, "datagram {n} bytes");
        let stamp = dg.rx_stamp.expect("capture time as receive stamp");
        assert_eq!(stamp.ns, want.ts_ns);
        assert!(stamp.ns >= last_ts, "capture order");
        last_ts = stamp.ns;
        n += 1;
    }
    assert_eq!(n, facts::POINT_PACKETS);
    assert!(src.is_finished());
}

#[test]
fn lidar_replay_matches_the_capture_and_reports_a_clean_stream() {
    let t = replay_lidar(PCAP_PATH);
    assert_eq!(t.emitted as usize, facts::POINT_PACKETS);
    assert_eq!(t.points as usize, facts::TOTAL_POINTS);
    assert!(t.windows.len() >= 6, "0.6 s in 100 ms windows");
    assert_eq!(t.sum(|w| w.packets) as usize, facts::POINT_PACKETS);
    assert_eq!(t.sum(|w| w.unsynced_packets) as usize, facts::POINT_PACKETS);
    assert_eq!(t.sum(|w| w.lost), 0);
    assert_eq!(t.sum(|w| w.duplicate) + t.sum(|w| w.reordered), 0);
    assert_eq!(t.sum(|w| w.dot_num_other), 0);
    assert_eq!(t.sum(|w| w.stamp_backward), 0);
    // Every device stamp in this capture is exactly 480 µs after the previous.
    assert_eq!(t.sum(|w| w.stamp_gap_errors), 0);
    // A foreign (Wireshark) capture's times replay as software receive stamps.
    assert_eq!(t.sum(|w| w.transit_samples) as usize, facts::POINT_PACKETS);
    assert_eq!(t.sum(|w| w.transit_skipped), 0);
    for w in &t.windows {
        assert_eq!(w.breaches, 0, "no limits configured");
        if w.packets > 0 {
            assert_eq!(w.transit_kind, Some(RxStampKind::Software));
            assert_eq!(
                (w.time_interval_min_ns, w.time_interval_max_ns),
                (475_000, 475_000)
            );
            // Capture time − device uptime: a constant plus < 2 ms of spread.
            assert!(w.transit_max_ns - w.transit_min_ns < 2_000_000, "{w:?}");
            assert!(w.transit_min_ns <= w.transit_median_ns);
            assert!(w.transit_median_ns <= w.transit_max_ns);
        }
    }
}

#[test]
fn imu_replay_matches_the_capture() {
    let t = replay_imu(PCAP_PATH);
    assert_eq!(t.emitted as usize, facts::IMU_PACKETS);
    assert_eq!(t.sum(|w| w.packets) as usize, facts::IMU_PACKETS);
    assert_eq!(t.sum(|w| w.lost), 0);
    assert_eq!(t.sum(|w| w.stamp_backward), 0);
    // IMU headers carry time_interval = 0 → no spacing check, no dot_num check.
    assert_eq!(t.sum(|w| w.stamp_gap_errors), 0);
    assert_eq!(t.sum(|w| w.dot_num_other), 0);
}

/// Per-stream `udp_cnt` behaviour over a sequence of datagrams: returns
/// `(packets, in-order steps, gaps (events, packets lost), other events,
/// wraps, distinct frame_cnt values)`.
fn udp_cnt_profile<'a>(
    payloads: impl Iterator<Item = &'a [u8]>,
) -> (usize, usize, (usize, u64), usize, usize, usize) {
    let mut last = None;
    let (mut n, mut ok, mut gaps, mut lost, mut other, mut wraps) = (0, 0, 0, 0u64, 0, 0);
    let mut frames = std::collections::BTreeSet::new();
    for p in payloads {
        let h = parse_header(p).expect("header");
        n += 1;
        frames.insert(h.frame_cnt);
        if last.is_some_and(|l: u16| h.udp_cnt < l) {
            wraps += 1;
        }
        match classify_seq(last, h.udp_cnt) {
            SeqEvent::First => {}
            SeqEvent::Ok => ok += 1,
            SeqEvent::Gap(k) => {
                gaps += 1;
                lost += u64::from(k);
            }
            _ => other += 1,
        }
        last = Some(h.udp_cnt);
    }
    (n, ok, (gaps, lost), other, wraps, frames.len())
}

#[test]
fn udp_cnt_is_a_free_running_u16_per_stream() {
    let (n, ok, gaps, other, _wraps, frames) =
        udp_cnt_profile(capture::point_datagrams().map(|d| d.payload));
    assert_eq!(n, facts::POINT_PACKETS);
    assert_eq!(
        ok,
        n - 1,
        "every point packet is exactly +1 on the previous"
    );
    assert_eq!((gaps, other), ((0, 0), 0));
    assert_eq!(
        frames, 1,
        "frame_cnt never changes, so udp_cnt cannot be per-frame"
    );

    let (n, ok, gaps, other, _wraps, _frames) =
        udp_cnt_profile(capture::imu_datagrams().map(|d| d.payload));
    assert_eq!(n, facts::IMU_PACKETS);
    assert_eq!(ok, n - 1);
    assert_eq!((gaps, other), ((0, 0), 0));
}

/// Optional: the same checks against a capture outside the repo (read-only).
#[test]
fn extra_capture_profile() {
    let Ok(path) = std::env::var("CU_MID360_EXTRA_PCAP") else {
        eprintln!("CU_MID360_EXTRA_PCAP unset; skipping");
        return;
    };
    // Headers of every point / IMU datagram, streamed through the crate's reader.
    let profile = |dst: u16| {
        let file = std::fs::File::open(&path).expect("open extra capture");
        let mut reader = cu_mid360::pcap::PcapReader::new(file).expect("valid pcap");
        let mut headers = Vec::new();
        while let Some(d) = reader.next_udp(Some(dst)).expect("read") {
            if d.payload.len() >= HEADER_LEN {
                headers.push(d.payload[..HEADER_LEN].to_vec());
            }
        }
        udp_cnt_profile(headers.iter().map(Vec::as_slice))
    };
    let pts = profile(port(DEFAULT_POINT_BIND));
    let imu = profile(port(DEFAULT_IMU_BIND));
    eprintln!("udp_cnt points (n, ok, (gaps, lost), other, wraps, frame_cnt values) = {pts:?}");
    eprintln!("udp_cnt imu    (n, ok, (gaps, lost), other, wraps, frame_cnt values) = {imu:?}");

    let t = replay_lidar(&path);
    eprintln!(
        "lidar replay: emitted {} points {} windows {}",
        t.emitted,
        t.points,
        t.windows.len()
    );
    for w in &t.windows {
        eprintln!(
            "  pkts {:5} pts {:6} lost {} dup {} reord {} sync {}/{} dot_other {} back {} gap_err {:3} ti {}..{} transit spread {:7} ns (min→median {:7} ns)",
            w.packets,
            w.points,
            w.lost,
            w.duplicate,
            w.reordered,
            w.synced_packets,
            w.unsynced_packets,
            w.dot_num_other,
            w.stamp_backward,
            w.stamp_gap_errors,
            w.time_interval_min_ns,
            w.time_interval_max_ns,
            w.transit_max_ns - w.transit_min_ns,
            w.transit_median_ns - w.transit_min_ns,
        );
    }
    let i = replay_imu(&path);
    eprintln!(
        "imu replay: emitted {} windows {}",
        i.emitted,
        i.windows.len()
    );
    for w in &i.windows {
        eprintln!(
            "  pkts {:4} lost {} back {} transit spread {:7} ns (min→median {:7} ns)",
            w.packets,
            w.lost,
            w.stamp_backward,
            w.transit_max_ns - w.transit_min_ns,
            w.transit_median_ns - w.transit_min_ns,
        );
    }
    assert_eq!(t.sum(|w| w.packets), t.emitted);
}

// --- batch tasks -------------------------------------------------------------

/// First and last capture time (ns) of the datagrams to the default ports.
fn capture_span(path: &str) -> (u64, u64) {
    let mut r =
        cu_mid360::pcap::PcapReader::new(std::fs::File::open(path).expect("open")).expect("pcap");
    let ports = [port(DEFAULT_POINT_BIND), port(DEFAULT_IMU_BIND)];
    let (mut first, mut last) = (u64::MAX, 0);
    while let Some(d) = r.next_udp(None).expect("read") {
        if ports.contains(&d.dst_port) {
            first = first.min(d.ts_ns);
            last = last.max(d.ts_ns);
        }
    }
    (first, last)
}

/// Replay the capture at `path` through both batch tasks with the copper loop
/// at `period_ns`, until 3 s after its last datagram. Returns the run and the
/// capture's span (first to last datagram of either stream), ns.
fn batch_replay(path: &str, period_ns: u64) -> (BatchRun, u64) {
    let (first, last) = capture_span(path);
    let open = |port| PcapReplaySource::open(path, Some(port)).expect("open");
    let span_ns = last - first;
    (
        run_batches(open, period_ns, span_ns + 3_000_000_000),
        span_ns,
    )
}

/// Print one run as a table row (with `--nocapture`).
fn report(name: &str, hz: u64, r: &BatchRun, span_ns: u64) {
    let secs = span_ns as f64 / 1e9;
    eprintln!(
        "{name} @ {hz:3} Hz: points {} pkts / {} pts, imu {}, dropped {}/{}, rejected {}, lost {}/{}, backlog peak {}/{}, batch peak {}/{}, logged {:.0} B/s points (+{:.0} B/s their stats), {:.0} B/s imu+stats (span {:.2} s)",
        r.point_cnts.len(),
        r.points,
        r.imu_cnts.len(),
        r.point_dropped,
        r.imu_dropped,
        r.rejected,
        r.point_lost,
        r.imu_lost,
        r.point_backlog_peak,
        r.imu_backlog_peak,
        r.point_batch_peak,
        r.imu_batch_peak,
        r.point_bytes as f64 / secs,
        r.point_stats_bytes as f64 / secs,
        r.imu_bytes as f64 / secs,
        secs,
    );
}

#[test]
fn batch_tasks_deliver_the_whole_capture_at_50_100_500_hz() {
    for hz in [50u64, 100, 500] {
        let (r, span) = batch_replay(PCAP_PATH, 1_000_000_000 / hz);
        report("mid360", hz, &r, span);
        assert_eq!(r.point_cnts.len(), facts::POINT_PACKETS, "{hz} Hz");
        assert_eq!(r.points as usize, facts::TOTAL_POINTS, "{hz} Hz");
        assert_eq!(r.imu_cnts.len(), facts::IMU_PACKETS, "{hz} Hz");
        assert_eq!((r.point_dropped, r.imu_dropped, r.rejected), (0, 0, 0));
        assert_eq!((r.point_lost, r.imu_lost), (0, 0));
    }
}

/// Optional: the batch tasks over the capture named by `CU_MID360_EXTRA_PCAP`
/// (read-only). Totals must equal the capture's packet counts and the reported
/// loss must equal the `udp_cnt` gaps in the file.
#[test]
fn extra_capture_batch_replay() {
    let Ok(path) = std::env::var("CU_MID360_EXTRA_PCAP") else {
        eprintln!("CU_MID360_EXTRA_PCAP unset; skipping");
        return;
    };
    let headers = |dst: u16| {
        let mut r = cu_mid360::pcap::PcapReader::new(std::fs::File::open(&path).expect("open"))
            .expect("pcap");
        let mut v = Vec::new();
        while let Some(d) = r.next_udp(Some(dst)).expect("read") {
            v.push(d.payload[..HEADER_LEN.min(d.payload.len())].to_vec());
        }
        v
    };
    let (pts, imu) = (
        headers(port(DEFAULT_POINT_BIND)),
        headers(port(DEFAULT_IMU_BIND)),
    );
    let (_, _, (_, pts_lost), _, _, _) = udp_cnt_profile(pts.iter().map(Vec::as_slice));
    let (_, _, (_, imu_lost), _, _, _) = udp_cnt_profile(imu.iter().map(Vec::as_slice));
    for hz in [50u64, 100, 500] {
        let (r, span) = batch_replay(&path, 1_000_000_000 / hz);
        report("extra", hz, &r, span);
        assert_eq!(r.point_cnts.len(), pts.len(), "{hz} Hz");
        assert_eq!(r.imu_cnts.len(), imu.len(), "{hz} Hz");
        assert_eq!((r.point_lost, r.imu_lost), (pts_lost, imu_lost), "{hz} Hz");
        assert_eq!((r.point_dropped, r.imu_dropped), (0, 0), "{hz} Hz");
    }
}
