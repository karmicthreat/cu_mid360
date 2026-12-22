//! The batch tasks at copper loop rates of 50, 100 and 500 Hz against a
//! scripted 200 Hz IMU and ~2,083 Hz point stream: every sample and packet is
//! delivered exactly once, in order, with nothing dropped.
//!
//! The streams are written into an in-memory pcap at their nominal rates and
//! released by a paced, buffered `PcapReplaySource` against the copper mock
//! clock — the same drain path (a capture ring) a live capture uses.

#[path = "../src/test_support.rs"]
mod test_support;

use std::io::Cursor;
use std::net::SocketAddrV4;

use cu_mid360::config::{DEFAULT_IMU_BIND, DEFAULT_POINT_BIND};
use cu_mid360::pcap::PcapWriter;
use cu_mid360::{PcapReplaySource, RxStampKind};

use test_support::{imu_packet, point_packet, port, run_batches};

const SECONDS: u64 = 2;
const POINT_PERIOD_NS: u64 = 480_000; // 2,083.3 pkt/s
const IMU_PERIOD_NS: u64 = 5_000_000; // 200 Hz
const T0: u64 = 1_700_000_000_000_000_000;

/// Both streams, interleaved in time order, as a pcap.
fn scripted_pcap() -> (Vec<u8>, u16, u16) {
    let mut events: Vec<(u64, u16, Vec<u8>)> = Vec::new();
    let n_pts = (SECONDS * 1_000_000_000 / POINT_PERIOD_NS) as u16;
    let n_imu = (SECONDS * 1_000_000_000 / IMU_PERIOD_NS) as u16;
    for i in 0..n_pts {
        let t = u64::from(i) * POINT_PERIOD_NS;
        events.push((t, port(DEFAULT_POINT_BIND), point_packet(i, t, 96)));
    }
    for i in 0..n_imu {
        let t = u64::from(i) * IMU_PERIOD_NS + 123_000;
        events.push((t, port(DEFAULT_IMU_BIND), imu_packet(i, t, 1.0)));
    }
    events.sort_by_key(|e| e.0);
    let mut w = PcapWriter::new(Vec::new()).unwrap();
    let lidar: SocketAddrV4 = "192.168.1.3:56300".parse().unwrap();
    for (t, port, data) in events {
        let dst = SocketAddrV4::new("192.168.1.5".parse().unwrap(), port);
        w.write_udp(T0 + t, Some(RxStampKind::Software), lidar, dst, &data)
            .unwrap();
    }
    (w.into_inner(), n_pts, n_imu)
}

fn run_at(period_ns: u64) {
    let (pcap, n_pts, n_imu) = scripted_pcap();
    let open = |port| PcapReplaySource::from_reader(Cursor::new(pcap.clone()), Some(port)).unwrap();
    let r = run_batches(open, period_ns, (SECONDS + 1) * 1_000_000_000);
    let drops = r.point_dropped + r.imu_dropped + r.rejected;
    let hz = 1_000_000_000 / period_ns;
    eprintln!(
        "{hz} Hz: points {} imu {} drops {drops} max backlog {} max point batch {}",
        r.point_cnts.len(),
        r.imu_cnts.len(),
        r.point_backlog_peak.max(r.imu_backlog_peak),
        r.point_batch_peak
    );
    assert_eq!(
        r.point_cnts,
        (0..n_pts).collect::<Vec<_>>(),
        "{hz} Hz: every point packet once, in order"
    );
    assert_eq!(
        r.imu_cnts,
        (0..n_imu).collect::<Vec<_>>(),
        "{hz} Hz: every IMU sample once, in order"
    );
    assert_eq!(drops, 0);
}

#[test]
fn loop_at_50_hz_delivers_every_event_once() {
    run_at(20_000_000);
}

#[test]
fn loop_at_100_hz_delivers_every_event_once() {
    run_at(10_000_000);
}

#[test]
fn loop_at_500_hz_delivers_every_event_once() {
    run_at(2_000_000);
}
