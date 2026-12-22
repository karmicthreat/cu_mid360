//! The driver without Copper: read point packets, check their sequence, put
//! each on the host clock and print one line per second.
//!
//!   cargo run --release --no-default-features --example plain            # live, UDP 56301
//!   cargo run --release --no-default-features --example plain -- tests/data/mid360.pcap
use std::time::{Duration, Instant};

use cu_mid360::capture::{DEFAULT_POINT_BIND, POINT_BATCH_PACKETS};
use cu_mid360::protocol::{
    HEADER_LEN, SeqEvent, cartesian_high_points, classify_data, classify_seq, point_drop_reason,
};
use cu_mid360::timebase::wall_now_ns;
use cu_mid360::{
    CaptureOptions, CaptureSource, DeviceClock, PacketSource, PcapReplaySource, Stream,
};

fn main() -> std::io::Result<()> {
    // A capture thread on the socket, or a recorded capture: same trait.
    let mut source: Box<dyn PacketSource> = match std::env::args().nth(1) {
        Some(pcap) => Box::new(PcapReplaySource::open(pcap, Some(56301))?.paced_realtime()),
        None => Box::new(CaptureSource::spawn(&CaptureOptions::new(
            Stream::Points,
            DEFAULT_POINT_BIND,
        ))?),
    };
    let (mut clock, mut last_cnt) = (DeviceClock::new(), None);
    let (mut points, mut lost, mut nearest_mm, mut last_ns) = (0u64, 0u64, i64::MAX, 0u64);
    let mut report = Instant::now();
    loop {
        let now = wall_now_ns(); // one clock read per cycle, not per packet
        source.drain(POINT_BATCH_PACKETS, &mut |dg| {
            let Ok(h) = classify_data(dg.data, point_drop_reason) else {
                return;
            };
            if let SeqEvent::Gap(n) = classify_seq(last_cnt.replace(h.udp_cnt), h.udp_cnt) {
                lost += u64::from(n);
            }
            // Host (wall) time of the packet's first point, ns; point i is
            // `t0 + i * h.point_step_ns()` later. The kernel's receive stamp,
            // when there is one, is on the same clock.
            let rx = dg.rx_stamp.map(|s| s.ns);
            let t0 = clock.map_with_rx(h.timestamp_ns, now, rx, h.time_type.is_synced());
            last_ns = t0;
            for p in cartesian_high_points(&dg.data[HEADER_LEN..], usize::from(h.dot_num)) {
                points += 1;
                if (p.x_mm, p.y_mm, p.z_mm) != (0, 0, 0) {
                    let r2 = [p.x_mm, p.y_mm, p.z_mm].map(|v| i64::from(v).pow(2));
                    nearest_mm = nearest_mm.min((r2.iter().sum::<i64>() as f64).sqrt() as i64);
                }
            }
        })?;
        while let Some(problem) = source.next_event() {
            eprintln!("{problem}");
        }
        if report.elapsed() >= Duration::from_secs(1) {
            let c = source.capture_counts();
            if points == 0 {
                nearest_mm = 0;
            }
            println!(
                "{points} points, {lost} packets lost, nearest {nearest_mm} mm, last t0 {last_ns} ns, ring drops {}, kernel drops {}",
                c.ring_dropped, c.kernel_dropped
            );
            (points, nearest_mm, report) = (0, i64::MAX, Instant::now());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
