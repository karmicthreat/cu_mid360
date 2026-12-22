//! Bring-up tool: capture Mid-360 point-cloud + IMU UDP packets on capture
//! threads (as the batch tasks do), drain them in batches every 10 ms, and print
//! a throttled summary per stream. No Copper runtime, no GPU. Use it to confirm
//! the lidar is reaching this host and the parser agrees with the wire. If
//! nothing arrives, it prints a heartbeat with the likely cause.
//!
//! Each summary line covers one second: packets, batches drained, largest
//! batch, the backlog left after the last drain, and the capture counters (ring
//! overwrites, kernel drops, refused datagrams).
//!
//! Run:  cargo run --example dump -- [point_bind] [imu_bind]
//! e.g.  cargo run --example dump -- 0.0.0.0:56301 0.0.0.0:56401

use std::time::{Duration, Instant};

use cu_mid360::batch::{IMU_BATCH_CAPACITY, POINT_BATCH_PACKETS};
use cu_mid360::config::{DEFAULT_IMU_BIND, DEFAULT_POINT_BIND};
use cu_mid360::protocol::{HEADER_LEN, cartesian_high_points, parse_header, parse_imu};
use cu_mid360::{CaptureOptions, CaptureSource, PacketSource, RxTimestamping, Stream};

/// How often the stand-in "copper loop" drains the rings.
const CYCLE: Duration = Duration::from_millis(10);
/// Throttle the flowing per-stream summaries to one line/sec each.
const SUMMARY_EVERY: Duration = Duration::from_secs(1);
/// How long to wait with no packets before emitting a "no data" heartbeat.
const HEARTBEAT_AFTER: Duration = Duration::from_secs(2);

/// One stream's tally since the last summary.
#[derive(Default)]
struct Tally {
    batches: u64,
    packets: u64,
    largest: usize,
    backlog: usize,
    total: u64,
}

impl Tally {
    fn add(&mut self, delivered: usize, backlog: usize) {
        self.batches += u64::from(delivered > 0);
        self.packets += delivered as u64;
        self.largest = self.largest.max(delivered);
        self.backlog = backlog;
    }
}

fn open(stream: Stream, bind: &str) -> std::io::Result<CaptureSource> {
    let mut opts = CaptureOptions::new(stream, bind);
    opts.rx_timestamping = RxTimestamping::Software; // Linux; elsewhere the thread stamps
    CaptureSource::spawn(&opts)
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let point_bind = args
        .next()
        .unwrap_or_else(|| DEFAULT_POINT_BIND.to_string());
    let imu_bind = args.next().unwrap_or_else(|| DEFAULT_IMU_BIND.to_string());

    let mut points = open(Stream::Points, &point_bind)?;
    let mut imu = open(Stream::Imu, &imu_bind)?;
    println!("capturing: points={point_bind}  imu={imu_bind}  (Ctrl-C to stop)");

    let (mut pt, mut it) = (Tally::default(), Tally::default());
    let mut last_summary = Instant::now();
    let mut last_data = Instant::now();
    let mut last_beat = Instant::now();
    let mut first_point = None;
    let mut last_imu = None;

    loop {
        let started = Instant::now();
        // Drain as much as each batch task holds per cycle.
        let d = points.drain(POINT_BATCH_PACKETS, &mut |dg| {
            if first_point.is_none()
                && let Ok(h) = parse_header(dg.data)
            {
                first_point = cartesian_high_points(&dg.data[HEADER_LEN..], usize::from(h.dot_num))
                    .next()
                    .map(|p| (h.timestamp_ns, h.time_type.is_synced(), p, dg.rx_stamp));
            }
        })?;
        pt.add(d.delivered, d.backlog.unwrap_or(0));
        let d = imu.drain(IMU_BATCH_CAPACITY, &mut |dg| {
            if parse_header(dg.data).is_ok()
                && let Ok(s) = parse_imu(&dg.data[HEADER_LEN..])
            {
                last_imu = Some((s, dg.rx_stamp));
            }
        })?;
        it.add(d.delivered, d.backlog.unwrap_or(0));
        if pt.packets + it.packets > pt.total + it.total {
            last_data = Instant::now();
        }

        if last_summary.elapsed() >= SUMMARY_EVERY {
            last_summary = Instant::now();
            for (name, t, src) in [("cloud", &mut pt, &points), ("imu", &mut it, &imu)] {
                if t.packets == t.total {
                    continue;
                }
                let c = src.capture_counts();
                println!(
                    "[{name:5}] {:4} pkts in {:3} batches (largest {:2}, backlog {}), ring drops {}, kernel drops {}, refused {}, total {}",
                    t.packets - t.total,
                    t.batches,
                    t.largest,
                    t.backlog,
                    c.ring_dropped,
                    c.kernel_dropped,
                    c.rejected,
                    t.packets
                );
                t.total = t.packets;
                t.batches = 0;
                t.largest = 0;
            }
            if let Some((ts, synced, p, rx)) = first_point.take() {
                println!(
                    "        cloud: device ts={ts}ns{}  first=({:.2},{:.2},{:.2})m refl={}  arrival {:?}",
                    if synced { "" } else { " (since boot)" },
                    p.x_m(),
                    p.y_m(),
                    p.z_m(),
                    p.reflectivity,
                    rx
                );
            }
            if let Some((s, rx)) = last_imu.take() {
                let a = s.acc_mps2();
                println!(
                    "        imu: gyro=({:+.3},{:+.3},{:+.3})rad/s  acc=({:+.2},{:+.2},{:+.2})m/s²  arrival {:?}",
                    s.gyro_rad_s[0], s.gyro_rad_s[1], s.gyro_rad_s[2], a[0], a[1], a[2], rx
                );
            }
        }

        if last_data.elapsed() >= HEARTBEAT_AFTER && last_beat.elapsed() >= HEARTBEAT_AFTER {
            last_beat = Instant::now();
            eprintln!(
                "… no data: points on {point_bind} ({} pkts), imu on {imu_bind} ({} pkts). \
                 Is the lidar streaming to THIS host? Note host binds 56301/56401 vs lidar \
                 egress 56300/56400. Point it here with: \
                 cargo run --example configure -- <host_ip>",
                pt.packets, it.packets
            );
        }
        std::thread::sleep(CYCLE.saturating_sub(started.elapsed()));
    }
}
