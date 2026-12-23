//! The batch tasks on real sockets with a real Copper clock.
//!
//! Copper measures its clock's rate over 10 ms at start, which can leave it
//! hundreds of ppm off; over 1 s it is much closer. The mapped times must be
//! right with either. A thread plays the lidar: its clock is the OS clock, and
//! its point packets wait up to 4.2 ms in a buffer that fills and empties.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cu_mid360::protocol::TimeType;
use cu_mid360::{
    Mid360ImuBatch, Mid360ImuBatchSource, Mid360PointBatch, Mid360PointBatchSource,
    Mid360StreamStats, TimeSource,
};
use cu29::prelude::*;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::{datagram, imu_header, imu_sample, point_header};

const UPTIME_NS: u64 = 500_000_000_000;
const PERIOD: Duration = Duration::from_millis(5);
const BUFFER_WAIT: Duration = Duration::from_micros(4_200);

/// How long a point packet sent at `t` waited: the buffer is empty for a second,
/// fills in half a second, stays full for a second and empties in half a second.
fn buffer_wait(t: Duration) -> Duration {
    let phase = t.as_secs_f64() % 3.0;
    BUFFER_WAIT.mul_f64(match phase {
        p if p < 1.0 => 0.0,
        p if p < 1.5 => (p - 1.0) * 2.0,
        p if p < 2.5 => 1.0,
        p => (3.0 - p) * 2.0,
    })
}

/// Copper's own clock: measured over 10 ms.
pub fn clock_10_ms() -> RobotClock {
    RobotClock::new()
}

/// Measured over 1 s, against a clock that is never set.
pub fn clock_1_s() -> RobotClock {
    let start = Instant::now();
    RobotClock::new_with_rtc(
        move || start.elapsed().as_nanos() as u64,
        |_| std::thread::sleep(Duration::from_secs(1)),
    )
}

/// What a run measured, after its first 3 s.
#[derive(Debug, Default)]
pub struct Measured {
    /// Rate of the Copper clock against the OS clock.
    pub clock_ppm: f64,
    /// Largest error of a mapped time (ms), and the last.
    pub worst_ms: [f64; 2],
    pub last_ms: [f64; 2],
    /// Largest change of the points' times against the IMU's, ms.
    pub gap_ms: f64,
    pub packets: [u64; 2],
}

/// A Copper clock reading and the OS time it was taken at, ns after `start`.
fn reading(clock: &RobotClock, start: Instant) -> (f64, f64) {
    (0..20)
        .map(|_| {
            let a = start.elapsed().as_nanos() as f64;
            let copper = clock.now().as_nanos() as f64;
            let b = start.elapsed().as_nanos() as f64;
            (b - a, (copper, (a + b) / 2.0))
        })
        .min_by(|x, y| x.0.total_cmp(&y.0))
        .expect("readings")
        .1
}

fn free_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
    s.local_addr().expect("address").port()
}

/// The lidar: until `stop`, one packet of each stream every 5 ms.
fn play_lidar(points: u16, imu: u16, start: Instant, stop: &AtomicBool) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let mut n = 0u32;
    while !stop.load(Ordering::Relaxed) {
        n += 1;
        let due = PERIOD * n;
        std::thread::sleep(due.saturating_sub(start.elapsed()));
        let now = start.elapsed();
        let stamp = |t: Duration| UPTIME_NS + t.as_nanos() as u64;
        let mut h = imu_header(n as u16, stamp(now));
        h.time_type = TimeType::Ptp;
        // The other side may not listen yet.
        let _ = socket.send_to(&datagram(h, &imu_sample(1.0)), ("127.0.0.1", imu));
        let mut h = point_header(n as u16, stamp(now - buffer_wait(now)), 96);
        h.time_type = TimeType::Ptp;
        let _ = socket.send_to(&datagram(h, &[0; 96 * 14]), ("127.0.0.1", points));
    }
}

/// Run both tasks at 100 Hz for `seconds` on `clock`.
pub fn measure(clock: RobotClock, seconds: u64) -> Measured {
    let (points_port, imu_port) = (free_port(), free_port());
    let mut config = ComponentConfig::new();
    config.set("point_bind", format!("127.0.0.1:{points_port}"));
    config.set("imu_bind", format!("127.0.0.1:{imu_port}"));
    let mut points = Mid360PointBatchSource::new(Some(&config), ()).expect("point task");
    let mut imu = Mid360ImuBatchSource::new(Some(&config), ()).expect("IMU task");
    let ctx = CuContext::builder(clock.clone()).build();
    points.start(&ctx).expect("start");
    imu.start(&ctx).expect("start");

    let start = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let lidar = std::thread::spawn({
        let stop = stop.clone();
        move || play_lidar(points_port, imu_port, start, &stop)
    });
    let mut p = (
        CuMsg::<Mid360PointBatch>::default(),
        CuMsg::<Mid360StreamStats>::default(),
    );
    let mut i = (
        CuMsg::<Mid360ImuBatch>::default(),
        CuMsg::<Mid360StreamStats>::default(),
    );
    let first = reading(&clock, start);
    let mut m = Measured::default();
    let (mut gap_min, mut gap_max) = (f64::MAX, f64::MIN);
    while start.elapsed() < Duration::from_secs(seconds) {
        std::thread::sleep(Duration::from_millis(10));
        points.process(&ctx, &mut p).expect("points");
        imu.process(&ctx, &mut i).expect("imu");
        let now = reading(&clock, start);
        let rate = (now.0 - first.0) / (now.1 - first.1);
        if start.elapsed() < Duration::from_secs(3) {
            continue;
        }
        m.clock_ppm = (rate - 1.0) * 1e6;
        // Error of a mapped time: against the Copper time of its lidar stamp.
        let error_ms = |device_ns: u64, time: CuTime| {
            let os = (device_ns - UPTIME_NS) as f64;
            (time.as_nanos() as f64 - (now.0 + (os - now.1) * rate)) / 1e6
        };
        let mut newest = [None; 2];
        let mut note = |stream: usize, e: f64| {
            m.packets[stream] += 1;
            m.last_ms[stream] = e;
            newest[stream] = Some(e);
            if e.abs() > m.worst_ms[stream].abs() {
                m.worst_ms[stream] = e;
            }
        };
        for b in p.0.payload().iter().flat_map(|b| b.packets()) {
            note(0, error_ms(b.device_ns, b.time));
        }
        for s in i.0.payload().iter().flat_map(|b| b.samples()) {
            note(1, error_ms(s.device_ns, s.time));
        }
        if let [Some(p), Some(i)] = newest {
            gap_min = gap_min.min(p - i);
            gap_max = gap_max.max(p - i);
        }
    }
    m.gap_ms = gap_max.abs().max(gap_min.abs());
    stop.store(true, Ordering::Relaxed);
    lidar.join().expect("lidar thread");
    points.stop(&ctx).expect("stop");
    imu.stop(&ctx).expect("stop");
    m
}

fn check(clock: RobotClock) {
    let m = test_support::on_big_stack(move || measure(clock, 8));
    eprintln!("{m:?}");
    assert!(m.packets.iter().all(|&n| n > 500), "{m:?}");
    // The buffer's 4.2 ms must not show; a busy test machine adds some delay.
    assert!(m.worst_ms.iter().all(|e| e.abs() < 2.0), "{m:?}");
    assert!(m.gap_ms < 2.0, "{m:?}");
}

#[test]
fn times_are_right_with_copper_measuring_its_clock_over_10_ms() {
    check(clock_10_ms());
}

#[test]
fn times_are_right_with_copper_measuring_its_clock_over_1_s() {
    check(clock_1_s());
}

/// A lidar that follows this computer's wall clock, as over PTP, but is 3 ms
/// ahead of it from 3 s to 5 s. Copper runs on another clock.
#[test]
fn wall_clock_times_are_exact_and_fall_back_while_the_lidar_is_off() {
    let run = test_support::on_big_stack(measure_wall_clock);
    let worst = |from: f64, to: f64| {
        run.iter()
            .filter(|r| r.at_s > from && r.at_s < to)
            .fold(0.0, |w: f64, r| w.max(r.error_ms.abs()))
    };
    let sources = |from: f64, to: f64| {
        let mut found: Vec<TimeSource> = Vec::new();
        for r in run.iter().filter(|r| r.at_s > from && r.at_s < to) {
            if !found.contains(&r.source) {
                found.push(r.source);
            }
        }
        found
    };
    eprintln!(
        "wall clock {:.4} ms, estimate while off {:.4} ms, wall clock again {:.4} ms",
        worst(1.5, 2.9),
        worst(3.1, 4.9),
        worst(9.0, 10.0)
    );
    assert_eq!(sources(1.5, 2.9), [TimeSource::WallClock]);
    assert_eq!(sources(3.1, 4.9), [TimeSource::Estimate]);
    assert_eq!(sources(9.0, 10.0), [TimeSource::WallClock]);
    assert!(worst(1.5, 2.9) < 0.5 && worst(9.0, 10.0) < 0.5);
    assert!(worst(3.1, 4.9) < 2.0);
    // Back on the wall clock's time, the lidar's clock has stepped back 3 ms.
    assert!(worst(5.5, 9.0) < 2.0, "{}", worst(5.5, 9.0));
}

struct Timed {
    at_s: f64,
    source: TimeSource,
    /// Against when the packet's data was taken.
    error_ms: f64,
}

fn wall_ns() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("after 1970").as_nanos() as i64
}

fn measure_wall_clock() -> Vec<Timed> {
    const AHEAD_NS: i64 = 3_000_000;
    let ahead = |at: Duration| {
        if (3.0..5.0).contains(&at.as_secs_f64()) {
            AHEAD_NS
        } else {
            0
        }
    };
    let clock = clock_10_ms();
    let (points_port, imu_port) = (free_port(), free_port());
    let mut config = ComponentConfig::new();
    config.set("point_bind", format!("127.0.0.1:{points_port}"));
    config.set("imu_bind", format!("127.0.0.1:{imu_port}"));
    config.set("clock_synced", "wall_clock".to_string());
    let mut points = Mid360PointBatchSource::new(Some(&config), ()).expect("point task");
    let mut imu = Mid360ImuBatchSource::new(Some(&config), ()).expect("IMU task");
    let ctx = CuContext::builder(clock.clone()).build();
    points.start(&ctx).expect("start");
    imu.start(&ctx).expect("start");

    let start = Instant::now();
    let end = Duration::from_secs(10);
    let lidar = std::thread::spawn(move || {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        for n in 1.. {
            std::thread::sleep((PERIOD * n).saturating_sub(start.elapsed()));
            let at = start.elapsed();
            if at > end {
                break;
            }
            let now = wall_ns() + ahead(at);
            let mut h = imu_header(n as u16, now as u64);
            h.time_type = TimeType::Ptp;
            let _ = socket.send_to(&datagram(h, &imu_sample(1.0)), ("127.0.0.1", imu_port));
            // The stamp's error is that of the time the points were taken.
            let taken = now - buffer_wait(at).as_nanos() as i64;
            let mut h = point_header(n as u16, taken as u64, 96);
            h.time_type = TimeType::Ptp;
            let _ = socket.send_to(&datagram(h, &[0; 96 * 14]), ("127.0.0.1", points_port));
        }
    });
    let mut p = (
        CuMsg::<Mid360PointBatch>::default(),
        CuMsg::<Mid360StreamStats>::default(),
    );
    let mut i = (
        CuMsg::<Mid360ImuBatch>::default(),
        CuMsg::<Mid360StreamStats>::default(),
    );
    let mut run = Vec::new();
    while start.elapsed() < end {
        std::thread::sleep(Duration::from_millis(10));
        points.process(&ctx, &mut p).expect("points");
        imu.process(&ctx, &mut i).expect("imu");
        let at = start.elapsed();
        let host_minus_wall = (0..20)
            .map(|_| {
                let a = clock.now().as_nanos() as i64;
                let wall = wall_ns();
                let b = clock.now().as_nanos() as i64;
                (b - a, (a + b) / 2 - wall)
            })
            .min()
            .expect("readings")
            .1;
        let mut note = |source, device_ns: u64, time: CuTime| {
            let taken = device_ns as i64 - ahead(at) + host_minus_wall;
            run.push(Timed {
                at_s: at.as_secs_f64(),
                source,
                error_ms: (time.as_nanos() as i64 - taken) as f64 / 1e6,
            });
        };
        if let Some(b) = p.0.payload() {
            for x in b.packets() {
                note(b.clock.source, x.device_ns, x.time);
            }
        }
        if let Some(b) = i.0.payload() {
            for x in b.samples() {
                note(b.clock.source, x.device_ns, x.time);
            }
        }
    }
    lidar.join().expect("lidar thread");
    run
}
