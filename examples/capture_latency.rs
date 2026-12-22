//! Measure the capture thread's per-datagram cost: time from the thread waking
//! up in `recvmmsg` (Linux) / `recv_from` (elsewhere) to the datagram being in
//! the delivery ring, over loopback.
//!
//! A sender thread sends synthetic 1,380-byte CartesianHigh packets to a
//! `CaptureSource` at the Mid-360's ~2,083 pkt/s; the main thread drains the
//! ring every 10 ms like a 100 Hz copper loop. Prints the wake-up → push
//! distribution and the capture counters.
//!
//! Run:  cargo run --release --example capture_latency -- [packets] [off|software]
//!
//! The figure is for this host's loopback; on a real link the NIC, its interrupt
//! coalescing and the CPU differ.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use cu_mid360::protocol::{CART_HIGH_LEN, DataType, HEADER_LEN, Header};
use cu_mid360::{CaptureOptions, CaptureSource, MAX_POINTS, PacketSource, RxTimestamping, Stream};

/// A full CartesianHigh packet (96 origin points) with `udp_cnt = cnt`.
fn packet(cnt: u16) -> Vec<u8> {
    let data_len = MAX_POINTS * CART_HIGH_LEN;
    let mut h = Header::default();
    h.data_type = DataType::CartesianHigh;
    h.length = (HEADER_LEN + data_len) as u16;
    h.time_interval = 4750;
    h.dot_num = MAX_POINTS as u16;
    h.udp_cnt = cnt;
    let mut b = h.to_bytes().to_vec();
    b.resize(HEADER_LEN + data_len, 0);
    b
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let n: u32 = args.next().and_then(|a| a.parse().ok()).unwrap_or(20_000);
    let rx = match args.next().as_deref() {
        Some("off") => RxTimestamping::Off,
        _ => RxTimestamping::Software,
    };
    let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
    opts.rx_timestamping = rx;
    opts.measure_latency = true;
    let mut cap = CaptureSource::spawn(&opts)?;
    let to = cap.local_addr()?;

    let sender = std::thread::spawn(move || -> std::io::Result<()> {
        let tx = UdpSocket::bind("127.0.0.1:0")?;
        let period = Duration::from_nanos(480_000);
        let start = Instant::now();
        for i in 0..n {
            let due = start + period * i;
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
            tx.send_to(&packet(i as u16), to)?;
        }
        Ok(())
    });

    let mut delivered = 0u64;
    let mut max_batch = 0usize;
    while !sender.is_finished() || cap.capture_counts().received > delivered {
        let d = cap.drain(64, &mut |_| {})?;
        delivered += d.delivered as u64;
        max_batch = max_batch.max(d.delivered);
        std::thread::sleep(Duration::from_millis(10));
        if sender.is_finished() && d.delivered == 0 {
            break;
        }
    }
    sender.join().expect("sender")?;
    let c = cap.capture_counts();
    let l = cap.latency().expect("measured");
    println!(
        "rx_timestamping {rx:?}: sent {n}, received {}, delivered {delivered} (largest drain {max_batch}), ring drops {}, kernel drops {}, refused {}, cmsg rebuilds {}",
        c.received, c.ring_dropped, c.kernel_dropped, c.rejected, c.cmsg_rebuilds
    );
    println!(
        "wake-up -> ring push per datagram: n {} min {} ns, median {} ns, p99 {} ns, max {} ns (percentiles at 25 ns resolution)",
        l.count, l.min_ns, l.median_ns, l.p99_ns, l.max_ns
    );
    Ok(())
}
