//! Discover a Livox Mid-360 and tell it to stream its point cloud + IMU to THIS
//! host. Single-lidar assumption. Pure `std` + this crate's control plane — no
//! Copper. Run it once (e.g. at provisioning) so the data tasks can just listen.
//!
//! Usage:
//!   cargo run --example configure -- <host_ip> [point_port] [imu_port] [state_port] [--start] [--lidar-ip <ip>] [--prefix <len>]
//!
//! e.g.  cargo run --example configure -- 192.168.1.5 56301 56401 56201 --start
//!
//! `<host_ip>` is THIS machine's address on the lidar's subnet (where the lidar
//! should send data). Omit `--lidar-ip` to discover the lidar via broadcast —
//! discovery binds to `<host_ip>` and sends the subnet-directed broadcast for
//! `--prefix` (default `24`), so it works on a multi-homed host.

use std::net::Ipv4Addr;
use std::time::Duration;

use cu_mid360::control::{self, Applied, HostEndpoints};

fn main() -> std::io::Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut positional = Vec::new();
    let mut start = false;
    let mut lidar_ip: Option<Ipv4Addr> = None;
    let mut prefix_len: u8 = 24;
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--start" => start = true,
            "--lidar-ip" => lidar_ip = it.next().and_then(|s| s.parse().ok()),
            "--prefix" => prefix_len = it.next().and_then(|s| s.parse().ok()).unwrap_or(prefix_len),
            _ => positional.push(a.clone()),
        }
    }

    let Some(host_ip) = positional.first().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        eprintln!(
            "usage: configure <host_ip> [point_port] [imu_port] [state_port] [--start] [--lidar-ip <ip>] [--prefix <len>]"
        );
        std::process::exit(2);
    };
    let point_port: u16 = positional
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(56301);
    let imu_port: u16 = positional
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(56401);
    let state_port: u16 = positional
        .get(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(56201);
    let timeout = Duration::from_secs(5);

    let lidar = match lidar_ip {
        Some(ip) => {
            println!("using lidar {ip}");
            ip
        }
        None => {
            println!(
                "discovering Mid-360 from {host_ip}/{prefix_len} (0x0000 broadcast on :{})…",
                control::DISCOVERY_PORT
            );
            let d = control::discover_one_from(host_ip, prefix_len, timeout)?;
            println!(
                "found: ip={} serial={:?} dev_type=0x{:02X} cmd_port={}",
                d.ip, d.serial, d.dev_type, d.cmd_port
            );
            d.ip
        }
    };

    let host = HostEndpoints {
        ip: host_ip,
        point_port,
        imu_port,
        state_port,
    };
    let port = control::DEFAULT_CMD_PORT;
    if control::set_host_destination(lidar, port, &host, timeout)? == Applied::AfterReboot {
        println!("the lidar uses the destination after its next restart");
    }
    println!(
        "destination set -> host {host_ip}  (point :{point_port}, imu :{imu_port}, state :{state_port})"
    );

    if start {
        match control::start_streaming(lidar, port, true, timeout)? {
            Applied::Now => println!("work mode = normal: streaming started"),
            Applied::AfterReboot => println!("the lidar starts after its next restart"),
        }
    } else {
        println!("(pass --start to also begin streaming)");
    }
    Ok(())
}
