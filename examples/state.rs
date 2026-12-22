//! Read the Mid-360's `0x0102` state/health push and report its time-sync state.
//!
//! Registers THIS host as the lidar's state destination (the `0x0005` key) then
//! listens for `0x0102` pushes and decodes the health + time-sync telemetry via
//! the same flat-TLV parser the `Mid360Health` task uses. With `--require-sync`
//! it exits `0` only once the device reports a non-`NoSync` `time_sync_type`
//! within the timeout — so a PTP bring-up script can gate on real device sync,
//! not just host-side lock. Pure `std` + this crate's control plane (no Copper).
//!
//! Usage:
//!   cargo run --example state -- <host_ip> [state_port] \
//!       [--lidar-ip <ip>] [--prefix <len>] [--require-sync] [--timeout <secs>]
//!
//! e.g.  cargo run --example state -- 192.168.1.5 --require-sync --timeout 30
//!
//! `<host_ip>` is THIS machine's address on the lidar's subnet. Omit `--lidar-ip`
//! to discover the lidar via the (multi-homed-safe) subnet-directed broadcast.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use cu_mid360::control::{self, HostEndpoints, parse_frame};
use cu_mid360::protocol::{StateInfo, parse_state_tlv};

/// `cmd_id` of the lidar's state push.
const CMD_PUSH_STATE: u16 = 0x0102;

fn sync_label(time_sync_type: u8) -> &'static str {
    match time_sync_type {
        0 => "NoSync (free-running)",
        1 => "PTP (IEEE-1588v2)",
        2 => "GPS",
        _ => "other/unknown",
    }
}

fn print_state(info: &StateInfo) {
    println!(
        "  state: work_state={} core_temp={:.2}\u{00B0}C diag=0x{:04X} hms={:?}",
        info.work_state,
        info.core_temp_centideg as f32 / 100.0,
        info.lidar_diag_status,
        info.hms_code,
    );
    if let Some(speed) = info.motor_speed {
        println!("  motor speed: {speed:?}");
    }
    if let Some(rate) = info.point_rate {
        println!("  point rate: {} points/s", rate.points_per_second());
    }
    println!(
        "  time:  sync_type={} ({}) local={}ns last_sync={}ns offset={}ns",
        info.time_sync_type,
        sync_label(info.time_sync_type),
        info.local_time_ns,
        info.last_sync_time_ns,
        info.time_offset_ns,
    );
}

fn main() -> std::io::Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut positional = Vec::new();
    let mut lidar_ip: Option<Ipv4Addr> = None;
    let mut prefix_len: u8 = 24;
    let mut require_sync = false;
    let mut timeout_secs: u64 = 30;
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lidar-ip" => lidar_ip = it.next().and_then(|s| s.parse().ok()),
            "--prefix" => prefix_len = it.next().and_then(|s| s.parse().ok()).unwrap_or(prefix_len),
            "--require-sync" => require_sync = true,
            "--timeout" => {
                timeout_secs = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(timeout_secs)
            }
            _ => positional.push(a.clone()),
        }
    }

    let Some(host_ip) = positional.first().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
        eprintln!(
            "usage: state <host_ip> [state_port] [--lidar-ip <ip>] [--prefix <len>] \
             [--require-sync] [--timeout <secs>]"
        );
        std::process::exit(2);
    };
    let state_port: u16 = positional
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(56201);
    let ctrl_timeout = Duration::from_secs(5);

    // Resolve the lidar (discover unless an IP was given).
    let lidar = match lidar_ip {
        Some(ip) => {
            println!("using lidar {ip}");
            ip
        }
        None => {
            println!(
                "discovering Mid-360 from {host_ip}/{prefix_len} (0x0000 broadcast on :{})\u{2026}",
                control::DISCOVERY_PORT
            );
            let d = control::discover_one_from(host_ip, prefix_len, ctrl_timeout)?;
            println!("found: {} ip={} serial={:?}", d.model, d.ip, d.serial);
            d.ip
        }
    };

    // Register this host as the point/IMU/state destination so the device pushes
    // 0x0102 frames to us. Best-effort: if it fails the device may already be
    // provisioned (e.g. via Viewer), so we still try to listen.
    let host = HostEndpoints {
        state_port,
        ..HostEndpoints::new(host_ip)
    };
    if let Err(e) =
        control::set_host_destination(lidar, control::DEFAULT_CMD_PORT, &host, ctrl_timeout)
    {
        eprintln!("warning: set_host_destination failed (listening anyway): {e}");
    } else {
        println!("registered host {host_ip} as state destination (:{state_port})");
    }

    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, state_port))?;
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    println!(
        "listening for 0x0102 state pushes on :{state_port} (timeout {timeout_secs}s, \
         require_sync={require_sync})\u{2026}"
    );

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut buf = [0u8; 1024];
    let mut frames = 0u64;
    loop {
        if Instant::now() >= deadline {
            if require_sync {
                eprintln!(
                    "FAIL: device did not report PTP/GPS sync within {timeout_secs}s \
                     ({frames} state frame(s) seen, all NoSync). If you ran with --gptp, note \
                     the Mid-360 follows IEEE-1588v2, not 802.1AS/gPTP."
                );
                std::process::exit(1);
            }
            println!("done ({frames} state frame(s) seen)");
            return Ok(());
        }
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                if let Ok(frame) = parse_frame(&buf[..n])
                    && frame.cmd_id == CMD_PUSH_STATE
                    && let Ok(info) = parse_state_tlv(frame.payload)
                {
                    frames += 1;
                    println!("0x0102 state frame #{frames}:");
                    print_state(&info);
                    if require_sync && info.time_sync_type != 0 {
                        println!(
                            "PASS: device is synced \u{2014} time_sync_type={} ({})",
                            info.time_sync_type,
                            sync_label(info.time_sync_type),
                        );
                        return Ok(());
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e),
        }
    }
}
