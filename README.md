# cu_mid360

A [Copper](https://github.com/copper-project/copper-rs) driver for the **Livox
Mid-360** lidar: point cloud, built-in IMU and device health over UDP. Pure Rust,
no `unsafe`, no vendor SDK. Runs on Linux and macOS with Copper 1.4 and Rust 1.98
or later.

| Task | Output |
|---|---|
| `Mid360Lidar` | `Mid360PointCloud` (a `PointCloudSoa<96>`), one packet per cycle |
| `Mid360Imu` | `cu_sensor_payloads::ImuPayload`, one sample per cycle |
| `Mid360Health` | `Mid360HealthStatus`: work state, temperature, fault codes, time sync |
| `Mid360PointBatchSource`, `Mid360ImuBatchSource` | **Experimental.** Everything received since the last cycle |

## Status

- Tested on a real Mid-360: points, IMU, discovery and setup.
- Not yet tested on a real lidar: the batch tasks and capture threads, PTP-synced
  time, hardware receive timestamps, and recovery from a stalled stream.
- One lidar per network. Only the CartesianHigh point format is supported.

## Use

```toml
[dependencies]
cu_mid360 = { git = "https://github.com/karmicthreat/cu_mid360" }
```

```ron
tasks: [
    (id: "lidar", type: "cu_mid360::Mid360Lidar", config: {
        "host_ip": "192.168.1.5", "auto_configure": true, "start_streaming": true,
    }),
    (id: "imu", type: "cu_mid360::Mid360Imu"),
    (id: "health", type: "cu_mid360::Mid360Health"),
],
cnx: [
    (src: "lidar", dst: "...", msg: "cu_mid360::Mid360PointCloud"),
    (src: "imu", dst: "...", msg: "cu_sensor_payloads::ImuPayload"),
    (src: "health", dst: "...", msg: "cu_mid360::Mid360HealthStatus"),
],
```

The lidar sends about 2,083 point packets and 200 IMU samples a second.
`Mid360Lidar` and `Mid360Imu` read one per cycle, so a slower loop falls behind.
Use the batch tasks for that.

## Set up the lidar

The Mid-360 sends data only to the host it was told to use. Give this machine a
static IP on the lidar's subnet (the factory address is `192.168.1.1xx`), then do
one of these:

- Set `host_ip` and `auto_configure` on the lidar task, as above. It finds the
  lidar and sets it up at start.
- Run the example: `cargo run --example configure -- 192.168.1.5 56301 56401 --start`
- Set the destination in Livox Viewer 2. The tasks then only listen.

To check the data without Copper: `cargo run --example dump -- 0.0.0.0:56301 0.0.0.0:56401`

**No data?** Check the host IP and subnet, then the firewall. The host receives on
UDP 56301 (points), 56401 (IMU), 56201 (health) and 56000 (discovery), and sends to
56100 (commands).

**Stalled stream.** With `auto_configure`, the lidar task sets the lidar up again
after 2 seconds without points. This blocks the Copper loop for up to about 4
seconds, at most once every 10 seconds.

## Batch tasks (experimental)

A thread per stream reads the socket into a ring, and each cycle takes up to 64
packets or samples. The loop must run at 33 Hz or faster for points, and 4 Hz for
IMU. If it is slower, the oldest data is dropped and counted.

Each batch task has a second output, `Mid360StreamStats`: packets, losses and
timing for each window. Connect it, or send it to `__nc__`:

```ron
cnx: [
    (src: "points", dst: "mapper", msg: "cu_mid360::Mid360PointBatch"),
    (src: "points", dst: "__nc__", msg: "cu_mid360::Mid360StreamStats"),
],
```

`Mid360LidarWithStats` and `Mid360ImuWithStats` add the same output to the
single-packet tasks. A point batch log is about 2 MB/s.

## Configuration

Every key is optional.

### Connection

| Key | Default | Meaning |
|---|---|---|
| `point_bind` | `0.0.0.0:56301` | host bind for the point-cloud stream |
| `imu_bind` | `0.0.0.0:56401` | host bind for the IMU stream |
| `state_bind` | `0.0.0.0:56201` | host bind for the state/health (`0x0102`) stream |
| `lidar_ip` | *(none)* | LiDAR IP; if unset and `auto_configure`, found by discovery |
| `cmd_port` | `56100` | LiDAR command port |
| `host_ip` | *(none)* | this host's IP on the lidar subnet (required for `auto_configure`) |
| `host_prefix_len` | `24` | lidar subnet's CIDR prefix; sets the subnet-directed discovery broadcast |
| `auto_configure` | `false` | on start: discover + set this host as the point/IMU destination |
| `start_streaming` | `false` | also send the work-mode "start" command |
| `enable_imu` | `true` | request IMU data when configuring/starting |

### Time

| Key | Default | Meaning |
|---|---|---|
| `rx_timestamping` | `off` (`software` with the capture thread) | `software` = kernel receive stamps (`CLOCK_REALTIME`); `hardware` = NIC stamps (assumes `ptp4l` enabled RX stamping on the card; falls back to software, logged once). **Linux only** — elsewhere stamps are absent (one warning) |
| `rx_hardware_is_copper_time` | `false` | the NIC's PTP hardware clock *is* the copper timebase, so `hardware` receive stamps may be used as copper time (by `min_offset`); otherwise hardware stamps only feed the statistics |
| `clock_synced` | `anchor` (lidar, both batch tasks), `host_now` (plain IMU) | synced (PTP/GPS) packets: `anchor` = first-packet anchor + device deltas; `passthrough` = the device stamp *is* copper time, both clamped monotonic; `host_now` = ignore the device stamp, use `ctx.now()` (in a batch task: one time for the whole cycle). Use `passthrough` when copper runs on the same master clock as the lidar; with `anchor`, the point and IMU tasks each anchor on their own first packet, so their timelines can differ by the transit-time difference of those packets |
| `clock_unsynced` | `host_now` (`min_offset` in batch tasks) | unsynced packets: `host_now` = `ctx.now()` (in a batch task: one time for the whole cycle); `min_offset` = device stamp + a sliding-window minimum of (receive time − device time) |
| `min_offset_window_ms` | `2000` | `min_offset` filter window |
| `min_offset_drift_ppm` | `50` | `min_offset` filter drift allowance |

### Statistics and limits

A window that breaks a limit logs a warning.

| Key | Default | Meaning |
|---|---|---|
| `stats_window_ms` | `1000` | watchdog-statistics window |
| `stamp_gap_tolerance_ns` | `10000` | allowed deviation of consecutive device-stamp spacing from nominal (`time_interval` + one point period = 480 µs) |
| `expect_synced` | `false` | breach if any packet in a window is unsynced |
| `max_transit_ns` | *(off)* | breach if receive stamp − device stamp exceeds this |
| `max_transit_spread_ns` | *(off)* | breach if transit max − min in a window exceeds this |
| `max_lost_per_window` | *(off)* | breach if more packets than this were lost (`udp_cnt` gaps) |
| `min_packets_per_window` | *(off)* | breach if fewer packets than this arrived |

### Capture thread

| Key | Default | Meaning |
|---|---|---|
| `capture_thread` | `false` (`true` in batch tasks) | read the socket on a capture thread into a ring; the plain tasks then take one datagram per cycle from the ring. `false` on a batch task reads the socket directly each cycle (backlog unknown, no kernel/ring counters; what sat in the kernel buffer at start is discarded) |
| `ring_slots` | 1,024 points / 256 IMU / 8 state | capture-ring size (slots of 1,500 / 256 / 1,500 bytes) |
| `capture_priority` | *(none)* | `SCHED_FIFO` priority 1–99 for the capture thread (Linux; needs `CAP_SYS_NICE` or an rtprio limit; refused → one warning, normal priority) |
| `capture_cpu` | *(none)* | pin the capture thread to this CPU (Linux) |

### Record and replay

| Key | Default | Meaning |
|---|---|---|
| `record_pcap` | *(none)* | write every datagram to this pcap file, one file per task. If the disk is too slow, the oldest records are dropped and counted |
| `replay_pcap` | *(none)* | read from this pcap file, not the network. A replay never sends commands to a lidar |
| `replay_pace` | `false` | replay at the recorded speed, not one datagram per cycle |

## Protocol

[Livox Mid-360 communication protocol](https://livox-wiki-en.readthedocs.io/en/latest/tutorials/new_product/mid360/livox_eth_protocol_mid360.html)

## License

[Apache-2.0](LICENSE). Not affiliated with Livox.
