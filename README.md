# cu-mid360

A driver for the **Livox Mid-360**, **Mid-360S** and **Mid-360L** lidars: point
cloud, built-in IMU and device health over UDP. Pure Rust, for Linux and macOS,
with Rust 1.98 or later.

Use it with [Copper](https://github.com/copper-project/copper-rs) 1.4 (the
default), or on its own.

## Try it

The repository has a short recording, so you need no lidar:

```sh
git clone https://github.com/karmicthreat/cu_mid360 && cd cu_mid360
cargo run --release --example copper
```

```text
120096 points, nearest 1.90 m; 120 IMU samples, last z acceleration 7.05 m/s²
```

The recording lasts under a second; after it, the counts are 0. Ctrl-C stops the
program. [`examples/copper.rs`](examples/copper.rs) and
[`examples/copper.ron`](examples/copper.ron) are a complete application to start
from. The comment in the RON file says what to change for a real lidar.

| Example | What it does |
|---|---|
| `copper` | Copper application: prints points and IMU data |
| `plain` | the same without Copper |
| `configure` | finds a lidar and makes it send to this computer |
| `dump` | checks that data arrives, and prints packet counts |
| `state` | prints the lidar's health and time sync |
| `capture_latency` | measures the capture thread |

## Status

- Tested on a real Mid-360 (firmware 13.18.2.44): discovery and setup, points, IMU
  and health, stop and start, recovery from a stalled stream, the batch tasks,
  capture threads, and PTP sync with software timestamps.
- **Not yet tested on a real Mid-360S or Mid-360L.** They use the same protocol,
  and support for them follows Livox's documents. There is a report of a Mid-360S
  that sends data but answers no commands; if yours does that,
  [set it up another way](#set-up-the-lidar) and only listen.
- Not yet tested on any real lidar: setting the motor speed and point rate (a Mid-360
  rejects both), hardware receive timestamps, and GPS sync.
- When a Mid-360 loses its PTP master, it still reports PTP sync, so `expect_synced`
  does not notice. Its fault codes (`hms_code`) do show it.
- One lidar per network. Only the CartesianHigh point format is supported.

## Use with Copper

```toml
[dependencies]
cu29 = "1.4"
cu-sensor-payloads = "1.4"
cu-mid360 = { git = "https://github.com/karmicthreat/cu_mid360" }
```

```ron
tasks: [
    (id: "lidar", type: "cu_mid360::Mid360Lidar", config: {
        "host_ip": "192.168.1.5", "auto_configure": true, "start_streaming": true,
    }),
    (id: "imu", type: "cu_mid360::Mid360Imu"),
    (id: "health", type: "cu_mid360::Mid360Health"),
    (id: "mapper", type: "tasks::Mapper"),    // yours
],
cnx: [
    (src: "lidar", dst: "mapper", msg: "cu_mid360::Mid360PointCloud"),
    (src: "imu", dst: "mapper", msg: "cu_sensor_payloads::ImuPayload"),
    (src: "health", dst: "mapper", msg: "cu_mid360::Mid360HealthStatus"),
],
runtime: (rate_target_hz: 3000),
```

`host_ip` is this computer's address on the lidar's subnet.

| Task | Output |
|---|---|
| `Mid360Lidar` | `Mid360PointCloud` (a `PointCloudSoa<96>`), one packet per cycle |
| `Mid360Imu` | `cu_sensor_payloads::ImuPayload`, one sample per cycle |
| `Mid360Health` | `Mid360HealthStatus`: work state, temperature, fault codes, time sync, and motor speed and point rate if the lidar sends them |
| `Mid360PointBatchSource`, `Mid360ImuBatchSource` | **Experimental.** Everything received since the last cycle ([below](#batch-tasks-experimental)) |

- **Rate.** A Mid-360 sends about 2,083 point packets and 200 IMU samples a second.
  `Mid360Lidar` and `Mid360Imu` read one per cycle, so a slower loop falls behind.
  Use the batch tasks for that.
- **No data.** In a cycle without a packet, the message has no payload.
- **Time.** Each point has its own time, and the message's `tov` covers the packet.
  With PTP or GPS sync, point times follow the lidar's clock. Without sync, and for
  `Mid360Imu`, time is when the packet was read. [Time](#time) has the settings to
  change that.
- **Stop and start.** A stop closes the socket and finishes the recording. A start
  opens them again. The lidar keeps running, unless you set `idle_on_stop`.
- **Reflection.** For Copper's remote debugging, turn on the `reflect` feature.

## Use without Copper

```toml
[dependencies]
cu-mid360 = { git = "https://github.com/karmicthreat/cu_mid360", default-features = false }
```

This gives you the packet parser, the capture thread, recording and replay, the
lidar commands, clock mapping and statistics.
[`examples/plain.rs`](examples/plain.rs) uses most of them:

```sh
cargo run --release --no-default-features --example plain -- tests/data/mid360.pcap
```

Problems that do not stop a source, such as a refused thread priority or a failed
recording, come from `PacketSource::next_event()`. Nothing is logged.

## Set up the lidar

The lidar sends data only to the host it was told to use. Give this machine a
static IP on the lidar's subnet (the factory address is `192.168.1.1xx`), then do
one of these:

- Set `host_ip` and `auto_configure` on the lidar task, as above. It finds the
  lidar and sets it up at start.
- In a clone of this repository: `cargo run --example configure -- 192.168.1.5 --start`
- Set the destination in Livox Viewer 2.

With the last two, leave `auto_configure` off: the tasks then only listen, and send
the lidar nothing.

To check that data arrives: `cargo run --example dump`

**No data?** Check the host IP and subnet, then the firewall. The host receives on
UDP 56301 (points), 56401 (IMU), 56201 (health) and 56000 (discovery), and sends to
56100 (commands).

**Stalled stream.** With `auto_configure`, the lidar task sets the lidar up again
after 2 seconds without points. This blocks the Copper loop, at most once every 10
seconds: for about 1 second if the lidar does not answer, and up to 3 seconds if
it also has to be found again and then stops answering.

**Motor speed and point rate.** With `auto_configure`, `motor_speed` and
`point_rate` are sent once, at start. If the lidar rejects one, the task logs it
and goes on. The original Mid-360 has neither setting. The lidar may need a restart
before a setting takes effect; the log then says so.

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

A point batch log is about 2 MB/s. To log the statistics but not the points, turn
the batch task's logging off and send its statistics through
`cu_mid360::Mid360StatsRelay`, a task that passes them on.

## IMU position

`LidarModel::imu_position_m()` gives the position of the IMU in the point cloud's
frame, from the Livox user manuals. The axes of the two are parallel.

| Model | x, y, z (mm) |
|---|---|
| Mid-360, Mid-360S | 11.0, 23.29, −44.12 |
| Mid-360L | 23.68, −22.05, −43.86 |

## Configuration

Every key is optional. A value of the wrong type or out of range is an error at start.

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
| `start_streaming` | `false` | also start the lidar. Needs `auto_configure` or `lidar_ip` |
| `idle_on_stop` | `false` | put the lidar in idle when the task stops. This stops its motor, so the next start takes several seconds. By default the lidar keeps running and sending. Needs `auto_configure` and `start_streaming` |
| `enable_imu` | `true` | request IMU data when configuring/starting |
| `motor_speed` | *(left as it is)* | `normal`, `low` (Mid-360S; Livox's documents disagree about the Mid-360L) or `high` (Mid-360L). Needs `auto_configure` |
| `point_rate` | *(left as it is)* | `50000`, `80000` or `100000` points per second (Mid-360L). Needs `auto_configure` |

### Time

| Key | Default | Meaning |
|---|---|---|
| `rx_timestamping` | `off` (`software` with the capture thread) | `software` = kernel receive stamps (`CLOCK_REALTIME`); `hardware` = NIC stamps (the card must stamp **all** packets, e.g. `hwstamp_ctl -r 1`; `ptp4l` may turn it on for PTP packets only; falls back to software, logged once). **Linux only** — elsewhere stamps are absent (one warning) |
| `rx_hardware_is_copper_time` | `false` | the NIC's PTP hardware clock *is* the copper timebase, so `hardware` receive stamps may be used as copper time (by `min_offset`); otherwise hardware stamps only feed the statistics |
| `clock_synced` | `anchor` (lidar, both batch tasks), `host_now` (plain IMU) | synced (PTP/GPS) packets: `anchor` = first-packet anchor + device deltas, anchored again when the lidar's clock steps; `passthrough` = the device stamp *is* copper time, both clamped monotonic; `host_now` = ignore the device stamp, use `ctx.now()` (in a batch task: one time for the whole cycle). Use `passthrough` when copper runs on the same master clock as the lidar; with `anchor`, the point and IMU tasks each anchor on their own first packet, so their timelines can differ by the transit-time difference of those packets |
| `clock_unsynced` | `host_now` (`min_offset` in batch tasks) | unsynced packets: `host_now` = `ctx.now()` (in a batch task: one time for the whole cycle); `min_offset` = device stamp + a sliding-window minimum of (receive time − device time) |
| `min_offset_window_ms` | `2000` | `min_offset` filter window |
| `min_offset_drift_ppm` | `50` | `min_offset` filter drift allowance |

### Statistics and limits

A window that breaks a limit logs a warning.

| Key | Default | Meaning |
|---|---|---|
| `stats_window_ms` | `1000` | watchdog-statistics window |
| `stamp_gap_tolerance_ns` | `100000` | allowed deviation of consecutive device-stamp spacing from nominal (`time_interval` + one point period; 480 µs at 200,000 points/s). A healthy lidar's clock can step by 20–40 µs |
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
| `record_pcap` | *(none)* | write every datagram to this pcap file, one name per task. An existing file is kept: the recording goes to `name-1.pcap`, `name-2.pcap`, … If the disk is too slow, the oldest records are dropped and counted |
| `replay_pcap` | *(none)* | read from this pcap file, not the network. A replay never sends commands to a lidar |
| `replay_pace` | `false` | replay at the recorded speed, not one datagram per cycle |

A recording is a normal pcap file. Receive timestamps are kept in a trailer after
each packet; its layout may still change, so do not rely on it in other programs.

## Protocol

[Livox communication protocol for the Mid-360, Mid-360S and Mid-360L](https://livox-wiki-en.readthedocs.io/en/latest/tutorials/new_product/mid360/livox_eth_protocol_mid360.html)

## License

[Apache-2.0](LICENSE). Not affiliated with Livox.
