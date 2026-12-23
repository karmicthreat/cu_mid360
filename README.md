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
| `convert` | compresses a recording, or turns a compressed one into a pcap |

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
| `clock_synced` | `min_offset` (lidar, both batch tasks), `host_now` (plain IMU) | synced (PTP/GPS) packets: `min_offset` = as below; `passthrough` = the lidar's stamp *is* copper time, for a Copper clock that follows the same master; `wall_clock` = the lidar's stamp is this computer's wall clock, for a lidar synced by a PTP service that runs here, and a Copper clock of any kind ([below](#a-lidar-on-ptp)); `host_now` = ignore the stamp, use `ctx.now()` (in a batch task: one time for the whole cycle). While the lidar's time cannot be Copper's (over 100 ms ahead or 1 s behind), `passthrough` works as `min_offset` and logs a warning |
| `wall_clock_limit_us` | `1000` | with `wall_clock`: largest difference from the estimated offset at which the wall clock is used. Same in the point and IMU tasks |
| `clock_unsynced` | `host_now` (`min_offset` in batch tasks) | unsynced packets: `host_now` = `ctx.now()`; `min_offset` = the lidar's stamp + the estimated offset between the two clocks ([below](#what-the-times-mean)) |
| `min_offset_window_ms` | `2000` | time over which the smallest delay is taken. Same in the point and IMU tasks, or they do not share the offset |
| `min_offset_drift_ppm` | `50` | allowed error of the measured clock rate. Same in both tasks |

#### What the times mean

The lidar stamps points and IMU samples with one clock, and the driver passes those
stamps on. It only moves them to Copper's time.

- **One offset per lidar.** With `min_offset`, the driver follows the difference
  between the two clocks from the packets with the smallest delay, and corrects for
  clocks that run at different rates. The point and IMU tasks of an application
  share this offset, so the time between a point and an IMU sample is what the lidar
  stamped. Two lidars need different IP addresses.
- **Use the IMU task too.** Point packets can wait up to about 4 ms in a buffer in the
  lidar, and this wait changes while it runs. IMU packets do not wait. Without an IMU
  task, point times move with that buffer.
- **The IMU is late.** On one Mid-360 (firmware 13.18.2.44), turning on the spot, the
  gyro was about 10 ms behind the points by the lidar's own stamps. The driver does
  not correct this. Set it, or estimate it, in your localizer as the time offset
  between lidar and IMU.
- **Batch tasks** also give the lidar's own stamp of each packet, `device_ns`.

##### A lidar on PTP

A PTP service on this computer (`ptp4l` with software timestamps) gives the lidar the
wall clock. With `clock_synced: "wall_clock"`, the driver reads the wall clock and
Copper's clock together in each cycle and moves the stamps by the difference. No
delay enters, so this is more exact than `min_offset`, and Copper's clock can be any
clock.

The driver still estimates the offset from arrivals, as a check. If the two differ by
more than `wall_clock_limit_us` (the PTP service stopped and the lidar drifted away,
or someone set the wall clock), it uses the estimate, and goes back to the wall clock
when the two have agreed for a second. Without an IMU task the lidar can fall behind
by 5 ms more before this shows, because point packets can wait in it. If the lidar's
clock steps back by less than 100 ms, times are early by the step for up to 0.4 s
(about 2 s without an IMU task). A replay always uses the estimate. A Mid-360 that lost its PTP master still says
that it is synced, so an error below the limit does not show. `clock` in each batch
says which of the two was used, and how far apart they are.

##### The first seconds

At start, Copper measures the rate of its clock over 10 ms. The result is often
hundreds of ppm off, and sometimes thousands. The driver corrects for it within about
5 seconds. In the first second, points can be a few milliseconds late, until the first
IMU packets arrive. For a better Copper clock from the start, measure over 1 second:

```rust
let start = std::time::Instant::now();
let clock = RobotClock::new_with_rtc(
    move || start.elapsed().as_nanos() as u64,
    |_| std::thread::sleep(std::time::Duration::from_secs(1)),
);
let app = App::builder().with_clock(clock); // and the rest, as usual
```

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
| `record_compress` | `false` | compress that file ([below](#compressed-recordings)). Needs the `compress` feature |
| `record_priority` | *(normal)* | `SCHED_FIFO` priority 1–99 for the thread that writes the recording (Linux; needs `CAP_SYS_NICE` or an rtprio limit). By default it has normal scheduling, also if the Copper loop is real-time |
| `record_cpu` | *(none)* | pin that thread to this CPU (Linux). By default it may use the CPUs of the thread that starts the task: set this if your Copper loop is pinned |
| `replay_pcap` | *(none)* | read from this pcap or compressed file, not the network. A replay never sends commands to a lidar |
| `replay_pace` | `false` | replay at the recorded speed, not one datagram per cycle |

A recording is a normal pcap file. Receive timestamps are kept in a trailer after
each packet; its layout may still change, so do not rely on it in other programs.

#### Compressed recordings

With the `compress` feature and `record_compress: true`, the recording takes about a
sixth of the space of a pcap, and nothing is lost: a replay gives the same payload
bytes, addresses and receive timestamps. `replay_pcap` reads both kinds of file.

```ron
config: { "record_pcap": "points.m36z", "record_compress": true },
```

| 6.2 s of a real Mid-360, points and IMU | Size | Per hour |
|---|---|---|
| pcap | 18.6 MB | 10.9 GB |
| compressed | 2.7 MB | 1.6 GB |

- The thread that writes the file does the work, about 1 % of one core of an Apple
  laptop. The capture thread and the Copper loop only copy the packet, as for a pcap.
- Each block, 0.12 s of points or 1 s of slower streams, is handed to the system as soon
  as it is full; data waits at most about 2 s. So a crash of the program loses little. A
  power cut can lose more: the driver does not force the data to the disk (`fsync`).
- Damage costs only the blocks it is in. A replay goes on after it, and logs how many
  blocks are missing and how many records a slow disk had lost.
- Points are packed as single return, the only mode in Livox's protocol document.
- To open a recording in Wireshark, make a pcap of it:
  `cargo run --release --features compress --example convert -- points.m36z points.pcap`
- [How it works](docs/how-compression-works.md), and the
  [description of the format](docs/compressed-recording.md).

## Protocol

[Livox communication protocol for the Mid-360, Mid-360S and Mid-360L](https://livox-wiki-en.readthedocs.io/en/latest/tutorials/new_product/mid360/livox_eth_protocol_mid360.html)

## License

[Apache-2.0](LICENSE). Not affiliated with Livox.
