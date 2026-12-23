//! Driver configuration, read from a task's RON `config` block.

use std::net::{Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;

use cu29::config::{ConfigError, Value};
use cu29::prelude::*;
use serde::de::DeserializeOwned;

use crate::capture::Stream;
use crate::ingest::RxTimestamping;
use crate::offset::SharedOffsets;
use crate::protocol::{MotorSpeed, PointRate};
use crate::stats::{DEFAULT_STAMP_GAP_TOLERANCE_NS, DEFAULT_WINDOW_NS, StatsLimits};
use crate::timebase::{
    DEFAULT_MIN_OFFSET_DRIFT_PPM, DEFAULT_MIN_OFFSET_WINDOW_NS, DEFAULT_RX_MAX_AGE_NS,
    DEFAULT_WALL_CLOCK_LIMIT_NS, DeviceClock, MinOffsetFilter, SyncedMode, UnsyncedMode,
    saturate_u32,
};

pub use crate::capture::{DEFAULT_IMU_BIND, DEFAULT_POINT_BIND, DEFAULT_STATE_BIND};
/// Default lidar command port (we send control frames here).
pub const DEFAULT_CMD_PORT: u16 = 56100;

/// Resolved driver configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Mid360Config {
    /// `ip:port` to bind for the point-cloud stream.
    pub point_bind: String,
    /// `ip:port` to bind for the IMU stream.
    pub imu_bind: String,
    /// `ip:port` to bind for the state/health (`0x0102`) stream.
    pub state_bind: String,
    /// LiDAR IP (e.g. "192.168.1.3"). If unset and `auto_configure` is on, the
    /// lidar is found via broadcast discovery.
    pub lidar_ip: Option<Ipv4Addr>,
    /// LiDAR command port for control frames.
    pub cmd_port: u16,
    /// This host's IP on the lidar's subnet — where the lidar should send data.
    /// Required for `auto_configure`.
    pub host_ip: Option<Ipv4Addr>,
    /// CIDR prefix length of the lidar's subnet (the Mid-360 ships on a /24).
    /// Used to form the subnet-directed discovery broadcast on a multi-homed host.
    pub host_prefix_len: u8,
    /// If true, on `start()` the lidar driver discovers the lidar (if needed),
    /// sets this host as the point-cloud + IMU destination, and (if
    /// `start_streaming`) starts it. Default false: pure passive listener.
    pub auto_configure: bool,
    /// If true, send the work-mode "start" command (part of `auto_configure`,
    /// or on its own if `lidar_ip` is set).
    pub start_streaming: bool,
    /// If true, `stop()` puts the lidar in idle, which also stops its motor; the
    /// next start then takes several seconds. Needs `auto_configure` and
    /// `start_streaming`. Default false: the lidar keeps running.
    pub idle_on_stop: bool,
    /// Whether to request IMU data when configuring/starting.
    pub enable_imu: bool,
    /// `motor_speed`: `normal` | `low` | `high` (Mid-360S and Mid-360L). Sent
    /// once on `start()`; needs `auto_configure`. Unset: left as it is.
    pub motor_speed: Option<MotorSpeed>,
    /// `point_rate`: 50000, 80000 or 100000 points per second (Mid-360L). As
    /// `motor_speed`.
    pub point_rate: Option<PointRate>,

    // --- timing / watchdog / record-replay (all default to today's behaviour) ---
    /// `rx_timestamping`: `off` | `software` | `hardware` (Linux only).
    /// Default `off`, or `software` when `capture_thread` is on.
    pub rx_timestamping: RxTimestamping,
    /// `rx_hardware_is_copper_time`: the NIC's PTP hardware clock is the copper
    /// timebase, so hardware receive stamps can be used as copper time as they
    /// are (default false: hardware stamps feed only the statistics).
    pub rx_hardware_is_copper_time: bool,
    /// `clock_synced`: `min_offset` | `passthrough` | `wall_clock` | `host_now`. Default per task:
    /// `min_offset` for the lidar and both batch tasks, `host_now` for the plain
    /// IMU task (each plain task's original stamping). In a batch, every mode
    /// but `host_now` places a packet by its lidar stamp, so a batch is spaced
    /// by the lidar stamps; an explicit `host_now` gives the whole batch the
    /// cycle's time.
    ///
    /// `passthrough` is the right setting when copper runs on the same master
    /// clock as the lidar (PTP). `wall_clock` is the right setting when a PTP
    /// service on this computer serves the wall clock to the lidar and copper runs
    /// on another clock.
    pub clock_synced: SyncedMode,
    /// `wall_clock_limit_us`: largest difference between the wall clock and the
    /// estimate at which `clock_synced: wall_clock` uses the wall clock. Without
    /// IMU packets the wall clock may put the packets 5 ms earlier than that.
    pub wall_clock_limit_ns: u64,
    /// `clock_unsynced`: `host_now` | `min_offset`. Default per task:
    /// `host_now` for the single-packet tasks, `min_offset` for the batch tasks
    /// (where `host_now` would give every packet of a batch the cycle's time).
    pub clock_unsynced: UnsyncedMode,
    /// `min_offset_window_ms`: sliding window of the `min_offset` filter.
    pub min_offset_window_ns: u64,
    /// `min_offset_drift_ppm`: drift allowance of the `min_offset` filter.
    pub min_offset_drift_ppm: u32,
    /// `stats_window_ms`: watchdog-statistics window (default 1000 ms).
    pub stats_window_ns: u64,
    /// `stamp_gap_tolerance_ns`: allowed deviation of consecutive device-stamp
    /// spacing from the header's nominal spacing before it counts as a gap error.
    pub stamp_gap_tolerance_ns: u64,
    /// Watchdog limits (`expect_synced`, `max_transit_ns`,
    /// `max_transit_spread_ns`, `max_lost_per_window`, `min_packets_per_window`),
    /// all off by default.
    pub stats_limits: StatsLimits,
    /// `record_pcap`: write every received datagram to this pcap file. An
    /// existing file is kept: the recording then goes to the first free
    /// `name-1.pcap`, `name-2.pcap`, … next to it (logged), also after a stop
    /// and start. Give each task its own name.
    pub record_pcap: Option<String>,
    /// `record_compress`: compress that file (see `crate::compress`). Needs the
    /// `compress` feature. Default `false`: a pcap file.
    pub record_compress: bool,
    /// `record_priority`: `SCHED_FIFO` priority 1–99 for the thread that writes
    /// the recording (Linux); unset = normal.
    pub record_priority: Option<u8>,
    /// `record_cpu`: CPU to pin that thread to (Linux); unset = unchanged.
    pub record_cpu: Option<usize>,
    /// `replay_pcap`: read datagrams from this pcap or compressed recording
    /// instead of a socket (the task binds nothing and does no device
    /// bring-up). A merged file with several streams is fine (the bind port
    /// picks one); the recorder does not write one.
    pub replay_pcap: Option<String>,
    /// `replay_pace`: release replayed datagrams at their captured rate.
    pub replay_pace: bool,

    // --- event capture (default: off for the single-packet tasks) ---
    /// `capture_thread`: read the socket on a capture thread into a ring
    /// (see [`crate::capture`]). Default `false` for `Mid360Lidar` /
    /// `Mid360Imu` / `Mid360Health`, `true` for the batch tasks (an explicit
    /// `false` makes a batch task read the socket directly, backlog unknown).
    pub capture_thread: bool,
    /// `ring_slots`: capture-ring size; default per stream (points 1,024, IMU
    /// 256, state 8).
    pub ring_slots: Option<usize>,
    /// `capture_priority`: `SCHED_FIFO` priority 1–99 for the capture thread
    /// (Linux); unset = scheduling unchanged.
    pub capture_priority: Option<u8>,
    /// `capture_cpu`: CPU to pin the capture thread to (Linux); unset =
    /// unchanged.
    pub capture_cpu: Option<usize>,
}

/// Read an optional key of type `T` (`None` when absent or with no config).
fn get<T>(config: Option<&ComponentConfig>, key: &str) -> CuResult<Option<T>>
where
    T: for<'a> TryFrom<&'a Value, Error = ConfigError>,
{
    Ok(match config {
        Some(c) => c.get::<T>(key)?,
        None => None,
    })
}

/// Read an optional key through serde: one of the enums, by its name in snake
/// case. The error names the key and the accepted values.
fn get_enum<T: DeserializeOwned>(
    config: Option<&ComponentConfig>,
    key: &str,
) -> CuResult<Option<T>> {
    match config {
        Some(c) => c
            .get_value(key)
            .map_err(|e| CuError::from(format!("mid360: {key}: {e}"))),
        None => Ok(None),
    }
}

/// Read an optional whole number within `range`.
fn get_in_range<T: TryFrom<u64>>(
    config: Option<&ComponentConfig>,
    key: &str,
    range: RangeInclusive<u64>,
) -> CuResult<Option<T>> {
    let Some(v) = get::<u64>(config, key)? else {
        return Ok(None);
    };
    match T::try_from(v) {
        Ok(n) if range.contains(&v) => Ok(Some(n)),
        _ => Err(CuError::from(format!(
            "mid360: {key} = {v}; expected {} to {}",
            range.start(),
            range.end()
        ))),
    }
}

/// Read an optional IPv4 address.
fn get_ip(config: Option<&ComponentConfig>, key: &str) -> CuResult<Option<Ipv4Addr>> {
    get::<String>(config, key)?
        .map(|v| {
            v.parse().map_err(|_| {
                CuError::from(format!("mid360: {key} = {v:?}; expected an IPv4 address"))
            })
        })
        .transpose()
}

/// Parse an `ip:port` bind address.
pub(crate) fn parse_bind(bind: &str) -> std::io::Result<SocketAddr> {
    bind.parse()
        .map_err(|_| std::io::Error::other(format!("invalid bind address: {bind}")))
}

impl Mid360Config {
    /// The [`DeviceClock`] these keys select.
    #[must_use]
    pub fn device_clock(&self) -> DeviceClock {
        DeviceClock::with_modes(self.clock_synced, self.clock_unsynced, self.filter())
            .with_wall_limit(self.wall_clock_limit_ns)
    }

    /// As [`device_clock`](Self::device_clock), for a task. Packets that arrive in
    /// real time (`live`, or a paced replay) say something about the lidar's
    /// clock that holds for every task, so the tasks of an application share its
    /// offset. A replay that runs as fast as it is read says nothing.
    pub(crate) fn task_clock(&self, live: bool) -> DeviceClock {
        let real_time = live || self.replay_pcap.is_some() && self.replay_pace;
        let offsets = if real_time {
            SharedOffsets::of_this_thread(self.filter())
        } else {
            SharedOffsets::private(self.filter())
        };
        DeviceClock::with_offsets(self.clock_synced, self.clock_unsynced, offsets)
            .with_wall_limit(self.wall_clock_limit_ns)
    }

    fn filter(&self) -> MinOffsetFilter {
        MinOffsetFilter::new(self.min_offset_window_ns, self.min_offset_drift_ppm)
    }

    /// How old a live receive stamp of `stream` may be and still be believed:
    /// twice the time its capture ring holds (`ring_slots` × the stream's
    /// nominal spacing), and at least [`DEFAULT_RX_MAX_AGE_NS`] (5 s).
    #[must_use]
    pub fn rx_max_age_ns(&self, stream: Stream) -> u64 {
        let slots = self.ring_slots.unwrap_or(stream.default_ring_slots()) as u64;
        slots
            .saturating_mul(stream.nominal_period_ns())
            .saturating_mul(2)
            .max(DEFAULT_RX_MAX_AGE_NS)
    }

    /// Read the config with the lidar's defaults (`clock_synced = min_offset`).
    pub fn from_component(config: Option<&ComponentConfig>) -> CuResult<Self> {
        Self::read(config, SyncedMode::MinOffset, UnsyncedMode::HostNow, false)
    }

    /// Read the config with the point-batch task's defaults: the lidar's, but
    /// `capture_thread` defaults to on and `clock_unsynced` to `min_offset`.
    pub fn point_batch_from_component(config: Option<&ComponentConfig>) -> CuResult<Self> {
        Self::read(config, SyncedMode::MinOffset, UnsyncedMode::MinOffset, true)
    }

    /// Read the config with the IMU-batch task's defaults, the same as the
    /// point batch's: `capture_thread` on, `clock_synced` `min_offset` (not the
    /// plain IMU task's `host_now`, which would give every sample of a batch
    /// the cycle's time) and `clock_unsynced` `min_offset`.
    pub fn imu_batch_from_component(config: Option<&ComponentConfig>) -> CuResult<Self> {
        Self::read(config, SyncedMode::MinOffset, UnsyncedMode::MinOffset, true)
    }

    /// Read the config with the IMU task's defaults: as
    /// [`from_component`](Self::from_component), but an unset `clock_synced`
    /// is `host_now`, so IMU samples keep host time unless asked otherwise.
    pub fn imu_from_component(config: Option<&ComponentConfig>) -> CuResult<Self> {
        Self::read(config, SyncedMode::HostNow, UnsyncedMode::HostNow, false)
    }

    /// `capture_default`: whether an unset `capture_thread` means on. An
    /// unset `rx_timestamping` follows the mechanism: `software` with the
    /// capture thread (kernel stamps where the OS has them, else the thread's
    /// own), `off` on a socket read directly.
    fn read(
        c: Option<&ComponentConfig>,
        synced_default: SyncedMode,
        unsynced_default: UnsyncedMode,
        capture_default: bool,
    ) -> CuResult<Self> {
        let capture_thread = get(c, "capture_thread")?.unwrap_or(capture_default);
        let rx_default = if capture_thread {
            RxTimestamping::Software
        } else {
            RxTimestamping::Off
        };
        let auto_configure = get(c, "auto_configure")?.unwrap_or(false);
        let motor_speed = get_enum(c, "motor_speed")?;
        let point_rate = get::<u32>(c, "point_rate")?
            .map(|n| {
                PointRate::from_points_per_second(n).ok_or_else(|| {
                    CuError::from(format!(
                        "mid360: point_rate = {n}; expected 50000, 80000 or 100000"
                    ))
                })
            })
            .transpose()?;
        if !auto_configure && (motor_speed.is_some() || point_rate.is_some()) {
            return Err(CuError::from(
                "mid360: motor_speed and point_rate need auto_configure: true",
            ));
        }
        let start_streaming = get(c, "start_streaming")?.unwrap_or(false);
        let (host_ip, lidar_ip) = (get_ip(c, "host_ip")?, get_ip(c, "lidar_ip")?);
        if auto_configure && host_ip.is_none() {
            return Err(CuError::from(
                "mid360: auto_configure needs host_ip, this host's address on the lidar's subnet",
            ));
        }
        let idle_on_stop = get(c, "idle_on_stop")?.unwrap_or(false);
        if idle_on_stop && !(auto_configure && start_streaming) {
            return Err(CuError::from(
                "mid360: idle_on_stop needs auto_configure and start_streaming",
            ));
        }
        if start_streaming && !auto_configure && lidar_ip.is_none() {
            return Err(CuError::from(
                "mid360: start_streaming needs lidar_ip, or auto_configure to find the lidar",
            ));
        }
        let record_pcap = get(c, "record_pcap")?;
        let record_compress = get(c, "record_compress")?.unwrap_or(false);
        if record_compress && record_pcap.is_none() {
            return Err(CuError::from(
                "mid360: record_compress needs record_pcap, the file to write",
            ));
        }
        if record_compress && !cfg!(feature = "compress") {
            return Err(CuError::from(
                "mid360: record_compress needs the `compress` feature of cu-mid360",
            ));
        }
        Ok(Self {
            point_bind: get::<String>(c, "point_bind")?
                .unwrap_or_else(|| DEFAULT_POINT_BIND.to_string()),
            imu_bind: get::<String>(c, "imu_bind")?.unwrap_or_else(|| DEFAULT_IMU_BIND.to_string()),
            state_bind: get::<String>(c, "state_bind")?
                .unwrap_or_else(|| DEFAULT_STATE_BIND.to_string()),
            lidar_ip,
            cmd_port: get_in_range(c, "cmd_port", 1..=65_535)?.unwrap_or(DEFAULT_CMD_PORT),
            host_ip,
            host_prefix_len: get_in_range(c, "host_prefix_len", 0..=32)?.unwrap_or(24),
            auto_configure,
            start_streaming,
            idle_on_stop,
            enable_imu: get(c, "enable_imu")?.unwrap_or(true),
            motor_speed,
            point_rate,
            rx_timestamping: get_enum(c, "rx_timestamping")?.unwrap_or(rx_default),
            rx_hardware_is_copper_time: get(c, "rx_hardware_is_copper_time")?.unwrap_or(false),
            clock_synced: get_enum(c, "clock_synced")?.unwrap_or(synced_default),
            clock_unsynced: get_enum(c, "clock_unsynced")?.unwrap_or(unsynced_default),
            wall_clock_limit_ns: get_in_range::<u64>(c, "wall_clock_limit_us", 1..=100_000)?
                .map_or(DEFAULT_WALL_CLOCK_LIMIT_NS, |us| us * 1_000),
            min_offset_window_ns: get::<u64>(c, "min_offset_window_ms")?
                .map_or(DEFAULT_MIN_OFFSET_WINDOW_NS, |ms| {
                    ms.saturating_mul(1_000_000)
                }),
            min_offset_drift_ppm: get::<u64>(c, "min_offset_drift_ppm")?
                .map_or(DEFAULT_MIN_OFFSET_DRIFT_PPM, saturate_u32),
            stats_window_ns: get::<u64>(c, "stats_window_ms")?
                .map_or(DEFAULT_WINDOW_NS, |ms| ms.max(1).saturating_mul(1_000_000)),
            stamp_gap_tolerance_ns: get::<u64>(c, "stamp_gap_tolerance_ns")?
                .unwrap_or(DEFAULT_STAMP_GAP_TOLERANCE_NS),
            stats_limits: StatsLimits {
                expect_synced: get(c, "expect_synced")?.unwrap_or(false),
                max_transit_ns: get::<u64>(c, "max_transit_ns")?,
                max_transit_spread_ns: get::<u64>(c, "max_transit_spread_ns")?,
                max_lost_per_window: get::<u64>(c, "max_lost_per_window")?,
                min_packets_per_window: get::<u64>(c, "min_packets_per_window")?,
            },
            record_pcap,
            record_compress,
            record_priority: get_in_range(c, "record_priority", 1..=99)?,
            record_cpu: get::<u32>(c, "record_cpu")?.map(|n| n as usize),
            replay_pcap: get(c, "replay_pcap")?,
            replay_pace: get(c, "replay_pace")?.unwrap_or(false),
            capture_thread,
            ring_slots: get::<u32>(c, "ring_slots")?.map(|n| (n as usize).max(1)),
            capture_priority: get_in_range(c, "capture_priority", 1..=99)?,
            capture_cpu: get::<u32>(c, "capture_cpu")?.map(|n| n as usize),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_keep_todays_behaviour() {
        let c = Mid360Config::from_component(None).expect("defaults");
        assert_eq!(c.rx_timestamping, RxTimestamping::Off);
        assert!(!c.rx_hardware_is_copper_time);
        assert_eq!(c.clock_synced, SyncedMode::MinOffset);
        assert_eq!(c.clock_unsynced, UnsyncedMode::HostNow);
        let imu = Mid360Config::imu_from_component(None).expect("defaults");
        assert_eq!(imu.clock_synced, SyncedMode::HostNow, "IMU keeps host time");
        assert_eq!(imu.clock_unsynced, UnsyncedMode::HostNow);
        assert_eq!(c.stats_limits, StatsLimits::default());
        assert!(c.record_pcap.is_none() && c.replay_pcap.is_none() && !c.replay_pace);
        assert_eq!(c.stats_window_ns, DEFAULT_WINDOW_NS);
    }

    #[test]
    fn timing_keys_parse() {
        let mut cc = ComponentConfig::new();
        cc.set("rx_timestamping", "hardware".to_string());
        cc.set("clock_synced", "passthrough".to_string());
        cc.set("clock_unsynced", "min_offset".to_string());
        cc.set("min_offset_window_ms", 500u32);
        cc.set("stats_window_ms", 250u32);
        cc.set("max_transit_ns", 2_000_000u32);
        cc.set("min_packets_per_window", 1_000u32);
        cc.set("replay_pcap", "/tmp/x.pcap".to_string());
        let c = Mid360Config::from_component(Some(&cc)).expect("parse");
        assert_eq!(c.rx_timestamping, RxTimestamping::Hardware);
        assert_eq!(c.clock_synced, SyncedMode::Passthrough);
        assert_eq!(c.clock_unsynced, UnsyncedMode::MinOffset);
        assert_eq!(c.min_offset_window_ns, 500_000_000);
        assert_eq!(c.stats_window_ns, 250_000_000);
        assert_eq!(c.stats_limits.max_transit_ns, Some(2_000_000));
        assert_eq!(c.stats_limits.min_packets_per_window, Some(1_000));
        assert_eq!(c.replay_pcap.as_deref(), Some("/tmp/x.pcap"));
    }

    #[test]
    fn imu_clock_keys_are_independent() {
        // Setting only the unsynced mode must not switch synced IMU packets
        // from host time to the lidar's stamps.
        let mut cc = ComponentConfig::new();
        cc.set("clock_unsynced", "min_offset".to_string());
        let c = Mid360Config::imu_from_component(Some(&cc)).expect("parse");
        assert_eq!(c.clock_synced, SyncedMode::HostNow);
        assert_eq!(c.clock_unsynced, UnsyncedMode::MinOffset);
    }

    /// A task config parsed from RON (bool keys cannot be set from Rust).
    fn ron_config(entries: &str) -> ComponentConfig {
        let ron = format!(r#"(tasks: [(id: "t", type: "T", config: {{ {entries} }})], cnx: [])"#);
        let cfg = cu29::config::read_configuration_str(ron, None).expect("RON");
        let graph = cfg.get_graph(None).expect("graph");
        graph.get_all_nodes()[0]
            .1
            .get_instance_config()
            .expect("config")
            .clone()
    }

    #[test]
    fn capture_keys_parse_and_batch_defaults() {
        let c = Mid360Config::from_component(None).unwrap();
        assert!(!c.capture_thread);
        assert_eq!(
            (c.ring_slots, c.capture_priority, c.capture_cpu),
            (None, None, None)
        );
        let b = Mid360Config::point_batch_from_component(None).unwrap();
        assert!(b.capture_thread);
        assert_eq!(b.rx_timestamping, RxTimestamping::Software);
        assert_eq!(b.clock_synced, SyncedMode::MinOffset);
        let i = Mid360Config::imu_batch_from_component(None).unwrap();
        // Both batch tasks place synced packets by their lidar stamps; the
        // plain IMU task keeps host time.
        assert_eq!(i.clock_synced, SyncedMode::MinOffset);
        // Batch tasks place unsynced packets by their own stamps; plain tasks
        // keep host time.
        assert_eq!(b.clock_unsynced, UnsyncedMode::MinOffset);
        assert_eq!(i.clock_unsynced, UnsyncedMode::MinOffset);
        assert_eq!(c.clock_unsynced, UnsyncedMode::HostNow);
        let p = Mid360Config::imu_from_component(None).unwrap();
        assert_eq!(p.clock_unsynced, UnsyncedMode::HostNow);
        assert_eq!(p.clock_synced, SyncedMode::HostNow);
        // A receive stamp may be as old as twice what the ring holds, ≥ 5 s.
        assert_eq!(i.rx_max_age_ns(Stream::Imu), 5_000_000_000);
        let big = ron_config(r#""ring_slots": 4096"#);
        let big = Mid360Config::imu_batch_from_component(Some(&big)).unwrap();
        assert_eq!(big.rx_max_age_ns(Stream::Imu), 2 * 4096 * 5_000_000);
        let mut cc = ComponentConfig::new();
        cc.set("ring_slots", 64u32);
        cc.set("capture_priority", 80u32);
        cc.set("capture_cpu", 3u32);
        cc.set("record_priority", 5u32);
        cc.set("record_cpu", 2u32);
        cc.set("rx_timestamping", "off".to_string());
        let c = Mid360Config::from_component(Some(&cc)).unwrap();
        assert_eq!(
            (c.ring_slots, c.capture_priority, c.capture_cpu),
            (Some(64), Some(80), Some(3))
        );
        assert_eq!((c.record_priority, c.record_cpu), (Some(5), Some(2)));
        let b = Mid360Config::point_batch_from_component(Some(&cc)).unwrap();
        assert_eq!(b.rx_timestamping, RxTimestamping::Off, "explicit key wins");
        cc.set("capture_priority", 0u32);
        assert!(Mid360Config::from_component(Some(&cc)).is_err());
    }

    #[test]
    fn defaults_follow_the_capture_mechanism() {
        // A single-packet task with the capture thread stamps by default.
        let on = ron_config(r#""capture_thread": true"#);
        let c = Mid360Config::imu_from_component(Some(&on)).unwrap();
        assert!(c.capture_thread);
        assert_eq!(c.rx_timestamping, RxTimestamping::Software);
        // A batch task told to read the socket directly does, unstamped.
        let off = ron_config(r#""capture_thread": false"#);
        let b = Mid360Config::point_batch_from_component(Some(&off)).unwrap();
        assert!(!b.capture_thread);
        assert_eq!(b.rx_timestamping, RxTimestamping::Off);
    }

    #[test]
    fn a_bad_value_is_an_error_that_names_the_key() {
        for (key, value) in [
            ("rx_timestamping", Value::from("on".to_string())),
            ("clock_synced", Value::from("Passthrough".to_string())),
            ("clock_unsynced", Value::from("passthrough".to_string())),
            ("cmd_port", Value::from(65_536u32)),
            ("cmd_port", Value::from(0u32)),
            ("host_prefix_len", Value::from(33u32)),
            ("capture_priority", Value::from(100u32)),
            ("lidar_ip", Value::from("192.168.1".to_string())),
            ("host_ip", Value::from("lidar.local".to_string())),
        ] {
            let mut cc = ComponentConfig::new();
            cc.set(key, value.clone());
            let e = Mid360Config::from_component(Some(&cc)).expect_err(key);
            assert!(e.to_string().contains(key), "{key} = {value:?}: {e}");
        }
    }

    #[test]
    fn setting_the_lidar_up_needs_the_addresses() {
        for (keys, missing) in [
            (r#""auto_configure": true"#, "needs host_ip"),
            (r#""start_streaming": true"#, "needs lidar_ip"),
            (r#""idle_on_stop": true"#, "needs auto_configure"),
        ] {
            let e = Mid360Config::from_component(Some(&ron_config(keys))).expect_err(keys);
            assert!(e.to_string().contains(missing), "{e}");
        }
        for keys in [
            r#""auto_configure": true, "host_ip": "192.168.1.5""#,
            r#""start_streaming": true, "lidar_ip": "192.168.1.100""#,
        ] {
            assert!(
                Mid360Config::from_component(Some(&ron_config(keys))).is_ok(),
                "{keys}"
            );
        }
    }

    #[test]
    fn motor_speed_and_point_rate_need_auto_configure() {
        let keys = r#""motor_speed": "high", "point_rate": 50000, "host_ip": "192.168.1.5""#;
        let cc = ron_config(&format!(r#"{keys}, "auto_configure": true"#));
        let c = Mid360Config::from_component(Some(&cc)).expect("parse");
        assert_eq!(c.motor_speed, Some(MotorSpeed::High));
        assert_eq!(c.point_rate, Some(PointRate::P50k));

        let e = Mid360Config::from_component(Some(&ron_config(keys))).expect_err("alone");
        assert!(e.to_string().contains("auto_configure"), "{e}");
        for bad in [r#""motor_speed": "fast""#, r#""point_rate": 60000"#] {
            let cc = ron_config(&format!(
                r#"{bad}, "auto_configure": true, "host_ip": "192.168.1.5""#
            ));
            assert!(Mid360Config::from_component(Some(&cc)).is_err(), "{bad}");
        }
    }

    #[test]
    fn record_compress_needs_a_file_and_the_feature() {
        let alone = ron_config(r#""record_compress": true"#);
        assert!(Mid360Config::from_component(Some(&alone)).is_err());
        let both = ron_config(r#""record_compress": true, "record_pcap": "a.m36z""#);
        let c = Mid360Config::from_component(Some(&both));
        assert_eq!(
            c.is_ok_and(|c| c.record_compress),
            cfg!(feature = "compress")
        );
    }

    #[test]
    fn network_keys_parse() {
        let mut cc = ComponentConfig::new();
        cc.set("lidar_ip", "192.168.1.3".to_string());
        cc.set("host_ip", "192.168.1.5".to_string());
        cc.set("cmd_port", 65_535u32);
        cc.set("host_prefix_len", 32u32);
        let c = Mid360Config::from_component(Some(&cc)).expect("parse");
        assert_eq!(c.lidar_ip, Some(Ipv4Addr::new(192, 168, 1, 3)));
        assert_eq!(c.host_ip, Some(Ipv4Addr::new(192, 168, 1, 5)));
        assert_eq!((c.cmd_port, c.host_prefix_len), (65_535, 32));
    }
}
