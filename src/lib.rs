//! # cu_mid360
//!
//! A driver for the **Livox Mid-360**, **Mid-360S** and **Mid-360L** lidars:
//! point cloud, built-in IMU and health, over their UDP protocol.
//!
//! It can be used in two ways:
//!
//! * **With [Copper](https://github.com/copper-project/copper-rs)** (`cu29`; the
//!   default `copper` feature): source tasks that output Copper's standard
//!   sensor payloads.
//! * **On its own** (`default-features = false`): the same capture, parsing,
//!   timing and control code, without Copper.
//!
//! ## Without Copper
//!
//! * [`protocol`] parses the packets (no I/O, no allocation).
//! * [`PacketSource`] is where packets come from: [`CaptureSource`] (a socket
//!   read by its own thread into a lock-free ring), [`AfInetSource`] (a plain
//!   socket), [`PcapReplaySource`] (a recording) or [`ScriptedSource`] (tests).
//!   [`RecordingSource`] wraps any of them and records it.
//! * [`DeviceClock`] maps the lidar's time stamps onto the host's clock.
//! * [`control`] finds, configures, starts and stops the lidar.
//! * [`stats`] keeps loss, delay and jitter statistics per time window.
//!
//! This part logs nothing: problems that do not stop a source are returned by
//! [`PacketSource::next_event`].
//!
//! ```no_run
//! use cu_mid360::capture::{DEFAULT_POINT_BIND, POINT_BATCH_PACKETS};
//! use cu_mid360::protocol::{HEADER_LEN, cartesian_high_points, classify_data, point_drop_reason};
//! use cu_mid360::{CaptureOptions, CaptureSource, PacketSource, Stream};
//!
//! # fn main() -> std::io::Result<()> {
//! let options = CaptureOptions::new(Stream::Points, DEFAULT_POINT_BIND);
//! let mut source = CaptureSource::spawn(&options)?;
//! loop {
//!     source.drain(POINT_BATCH_PACKETS, &mut |packet| {
//!         if let Ok(header) = classify_data(packet.data, point_drop_reason) {
//!             let data = &packet.data[HEADER_LEN..];
//!             for point in cartesian_high_points(data, header.dot_num.into()) {
//!                 println!("{} {} {}", point.x_m(), point.y_m(), point.z_m());
//!             }
//!         }
//!     })?;
//!     while let Some(problem) = source.next_event() {
//!         eprintln!("{problem}");
//!     }
//!     std::thread::sleep(std::time::Duration::from_millis(10));
//! }
//! # }
//! ```
//!
//! `examples/plain.rs` also checks for lost packets and puts the points on the
//! host's clock.
//!
//! ## With Copper
//!
//! * `Mid360Lidar` outputs `Mid360PointCloud` (a `PointCloudSoa`) per packet.
//! * `Mid360Imu` outputs `cu_sensor_payloads::ImuPayload` per sample.
//! * `Mid360Health` outputs `Mid360HealthStatus` (the `0x0102` state push: work
//!   state, core temperature, diagnostic and HMS fault codes).
//! * `Mid360PointBatchSource` / `Mid360ImuBatchSource` output every point packet
//!   / IMU sample since the previous cycle as one batch, plus
//!   [`Mid360StreamStats`]. A capture thread reads the socket, so no packet
//!   waits for the Copper loop.
//!
//! ```ron
//! tasks: [
//!     (id: "lidar",  type: "cu_mid360::Mid360Lidar",
//!      config: { "point_bind": "0.0.0.0:56301" }),
//!     (id: "imu",    type: "cu_mid360::Mid360Imu",
//!      config: { "imu_bind": "0.0.0.0:56401" }),
//!     (id: "health", type: "cu_mid360::Mid360Health",
//!      config: { "state_bind": "0.0.0.0:56201" }),
//! ]
//! ```
//!
//! By default the tasks only listen: point the lidar at this host with Livox
//! Viewer or `examples/configure.rs`. The lidar task can also do that itself on
//! start (`auto_configure: true` + `host_ip`).

#![forbid(unsafe_code)]

pub mod capture;
#[cfg(feature = "compress")]
pub mod compress;
pub mod control;
pub mod ingest;
mod offset;
pub mod pcap;
pub mod protocol;
mod ring;
pub mod stats;
pub mod timebase;

pub use capture::{CaptureOptions, CaptureSource, Stream};
pub use control::{
    Applied, ConfigureOptions, DiscoveredLidar, HostEndpoints, configure, discover_one,
    query_motor_speed, query_point_rate, set_host_destination, set_motor_speed, set_point_rate,
    start_streaming, stop_streaming,
};
pub use ingest::{
    AfInetSource, CaptureCounts, Datagram, Drained, PacketSource, PcapReplaySource,
    RecordingSource, RxStamp, RxStampKind, RxTimestamping, ScriptedSource, SourceEvent,
};
pub use protocol::{LidarModel, MotorSpeed, PointRate, StateInfo};
pub use stats::{Mid360StreamStats, StatsLimits, StreamStatsAccumulator};
pub use timebase::{DeviceClock, MinOffsetFilter, SyncedMode, TimeSource, UnsyncedMode};

// The Copper side.
#[cfg(feature = "copper")]
pub mod batch;
#[cfg(feature = "copper")]
pub mod config;
#[cfg(feature = "copper")]
mod health;
#[cfg(feature = "copper")]
mod imu;
#[cfg(feature = "copper")]
mod lidar;
#[cfg(feature = "copper")]
mod ratelimit;
#[cfg(feature = "copper")]
mod source;
#[cfg(feature = "copper")]
mod tracker;

#[cfg(feature = "copper")]
pub use {
    batch::{
        BatchClock, BatchCounts, Mid360ImuBatch, Mid360ImuSample, Mid360PacketInfo, Mid360Point,
        Mid360PointBatch, Mid360Seq, Mid360StatsRelay,
    },
    config::Mid360Config,
    health::{Mid360Health, Mid360HealthStatus},
    imu::{Mid360Imu, Mid360ImuBatchSource},
    lidar::{MAX_POINTS, Mid360Lidar, Mid360PointBatchSource, Mid360PointCloud},
};

#[cfg(test)]
mod test_support;
// Lets `test_support` name the crate as the integration tests do.
#[cfg(test)]
extern crate self as cu_mid360;
