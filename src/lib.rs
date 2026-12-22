//! # cu_mid360
//!
//! A [Copper](https://github.com/copper-project/copper-rs) (`cu29`) source-task
//! driver for the **Livox Mid-360** LiDAR — point cloud and built-in IMU, over
//! the Livox UDP protocol.
//!
//! It outputs copper's standard sensor payloads (`cu-sensor-payloads`), so it
//! drops in alongside copper's own LiDAR/IMU drivers:
//!
//! * [`Mid360Lidar`] — `CuSrcTask` → [`Mid360PointCloud`] (a `PointCloudSoa`).
//! * [`Mid360Imu`] — `CuSrcTask` → `cu_sensor_payloads::ImuPayload`.
//! * [`Mid360Health`] — `CuSrcTask` → [`Mid360HealthStatus`] (the `0x0102`
//!   state/health push: work state, core temp, diagnostic/HMS fault codes).
//! * [`Mid360PointBatchSource`] / [`Mid360ImuBatchSource`] — every point packet
//!   / IMU sample since the previous cycle as one [`Mid360PointBatch`] /
//!   [`Mid360ImuBatch`], read by a [`capture`] thread into a lock-free
//!   [`ring`] so none waits on the copper loop (plus [`Mid360StreamStats`]).
//!
//! The wire parsing lives in [`protocol`] (pure, no I/O, unit-tested). The tasks
//! drive it through the [`ingest`] [`PacketSource`] seam (the production
//! [`AfInetSource`] wraps a `UdpSocket`, optionally with Linux receive
//! timestamps; [`ScriptedSource`] feeds canned frames to integration tests;
//! [`RecordingSource`] / [`PcapReplaySource`] record and replay raw packets as
//! pcap files).
//!
//! Timing and health: [`timebase`] maps device stamps onto copper time
//! ([`DeviceClock`], [`MinOffsetFilter`]); [`stats`] keeps per-window watchdog
//! statistics, published by the opt-in [`Mid360LidarWithStats`] /
//! [`Mid360ImuWithStats`] tasks as a second output ([`Mid360StreamStats`]).
//!
//! ## Usage (RON)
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
//! By default the driver is a **passive UDP listener** — point the Mid-360 at
//! this host (via Livox Viewer, or the [`control`] discovery/config functions:
//! [`discover_one`], [`set_host_destination`], [`configure`]). The lidar task can
//! also auto-provision on start (`auto_configure: true` + `host_ip`).

#![forbid(unsafe_code)]

pub mod batch;
pub mod capture;
pub mod config;
pub mod control;
pub mod ingest;
pub mod pcap;
pub mod protocol;
pub mod ring;
pub mod stats;
pub mod timebase;

mod health;
mod imu;
mod lidar;
mod ratelimit;
#[cfg(test)]
mod test_support;
// Lets `test_support` name the crate as the integration tests do.
#[cfg(test)]
extern crate self as cu_mid360;
mod tracker;

pub use batch::{
    BatchCounts, Mid360ImuBatch, Mid360ImuSample, Mid360PacketInfo, Mid360Point, Mid360PointBatch,
    Mid360Seq, Mid360StatsRelay,
};
pub use capture::{CaptureOptions, CaptureSource, Stream};
pub use config::Mid360Config;
pub use control::{
    DiscoveredLidar, configure, discover_one, set_host_destination, start_streaming, stop_streaming,
};
pub use health::{Mid360Health, Mid360HealthStatus};
pub use imu::{Mid360Imu, Mid360ImuBatchSource, Mid360ImuWithStats};
pub use ingest::{
    AfInetSource, CaptureCounts, Datagram, Drained, PacketSource, PcapReplaySource,
    RecordingSource, RxStamp, RxStampKind, RxTimestamping, ScriptedSource,
};
pub use lidar::{
    MAX_POINTS, Mid360Lidar, Mid360LidarWithStats, Mid360PointBatchSource, Mid360PointCloud,
};
pub use protocol::StateInfo;
pub use stats::{Mid360StreamStats, StatsLimits, StreamStatsAccumulator};
pub use timebase::{DeviceClock, MinOffsetFilter, SyncedMode, UnsyncedMode};
pub use tracker::{BatchSource, WithStats};
