//! Protocol-validation suite: replay a capture of a Mid-360
//! (`tests/data/mid360.pcap`) through the driver's public parsers and
//! assert the wire format matches what the code expects.
//!
//! The packet headers, timing, IMU samples and control frames come from a real
//! sensor. The points, serial number and addresses were replaced (see
//! [`capture`]).
//!
//! Layout (one auto-discovered integration-test target, named after this dir):
//! * [`pcap`]        — re-export of the crate's classic-pcap reader (`cu_mid360::pcap`) + its self-tests.
//! * [`crc_oracle`]  — independent CRC-16/CRC-32, used to cross-check the driver.
//! * [`capture`]     — loads the bundled capture, classifies streams, pins facts.
//! * [`point_cloud`] — CartesianHigh point-cloud validation.
//! * [`imu`]         — built-in IMU validation (incl. the 1-g gravity check).
//! * [`control`]     — control-plane framing, CRCs, and the discovery ACK.
//! * [`replay`]      — run-time pcap replay through the tasks + `udp_cnt` semantics.
//!
//! Integration-test crates compile with `cfg(test)` *off*, so the helper
//! modules expose plain `#[test]` fns and `pub` items rather than `#[cfg(test)]`
//! blocks; their self-tests run alongside the protocol tests.

mod capture;
mod control;
mod crc_oracle;
mod data_crc;
mod imu;
mod pcap;
mod point_cloud;
mod regressions;
#[cfg(feature = "copper")]
mod replay;
mod state;
#[path = "../../src/test_support.rs"]
mod test_support;
