//! Out-of-crate integration test for the public ingest seam.
//!
//! Drives the real `Mid360Lidar` / `Mid360Imu` tasks through their public
//! `with_source` constructor + a [`ScriptedSource`] of canned datagrams — as
//! a downstream Copper app would drive the task graph
//! headlessly in CI with no NIC. Being in `tests/` (a separate crate), this can
//! only touch the crate's **public** API, so it's what earns the public seam and
//! exercises `with_source` (and `from_config`'s `known_lidar_ip` parse) that the
//! in-crate unit tests build around.

#[path = "../src/test_support.rs"]
mod test_support;

use cu_mid360::{Mid360Imu, Mid360Lidar, Mid360PointCloud, ScriptedSource};
use cu_sensor_payloads::ImuPayload;
use cu29::prelude::*;

use test_support::{imu_packet, point_packet};

#[test]
fn lidar_driven_through_public_with_source_emits_a_cloud() {
    // No config → default binds; the injected source means no real socket is bound.
    let source = Box::new(ScriptedSource::new(vec![point_packet(0, 0, 96)]));
    let mut task = Mid360Lidar::with_source(None, source).expect("with_source builds");

    let (ctx, _mock) = CuContext::new_mock_clock();
    let mut msg = CuMsg::<Mid360PointCloud>::default();
    task.process(&ctx, &mut msg).expect("process ok");

    let pc = msg.payload().expect("a point cloud was emitted");
    assert_eq!(pc.len(), 96, "all 96 points flowed through the public seam");

    // A second, empty cycle clears the payload (idle / no data) without error.
    let mut idle = CuMsg::<Mid360PointCloud>::default();
    task.process(&ctx, &mut idle).expect("idle process ok");
    assert!(idle.payload().is_none(), "no datagram this cycle → cleared");
}

#[test]
fn imu_driven_through_public_with_source_emits_a_sample() {
    let source = Box::new(ScriptedSource::new(vec![imu_packet(0, 0, 1.0)]));
    let mut task = Mid360Imu::with_source(None, source).expect("with_source builds");

    let (ctx, _mock) = CuContext::new_mock_clock();
    let mut msg = CuMsg::<ImuPayload>::default();
    task.process(&ctx, &mut msg).expect("process ok");

    assert!(
        msg.payload().is_some(),
        "an IMU sample flowed through the seam"
    );
    assert!(matches!(msg.tov, Tov::Time(_)), "IMU sets Tov::Time");
}
