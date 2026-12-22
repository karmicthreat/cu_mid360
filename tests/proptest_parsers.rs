//! Property tests for the pure wire parsers.
//!
//! Two complementary halves:
//! * **Total / never-panic** over *arbitrary* bytes — no out-of-bounds index,
//!   overflow, or hang (the fuzzing the capture replay can't provide).
//! * **Accept-path round-trips** over *structurally valid* inputs — random bytes
//!   clear the SOF / length gates essentially never, so these dedicated
//!   strategies are what actually exercise field decoding and payload slicing.
//!
//! If proptest finds a failure it writes a seed under `proptest-regressions/`;
//! commit that file to replay the case deterministically (this repo seeds none).

use std::net::Ipv4Addr;

use cu_mid360::control::{parse_discovery_ack, parse_frame};
use cu_mid360::protocol::{
    HEADER_LEN, cartesian_high_points, data_segment, parse_header, parse_imu,
};
use cu_mid360::timebase::DeviceClock;
use cu29::clock::CuTime;
use proptest::prelude::*;

/// Arbitrary byte buffer up to a couple of MTUs.
fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..2048)
}

/// A structurally valid 24-byte-header control frame (SOF + a `length` field
/// that names the real size) plus its fields, so the *validated* parse path and
/// payload slice are actually reached.
fn well_formed_frame() -> impl Strategy<Value = (Vec<u8>, u32, u16, u8, Vec<u8>)> {
    (
        any::<u32>(),
        any::<u16>(),
        any::<u8>(),
        proptest::collection::vec(any::<u8>(), 0..512),
    )
        .prop_map(|(seq, cmd_id, cmd_type, payload)| {
            let total = (24 + payload.len()) as u16;
            let mut buf = vec![0u8; 24];
            buf[0] = 0xAA; // SOF
            buf[2..4].copy_from_slice(&total.to_le_bytes());
            buf[4..8].copy_from_slice(&seq.to_le_bytes());
            buf[8..10].copy_from_slice(&cmd_id.to_le_bytes());
            buf[10] = cmd_type;
            buf.extend_from_slice(&payload);
            (buf, seq, cmd_id, cmd_type, payload)
        })
}

proptest! {
    // --- total / never-panic over arbitrary bytes --------------------------

    #[test]
    fn parse_header_total_and_bounded(buf in bytes()) {
        if parse_header(&buf).is_ok() {
            prop_assert!(buf.len() >= HEADER_LEN);
        }
    }

    #[test]
    fn data_segment_total(buf in bytes()) {
        match data_segment(&buf) {
            Ok(seg) => prop_assert!(seg.len() == buf.len() - HEADER_LEN),
            Err(_) => prop_assert!(buf.len() < HEADER_LEN),
        }
    }

    #[test]
    fn parse_imu_total(buf in bytes()) {
        if parse_imu(&buf).is_ok() {
            prop_assert!(buf.len() >= 24);
        }
    }

    #[test]
    fn parse_frame_total(buf in bytes()) {
        // Never panics; when it accepts, the payload is a sub-slice of the input.
        if let Ok(frame) = parse_frame(&buf) {
            prop_assert!(frame.payload.len() <= buf.len());
        }
    }

    #[test]
    fn parse_discovery_ack_total(buf in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Biconditional: accepts iff at least the documented 24-byte payload.
        prop_assert_eq!(parse_discovery_ack(&buf).is_some(), buf.len() >= 24);
    }

    // --- accept-path round-trips over structurally valid inputs ------------

    #[test]
    fn parse_frame_round_trips((buf, seq, cmd_id, cmd_type, payload) in well_formed_frame()) {
        let frame = parse_frame(&buf).expect("well-formed frame must parse");
        prop_assert_eq!(frame.seq, seq);
        prop_assert_eq!(frame.cmd_id, cmd_id);
        prop_assert_eq!(frame.cmd_type, cmd_type);
        prop_assert_eq!(frame.payload, payload);
    }

    #[test]
    fn parse_discovery_ack_decodes_fields(
        dev_type in any::<u8>(),
        ip in any::<[u8; 4]>(),
        cmd_port in any::<u16>(),
    ) {
        let mut p = vec![0u8; 24];
        p[1] = dev_type;
        p[2..6].copy_from_slice(b"SER0"); // serial, null-padded
        p[18..22].copy_from_slice(&ip);
        p[22..24].copy_from_slice(&cmd_port.to_le_bytes());
        let d = parse_discovery_ack(&p).expect("24-byte payload decodes");
        prop_assert_eq!(d.dev_type, dev_type);
        prop_assert_eq!(d.ip, Ipv4Addr::from(ip));
        prop_assert_eq!(d.cmd_port, cmd_port);
        prop_assert_eq!(d.serial, "SER0");
    }

    #[test]
    fn cartesian_high_points_round_trip(buf in bytes(), dot in any::<u16>()) {
        let pts: Vec<_> = cartesian_high_points(&buf, dot as usize).collect();
        prop_assert!(pts.len() <= dot as usize);
        // Each yielded point must decode exactly the right 14-byte chunk.
        for (i, p) in pts.iter().enumerate() {
            let c = &buf[i * 14..i * 14 + 14];
            prop_assert_eq!(p.x_mm, i32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            prop_assert_eq!(p.y_mm, i32::from_le_bytes([c[4], c[5], c[6], c[7]]));
            prop_assert_eq!(p.z_mm, i32::from_le_bytes([c[8], c[9], c[10], c[11]]));
            prop_assert_eq!(p.reflectivity, c[12]);
            prop_assert_eq!(p.tag, c[13]);
        }
    }

    // --- DeviceClock monotonicity over adversarial input ------------

    #[test]
    fn device_clock_synced_output_is_non_decreasing(
        device in proptest::collection::vec(any::<u64>(), 0..256),
        host0 in 0u64..1_000_000_000_000,
    ) {
        // Feed arbitrary device timestamps (backwards jumps, wraps, huge gaps) as
        // synced. The mapped host time must NEVER decrease, and the glitch counter
        // is bounded by the number of inputs.
        let mut c = DeviceClock::new();
        let mut prev = 0u64;
        for &d in &device {
            let mapped = c.map(d, CuTime::from_nanos(host0), true).as_nanos();
            prop_assert!(mapped >= prev, "mapped {} < prev {}", mapped, prev);
            prev = mapped;
        }
        prop_assert!(c.backward_glitches() <= device.len() as u64);
    }

    #[test]
    fn device_clock_unsynced_is_identity_on_host_time(
        device in any::<u64>(),
        host in any::<u64>(),
    ) {
        // Unsynced packets echo host_now exactly and never anchor.
        let mut c = DeviceClock::new();
        prop_assert_eq!(c.map(device, CuTime::from_nanos(host), false).as_nanos(), host);
        prop_assert!(!c.is_anchored());
        prop_assert_eq!(c.backward_glitches(), 0);
    }
}
