//! Control-plane validation against the captured frames.
//!
//! The capture contains real lidar-originated control frames
//! (broadcast discovery ACKs and state pushes), so here we check the driver's
//! framing against ground truth: [`parse_frame`] accepts every real frame, the
//! CRC-16/CRC-32 variants match an independent oracle on the wire bytes, and the
//! discovery ACK decodes to the device the capture came from. [`build_frame`] is
//! then round-tripped to tie the encoder to the same contract.

use std::net::Ipv4Addr;

use cu_mid360::control::{DEFAULT_CMD_PORT, build_frame, parse_discovery_ack, parse_frame};

use crate::capture::{control_datagrams, discovery_datagrams, facts, state_datagrams};
use crate::crc_oracle::{crc16_ccitt_false, crc32_iso_hdlc};

const HEADER_LEN: usize = 24;

#[test]
fn parse_frame_accepts_every_real_control_frame() {
    let mut n = 0;
    for dg in control_datagrams() {
        let frame = parse_frame(dg.payload)
            .unwrap_or_else(|e| panic!("parse_frame rejected a real {} frame: {e:?}", dg.src_port));
        // Cross-check the parsed fields against the raw little-endian header.
        let p = dg.payload;
        assert_eq!(frame.seq, u32::from_le_bytes([p[4], p[5], p[6], p[7]]));
        assert_eq!(frame.cmd_id, u16::from_le_bytes([p[8], p[9]]));
        assert_eq!(frame.cmd_type, p[10]);
        // Parsed payload is exactly the bytes after the 24-byte header.
        let length = u16::from_le_bytes([p[2], p[3]]) as usize;
        assert_eq!(frame.payload.as_slice(), &p[HEADER_LEN..length]);
        n += 1;
    }
    assert_eq!(n, facts::CONTROL_FRAMES);
}

#[test]
fn header_crc16_matches_the_wire_on_every_frame() {
    // CRC-16/CCITT-FALSE over header bytes [0..18), stored little-endian at [18..20).
    for dg in control_datagrams() {
        let p = dg.payload;
        let wire = u16::from_le_bytes([p[18], p[19]]);
        let computed = crc16_ccitt_false(&p[0..18]);
        assert_eq!(
            computed, wire,
            "header CRC-16 mismatch on {} frame",
            dg.src_port
        );
    }
}

#[test]
fn payload_crc32_matches_the_wire_on_every_frame() {
    // CRC-32/ISO-HDLC over the payload, stored little-endian at [20..24).
    for dg in control_datagrams() {
        let p = dg.payload;
        let length = u16::from_le_bytes([p[2], p[3]]) as usize;
        let wire = u32::from_le_bytes([p[20], p[21], p[22], p[23]]);
        let computed = crc32_iso_hdlc(&p[HEADER_LEN..length]);
        assert_eq!(
            computed, wire,
            "payload CRC-32 mismatch on {} frame",
            dg.src_port
        );
    }
}

#[test]
fn discovery_ack_decodes_to_the_capture_device() {
    // Drive the driver's real discovery decoder (`parse_discovery_ack`) over the
    // captured broadcast ACKs — the same pure parser `discover_one` relies on.
    let mut seen = 0;
    for dg in discovery_datagrams() {
        let frame = parse_frame(dg.payload).expect("discovery frame parses");
        assert_eq!(frame.cmd_id, facts::CMD_DISCOVERY, "discovery cmd id");
        assert_eq!(frame.cmd_type, facts::TYPE_ACK, "discovery reply is an ACK");
        assert_eq!(frame.payload[0], 0, "ACK return code is success");

        let lidar = parse_discovery_ack(&frame.payload).expect("ACK payload decodes");
        assert_eq!(
            lidar.dev_type,
            facts::DEV_TYPE_MID360,
            "device type is Mid-360"
        );
        assert_eq!(lidar.serial, facts::LIDAR_SERIAL);
        assert_eq!(
            lidar.ip,
            Ipv4Addr::from(facts::LIDAR_IP),
            "IP comes from the payload, not the UDP source",
        );
        assert_eq!(lidar.cmd_port, facts::LIDAR_CMD_PORT);
        assert_eq!(
            lidar.cmd_port, DEFAULT_CMD_PORT,
            "matches the driver's default cmd port"
        );
        seen += 1;
    }
    assert_eq!(seen, facts::DISCOVERY_FRAMES);
}

#[test]
fn state_push_frames_are_cmd_0x0102() {
    let mut seen = 0;
    for dg in state_datagrams() {
        let frame = parse_frame(dg.payload).expect("state frame parses");
        assert_eq!(frame.cmd_id, facts::CMD_PUSH_STATE);
        assert_eq!(frame.cmd_type, facts::TYPE_REQ, "state pushes are not ACKs");
        assert!(!frame.payload.is_empty(), "state push carries a payload");
        seen += 1;
    }
    assert_eq!(seen, facts::STATE_FRAMES);
}

#[test]
fn build_frame_roundtrips_and_agrees_with_the_crc_oracle() {
    // Close the loop on the encoder: the driver builds frames with the `crc`
    // crate; here we confirm those bytes match the independent oracle AND survive
    // a `parse_frame` round-trip — so encoder, decoder, and oracle all agree on
    // the same CRC contract the captured frames obey.
    let payload: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    let frame = build_frame(0x1234_5678, 0x0100, 0, payload);

    assert_eq!(
        [frame[18], frame[19]],
        crc16_ccitt_false(&frame[0..18]).to_le_bytes(),
        "build_frame header CRC-16 == oracle",
    );
    assert_eq!(
        [frame[20], frame[21], frame[22], frame[23]],
        crc32_iso_hdlc(payload).to_le_bytes(),
        "build_frame payload CRC-32 == oracle",
    );

    let parsed = parse_frame(&frame).expect("built frame parses");
    assert_eq!(parsed.seq, 0x1234_5678);
    assert_eq!(parsed.cmd_id, 0x0100);
    assert_eq!(parsed.cmd_type, 0);
    assert_eq!(parsed.payload.as_slice(), payload);

    // Empty-payload frame: CRC-32 must be 0 (the driver's documented rule).
    let empty = build_frame(0, 0x0000, 0, &[]);
    assert_eq!(empty.len(), HEADER_LEN);
    assert_eq!([empty[20], empty[21], empty[22], empty[23]], [0, 0, 0, 0]);
}
