//! State/health-plane (`0x0102`) validation against the captured frames.
//!
//! The capture holds a state push. Here we prove the driver's flat
//! state-TLV walker ([`parse_state_tlv`]) against ground truth: the frame is a
//! single-level TLV (`key_num` + reserved head at [0..4), then flat
//! `{key,len,value}` entries from offset 4) that consumes its payload **exactly**
//! (401/401 bytes, 30 entries), and the decoded telemetry matches what the
//! device reported (work state, core temp, all-zero diag/HMS, NoSync).

use cu_mid360::control::parse_frame;
use cu_mid360::protocol::{STATE_TLV_HEADER_LEN, StateInfo, parse_state_tlv};

use crate::capture::{facts, state_datagrams};

/// Independently re-walk a flat state TLV, returning `(entries, consumed)` — the
/// number of `{key,len,value}` entries and the final offset. The driver's
/// `parse_state_tlv` is the unit under test; this is a deliberately separate,
/// dead-simple oracle so a bug in one isn't masked by the same bug in the other.
fn flat_walk(payload: &[u8]) -> (usize, usize) {
    let key_num = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let mut off = STATE_TLV_HEADER_LEN;
    let mut entries = 0;
    for _ in 0..key_num {
        assert!(off + 4 <= payload.len(), "entry header overruns payload");
        let len = u16::from_le_bytes([payload[off + 2], payload[off + 3]]) as usize;
        off += 4 + len;
        assert!(off <= payload.len(), "entry value overruns payload");
        entries += 1;
    }
    (entries, off)
}

#[test]
fn state_tlv_is_flat_and_consumes_every_frame_exactly() {
    let mut seen = 0;
    for dg in state_datagrams() {
        let frame = parse_frame(dg.payload).expect("state frame parses");
        assert_eq!(frame.cmd_id, facts::CMD_PUSH_STATE, "state push cmd id");
        assert_eq!(
            frame.payload.len(),
            facts::STATE_PAYLOAD_LEN,
            "every state payload is exactly 401 bytes",
        );

        // Flat, single-level: key_num=30, walk from offset 4, consume to the end.
        let key_num = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
        let reserved = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
        assert_eq!(key_num, facts::STATE_KEY_NUM, "key_num = 30");
        assert_eq!(reserved, 0, "reserved u16 is zero");
        let (entries, consumed) = flat_walk(&frame.payload);
        assert_eq!(entries, facts::STATE_KEY_NUM as usize, "30 flat entries");
        assert_eq!(
            consumed,
            facts::STATE_PAYLOAD_LEN,
            "flat walk consumes the payload exactly — no nested level",
        );

        // The driver's parser agrees and decodes the telemetry.
        let info = parse_state_tlv(&frame.payload).expect("state TLV decodes");
        assert_eq!(info.work_state, 1, "work_state (0x8006) = normal/sampling");
        assert!(
            (7000..7400).contains(&info.core_temp_centideg),
            "core_temp ~72 °C, got {} centi-°C",
            info.core_temp_centideg,
        );
        assert_eq!(
            info.lidar_diag_status, 0,
            "no diagnostic faults in the capture"
        );
        assert_eq!(info.hms_code, [0u32; 8], "no HMS faults in the capture");
        assert_eq!(
            info.time_sync_type, 0,
            "the capture is NoSync (no PTP master)"
        );
        assert_eq!(info.last_sync_time_ns, 0, "never synced in the capture");
        assert_eq!(info.time_offset_ns, 0, "no time offset in the capture");
        assert!(info.local_time_ns > 0, "device clock is running");

        seen += 1;
    }
    assert_eq!(seen, facts::STATE_FRAMES, "every state frame");
}

#[test]
fn state_tlv_rejects_a_truncated_payload() {
    // Lop the last value off a real frame; the bounded walk must report an error
    // rather than read past the end.
    let dg = state_datagrams().next().expect("at least one state frame");
    let frame = parse_frame(dg.payload).expect("frame");
    let truncated = &frame.payload[..frame.payload.len() - 1];
    assert!(
        parse_state_tlv(truncated).is_err(),
        "a truncated TLV is an error, not a panic or partial read",
    );
    // Sanity: the full payload is fine.
    assert_ne!(
        parse_state_tlv(&frame.payload).unwrap(),
        StateInfo::default(),
        "the full frame decodes to non-default telemetry",
    );
}
