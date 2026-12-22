//! Deterministic regression cases for the wire parsers.
//!
//! This is the home for any byte sequence that once misbehaved — e.g. a future
//! fuzz find: drop it here as a hex/byte literal with an assertion so it can
//! never silently come back. Seeded with hand-picked malformed inputs that must
//! be handled gracefully (no panic, the right outcome).

use cu_mid360::control::{ParseFrameError, parse_frame};
use cu_mid360::protocol::{cartesian_high_points, parse_header, parse_imu};

#[test]
fn malformed_inputs_are_handled_without_panic() {
    // Empty / sub-header buffers error rather than panic.
    assert!(parse_header(&[]).is_err());
    assert!(parse_imu(&[]).is_err());
    assert!(matches!(parse_frame(&[]), Err(ParseFrameError::TooShort)));

    // A control frame whose length field over-claims the buffer.
    let mut frame = vec![0u8; 24];
    frame[0] = 0xAA;
    frame[2..4].copy_from_slice(&9999u16.to_le_bytes());
    assert!(matches!(
        parse_frame(&frame),
        Err(ParseFrameError::BadLength)
    ));

    // dot_num over-claiming the data segment yields only whole points present.
    let data = [0u8; 20]; // one whole 14-byte point + 6 stray bytes
    assert_eq!(cartesian_high_points(&data, 50).count(), 1);

    // A header with a maxed dot_num must not over-read an empty data segment.
    let mut hdr = [0u8; 36];
    hdr[5..7].copy_from_slice(&u16::MAX.to_le_bytes()); // dot_num = 65535
    let h = parse_header(&hdr).expect("36-byte header parses");
    assert_eq!(cartesian_high_points(&[], h.dot_num as usize).count(), 0);
}
