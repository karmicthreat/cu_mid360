//! Data-plane CRC-32 validation against the captured streams.
//!
//! The Mid-360 data-packet header carries a CRC-32/ISO-HDLC at bytes [24..28).
//! Verified over the whole capture: the **IMU** stream computes it over
//! `[28..length]` (the timestamp field through end-of-data), while the **point**
//! stream ships `crc32 == 0`. The oracle is the independent implementation in
//! [`crate::crc_oracle`].

use cu_mid360::protocol::parse_header;

use crate::capture::{facts, imu_datagrams, point_datagrams};
use crate::crc_oracle::crc32_iso_hdlc;

/// The region the data-plane CRC-32 covers: byte 28 (start of the timestamp
/// field) through `header.length` (end of data). Verified empirically — see
/// [`imu_crc32_matches_oracle_over_byte_28_to_end`]. Do **not** "correct" the 28
/// to 36; the region deliberately overlaps the timestamp field [28..36).
fn data_crc_region(payload: &[u8], length: usize) -> &[u8] {
    &payload[28..length]
}

#[test]
fn imu_crc32_matches_oracle_over_byte_28_to_end() {
    // Every IMU packet matches over [28..length]; none match over [36..length].
    let mut n = 0;
    for dg in imu_datagrams() {
        let h = parse_header(dg.payload).expect("imu header parses");
        let region = data_crc_region(dg.payload, h.length as usize);
        assert_eq!(crc32_iso_hdlc(region), h.crc32, "IMU crc32 mismatch");
        n += 1;
    }
    assert_eq!(n, facts::IMU_PACKETS);
}

#[test]
fn point_packets_carry_zero_crc32() {
    // The point stream leaves the header crc32 field zero (no per-packet CRC).
    let mut n = 0;
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("point header parses");
        assert_eq!(h.crc32, 0, "point packets ship crc32 == 0 in this capture");
        n += 1;
    }
    assert_eq!(n, facts::POINT_PACKETS);
}
