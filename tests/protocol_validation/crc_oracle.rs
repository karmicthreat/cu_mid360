//! Independent, table-free CRC implementations used as an *oracle*.
//!
//! The driver computes its frame CRCs with the `crc` crate; re-using that crate
//! in the tests would only prove the code agrees with itself. These hand-rolled
//! bit-serial implementations are a second, independent source of truth, so a
//! match against the captured wire bytes (and against `build_frame`) is a real
//! cross-check of the *variants* Livox uses.
#![allow(dead_code)]

/// CRC-16/CCITT-FALSE — poly `0x1021`, init `0xFFFF`, no reflection, xorout `0`.
/// This is the variant Livox uses over the 18-byte control-frame header.
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// CRC-32/ISO-HDLC (a.k.a. zlib / IEEE) — reflected poly `0xEDB88320`,
/// init/xorout `0xFFFFFFFF`, reflected input and output. Livox uses this over
/// the control-frame payload.
pub fn crc32_iso_hdlc(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[test]
fn oracle_matches_standard_check_vectors() {
    // The canonical CRC check string "123456789" pins each variant unambiguously:
    // 0x29B1 for CRC-16/CCITT-FALSE, 0xCBF43926 for CRC-32/ISO-HDLC.
    assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);
    assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
    // CRC-32 of an empty payload is 0 — matches the driver's "0 if empty" rule.
    assert_eq!(crc32_iso_hdlc(&[]), 0);
}
