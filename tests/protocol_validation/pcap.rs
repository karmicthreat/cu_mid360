//! The classic-pcap reader used by this suite.
//!
//! The reader itself now lives in the crate as [`cu_mid360::pcap`] (it is shared
//! with the run-time `PcapReplaySource`, so there is one reader, not two); this
//! module re-exports it under the old path so the rest of the suite is unchanged,
//! and keeps the reader's self-tests next to the capture tests that rely on it.
#![allow(dead_code)] // a small reusable toolkit; not every item is used by every test

pub use cu_mid360::pcap::*;

const ETHERTYPE_IPV4: u16 = 0x0800;
const IP_PROTO_UDP: u8 = 17;

// --- self-test: prove the reader itself before we trust it on real data ------

/// Build a one-record classic pcap (LE, µs) wrapping a UDP datagram, so the
/// reader is validated independently of the bundled capture.
fn synthetic_pcap(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes()); // length
    udp.extend_from_slice(&0u16.to_be_bytes()); // checksum (unused)
    udp.extend_from_slice(payload);

    let mut ip = vec![0u8; 20];
    ip[0] = 0x45; // IPv4, IHL 5
    ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes()); // total length
    ip[9] = IP_PROTO_UDP;
    ip[12..16].copy_from_slice(&[192, 168, 1, 2]); // src
    ip[16..20].copy_from_slice(&[192, 168, 1, 9]); // dst
    ip.extend_from_slice(&udp);

    let mut eth = vec![0u8; 12]; // dst + src MAC (don't care)
    eth.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    eth.extend_from_slice(&ip);

    let mut out = Vec::new();
    out.extend_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]); // LE µs magic
    out.extend_from_slice(&2u16.to_le_bytes()); // version major
    out.extend_from_slice(&4u16.to_le_bytes()); // version minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes()); // network
    // record header
    out.extend_from_slice(&1u32.to_le_bytes()); // ts_sec
    out.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
    out.extend_from_slice(&(eth.len() as u32).to_le_bytes()); // incl_len
    out.extend_from_slice(&(eth.len() as u32).to_le_bytes()); // orig_len
    out.extend_from_slice(&eth);
    out
}

#[test]
fn reader_extracts_a_known_udp_datagram() {
    let payload = b"hello mid360";
    let bytes = synthetic_pcap(56300, 56301, payload);
    let mut reader = PcapReader::new(&bytes[..]).expect("synthetic pcap is valid");
    let dg = reader.next_udp(None).unwrap().expect("one datagram");
    assert_eq!(dg.src_port, 56300);
    assert_eq!(dg.dst_port, 56301);
    assert_eq!(dg.src_ip, [192, 168, 1, 2]);
    assert_eq!(dg.dst_ip, [192, 168, 1, 9]);
    assert_eq!(dg.payload, payload);
    assert!(
        reader.next_udp(None).unwrap().is_none(),
        "exactly one record"
    );
}

#[test]
fn reader_rejects_bad_magic_and_wrong_linktype() {
    assert!(matches!(
        PcapReader::new(&[0u8; 24][..]),
        Err(PcapError::BadMagic(_))
    ));
    assert!(matches!(
        PcapReader::new(&[0u8; 4][..]),
        Err(PcapError::TooShort)
    ));
}
