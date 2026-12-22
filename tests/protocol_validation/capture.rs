//! Loads the bundled capture once and classifies its UDP streams.
//!
//! `tests/data/mid360.pcap` is 0.6 s of a real Mid-360's traffic: point cloud,
//! IMU, one discovery ACK and one state push. Packet timing, headers and IMU
//! samples are as captured. To keep it anonymous, the serial number, MAC and IP
//! addresses, capture date and power-up count are made up (control-frame CRCs
//! recomputed), the points keep their beam directions but are projected onto an
//! 8 × 6 × 3 m box, their reflectivity is random and their tags are shuffled.
#![allow(dead_code)]

use std::sync::OnceLock;

use crate::pcap::{PcapReader, UdpDatagram};

/// The lidar's egress ports. Mirror the driver's own named constants so these
/// tests fail loudly if those values ever drift.
pub use cu_mid360::control::{DISCOVERY_PORT, LIDAR_IMU_PORT, LIDAR_POINT_PORT};

/// Port the lidar pushes state/status frames from (no driver constant yet).
pub const STATE_PUSH_PORT: u16 = 56200;

/// Control-frame start-of-frame byte (`parse_frame` keys off this).
const SOF: u8 = 0xAA;

pub const PCAP_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/mid360.pcap");

/// One datagram of the capture with its payload owned (the streaming reader
/// lends each payload only until the next record).
struct Owned {
    meta: UdpDatagram<'static>,
    payload: Vec<u8>,
}

/// Every UDP datagram of the capture, read once through the crate's reader.
fn all() -> &'static [Owned] {
    static PCAP: OnceLock<Vec<Owned>> = OnceLock::new();
    PCAP.get_or_init(|| {
        let file = std::fs::File::open(PCAP_PATH).unwrap_or_else(|e| {
            panic!("failed to read bundled capture {PCAP_PATH}: {e}");
        });
        let mut reader = PcapReader::new(file).expect("bundled capture is a valid Ethernet pcap");
        let mut out = Vec::new();
        while let Some(d) = reader.next_udp(None).expect("read capture") {
            out.push(Owned {
                meta: UdpDatagram { payload: &[], ..d },
                payload: d.payload.to_vec(),
            });
        }
        out
    })
}

/// Every UDP datagram in the capture, in capture order.
pub fn datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    all().iter().map(|o| UdpDatagram {
        payload: &o.payload,
        ..o.meta
    })
}

/// Point-cloud datagrams (lidar source port 56300).
pub fn point_datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    datagrams().filter(|d| d.src_port == LIDAR_POINT_PORT)
}

/// IMU datagrams (lidar source port 56400).
pub fn imu_datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    datagrams().filter(|d| d.src_port == LIDAR_IMU_PORT)
}

/// Every control-plane frame (anything beginning with the `0xAA` SOF byte).
pub fn control_datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    datagrams().filter(|d| d.payload.first() == Some(&SOF))
}

/// Broadcast discovery ACK frames (lidar source port 56000, SOF `0xAA`).
pub fn discovery_datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    datagrams().filter(|d| d.src_port == DISCOVERY_PORT && d.payload.first() == Some(&SOF))
}

/// State-push frames (lidar source port 56200, SOF `0xAA`).
pub fn state_datagrams() -> impl Iterator<Item = UdpDatagram<'static>> {
    datagrams().filter(|d| d.src_port == STATE_PUSH_PORT && d.payload.first() == Some(&SOF))
}

/// Ground truth for the bundled fixture. These are exact counts/values measured
/// from `tests/data/mid360.pcap`; asserting them makes silent fixture changes
/// or classification regressions impossible to miss.
pub mod facts {
    pub const TOTAL_PACKETS: usize = 1_373;
    pub const POINT_PACKETS: usize = 1_251;
    pub const IMU_PACKETS: usize = 120;
    pub const DISCOVERY_FRAMES: usize = 1;
    pub const STATE_FRAMES: usize = 1;
    pub const CONTROL_FRAMES: usize = DISCOVERY_FRAMES + STATE_FRAMES;

    /// Every CartesianHigh packet carries a full 96-point block.
    pub const POINTS_PER_PACKET: u16 = 96;
    pub const TOTAL_POINTS: usize = POINT_PACKETS * POINTS_PER_PACKET as usize;

    /// Device identity, as advertised in the discovery ACK payload.
    pub const DEV_TYPE_MID360: u8 = 9;
    pub const LIDAR_SERIAL: &str = "TESTSERIAL0001";
    pub const LIDAR_IP: [u8; 4] = [192, 168, 1, 100];
    pub const LIDAR_CMD_PORT: u16 = 56_100;

    /// Control command IDs observed in the capture.
    pub const CMD_DISCOVERY: u16 = 0x0000;
    pub const CMD_PUSH_STATE: u16 = 0x0102;
    /// `cmd_type`: 0 = request/push, 1 = ack.
    pub const TYPE_ACK: u8 = 1;
    pub const TYPE_REQ: u8 = 0;

    /// `0x0102` state-push TLV facts: every state frame's payload is exactly this
    /// many bytes, holding this many flat `{key,len,value}` entries (`key_num`),
    /// walked from offset 4 and consuming the payload exactly.
    pub const STATE_PAYLOAD_LEN: usize = 401;
    pub const STATE_KEY_NUM: u16 = 30;
}

#[test]
fn capture_classifies_into_the_expected_stream_counts() {
    assert_eq!(
        datagrams().count(),
        facts::TOTAL_PACKETS,
        "total UDP datagrams"
    );
    assert_eq!(
        point_datagrams().count(),
        facts::POINT_PACKETS,
        "point-cloud packets"
    );
    assert_eq!(imu_datagrams().count(), facts::IMU_PACKETS, "IMU packets");
    assert_eq!(
        control_datagrams().count(),
        facts::CONTROL_FRAMES,
        "control frames"
    );
    assert_eq!(
        discovery_datagrams().count(),
        facts::DISCOVERY_FRAMES,
        "discovery ACKs"
    );
    assert_eq!(
        state_datagrams().count(),
        facts::STATE_FRAMES,
        "state-push frames"
    );
    // Every datagram is accounted for by exactly one of the four classes.
    assert_eq!(
        facts::POINT_PACKETS + facts::IMU_PACKETS + facts::CONTROL_FRAMES,
        facts::TOTAL_PACKETS,
        "streams partition the capture",
    );
}
