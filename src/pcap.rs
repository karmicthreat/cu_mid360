//! Minimal, dependency-free classic-pcap reader and writer (pure Rust, no
//! libpcap).
//!
//! Just enough to walk the records of an Ethernet capture and hand back the UDP
//! payloads with their capture timestamps, and to write such a capture so that
//! Wireshark opens it. Used by the run-time recorder/replayer
//! ([`crate::ingest::RecordingSource`], [`crate::ingest::PcapReplaySource`]) and
//! by the protocol-validation suite (moved here from
//! `tests/protocol_validation/pcap.rs` so there is one reader, not two).
//!
//! Supported on read: classic pcap global header (either endianness, µs or ns
//! timestamps), `LINKTYPE_ETHERNET`, Ethernet II → IPv4 → UDP. Anything else
//! (VLAN tags, IPv6, non-UDP) is skipped, never panicked on. [`PcapReader`]
//! streams from any [`Read`] through a 64 KiB read buffer and one reused frame
//! buffer (no allocation once the largest frame has been seen); records it
//! skips are consumed from the read buffer without being copied.
//!
//! On write: little-endian, **nanosecond** timestamps (magic `0xA1B23C4D`),
//! `LINKTYPE_ETHERNET`, with synthesised Ethernet II / IPv4 (valid header
//! checksum) / UDP (checksum 0, which IPv4 allows) headers. Each record is two
//! `write_all` calls from a stack header buffer — no allocation per packet.
//!
//! **Receive-stamp provenance.** The run-time recorder keeps every record time
//! in one clock, `CLOCK_REALTIME` at capture (the datagram's software or
//! capture-thread stamp, else the wall clock when it was recorded), so a paced
//! replay can space records by their time differences. The datagram's own
//! receive stamp — which may be in another clock, such as a network card's —
//! travels separately ([`PcapWriter::write_udp_stamped`]): its kind in the
//! synthesised source MAC, `02:4d:33:36:30:KK` (`KK` = 0 none, 1 software,
//! 2 hardware, 3 capture-thread), and kind plus nanoseconds in a 13-byte
//! trailer after the UDP payload (`M36S`, kind, ns little-endian), outside the
//! IPv4 length, which Wireshark shows as an Ethernet trailer. On read, such a
//! record reports that stamp ([`UdpDatagram::rx_kind`], [`UdpDatagram::rx_ns`]);
//! a record with the MAC tag but no trailer (written before the trailer
//! existed, or by [`PcapWriter::write_udp`]) reports the MAC's kind at the
//! record time; any other capture (a Wireshark capture of the lidar) reports
//! software stamps at the record time. The trailer's layout may still change.

use std::fmt;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::SocketAddrV4;

use crate::ingest::{RxStamp, RxStampKind};
use crate::timebase::saturate_u32;

/// `LINKTYPE_ETHERNET` — the only link layer this module reads or writes.
pub const LINKTYPE_ETHERNET: u32 = 1;
/// Largest captured frame [`PcapReader`] accepts; a bigger record means a
/// corrupt file.
pub const MAX_FRAME: usize = 256 * 1024;
/// Size of the classic pcap global (file) header.
const GLOBAL_HEADER_LEN: usize = 24;
/// Size of a classic pcap per-record header.
const RECORD_HEADER_LEN: usize = 16;
/// [`PcapReader`] read-buffer size.
const READ_BUFFER: usize = 64 * 1024;

const ETHERTYPE_IPV4: u16 = 0x0800;
const IP_PROTO_UDP: u8 = 17;
const ETH_LEN: usize = 14;
const IPV4_LEN: usize = 20;
const UDP_LEN: usize = 8;
/// Enough of a frame for Ethernet + the longest IPv4 header + UDP.
const HEADERS_MAX: usize = ETH_LEN + 60 + UDP_LEN;
/// Largest UDP payload that fits an IPv4 datagram (65535 − 20 − 8).
const MAX_UDP_PAYLOAD: usize = 65_507;
/// First five bytes of the source MAC this module writes; the sixth carries the
/// receive-stamp kind (see the module docs).
const RECORDING_MAC_TAG: [u8; 5] = [0x02, 0x4d, 0x33, 0x36, 0x30];
/// Snap length advertised in written files.
const SNAPLEN: u32 = 65_535;
/// First bytes of the receive-stamp trailer (see the module docs).
const STAMP_TRAILER_TAG: [u8; 4] = *b"M36S";
/// Receive-stamp trailer: tag, kind code, ns (u64 LE).
const STAMP_TRAILER_LEN: usize = 4 + 1 + 8;

/// Byte order of a pcap file (decided by its magic number).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    #[inline]
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        match self {
            Endian::Little => u32::from_le_bytes(a),
            Endian::Big => u32::from_be_bytes(a),
        }
    }
}

/// Why a stream isn't a usable Ethernet pcap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcapError {
    TooShort,
    BadMagic([u8; 4]),
    UnsupportedLinkType(u32),
    /// Reading the global header failed.
    Io(ErrorKind),
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcapError::TooShort => write!(f, "buffer too short for a pcap global header"),
            PcapError::BadMagic(m) => write!(f, "unrecognized pcap magic {m:02x?}"),
            PcapError::UnsupportedLinkType(lt) => {
                write!(
                    f,
                    "link type {lt} is not LINKTYPE_ETHERNET ({LINKTYPE_ETHERNET})"
                )
            }
            PcapError::Io(kind) => write!(f, "reading the pcap header failed: {kind}"),
        }
    }
}

impl std::error::Error for PcapError {}

impl From<PcapError> for io::Error {
    fn from(e: PcapError) -> Self {
        let kind = match e {
            PcapError::Io(kind) => kind,
            _ => ErrorKind::InvalidData,
        };
        io::Error::new(kind, e.to_string())
    }
}

/// The parts of a classic pcap global header this module cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GlobalHeader {
    /// Byte order of every multi-byte header field in the file.
    endian: Endian,
    /// `true` if record timestamps carry nanoseconds, `false` for microseconds.
    nanos: bool,
}

impl GlobalHeader {
    /// Validate and decode a 24-byte global header (Ethernet link type only).
    fn parse(data: &[u8]) -> Result<Self, PcapError> {
        if data.len() < GLOBAL_HEADER_LEN {
            return Err(PcapError::TooShort);
        }
        let magic = [data[0], data[1], data[2], data[3]];
        let (endian, nanos) = match magic {
            [0xD4, 0xC3, 0xB2, 0xA1] => (Endian::Little, false),
            [0x4D, 0x3C, 0xB2, 0xA1] => (Endian::Little, true),
            [0xA1, 0xB2, 0xC3, 0xD4] => (Endian::Big, false),
            [0xA1, 0xB2, 0x3C, 0x4D] => (Endian::Big, true),
            other => return Err(PcapError::BadMagic(other)),
        };
        let linktype = endian.u32(&data[20..24]);
        if linktype != LINKTYPE_ETHERNET {
            return Err(PcapError::UnsupportedLinkType(linktype));
        }
        Ok(Self { endian, nanos })
    }

    /// Decode a 16-byte record header into `(timestamp_ns, incl_len)`.
    fn record(&self, rec: &[u8]) -> (u64, usize) {
        let sec = u64::from(self.endian.u32(&rec[0..4]));
        let frac = u64::from(self.endian.u32(&rec[4..8]));
        let frac_ns = if self.nanos {
            frac
        } else {
            frac.saturating_mul(1_000)
        };
        let ts_ns = sec.saturating_mul(1_000_000_000).saturating_add(frac_ns);
        (ts_ns, self.endian.u32(&rec[8..12]) as usize)
    }
}

/// One UDP datagram recovered from a capture, borrowing its payload from the
/// reader's frame buffer.
#[derive(Debug, Clone, Copy)]
pub struct UdpDatagram<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    /// UDP payload (header stripped), bounded by the UDP length field.
    pub payload: &'a [u8],
    /// Capture timestamp of the record, nanoseconds since the Unix epoch.
    pub ts_ns: u64,
    /// Which clock the datagram's receive stamp ([`rx_ns`](Self::rx_ns)) is
    /// in; `None` when the recorder had no receive stamp.
    pub rx_kind: Option<RxStampKind>,
    /// The receive stamp, ns in the clock `rx_kind` names: from the record's
    /// stamp trailer when it has one, else the record time `ts_ns`.
    pub rx_ns: u64,
}

/// The datagram a [`PcapReader`] is positioned on, minus its payload bytes.
#[derive(Debug, Clone, Copy)]
struct UdpHeaders {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    /// Payload offset and length within the frame.
    payload_at: usize,
    payload_len: usize,
    /// Offset of the bytes after the IPv4 datagram (where a stamp trailer
    /// would be), within the frame.
    trailer_at: usize,
    /// Written by this module (source MAC tag).
    recorded: bool,
    ts_ns: u64,
    rx_kind: Option<RxStampKind>,
    rx_ns: u64,
}

impl UdpHeaders {
    /// Take the receive stamp from a stamp trailer in `frame`, if this module
    /// wrote one.
    fn read_trailer(&mut self, frame: &[u8]) {
        let Some(t) = frame.get(self.trailer_at..self.trailer_at + STAMP_TRAILER_LEN) else {
            return;
        };
        if !self.recorded || t[..4] != STAMP_TRAILER_TAG {
            return;
        }
        self.rx_kind = RxStampKind::from_code(t[4]);
        let mut ns = [0u8; 8];
        ns.copy_from_slice(&t[5..]);
        self.rx_ns = u64::from_le_bytes(ns);
    }
}

/// The receive-stamp kind a frame's source MAC records (see the module docs);
/// software for frames this module did not write.
fn recorded_kind(src_mac: &[u8]) -> Option<RxStampKind> {
    if src_mac[..5] != RECORDING_MAC_TAG {
        return Some(RxStampKind::Software);
    }
    match src_mac[5] {
        0 => None,
        code => RxStampKind::from_code(code).or(Some(RxStampKind::Software)),
    }
}

/// Peel Ethernet II → IPv4 → UDP headers off the start (`head`) of a captured
/// frame of `frame_len` bytes. `None` for anything that isn't plain IPv4/UDP.
fn parse_udp_headers(head: &[u8], frame_len: usize, ts_ns: u64) -> Option<UdpHeaders> {
    // Ethernet II: dst[6] src[6] ethertype[2].
    if head.len() < ETH_LEN || u16::from_be_bytes([head[12], head[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &head[ETH_LEN..];
    if ip.len() < IPV4_LEN || (ip[0] >> 4) != 4 || ip[9] != IP_PROTO_UDP {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < IPV4_LEN {
        return None;
    }
    // Trust IPv4 total-length to trim any Ethernet padding before the UDP body.
    let ip_len = frame_len.checked_sub(ETH_LEN)?;
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    let ip_end = if (ihl..=ip_len).contains(&total_len) {
        total_len
    } else {
        ip_len
    };
    let udp_len = ip_end.checked_sub(ihl)?.checked_sub(UDP_LEN)?;
    let udp = ip.get(ihl..ihl + UDP_LEN)?;
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    let recorded = head[6..11] == RECORDING_MAC_TAG;
    Some(UdpHeaders {
        src_ip: [ip[12], ip[13], ip[14], ip[15]],
        dst_ip: [ip[16], ip[17], ip[18], ip[19]],
        src_port: u16::from_be_bytes([udp[0], udp[1]]),
        dst_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload_at: ETH_LEN + ihl + UDP_LEN,
        payload_len: ulen
            .checked_sub(UDP_LEN)
            .filter(|&n| n <= udp_len)
            .unwrap_or(udp_len),
        trailer_at: ETH_LEN + ip_end,
        recorded,
        ts_ns,
        rx_kind: recorded_kind(&head[6..12]),
        rx_ns: ts_ns,
    })
}

/// `read_exact`, but `Ok(false)` at end of input (a truncated trailing record
/// ends the capture cleanly).
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// Consume `n` bytes from the read buffer without copying them; `Ok(false)` at
/// end of input.
fn skip(r: &mut impl BufRead, mut n: usize) -> io::Result<bool> {
    while n > 0 {
        let k = r.fill_buf()?.len().min(n);
        if k == 0 {
            return Ok(false);
        }
        r.consume(k);
        n -= k;
    }
    Ok(true)
}

/// Streams the UDP-over-IPv4-over-Ethernet datagrams of a classic pcap from any
/// reader (see the module docs).
pub struct PcapReader<R: Read> {
    reader: BufReader<R>,
    header: GlobalHeader,
    frame: Vec<u8>,
    current: Option<UdpHeaders>,
}

impl<R: Read> PcapReader<R> {
    /// Read and validate the global header.
    pub fn new(reader: R) -> Result<Self, PcapError> {
        let mut reader = BufReader::with_capacity(READ_BUFFER, reader);
        let mut gh = [0u8; GLOBAL_HEADER_LEN];
        match read_full(&mut reader, &mut gh) {
            Ok(true) => {}
            Ok(false) => return Err(PcapError::TooShort),
            Err(e) => return Err(PcapError::Io(e.kind())),
        }
        Ok(Self {
            reader,
            header: GlobalHeader::parse(&gh)?,
            frame: Vec::with_capacity(2048),
            current: None,
        })
    }

    /// Advance to the next UDP datagram — only those sent to `dst_port`, if
    /// given — and return it. `Ok(None)` at the end of the capture (including a
    /// truncated last record); an `InvalidData` error for a record larger than
    /// [`MAX_FRAME`]. Other records are skipped after reading only their
    /// headers.
    pub fn next_udp(&mut self, dst_port: Option<u16>) -> io::Result<Option<UdpDatagram<'_>>> {
        self.current = None;
        loop {
            let mut rec = [0u8; RECORD_HEADER_LEN];
            if !read_full(&mut self.reader, &mut rec)? {
                return Ok(None);
            }
            let (ts_ns, frame_len) = self.header.record(&rec);
            if frame_len > MAX_FRAME {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("pcap record of {frame_len} bytes exceeds {MAX_FRAME}"),
                ));
            }
            let head = frame_len.min(HEADERS_MAX);
            self.frame.resize(head, 0);
            if !read_full(&mut self.reader, &mut self.frame)? {
                return Ok(None);
            }
            match parse_udp_headers(&self.frame, frame_len, ts_ns) {
                Some(mut u) if dst_port.is_none_or(|p| p == u.dst_port) => {
                    self.frame.resize(frame_len, 0);
                    if !read_full(&mut self.reader, &mut self.frame[head..])? {
                        return Ok(None);
                    }
                    u.read_trailer(&self.frame);
                    self.current = Some(u);
                    return Ok(self.current());
                }
                _ => {
                    if !skip(&mut self.reader, frame_len - head)? {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// The datagram the last [`next_udp`](Self::next_udp) returned, if any.
    #[must_use]
    pub fn current(&self) -> Option<UdpDatagram<'_>> {
        let u = self.current?;
        Some(UdpDatagram {
            src_ip: u.src_ip,
            dst_ip: u.dst_ip,
            src_port: u.src_port,
            dst_port: u.dst_port,
            payload: self.frame.get(u.payload_at..u.payload_at + u.payload_len)?,
            ts_ns: u.ts_ns,
            rx_kind: u.rx_kind,
            rx_ns: u.rx_ns,
        })
    }
}

/// Writes a classic pcap (little-endian, nanosecond timestamps, Ethernet) of
/// synthesised UDP/IPv4 frames.
pub struct PcapWriter<W: Write> {
    out: W,
    ip_id: u16,
}

impl<W: Write> PcapWriter<W> {
    /// Write the global header and return a writer positioned for records.
    pub fn new(mut out: W) -> io::Result<Self> {
        let mut h = [0u8; GLOBAL_HEADER_LEN];
        h[0..4].copy_from_slice(&[0x4D, 0x3C, 0xB2, 0xA1]); // LE, ns resolution
        h[4..6].copy_from_slice(&2u16.to_le_bytes()); // version major
        h[6..8].copy_from_slice(&4u16.to_le_bytes()); // version minor
        // thiszone (i32) and sigfigs (u32) stay 0.
        h[16..20].copy_from_slice(&SNAPLEN.to_le_bytes());
        h[20..24].copy_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
        out.write_all(&h)?;
        Ok(Self { out, ip_id: 0 })
    }

    /// Append one UDP datagram captured at `ts_ns` (ns since the Unix epoch):
    /// a receive stamp in the clock `rx_kind` names, or (`None`) just the time
    /// it was recorded. No stamp trailer: the stamp *is* the record time.
    pub fn write_udp(
        &mut self,
        ts_ns: u64,
        rx_kind: Option<RxStampKind>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> io::Result<()> {
        self.write_record(ts_ns, rx_kind, None, src, dst, payload)
    }

    /// Append one UDP datagram recorded at `record_ns` (ns since the Unix
    /// epoch, `CLOCK_REALTIME`: the record time a paced replay spaces records
    /// by) with its own receive stamp `rx`, which may be in another clock:
    /// written as the source MAC's kind plus a stamp trailer (see the module
    /// docs). `None`: no stamp, no trailer.
    pub fn write_udp_stamped(
        &mut self,
        record_ns: u64,
        rx: Option<RxStamp>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> io::Result<()> {
        self.write_record(record_ns, rx.map(|s| s.kind), rx, src, dst, payload)
    }

    fn write_record(
        &mut self,
        ts_ns: u64,
        rx_kind: Option<RxStampKind>,
        trailer: Option<RxStamp>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload too large for IPv4",
            ));
        }
        const HDR: usize = RECORD_HEADER_LEN + ETH_LEN + IPV4_LEN + UDP_LEN;
        let mut h = [0u8; HDR];
        let trailer_len = if trailer.is_some() {
            STAMP_TRAILER_LEN
        } else {
            0
        };
        let frame_len = (ETH_LEN + IPV4_LEN + UDP_LEN + payload.len() + trailer_len) as u32;
        // Record header. Seconds saturate at u32::MAX (year 2106).
        let sec = saturate_u32(ts_ns / 1_000_000_000);
        let nsec = (ts_ns % 1_000_000_000) as u32;
        h[0..4].copy_from_slice(&sec.to_le_bytes());
        h[4..8].copy_from_slice(&nsec.to_le_bytes());
        h[8..12].copy_from_slice(&frame_len.to_le_bytes());
        h[12..16].copy_from_slice(&frame_len.to_le_bytes());
        // Ethernet II: locally administered placeholder MACs (the real ones are
        // not known at the socket layer); the source MAC records the stamp kind.
        let e = RECORD_HEADER_LEN;
        h[e..e + 6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x02]); // dst (host)
        h[e + 6..e + 11].copy_from_slice(&RECORDING_MAC_TAG); // src (lidar)
        h[e + 11] = RxStampKind::code(rx_kind);
        h[e + 12..e + 14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        // IPv4.
        let i = e + ETH_LEN;
        let ip_total = (IPV4_LEN + UDP_LEN + payload.len()) as u16;
        h[i] = 0x45; // v4, IHL 5
        h[i + 2..i + 4].copy_from_slice(&ip_total.to_be_bytes());
        h[i + 4..i + 6].copy_from_slice(&self.ip_id.to_be_bytes());
        self.ip_id = self.ip_id.wrapping_add(1);
        h[i + 6] = 0x40; // DF
        h[i + 8] = 64; // TTL
        h[i + 9] = IP_PROTO_UDP;
        h[i + 12..i + 16].copy_from_slice(&src.ip().octets());
        h[i + 16..i + 20].copy_from_slice(&dst.ip().octets());
        let csum = ipv4_checksum(&h[i..i + IPV4_LEN]);
        h[i + 10..i + 12].copy_from_slice(&csum.to_be_bytes());
        // UDP (checksum 0 = "not computed", legal for IPv4).
        let u = i + IPV4_LEN;
        h[u..u + 2].copy_from_slice(&src.port().to_be_bytes());
        h[u + 2..u + 4].copy_from_slice(&dst.port().to_be_bytes());
        h[u + 4..u + 6].copy_from_slice(&((UDP_LEN + payload.len()) as u16).to_be_bytes());
        self.out.write_all(&h)?;
        self.out.write_all(payload)?;
        if let Some(s) = trailer {
            // After the IPv4 datagram (outside its total length): an Ethernet
            // trailer to Wireshark.
            let mut t = [0u8; STAMP_TRAILER_LEN];
            t[..4].copy_from_slice(&STAMP_TRAILER_TAG);
            t[4] = RxStampKind::code(Some(s.kind));
            t[5..].copy_from_slice(&s.ns.to_le_bytes());
            self.out.write_all(&t)?;
        }
        Ok(())
    }

    /// Unwrap the underlying writer (not flushed).
    pub fn into_inner(self) -> W {
        self.out
    }
}

/// RFC 791 header checksum over a 20-byte IPv4 header whose checksum field is 0.
fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = hdr
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    fn addr(ip: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(ip), port)
    }

    #[test]
    fn writer_output_reads_back_with_ns_stamps() {
        let mut w = PcapWriter::new(Vec::new()).expect("header");
        let src = addr([192, 168, 1, 3], 56300);
        let dst = addr([192, 168, 1, 5], 56301);
        let stamp = Some(RxStampKind::Hardware);
        w.write_udp(1_700_000_000_123_456_789, stamp, src, dst, b"abc")
            .expect("write");
        w.write_udp(1_700_000_001_000_000_001, None, src, dst, &[])
            .expect("write empty");
        let bytes = w.into_inner();
        let mut r = PcapReader::new(&bytes[..]).expect("valid pcap");
        assert!(r.header.nanos);
        let a = r.next_udp(None).unwrap().expect("first");
        assert_eq!(a.payload, b"abc");
        assert_eq!(a.ts_ns, 1_700_000_000_123_456_789);
        assert_eq!((a.src_ip, a.src_port), ([192, 168, 1, 3], 56300));
        assert_eq!((a.dst_ip, a.dst_port), ([192, 168, 1, 5], 56301));
        assert_eq!(a.rx_kind, Some(RxStampKind::Hardware));
        let b = r.next_udp(None).unwrap().expect("second");
        assert!(b.payload.is_empty());
        assert_eq!(b.ts_ns, 1_700_000_001_000_000_001);
        assert_eq!(b.rx_kind, None, "unstamped record keeps no stamp");
        assert!(r.next_udp(None).unwrap().is_none());
    }

    /// A stamped record keeps its record time and carries its own stamp in a
    /// trailer outside the IPv4 length; an old-style record (MAC tag, no
    /// trailer) still reads as before.
    #[test]
    fn stamp_trailer_round_trips_and_stays_outside_the_ip_datagram() {
        let mut w = PcapWriter::new(Vec::new()).expect("header");
        let src = addr([192, 168, 1, 3], 56300);
        let dst = addr([192, 168, 1, 5], 56301);
        let hw = RxStamp {
            ns: 42,
            kind: RxStampKind::Hardware,
        };
        w.write_udp_stamped(1_700_000_000_000_000_007, Some(hw), src, dst, b"abc")
            .expect("stamped");
        w.write_udp_stamped(1_700_000_000_000_000_008, None, src, dst, b"de")
            .expect("unstamped");
        w.write_udp(
            1_700_000_000_000_000_009,
            Some(RxStampKind::Software),
            src,
            dst,
            b"f",
        )
        .expect("old style");
        let bytes = w.into_inner();
        // The first frame: IPv4 total length covers headers + payload only.
        let ip = GLOBAL_HEADER_LEN + RECORD_HEADER_LEN + ETH_LEN;
        let total = u16::from_be_bytes([bytes[ip + 2], bytes[ip + 3]]);
        assert_eq!(usize::from(total), IPV4_LEN + UDP_LEN + 3);
        assert_eq!(ipv4_checksum(&bytes[ip..ip + IPV4_LEN]), 0);
        let mut r = PcapReader::new(&bytes[..]).expect("valid pcap");
        let a = r.next_udp(None).unwrap().expect("stamped");
        assert_eq!(a.payload, b"abc");
        assert_eq!(a.ts_ns, 1_700_000_000_000_000_007, "record time");
        assert_eq!((a.rx_kind, a.rx_ns), (Some(RxStampKind::Hardware), 42));
        let b = r.next_udp(None).unwrap().expect("unstamped");
        assert_eq!((b.payload, b.rx_kind), (&b"de"[..], None));
        let c = r.next_udp(None).unwrap().expect("old style");
        assert_eq!(
            (c.payload, c.rx_kind, c.rx_ns),
            (
                &b"f"[..],
                Some(RxStampKind::Software),
                1_700_000_000_000_000_009
            )
        );
    }

    #[test]
    fn port_filter_skips_and_truncated_tail_ends_cleanly() {
        let mut w = PcapWriter::new(Vec::new()).expect("header");
        let a = addr([10, 0, 0, 1], 1);
        for (port, byte) in [(56401, 1u8), (56301, 2), (56401, 3), (56301, 4)] {
            w.write_udp(0, None, a, addr([10, 0, 0, 2], port), &[byte; 1400])
                .expect("write");
        }
        let mut bytes = w.into_inner();
        bytes.truncate(bytes.len() - 10); // cut into the last record
        let mut r = PcapReader::new(&bytes[..]).expect("valid pcap");
        let d = r.next_udp(Some(56301)).unwrap().expect("first match");
        assert_eq!(
            (d.dst_port, d.payload[0], d.payload.len()),
            (56301, 2, 1400)
        );
        assert_eq!(r.current().map(|d| d.payload[0]), Some(2));
        assert!(r.next_udp(Some(56301)).unwrap().is_none(), "truncated tail");
        assert!(r.current().is_none());
    }

    #[test]
    fn oversize_record_is_invalid_data() {
        let mut bytes = PcapWriter::new(Vec::new()).expect("header").into_inner();
        let mut rec = [0u8; RECORD_HEADER_LEN];
        rec[8..12].copy_from_slice(&(MAX_FRAME as u32 + 1).to_le_bytes());
        bytes.extend_from_slice(&rec);
        let mut r = PcapReader::new(&bytes[..]).expect("valid header");
        let e = r.next_udp(None).expect_err("corrupt record");
        assert_eq!(e.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn written_ipv4_header_checksum_verifies() {
        let mut w = PcapWriter::new(Vec::new()).expect("header");
        let a = addr([10, 4, 36, 5], 56300);
        w.write_udp(0, None, a, a, &[1, 2, 3, 4, 5]).expect("write");
        let bytes = w.into_inner();
        let ip_start = GLOBAL_HEADER_LEN + RECORD_HEADER_LEN + ETH_LEN;
        // A correct header sums (with its checksum) to 0xFFFF → complement 0.
        assert_eq!(ipv4_checksum(&bytes[ip_start..ip_start + IPV4_LEN]), 0);
    }

    #[test]
    fn microsecond_files_scale_to_ns() {
        let gh = GlobalHeader {
            endian: Endian::Little,
            nanos: false,
        };
        let mut rec = [0u8; RECORD_HEADER_LEN];
        rec[0..4].copy_from_slice(&2u32.to_le_bytes());
        rec[4..8].copy_from_slice(&500u32.to_le_bytes());
        rec[8..12].copy_from_slice(&60u32.to_le_bytes());
        assert_eq!(gh.record(&rec), (2_000_500_000, 60));
    }

    #[test]
    fn oversize_payload_is_rejected_not_truncated() {
        let mut w = PcapWriter::new(Vec::new()).expect("header");
        let a = addr([0, 0, 0, 0], 1);
        let big = vec![0u8; MAX_UDP_PAYLOAD + 1];
        assert!(w.write_udp(0, None, a, a, &big).is_err());
    }
}
