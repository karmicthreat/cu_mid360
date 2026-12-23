//! Control plane: discover a Mid-360 and tell it where to send its data.
//!
//! Implements the Livox command protocol needed to bring a Mid-360 online:
//!
//! 1. [`discover_one`] / [`discover_one_from`] — broadcast a discovery query
//!    (`0x0000`) on UDP 56000 and read the (broadcast) reply to learn the lidar's
//!    IP, serial number and command port. [`discover_one_from`] sends a
//!    subnet-directed broadcast for the host's subnet, so it works on a
//!    **multi-homed host** where the limited broadcast would leave the wrong
//!    interface.
//! 2. [`set_host_destination`] — tell the lidar which host IP + ports to stream
//!    the point cloud and IMU to (set-parameters command `0x0100`, keys `0x0006`
//!    / `0x0007`).
//! 3. [`start_streaming`] — set work mode to "normal" so it actually streams.
//!
//! [`configure`] runs all three in order. Assumes a single lidar.
//!
//! ## Frame format (little-endian)
//! ```text
//!   [0]      sof          0xAA
//!   [1]      version      0x00
//!   [2..4)   length       u16  total frame length (24 + payload)
//!   [4..8)   seq_num      u32
//!   [8..10)  cmd_id       u16
//!   [10]     cmd_type     u8   0=request, 1=ack
//!   [11]     sender_type  u8   0=host
//!   [12..18) reserved     [u8;6]
//!   [18..20) crc16        u16  CRC-16/CCITT-FALSE over bytes [0..18)
//!   [20..24) crc32        u32  CRC-32/ISO-HDLC over the payload (0 if empty)
//!   [24..]   payload
//! ```
//! Set-parameters (`0x0100`) payload is a TLV list:
//! `key_num: u16, reserved: u16, then {key: u16, len: u16, value: [u8; len]}…`
//! Each host-IP config value is 8 bytes: `host_ip[4]` (network order) +
//! `host_port: u16` + `lidar_port: u16`.
//!
//! The tests check it against a frame that a live Mid-360 accepted.

use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crc::{CRC_16_IBM_3740, CRC_32_ISO_HDLC, Crc};

use crate::ingest::is_no_data;
use crate::protocol::{
    KEY_MOTOR_SPEED, KEY_POINT_RATE, LidarModel, MotorSpeed, PointRate, for_each_entry,
};

const CRC16: Crc<u16> = Crc::<u16>::new(&CRC_16_IBM_3740); // CCITT-FALSE
const CRC32: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC); // IEEE / zlib

const SOF: u8 = 0xAA;
const VERSION: u8 = 0x00;
const HEADER_LEN: usize = 24;
const TYPE_REQ: u8 = 0x00;
const TYPE_ACK: u8 = 0x01;
const SENDER_HOST: u8 = 0x00;

const CMD_DISCOVERY: u16 = 0x0000;
const CMD_PARAM_CONFIG: u16 = 0x0100;
const CMD_PARAM_QUERY: u16 = 0x0101;

/// State/health-push host-IP config (`0x0005`). Tells the lidar where to push `0x0102` frames.
const KEY_STATE_HOST_IP: u16 = 0x0005;
const KEY_POINT_HOST_IP: u16 = 0x0006;
const KEY_IMU_HOST_IP: u16 = 0x0007;
const KEY_WORK_MODE: u16 = 0x001A;
const KEY_IMU_DATA_EN: u16 = 0x001C;
const WORK_MODE_NORMAL: u8 = 0x01;
/// "Idle" work mode: the lidar stops sampling but still answers commands (see
/// [`stop_streaming`]).
const WORK_MODE_IDLE: u8 = 0x02;

/// Return codes in a reply; the others are errors (see [`rejected`]).
const RET_SUCCESS: u8 = 0x00;
const RET_NEEDS_REBOOT: u8 = 0x21;

/// UDP port the lidar listens on for discovery broadcasts (and the host binds).
pub const DISCOVERY_PORT: u16 = 56000;
/// Default lidar command port.
pub const DEFAULT_CMD_PORT: u16 = 56100;
/// Default lidar source port for the point-cloud stream.
pub const LIDAR_POINT_PORT: u16 = 56300;
/// Default lidar source port for the IMU stream.
pub const LIDAR_IMU_PORT: u16 = 56400;
/// Default lidar source port for the state/health (`0x0102`) push stream.
pub const LIDAR_STATE_PORT: u16 = 56200;

// --- framing ---------------------------------------------------------------

/// Build a complete command frame (24-byte header + payload + CRCs).
pub fn build_frame(seq: u32, cmd_id: u16, cmd_type: u8, payload: &[u8]) -> Vec<u8> {
    let total = (HEADER_LEN + payload.len()) as u16;
    let mut f = vec![0u8; HEADER_LEN];
    f[0] = SOF;
    f[1] = VERSION;
    f[2..4].copy_from_slice(&total.to_le_bytes());
    f[4..8].copy_from_slice(&seq.to_le_bytes());
    f[8..10].copy_from_slice(&cmd_id.to_le_bytes());
    f[10] = cmd_type;
    f[11] = SENDER_HOST;
    // [12..18) reserved = 0
    let crc16 = CRC16.checksum(&f[0..18]);
    f[18..20].copy_from_slice(&crc16.to_le_bytes());
    let crc32 = CRC32.checksum(payload);
    f[20..24].copy_from_slice(&crc32.to_le_bytes());
    f.extend_from_slice(payload);
    f
}

/// A parsed command frame (header fields + payload), borrowed from the received
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// A reply carries the sequence number of its command.
    pub seq: u32,
    pub cmd_id: u16,
    /// 0 = request, 1 = reply.
    pub cmd_type: u8,
    pub payload: &'a [u8],
}

/// Why a received buffer is not a well-formed control frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseFrameError {
    /// Fewer than the 24-byte header was received.
    TooShort,
    /// The start-of-frame byte was not `0xAA`.
    BadSof,
    /// The `length` field is smaller than the header or larger than the buffer.
    BadLength,
    /// The checksum of the header does not match.
    BadHeaderCrc,
    /// The checksum of the payload does not match.
    BadPayloadCrc,
}

impl std::fmt::Display for ParseFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ParseFrameError::TooShort => "buffer shorter than the 24-byte header",
            ParseFrameError::BadSof => "missing 0xAA start-of-frame byte",
            ParseFrameError::BadLength => {
                "length field is smaller than the header or larger than the buffer"
            }
            ParseFrameError::BadHeaderCrc => "header checksum mismatch",
            ParseFrameError::BadPayloadCrc => "payload checksum mismatch",
        })
    }
}

impl std::error::Error for ParseFrameError {}

/// Parse a received command frame and check both checksums, or report why it
/// isn't well-formed. Allocates nothing.
pub fn parse_frame(buf: &[u8]) -> Result<Frame<'_>, ParseFrameError> {
    if buf.len() < HEADER_LEN {
        return Err(ParseFrameError::TooShort);
    }
    if buf[0] != SOF {
        return Err(ParseFrameError::BadSof);
    }
    let length = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    // `length` counts the whole frame (header + payload); reject a frame that
    // claims fewer bytes than the 24-byte header or more than we received.
    if length < HEADER_LEN || length > buf.len() {
        return Err(ParseFrameError::BadLength);
    }
    if CRC16.checksum(&buf[..18]) != u16::from_le_bytes([buf[18], buf[19]]) {
        return Err(ParseFrameError::BadHeaderCrc);
    }
    let payload = &buf[HEADER_LEN..length];
    if CRC32.checksum(payload) != u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) {
        return Err(ParseFrameError::BadPayloadCrc);
    }
    Ok(Frame {
        seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        cmd_id: u16::from_le_bytes([buf[8], buf[9]]),
        cmd_type: buf[10],
        payload,
    })
}

// --- discovery -------------------------------------------------------------

/// A discovered lidar.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiscoveredLidar {
    pub ip: Ipv4Addr,
    pub model: LidarModel,
    pub serial: String,
    pub cmd_port: u16,
}

/// Decode a discovery ACK payload (the body of a `0x0000` ACK frame) into a
/// [`DiscoveredLidar`]. Pure, no I/O — the wire-format source of truth for
/// discovery, separately testable like the [`crate::protocol`] parsers.
///
/// Payload layout (little-endian): `ret(1) dev_type(1) serial[16] ip[4]
/// cmd_port(2)`. The lidar's IP is taken from this payload, **not** from the
/// UDP source address. Returns `None` if the payload is shorter than 24 bytes or
/// names a model this driver does not support.
pub fn parse_discovery_ack(p: &[u8]) -> Option<DiscoveredLidar> {
    if p.len() < 24 {
        return None;
    }
    let model = LidarModel::from_device_type(p[1])?;
    let serial = String::from_utf8_lossy(&p[2..18])
        .trim_end_matches('\0')
        .to_string();
    let ip = Ipv4Addr::new(p[18], p[19], p[20], p[21]);
    let cmd_port = u16::from_le_bytes([p[22], p[23]]);
    Some(DiscoveredLidar {
        ip,
        model,
        serial,
        cmd_port,
    })
}

/// Decide whether a received frame is a usable discovery ACK and decode it. Rejects non-discovery / non-ACK frames, a non-zero
/// discovery return code, an unsupported device type, and unparseable payloads —
/// so a mixed network or an error reply can't latch the wrong device.
fn accept_discovery(frame: &Frame<'_>) -> Option<DiscoveredLidar> {
    if frame.cmd_id == CMD_DISCOVERY
        && frame.cmd_type == TYPE_ACK
        && frame.payload.first() == Some(&0) // ret == 0 (success)
        && let Some(lidar) = parse_discovery_ack(frame.payload)
    {
        Some(lidar)
    } else {
        None
    }
}

/// Compute the subnet-directed broadcast address for `ip` given a CIDR
/// `prefix_len` (e.g. `24` → `a.b.c.255`). Sending here — from a socket bound to
/// `ip` — makes the query egress that interface on a multi-homed host instead of
/// the default route. `prefix_len` is clamped to 32; `0` yields the limited
/// broadcast `255.255.255.255`.
fn subnet_broadcast(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let host_mask: u32 = if prefix_len >= 32 {
        0
    } else {
        u32::MAX >> prefix_len
    };
    Ipv4Addr::from(u32::from(ip) | host_mask)
}

/// Send the discovery query to each address in `dsts` and return the first
/// supported lidar that answers. Shared by [`discover_one`] and
/// [`discover_one_from`].
///
/// The socket is bound to `0.0.0.0` deliberately: the Mid-360 answers a discovery
/// query with a **broadcast**, and on macOS/BSD a socket bound to a specific
/// unicast address does not receive broadcast datagrams. Interface selection is
/// done by the *destination* instead — a subnet-directed broadcast (e.g.
/// `192.168.1.255`) is routed out that subnet's NIC even on a multi-homed host.
fn discover_impl(dsts: &[Ipv4Addr], timeout: Duration) -> io::Result<DiscoveredLidar> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))?;
    sock.set_broadcast(true)?;

    let query = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
    // Best-effort: succeed as long as at least one destination accepts the send
    // (e.g. the limited broadcast may be rejected on some hosts while the
    // subnet-directed one goes out).
    let send_round = || -> io::Result<()> {
        let mut sent = false;
        let mut last_err = None;
        for dst in dsts {
            match sock.send_to(&query, (*dst, DISCOVERY_PORT)) {
                Ok(_) => sent = true,
                Err(e) => last_err = Some(e),
            }
        }
        match (sent, last_err) {
            (true, _) => Ok(()),
            (false, Some(e)) => Err(e),
            (false, None) => Err(io::Error::other("no discovery destinations")),
        }
    };

    // The lidar answers a broadcast query; send a few times to cover loss.
    for _ in 0..3 {
        send_round()?;
    }

    let mut buf = [0u8; 256];
    let deadline = Instant::now() + timeout;
    loop {
        let Some(wait) = until(deadline, DISCOVERY_RESEND) else {
            let dsts_desc = dsts
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                format!(
                    "no Mid-360 answered discovery on UDP {DISCOVERY_PORT} (queried {dsts_desc}). \
                     Check: this host has a static IP on the lidar's subnet; the lidar is powered \
                     and on the same L2 segment; a firewall isn't dropping UDP {DISCOVERY_PORT}; \
                     and, on a multi-homed host, that the subnet-directed broadcast matches the \
                     lidar's subnet (pass the right host IP / prefix, or use --lidar-ip to skip \
                     discovery)."
                ),
            ));
        };
        sock.set_read_timeout(Some(wait))?;
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                // We also receive our own broadcast query here; `accept_discovery`
                // ignores it (it's a request, not an ACK).
                if let Ok(frame) = parse_frame(&buf[..n])
                    && let Some(lidar) = accept_discovery(&frame)
                {
                    return Ok(lidar);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                let _ = send_round();
            }
            Err(e) => return Err(e),
        }
    }
}

/// Broadcast a discovery query (the limited broadcast `255.255.255.255`) and
/// return the first supported lidar that answers. Assumes a single lidar.
///
/// On a **multi-homed host** (e.g. Wi-Fi + the lidar's ethernet) the limited
/// broadcast egresses the default-route interface, which may not be the lidar's —
/// prefer [`discover_one_from`] with this host's IP on the lidar subnet.
pub fn discover_one(timeout: Duration) -> io::Result<DiscoveredLidar> {
    discover_impl(&[Ipv4Addr::BROADCAST], timeout)
}

/// Discover a Mid-360 on the subnet of `host_ip`: send the **subnet-directed**
/// broadcast for `prefix_len` (e.g. `192.168.1.255` for `192.168.1.5/24`),
/// which the routing table sends out that subnet's interface even on a
/// multi-homed host, with the limited broadcast as a fallback. The query socket
/// stays bound to `0.0.0.0` so the device's broadcast reply is received. `host_ip`
/// is used only to derive the subnet — it is **not** bound. Assumes a single lidar.
pub fn discover_one_from(
    host_ip: Ipv4Addr,
    prefix_len: u8,
    timeout: Duration,
) -> io::Result<DiscoveredLidar> {
    let directed = subnet_broadcast(host_ip, prefix_len);
    // Subnet-directed broadcast first (routes out host_ip's NIC); add the limited
    // broadcast as a fallback unless prefix_len already collapsed to it.
    let mut dsts = vec![directed];
    if directed != Ipv4Addr::BROADCAST {
        dsts.push(Ipv4Addr::BROADCAST);
    }
    discover_impl(&dsts, timeout)
}

/// How long to wait for a reply before the discovery query is sent again.
const DISCOVERY_RESEND: Duration = Duration::from_millis(200);
/// How long to wait for a reply before a command is sent again.
const COMMAND_RESEND: Duration = Duration::from_millis(300);

/// The time left until `deadline`, at most `max`; `None` once it has passed.
fn until(deadline: Instant, max: Duration) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    // A socket timeout of zero means "forever", so stop just short of it.
    (left >= Duration::from_millis(1)).then_some(left.min(max))
}

// --- commands --------------------------------------------------------------

/// Encode an 8-byte host-IP-config value: ip[4] (network order) + host_port + lidar_port.
fn host_ip_value(host_ip: Ipv4Addr, host_port: u16, lidar_port: u16) -> [u8; 8] {
    let o = host_ip.octets();
    let mut v = [0u8; 8];
    v[0..4].copy_from_slice(&o);
    v[4..6].copy_from_slice(&host_port.to_le_bytes());
    v[6..8].copy_from_slice(&lidar_port.to_le_bytes());
    v
}

/// Build a set-parameters (`0x0100`) TLV payload from `(key, value)` entries.
fn build_param_payload(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // key_num
    p.extend_from_slice(&0u16.to_le_bytes()); // reserved
    for (key, value) in entries {
        p.extend_from_slice(&key.to_le_bytes());
        p.extend_from_slice(&(value.len() as u16).to_le_bytes());
        p.extend_from_slice(value);
    }
    p
}

/// When a setting the lidar accepted takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// It is in effect.
    Now,
    /// The lidar stored it and uses it after its next restart.
    AfterReboot,
}

/// Decode a set-parameters reply: a `u8` return code, then the `u16` key it is
/// about (0 on success). A payload shorter than 3 bytes is an error rather than
/// silently a success.
fn parse_set_reply(payload: &[u8]) -> io::Result<Applied> {
    let &[code, k0, k1, ..] = payload else {
        return Err(io::Error::other(format!(
            "truncated reply: {} payload byte(s), need >= 3",
            payload.len()
        )));
    };
    let key = u16::from_le_bytes([k0, k1]);
    match code {
        RET_SUCCESS if key == 0 => Ok(Applied::Now),
        RET_NEEDS_REBOOT => Ok(Applied::AfterReboot),
        _ => Err(rejected(code, key)),
    }
}

/// The error for a command the lidar refused.
fn rejected(code: u8, key: u16) -> io::Error {
    let why = match code {
        0x00 | 0x01 => "failed",
        0x02 => "not allowed in the current state",
        0x03 => "value out of range",
        0x20 => "not supported by this model or firmware",
        0x22 => "read-only",
        0x23 => "wrong length",
        0x24 => "wrong number of keys",
        _ => "unknown reason",
    };
    io::Error::other(format!(
        "the lidar rejected the command: {why} (code 0x{code:02X}, key 0x{key:04X})"
    ))
}

/// The sequence number of the next command. Each command has its own, so a late
/// reply to an earlier one is never taken for the reply to this one.
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

/// Send a command to the lidar, again every [`COMMAND_RESEND`] until its reply
/// arrives, and decode that with `decode`. Only a reply from the lidar's
/// address to this very command counts. Returns within `timeout`.
fn command<T>(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    cmd_id: u16,
    payload: &[u8],
    timeout: Duration,
    decode: impl FnOnce(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    let deadline = Instant::now() + timeout;
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let request = build_frame(seq, cmd_id, TYPE_REQ, payload);
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.send_to(&request, (lidar_ip, cmd_port))?;
    let mut resend_at = Instant::now() + COMMAND_RESEND;

    let mut buf = [0u8; 1500];
    while until(deadline, COMMAND_RESEND).is_some() {
        let Some(wait) = until(deadline.min(resend_at), COMMAND_RESEND) else {
            let _ = sock.send_to(&request, (lidar_ip, cmd_port));
            resend_at = Instant::now() + COMMAND_RESEND;
            continue;
        };
        sock.set_read_timeout(Some(wait))?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from.ip() == lidar_ip
                    && let Ok(f) = parse_frame(&buf[..n])
                    && (f.seq, f.cmd_id, f.cmd_type) == (seq, cmd_id, TYPE_ACK)
                {
                    return decode(f.payload);
                }
            }
            Err(e) if is_no_data(&e) || e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::TimedOut,
        format!("no reply to command 0x{cmd_id:04X} from {lidar_ip}"),
    ))
}

/// Set parameters (`0x0100`), given as `(key, value)`.
fn set_params(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    entries: &[(u16, &[u8])],
    timeout: Duration,
) -> io::Result<Applied> {
    let payload = build_param_payload(entries);
    command(
        lidar_ip,
        cmd_port,
        CMD_PARAM_CONFIG,
        &payload,
        timeout,
        parse_set_reply,
    )
}

/// This host's address and ports: where the lidar sends its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostEndpoints {
    /// This host's address on the lidar's subnet.
    pub ip: Ipv4Addr,
    pub point_port: u16,
    pub imu_port: u16,
    pub state_port: u16,
}

impl HostEndpoints {
    /// `ip` with the usual ports: points 56301, IMU 56401, state 56201.
    #[must_use]
    pub const fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            point_port: 56301,
            imu_port: 56401,
            state_port: 56201,
        }
    }
}

/// Tell the lidar to send its point cloud, IMU **and** state pushes to `host`
/// (from its own ports 56300 / 56400 / 56200). The state key (`0x0005`) is what
/// makes it push `0x0102` frames to the `Mid360Health` task.
pub fn set_host_destination(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    host: &HostEndpoints,
    timeout: Duration,
) -> io::Result<Applied> {
    let point = host_ip_value(host.ip, host.point_port, LIDAR_POINT_PORT);
    let imu = host_ip_value(host.ip, host.imu_port, LIDAR_IMU_PORT);
    let state = host_ip_value(host.ip, host.state_port, LIDAR_STATE_PORT);
    let entries: [(u16, &[u8]); 3] = [
        (KEY_POINT_HOST_IP, &point),
        (KEY_IMU_HOST_IP, &imu),
        (KEY_STATE_HOST_IP, &state),
    ];
    set_params(lidar_ip, cmd_port, &entries, timeout)
}

/// Set work mode to "normal" (start streaming), optionally enabling IMU data.
pub fn start_streaming(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    enable_imu: bool,
    timeout: Duration,
) -> io::Result<Applied> {
    let entries: [(u16, &[u8]); 2] = [
        (KEY_WORK_MODE, &[WORK_MODE_NORMAL]),
        (KEY_IMU_DATA_EN, &[0x01]),
    ];
    let n = if enable_imu { 2 } else { 1 };
    set_params(lidar_ip, cmd_port, &entries[..n], timeout)
}

/// Set work mode to "idle", the inverse of [`start_streaming`]: the lidar stops
/// sampling and sending points and IMU data, but still answers commands.
/// After a start, data takes a few seconds to come back (about 6 s measured).
pub fn stop_streaming(lidar_ip: Ipv4Addr, cmd_port: u16, timeout: Duration) -> io::Result<Applied> {
    let entries: [(u16, &[u8]); 1] = [(KEY_WORK_MODE, &[WORK_MODE_IDLE])];
    set_params(lidar_ip, cmd_port, &entries, timeout)
}

/// Set the motor speed (Mid-360S and Mid-360L). A lidar without the setting
/// rejects it, which is an error here.
///
// A Mid-360 rejects this and the three below (0x20, not supported). Not yet
// checked against a Mid-360S or Mid-360L, which should accept them.
pub fn set_motor_speed(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    speed: MotorSpeed,
    timeout: Duration,
) -> io::Result<Applied> {
    let entries: [(u16, &[u8]); 1] = [(KEY_MOTOR_SPEED, &[speed.to_wire()])];
    set_params(lidar_ip, cmd_port, &entries, timeout)
}

/// Set the point rate (Mid-360L). A lidar without the setting rejects it, which
/// is an error here.
pub fn set_point_rate(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    rate: PointRate,
    timeout: Duration,
) -> io::Result<Applied> {
    let entries: [(u16, &[u8]); 1] = [(KEY_POINT_RATE, &[rate.to_wire()])];
    set_params(lidar_ip, cmd_port, &entries, timeout)
}

/// Ask the lidar for its motor speed.
pub fn query_motor_speed(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    timeout: Duration,
) -> io::Result<MotorSpeed> {
    query_u8(
        lidar_ip,
        cmd_port,
        KEY_MOTOR_SPEED,
        timeout,
        MotorSpeed::from_wire,
    )
}

/// Ask the lidar for its point rate.
pub fn query_point_rate(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    timeout: Duration,
) -> io::Result<PointRate> {
    query_u8(
        lidar_ip,
        cmd_port,
        KEY_POINT_RATE,
        timeout,
        PointRate::from_wire,
    )
}

/// Read one single-byte parameter (`0x0101`).
fn query_u8<T>(
    lidar_ip: Ipv4Addr,
    cmd_port: u16,
    key: u16,
    timeout: Duration,
    from_wire: fn(u8) -> Option<T>,
) -> io::Result<T> {
    let request = query_payload(key);
    command(
        lidar_ip,
        cmd_port,
        CMD_PARAM_QUERY,
        &request,
        timeout,
        |reply| {
            let v = parse_query_reply(reply, key)?;
            from_wire(v)
                .ok_or_else(|| io::Error::other(format!("unknown value {v} for key 0x{key:04X}")))
        },
    )
}

/// A query for one key: `key_num: u16, reserved: u16, key: u16`.
fn query_payload(key: u16) -> [u8; 6] {
    let [k0, k1] = key.to_le_bytes();
    [1, 0, 0, 0, k0, k1]
}

/// The single-byte value of `key` in a query reply: `ret_code: u8, key_num: u16`,
/// then the entries.
fn parse_query_reply(payload: &[u8], key: u16) -> io::Result<u8> {
    let &[code, n0, n1, ..] = payload else {
        return Err(io::Error::other("truncated reply"));
    };
    if code != RET_SUCCESS {
        return Err(rejected(code, key));
    }
    let mut value = None;
    for_each_entry(payload, 3, u16::from_le_bytes([n0, n1]), |k, v| {
        if let (true, &[v]) = (k == key, v) {
            value = Some(v);
        }
    })
    .map_err(io::Error::other)?;
    value.ok_or_else(|| io::Error::other(format!("the reply has no key 0x{key:04X}")))
}

/// What [`configure`] does.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConfigureOptions {
    /// Where the lidar sends its data.
    pub host: HostEndpoints,
    /// The lidar's address; `None` (the default) finds it by broadcast.
    pub lidar_ip: Option<Ipv4Addr>,
    /// Prefix length of the lidar's subnet, for the broadcast (default 24).
    pub host_prefix_len: u8,
    /// The lidar's command port (default [`DEFAULT_CMD_PORT`]).
    pub cmd_port: u16,
    /// Also start the stream (default true).
    pub start: bool,
    /// Also turn on IMU data when starting (default true).
    pub enable_imu: bool,
}

impl ConfigureOptions {
    /// The defaults, sending the data to `host`.
    #[must_use]
    pub const fn new(host: HostEndpoints) -> Self {
        Self {
            host,
            lidar_ip: None,
            host_prefix_len: 24,
            cmd_port: DEFAULT_CMD_PORT,
            start: true,
            enable_imu: true,
        }
    }
}

/// Bring the lidar up in one call: find it (unless its address is given), make
/// it send its data to this host, and start the stream. Assumes a single lidar.
/// Each step waits up to `timeout`. Returns the lidar's address, and whether it
/// needs a restart before all of it takes effect.
pub fn configure(o: &ConfigureOptions, timeout: Duration) -> io::Result<(Ipv4Addr, Applied)> {
    let step =
        |what: &'static str| move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
    let lidar = match o.lidar_ip {
        Some(ip) => ip,
        None => discover_one_from(o.host.ip, o.host_prefix_len, timeout)?.ip,
    };
    let mut applied = set_host_destination(lidar, o.cmd_port, &o.host, timeout)
        .map_err(step("set the destination"))?;
    if o.start
        && start_streaming(lidar, o.cmd_port, o.enable_imu, timeout)
            .map_err(step("start the stream"))?
            == Applied::AfterReboot
    {
        applied = Applied::AfterReboot;
    }
    Ok((lidar, applied))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn host_ip_value_layout() {
        // 192.168.192.5, host 56301, lidar 56300  ->  c0a8c005 eddb ecdb
        let v = host_ip_value(Ipv4Addr::new(192, 168, 192, 5), 56301, 56300);
        assert_eq!(v, unhex("c0a8c005eddbecdb").as_slice());
    }

    #[test]
    fn parse_frame_reports_typed_errors_and_accepts_header_only() {
        // Empty / shorter than the 24-byte header.
        assert!(matches!(parse_frame(&[]), Err(ParseFrameError::TooShort)));
        // Wrong start-of-frame byte.
        let mut f = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
        f[0] = 0x00;
        assert!(matches!(parse_frame(&f), Err(ParseFrameError::BadSof)));
        // length field smaller than the header.
        let mut f = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
        f[2..4].copy_from_slice(&10u16.to_le_bytes());
        assert!(matches!(parse_frame(&f), Err(ParseFrameError::BadLength)));
        // length claims more bytes than the buffer actually holds.
        let mut f = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
        f[2..4].copy_from_slice(&64u16.to_le_bytes());
        assert!(matches!(parse_frame(&f), Err(ParseFrameError::BadLength)));
        // Boundary: length == HEADER_LEN (a header-only frame) is accepted and
        // yields an empty payload (the case the dropped `.max()` clamp masked).
        let f = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
        let parsed = parse_frame(&f).expect("header-only frame parses");
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn parse_frame_rejects_a_flipped_bit_anywhere() {
        let good = build_frame(7, CMD_PARAM_CONFIG, TYPE_ACK, &[0, 0, 0]);
        assert!(parse_frame(&good).is_ok());
        for bit in 0..good.len() * 8 {
            let mut bad = good.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(parse_frame(&bad).is_err(), "bit {bit}");
        }
    }

    #[test]
    fn accept_discovery_rejects_wrong_device_and_error_replies() {
        fn accepted(cmd_type: u8, ret: u8, dev_type: u8) -> bool {
            let mut p = [0u8; 24];
            p[0] = ret;
            p[1] = dev_type;
            p[2..6].copy_from_slice(b"3GGD");
            p[18..22].copy_from_slice(&[192, 168, 1, 100]);
            p[22..24].copy_from_slice(&DEFAULT_CMD_PORT.to_le_bytes());
            accept_discovery(&Frame {
                seq: 0,
                cmd_id: CMD_DISCOVERY,
                cmd_type,
                payload: &p,
            })
            .is_some()
        }
        assert!(accepted(TYPE_ACK, 0, 9));
        assert!(accepted(TYPE_ACK, 0, 35));
        assert!(accepted(TYPE_ACK, 0, 41));
        // An error reply, another Livox model (Mid-40 = 1), and a request.
        assert!(!accepted(TYPE_ACK, 1, 9));
        assert!(!accepted(TYPE_ACK, 0, 0x01));
        assert!(!accepted(TYPE_REQ, 0, 9));
    }

    /// The replies a real Mid-360 sent to `set_host_destination` (sequence 1)
    /// and `start_streaming` (sequence 2), captured on the wire.
    #[test]
    fn golden_replies_from_a_real_lidar() {
        for (seq, hex) in [
            (1, "aa001b00010000000001010100000000000075e312d941ff000000"),
            (2, "aa001b000200000000010101000000000000d66e12d941ff000000"),
        ] {
            let bytes = unhex(hex);
            let f = parse_frame(&bytes).expect("both checksums match");
            assert_eq!(
                (f.seq, f.cmd_id, f.cmd_type),
                (seq, CMD_PARAM_CONFIG, TYPE_ACK)
            );
            assert_eq!(parse_set_reply(f.payload).unwrap(), Applied::Now);
        }
    }

    #[test]
    fn set_reply_codes() {
        assert_eq!(parse_set_reply(&[0, 0, 0]).unwrap(), Applied::Now);
        // Accepted, for after a restart; the key does not matter.
        for key in [0x00, 0x29] {
            let r = parse_set_reply(&[RET_NEEDS_REBOOT, key, 0]).unwrap();
            assert_eq!(r, Applied::AfterReboot);
        }
        // Too short is an error, not a success or a panic.
        assert!(parse_set_reply(&[]).is_err());
        let e = parse_set_reply(&[0, 0]).unwrap_err().to_string();
        assert!(e.contains("truncated"), "{e}");
        // Code 0 with a key set is not a success.
        assert!(parse_set_reply(&[0, 0x06, 0]).is_err());
        // The error names the reason and the (little-endian) key.
        let e = parse_set_reply(&[0x20, 0x29, 0x01])
            .unwrap_err()
            .to_string();
        assert!(e.contains("not supported") && e.contains("0x0129"), "{e}");
    }

    const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

    /// Run `lidar` on a loopback socket while `f` sends to its port.
    fn with_lidar<T>(lidar: impl FnOnce(UdpSocket) + Send, f: impl FnOnce(u16) -> T) -> T {
        let sock = UdpSocket::bind((LOCALHOST, 0)).expect("bind");
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        std::thread::scope(|s| {
            s.spawn(|| lidar(sock));
            f(port)
        })
    }

    #[test]
    fn only_the_reply_to_this_command_counts() {
        with_lidar(
            |sock| {
                let mut buf = [0u8; 1500];
                let (n, from) = sock.recv_from(&mut buf).unwrap();
                let seq = parse_frame(&buf[..n]).unwrap().seq;
                let refused = [0x01, 0, 0];
                let mut corrupt = build_frame(seq, CMD_PARAM_CONFIG, TYPE_ACK, &refused);
                *corrupt.last_mut().unwrap() ^= 1;
                for wrong in [
                    corrupt,
                    // A late reply to an earlier command.
                    build_frame(seq.wrapping_sub(1), CMD_PARAM_CONFIG, TYPE_ACK, &refused),
                    build_frame(seq, CMD_DISCOVERY, TYPE_ACK, &refused),
                    build_frame(seq, CMD_PARAM_CONFIG, TYPE_REQ, &refused),
                ] {
                    sock.send_to(&wrong, from).unwrap();
                }
                let right = build_frame(seq, CMD_PARAM_CONFIG, TYPE_ACK, &[0, 0, 0]);
                sock.send_to(&right, from).unwrap();
            },
            |port| {
                let r = start_streaming(LOCALHOST, port, true, Duration::from_secs(5));
                assert_eq!(r.unwrap(), Applied::Now);
            },
        );
    }

    #[test]
    fn a_lost_command_is_sent_again_with_the_same_number_and_the_next_gets_a_new_one() {
        let seqs = std::sync::Mutex::new(Vec::new());
        with_lidar(
            |sock| {
                let mut buf = [0u8; 1500];
                for n in 0..3 {
                    let (len, from) = sock.recv_from(&mut buf).unwrap();
                    let seq = parse_frame(&buf[..len]).unwrap().seq;
                    seqs.lock().unwrap().push(seq);
                    if n > 0 {
                        let ack = build_frame(seq, CMD_PARAM_CONFIG, TYPE_ACK, &[0, 0, 0]);
                        sock.send_to(&ack, from).unwrap();
                    }
                }
            },
            |port| {
                for _ in 0..2 {
                    stop_streaming(LOCALHOST, port, Duration::from_secs(5)).unwrap();
                }
            },
        );
        let seqs = seqs.into_inner().unwrap();
        assert_eq!(seqs[0], seqs[1], "sent again");
        assert_ne!(seqs[1], seqs[2], "a new command");
    }

    #[test]
    fn a_silent_lidar_costs_the_timeout_and_no_more() {
        let silent = UdpSocket::bind((LOCALHOST, 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        let t = Instant::now();
        let e = stop_streaming(LOCALHOST, port, Duration::from_millis(400)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        let took = t.elapsed();
        assert!(took >= Duration::from_millis(395), "{took:?}");
        assert!(took < Duration::from_millis(500), "{took:?}");
    }

    #[test]
    fn motor_speed_and_point_rate_payloads() {
        for (key, value, hex) in [
            (
                KEY_MOTOR_SPEED,
                MotorSpeed::High.to_wire(),
                "010000002100010002",
            ),
            (
                KEY_POINT_RATE,
                PointRate::P50k.to_wire(),
                "010000002900010001",
            ),
        ] {
            assert_eq!(build_param_payload(&[(key, &[value])]), unhex(hex));
        }
        assert_eq!(query_payload(KEY_POINT_RATE), *unhex("010000002900"));
    }

    #[test]
    fn query_replies() {
        let parse = |hex: &str| parse_query_reply(&unhex(hex), KEY_POINT_RATE);
        assert_eq!(parse("0001002900010002").unwrap(), 2);
        // Another key first.
        assert_eq!(parse("00020021000100012900010000").unwrap(), 0);
        let e = parse("20010029000000").unwrap_err().to_string();
        assert!(e.contains("not supported"), "{e}");
        // Truncated, cut off within an entry, without the key, wrong width.
        for bad in [
            "",
            "0001",
            "00010029000100",
            "0001002100010001",
            "000100290002000000",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_setting_is_sent_and_read_back() {
        with_lidar(
            |sock| {
                let mut buf = [0u8; 1500];
                let mut rate = 0;
                for _ in 0..2 {
                    let (n, from) = sock.recv_from(&mut buf).unwrap();
                    let f = parse_frame(&buf[..n]).unwrap();
                    let reply = if f.cmd_id == CMD_PARAM_CONFIG {
                        rate = f.payload[8];
                        vec![0, 0, 0]
                    } else {
                        vec![0, 1, 0, 0x29, 0, 1, 0, rate]
                    };
                    let ack = build_frame(f.seq, f.cmd_id, TYPE_ACK, &reply);
                    sock.send_to(&ack, from).unwrap();
                }
            },
            |port| {
                let t = Duration::from_secs(5);
                let set = set_point_rate(LOCALHOST, port, PointRate::P100k, t);
                assert_eq!(set.unwrap(), Applied::Now);
                let got = query_point_rate(LOCALHOST, port, t);
                assert_eq!(got.unwrap(), PointRate::P100k);
            },
        );
    }

    #[test]
    fn configure_goes_on_when_a_setting_needs_a_reboot() {
        let host = HostEndpoints::new(LOCALHOST);
        with_lidar(
            |sock| {
                let mut buf = [0u8; 1500];
                for reply in [[RET_NEEDS_REBOOT, 0x06, 0], [0, 0, 0]] {
                    let (n, from) = sock.recv_from(&mut buf).unwrap();
                    let seq = parse_frame(&buf[..n]).unwrap().seq;
                    let ack = build_frame(seq, CMD_PARAM_CONFIG, TYPE_ACK, &reply);
                    sock.send_to(&ack, from).unwrap();
                }
            },
            |port| {
                let mut o = ConfigureOptions::new(host);
                o.lidar_ip = Some(LOCALHOST);
                o.cmd_port = port;
                let r = configure(&o, Duration::from_secs(5)).unwrap();
                assert_eq!(r, (LOCALHOST, Applied::AfterReboot));
            },
        );
    }

    #[test]
    fn discovery_query_is_header_only_with_zero_crc32() {
        let f = build_frame(0, CMD_DISCOVERY, TYPE_REQ, &[]);
        assert_eq!(f.len(), HEADER_LEN);
        assert_eq!(f[0], SOF);
        assert_eq!(u16::from_le_bytes([f[8], f[9]]), CMD_DISCOVERY);
        assert_eq!(u32::from_le_bytes([f[20], f[21], f[22], f[23]]), 0); // empty payload
    }

    #[test]
    fn parse_discovery_ack_extracts_ip_sn_port() {
        let mut p = vec![0u8; 24];
        p[0] = 0; // ret
        p[1] = 0x09; // dev_type = MID-360
        p[2..6].copy_from_slice(b"3GGD"); // serial (rest zero-padded)
        p[18..22].copy_from_slice(&[192, 168, 1, 100]);
        p[22..24].copy_from_slice(&56100u16.to_le_bytes());
        let d = parse_discovery_ack(&p).unwrap();
        assert_eq!(d.ip, Ipv4Addr::new(192, 168, 1, 100));
        assert_eq!(d.model, LidarModel::Mid360);
        assert_eq!(d.cmd_port, 56100);
        assert_eq!(d.serial, "3GGD");
    }

    #[test]
    fn subnet_broadcast_directed_addresses() {
        let ip = Ipv4Addr::new(192, 168, 192, 5);
        // Octet-aligned prefixes.
        assert_eq!(subnet_broadcast(ip, 24), Ipv4Addr::new(192, 168, 192, 255));
        assert_eq!(subnet_broadcast(ip, 16), Ipv4Addr::new(192, 168, 255, 255));
        assert_eq!(subnet_broadcast(ip, 8), Ipv4Addr::new(192, 255, 255, 255));
        // Non-octet-aligned (/20 → 12 host bits): 10.0.5.7 → 10.0.15.255.
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 0, 5, 7), 20),
            Ipv4Addr::new(10, 0, 15, 255)
        );
        // Edges: /32 is the host itself; /0 is the limited broadcast.
        assert_eq!(subnet_broadcast(ip, 32), ip);
        assert_eq!(subnet_broadcast(ip, 0), Ipv4Addr::BROADCAST);
        // > 32 clamps to /32 (no shift-overflow panic).
        assert_eq!(subnet_broadcast(ip, 33), ip);
    }

    #[test]
    fn crc_variants_match_standard_check_vectors() {
        // Pin the CRC choice unambiguously: the standard check value of
        // "123456789" is 0x29B1 for CRC-16/CCITT-FALSE and 0xCBF43926 for
        // CRC-32/ISO-HDLC (zlib). These are the variants Livox uses.
        assert_eq!(CRC16.checksum(b"123456789"), 0x29B1);
        assert_eq!(CRC32.checksum(b"123456789"), 0xCBF4_3926);
    }

    /// Golden vector: the set-destination request (point + IMU, seq=1) that a live
    /// Mid-360 accepted, captured on the wire. It
    /// proves the TLV (incl. the reserved u16), the host-IP value encoding and
    /// both CRCs.
    #[test]
    fn golden_set_host_destination_frame() {
        let host = Ipv4Addr::new(192, 168, 192, 5);
        let point = host_ip_value(host, 56301, 56300);
        let imu = host_ip_value(host, 56401, 56400);
        let payload = build_param_payload(&[(KEY_POINT_HOST_IP, &point), (KEY_IMU_HOST_IP, &imu)]);
        let frame = build_frame(1, CMD_PARAM_CONFIG, TYPE_REQ, &payload);
        let golden = unhex(concat!(
            "aa003400010000000001000000000000", // sof, version, length, seq, cmd, type, sender
            "0000c923d29927ea",                 // reserved, CRC-16, CRC-32
            "02000000",                         // key_num=2, reserved=0
            "06000800c0a8c005eddbecdb",         // point: host 56301, lidar 56300
            "07000800c0a8c00551dc50dc",         // imu:   host 56401, lidar 56400
        ));
        assert_eq!(frame, golden);
    }

    /// The live path also sends the state destination (`0x0005`).
    #[test]
    fn state_destination_entry_layout() {
        let state = host_ip_value(Ipv4Addr::new(192, 168, 192, 5), 56201, 56200);
        assert_eq!(
            build_param_payload(&[(KEY_STATE_HOST_IP, &state)]),
            unhex("0100000005000800c0a8c00589db88db")
        );
    }

    #[test]
    fn param_payload_has_keynum_and_reserved() {
        let v = [0u8; 8];
        let p = build_param_payload(&[(KEY_POINT_HOST_IP, &v)]);
        assert_eq!(u16::from_le_bytes([p[0], p[1]]), 1); // key_num
        assert_eq!(u16::from_le_bytes([p[2], p[3]]), 0); // reserved
        assert_eq!(u16::from_le_bytes([p[4], p[5]]), KEY_POINT_HOST_IP);
        assert_eq!(u16::from_le_bytes([p[6], p[7]]), 8); // length
    }

    #[test]
    fn golden_stop_streaming_payload_is_work_mode_idle() {
        // The graceful shutdown command must set work mode to idle (0x02) — the
        // value that stops sampling while keeping the device responsive — NOT Sleep
        // (0x03) or back to Normal (0x01). Pin the exact TLV bytes so a regression
        // to a different work mode is caught off-hardware.
        let payload = build_param_payload(&[(KEY_WORK_MODE, &[WORK_MODE_IDLE][..])]);
        let golden_payload = unhex(concat!(
            "01000000", // key_num=1, reserved=0
            "1a000100", // key=0x001A (work mode), len=1
            "02",       // value = WORK_MODE_IDLE
        ));
        assert_eq!(payload, golden_payload);

        // The framed command `stop_streaming` sends round-trips through the parser
        // (CRC-16 + CRC-32 valid) as a set-params (0x0100) request.
        let frame = build_frame(3, CMD_PARAM_CONFIG, TYPE_REQ, &payload);
        assert_eq!(frame[0], SOF);
        assert_eq!(
            u16::from_le_bytes([frame[2], frame[3]]) as usize,
            frame.len()
        );
        let parsed = parse_frame(&frame).expect("stop_streaming frame is well-formed");
        assert_eq!(parsed.cmd_id, CMD_PARAM_CONFIG);
        assert_eq!(parsed.cmd_type, TYPE_REQ);
        assert_eq!(parsed.payload, payload);
    }
}
