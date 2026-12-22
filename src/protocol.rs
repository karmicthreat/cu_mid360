//! Pure parser for the Livox Mid-360 data-plane UDP protocol.
//!
//! No Copper, no I/O, no `unsafe` — just bytes in, typed values out — so it can
//! be unit-tested anywhere. The Copper source tasks (`Mid360Lidar`,
//! `Mid360Imu`) wrap a `UdpSocket` around these functions.
//!
//! Wire format (Livox Mid-360), all fields **little-endian**, header is
//! byte-packed (no padding):
//!
//! ```text
//! Ethernet packet = 36-byte header + data[]
//!   [0]     version       u8
//!   [1..3)  length        u16   total bytes from `version` to end of data
//!   [3..5)  time_interval u16   0.1 µs units (span of points in this packet)
//!   [5..7)  dot_num       u16   number of samples in data[]
//!   [7..9)  udp_cnt       u16
//!   [9]     frame_cnt     u8
//!   [10]    data_type     u8    0=IMU 1=CartesianHigh 2=CartesianLow 3=Spherical
//!   [11]    time_type     u8    0=NoSync 1=PTP 2=GPS
//!   [12..24) reserved     [u8;12]
//!   [24..28) crc32        u32
//!   [28..36) timestamp    u64   nanoseconds
//! ```
//!
//! CartesianHigh point (14 B): x,y,z `i32` mm, reflectivity `u8`, tag `u8`.
//! IMU sample (24 B): gyro x,y,z `f32` rad/s, then acc x,y,z `f32` g.

use core::fmt;

#[cfg(feature = "copper")]
use cu29::prelude::*;

use zerocopy::byteorder::little_endian::{F32, I32, U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Size of the Ethernet packet header in bytes.
pub const HEADER_LEN: usize = 36;
/// Size of one CartesianHigh point in bytes.
pub const CART_HIGH_LEN: usize = 14;
/// Size of one IMU sample in bytes.
pub const IMU_LEN: usize = 24;
/// Standard gravity (m/s²) — the Mid-360 reports acceleration in units of g.
///
/// **IMU frame and units, in one place.** The driver converts the accelerometer
/// from g to m/s² with this constant ([`ImuSample::acc_mps2`], used by every
/// IMU output) and leaves the gyro in rad/s as sent. It does not rotate or
/// translate IMU data: the IMU axes are parallel to the point-cloud axes, and
/// the IMU sits at [`LidarModel::imu_position_m`] in the point-cloud frame.
/// Applying that offset is the localiser's job.
pub const GRAVITY_MPS2: f32 = 9.806_65;

/// The lidar models this driver supports. They share one protocol and differ in
/// range, point rate and where the IMU sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LidarModel {
    Mid360,
    Mid360S,
    Mid360L,
}

impl LidarModel {
    /// The model a discovery reply's device type names, if supported.
    #[must_use]
    pub const fn from_device_type(dev_type: u8) -> Option<Self> {
        match dev_type {
            9 => Some(Self::Mid360),
            35 => Some(Self::Mid360S),
            41 => Some(Self::Mid360L),
            _ => None,
        }
    }

    /// Position of the IMU in the point-cloud frame, metres (x, y, z). The IMU's
    /// axes are parallel to the point cloud's (no rotation).
    ///
    /// Source: the Livox user manuals of the
    /// [Mid-360](https://terra-1-g.djicdn.com/851d20f7b9f64838a34cd02351370894/Livox/Livox_Mid-360_User_Manual_EN.pdf)
    /// (p. 17),
    /// [Mid-360S](https://terra-1-g.djicdn.com/65c028cd298f4669a7f0e40e50ba1131/Mid-360S/UM/20260601/Livox_Mid-360s_User_Manual_en.pdf)
    /// (p. 22) and
    /// [Mid-360L](https://terra-1-g.djicdn.com/65c028cd298f4669a7f0e40e50ba1131/Mid-360L/UM/20261013/Livox_Mid-360l_User_Manual_en.pdf)
    /// (p. 21).
    #[must_use]
    pub const fn imu_position_m(self) -> [f32; 3] {
        match self {
            Self::Mid360 | Self::Mid360S => [0.011, 0.023_29, -0.044_12],
            Self::Mid360L => [0.023_68, -0.022_05, -0.043_86],
        }
    }
}

impl std::fmt::Display for LidarModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mid360 => "Mid-360",
            Self::Mid360S => "Mid-360S",
            Self::Mid360L => "Mid-360L",
        })
    }
}

/// Key of the motor speed: a `u8`, in a command, a query and the state push.
pub(crate) const KEY_MOTOR_SPEED: u16 = 0x0021;
/// Key of the point rate: a `u8`, as [`KEY_MOTOR_SPEED`].
pub(crate) const KEY_POINT_RATE: u16 = 0x0029;

/// How fast the lidar's motor turns (Mid-360S and Mid-360L; the Mid-360 has no
/// such setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        bincode::Encode,
        bincode::Decode,
        Reflect
    ),
    serde(rename_all = "snake_case")
)]
pub enum MotorSpeed {
    Normal,
    /// Livox's documents disagree on whether the Mid-360L has it.
    Low,
    /// Mid-360L only.
    High,
}

impl MotorSpeed {
    pub(crate) const fn to_wire(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Low => 1,
            Self::High => 2,
        }
    }

    pub(crate) const fn from_wire(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Normal),
            1 => Some(Self::Low),
            2 => Some(Self::High),
            _ => None,
        }
    }
}

/// How many points per second the lidar measures (Mid-360L only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        bincode::Encode,
        bincode::Decode,
        Reflect
    )
)]
pub enum PointRate {
    /// 50,000 points/s.
    P50k,
    /// 80,000 points/s.
    P80k,
    /// 100,000 points/s.
    P100k,
}

impl PointRate {
    /// The rate of exactly `n` points per second, if the lidar has it.
    #[must_use]
    pub const fn from_points_per_second(n: u32) -> Option<Self> {
        match n {
            50_000 => Some(Self::P50k),
            80_000 => Some(Self::P80k),
            100_000 => Some(Self::P100k),
            _ => None,
        }
    }

    #[must_use]
    pub const fn points_per_second(self) -> u32 {
        match self {
            Self::P50k => 50_000,
            Self::P80k => 80_000,
            Self::P100k => 100_000,
        }
    }

    pub(crate) const fn to_wire(self) -> u8 {
        match self {
            Self::P80k => 0,
            Self::P50k => 1,
            Self::P100k => 2,
        }
    }

    pub(crate) const fn from_wire(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::P80k),
            1 => Some(Self::P50k),
            2 => Some(Self::P100k),
            _ => None,
        }
    }
}

/// `data_type` field — what the `data[]` segment contains.
// `serde::Serialize` is required because cu29's log macros structurally
// capture their interpolated arguments (e.g. `warning!("… {:?}", data_type)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "copper", derive(serde::Serialize))]
#[non_exhaustive]
pub enum DataType {
    Imu,
    CartesianHigh,
    CartesianLow,
    Spherical,
    Unknown(u8),
}

impl DataType {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => DataType::Imu,
            1 => DataType::CartesianHigh,
            2 => DataType::CartesianLow,
            3 => DataType::Spherical,
            other => DataType::Unknown(other),
        }
    }

    /// The wire value (inverse of [`from_u8`](Self::from_u8)).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            DataType::Imu => 0,
            DataType::CartesianHigh => 1,
            DataType::CartesianLow => 2,
            DataType::Spherical => 3,
            DataType::Unknown(v) => v,
        }
    }
}

/// `time_type` field — the epoch / discipline source of the packet timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeType {
    /// No sync — `timestamp_ns` is device uptime since power-on.
    NoSync,
    /// IEEE 1588v2 PTP.
    Ptp,
    /// GPS.
    Gps,
    Unknown(u8),
}

impl TimeType {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => TimeType::NoSync,
            1 => TimeType::Ptp,
            2 => TimeType::Gps,
            other => TimeType::Unknown(other),
        }
    }

    /// The wire value (inverse of [`from_u8`](Self::from_u8)).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            TimeType::NoSync => 0,
            TimeType::Ptp => 1,
            TimeType::Gps => 2,
            TimeType::Unknown(v) => v,
        }
    }

    /// True when the timestamp is disciplined to an external clock (PTP or GPS),
    /// i.e. when `timestamp_ns` is meaningful beyond device uptime.
    #[must_use]
    pub const fn is_synced(&self) -> bool {
        matches!(self, TimeType::Ptp | TimeType::Gps)
    }
}

/// Parsed packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    pub version: u8,
    pub length: u16,
    /// Intra-packet time span, in units of 0.1 µs.
    pub time_interval: u16,
    pub dot_num: u16,
    pub udp_cnt: u16,
    pub frame_cnt: u8,
    pub data_type: DataType,
    pub time_type: TimeType,
    pub crc32: u32,
    /// Device timestamp, nanoseconds (epoch depends on `time_type`). For point
    /// packets this is the timestamp of the **first** point in the packet.
    pub timestamp_ns: u64,
}

/// The all-zero header: version 0, an IMU packet, unsynced, every count and
/// stamp 0. Set the fields, then [`Header::to_bytes`], to build a datagram.
impl Default for Header {
    fn default() -> Self {
        Self {
            version: 0,
            length: 0,
            time_interval: 0,
            dot_num: 0,
            udp_cnt: 0,
            frame_cnt: 0,
            data_type: DataType::Imu,
            time_type: TimeType::NoSync,
            crc32: 0,
            timestamp_ns: 0,
        }
    }
}

impl Header {
    /// The header in its 36-byte wire layout (the inverse of [`parse_header`];
    /// the reserved bytes are zero). `length` and `crc32` are written as set,
    /// not computed.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let raw = RawHeader {
            version: self.version,
            length: self.length.into(),
            time_interval: self.time_interval.into(),
            dot_num: self.dot_num.into(),
            udp_cnt: self.udp_cnt.into(),
            frame_cnt: self.frame_cnt,
            data_type: self.data_type.to_u8(),
            time_type: self.time_type.to_u8(),
            reserved: [0; 12],
            crc32: self.crc32.into(),
            timestamp_ns: self.timestamp_ns.into(),
        };
        let mut out = [0u8; HEADER_LEN];
        out.copy_from_slice(raw.as_bytes());
        out
    }

    /// Intra-packet time span in **nanoseconds** (`time_interval` is on the wire
    /// in units of 0.1 µs, so ×100). E.g. `time_interval = 4750` → `475_000` ns.
    #[must_use]
    pub fn time_interval_ns(&self) -> u64 {
        self.time_interval as u64 * 100
    }

    /// Nanoseconds between consecutive points: the packet span divided by the
    /// number of **gaps** between `dot_num` points, i.e. `dot_num - 1`. Clamped
    /// to a divisor of at least 1 so `dot_num <= 1` can't divide by zero (it
    /// yields the whole span, harmless for a 0/1-point packet). E.g. 475 µs over
    /// 96 points → 95 gaps → `5_000` ns/point.
    #[must_use]
    pub fn point_step_ns(&self) -> u64 {
        let gaps = (self.dot_num as u64).saturating_sub(1).max(1);
        self.time_interval_ns() / gaps
    }

    /// Device timestamp of the **end** of the packet's point span
    /// (`timestamp_ns + time_interval_ns`), saturating so it can never wrap below
    /// the start — `end >= start` holds for every `dot_num`, including `<= 1`.
    #[must_use]
    pub fn end_timestamp_ns(&self) -> u64 {
        self.timestamp_ns.saturating_add(self.time_interval_ns())
    }
}

/// Parse errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Buffer shorter than required.
    TooShort { got: usize, need: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::TooShort { got, need } => {
                write!(f, "buffer too short: got {got} bytes, need {need}")
            }
        }
    }
}

impl core::error::Error for ParseError {}

// --- zero-copy wire views --------------------------------------------------
//
// The fixed-layout wire structs as `zerocopy::FromBytes` views. Every field is
// align-1 (`u8` or a little-endian byteorder wrapper), so each struct is
// `#[repr(C)]` with alignment 1 and no padding — `Unaligned`, readable from any
// byte offset, with no packed-field hazards. The derives are entirely safe, so
// `#![forbid(unsafe_code)]` still holds; the `const` asserts pin the sizes.

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RawHeader {
    version: u8,
    length: U16,
    time_interval: U16,
    dot_num: U16,
    udp_cnt: U16,
    frame_cnt: u8,
    data_type: u8,
    time_type: u8,
    reserved: [u8; 12],
    crc32: U32,
    timestamp_ns: U64,
}
const _: () = assert!(core::mem::size_of::<RawHeader>() == HEADER_LEN);

#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RawCartHigh {
    x: I32,
    y: I32,
    z: I32,
    reflectivity: u8,
    tag: u8,
}
const _: () = assert!(core::mem::size_of::<RawCartHigh>() == CART_HIGH_LEN);

#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RawImu {
    gyro: [F32; 3],
    acc: [F32; 3],
}
const _: () = assert!(core::mem::size_of::<RawImu>() == IMU_LEN);

// Pin the field offsets too (sizes alone don't catch a reordered field).
const _: () = assert!(core::mem::offset_of!(RawHeader, data_type) == 10);
const _: () = assert!(core::mem::offset_of!(RawHeader, time_type) == 11);
const _: () = assert!(core::mem::offset_of!(RawHeader, crc32) == 24);
const _: () = assert!(core::mem::offset_of!(RawHeader, timestamp_ns) == 28);
const _: () = assert!(core::mem::offset_of!(RawCartHigh, tag) == 13);

/// Parse the 36-byte header from the start of a datagram.
pub fn parse_header(buf: &[u8]) -> Result<Header, ParseError> {
    let (raw, _) = RawHeader::ref_from_prefix(buf).map_err(|_| ParseError::TooShort {
        got: buf.len(),
        need: HEADER_LEN,
    })?;
    Ok(Header {
        version: raw.version,
        length: raw.length.get(),
        time_interval: raw.time_interval.get(),
        dot_num: raw.dot_num.get(),
        udp_cnt: raw.udp_cnt.get(),
        frame_cnt: raw.frame_cnt,
        data_type: DataType::from_u8(raw.data_type),
        time_type: TimeType::from_u8(raw.time_type),
        crc32: raw.crc32.get(),
        timestamp_ns: raw.timestamp_ns.get(),
    })
}

/// Returns the `data[]` segment (everything after the header), or an error if
/// the datagram is too short to even contain a header.
pub fn data_segment(buf: &[u8]) -> Result<&[u8], ParseError> {
    if buf.len() < HEADER_LEN {
        return Err(ParseError::TooShort {
            got: buf.len(),
            need: HEADER_LEN,
        });
    }
    Ok(&buf[HEADER_LEN..])
}

/// The drop-reason status string for a point-stream packet of this data type,
/// or `None` if the stream consumes it (CartesianHigh only).
#[must_use]
pub fn point_drop_reason(data_type: DataType) -> Option<&'static str> {
    (data_type != DataType::CartesianHigh).then_some("wrong data_type")
}

/// The drop-reason status string for an IMU-stream packet of this data type,
/// or `None` if the stream consumes it (IMU only).
#[must_use]
pub fn imu_drop_reason(data_type: DataType) -> Option<&'static str> {
    (data_type != DataType::Imu).then_some("wrong data_type")
}

/// Why [`classify_data`] refused a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Shorter than a data header.
    Short,
    /// A data header of a type the stream does not consume. The header is kept
    /// so a caller can still account the packet's `udp_cnt`.
    WrongType {
        /// The parsed header.
        header: Header,
        /// The drop-reason status string.
        reason: &'static str,
    },
}

impl Reject {
    /// The drop-reason status string (`"short packet"` / `"wrong data_type"`).
    #[must_use]
    pub const fn status(&self) -> &'static str {
        match self {
            Self::Short => "short packet",
            Self::WrongType { reason, .. } => reason,
        }
    }
}

/// The one definition of a datagram a data stream accepts: a parseable data
/// header whose data type `drop_reason` ([`point_drop_reason`] /
/// [`imu_drop_reason`]) lets through. Used by the capture thread, the batch
/// tasks and the single-packet tasks alike.
pub fn classify_data(
    data: &[u8],
    drop_reason: fn(DataType) -> Option<&'static str>,
) -> Result<Header, Reject> {
    let header = parse_header(data).map_err(|_| Reject::Short)?;
    match drop_reason(header.data_type) {
        None => Ok(header),
        Some(reason) => Err(Reject::WrongType { header, reason }),
    }
}

/// A CartesianHigh point (millimetre precision): the wire's raw millimetres,
/// reflectivity (0–255) and tag. Also the compact point of
/// `Mid360PointBatch` (as `Mid360Point`): 14 bytes
/// of payload, 16 in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        bincode::Encode,
        bincode::Decode,
        Reflect
    )
)]
pub struct CartesianHighPoint {
    pub x_mm: i32,
    pub y_mm: i32,
    pub z_mm: i32,
    pub reflectivity: u8,
    pub tag: u8,
}

impl CartesianHighPoint {
    #[inline]
    pub fn x_m(&self) -> f32 {
        self.x_mm as f32 * 1e-3
    }
    #[inline]
    pub fn y_m(&self) -> f32 {
        self.y_mm as f32 * 1e-3
    }
    #[inline]
    pub fn z_m(&self) -> f32 {
        self.z_mm as f32 * 1e-3
    }
    /// Reflectivity as a percent (0–100), from the raw 0–255 index.
    #[inline]
    pub fn reflectivity_percent(&self) -> f32 {
        self.reflectivity as f32 / 255.0 * 100.0
    }
}

/// Iterate the CartesianHigh points in a `data[]` segment, yielding at most
/// `dot_num` whole points (silently ignores any trailing partial point). The
/// points are read as one zero-copy slice, so the iterator knows its length.
pub fn cartesian_high_points(
    data: &[u8],
    dot_num: usize,
) -> impl ExactSizeIterator<Item = CartesianHighPoint> + '_ {
    let n = dot_num.min(data.len() / CART_HIGH_LEN);
    // `n` whole points always fit, so this never fails; the fallback keeps it
    // total without an unreachable panic.
    let raw = <[RawCartHigh]>::ref_from_prefix_with_elems(data, n).map_or(&[][..], |(r, _)| r);
    raw.iter().map(|raw| CartesianHighPoint {
        x_mm: raw.x.get(),
        y_mm: raw.y.get(),
        z_mm: raw.z.get(),
        reflectivity: raw.reflectivity,
        tag: raw.tag,
    })
}

/// A single IMU sample. Gyro in rad/s; acceleration in units of g.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ImuSample {
    pub gyro_rad_s: [f32; 3],
    pub acc_g: [f32; 3],
}

impl ImuSample {
    /// Acceleration converted to m/s² — the driver's one g → m/s² conversion
    /// (see [`GRAVITY_MPS2`]).
    #[inline]
    pub fn acc_mps2(&self) -> [f32; 3] {
        [
            self.acc_g[0] * GRAVITY_MPS2,
            self.acc_g[1] * GRAVITY_MPS2,
            self.acc_g[2] * GRAVITY_MPS2,
        ]
    }
}

/// Parse the first IMU sample from a `data[]` segment.
pub fn parse_imu(data: &[u8]) -> Result<ImuSample, ParseError> {
    let (raw, _) = RawImu::ref_from_prefix(data).map_err(|_| ParseError::TooShort {
        got: data.len(),
        need: IMU_LEN,
    })?;
    Ok(ImuSample {
        gyro_rad_s: [raw.gyro[0].get(), raw.gyro[1].get(), raw.gyro[2].get()],
        acc_g: [raw.acc[0].get(), raw.acc[1].get(), raw.acc[2].get()],
    })
}

/// A per-stream sequence event derived from consecutive `udp_cnt` values.
/// Logged per packet in the batch messages (as `Mid360Seq`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        bincode::Encode,
        bincode::Decode,
        Reflect
    )
)]
#[non_exhaustive]
pub enum SeqEvent {
    /// First packet on the stream — no previous counter to compare against.
    #[default]
    First,
    /// In order: exactly the next counter, no loss.
    Ok,
    /// Duplicate: the same counter as the previous packet.
    Dup,
    /// `n` packet(s) were skipped (loss), with `udp_cnt` u16 wraparound
    /// accounted for.
    Gap(u16),
    /// An out-of-order / old packet (the counter went backwards by more than
    /// half the range). Reported separately so a single reorder isn't counted
    /// as a ~65k-packet loss.
    Reordered,
}

/// Classify a `udp_cnt` transition. `udp_cnt` is a per-stream `u16` that wraps
/// 65535 → 0; the gap is computed with wrapping arithmetic so the wrap is
/// seamless (65535 → 0 is [`SeqEvent::Ok`], not a gap). A backwards step of more
/// than half the range is [`SeqEvent::Reordered`], not a huge forward gap.
#[must_use]
pub const fn classify_seq(last: Option<u16>, now: u16) -> SeqEvent {
    match last {
        None => SeqEvent::First,
        Some(prev) => {
            let delta = now.wrapping_sub(prev);
            if delta == 0 {
                SeqEvent::Dup
            } else if delta == 1 {
                SeqEvent::Ok
            } else if delta > u16::MAX / 2 {
                SeqEvent::Reordered
            } else {
                SeqEvent::Gap(delta - 1)
            }
        }
    }
}

// --- 0x0102 state/health push (state plane) --------------------------------
//
// The lidar periodically pushes a `0x0102` "push lidar info" frame from source
// port 56200. It reuses the *set-parameters* TLV framing, but **flat**: a
// `key_num: u16` + `reserved: u16` head, then `key_num` consecutive
// `{key: u16, len: u16, value[len]}` entries — a single level, no nesting.
// Verified on real state frames: each payload is 401
// bytes, `key_num = 30`, and the walk consumes exactly 401/401 bytes.
//
// The keys split into echoed config parameters (`0x00xx`, e.g. `0x0000`
// point data type, `0x0005`/`0x0006`/`0x0007` host-IP cfg) and read-only
// device telemetry (`0x80xx`). We surface the telemetry the health task cares
// about; everything else is skipped by length. Wire-format authority is the
// bytes on the wire (a flat walk).

/// Size of the flat state-TLV head (`key_num: u16` + `reserved: u16`); the
/// `{key,len,value}` walk starts at this offset.
pub const STATE_TLV_HEADER_LEN: usize = 4;

// State-info TLV keys we decode. The work state is `0x8006`, **not** `0x0000`
// (`0x0000` is the point data type, which is also `1` in real frames — don't confuse
// them). Telemetry keys are all `0x80xx`.
const KEY_WORK_STATE: u16 = 0x8006; // u8
const KEY_CORE_TEMP: u16 = 0x8007; // i32, 0.01 °C
const KEY_LOCAL_TIME: u16 = 0x8009; // u64 ns
const KEY_LAST_SYNC_TIME: u16 = 0x800A; // u64 ns
const KEY_TIME_OFFSET: u16 = 0x800B; // i64 ns
const KEY_TIME_SYNC_TYPE: u16 = 0x800C; // u8
const KEY_LIDAR_DIAG_STATUS: u16 = 0x800E; // u16
const KEY_HMS_CODE: u16 = 0x8011; // [u32; 8]

/// Decoded health/state telemetry from a `0x0102` state-push TLV. Fields default
/// to zero when their key is absent (or carries an unexpected length). The
/// `*_centideg` / `_ns` suffixes name the wire units explicitly.
///
/// `lidar_diag_status` (`0x800E`) and `hms_code` (`0x8011`) are the fault
/// signals: a lidar that overheats, enters Error/Sleep, or raises an HMS fault
/// shows up there. The time keys (`0x8009`–`0x800C`) are PTP/GPS telemetry —
/// all zero in the bundled capture (no PTP), so only synthetic tests cover
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct StateInfo {
    /// Key `0x8006`: device work state (1 = normal/sampling).
    pub work_state: u8,
    /// Key `0x8007`: core temperature in units of 0.01 °C
    /// (e.g. `7234` = 72.34 °C).
    pub core_temp_centideg: i32,
    /// Key `0x800E`: packed diagnostic-status bitfield.
    pub lidar_diag_status: u16,
    /// Key `0x8011`: eight Health-Monitoring-System fault codes.
    pub hms_code: [u32; 8],
    /// Key `0x8009`: device clock, nanoseconds.
    pub local_time_ns: u64,
    /// Key `0x800A`: last PTP/GPS sync time, nanoseconds.
    pub last_sync_time_ns: u64,
    /// Key `0x800B`: device-vs-reference offset, nanoseconds.
    pub time_offset_ns: i64,
    /// Key `0x800C`: 0 = none, else PTP/GPS discipline source.
    pub time_sync_type: u8,
    /// Key `0x0021`; `None` if the lidar does not send it.
    pub motor_speed: Option<MotorSpeed>,
    /// Key `0x0029`; `None` if the lidar does not send it.
    pub point_rate: Option<PointRate>,
}

/// Parse a `0x0102` state-push payload (the body of a control frame, **after**
/// the 24-byte control header) into a [`StateInfo`].
///
/// The payload is a **flat, single-level** TLV: `key_num: u16` + `reserved: u16`
/// at offsets `[0..4)`, then `key_num` consecutive `{key: u16, len: u16,
/// value[len]}` entries starting at [`STATE_TLV_HEADER_LEN`]. Every entry is
/// bounds-checked to the payload end before it is read (no blind copy); an entry whose declared length overruns the buffer is a
/// [`ParseError::TooShort`]. Unknown keys (and known keys with an unexpected
/// length) are skipped by their length, so a firmware that adds keys still
/// parses. Pure, no I/O, total — never panics.
pub fn parse_state_tlv(payload: &[u8]) -> Result<StateInfo, ParseError> {
    if payload.len() < STATE_TLV_HEADER_LEN {
        return Err(ParseError::TooShort {
            got: payload.len(),
            need: STATE_TLV_HEADER_LEN,
        });
    }
    let key_num = u16::from_le_bytes([payload[0], payload[1]]);
    let mut info = StateInfo::default();
    for_each_entry(payload, STATE_TLV_HEADER_LEN, key_num, |key, val| {
        match (key, val.len()) {
            (KEY_WORK_STATE, 1) => info.work_state = val[0],
            (KEY_CORE_TEMP, 4) => {
                info.core_temp_centideg = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
            }
            (KEY_LIDAR_DIAG_STATUS, 2) => {
                info.lidar_diag_status = u16::from_le_bytes([val[0], val[1]]);
            }
            (KEY_HMS_CODE, 32) => {
                for (i, code) in info.hms_code.iter_mut().enumerate() {
                    let b = i * 4;
                    *code = u32::from_le_bytes([val[b], val[b + 1], val[b + 2], val[b + 3]]);
                }
            }
            (KEY_LOCAL_TIME, 8) => info.local_time_ns = u64_le(val),
            (KEY_LAST_SYNC_TIME, 8) => info.last_sync_time_ns = u64_le(val),
            (KEY_TIME_OFFSET, 8) => info.time_offset_ns = u64_le(val) as i64,
            (KEY_TIME_SYNC_TYPE, 1) => info.time_sync_type = val[0],
            (KEY_MOTOR_SPEED, 1) => info.motor_speed = MotorSpeed::from_wire(val[0]),
            (KEY_POINT_RATE, 1) => info.point_rate = PointRate::from_wire(val[0]),
            // Unknown key, or a known key with an unexpected width: skip it.
            _ => {}
        }
    })?;
    Ok(info)
}

/// Call `f(key, value)` for each of the `key_num` entries `{key: u16, len: u16,
/// value[len]}` in `payload` from offset `off`. An entry that runs past the end
/// is a [`ParseError::TooShort`].
pub(crate) fn for_each_entry(
    payload: &[u8],
    mut off: usize,
    key_num: u16,
    mut f: impl FnMut(u16, &[u8]),
) -> Result<(), ParseError> {
    let too_short = |need| ParseError::TooShort {
        got: payload.len(),
        need,
    };
    for _ in 0..key_num {
        let head = payload.get(off..off + 4).ok_or(too_short(off + 4))?;
        let end = off + 4 + usize::from(u16::from_le_bytes([head[2], head[3]]));
        let value = payload.get(off + 4..end).ok_or(too_short(end))?;
        f(u16::from_le_bytes([head[0], head[1]]), value);
        off = end;
    }
    Ok(())
}

/// Read a little-endian `u64` from the first 8 bytes of `v` (caller guarantees
/// `v.len() == 8` via the TLV length match).
#[inline]
fn u64_le(v: &[u8]) -> u64 {
    u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]])
}

/// The one test-header builder for unit tests across the crate: a
/// CartesianHigh header with the given sequence, stamp and span fields.
#[cfg(test)]
impl Header {
    pub(crate) fn for_test(
        udp_cnt: u16,
        timestamp_ns: u64,
        dot_num: u16,
        time_interval: u16,
        synced: bool,
    ) -> Self {
        Self {
            version: 0,
            length: HEADER_LEN as u16,
            time_interval,
            dot_num,
            udp_cnt,
            frame_cnt: 0,
            data_type: DataType::CartesianHigh,
            time_type: if synced {
                TimeType::Ptp
            } else {
                TimeType::NoSync
            },
            crc32: 0,
            timestamp_ns,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a 36-byte header for tests.
    fn header_bytes(data_type: u8, dot_num: u16, ts_ns: u64, data_len: usize) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN];
        b[0] = 0; // version
        let length = (HEADER_LEN + data_len) as u16;
        b[1..3].copy_from_slice(&length.to_le_bytes());
        b[3..5].copy_from_slice(&100u16.to_le_bytes()); // time_interval
        b[5..7].copy_from_slice(&dot_num.to_le_bytes());
        b[7..9].copy_from_slice(&7u16.to_le_bytes()); // udp_cnt
        b[9] = 3; // frame_cnt
        b[10] = data_type;
        b[11] = 1; // time_type = PTP
        b[24..28].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        b[28..36].copy_from_slice(&ts_ns.to_le_bytes());
        b
    }

    #[test]
    fn models_by_device_type_and_their_imu_positions() {
        for (dev_type, model, name, mm) in [
            (9, LidarModel::Mid360, "Mid-360", [11.0, 23.29, -44.12]),
            (35, LidarModel::Mid360S, "Mid-360S", [11.0, 23.29, -44.12]),
            (41, LidarModel::Mid360L, "Mid-360L", [23.68, -22.05, -43.86]),
        ] {
            assert_eq!(LidarModel::from_device_type(dev_type), Some(model));
            assert_eq!(model.to_string(), name);
            for (m, mm) in model.imu_position_m().into_iter().zip(mm) {
                assert!((m * 1000.0 - mm).abs() < 1e-4_f32, "{name}");
            }
        }
        assert_eq!(LidarModel::from_device_type(1), None, "Mid-40");
    }

    #[test]
    fn motor_speed_and_point_rate_codes() {
        for (code, speed) in [
            (0, MotorSpeed::Normal),
            (1, MotorSpeed::Low),
            (2, MotorSpeed::High),
        ] {
            assert_eq!(speed.to_wire(), code);
            assert_eq!(MotorSpeed::from_wire(code), Some(speed));
        }
        for (code, n) in [(0, 80_000), (1, 50_000), (2, 100_000)] {
            let rate = PointRate::from_points_per_second(n).expect("a rate");
            assert_eq!((rate.to_wire(), rate.points_per_second()), (code, n));
            assert_eq!(PointRate::from_wire(code), Some(rate));
        }
        assert_eq!(MotorSpeed::from_wire(3), None);
        assert_eq!(PointRate::from_wire(3), None);
        assert_eq!(PointRate::from_points_per_second(200_000), None);
    }

    #[test]
    fn state_push_with_and_without_motor_speed_and_point_rate() {
        let base = (KEY_WORK_STATE, vec![1u8]);
        let info = parse_state_tlv(&state_payload(std::slice::from_ref(&base))).unwrap();
        assert_eq!((info.motor_speed, info.point_rate), (None, None));
        let entries = [base, (KEY_MOTOR_SPEED, vec![2]), (KEY_POINT_RATE, vec![1])];
        let info = parse_state_tlv(&state_payload(&entries)).unwrap();
        assert_eq!(info.motor_speed, Some(MotorSpeed::High));
        assert_eq!(info.point_rate, Some(PointRate::P50k));
        assert_eq!(info.work_state, 1);
    }

    /// The Mid-360L sends 96 points per packet at 50,000, 80,000 or 100,000
    /// points/s; the header's `time_interval` (0.1 µs units) spans the 95 gaps.
    #[test]
    fn point_spacing_at_the_mid360l_rates() {
        for rate in [50_000u64, 80_000, 100_000] {
            let step_ns = 1_000_000_000 / rate;
            let interval = u16::try_from(95 * step_ns / 100).expect("fits the field");
            let h = Header::for_test(0, 0, 96, interval, false);
            assert_eq!(h.point_step_ns(), step_ns, "{rate} points/s");
        }
    }

    #[test]
    fn header_field_offsets_round_trip() {
        let buf = header_bytes(1, 96, 1_234_567_890, 0);
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.version, 0);
        assert_eq!(h.length, HEADER_LEN as u16);
        assert_eq!(h.time_interval, 100);
        assert_eq!(h.dot_num, 96);
        assert_eq!(h.udp_cnt, 7);
        assert_eq!(h.frame_cnt, 3);
        assert_eq!(h.data_type, DataType::CartesianHigh);
        assert_eq!(h.time_type, TimeType::Ptp);
        assert_eq!(h.crc32, 0xDEAD_BEEF);
        assert_eq!(h.timestamp_ns, 1_234_567_890);
    }

    #[test]
    fn header_encodes_to_the_same_wire_bytes_it_parses_from() {
        let buf = header_bytes(1, 96, 1_234_567_890, 0);
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.to_bytes().as_slice(), buf.as_slice());
        let mut d = Header::default();
        assert_eq!(d.to_bytes(), [0; HEADER_LEN]);
        d.data_type = DataType::Unknown(9);
        d.time_type = TimeType::Unknown(7);
        assert_eq!(parse_header(&d.to_bytes()).unwrap(), d);
    }

    #[test]
    fn header_too_short_errors() {
        assert_eq!(
            parse_header(&[0u8; 10]),
            Err(ParseError::TooShort {
                got: 10,
                need: HEADER_LEN
            })
        );
    }

    #[test]
    fn classify_data_accepts_the_stream_type_and_says_why_not() {
        let pts = header_bytes(1, 96, 5, 0);
        assert_eq!(
            classify_data(&pts, point_drop_reason),
            parse_header(&pts).map_err(|_| Reject::Short)
        );
        let Err(r @ Reject::WrongType { header, .. }) = classify_data(&pts, imu_drop_reason) else {
            panic!("a point packet on the IMU stream");
        };
        assert_eq!((r.status(), header.udp_cnt), ("wrong data_type", 7));
        let short = classify_data(&pts[..10], point_drop_reason);
        assert_eq!(short.map_err(|r| r.status()), Err("short packet"));
    }

    #[test]
    fn data_type_mapping() {
        assert_eq!(DataType::from_u8(0), DataType::Imu);
        assert_eq!(DataType::from_u8(1), DataType::CartesianHigh);
        assert_eq!(DataType::from_u8(2), DataType::CartesianLow);
        assert_eq!(DataType::from_u8(3), DataType::Spherical);
        assert_eq!(DataType::from_u8(9), DataType::Unknown(9));
    }

    #[test]
    fn classify_seq_handles_order_dup_gap_and_wrap() {
        assert_eq!(classify_seq(None, 7), SeqEvent::First);
        assert_eq!(classify_seq(Some(7), 8), SeqEvent::Ok);
        assert_eq!(classify_seq(Some(7), 7), SeqEvent::Dup);
        assert_eq!(classify_seq(Some(7), 10), SeqEvent::Gap(2)); // 8, 9 lost
        // u16 wraparound 65535 -> 0 is seamless.
        assert_eq!(classify_seq(Some(u16::MAX), 0), SeqEvent::Ok);
        assert_eq!(classify_seq(Some(65534), 1), SeqEvent::Gap(2)); // 65535, 0 lost
        // A backwards step (old / reordered packet) is not loss.
        assert_eq!(classify_seq(Some(100), 99), SeqEvent::Reordered);
        assert_eq!(classify_seq(Some(5), 3), SeqEvent::Reordered);
    }

    #[test]
    fn time_type_mapping_and_is_synced() {
        assert_eq!(TimeType::from_u8(0), TimeType::NoSync);
        assert_eq!(TimeType::from_u8(1), TimeType::Ptp);
        assert_eq!(TimeType::from_u8(2), TimeType::Gps);
        assert_eq!(TimeType::from_u8(99), TimeType::Unknown(99));
        assert!(!TimeType::NoSync.is_synced());
        assert!(TimeType::Ptp.is_synced());
        assert!(TimeType::Gps.is_synced());
        assert!(!TimeType::Unknown(7).is_synced());
    }

    #[test]
    fn parse_cartesian_high_points() {
        // Two points: (1000,-2000,3000)mm refl 200 tag 16 ; (10,20,30)mm refl 5 tag 0
        let mut data = Vec::new();
        for (x, y, z, r, t) in [
            (1000i32, -2000i32, 3000i32, 200u8, 16u8),
            (10, 20, 30, 5, 0),
        ] {
            data.extend_from_slice(&x.to_le_bytes());
            data.extend_from_slice(&y.to_le_bytes());
            data.extend_from_slice(&z.to_le_bytes());
            data.push(r);
            data.push(t);
        }
        assert_eq!(data.len(), 2 * CART_HIGH_LEN);
        let pts: Vec<_> = cartesian_high_points(&data, 2).collect();
        assert_eq!(pts.len(), 2);
        assert_eq!(
            pts[0],
            CartesianHighPoint {
                x_mm: 1000,
                y_mm: -2000,
                z_mm: 3000,
                reflectivity: 200,
                tag: 16
            }
        );
        assert!((pts[0].x_m() - 1.0).abs() < 1e-6);
        assert!((pts[0].z_m() - 3.0).abs() < 1e-6);
        assert!((pts[0].reflectivity_percent() - 200.0 / 255.0 * 100.0).abs() < 1e-4);
        assert_eq!(pts[1].x_mm, 10);
    }

    #[test]
    fn cartesian_high_caps_at_dot_num_and_ignores_partial() {
        // 2 full points + 3 stray bytes; dot_num says 5 but only 2 are whole.
        let mut data = vec![0u8; 2 * CART_HIGH_LEN + 3];
        data[0..4].copy_from_slice(&42i32.to_le_bytes());
        let pts: Vec<_> = cartesian_high_points(&data, 5).collect();
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].x_mm, 42);
    }

    #[test]
    fn parse_imu_order_is_gyro_then_acc() {
        let mut data = vec![0u8; IMU_LEN];
        let vals = [0.1f32, 0.2, 0.3, 0.0, 0.0, 1.0]; // gx,gy,gz, ax,ay,az(g)
        for (i, v) in vals.iter().enumerate() {
            data[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let s = parse_imu(&data).unwrap();
        assert_eq!(s.gyro_rad_s, [0.1, 0.2, 0.3]);
        assert_eq!(s.acc_g, [0.0, 0.0, 1.0]);
        // 1 g on Z -> ~9.80665 m/s²
        assert!((s.acc_mps2()[2] - GRAVITY_MPS2).abs() < 1e-4);
    }

    #[test]
    fn parse_imu_too_short_errors() {
        assert!(parse_imu(&[0u8; 10]).is_err());
    }

    #[test]
    fn full_imu_packet_header_plus_data() {
        let mut pkt = header_bytes(0, 1, 999, IMU_LEN);
        let mut data = vec![0u8; IMU_LEN];
        data[20..24].copy_from_slice(&1.0f32.to_le_bytes()); // acc_z = 1 g
        pkt.extend_from_slice(&data);
        let h = parse_header(&pkt).unwrap();
        assert_eq!(h.data_type, DataType::Imu);
        let s = parse_imu(data_segment(&pkt).unwrap()).unwrap();
        assert_eq!(s.acc_g[2], 1.0);
    }

    // --- time-math accessors (per-point timestamps) ---------------------

    /// Build a `Header` directly (valid inside the defining crate despite
    /// `#[non_exhaustive]`), so accessor math is tested without wire bytes.
    fn header(time_interval: u16, dot_num: u16, timestamp_ns: u64) -> Header {
        Header {
            version: 0,
            length: HEADER_LEN as u16,
            time_interval,
            dot_num,
            udp_cnt: 0,
            frame_cnt: 0,
            data_type: DataType::CartesianHigh,
            time_type: TimeType::NoSync,
            crc32: 0,
            timestamp_ns,
        }
    }

    #[test]
    fn time_interval_ns_is_tenths_of_micros() {
        // Wire value 4750 (0.1 µs units) → 475_000 ns. Do NOT reuse the synthetic
        // header builder's time_interval = 100 here (it would give 10_000 ns).
        assert_eq!(header(4750, 96, 0).time_interval_ns(), 475_000);
        assert_eq!(header(0, 96, 0).time_interval_ns(), 0);
    }

    #[test]
    fn point_step_ns_divides_by_gaps_not_points() {
        // 96 points span 95 gaps: 475_000 / 95 = 5_000 ns/point.
        assert_eq!(header(4750, 96, 0).point_step_ns(), 5_000);
        // dot_num <= 1 must not divide by zero (divisor clamps to 1).
        assert_eq!(header(4750, 1, 0).point_step_ns(), 475_000);
        assert_eq!(header(4750, 0, 0).point_step_ns(), 475_000);
    }

    #[test]
    fn end_timestamp_is_start_plus_span_and_never_underflows() {
        assert_eq!(header(4750, 96, 1_000).end_timestamp_ns(), 476_000);
        // Saturating: end >= start even at the top of the u64 range.
        let h = header(4750, 96, u64::MAX);
        assert_eq!(h.end_timestamp_ns(), u64::MAX);
        assert!(h.end_timestamp_ns() >= h.timestamp_ns);
    }

    // --- state-TLV (0x0102) parser --------------------------------------

    /// Push one flat `{key, len, value}` entry onto a state-TLV payload.
    fn push_tlv(buf: &mut Vec<u8>, key: u16, value: &[u8]) {
        buf.extend_from_slice(&key.to_le_bytes());
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        buf.extend_from_slice(value);
    }

    /// Assemble a flat state-TLV payload: `key_num: u16` + `reserved: u16` head
    /// then the given entries (the `key_num` matches the entry count).
    fn state_payload(entries: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // key_num
        p.extend_from_slice(&0u16.to_le_bytes()); // reserved
        for (key, value) in entries {
            push_tlv(&mut p, *key, value);
        }
        p
    }

    #[test]
    fn parse_state_tlv_walks_flat_keys() {
        // A representative subset of a real frame's 30 keys, mixing the config
        // (0x00xx) keys we skip and the telemetry (0x80xx) keys we surface.
        // Both keys are written as LITERALS (not the parser's constants) so this
        // test stays a real discriminator even if a constant is edited: if the
        // parser keyed off 0x0000 it would read 9, not 1, and the assert fails.
        let entries = vec![
            (0x0000u16, vec![9u8]), // point data type — a DIFFERENT value than work_state
            (0x8006u16, vec![1u8]), // the real work_state
            (0x8007u16, 7234i32.to_le_bytes().to_vec()), // core_temp = 72.34 °C
            (0x800Eu16, 0u16.to_le_bytes().to_vec()), // diag
            (0x800Cu16, vec![0u8]), // time_sync_type = NoSync
            (0x8011u16, vec![0u8; 32]), // hms = [0; 8]
        ];
        let info = parse_state_tlv(&state_payload(&entries)).unwrap();
        assert_eq!(
            info.work_state, 1,
            "work_state must come from 0x8006, not 0x0000 (which holds 9 here)"
        );
        assert_eq!(info.core_temp_centideg, 7234);
        assert_eq!(info.lidar_diag_status, 0);
        assert_eq!(info.time_sync_type, 0);
        assert_eq!(info.hms_code, [0u32; 8]);
    }

    #[test]
    fn parse_state_tlv_decodes_synthetic_nonzero_fault_and_ptp() {
        // Real frames were all-zero for diag/hms and NoSync for PTP, so these
        // widths/byte-orders are ONLY pinned by a synthetic non-zero frame.
        let hms = {
            let mut v = Vec::new();
            for i in 1u32..=8 {
                v.extend_from_slice(&(0x1000_0000 * i).to_le_bytes());
            }
            v
        };
        let entries = vec![
            (KEY_WORK_STATE, vec![2u8]),                        // Error/other state
            (KEY_CORE_TEMP, (-1234i32).to_le_bytes().to_vec()), // -12.34 °C (sign)
            (KEY_LIDAR_DIAG_STATUS, 0xBEEFu16.to_le_bytes().to_vec()),
            (KEY_HMS_CODE, hms),
            (
                KEY_LOCAL_TIME,
                0x0001_7269_10FF_618Cu64.to_le_bytes().to_vec(),
            ),
            (KEY_LAST_SYNC_TIME, 42u64.to_le_bytes().to_vec()),
            (KEY_TIME_OFFSET, (-7i64).to_le_bytes().to_vec()), // signed offset
            (KEY_TIME_SYNC_TYPE, vec![1u8]),                   // PTP
        ];
        let info = parse_state_tlv(&state_payload(&entries)).unwrap();
        assert_eq!(info.work_state, 2);
        assert_eq!(info.core_temp_centideg, -1234, "core_temp is signed i32");
        assert_eq!(info.lidar_diag_status, 0xBEEF);
        assert_eq!(
            info.hms_code,
            [
                0x1000_0000,
                0x2000_0000,
                0x3000_0000,
                0x4000_0000,
                0x5000_0000,
                0x6000_0000,
                0x7000_0000,
                0x8000_0000
            ]
        );
        assert_eq!(info.local_time_ns, 0x0001_7269_10FF_618C);
        assert_eq!(info.last_sync_time_ns, 42);
        assert_eq!(info.time_offset_ns, -7, "time_offset is signed i64");
        assert_eq!(info.time_sync_type, 1);
    }

    #[test]
    fn parse_state_tlv_skips_unknown_keys_and_bad_widths() {
        // An unknown key and a known key with the wrong width are both skipped
        // (not fatal), but the well-formed neighbours still decode.
        let entries = vec![
            (0x1234u16, vec![0xAA; 5]),    // unknown key — skip by length
            (KEY_CORE_TEMP, vec![0u8; 2]), // 0x8007 with wrong width (2, not 4) — skip
            (KEY_WORK_STATE, vec![7u8]),
        ];
        let info = parse_state_tlv(&state_payload(&entries)).unwrap();
        assert_eq!(info.work_state, 7);
        assert_eq!(
            info.core_temp_centideg, 0,
            "mis-sized core_temp left at default"
        );
    }

    #[test]
    fn parse_state_tlv_bounds_checks_truncation() {
        // Too short for even the key_num/reserved head.
        assert!(matches!(
            parse_state_tlv(&[0u8; 2]),
            Err(ParseError::TooShort { .. })
        ));
        // key_num claims one entry but the buffer is cut mid-value.
        let mut p = Vec::new();
        p.extend_from_slice(&1u16.to_le_bytes()); // key_num = 1
        p.extend_from_slice(&0u16.to_le_bytes()); // reserved
        push_tlv(&mut p, KEY_CORE_TEMP, &[0u8; 4]);
        p.truncate(p.len() - 2); // chop the last 2 value bytes
        assert!(matches!(
            parse_state_tlv(&p),
            Err(ParseError::TooShort { .. })
        ));
        // key_num overstates the entry count: the head says 5 but only 1 fits.
        let mut p = Vec::new();
        p.extend_from_slice(&5u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        push_tlv(&mut p, KEY_WORK_STATE, &[1]);
        assert!(matches!(
            parse_state_tlv(&p),
            Err(ParseError::TooShort { .. })
        ));
    }

    #[test]
    fn parse_state_tlv_empty_is_default() {
        // A head with key_num=0 yields the all-zero default, no error.
        let mut p = Vec::new();
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_state_tlv(&p).unwrap(), StateInfo::default());
    }
}
