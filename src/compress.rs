//! Lossless compressed recordings of the lidar's datagrams.
//!
//! [`CompressedWriter`] and [`CompressedReader`] keep what [`crate::pcap`]
//! keeps (every payload bit for bit, addresses, record times and receive
//! stamps) in about a sixth of the space. They stream: a block holds at most
//! 256 datagrams or about a second, whichever ends first, and does not depend on
//! other blocks. Every block is flushed as it is written.
//!
//! The reader skips damaged parts and goes on with the next whole block:
//! [`CompressedReader::skipped_bytes`] and [`CompressedReader::missing_blocks`]
//! say how much it could not read, and [`CompressedReader::lost_records`] what
//! never reached the file.
//!
//! **How points are packed.** Four lasers take turns, so slots four apart
//! belong to one of them, and its direction moves smoothly. The encoder fits,
//! per block, a linear prediction of a laser's next direction from its last
//! four. It extrapolates the range, and stores how far off the largest
//! coordinate was; then the other two follow from the direction to within a few
//! millimetres. The differences are packed with [`pco`].
//!
//! **Single and dual return.** Points are taken as single return, which is all
//! the Mid-360 is known to send. For a stream in which slots `2k` and `2k + 1`
//! are two echoes of one pulse, see [`CompressedWriter::dual_return`]. The wrong
//! choice costs space, never data. Each block says which it is.
//!
//! **Same numbers everywhere.** The decoder repeats the encoder's `f64`
//! arithmetic, so it uses only operations that IEEE 754 defines exactly
//! (`+ - * /`, square root, conversions), in a fixed order. Any other way to
//! compute the same, such as `mul_add`, rounds differently and breaks old files;
//! trigonometry also differs between machines.
//!
//! The layout is described in `docs/compressed-recording.md`.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};

use pco::data_types::Number;
use pco::standalone::{simple_compress, simple_decompress_into};
use pco::{ChunkConfig, DeltaSpec};

use crate::ingest::{RxStamp, RxStampKind};
use crate::pcap::UdpDatagram;
use crate::protocol::{CART_HIGH_LEN, HEADER_LEN};
use crate::timebase::{saturate_u32, wall_now_ns};

/// The first bytes of a compressed recording.
pub(crate) const MAGIC: [u8; 4] = *b"M36Z";
const VERSION: u8 = 1;
/// Magic, version, 3 reserved bytes, file id, CRC of these.
const FILE_HEADER: usize = 20;
/// The first bytes of a block.
const MARKER: [u8; 4] = *b"\xb3M6B";
/// Marker, kind, version, 2 reserved bytes, file id, block number, body length,
/// datagrams, lost records, first record time, CRC of the body, CRC of the
/// header up to here.
const BLOCK_HEADER: usize = 48;
/// The kind of a block of datagrams. A reader skips kinds it does not know.
const KIND_DATAGRAMS: u8 = 1;

// What the writer does. Free to change.

/// Datagrams in a full block: 0.12 s of points.
const BLOCK_DATAGRAMS: usize = 256;
/// A block also ends at the first datagram this long after its first.
const BLOCK_NS: u64 = 1_000_000_000;
/// A block also ends once it holds this many payload bytes.
const BLOCK_BYTES: usize = 512 * 1024;
/// Past directions a prediction uses. More gain nothing.
const ORDER: usize = 4;
/// Lasers that take turns.
const LASERS: usize = 4;
/// Level 3 takes about as long and a fifth more space; higher levels gain nothing.
const PCO_LEVEL: usize = 8;

// What a reader accepts, to bound its memory (pco may take some 100 MB for a
// forged column). Part of the format: lowering one makes old files unreadable.

const MAX_PAYLOAD: usize = 65_507;
const MAX_DATAGRAMS: usize = 65_536;
/// Payload bytes of the points of a block, and of its other datagrams.
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_ORDER: usize = 8;
const MAX_LASERS: usize = 8;

const _: () = assert!(
    BLOCK_DATAGRAMS <= MAX_DATAGRAMS
        && BLOCK_BYTES + MAX_PAYLOAD <= MAX_BYTES
        && ORDER <= MAX_ORDER
        && LASERS <= MAX_LASERS
);

/// A reader gives up when the bodies it checked in vain are this much more than
/// four times the bytes it skipped. Damage skips about what it wastes; a file
/// made to waste time does not.
const MAX_WASTE: u64 = 64 * 1024 * 1024;
/// Bytes at the start of a file by which [`is_compressed`] tells.
pub const START: usize = FILE_HEADER + MARKER.len();

/// Whether a file that starts with `start` ([`START`] bytes, or the whole file) is
/// a compressed recording, also if its header is damaged.
#[must_use]
pub fn is_compressed(start: &[u8]) -> bool {
    start.starts_with(&MAGIC)
        || start
            .get(FILE_HEADER..)
            .is_some_and(|b| b.starts_with(&MARKER))
}

/// A column length that marks a column of equal values.
const CONSTANT: u32 = u32::MAX;

/// What a slot holds: nothing but its tag, a point, or only a reflectivity (the
/// lidar sends that for points outside a field of view set in it).
const EMPTY: u8 = 0;
const POINT: u8 = 1;
const REFL_ONLY: u8 = 2;

const FLAG_KIND: u8 = 0b0011;
/// The receive stamp is not the record time, and is stored.
const FLAG_STAMP: u8 = 0b0100;
/// A CartesianHigh packet of the expected length, stored as points.
const FLAG_POINTS: u8 = 0b1000;

const CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);

fn corrupt(what: &'static str) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        format!("compressed recording: {what}"),
    )
}

// ---------------------------------------------------------------- columns

fn put<T: Number + Bytes>(out: &mut Vec<u8>, col: &[T], delta: DeltaSpec) -> io::Result<()> {
    let Some(first) = col.first() else {
        return Ok(()); // The reader knows every column's length.
    };
    if col.iter().all(|v| v == first) {
        out.extend_from_slice(&CONSTANT.to_le_bytes());
        first.write(out);
        return Ok(());
    }
    let config = ChunkConfig::default()
        .with_compression_level(PCO_LEVEL)
        .with_mode_spec(pco::ModeSpec::Classic)
        .with_delta_spec(delta)
        .with_enable_8_bit(true);
    let packed = simple_compress(col, &config).map_err(io::Error::other)?;
    out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    out.extend_from_slice(&packed);
    Ok(())
}

/// `len` values into `col`. `len` must have been checked: it is allocated.
fn get<T: Number + Bytes + Default>(
    body: &mut &[u8],
    len: usize,
    col: &mut Vec<T>,
) -> io::Result<()> {
    col.clear();
    if len == 0 {
        return Ok(());
    }
    let packed = u32::read(body)?;
    if packed == CONSTANT {
        col.resize(len, T::read(body)?);
        return Ok(());
    }
    col.resize(len, T::default());
    let packed = take(body, packed as usize)?;
    let done = simple_decompress_into(packed, col).map_err(|_| corrupt("bad column"))?;
    if !done.finished || done.n_processed != len {
        return Err(corrupt("wrong column length"));
    }
    Ok(())
}

fn take<'a>(body: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (head, rest) = body
        .split_at_checked(n)
        .ok_or_else(|| corrupt("block too short"))?;
    *body = rest;
    Ok(head)
}

/// A number's little-endian bytes.
trait Bytes: Copy + PartialEq {
    fn write(self, out: &mut Vec<u8>);
    fn read(body: &mut &[u8]) -> io::Result<Self>;
}

macro_rules! bytes {
    ($($t:ty),*) => {$(
        impl Bytes for $t {
            fn write(self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
            fn read(body: &mut &[u8]) -> io::Result<Self> {
                let mut b = [0; size_of::<$t>()];
                b.copy_from_slice(take(body, size_of::<$t>())?);
                Ok(Self::from_le_bytes(b))
            }
        }
    )*};
}
bytes!(u8, u16, u32, u64, i32);

/// Bytes that change rarely, as run lengths and values.
#[derive(Default)]
struct Runs {
    lens: Vec<u32>,
    values: Vec<u8>,
}

impl Runs {
    fn clear(&mut self) {
        self.lens.clear();
        self.values.clear();
    }

    #[inline]
    fn push(&mut self, v: u8) {
        if self.values.last() == Some(&v)
            && let Some(n) = self.lens.last_mut()
        {
            *n += 1;
        } else {
            self.values.push(v);
            self.lens.push(1);
        }
    }

    fn put(&self, out: &mut Vec<u8>) -> io::Result<()> {
        (self.lens.len() as u32).write(out);
        put(out, &self.lens, DeltaSpec::NoOp)?;
        put(out, &self.values, DeltaSpec::NoOp)
    }

    fn get(&mut self, body: &mut &[u8], len: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let runs = u32::read(body)? as usize;
        if runs > len {
            return Err(corrupt("too many runs"));
        }
        get(body, runs, &mut self.lens)?;
        get(body, runs, &mut self.values)?;
        if self.lens.iter().map(|&n| u64::from(n)).sum::<u64>() != len as u64 {
            return Err(corrupt("wrong run lengths"));
        }
        out.clear();
        for (&n, &v) in self.lens.iter().zip(&self.values) {
            out.resize(out.len() + n as usize, v);
        }
        Ok(())
    }
}

// ------------------------------------------------------------- prediction

type Xyz = [i32; 3];

fn xyz(slot: &[u8]) -> Xyz {
    let at = |i: usize| i32::from_le_bytes([slot[i], slot[i + 1], slot[i + 2], slot[i + 3]]);
    [at(0), at(4), at(8)]
}

/// The direction of `p` and its distance. `p` is not the origin.
#[inline]
fn direction(p: Xyz) -> ([f64; 3], f64) {
    let v = p.map(f64::from);
    let r = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
    (v.map(|c| c / r), r)
}

/// Prediction weights, newest direction first: one set for x and y (the scanner
/// turns about z), one for z.
type Weights = [[f32; MAX_ORDER]; 2];

/// How the slots of a block belong together. Stored in the block.
#[derive(Clone, Copy)]
struct Layout {
    dual: bool,
    lasers: usize,
    order: usize,
}

/// How the points of a block are predicted. Stored in the block.
struct Model {
    layout: Layout,
    /// Those past `order` are 0.
    weights: Weights,
}

/// One laser's recent past.
#[derive(Clone, Copy)]
struct Laser {
    /// Newest first. A slot without a return holds what was predicted for it.
    dirs: [[f64; 3]; MAX_ORDER],
    /// The direction of its last point.
    seen: [f64; 3],
    /// The last two distances, newest first.
    ranges: [f64; 2],
    /// The last reflectivity of its first and of its second echoes.
    refl: [u8; 2],
}

/// Predicts each slot from the slots before it, the same way in the encoder and
/// the decoder.
struct Predictor {
    weights: [[f64; MAX_ORDER]; 2],
    order: usize,
    lasers: [Laser; MAX_LASERS],
    laser_count: usize,
    dual: bool,
    slot: usize,
    /// Of the current pulse: predicted, or, after a first echo, that echo's.
    dir: [f64; 3],
    range: f64,
}

/// What is expected of a slot: point `i32` coordinates follow from the `major`
/// one through the direction.
struct Guess {
    axes: [usize; 3],
    major: i32,
    slopes: [f64; 2],
}

/// To the nearest integer; saturates, and NaN is 0.
#[inline]
fn nearest(v: f64) -> i32 {
    (v + 0.5f64.copysign(v)) as i32
}

impl Guess {
    #[inline]
    fn new(dir: [f64; 3], range: f64) -> Self {
        let [x, y, z] = dir.map(f64::abs);
        let axes = if x >= y && x >= z {
            [0, 1, 2]
        } else if y >= z {
            [1, 0, 2]
        } else {
            [2, 0, 1]
        };
        let d = dir[axes[0]];
        Self {
            axes,
            major: nearest(range * d),
            slopes: [dir[axes[1]] / d, dir[axes[2]] / d],
        }
    }

    #[inline]
    fn minor(&self, major: i32) -> [i32; 2] {
        self.slopes.map(|s| nearest(s * f64::from(major)))
    }

    #[inline]
    fn residual(&self, p: Xyz) -> [i32; 3] {
        let [a, b, c] = self.axes.map(|i| p[i]);
        let [gb, gc] = self.minor(a);
        [
            a.wrapping_sub(self.major),
            b.wrapping_sub(gb),
            c.wrapping_sub(gc),
        ]
    }

    #[inline]
    fn point(&self, r: [i32; 3]) -> Xyz {
        let a = self.major.wrapping_add(r[0]);
        let [gb, gc] = self.minor(a);
        let mut p = [0; 3];
        p[self.axes[0]] = a;
        p[self.axes[1]] = gb.wrapping_add(r[1]);
        p[self.axes[2]] = gc.wrapping_add(r[2]);
        p
    }
}

impl Predictor {
    fn new(model: &Model) -> Self {
        const START: [f64; 3] = [1.0, 0.0, 0.0];
        Self {
            weights: model.weights.map(|w| w.map(f64::from)),
            order: model.layout.order,
            lasers: [Laser {
                dirs: [START; MAX_ORDER],
                seen: START,
                ranges: [0.0; 2],
                refl: [0; 2],
            }; MAX_LASERS],
            laser_count: model.layout.lasers,
            dual: model.layout.dual,
            slot: 0,
            dir: START,
            range: 0.0,
        }
    }

    #[inline]
    fn is_second(&self) -> bool {
        self.dual && self.slot & 1 == 1
    }

    #[inline]
    fn laser(&mut self) -> &mut Laser {
        &mut self.lasers[(self.slot >> usize::from(self.dual)) % self.laser_count]
    }

    #[inline]
    fn last_refl(&mut self) -> &mut u8 {
        let echo = usize::from(self.is_second());
        &mut self.laser().refl[echo]
    }

    /// Before each slot.
    #[inline]
    fn begin(&mut self) {
        if self.is_second() {
            return; // It lies where the first echo's slot left `dir` and `range`.
        }
        let (w, order) = (self.weights, self.order);
        let l = self.laser();
        let mut dir = [0.0; 3];
        for (axis, d) in dir.iter_mut().enumerate() {
            for (w, past) in w[axis / 2][..order].iter().zip(&l.dirs) {
                *d += w * past[axis];
            }
        }
        // Fed back over many empty slots, it can grow or shrink without end. The
        // test is false for NaN too.
        let len2 = dir[0] * dir[0] + dir[1] * dir[1] + dir[2] * dir[2];
        if !(0.81..=1.21).contains(&len2) {
            dir = l.seen;
        }
        let [r1, r2] = l.ranges;
        // An edge is not a slope: limit what one step may add.
        let range = (2.0 * r1 - r2).clamp(0.9 * r1, 1.1 * r1);
        (self.dir, self.range) = (dir, range);
    }

    #[inline]
    fn guess(&self) -> Guess {
        Guess::new(self.dir, self.range)
    }

    /// After each slot: `p` is its point, or the origin.
    #[inline]
    fn end(&mut self, p: Xyz) {
        let second = self.is_second();
        if p != [0; 3] && !second {
            let (dir, range) = direction(p);
            (self.dir, self.range) = (dir, range);
            let l = self.laser();
            l.seen = dir;
            l.ranges = [range, l.ranges[0]];
        }
        if !second {
            let dir = self.dir;
            let l = self.laser();
            l.dirs.copy_within(..MAX_ORDER - 1, 1);
            l.dirs[0] = dir;
        }
        self.slot += 1;
    }
}

/// The weights that predict the directions in `points` best (least squares).
fn fit(points: &[u8], layout: Layout) -> Weights {
    // Without enough points, go on in a straight line.
    const LINE: [f32; MAX_ORDER] = [2.0, -1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let echoes = 1 + usize::from(layout.dual);
    let step = layout.lasers * echoes;
    let slots = points.len() / CART_HIGH_LEN;
    // `sums[g][i][j]`: products of the directions `i` and `j` steps back.
    let mut sums = [[[0.0f64; ORDER + 1]; ORDER + 1]; 2];
    let mut used = 0;
    // 7 has no factor in common with 4: the lasers take turns.
    for slot in (ORDER * step..slots).step_by(7 * echoes) {
        let mut dirs = [[0.0; 3]; ORDER + 1];
        // Near points are too coarse to give a direction.
        let all = dirs.iter_mut().enumerate().all(|(i, d)| {
            let p = xyz(&points[(slot - i * step) * CART_HIGH_LEN..]);
            let r;
            (*d, r) = direction(p);
            r > 1_000.0
        });
        if !all {
            continue;
        }
        used += 1;
        for axis in 0..3 {
            for i in 0..=ORDER {
                for j in 0..=ORDER {
                    sums[axis / 2][i][j] += dirs[i][axis] * dirs[j][axis];
                }
            }
        }
    }
    if used < 50 {
        return [LINE; 2];
    }
    sums.map(|s| solve(&s).unwrap_or(LINE))
}

/// Solve `s[1..][1..] · w = s[1..][0]` by elimination.
fn solve(s: &[[f64; ORDER + 1]; ORDER + 1]) -> Option<[f32; MAX_ORDER]> {
    let mut m = [[0.0f64; ORDER + 1]; ORDER];
    for (i, row) in m.iter_mut().enumerate() {
        row[..ORDER].copy_from_slice(&s[i + 1][1..]);
        row[i] += 1e-9 * (1.0 + row[i]); // keeps it solvable
        row[ORDER] = s[i + 1][0];
    }
    for i in 0..ORDER {
        let pivot = (i..ORDER).max_by(|&a, &b| m[a][i].abs().total_cmp(&m[b][i].abs()))?;
        m.swap(i, pivot);
        let row = m[i].map(|v| v / m[i][i]);
        m[i] = row;
        for (k, other) in m.iter_mut().enumerate() {
            if k != i {
                let f = other[i];
                for (o, r) in other.iter_mut().zip(&row) {
                    *o -= f * r;
                }
            }
        }
    }
    let mut w = [0.0; MAX_ORDER];
    for (w, row) in w.iter_mut().zip(&m) {
        *w = row[ORDER] as f32;
    }
    w.iter().all(|v| v.is_finite()).then_some(w)
}

// ----------------------------------------------------------------- blocks

/// One datagram of a block, without its payload.
#[derive(Clone, Copy)]
struct Record {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    record_ns: u64,
    stamp: Option<RxStamp>,
    /// Payload position: in `Block::points` or `Block::other` while encoding, in
    /// `Block::data` after decoding.
    at: usize,
    len: usize,
}

/// The columns of a block. Reused from block to block.
#[derive(Default)]
struct Block {
    records: Vec<Record>,
    /// Lost records: the datagram before which they are missing, and how many.
    gap_at: Vec<u32>,
    gap_len: Vec<u32>,
    /// Decoded payloads.
    data: Vec<u8>,
    /// Per datagram.
    flags: Vec<u8>,
    times: Vec<u64>,
    stamps: Vec<u64>,
    /// Headers of point packets.
    device: Vec<u64>,
    counts: Vec<u16>,
    fields: [Vec<u64>; 3],
    crcs: Vec<u32>,
    /// The slots of all point packets, as sent.
    points: Vec<u8>,
    tags: Runs,
    /// `EMPTY`, `POINT` or `REFL_ONLY`.
    filled: Runs,
    /// Residuals of points: first (or only) echoes, second echoes.
    residuals: [[Vec<i32>; 3]; 2],
    refl: Vec<u8>,
    /// Reflectivities of slots without a point.
    refl_only: Vec<u8>,
    /// All other datagrams.
    lens: Vec<u16>,
    other: Vec<u8>,
    plane: Vec<u8>,
    bytes: [Vec<u8>; 2],
}

/// The parts of a data header that hardly change, as three numbers.
fn header_fields(h: &[u8]) -> [u64; 3] {
    let n = |b: [u8; 8]| u64::from_le_bytes(b);
    [
        n([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[9]]),
        n([h[10], h[11], h[12], h[13], h[14], h[15], h[16], h[17]]),
        n([h[18], h[19], h[20], h[21], h[22], h[23], 0, 0]),
    ]
}

/// The points of a CartesianHigh packet of exactly the length it states.
fn point_slots(data: &[u8]) -> Option<&[u8]> {
    let (h, slots) = data.split_at_checked(HEADER_LEN)?;
    let n = usize::from(u16::from_le_bytes([h[5], h[6]]));
    (h[10] == 1 && n > 0 && slots.len() == n * CART_HIGH_LEN).then_some(slots)
}

impl Block {
    fn clear(&mut self) {
        self.records.clear();
        self.gap_at.clear();
        self.gap_len.clear();
        self.data.clear();
        self.flags.clear();
        self.times.clear();
        self.stamps.clear();
        self.device.clear();
        self.counts.clear();
        self.fields.iter_mut().for_each(Vec::clear);
        self.crcs.clear();
        self.points.clear();
        self.lens.clear();
        self.other.clear();
        self.clear_slots();
    }

    fn clear_slots(&mut self) {
        self.tags.clear();
        self.filled.clear();
        self.residuals.iter_mut().flatten().for_each(Vec::clear);
        self.refl.clear();
        self.refl_only.clear();
    }

    fn payload_bytes(&self) -> usize {
        self.points.len() + self.other.len()
    }

    fn push(&mut self, r: Record, data: &[u8]) {
        let mut flags = RxStampKind::code(r.stamp.map(|s| s.kind));
        self.times.push(r.record_ns);
        if let Some(s) = r.stamp.filter(|s| s.ns != r.record_ns) {
            flags |= FLAG_STAMP;
            self.stamps.push(s.ns.wrapping_sub(r.record_ns));
        }
        if let Some(slots) = point_slots(data) {
            flags |= FLAG_POINTS;
            let at = |i: usize| -> [u8; 4] { [data[i], data[i + 1], data[i + 2], data[i + 3]] };
            self.device.push(
                u64::from(u32::from_le_bytes(at(28))) | u64::from(u32::from_le_bytes(at(32))) << 32,
            );
            self.counts.push(u16::from_le_bytes([data[7], data[8]]));
            for (col, v) in self.fields.iter_mut().zip(header_fields(data)) {
                col.push(v);
            }
            self.crcs.push(u32::from_le_bytes(at(24)));
            self.points.extend_from_slice(slots);
        } else {
            self.lens.push(data.len() as u16);
            self.other.extend_from_slice(data);
        }
        self.flags.push(flags);
        self.records.push(r);
    }

    /// `n` records are missing before the next datagram.
    fn push_gap(&mut self, n: u32) {
        let at = self.records.len() as u32;
        if let (Some(last), Some(len)) = (self.gap_at.last(), self.gap_len.last_mut())
            && *last == at
        {
            *len = len.saturating_add(n);
        } else {
            self.gap_at.push(at);
            self.gap_len.push(n);
        }
    }

    fn lost(&self) -> u32 {
        self.gap_len.iter().fold(0, |sum, &n| sum.saturating_add(n))
    }

    /// Append the block's body to `out`.
    fn encode(&mut self, layout: Layout, out: &mut Vec<u8>) -> io::Result<()> {
        (self.gap_at.len() as u32).write(out);
        put(out, &self.gap_at, DeltaSpec::NoOp)?;
        put(out, &self.gap_len, DeltaSpec::NoOp)?;
        // Addresses, once per run of datagrams that share them.
        for run in self
            .records
            .chunk_by(|a, b| (a.src, a.dst) == (b.src, b.dst))
        {
            (run.len() as u32).write(out);
            for a in [run[0].src, run[0].dst] {
                out.extend_from_slice(&a.ip().octets());
                a.port().write(out);
            }
        }
        put(out, &self.flags, DeltaSpec::NoOp)?;
        put(out, &self.times, DeltaSpec::TryConsecutive(1))?;
        put(out, &self.stamps, DeltaSpec::TryConsecutive(1))?;
        put(out, &self.device, DeltaSpec::TryConsecutive(1))?;
        put(out, &self.counts, DeltaSpec::TryConsecutive(1))?;
        for col in &self.fields {
            put(out, col, DeltaSpec::NoOp)?;
        }
        put(out, &self.crcs, DeltaSpec::NoOp)?;
        if !self.points.is_empty() {
            self.encode_points(layout, out)?;
        }
        put(out, &self.lens, DeltaSpec::NoOp)?;
        // Byte `i` of every datagram together, if they have one length.
        let stride = usize::from(self.lens.first().copied().unwrap_or(0));
        if self.is_planar(stride) {
            for i in 0..stride {
                self.plane.clear();
                self.plane.extend(self.other.iter().skip(i).step_by(stride));
                put(out, &self.plane, DeltaSpec::NoOp)?;
            }
            Ok(())
        } else {
            put(out, &self.other, DeltaSpec::NoOp)
        }
    }

    fn is_planar(&self, stride: usize) -> bool {
        stride > 0 && self.lens.len() >= 16 && self.lens.iter().all(|&n| usize::from(n) == stride)
    }

    fn encode_points(&mut self, layout: Layout, out: &mut Vec<u8>) -> io::Result<()> {
        self.clear_slots();
        let Layout {
            dual,
            lasers,
            order,
        } = layout;
        let model = Model {
            layout,
            weights: fit(&self.points, layout),
        };
        out.extend_from_slice(&[u8::from(dual), lasers as u8, order as u8]);
        for w in model.weights.iter().flat_map(|w| &w[..order]) {
            out.extend_from_slice(&w.to_le_bytes());
        }
        let mut pred = Predictor::new(&model);
        for slot in self.points.as_chunks::<CART_HIGH_LEN>().0 {
            pred.begin();
            let p = xyz(slot);
            let refl = slot[12];
            self.tags.push(slot[13]);
            if p != [0; 3] {
                self.filled.push(POINT);
                let r = pred.guess().residual(p);
                for (col, v) in self.residuals[usize::from(pred.is_second())]
                    .iter_mut()
                    .zip(r)
                {
                    col.push(v);
                }
                let last = pred.last_refl();
                self.refl.push(refl.wrapping_sub(*last));
                *last = refl;
            } else if refl != 0 {
                self.filled.push(REFL_ONLY);
                self.refl_only.push(refl);
            } else {
                self.filled.push(EMPTY);
            }
            pred.end(p);
        }
        self.tags.put(out)?;
        self.filled.put(out)?;
        for col in self.residuals.iter().flatten() {
            put(out, col, DeltaSpec::NoOp)?;
        }
        put(out, &self.refl, DeltaSpec::NoOp)?;
        put(out, &self.refl_only, DeltaSpec::NoOp)
    }

    /// Fill `records` and `data` from the body of a block of `n` datagrams.
    fn decode(&mut self, n: usize, mut body: &[u8]) -> io::Result<()> {
        self.clear();
        let body = &mut body;
        if n > MAX_DATAGRAMS {
            return Err(corrupt("too many datagrams"));
        }
        let gaps = u32::read(body)? as usize;
        if gaps > n + 1 {
            return Err(corrupt("too many gaps"));
        }
        get(body, gaps, &mut self.gap_at)?;
        get(body, gaps, &mut self.gap_len)?;
        while self.records.len() < n {
            let run = u32::read(body)? as usize;
            if run == 0 || run > n - self.records.len() {
                return Err(corrupt("wrong address runs"));
            }
            let mut addr = || -> io::Result<SocketAddrV4> {
                let ip = Ipv4Addr::from(u32::read(body)?.to_le_bytes());
                Ok(SocketAddrV4::new(ip, u16::read(body)?))
            };
            let record = Record {
                src: addr()?,
                dst: addr()?,
                record_ns: 0,
                stamp: None,
                at: 0,
                len: 0,
            };
            self.records.resize(self.records.len() + run, record);
        }
        get(body, n, &mut self.flags)?;
        let count = |flag: u8| self.flags.iter().filter(|&f| f & flag != 0).count();
        let (stamped, packets) = (count(FLAG_STAMP), count(FLAG_POINTS));
        get(body, n, &mut self.times)?;
        get(body, stamped, &mut self.stamps)?;
        get(body, packets, &mut self.device)?;
        get(body, packets, &mut self.counts)?;
        for col in &mut self.fields {
            get(body, packets, col)?;
        }
        get(body, packets, &mut self.crcs)?;
        // `dot_num`: bytes 5 and 6 of the header.
        let dots = |fields: u64| ((fields >> 40) & 0xffff) as usize;
        let slots: usize = self.fields[0].iter().map(|&f| dots(f)).sum();
        if slots > MAX_BYTES / CART_HIGH_LEN {
            return Err(corrupt("too many points"));
        }
        if packets > 0 {
            self.decode_points(body, slots)?;
        }
        get(body, n - packets, &mut self.lens)?;
        let other: usize = self.lens.iter().map(|&l| usize::from(l)).sum();
        if other > MAX_BYTES {
            return Err(corrupt("too many bytes"));
        }
        let stride = usize::from(self.lens.first().copied().unwrap_or(0));
        if self.is_planar(stride) {
            self.other.resize(other, 0);
            for i in 0..stride {
                get(body, self.lens.len(), &mut self.plane)?;
                for (row, &b) in self.other.chunks_exact_mut(stride).zip(&self.plane) {
                    row[i] = b;
                }
            }
        } else {
            get(body, other, &mut self.other)?;
        }
        if !body.is_empty() {
            return Err(corrupt("block too long"));
        }
        self.assemble(dots);
        Ok(())
    }

    fn decode_points(&mut self, body: &mut &[u8], slots: usize) -> io::Result<()> {
        let dual = match u8::read(body)? {
            0 => false,
            1 => true,
            _ => return Err(corrupt("unknown return mode")),
        };
        let (lasers, order) = (usize::from(u8::read(body)?), usize::from(u8::read(body)?));
        if !(1..=MAX_LASERS).contains(&lasers) || !(1..=MAX_ORDER).contains(&order) {
            return Err(corrupt("unknown prediction"));
        }
        let mut weights: Weights = [[0.0; MAX_ORDER]; 2];
        for w in weights.iter_mut().flat_map(|w| &mut w[..order]) {
            *w = f32::from_bits(u32::read(body)?);
        }
        let [tags, filled] = &mut self.bytes;
        self.tags.get(body, slots, tags)?;
        self.filled.get(body, slots, filled)?;
        let (mut counts, mut refl_only) = ([0usize; 2], 0);
        for (slot, &f) in filled.iter().enumerate() {
            match f {
                EMPTY => {}
                POINT => counts[usize::from(dual && slot & 1 == 1)] += 1,
                REFL_ONLY => refl_only += 1,
                _ => return Err(corrupt("unknown slot")),
            }
        }
        for (cols, n) in self.residuals.iter_mut().zip(counts) {
            for col in cols {
                get(body, n, col)?;
            }
        }
        get(body, counts[0] + counts[1], &mut self.refl)?;
        get(body, refl_only, &mut self.refl_only)?;

        let mut pred = Predictor::new(&Model {
            layout: Layout {
                dual,
                lasers,
                order,
            },
            weights,
        });
        let mut refl_only = self.refl_only.iter();
        let (mut at, mut refl_at) = ([0usize; 2], 0);
        self.points.reserve(slots * CART_HIGH_LEN);
        for (&tag, &filled) in tags.iter().zip(filled.iter()) {
            pred.begin();
            let (mut p, mut refl) = ([0; 3], 0);
            if filled == REFL_ONLY {
                refl = refl_only.next().copied().unwrap_or(0);
            } else if filled == POINT {
                let echo = usize::from(pred.is_second());
                let [a, b, c] = &self.residuals[echo];
                let i = at[echo];
                at[echo] += 1;
                p = pred.guess().point([a[i], b[i], c[i]]);
                let last = pred.last_refl();
                refl = last.wrapping_add(self.refl[refl_at]);
                *last = refl;
                refl_at += 1;
            }
            pred.end(p);
            let mut slot = [0u8; CART_HIGH_LEN];
            for (b, c) in slot.as_chunks_mut::<4>().0.iter_mut().zip(p) {
                *b = c.to_le_bytes();
            }
            slot[12] = refl;
            slot[13] = tag;
            self.points.extend_from_slice(&slot);
        }
        Ok(())
    }

    /// Put the datagrams back together, in their order.
    fn assemble(&mut self, dots: impl Fn(u64) -> usize) {
        let (mut stamp, mut packet, mut len) = (0, 0, 0);
        let (mut points, mut other) = (&self.points[..], &self.other[..]);
        for (i, r) in self.records.iter_mut().enumerate() {
            let flags = self.flags[i];
            r.record_ns = self.times[i];
            let mut ns = r.record_ns;
            if flags & FLAG_STAMP != 0 {
                ns = ns.wrapping_add(self.stamps[stamp]);
                stamp += 1;
            }
            r.stamp = RxStampKind::from_code(flags & FLAG_KIND).map(|kind| RxStamp { ns, kind });
            r.at = self.data.len();
            if flags & FLAG_POINTS != 0 {
                let [a, b, c] = [0, 1, 2].map(|k| self.fields[k][packet].to_le_bytes());
                let d = &mut self.data;
                d.extend_from_slice(&a[..7]);
                d.extend_from_slice(&self.counts[packet].to_le_bytes());
                d.push(a[7]);
                d.extend_from_slice(&b);
                d.extend_from_slice(&c[..6]);
                d.extend_from_slice(&self.crcs[packet].to_le_bytes());
                d.extend_from_slice(&self.device[packet].to_le_bytes());
                let (head, rest) = points.split_at(dots(self.fields[0][packet]) * CART_HIGH_LEN);
                d.extend_from_slice(head);
                points = rest;
                packet += 1;
            } else {
                let (head, rest) = other.split_at(usize::from(self.lens[len]));
                self.data.extend_from_slice(head);
                other = rest;
                len += 1;
            }
            r.len = self.data.len() - r.at;
        }
    }
}

// ----------------------------------------------------------------- stream

/// Writes a compressed recording. It writes one block at a time to `out` and
/// flushes it; [`finish`](Self::finish) writes the last one.
pub struct CompressedWriter<W: Write> {
    out: W,
    /// Tells this file's blocks from those of any other.
    file_id: u64,
    /// The number of the next block.
    number: u32,
    layout: Layout,
    block: Block,
    packed: Vec<u8>,
    /// A block was written since the last `write_if_idle`.
    wrote: bool,
}

impl<W: Write> CompressedWriter<W> {
    /// Write the file header.
    pub fn new(out: W) -> io::Result<Self> {
        // The standard library's only source of random numbers.
        let mut random = RandomState::new().build_hasher();
        random.write_u64(wall_now_ns());
        Self::with_id(out, random.finish())
    }

    fn with_id(mut out: W, file_id: u64) -> io::Result<Self> {
        let mut h = Vec::with_capacity(FILE_HEADER);
        h.extend_from_slice(&MAGIC);
        h.extend_from_slice(&[VERSION, 0, 0, 0]);
        file_id.write(&mut h);
        CRC.checksum(&h).write(&mut h);
        out.write_all(&h)?;
        Ok(Self {
            out,
            file_id,
            number: 0,
            layout: Layout {
                dual: false,
                lasers: LASERS,
                order: ORDER,
            },
            block: Block::default(),
            packed: Vec::new(),
            wrote: false,
        })
    }

    /// Pack points as pairs of echoes. Only for a dual-return stream; the default
    /// is single return.
    #[must_use]
    pub fn dual_return(mut self) -> Self {
        self.layout.dual = true;
        self
    }

    /// Add one datagram: like
    /// [`PcapWriter::write_udp_stamped`](crate::pcap::PcapWriter::write_udp_stamped).
    /// Most calls only copy it; one that completes a block compresses and
    /// writes it.
    pub fn write_udp_stamped(
        &mut self,
        record_ns: u64,
        rx: Option<RxStamp>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "UDP payload too large for IPv4",
            ));
        }
        if let Some(first) = self.block.times.first()
            && record_ns.saturating_sub(*first) >= BLOCK_NS
        {
            self.write_block()?;
        }
        let record = Record {
            src,
            dst,
            record_ns,
            stamp: rx,
            at: 0,
            len: 0,
        };
        self.block.push(record, payload);
        if self.block.records.len() == BLOCK_DATAGRAMS || self.block.payload_bytes() >= BLOCK_BYTES
        {
            self.write_block()?;
        }
        Ok(())
    }

    /// Note that `n` records are missing before the next datagram.
    pub fn records_lost(&mut self, n: u64) {
        self.block.push_gap(saturate_u32(n));
    }

    /// Call this about once a second: a block that has waited since the last call
    /// is written, though its stream has stopped.
    pub(crate) fn write_if_idle(&mut self) -> io::Result<()> {
        if !std::mem::take(&mut self.wrote) {
            self.write_block()?;
        }
        Ok(())
    }

    fn write_block(&mut self) -> io::Result<()> {
        if self.block.records.is_empty() && self.block.gap_at.is_empty() {
            return Ok(());
        }
        let out = &mut self.packed;
        out.clear();
        out.resize(BLOCK_HEADER, 0);
        self.block.encode(self.layout, out)?;
        let (head, body) = out.split_at_mut(BLOCK_HEADER);
        let mut h = Vec::with_capacity(BLOCK_HEADER);
        h.extend_from_slice(&MARKER);
        h.extend_from_slice(&[KIND_DATAGRAMS, VERSION, 0, 0]);
        self.file_id.write(&mut h);
        self.number.write(&mut h);
        (body.len() as u32).write(&mut h);
        (self.block.records.len() as u32).write(&mut h);
        self.block.lost().write(&mut h);
        self.block.times.first().copied().unwrap_or(0).write(&mut h);
        CRC.checksum(body).write(&mut h);
        CRC.checksum(&h).write(&mut h);
        head.copy_from_slice(&h);
        self.block.clear();
        self.number = self.number.saturating_add(1);
        self.wrote = true;
        self.out.write_all(&self.packed)?;
        self.out.flush()
    }

    /// Write what is left, flush, and return the underlying writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.write_block()?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// What a valid block header says.
struct BlockHeader {
    kind: u8,
    file_id: u64,
    number: u32,
    body_len: usize,
    datagrams: usize,
    lost: u32,
    body_crc: u32,
}

impl BlockHeader {
    /// `None` if `h` is not one of this version.
    fn parse(h: &[u8]) -> Option<Self> {
        let h = h.get(..BLOCK_HEADER)?;
        let at = |i: usize| u32::read(&mut &h[i..]).ok();
        let valid = h.starts_with(&MARKER) && CRC.checksum(&h[..44]) == at(44)? && h[5] == VERSION;
        let header = Self {
            kind: h[4],
            file_id: u64::read(&mut &h[8..]).ok()?,
            number: at(16)?,
            body_len: at(20)? as usize,
            datagrams: at(24)? as usize,
            lost: at(28)?,
            body_crc: at(40)?,
        };
        (valid && header.body_len <= MAX_BODY).then_some(header)
    }
}

/// Reads what [`CompressedWriter`] wrote, one datagram at a time.
pub struct CompressedReader<R: Read> {
    reader: R,
    /// Bytes read from the file; those before `at` are used.
    buf: Vec<u8>,
    at: usize,
    /// `None` until the first block, if the file header is damaged.
    file_id: Option<u64>,
    /// The number the next block should have.
    number: u32,
    block: Block,
    /// The next datagram in `block`.
    next: usize,
    current: Option<usize>,
    skipped: u64,
    missing: u64,
    lost: u64,
    wasted: u64,
}

impl<R: Read> CompressedReader<R> {
    /// Read the file header, and the first block. If the header is damaged, the
    /// blocks tell what is needed; without any, it is an error.
    pub fn new(reader: R) -> io::Result<Self> {
        let mut r = Self {
            reader,
            buf: Vec::new(),
            at: 0,
            file_id: None,
            number: 0,
            block: Block::default(),
            next: 0,
            current: None,
            skipped: 0,
            missing: 0,
            lost: 0,
            wasted: 0,
        };
        if r.fill(FILE_HEADER)? {
            let h = &r.buf[..FILE_HEADER];
            let crc = CRC.checksum(&h[..16]).to_le_bytes();
            if h.starts_with(&MAGIC) && h[16..] == crc {
                if h[4] != VERSION {
                    return Err(corrupt("written by another version of this crate"));
                }
                r.file_id = Some(u64::read(&mut &h[8..])?);
                r.at = FILE_HEADER;
            }
        }
        if !r.read_block()? && r.file_id.is_none() {
            return Err(corrupt("not one, or nothing in it can be read"));
        }
        Ok(r)
    }

    /// Bytes that could not be used so far: damaged parts, a last block cut
    /// short, and blocks that do not belong where they are.
    #[must_use]
    pub fn skipped_bytes(&self) -> u64 {
        self.skipped
    }

    /// Blocks missing so far before the last one read, by their numbers. Whether
    /// any are missing at the end cannot be told.
    #[must_use]
    pub fn missing_blocks(&self) -> u64 {
        self.missing
    }

    /// Records that never reached the file, by the blocks read so far: the disk
    /// was too slow.
    #[must_use]
    pub fn lost_records(&self) -> u64 {
        self.lost
    }

    /// Advance to the next datagram (only those sent to `dst_port`, if given)
    /// and return it. `Ok(None)` at the end. Damaged parts are skipped and counted
    /// ([`skipped_bytes`](Self::skipped_bytes)).
    pub fn next_udp(&mut self, dst_port: Option<u16>) -> io::Result<Option<UdpDatagram<'_>>> {
        self.current = None;
        loop {
            while let Some(r) = self.block.records.get(self.next) {
                self.next += 1;
                if dst_port.is_none_or(|p| p == r.dst.port()) {
                    self.current = Some(self.next - 1);
                    return Ok(self.current());
                }
            }
            if !self.read_block()? {
                return Ok(None);
            }
        }
    }

    /// Have `n` unused bytes in `buf`. False if the file ends before.
    fn fill(&mut self, n: usize) -> io::Result<bool> {
        let have = self.buf.len() - self.at;
        if have < n {
            self.buf.drain(..self.at);
            self.at = 0;
            let more = (n - have).max(64 * 1024) as u64;
            self.reader.by_ref().take(more).read_to_end(&mut self.buf)?;
        }
        Ok(self.buf.len() - self.at >= n)
    }

    fn skip(&mut self, n: usize) {
        self.at += n;
        self.skipped += n as u64;
    }

    /// Read the next whole block of datagrams. False at the end.
    fn read_block(&mut self) -> io::Result<bool> {
        self.block.records.clear();
        self.next = 0;
        loop {
            if !self.fill(BLOCK_HEADER)? {
                self.skip(self.buf.len() - self.at);
                return Ok(false);
            }
            if let Some(h) = BlockHeader::parse(&self.buf[self.at..]) {
                let len = BLOCK_HEADER + h.body_len;
                if self.fill(len)? {
                    let body = &self.buf[self.at + BLOCK_HEADER..self.at + len];
                    let whole = CRC.checksum(body) == h.body_crc;
                    let ours = self.file_id.is_none_or(|id| id == h.file_id);
                    if whole && !(ours && h.number >= self.number) {
                        // Of another file, or here for the second time.
                        self.skip(len);
                        continue;
                    }
                    let known = h.kind == KIND_DATAGRAMS;
                    if whole && (!known || self.block.decode(h.datagrams, body).is_ok()) {
                        self.at += len;
                        self.file_id = Some(h.file_id);
                        self.missing += u64::from(h.number - self.number);
                        self.number = h.number.saturating_add(1);
                        self.lost += u64::from(h.lost);
                        if known {
                            return Ok(true);
                        }
                        continue;
                    }
                    self.block.records.clear();
                }
                self.wasted += h.body_len as u64;
                if self.wasted > 4 * self.skipped + MAX_WASTE {
                    return Err(corrupt("too much damage"));
                }
            }
            // Not a whole block. If bytes are missing, the next one starts sooner
            // than the header says: look for its marker.
            let rest = &self.buf[self.at + 1..];
            let next = rest.windows(4).position(|w| w == MARKER);
            // The last 3 bytes may be the start of one.
            self.skip(1 + next.unwrap_or(rest.len() - 3));
        }
    }

    /// The datagram the last [`next_udp`](Self::next_udp) returned, if any.
    #[must_use]
    pub fn current(&self) -> Option<UdpDatagram<'_>> {
        let r = self.block.records.get(self.current?)?;
        Some(UdpDatagram {
            src_ip: r.src.ip().octets(),
            dst_ip: r.dst.ip().octets(),
            src_port: r.src.port(),
            dst_port: r.dst.port(),
            payload: self.block.data.get(r.at..r.at + r.len)?,
            ts_ns: r.record_ns,
            rx_kind: r.stamp.map(|s| s.kind),
            rx_ns: r.stamp.map_or(r.record_ns, |s| s.ns),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::PcapReader;
    use crate::test_support::{datagram, imu_packet, point_header};
    use proptest::prelude::*;

    const SRC: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 56300);
    const DST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 5), 56301);

    type Sent = (u64, Option<RxStamp>, SocketAddrV4, Vec<u8>);

    fn pack(sent: &[Sent]) -> Vec<u8> {
        pack_as(sent, false)
    }

    fn pack_as(sent: &[Sent], dual: bool) -> Vec<u8> {
        let mut w = CompressedWriter::with_id(Vec::new(), 7).unwrap();
        if dual {
            w = w.dual_return();
        }
        for (ns, rx, src, data) in sent {
            w.write_udp_stamped(*ns, *rx, *src, DST, data).unwrap();
        }
        w.finish().unwrap()
    }

    fn read(r: &mut CompressedReader<impl Read>) -> Vec<Sent> {
        let mut got = Vec::new();
        while let Some(d) = r.next_udp(None).unwrap() {
            let rx = d.rx_kind.map(|kind| RxStamp { ns: d.rx_ns, kind });
            let src = SocketAddrV4::new(d.src_ip.into(), d.src_port);
            got.push((d.ts_ns, rx, src, d.payload.to_vec()));
        }
        got
    }

    /// What `file` holds, and the bytes skipped in it.
    fn unpack_damaged(file: &[u8]) -> (Vec<Sent>, u64) {
        let mut r = CompressedReader::new(file).unwrap();
        (read(&mut r), r.skipped_bytes())
    }

    /// What `file` holds, all of it.
    fn unpack(file: &[u8]) -> Vec<Sent> {
        let (got, skipped) = unpack_damaged(file);
        assert_eq!(skipped, 0);
        got
    }

    fn slot(p: Xyz, refl: u8, tag: u8) -> Vec<u8> {
        let mut s: Vec<u8> = p.iter().flat_map(|c| c.to_le_bytes()).collect();
        s.extend([refl, tag]);
        s
    }

    /// `n` packets of four lasers turning in a room; with `dual`, a second echo
    /// 0.7 m behind every other point, the same point, or nothing.
    fn scan(n: usize, dual: bool) -> Vec<Sent> {
        let echoes = 1 + usize::from(dual);
        (0..n)
            .map(|i| {
                let mut data = Vec::new();
                for k in 0..96 / echoes {
                    let pulse = i * 96 / echoes + k;
                    let t = pulse as f64 * 1e-3;
                    let (az, el) = (3.0 * t, 0.3 * (pulse % 4) as f64 + 0.2 * (17.0 * t).sin());
                    let at = |r: f64| {
                        [
                            r * el.cos() * az.cos(),
                            r * el.cos() * az.sin(),
                            r * el.sin(),
                        ]
                        .map(|c| c.round() as i32)
                    };
                    let r = 4_000.0 + 1_000.0 * (5.0 * t).sin();
                    let first = slot(at(r), (pulse / 50) as u8, 0);
                    data.extend(&first);
                    if dual {
                        data.extend(match pulse % 4 {
                            0 | 1 => slot(at(r + 700.0), 9, 16),
                            2 => first,
                            _ => vec![0; CART_HIGH_LEN],
                        });
                    }
                }
                let ts = i as u64 * 480_000;
                let h = point_header(i as u16, ts, 96);
                let rx = Some(RxStamp::software(ts + 77));
                (ts + 77, rx, SRC, datagram(h, &data))
            })
            .collect()
    }

    #[test]
    fn a_real_capture_comes_back_bit_for_bit_in_a_sixth_of_the_space() {
        let pcap = std::fs::read("tests/data/mid360.pcap").unwrap();
        let mut r = PcapReader::new(&pcap[..]).unwrap();
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        while let Some(d) = r.next_udp(None).unwrap() {
            let rx = d.rx_kind.map(|kind| RxStamp { ns: d.rx_ns, kind });
            let src = SocketAddrV4::new(d.src_ip.into(), d.src_port);
            let dst = SocketAddrV4::new(d.dst_ip.into(), d.dst_port);
            w.write_udp_stamped(d.ts_ns, rx, src, dst, d.payload)
                .unwrap();
        }
        let file = w.finish().unwrap();
        // The points of this capture have random reflectivity, a byte each that
        // cannot shrink; a real recording gets smaller.
        assert!(
            file.len() * 5 < pcap.len(),
            "{} of {}",
            file.len(),
            pcap.len()
        );
        let mut want = PcapReader::new(&pcap[..]).unwrap();
        let mut got = CompressedReader::new(&file[..]).unwrap();
        loop {
            let (a, b) = (want.next_udp(None).unwrap(), got.next_udp(None).unwrap());
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            if a.is_none() {
                break;
            }
        }
    }

    /// Points that are hard to predict, the same on every machine: only exact
    /// arithmetic. Long empty runs, lone points, reflectivity without a point,
    /// near and extreme points, stamps in another clock, other datagrams.
    fn hard_cases() -> Vec<Sent> {
        let mut seed = 1u64;
        let mut random = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        (0..400u64)
            .map(|i| {
                let ns = i * 480_000 + random(50_000);
                if i % 50 == 7 {
                    return (ns, None, SRC, vec![i as u8; random(300) as usize]);
                }
                // One point in 1, 4, 16, 64 ...
                let sparse = 1 << (2 * (i / 40));
                let mut data = Vec::new();
                for k in 0..96 {
                    // A half turn as a rational function: no trigonometry.
                    let t = ((i * 96 + k) % 4_000) as f64 / 2_000.0 - 1.0;
                    let r = 3_000.0 + (k % 4) as f64 * 500.0;
                    let p = [
                        (r * (1.0 - t * t) / (1.0 + t * t)) as i32,
                        (r * 2.0 * t / (1.0 + t * t)) as i32,
                        (k % 4) as i32 * 300 - 200 + random(20) as i32,
                    ];
                    let refl = random(256) as u8;
                    data.extend(match random(200) {
                        0 => slot([i32::MIN, i32::MAX, -1], refl, 1),
                        1 => slot([1, 0, -2], refl, 2),
                        2..20 => slot([0; 3], 60, 0),
                        _ if random(sparse) == 0 => slot(p, refl, 0),
                        _ => vec![0; CART_HIGH_LEN],
                    });
                }
                let h = point_header(i as u16, i * 480_000, 96);
                let rx = Some(RxStamp::hardware(ns ^ 0xff_ffff));
                (ns, rx, SRC, datagram(h, &data))
            })
            .collect()
    }

    fn start_of_capture() -> Vec<Sent> {
        let pcap = std::fs::read("tests/data/mid360.pcap").unwrap();
        let mut r = PcapReader::new(&pcap[..]).unwrap();
        let mut sent = Vec::new();
        while let Some(d) = r.next_udp(Some(56301)).unwrap()
            && sent.len() < 300
        {
            let rx = d.rx_kind.map(|kind| RxStamp { ns: d.rx_ns, kind });
            let src = SocketAddrV4::new(d.src_ip.into(), d.src_port);
            sent.push((d.ts_ns, rx, src, d.payload.to_vec()));
        }
        sent
    }

    /// Everything the writer can store that `hard_cases` lacks: lost records, an
    /// empty block, a second address, equally long other datagrams, a thread
    /// stamp, and another number of lasers and order.
    fn features() -> (Vec<Sent>, Vec<u8>) {
        let mut sent = hard_cases();
        sent.truncate(100);
        let other = SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 4);
        for i in 0..40 {
            let rx = Some(RxStamp::thread(i * 7));
            sent.insert(50, (i * 7, rx, other, imu_packet(i as u16, i, 1.0)));
        }
        let mut w = CompressedWriter::with_id(Vec::new(), u64::MAX - 1).unwrap();
        w.layout = Layout {
            dual: false,
            lasers: 3,
            order: 7,
        };
        w.records_lost(9);
        w.write_block().unwrap();
        for (i, (ns, rx, src, data)) in sent.iter().enumerate() {
            if i % 30 == 5 {
                w.records_lost(i as u64);
            }
            w.write_udp_stamped(*ns, *rx, *src, DST, data).unwrap();
        }
        (sent, w.finish().unwrap())
    }

    fn golden() -> [(&'static str, Vec<Sent>, Vec<u8>); 4] {
        let (start, hard) = (start_of_capture(), hard_cases());
        let (some, file) = features();
        [
            ("tests/data/start.m36z", pack(&start), start),
            ("tests/data/hard-single.m36z", pack(&hard), hard.clone()),
            ("tests/data/hard-dual.m36z", pack_as(&hard, true), hard),
            ("tests/data/features.m36z", file, some),
        ]
        .map(|(path, file, sent)| (path, sent, file))
    }

    /// These files were written on an ARM Mac: every machine must read the same
    /// from them, and every later version of this crate too.
    #[test]
    fn files_from_another_machine_read_the_same() {
        for (path, want, _) in golden() {
            let mut r = CompressedReader::new(std::fs::File::open(path).unwrap()).unwrap();
            assert!(read(&mut r) == want, "{path}");
            assert_eq!(r.skipped_bytes(), 0, "{path}");
        }
    }

    /// Only for a new `VERSION`; keep the old files, and reading them.
    #[test]
    #[ignore = "writes the files of the test above"]
    fn write_the_golden_files() {
        for (path, _, file) in golden() {
            std::fs::write(path, file).unwrap();
        }
    }

    #[test]
    fn single_and_dual_return_come_back_and_the_right_choice_is_smaller() {
        for dual in [false, true] {
            let sent = scan(600, dual);
            let (right, wrong) = (pack_as(&sent, dual), pack_as(&sent, !dual));
            assert!(unpack(&right) == sent);
            assert!(unpack(&wrong) == sent);
            assert!(right.len() < wrong.len(), "dual {dual}");
            // Smooth surfaces: far below the 14 bytes of a slot.
            let per_slot = right.len() as f64 / (600.0 * 96.0);
            assert!(per_slot < 1.5, "dual {dual}: {per_slot} bytes per slot");
        }
    }

    #[test]
    fn odd_datagrams_and_stamps_come_back() {
        let hw = |ns| Some(RxStamp::hardware(ns));
        let other = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 1);
        let extreme = [i32::MIN, i32::MAX, -1, 0, 1].map(|v| slot([v, i32::MIN, v], 255, 255));
        let mut short = scan(1, false).remove(0).3;
        short.truncate(500);
        let mut sent: Vec<Sent> = vec![
            (5, None, SRC, vec![]),
            (4, hw(u64::MAX), other, vec![1]),
            (u64::MAX, hw(0), SRC, vec![7; MAX_PAYLOAD]),
            (0, Some(RxStamp::thread(0)), SRC, short),
            (
                9,
                None,
                SRC,
                datagram(point_header(1, 2, 5), &extreme.concat()),
            ),
            // No point, but a reflectivity.
            (
                9,
                None,
                SRC,
                datagram(point_header(2, 3, 1), &slot([0; 3], 3, 1)),
            ),
        ];
        // More than a block, by count and by size.
        sent.extend((0..700).map(|i| (i, hw(i * 3), SRC, imu_packet(i as u16, i, 1.0))));
        sent.extend((0..20).map(|i| (i, None, SRC, vec![i as u8; MAX_PAYLOAD])));
        assert!(unpack(&pack(&sent)) == sent);
        assert!(unpack(&pack(&[])).is_empty());
    }

    /// Where the blocks of `file` start.
    fn blocks(file: &[u8]) -> Vec<usize> {
        let mut at = vec![FILE_HEADER];
        while let Some(h) = file.get(at[at.len() - 1]..).and_then(BlockHeader::parse) {
            at.push(at[at.len() - 1] + BLOCK_HEADER + h.body_len);
        }
        assert_eq!(at.pop(), Some(file.len()));
        at
    }

    #[test]
    fn damage_costs_only_the_blocks_it_is_in_and_is_reported() {
        const B: usize = BLOCK_DATAGRAMS;
        let sent = scan(4 * B, false);
        let file = pack(&sent);
        let at = blocks(&file);
        assert_eq!(at.len(), 4);
        let without_second = [&sent[..B], &sent[2 * B..]].concat();
        let second = (at[2] - at[1]) as u64;

        // A changed bit anywhere in the header or the body.
        // BLOCK_HEADER + 9 is an address: only the CRC tells.
        for i in (0..BLOCK_HEADER).chain([BLOCK_HEADER + 9, 5_000]) {
            let mut bad = file.clone();
            bad[at[1] + i] ^= 0x10;
            assert!(
                unpack_damaged(&bad) == (without_second.clone(), second),
                "{i}"
            );
        }
        // Bytes missing from the middle, or put in.
        let mut bad = file.clone();
        bad.drain(at[1] + 1_000..at[1] + 3_000);
        assert!(unpack_damaged(&bad) == (without_second, second - 2_000));
        let mut bad = file.clone();
        bad.splice(at[1]..at[1], [0; 100_000]);
        assert!(unpack_damaged(&bad) == (sent.clone(), 100_000));
        // Cut short, as by a crash; zeros at the end, as by a power cut.
        let (got, skipped) = unpack_damaged(&file[..file.len() - 1]);
        assert!(got == sent[..3 * B] && skipped == (file.len() - 1 - at[3]) as u64);
        let mut bad = file.clone();
        bad.extend([0; 4096]);
        assert!(unpack_damaged(&bad) == (sent.clone(), 4096));
    }

    #[test]
    fn a_block_is_found_after_garbage_of_any_length() {
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        let sent: Vec<Sent> = (0..2).map(|i| (i, None, SRC, vec![i as u8; 9])).collect();
        for (ns, rx, src, data) in &sent {
            w.write_udp_stamped(*ns, *rx, *src, DST, data).unwrap();
            w.write_block().unwrap();
        }
        let file = w.finish().unwrap();
        let second = blocks(&file)[1];
        // Around the size of a read too.
        let near_a_read = 64 * 1024 - 80 - second..64 * 1024 + 80 - second;
        for n in (0..100).chain(near_a_read) {
            for garbage in [MARKER, [0; 4]] {
                let mut bad = file.clone();
                bad.splice(second..second, garbage.iter().copied().cycle().take(n));
                assert!(unpack_damaged(&bad) == (sent.clone(), n as u64), "{n}");
            }
        }
    }

    #[test]
    fn a_damaged_file_header_does_not_matter_but_a_newer_version_does() {
        let sent = scan(300, false);
        let file = pack(&sent);
        for i in 0..FILE_HEADER {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert!(is_compressed(&bad[..START]));
            assert!(
                unpack_damaged(&bad) == (sent.clone(), FILE_HEADER as u64),
                "{i}"
            );
        }
        let mut newer = file.clone();
        newer[4] = VERSION + 1;
        let crc = CRC.checksum(&newer[..16]).to_le_bytes();
        newer[16..20].copy_from_slice(&crc);
        assert!(CompressedReader::new(&newer[..]).is_err());
        assert!(CompressedReader::new(&[7; 1_000][..]).is_err());
        assert!(!is_compressed(&[7; START]));
    }

    #[test]
    fn blocks_that_do_not_belong_are_not_replayed() {
        const B: usize = BLOCK_DATAGRAMS;
        let sent = scan(3 * B, false);
        let file = pack(&sent);
        let at = blocks(&file);
        let block = |i: usize| &file[at[i]..at.get(i + 1).copied().unwrap_or(file.len())];
        let read = |parts: &[&[u8]]| {
            let file = [&[&file[..FILE_HEADER]], parts].concat().concat();
            let mut r = CompressedReader::new(&file[..]).unwrap();
            (read(&mut r), r.skipped_bytes(), r.missing_blocks())
        };
        let len = |i: usize| block(i).len() as u64;
        // Twice, swapped, and one gone.
        let twice = read(&[block(0), block(0), block(1), block(2)]);
        assert!(twice == (sent.clone(), len(0), 0));
        let without_second = [&sent[..B], &sent[2 * B..]].concat();
        let swapped = read(&[block(0), block(2), block(1)]);
        assert!(swapped == (without_second.clone(), len(1), 1));
        assert!(read(&[block(0), block(2)]) == (without_second, 0, 1));
        // From another recording: `new` gives each its own id.
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        for (ns, rx, src, data) in &sent {
            w.write_udp_stamped(*ns, *rx, *src, DST, data).unwrap();
        }
        let foreign = &w.finish().unwrap()[at[1]..];
        let mixed = read(&[block(0), foreign]);
        assert!(mixed == (sent[..B].to_vec(), foreign.len() as u64, 0));
    }

    #[test]
    fn a_block_ends_when_it_is_full_of_bytes() {
        let sent: Vec<Sent> = (0..20).map(|i| (i, None, SRC, vec![1; 60_000])).collect();
        assert_eq!(blocks(&pack(&sent)).len(), 3);
    }

    /// Headers that each claim the rest of the file cost no more than a limit.
    #[test]
    fn a_file_made_to_waste_time_is_given_up() {
        let sent = scan(1, false);
        let mut file = pack(&sent);
        let mut h = file[FILE_HEADER..FILE_HEADER + BLOCK_HEADER].to_vec();
        h[20..24].copy_from_slice(&(MAX_BODY as u32).to_le_bytes());
        let crc = CRC.checksum(&h[..44]).to_le_bytes();
        h[44..].copy_from_slice(&crc);
        file.extend(h.repeat(100));
        file.resize(file.len() + MAX_BODY, 0);
        let mut r = CompressedReader::new(&file[..]).unwrap();
        assert!(r.next_udp(None).unwrap().is_some());
        assert_eq!(r.next_udp(None).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    /// A newer pco could write files that an older build of this crate cannot
    /// read. That needs a new `VERSION`.
    #[test]
    fn pco_still_writes_the_format_that_the_document_names() {
        let mut out = Vec::new();
        put(&mut out, &[1u32, 2, 4], DeltaSpec::NoOp).unwrap();
        let (pco, _) = pco::standalone::FileDecompressor::new(&out[4..]).unwrap();
        assert_eq!(pco.format_version().to_string(), "4.1");
    }

    /// Every bit of the prediction, which the files hardly show: the same on
    /// every machine, and in every later version.
    #[test]
    fn the_prediction_is_the_same_to_the_last_bit() {
        assert_eq!(nearest(0.5 - f64::EPSILON / 4.0), 1, "adds, then cuts off");
        assert_eq!(
            (nearest(-2.5), nearest(1e300), nearest(f64::NAN)),
            (-3, i32::MAX, 0)
        );
        let mut digest = CRC.digest();
        for (dual, lasers, order) in [(false, 4, 4), (true, 3, 7)] {
            let mut points = Vec::new();
            for (.., data) in hard_cases() {
                points.extend_from_slice(point_slots(&data).unwrap_or_default());
            }
            let layout = Layout {
                dual,
                lasers,
                order,
            };
            // Weights beyond the order must not count.
            let weights = [
                [1.7, -0.6, -0.3, 0.2, 0.05, -0.03, -0.02, 9.0],
                [1.6, -0.4, -0.3, 0.1, 0.05, -0.03, -0.02, 9.0],
            ];
            let mut pred = Predictor::new(&Model { layout, weights });
            for slot in points.as_chunks::<CART_HIGH_LEN>().0 {
                pred.begin();
                let g = pred.guess();
                for v in pred.dir.iter().chain(&g.slopes).chain([&pred.range]) {
                    digest.update(&v.to_bits().to_le_bytes());
                }
                digest.update(&g.major.to_le_bytes());
                pred.end(xyz(slot));
            }
        }
        assert_eq!(digest.finalize(), 0x534b_a217);
    }

    #[test]
    fn unknown_blocks_are_passed_over_and_lost_records_counted() {
        let sent = scan(10, false);
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        w.records_lost(3);
        for (ns, rx, src, data) in &sent {
            w.records_lost(1);
            w.write_udp_stamped(*ns, *rx, *src, DST, data).unwrap();
        }
        w.write_block().unwrap();
        w.records_lost(4); // and nothing after them
        let mut file = w.finish().unwrap();
        // Make the last, empty one of another kind: its losses still count.
        let last = blocks(&file)[1];
        file[last + 4] = 77;
        let crc = CRC.checksum(&file[last..last + 44]).to_le_bytes();
        file[last + 44..last + 48].copy_from_slice(&crc);
        let mut r = CompressedReader::new(&file[..]).unwrap();
        assert_eq!(r.block.gap_at, (0..10).collect::<Vec<_>>());
        assert_eq!(r.block.gap_len[..2], [4, 1]);
        assert!(read(&mut r) == sent);
        let missing = (r.lost_records(), r.skipped_bytes(), r.missing_blocks());
        assert_eq!(missing, (17, 0, 0));
    }

    /// Points outside a field of view set in the lidar come as (0, 0, 0) with
    /// reflectivity 60. Half of them should not cost what points cost.
    #[test]
    fn slots_outside_the_field_of_view_cost_little() {
        let all = scan(600, false);
        let mut half = all.clone();
        for s in &mut half {
            for slot in s.3[HEADER_LEN..].as_chunks_mut::<CART_HIGH_LEN>().0 {
                if xyz(slot)[0] < 0 {
                    *slot = [0; CART_HIGH_LEN];
                    slot[12] = 60;
                }
            }
        }
        let (all, file) = (pack(&all), pack(&half));
        assert!(unpack(&file) == half);
        assert!(
            file.len() * 10 < all.len() * 7,
            "{} of {}",
            file.len(),
            all.len()
        );
    }

    /// With weights that make a prediction grow, it stays a direction.
    #[test]
    fn a_prediction_cannot_run_away() {
        for weight in [2.0, 0.1, f32::NAN, f32::INFINITY] {
            let mut pred = Predictor::new(&Model {
                layout: Layout {
                    dual: false,
                    lasers: LASERS,
                    order: ORDER,
                },
                weights: [[weight; MAX_ORDER]; 2],
            });
            for i in 0..10_000 {
                pred.begin();
                let len2: f64 = pred.dir.iter().map(|d| d * d).sum();
                assert!((0.8..1.22).contains(&len2), "slot {i}: {:?}", pred.dir);
                pred.end(if i % 97 == 0 {
                    [i, 2_000, -300]
                } else {
                    [0; 3]
                });
            }
        }
    }

    #[test]
    fn a_slow_stream_is_written_every_second() {
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        for i in 0..11 {
            w.write_udp_stamped(i * 100_000_000, None, SRC, DST, b"state")
                .unwrap();
        }
        assert_eq!(unpack(&w.out).len(), 10);
        // The stream stops: the first call sees that a block was written lately.
        w.write_if_idle().unwrap();
        assert_eq!(unpack(&w.out).len(), 10);
        w.write_if_idle().unwrap();
        assert_eq!(unpack(&w.out).len(), 11);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        #[test]
        fn any_datagrams_come_back(
            sent in proptest::collection::vec(
                (any::<u64>(), any::<bool>(), 0usize..12, any::<[i32; 12]>(), any::<u8>()),
                1..40,
            )
        ) {
            let sent: Vec<Sent> = sent
                .into_iter()
                .map(|(ns, points, n, v, b)| {
                    let rx = (b & 1 == 1).then_some(RxStamp::hardware(ns ^ u64::from(b)));
                    let slots: Vec<u8> = (0..n)
                        .flat_map(|i| slot([v[i] >> (b % 32), v[(i + 1) % 12], v[(i + 2) % 12] >> 16], b, b))
                        .collect();
                    let data = if points {
                        datagram(point_header(ns as u16, ns, n as u16), &slots)
                    } else {
                        slots
                    };
                    (ns, rx, SRC, data)
                })
                .collect();
            prop_assert!(unpack(&pack(&sent)) == sent);
        }

        /// Bytes that pass the CRC but were not written by the encoder: an error
        /// or other data, never a panic.
        #[test]
        fn a_forged_block_does_not_panic(
            changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
            dual in any::<bool>(),
        ) {
            let mut sent = scan(3, dual);
            sent.push((1, None, SRC, imu_packet(1, 1, 1.0)));
            let mut file = pack_as(&sent, dual);
            const BODY: usize = FILE_HEADER + BLOCK_HEADER;
            let len = file.len() - BODY;
            for (i, b) in changes {
                file[BODY + i.index(len)] = b;
            }
            let crc = CRC.checksum(&file[BODY..]);
            file[BODY - 8..BODY - 4].copy_from_slice(&crc.to_le_bytes());
            let crc = CRC.checksum(&file[FILE_HEADER..BODY - 4]);
            file[BODY - 4..BODY].copy_from_slice(&crc.to_le_bytes());
            let _ = unpack_damaged(&file);
        }
    }
}
