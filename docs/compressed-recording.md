# The compressed recording format, version 1

`src/compress.rs` writes and reads it. All numbers are little-endian, `f32` and `f64` too.
CRC is CRC-32/ISO-HDLC, as in zlib. What a writer must not write, a reader treats as
damage.

## File

A header, then blocks until the end of the file.

| Offset | Type | Meaning |
|---|---|---|
| 0 | 4 bytes | `M36Z` |
| 4 | `u8` | version: 1 |
| 5 | 3 bytes | 0; a reader ignores them |
| 8 | `u64` | file id: a random number |
| 16 | `u32` | CRC of bytes 0 to 15 |

If the file header is damaged, the first valid block gives the file id.

## Block

| Offset | Type | Meaning |
|---|---|---|
| 0 | 4 bytes | marker `B3 4D 36 42` |
| 4 | `u8` | kind: 1 = datagrams |
| 5 | `u8` | version: 1 |
| 6 | 2 bytes | 0; a reader ignores them |
| 8 | `u64` | file id |
| 16 | `u32` | block number: 0, 1, 2 … (after 2³² − 1 it stays) |
| 20 | `u32` | length of the body, at most 16 MiB |
| 24 | `u32` | datagrams, at most 65,536; may be 0 |
| 28 | `u32` | records lost in this block |
| 32 | `u64` | record time of the first datagram, ns since 1970, or 0 without one; only for a quick look, the body holds it too |
| 40 | `u32` | CRC of the body |
| 44 | `u32` | CRC of bytes 0 to 43 |
| 48 | | body |

A reader:

- looks for the next marker with a valid header if there is none where it expects one, or if
  the body does not fit its CRC or cannot be decoded;
- skips a block with another file id, or with a number below the one it expects (a second
  copy);
- takes a higher number to mean that blocks are missing;
- passes over a block of a kind it does not know, but counts its lost records.

No state goes from one block to the next.

## Columns

The body is made of columns. The reader knows the type and the number of values of
each. A column without values takes no bytes. Else it starts with a `u32`:

- `FFFFFFFF`: all values are equal; the value follows.
- Any other number: the length of the standalone [pco](https://github.com/pcodec/pcodec)
  file that follows, which holds the values with the type of the column. The pco format
  version is at most 4.1; a newer one needs a new version of this format.

A writer may use pco also where all values are equal.

**Runs** are bytes stored as: `u32` number of runs, a `u32` column of their lengths, a
`u8` column of their values. The lengths add up to exactly the number of values.

## Body

Let `n` be the number of datagrams.

1. Gaps, where records were lost: `u32` number of gaps, at most `n` + 1; a `u32` column: the
   index of the datagram before which records are missing (`n`: after the last one); a `u32`
   column: how many.
2. Addresses, until exactly `n` datagrams are covered: `u32` number of datagrams, source IP (4
   bytes in network order) and port (`u16`), destination IP and port.
3. `u8` × n: flags. Bits 0–1: receive stamp (0 none, 1 software, 2 hardware, 3 capture
   thread). Bit 2: the stamp is stored. Bit 3: a point packet: data type (payload byte 10) 1,
   `dot_num` (`u16`, payload bytes 5–6) at least 1, and a payload of exactly 36 + 14 ×
   `dot_num` bytes. Bits 4–7 are 0; a reader ignores them.
4. `u64` × n: record times.
5. `u64` × datagrams with bit 2: stamp − record time, wrapping. Without bit 2 the stamp
   is the record time.
6. For the point packets, columns from the 36-byte header, each the bytes in the given order as
   one little-endian number: `u64` bytes 28–35; `u16` bytes 7–8;
   `u64` bytes 0–6 and 9; `u64` bytes 10–17; `u64` bytes 18–23 and two zeros; `u32` bytes
   24–27.
7. If there are point packets, their points (below).
8. `u16` × other datagrams: payload lengths.
9. Their payloads. If there are at least 16 and all have one length above 0: a `u8` column
   for the first byte of each, one for the second, and so on. Else one `u8` column of
   all of them.

Nothing follows. The points and the other payloads of a block are at most 8 MiB each.

## Points

The slots (14 bytes: x, y, z `i32` in mm, reflectivity, tag) of all point packets of the
block, one after the other:

1. `u8` dual: 0 or 1. With 1, slots 2k and 2k + 1 are two echoes of pulse k. With 0, every
   slot is a pulse.
2. `u8` lasers (1 to 8), `u8` order (1 to 8).
3. Weights: `f32` × order for x and y, then `f32` × order for z.
4. Runs: tags.
5. Runs: what each slot holds. 0: nothing else. 1: a point. 2: only a reflectivity, with x, y
   and z 0. A reader does not check that a point is not (0, 0, 0): it then counts as no point in
   the prediction.
6. `i32` residuals of points: major, minor 1, minor 2 of single or first echoes; then the
   same three of second echoes.
7. `u8` × slots of kind 1: reflectivity − that of the last slot of kind 1 of the same laser and
   echo (at first 0), wrapping.
8. `u8` × slots of kind 2: reflectivity.

### Prediction

Pulses are numbered from 0 through all point packets of the block. Pulse k belongs to laser
k mod `lasers`. A laser remembers its last `order` directions, the
direction of its last point (all (1, 0, 0) at first), and its last two ranges r₁ (the newer) and r₂
(0 at first). All arithmetic is IEEE 754 `f64`, rounded to nearest, in the order written, sums
from left to right starting at 0, and without fused multiply-add.

For each pulse:

1. d = Σ weightᵢ × directionᵢ per axis, newest direction first.
2. If dx·dx + dy·dy + dz·dz is not within 0.81 to 1.21, or is NaN, d is the direction of the
   laser's last point.
3. r = 2 r₁ − r₂, limited to 0.9 r₁ … 1.1 r₁.
4. The major axis is the one with the largest |d|; of equal ones x before y before z. The minor
   axes are the other two, in the order x, y, z.
5. major = near(r × d_major) + residual. minor = near((d_minor ÷ d_major) × major) + residual,
   with the major just found.
   `near(v)` adds 0.5 with the sign of v and cuts off the fraction; it saturates to `i32`.
   Adding a residual wraps.
6. If the slot holds a point p: range √(x·x + y·y + z·z), direction p ÷ range. Both become the
   laser's newest. Else d, after step 2, becomes its newest direction, and the ranges and the last
   point stay.

A second echo is predicted with steps 4 and 5 from the direction and range of the first echo,
or, if that has no point, from d and r. It changes no direction or range
for later pulses.
