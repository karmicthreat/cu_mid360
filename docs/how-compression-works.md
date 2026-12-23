# How the compressed recording works

A compressed recording is about a sixth of the size of a pcap, and nothing is lost. This
page explains why that is possible for a Mid-360. The exact layout is in
[compressed-recording.md](compressed-recording.md).

![Size of the same recording: pcap 18.57 MB, gzip 8.78, zstd 6.87, xz 5.43, this format 2.76](images/size.svg)

General compressors look for repeated bytes. A point cloud has few: every coordinate is a
new number. But most of each number can be computed from the points before it, if one knows
how the lidar scans. That is what this format uses.

## The idea

1. The encoder predicts each value from what it has already stored.
2. It stores only the difference between the real value and the prediction.
3. The decoder makes the same prediction and adds the difference.

```mermaid
flowchart LR
  A[UDP packets] --> B[Block of up to<br/>256 packets]
  B --> C[Headers, times,<br/>IMU data]
  B --> D[Points, split<br/>by laser]
  D --> E[Predict each point]
  E --> F[Small differences]
  C --> G[One column<br/>per field]
  F --> G
  G --> H[pco:<br/>fewer bits]
  H --> I[Block with<br/>checksums]
```

**Why nothing is lost.** The differences are whole numbers of millimetres, and are stored
exactly. A bad prediction gives a large difference, which costs space but never accuracy.

**Why it is smaller.** A number that is usually small needs few bits. For differences with a
bell-shaped spread of σ millimetres, no code can use fewer than about log₂(σ) + 2 bits on
average. Halving the error of a prediction saves one bit per value. [pco](https://github.com/pcodec/pcodec)
gets close to that limit: it sorts the values of a column into ranges, gives frequent ranges
short codes, and stores the position inside the range as plain bits.

## What is specific to the Mid-360

### Four lasers take turns

Neighbouring points in a packet are about 2° apart. They look unrelated because four lasers
fire in turn. Points four apart belong to the same laser, and follow a smooth curve.

![Left: elevation of 96 points in the order sent, jumping up and down. Right: the same points split into four lasers, four smooth curves](images/lasers.svg)

### The beams turn steadily

Each beam is steered by turning optics, so its direction is close to a sum of a few steady
rotations. A steady rotation has a useful property. For samples x at equal time steps and an
angle ω per step:

> xₙ₊₁ = 2 cos(ω) · xₙ − xₙ₋₁

The next value is a fixed weighted sum of the two before it. A sum of two rotations needs four
past values. So the encoder predicts a direction as a weighted sum of the last four of the same
laser:

> d̂ₙ₊₁ = w₁ dₙ + w₂ dₙ₋₁ + w₃ dₙ₋₂ + w₄ dₙ₋₃

This is linear prediction, as in speech and audio coding. The weights are not constants of the
lidar. The encoder finds them for each block by least squares, and stores them in it: four for x
and y, which a turn about the vertical axis mixes, and four for z. So they follow the speed of
the motor.

![Median error of the predicted direction against the number of past directions used. Same laser only: 1.2° with one, 0.013° with two, 0.0097° with four. Without the split by laser it is still 1° with four](images/prediction-error.svg)

With four, the prediction is typically 0.01° off. That is under 2 mm at 10 m, close to the 1 mm
steps in which the lidar gives coordinates. More than four gains almost nothing.

### Only the range is hard to predict

The three coordinates of a point have only one real unknown: how far the beam went.

![Sketch: the last four directions of a laser give the next one; the last two ranges give the range](images/predict.svg)

1. The direction is predicted as above.
2. The range goes on as it changed last, by at most 10 %: r̂ = 2 r₁ − r₂.
3. The largest coordinate is stored as its difference from the prediction. This holds the news:
   range noise, and the edges of objects.
4. The decoder now knows the largest coordinate exactly. The other two follow from it and the
   direction, whatever the range was, to within a few millimetres.

Storing three coordinates one by one would pay for a jump in range three times. This pays once.

### The other fields

| Field | In the packet | Property used |
|---|---|---|
| Reflectivity | 8 bits | similar to that of the last point of the same laser |
| Tag | 8 bits | long runs of one value, stored as run lengths |
| No return | 14 zero bytes | runs of empty slots, stored as run lengths |
| Outside a set field of view | zeros with a reflectivity | its own kind of slot, so it does not disturb the prediction |
| Packet number, lidar time | 10 bytes a packet | grow by nearly equal steps |
| IMU packets | 60 bytes | all one length: byte 1 of all packets together, then byte 2, … |

## Where the bytes go

![Share of the compressed bytes: largest coordinate 40 %, second 12 %, third 10 %, reflectivity 25 %, tags and slot kinds 6 %, IMU 2 %, headers and times 2 %, block and column headers 2 %](images/bytes.svg)

| For each point slot | In the packet | Compressed, on average |
|---|---|---|
| x, y, z | 96 bits | 11.2 bits |
| Reflectivity | 8 bits | 4.5 bits |
| Tag, and what the slot holds | 8 bits | 1.2 bits |
| **Total** | **112 bits** | **16.9 bits** |

What is left is mostly noise in range and reflectivity. Noise cannot be predicted, so a lossless
format cannot become much smaller than this.

## Blocks

A block holds up to 256 packets, about 0.12 s of points, and needs no other block. So a crash
or a damaged part of the file costs only the blocks it touches. Smaller blocks would lose less,
but the weights and the code tables of each would take more of the file.

The decoder must repeat the prediction to the last bit, on any computer. So the arithmetic uses
only operations that IEEE 754 defines exactly, in a fixed order, and no sine or cosine. Tests
decode files from an ARM computer on x86-64.

## Compared with other formats

### Measured

The points of the same recording, without packet headers and IMU: 1,230,048 slots of 14 bytes,
in the order the lidar sends them. Every row keeps x, y, z to the millimetre, reflectivity, tag,
empty slots and the order of the points.

| Format | Size | Smaller by | Time, one core |
|---|---|---|---|
| None | 17.22 MB | 1.0× | |
| gzip -9 | 8.29 MB | 2.1× | |
| Cloudini, 1 mm, LZ4 | 8.36 MB | 2.1× | 18 ms |
| Cloudini, 1 mm, zstd | 6.90 MB | 2.5× | 22 ms |
| zstd -19 | 6.24 MB | 2.8× | |
| LAZ | 5.47 MB | 3.1× | 0.10 s |
| xz -6 | 4.53 MB | 3.8× | |
| LAZ, told which laser each point is from | 4.46 MB | 3.9× | 0.12 s |
| **This format** | **2.64 MB** | **6.5×** | **about 0.07 s** |

- LAZ is the `laz` crate 0.14.0, point format 0. In the last LAZ row it is point format 6 with the
  laser as scanner channel, for which LAZ keeps separate predictions.
- Cloudini is the Rust version in the `cloudini` crate 0.4.0. It takes metres as `f32`: every
  value came back the same to the millimetre, but not every `f32` bit for bit.
- The size of this format includes all block and column headers of the recording. Its time
  includes reading the pcap and packing the IMU data. It is the only one here that was tuned on a
  recording of this lidar.
- Times are from an Apple laptop, for 6.2 s of data.

### By design

Not measured here, except LAZ and Cloudini. "–" means that the sources below do not say.

| Format | Made for | How it works | Lossless | Keeps the packets |
|---|---|---|---|---|
| This format | recordings of a Mid-360 | predicts each laser's direction and range | yes | yes, with addresses and receive times |
| [LAZ](https://laszip.org/) | survey and map files (LAS) | predicts each field from points before it | yes | no |
| [Cloudini](https://github.com/facontidavide/cloudini) | ROS point clouds, speed | rounds to a chosen step, stores differences, then LZ4 or zstd | integers yes, coordinates to the step | no |
| [Draco](https://github.com/google/draco) | 3D graphics, web | rounds to a chosen number of bits; k-d tree or in sequence | rounding can be turned off | no. The k-d tree [does not keep the order](https://docs.ros.org/en/iron/p/draco_point_cloud_transport) |
| [G-PCC](https://doi.org/10.1017/ATSIP.2020.12) (MPEG) | a general standard | octree, or prediction from point to point | possible | no; order – |
| [PCL octree](https://pointclouds.org/documentation/tutorials/compression.html) | live streams of depth cameras | octree, and the changes between frames | no, to a chosen precision | no |
| [FLiCR](https://arxiv.org/abs/2307.15005) | lidars on small devices | range image, then a dictionary coder | no | no |

G-PCC comes closest in idea: it can predict the angles of a spinning lidar. That model has a fixed
elevation for each laser. The elevation of a Mid-360 beam changes all the time, as the figure
above shows.

### Which to use

- **Record a Mid-360 and replay it exactly:** this format.
- **Exchange point clouds with other programs:** LAZ. Many programs read it.
- **Send point clouds between ROS nodes with little delay:** Cloudini. It is about three times
  as fast, and works with any lidar.
- **Show point clouds in a browser:** Draco.

This format is of no use for other lidars: its gain comes from how the Mid-360 scans.

## About the numbers

All sizes and errors are from one recording of 6.2 s with a real Mid-360, points and IMU. Another
scene gives other sizes. The laser figure shows `tests/data/mid360.pcap`; its beam
directions are real.
