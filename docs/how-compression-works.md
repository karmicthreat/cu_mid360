# How the compressed recording works

A compressed recording is about a sixth of the size of a pcap, and nothing is lost. This
page explains why that is possible for a Mid-360. The exact layout is in
[compressed-recording.md](compressed-recording.md).

![Size of the same recording: pcap 18.57 MB, gzip 8.78, zstd 6.87, xz 5.43, this format 2.72](images/size.svg)

General compressors look for repeated bytes. A point cloud has few: every coordinate is a
new number. But most of each number can be computed from the points before it, if one knows
how the lidar scans. That is what this format uses.

## The idea

1. The encoder predicts each value from what it has already stored.
2. It stores only the difference between the real value and the prediction.
3. The decoder makes the same prediction and adds the difference.

The lidar sends 200,000 points a second, 96 in each UDP packet. A point has a **slot** of 14
bytes: x, y and z in millimetres, reflectivity, and a tag (a byte of confidence flags). A slot
without a return is all zeros. A **block** is up to 256 packets, packed together. A **column** is
all values of one field in a block.

![Packets become a block: headers, times and IMU data go into columns; points are split by laser, predicted, and their differences go into columns; pco packs them; the block gets checksums](images/pipeline.svg)

**Why nothing is lost.** The differences are whole numbers of millimetres, and are stored
exactly. A bad prediction gives a large difference, which costs space but never accuracy.
The decoder predicts to the last bit as the encoder did, on any computer: the arithmetic uses only
operations that IEEE 754 defines exactly, in a fixed order, and no sine or cosine. Tests decode
files from an ARM computer on x86-64.

"Nothing" means the UDP datagrams: payload, addresses, ports, order, record time and receive
timestamp. Ethernet and IP headers are not kept, as in the driver's own pcap. So a Wireshark
capture comes back with the same datagrams, but not as the same file.

**Why it is smaller.** A number that is usually small needs few bits. For differences with a
bell-shaped spread of σ millimetres, no code can use fewer than about log₂(σ) + 2 bits on
average. Halving the error of a prediction saves one bit per value. [pco](https://github.com/pcodec/pcodec)
gets close to that limit: it sorts the values of a column into ranges, gives frequent ranges
short codes, and stores the position inside the range as plain bits.

## What is specific to the Mid-360

### Four lasers take turns

Neighbouring points in a packet are about 2° apart in direction. They look unrelated because four lasers
fire in turn. Points four apart belong to the same laser, and follow a smooth curve.

![Left: elevation of 96 points in the order sent, jumping up and down. Right: the same points split into four lasers, four smooth curves](images/lasers.svg)

### The beams turn steadily

A laser goes once around in about 5.5 ms, while its elevation moves slowly between about −5° and
42°. No two turns are the same, but the path is smooth.

![The path of one laser in 50 ms, azimuth against elevation: about nine turns, each along another curve](images/scan.svg)

Each beam is steered by turning optics, so its direction is close to a sum of a few steady
rotations. A steady rotation has a useful property. For samples x at equal time steps and an
angle ω per step:

> xₙ₊₁ = 2 cos(ω) · xₙ − xₙ₋₁

The next value is a fixed weighted sum of the two before it. The encoder uses four. Past
directions come from points rounded to 1 mm, and four also average out some of that noise:

> d̂ₙ₊₁ = w₁ dₙ + w₂ dₙ₋₁ + w₃ dₙ₋₂ + w₄ dₙ₋₃

This is linear prediction, as in speech and audio coding. The weights depend on the speed of the
motors, so the encoder fits them to each block by least squares and stores them: four for x and
y, and four for z. x and y share theirs because the fast turn is about the vertical axis and moves
both in the same rhythm.

![Median error of the predicted direction against the number of past directions used. Same laser only: 1.2° with one, 0.013° with two, 0.0097° with four. Without the split by laser it is still 1° with four](images/prediction-error.svg)

Two past directions predict to 0.013°, four to 0.0097°, eight to 0.0084°. 0.01° is under 2 mm at
10 m, close to the 1 mm steps in which the lidar gives coordinates. Four is a compromise between
size and speed.

### Only the range is hard to predict

The three coordinates of a point have only one real unknown: how far the beam went.

![Sketch: the last four directions of a laser give the next one; the last two ranges give the range](images/predict.svg)

1. The direction is predicted as above.
2. The range goes on as it changed last: r̂ = 2 r₁ − r₂, where r₁ is the last range and r₂ the one
   before. If those two differ by more than 7 %, the beam crossed an edge, not a slope: then
   r̂ = r₁.
3. The coordinate along which the beam points most is stored as its difference from the
   prediction. This holds the news: range noise, and the edges of objects.
4. The decoder now knows that coordinate exactly. The other two follow from it and the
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
| IMU packets | 60 bytes | the same byte of successive packets is similar: byte 1 of all packets is stored together, then byte 2, … |

## Where the bytes go

![Share of the compressed bytes: largest coordinate 40 %, second 12 %, third 10 %, reflectivity 26 %, tags and slot kinds 7 %, IMU 2 %, headers and times 2 %, block and column headers 2 %](images/bytes.svg)

| For each point slot | In the packet | Compressed, on average |
|---|---|---|
| x, y, z | 96 bits | 10.9 bits |
| Reflectivity | 8 bits | 4.5 bits |
| Tag, and what the slot holds | 8 bits | 1.2 bits |
| **Total** | **112 bits** | **16.6 bits** |

What is left is mostly range noise and reflectivity, which this prediction does not remove. How
close that is to the limit was not measured.

## Blocks

A block holds up to 256 packets, about 0.12 s of points, and needs no other block. So a crash
or a damaged part of the file costs only the blocks it touches. Smaller blocks would lose less,
but the weights and the code tables of each would take more of the file.

## Compared with other formats

### Measured

The other formats hold only points, so this table compares the points alone: 1,230,048 slots of 14
bytes, in the order the lidar sends them, without packet headers and IMU. That is why the sizes
are below those of the first figure, which are for the whole pcap. Every row keeps x, y, z to the millimetre, reflectivity, tag,
empty slots and the order of the points.

| Format | Size | Smaller by | Time to compress |
|---|---|---|---|
| None | 17.22 MB | 1.0× | |
| gzip -9 | 8.29 MB | 2.1× | |
| Cloudini, 1 mm, LZ4 | 8.36 MB | 2.1× | 0.02 s |
| Cloudini, 1 mm, zstd | 6.90 MB | 2.5× | 0.02 s |
| zstd -19 | 6.24 MB | 2.8× | |
| LAZ | 5.47 MB | 3.1× | 0.10 s |
| xz -6 | 4.53 MB | 3.8× | |
| LAZ, told which laser each point is from | 4.46 MB | 3.9× | 0.12 s |
| **This format** | **2.60 MB** | **6.6×** | **about 0.07 s** |

- LAZ is the `laz` crate 0.14.0, point format 0. In the last LAZ row it is point format 6 with the
  laser as scanner channel, for which LAZ keeps separate predictions.
- Cloudini is the `cloudini` crate 0.4.0, a port to Rust, not the original C++ library. It takes metres as `f32`: every
  value came back the same to the millimetre, but not every `f32` bit for bit.
- The size of this format includes all block and column headers of the recording. Its time
  includes reading the pcap and packing the IMU data. It is the only one here that was tuned on a
  recording of this lidar.
- Times are for one core of an Apple laptop and 6.2 s of data. No robot's computer was measured.

### By design

Not measured here, except LAZ and Cloudini. "–" means that the sources below do not say.

| Format | Made for | How it works | Lossless | Keeps the packets |
|---|---|---|---|---|
| This format | recordings of a Mid-360 | predicts each laser's direction and range | yes | yes, with addresses and receive times |
| [LAZ](https://laszip.org/) | survey and map files (LAS) | predicts each field from points before it | yes | no |
| [Cloudini](https://github.com/facontidavide/cloudini) | ROS point clouds, speed | rounds to a chosen step, stores differences, then LZ4 or zstd | integers yes, coordinates to the step | no |
| [Draco](https://github.com/google/draco) | 3D graphics, web | rounds to a chosen number of bits; k-d tree or in sequence | rounding can be turned off, then in sequence only | no. The k-d tree [does not keep the order](https://docs.ros.org/en/iron/p/draco_point_cloud_transport) |
| [G-PCC](https://doi.org/10.1017/ATSIP.2020.12) (MPEG) | a general standard | octree, or prediction from point to point | possible | no; order – |
| [PCL octree](https://pointclouds.org/documentation/tutorials/compression.html) | live streams of depth cameras | octree, and the changes between frames | no, to a chosen precision | no |
| [FLiCR](https://arxiv.org/abs/2307.15005) | lidars on small devices | range image, then a dictionary coder | no | no |

G-PCC comes closest in idea: it can [predict the angles of a spinning
lidar](https://patents.google.com/patent/US11875541B2/en). That model has a fixed
elevation for each laser. The elevation of a Mid-360 beam changes all the time, as the
figure of its path shows.

### Which to use

- **Record a Mid-360 and replay it exactly:** this format.
- **Exchange point clouds with other programs:** LAZ. Many programs read it.
- **Send point clouds between ROS nodes with little delay:** Cloudini. It is about three times
  as fast, and works with any lidar.
- **Show point clouds in a browser:** Draco.

The gain of this format comes from how the Mid-360 scans. Data of other lidars is still kept
exactly, but how small it gets was not measured.

## About the numbers

All sizes and errors are from one recording of 6.2 s with a real Mid-360, points and IMU; 84 % of the
slots hold a point. The format was tuned on this recording, which is 6.8 times smaller than its pcap.
A second one, 60 s of another scene, is 6.6 times smaller. The lidar stood still in the second and
probably in the first: a moving one was not measured. Another scene gives other sizes. The figures of
the beams show
`tests/data/mid360.pcap`; its beam directions are real, its ranges and reflectivity are not.
