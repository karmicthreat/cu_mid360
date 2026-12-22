//! CartesianHigh point-cloud validation against the captured stream.
//!
//! Drives the driver's real parsers — [`parse_header`], [`data_segment`],
//! [`cartesian_high_points`] — over all the captured point packets.

use cu_mid360::protocol::{
    CART_HIGH_LEN, CartesianHighPoint, DataType, HEADER_LEN, TimeType, cartesian_high_points,
    data_segment, parse_header,
};

use crate::capture::{facts, point_datagrams};

#[test]
fn every_point_header_is_cartesian_high_v0_with_96_dots() {
    let mut n = 0;
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("point header parses");
        assert_eq!(h.version, 0, "Mid-360 data plane is protocol version 0");
        assert_eq!(h.data_type, DataType::CartesianHigh);
        assert_eq!(h.dot_num, facts::POINTS_PER_PACKET);
        // NoSync: this capture ran without PTP/GPS.
        assert_eq!(
            h.time_type,
            TimeType::NoSync,
            "capture is unsynced (NoSync)"
        );
        n += 1;
    }
    assert_eq!(n, facts::POINT_PACKETS);
}

#[test]
fn packet_length_field_is_self_consistent() {
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        // The header `length` counts version..end-of-data and must equal both the
        // delivered UDP payload and the header + N·point arithmetic.
        assert_eq!(h.length as usize, dg.payload.len(), "length == UDP payload");
        let expected = HEADER_LEN + h.dot_num as usize * CART_HIGH_LEN;
        assert_eq!(h.length as usize, expected, "length == header + dot_num*14");

        let data = data_segment(dg.payload).expect("data segment present");
        assert_eq!(
            data.len(),
            h.dot_num as usize * CART_HIGH_LEN,
            "data is whole points"
        );
        // Exactly dot_num whole points, no trailing partial point.
        let count = cartesian_high_points(data, h.dot_num as usize).count();
        assert_eq!(count, h.dot_num as usize);
    }
}

#[test]
fn udp_counter_increments_by_one_with_no_loss() {
    // udp_cnt is a per-stream u16 sequence number. A clean capture should show a
    // strict +1 step (mod 2^16) on every packet — i.e. zero loss/reorder — which
    // is exactly what lets the rest of these assertions trust the stream.
    let mut prev: Option<u16> = None;
    let mut steps = 0u32;
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        if let Some(p) = prev {
            assert_eq!(
                h.udp_cnt.wrapping_sub(p),
                1,
                "udp_cnt jumped {p} -> {} (packet loss/reorder)",
                h.udp_cnt
            );
            steps += 1;
        }
        prev = Some(h.udp_cnt);
    }
    assert_eq!(steps as usize, facts::POINT_PACKETS - 1);
}

#[test]
fn device_timestamps_are_positive_and_monotonic() {
    let mut prev = 0u64;
    let mut first = None;
    let mut last = 0u64;
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        assert!(h.timestamp_ns > 0, "device timestamp must be set");
        assert!(h.timestamp_ns >= prev, "timestamps must be non-decreasing");
        prev = h.timestamp_ns;
        first.get_or_insert(h.timestamp_ns);
        last = h.timestamp_ns;
    }
    let span_s = (last - first.unwrap()) as f64 / 1e9;
    assert!(
        (0.55..0.65).contains(&span_s),
        "capture spans ~0.6 s, got {span_s:.3}"
    );
}

#[test]
fn all_points_decode_within_the_sensor_envelope() {
    // The heavy pass: decode every point and check they are physically
    // plausible for a Mid-360 (≤40 m range), that reflectivity spans its full
    // 0..=255 index, and that the mm→m conversion is exact.
    const MAX_RANGE_MM: f64 = 45_000.0; // 40 m spec + margin

    let mut total = 0usize;
    let mut max_range_mm = 0.0f64;
    let mut refl_min = u8::MAX;
    let mut refl_max = u8::MIN;
    let mut nonzero_points = 0usize;
    let mut checked_conversion = false;

    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        let data = data_segment(dg.payload).expect("data present");
        for p in cartesian_high_points(data, h.dot_num as usize) {
            let r = ((p.x_mm as f64).powi(2) + (p.y_mm as f64).powi(2) + (p.z_mm as f64).powi(2))
                .sqrt();
            assert!(r <= MAX_RANGE_MM, "point {r:.0} mm exceeds sensor envelope");
            max_range_mm = max_range_mm.max(r);
            refl_min = refl_min.min(p.reflectivity);
            refl_max = refl_max.max(p.reflectivity);
            if p.x_mm != 0 || p.y_mm != 0 || p.z_mm != 0 {
                nonzero_points += 1;
            }
            if !checked_conversion && p.x_mm != 0 {
                assert!(
                    (p.x_m() - p.x_mm as f32 * 1e-3).abs() < 1e-9,
                    "mm->m is exact"
                );
                checked_conversion = true;
            }
            total += 1;
        }
    }

    assert_eq!(total, facts::TOTAL_POINTS, "decoded point count");
    // Most points are non-zero and at real-world range.
    assert!(
        nonzero_points > total / 2,
        "expected mostly populated returns"
    );
    assert!(
        (1_000.0..=MAX_RANGE_MM).contains(&max_range_mm),
        "farthest return {max_range_mm:.0} mm should be real-scale",
    );
    assert_eq!(refl_min, 0, "low-reflectivity returns present");
    assert_eq!(refl_max, 255, "saturated-reflectivity returns present");
}

#[test]
fn frame_cnt_is_constant_zero_and_tag_set_matches_capture() {
    use std::collections::BTreeSet;
    // `frame_cnt` is a constant 0 across this capture — it is NOT a usable scan
    // delimiter, which downstream accumulators must not assume.
    let mut tags = BTreeSet::new();
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        assert_eq!(h.frame_cnt, 0, "frame_cnt is a constant 0 in this capture");
        let data = data_segment(dg.payload).expect("data present");
        for p in cartesian_high_points(data, h.dot_num as usize) {
            tags.insert(p.tag);
        }
    }
    // The exact distinct tag-byte set observed in the (immutable) fixture. This
    // pins that the tag is read from the right offset — a wrong offset would
    // change the set.
    let expected: BTreeSet<u8> = [0, 1, 2, 4, 5, 6, 8, 16, 32, 64, 68, 72, 128, 192]
        .into_iter()
        .collect();
    assert_eq!(tags, expected, "distinct CartesianHigh tag values");
}

#[test]
fn every_point_round_trips_to_its_wire_bytes() {
    // Re-encoding each decoded point must reproduce its exact 14 wire bytes over
    // every point — a committed byte-identity guard (it
    // pins exact x/y/z, not just magnitude).
    fn encode(p: &CartesianHighPoint) -> [u8; CART_HIGH_LEN] {
        let mut b = [0u8; CART_HIGH_LEN];
        b[0..4].copy_from_slice(&p.x_mm.to_le_bytes());
        b[4..8].copy_from_slice(&p.y_mm.to_le_bytes());
        b[8..12].copy_from_slice(&p.z_mm.to_le_bytes());
        b[12] = p.reflectivity;
        b[13] = p.tag;
        b
    }
    let mut n = 0usize;
    for dg in point_datagrams() {
        let h = parse_header(dg.payload).expect("header parses");
        let data = data_segment(dg.payload).expect("data present");
        for (i, p) in cartesian_high_points(data, h.dot_num as usize).enumerate() {
            let chunk = &data[i * CART_HIGH_LEN..(i + 1) * CART_HIGH_LEN];
            assert_eq!(&encode(&p)[..], chunk, "point {i} byte round-trip");
            n += 1;
        }
    }
    assert_eq!(n, facts::TOTAL_POINTS);
}
