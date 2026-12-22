//! Built-in IMU validation against the captured stream.
//!
//! The most decisive check here is physical: the sensor was at rest, so the
//! only acceleration is gravity. If [`parse_imu`] gets the field order
//! (gyro-then-acc) or units (g) wrong, the measured magnitude can't land on
//! 1 g — so a ~1.0 g result across the capture is strong end-to-end evidence
//! the parser matches the wire.

use cu_mid360::protocol::{
    DataType, GRAVITY_MPS2, HEADER_LEN, IMU_LEN, ImuSample, TimeType, data_segment, parse_header,
    parse_imu,
};

use crate::capture::{facts, imu_datagrams};

/// Re-encode a parsed sample to its 24 wire bytes (gyro xyz then acc xyz, f32 LE).
fn encode_imu(s: &ImuSample) -> [u8; IMU_LEN] {
    let mut b = [0u8; IMU_LEN];
    for (i, v) in s.gyro_rad_s.iter().chain(s.acc_g.iter()).enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    b
}

#[test]
fn imu_sample_round_trips_bit_exact() {
    // Re-encoding every parsed sample must reproduce the original 24 data bytes
    // bit-for-bit (NaN-safe), pinning the gyro-then-acc field order and offsets.
    for dg in imu_datagrams() {
        let data = data_segment(dg.payload).expect("data present");
        let sample = parse_imu(data).expect("imu parses");
        assert_eq!(&encode_imu(&sample)[..], &data[..IMU_LEN], "IMU round-trip");
    }
}

#[test]
fn every_imu_header_is_imu_v0_single_sample() {
    let mut n = 0;
    for dg in imu_datagrams() {
        let h = parse_header(dg.payload).expect("imu header parses");
        assert_eq!(h.version, 0);
        assert_eq!(h.data_type, DataType::Imu);
        assert_eq!(h.dot_num, 1, "one IMU sample per packet");
        assert_eq!(
            h.time_type,
            TimeType::NoSync,
            "capture is unsynced (NoSync)"
        );
        // length == header + one 24-byte sample == 60-byte payload.
        assert_eq!(h.length as usize, dg.payload.len());
        assert_eq!(h.length as usize, HEADER_LEN + IMU_LEN);
        let data = data_segment(dg.payload).expect("data present");
        assert_eq!(data.len(), IMU_LEN);
        n += 1;
    }
    assert_eq!(n, facts::IMU_PACKETS);
}

#[test]
fn acceleration_magnitude_is_one_g_at_rest() {
    // Gravity check: |acc| must hug 1 g for every sample, and the mean tightly so.
    let mut sum_g = 0.0f64;
    let mut n = 0usize;
    for dg in imu_datagrams() {
        let data = data_segment(dg.payload).expect("data present");
        let s = parse_imu(data).expect("imu sample parses");

        let mag_g = (s.acc_g.iter().map(|&a| (a as f64).powi(2)).sum::<f64>()).sqrt();
        assert!(
            (0.8..=1.2).contains(&mag_g),
            "|acc| = {mag_g:.3} g is not gravity — field order/units suspect",
        );

        // The m/s² conversion must scale the same magnitude by g.
        let mag_mps2 = (s
            .acc_mps2()
            .iter()
            .map(|&a| (a as f64).powi(2))
            .sum::<f64>())
        .sqrt();
        assert!(
            (mag_mps2 - mag_g * GRAVITY_MPS2 as f64).abs() < 1e-3,
            "acc_mps2 == acc_g * g"
        );

        sum_g += mag_g;
        n += 1;
    }
    let mean_g = sum_g / n as f64;
    assert!(
        (0.95..=1.05).contains(&mean_g),
        "mean |acc| = {mean_g:.4} g should sit on gravity"
    );
}

#[test]
fn gyro_is_near_zero_for_a_stationary_sensor() {
    // At rest the only angular rate is bias/noise — well under 1 rad/s. A swapped
    // gyro/acc field order would instead surface a ~9.8-magnitude value here.
    let mut max_rate = 0.0f64;
    for dg in imu_datagrams() {
        let data = data_segment(dg.payload).expect("data present");
        let s = parse_imu(data).expect("imu sample parses");
        let rate = (s
            .gyro_rad_s
            .iter()
            .map(|&g| (g as f64).powi(2))
            .sum::<f64>())
        .sqrt();
        assert!(
            rate < 1.0,
            "gyro |{rate:.3}| rad/s too large for a sensor at rest"
        );
        max_rate = max_rate.max(rate);
    }
    assert!(
        max_rate < 0.5,
        "stationary gyro magnitude stayed small (max {max_rate:.3})"
    );
}
