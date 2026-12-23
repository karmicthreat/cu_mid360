//! Property tests for the time mapping (`timebase`): the monotonic contract of
//! [`DeviceClock`] in the non-default mapping modes (the default modes' contract
//! is pinned in `proptest_parsers.rs`), and the convergence / drift-following
//! behaviour of [`MinOffsetFilter`] under non-negative transport jitter.

use cu_mid360::timebase::{
    DeviceClock, MinOffsetFilter, SyncedMode, UnsyncedMode, rx_stamp_to_host,
};
use proptest::prelude::*;

/// One packet as the clock sees it: device stamp, host now, optional receive
/// time, synced flag.
fn packet() -> impl Strategy<Value = (u64, u64, Option<u64>, bool)> {
    (
        any::<u64>(),
        any::<u64>(),
        proptest::option::of(any::<u64>()),
        any::<bool>(),
    )
}

proptest! {
    /// Whatever the input (adversarial device stamps, host time jumping about,
    /// sync flipping), every value the clock *maps* — i.e. everything except the
    /// `host_now` pass-through — is non-decreasing.
    #[test]
    fn mapped_time_never_decreases(
        synced in prop_oneof![
            Just(SyncedMode::Passthrough),
            Just(SyncedMode::MinOffset),
            Just(SyncedMode::WallClock),
        ],
        wall in proptest::option::of(any::<i64>()),
        packets in proptest::collection::vec(packet(), 1..200),
    ) {
        let mut c = DeviceClock::with_modes(synced, UnsyncedMode::MinOffset, MinOffsetFilter::default());
        c.set_wall_offset(wall);
        let mut last = 0u64;
        for (dev, host, rx, is_synced) in packets {
            let out = c.map_with_rx(dev, host, rx, is_synced);
            prop_assert!(out >= last, "mapped {out} < previous {last}");
            last = out;
        }
    }

    /// Constant true offset, non-negative jitter, no drift allowance: the
    /// estimate never undershoots the true offset, and once a zero-delay sample
    /// has been seen (and is still in the window) it is exact.
    #[test]
    fn converges_to_true_offset_under_nonnegative_jitter(
        offset in -1_000_000_000_000i64..1_000_000_000_000,
        delays in proptest::collection::vec(0u64..2_000_000, 10..400),
        zero_at in 0usize..10,
    ) {
        // 2 s window, packets every 480 µs → all samples stay in the window.
        let mut f = MinOffsetFilter::new(2_000_000_000, 0);
        let dev0 = 5_000_000_000_000u64;
        for (i, d) in delays.iter().enumerate() {
            let delay = if i == zero_at { 0 } else { *d };
            let dev = dev0 + i as u64 * 480_000;
            let host = (dev as i64 + offset) as u64 + delay;
            let est = f.update(dev, host);
            prop_assert!(est >= offset, "estimate {est} below true {offset}");
            if i >= zero_at {
                prop_assert_eq!(est, offset);
            }
        }
    }

    /// The receive path of a batch task: each cycle reads the wall clock and
    /// copper's once, then drains what arrived — including datagrams the kernel
    /// stamped *during* the drain, after that reading. Converted by
    /// `rx_stamp_to_host` and fed to the filter, the estimate is never below
    /// the true offset when every transport delay is non-negative.
    #[test]
    fn receive_stamps_never_pull_the_estimate_below_the_true_offset(
        offset in 1_000_000_000u64..100_000_000_000,
        clock_gap in 0u64..1_000_000_000_000,
        // Per packet: transport delay, and when the kernel stamped it relative
        // to the cycle's clock reading (positive = during the drain).
        packets in proptest::collection::vec(
            (0u64..2_000_000, -50_000_000i64..5_000_000),
            1..300,
        ),
    ) {
        // Wall time = copper time + clock_gap.
        let mut f = MinOffsetFilter::new(2_000_000_000, 0);
        let mut reading = 200_000_000_000u64;
        for (i, (delay, rel)) in packets.into_iter().enumerate() {
            reading += 480_000;
            let arrival = reading.checked_add_signed(rel).unwrap(); // copper time
            let device = arrival - delay - offset;
            let host = rx_stamp_to_host(arrival + clock_gap, reading + clock_gap, reading)
                .unwrap_or(reading);
            let est = f.update(device, host);
            prop_assert!(
                est >= offset as i64,
                "packet {i}: estimate {est} below the true offset {offset}"
            );
        }
    }

    /// The true offset drifts linearly at `rate_ppm` (within the filter's
    /// allowance); delays are non-negative with a zero-delay sample every
    /// `zero_every` packets. After warm-up the estimate stays within the bound
    /// the model guarantees: `true ≤ est ≤ true + (allowance + |rate|)·gap`,
    /// where `gap` is the time since the last zero-delay sample (± rounding).
    #[test]
    fn follows_a_slow_drift(
        rate_ppm in -40i64..=40,
        delays in proptest::collection::vec(0u64..500_000, 400..1500),
        zero_every in 5usize..60,
    ) {
        let allowance_ppm = 50u32;
        let window = 2_000_000_000u64;
        let mut f = MinOffsetFilter::new(window, allowance_ppm);
        let step = 480_000u64; // device ns between packets
        let host0 = 10_000_000_000u64;
        let dev0 = 1_000_000_000u64;
        let mut last_zero_host: Option<u64> = None;
        for (i, d) in delays.iter().enumerate() {
            let elapsed = i as u64 * step;
            // True offset = 9e9 + rate·elapsed.
            let true_off = (host0 - dev0) as i64 + rate_ppm * elapsed as i64 / 1_000_000;
            let dev = dev0 + elapsed;
            let delay = if i % zero_every == 0 { 0 } else { *d };
            let host = (dev as i64 + true_off) as u64 + delay;
            if delay == 0 {
                last_zero_host = Some(host);
            }
            let est = f.update(dev, host);
            prop_assert!(est >= true_off - 3, "est {est} < true {true_off}");
            if let Some(z) = last_zero_host {
                let age = host - z;
                let slack = (i64::from(allowance_ppm) + rate_ppm.abs()) * age as i64 / 1_000_000 + 3;
                prop_assert!(est <= true_off + slack, "est {est} > true {true_off} + {slack}");
            }
        }
    }
}
