//! A tiny rate limiter for hot-loop logging.
//!
//! The source tasks see thousands of packets per second; an unconditional
//! `warning!` on every dropped/late packet would flood the log. [`RateLimiter`]
//! lets at most one event through per `min_gap`, keyed on the Copper clock.
//! It is O(1), allocation-free, and replay-safe: a `now` that goes backwards
//! never panics and simply doesn't re-allow until `min_gap` has elapsed.

use cu29::clock::{CuDuration, CuTime};

/// Default throttle for the source tasks' hot-loop health warnings (1 s), so a
/// loss burst or a mis-moded device logs once per second rather than per packet.
const WARN_GAP_NANOS: u64 = 1_000_000_000;

/// Allows an event at most once per `min_gap`.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    min_gap_nanos: u64,
    last_allowed_nanos: Option<u64>,
}

impl RateLimiter {
    /// Create a limiter that allows at most one event per `min_gap`.
    #[must_use]
    pub(crate) fn new(min_gap: CuDuration) -> Self {
        Self {
            min_gap_nanos: min_gap.as_nanos(),
            last_allowed_nanos: None,
        }
    }

    /// The default hot-loop warning throttle ([`WARN_GAP_NANOS`]).
    #[must_use]
    pub(crate) fn warn_default() -> Self {
        Self::new(CuDuration::from_nanos(WARN_GAP_NANOS))
    }

    /// Returns `true` at most once per `min_gap`. Call it on every candidate
    /// event; it returns `true` the first time and then suppresses until the
    /// gap has elapsed. Uses saturating arithmetic, so a backwards `now` is
    /// safe (it just won't re-allow early).
    #[must_use]
    pub(crate) fn allow(&mut self, now: CuTime) -> bool {
        let now = now.as_nanos();
        match self.last_allowed_nanos {
            Some(last) if now.saturating_sub(last) < self.min_gap_nanos => false,
            _ => {
                self.last_allowed_nanos = Some(now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(nanos: u64) -> CuTime {
        CuTime::from_nanos(nanos)
    }

    #[test]
    fn allows_first_then_throttles_then_recovers() {
        let mut rl = RateLimiter::new(CuDuration::from_nanos(1_000));
        assert!(rl.allow(t(0)), "first event always allowed");
        assert!(!rl.allow(t(500)), "within the gap → suppressed");
        assert!(!rl.allow(t(999)), "still within the gap");
        assert!(rl.allow(t(1_000)), "gap elapsed → allowed again");
        assert!(!rl.allow(t(1_500)), "throttled again after re-allow");
    }

    #[test]
    fn backwards_now_does_not_panic_or_reallow() {
        let mut rl = RateLimiter::new(CuDuration::from_nanos(1_000));
        assert!(rl.allow(t(10_000)));
        // Clock jumps backwards: saturating_sub yields 0 < gap → suppressed.
        assert!(!rl.allow(t(5_000)));
    }
}
