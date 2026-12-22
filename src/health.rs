//! Mid-360 state/health source task (the `0x0102` push plane).
//!
//! The lidar periodically pushes a `0x0102` "push lidar info" control frame
//! (source port 56200) once the host has been registered as the state
//! destination via the `0x0005` key (see [`crate::set_host_destination`]). This
//! task binds the state port, decodes the **flat** state TLV
//! ([`crate::protocol::parse_state_tlv`]), and emits a [`Mid360HealthStatus`]
//! carrying the device's work state, core temperature, diagnostic/HMS fault
//! codes, and PTP time-sync telemetry.
//!
//! It also runs a **liveness watchdog**: if no state frame arrives within
//! [`STATE_STALE_NANOS`], it flags a (rate-limited) degraded-health warning, so a
//! lidar that stops reporting is observable rather than silent.

use cu29::bincode::{Decode, Encode};
use cu29::prelude::*;
use cu29::units::si::f32::ThermodynamicTemperature;
use cu29::units::si::thermodynamic_temperature::degree_celsius;

use crate::capture::Stream;
use crate::config::Mid360Config;
use crate::control::parse_frame;
use crate::ingest::PacketSource;
use crate::protocol::{MotorSpeed, PointRate, StateInfo, parse_state_tlv};
use crate::ratelimit::RateLimiter;
use crate::source::{TaskSource, log_events};

/// `cmd_id` of the lidar's state/health push.
const CMD_PUSH_STATE: u16 = 0x0102;

/// How long the state plane may go silent before the liveness watchdog flags it
/// (the device pushes state at roughly 1 Hz).
pub const STATE_STALE_NANOS: u64 = 5_000_000_000;

/// Most state frames taken per cycle.
const STATES_PER_CYCLE: usize = 16;

/// Decode a state push, or say why it is refused.
fn decode_state(data: &[u8]) -> Result<StateInfo, &'static str> {
    let frame = parse_frame(data).map_err(|_| "bad frame")?;
    if frame.cmd_id != CMD_PUSH_STATE {
        return Err("wrong cmd_id");
    }
    parse_state_tlv(frame.payload).map_err(|_| "bad state tlv")
}

/// Copper message payload: decoded Mid-360 state/health telemetry.
///
/// A fresh payload type (no ABI-frozen inner type, unlike
/// [`crate::Mid360PointCloud`]), so deriving `Encode`/`Decode` is fine here.
/// Mirrors [`StateInfo`] field for field.
#[derive(
    Default,
    Clone,
    Copy,
    Debug,
    PartialEq,
    serde::Serialize,
    serde::Deserialize,
    Encode,
    Decode,
    Reflect,
)]
#[reflect(from_reflect = false)]
pub struct Mid360HealthStatus {
    /// Device work state (`0x8006`); 1 = normal/sampling.
    pub work_state: u8,
    /// Core temperature (`0x8007`).
    pub core_temp: ThermodynamicTemperature,
    /// Packed diagnostic-status bitfield (`0x800E`).
    pub lidar_diag_status: u16,
    /// Eight Health-Monitoring-System fault codes (`0x8011`).
    pub hms_code: [u32; 8],
    /// Device clock, nanoseconds (`0x8009`).
    pub local_time_ns: u64,
    /// Last PTP/GPS sync time, nanoseconds (`0x800A`).
    pub last_sync_time_ns: u64,
    /// Device-vs-reference time offset, nanoseconds (`0x800B`).
    pub time_offset_ns: i64,
    /// Time-sync discipline source (`0x800C`); 0 = none.
    pub time_sync_type: u8,
    /// Motor speed (`0x0021`), if the lidar sends it.
    pub motor_speed: Option<MotorSpeed>,
    /// Point rate (`0x0029`), if the lidar sends it.
    pub point_rate: Option<PointRate>,
}

impl From<StateInfo> for Mid360HealthStatus {
    fn from(s: StateInfo) -> Self {
        Self {
            work_state: s.work_state,
            core_temp: ThermodynamicTemperature::new::<degree_celsius>(
                s.core_temp_centideg as f32 / 100.0,
            ),
            lidar_diag_status: s.lidar_diag_status,
            hms_code: s.hms_code,
            local_time_ns: s.local_time_ns,
            last_sync_time_ns: s.last_sync_time_ns,
            time_offset_ns: s.time_offset_ns,
            time_sync_type: s.time_sync_type,
            motor_speed: s.motor_speed,
            point_rate: s.point_rate,
        }
    }
}

/// Source task that listens for Mid-360 `0x0102` state-push frames and emits a
/// [`Mid360HealthStatus`] with the newest state received since the previous
/// cycle. Passive: it never sends — the host is
/// registered as the state destination by the lidar task's bring-up (the
/// `0x0005` key), or out-of-band via `examples/configure`.
#[derive(Reflect)]
#[reflect(from_reflect = false)]
pub struct Mid360Health {
    #[reflect(ignore)]
    cfg: Mid360Config,
    #[reflect(ignore)]
    source: TaskSource,
    // --- runtime liveness state (not part of the reflected config) ---
    #[reflect(ignore)]
    last_state_at: Option<CuTime>,
    #[reflect(ignore)]
    stale_rl: RateLimiter,
    #[reflect(ignore)]
    parse_rl: RateLimiter,
    /// `start()` emptied the capture ring and the first cycle has not run:
    /// it empties it again (see [`Mid360Health::discard_queued`]).
    #[reflect(ignore)]
    restart_pending: bool,
}

impl Freezable for Mid360Health {}

impl Mid360Health {
    /// Build around `source` or (if `None`) the source the config names.
    fn assemble(cfg: Mid360Config, source: Option<Box<dyn PacketSource>>) -> CuResult<Self> {
        Ok(Self {
            source: TaskSource::new(&cfg, Stream::State, source)?,
            cfg,
            last_state_at: None,
            stale_rl: RateLimiter::warn_default(),
            parse_rl: RateLimiter::warn_default(),
            restart_pending: false,
        })
    }

    /// On a capture ring (a source reporting
    /// [`ring_slots`](PacketSource::ring_slots)), drop the state frames it
    /// holds: they are stale. A socket read directly is left as it is. The health
    /// task reads no capture counters, so there is no baseline to take. Returns whether the source is a ring.
    fn discard_queued(&mut self) -> bool {
        match self.source.get() {
            Some(src) if src.ring_slots().is_some() => {
                src.discard_queued();
                true
            }
            _ => false,
        }
    }

    /// Construct with an injected [`PacketSource`] instead of a real socket — the
    /// public seam for out-of-crate integration tests, and the only off-hardware
    /// way to exercise the `0x0102` decode path (pair with
    /// [`crate::ingest::ScriptedSource`]). Passive listener; does no device bring-up.
    pub fn with_source(
        config: Option<&ComponentConfig>,
        source: Box<dyn PacketSource>,
    ) -> CuResult<Self> {
        Self::assemble(Mid360Config::from_component(config)?, Some(source))
    }
}

/// True once `now` is more than [`STATE_STALE_NANOS`] past the last state frame
/// (`None` ⇒ never stale yet). Free fn so it can be unit-tested without a bound
/// socket; uses inner-`u64` saturating subtraction to respect the
/// `CuTime`/`CuDuration` newtype boundary and never underflow on a backwards clock.
fn is_stale(last_state_at: Option<CuTime>, now: CuTime) -> bool {
    last_state_at
        .is_some_and(|last| now.as_nanos().saturating_sub(last.as_nanos()) > STATE_STALE_NANOS)
}

impl CuSrcTask for Mid360Health {
    type Resources<'r> = ();
    type Output<'m> = output_msg!(Mid360HealthStatus);

    fn new(config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Self::assemble(Mid360Config::from_component(config)?, None)
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        self.source.start(&self.cfg)?;
        // Seed the liveness clock so a never-pushing lidar eventually goes stale.
        self.last_state_at = Some(ctx.now());
        // A capture thread has been filling its ring since the task was built:
        // drop that, and again on the first cycle (other tasks' bring-up can
        // block for seconds in between).
        self.restart_pending = self.discard_queued();
        debug!(ctx, "mid360 health: listening on {}", &self.cfg.state_bind);
        Ok(())
    }

    fn process(&mut self, ctx: &CuContext, new_msg: &mut Self::Output<'_>) -> CuResult<()> {
        if std::mem::take(&mut self.restart_pending) {
            self.discard_queued();
            // What was dropped may have been the proof of life: the watchdog
            // counts from here (the next push is due within about a second).
            self.last_state_at = Some(ctx.now());
        }
        let Some(src) = self.source.get() else {
            new_msg.clear_payload();
            return Ok(());
        };
        // Some lidars push far more often than this loop may run: keep the
        // newest state only.
        let (mut newest, mut refused) = (None, None);
        src.drain(STATES_PER_CYCLE, &mut |dg| match decode_state(dg.data) {
            Ok(info) => newest = Some(info),
            Err(why) => refused = Some(why),
        })
        .map_err(|e| CuError::new_with_cause("mid360: state recv", e))?;
        log_events(ctx, "health", src.as_mut());
        let now = ctx.now();
        if let Some(why) = refused {
            new_msg.metadata.set_status(why);
            if self.parse_rl.allow(now) {
                warning!(ctx, "mid360 health: refused a datagram: {}", why);
            }
        }
        if let Some(info) = newest {
            self.last_state_at = Some(now);
            new_msg.tov = Tov::Time(now);
            new_msg.set_payload(Mid360HealthStatus::from(info));
            return Ok(());
        }
        new_msg.clear_payload();
        if is_stale(self.last_state_at, now) {
            if refused.is_none() {
                new_msg.metadata.set_status("stale");
            }
            if self.stale_rl.allow(now) {
                warning!(
                    ctx,
                    "mid360 health: no state push in >{} s",
                    STATE_STALE_NANOS / 1_000_000_000
                );
            }
        }
        Ok(())
    }

    fn stop(&mut self, ctx: &CuContext) -> CuResult<()> {
        // Releases the port and finishes a recording; `start()` opens it again.
        self.source.stop(ctx);
        debug!(ctx, "mid360 health: stopped");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::build_frame;
    use crate::ingest::ScriptedSource;
    use crate::protocol::StateInfo;

    fn t(ns: u64) -> CuTime {
        CuTime::from_nanos(ns)
    }

    /// A health task wired to a scripted source (no real socket), built from the
    /// default config — this also exercises [`Mid360Health::with_source`].
    fn task_with(frames: Vec<Vec<u8>>) -> Mid360Health {
        Mid360Health::with_source(None, Box::new(ScriptedSource::new(frames)))
            .expect("with_source builds from the default config")
    }

    fn drive_with(task: &mut Mid360Health, ctx: &CuContext) -> CuMsg<Mid360HealthStatus> {
        let mut msg = CuMsg::<Mid360HealthStatus>::default();
        task.process(ctx, &mut msg)
            .expect("process never errors on these inputs");
        msg
    }

    #[test]
    fn is_stale_fires_only_past_the_timeout() {
        // Never seen a frame → not stale.
        assert!(!is_stale(None, t(STATE_STALE_NANOS + 1)));
        // Exactly at the timeout is not yet stale; one ns past is.
        assert!(!is_stale(Some(t(0)), t(STATE_STALE_NANOS)));
        assert!(is_stale(Some(t(0)), t(STATE_STALE_NANOS + 1)));
        // Fresh frame (now == last) is never stale.
        assert!(!is_stale(Some(t(5_000)), t(5_000)));
    }

    #[test]
    fn is_stale_is_newtype_safe_when_clock_goes_backwards() {
        // A backwards clock saturates to 0 elapsed → not stale, no underflow.
        assert!(!is_stale(Some(t(9_999_999_999)), t(1_000)));
    }

    #[test]
    fn health_status_bincode_round_trips() {
        // Mid360HealthStatus's derived Encode/Decode is the on-log wire ABI for the
        // health stream — pin it so a future field add/reorder is caught.
        let h = Mid360HealthStatus {
            work_state: 1,
            core_temp: ThermodynamicTemperature::new::<degree_celsius>(-12.34),
            lidar_diag_status: 0xBEEF,
            hms_code: [1, 2, 3, 4, 5, 6, 7, 8],
            local_time_ns: 0x0001_7269_10FF_618C,
            last_sync_time_ns: 42,
            time_offset_ns: -7,
            time_sync_type: 1,
            motor_speed: Some(MotorSpeed::Low),
            point_rate: Some(PointRate::P100k),
        };
        let cfg = cu29::bincode::config::standard();
        let bytes = cu29::bincode::encode_to_vec(h, cfg).expect("encode");
        let (decoded, _len): (Mid360HealthStatus, usize) =
            cu29::bincode::decode_from_slice(&bytes, cfg).expect("decode");
        assert_eq!(decoded, h, "round-trip must be lossless");
    }

    #[test]
    fn health_status_mirrors_state_info() {
        let info = StateInfo {
            work_state: 1,
            core_temp_centideg: 7234,
            lidar_diag_status: 0xBEEF,
            hms_code: [1, 2, 3, 4, 5, 6, 7, 8],
            local_time_ns: 42,
            last_sync_time_ns: 7,
            time_offset_ns: -3,
            time_sync_type: 1,
            motor_speed: Some(MotorSpeed::Low),
            point_rate: Some(PointRate::P100k),
        };
        let h = Mid360HealthStatus::from(info);
        assert_eq!(h.work_state, 1);
        assert!((h.core_temp.get::<degree_celsius>() - 72.34).abs() < 1e-3);
        assert_eq!(h.lidar_diag_status, 0xBEEF);
        assert_eq!(h.hms_code, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(h.time_offset_ns, -3);
        assert_eq!(h.time_sync_type, 1);
        assert_eq!(h.motor_speed, info.motor_speed);
        assert_eq!(h.point_rate, info.point_rate);
    }

    #[test]
    fn each_cycle_emits_the_newest_state() {
        let push = |state: u8| {
            let tlv = [1, 0, 0, 0, 0x06, 0x80, 1, 0, state];
            build_frame(0, CMD_PUSH_STATE, 0, &tlv)
        };
        let mut frames: Vec<_> = (1..=5).map(push).collect();
        frames.push(vec![0; 30]); // refused, and does not hide the good ones
        let mut task = task_with(frames);
        let (ctx, _mock) = CuContext::new_mock_clock();
        let msg = drive_with(&mut task, &ctx);
        assert_eq!(msg.payload().expect("a state").work_state, 5);
        assert!(drive_with(&mut task, &ctx).payload().is_none());
    }

    #[test]
    fn seam_wrong_cmd_id_clears_and_flags() {
        // A well-formed control frame whose cmd_id isn't 0x0102, delivered through
        // the ingest seam, is flagged "wrong cmd_id" and emits no payload.
        let frame = build_frame(0, 0x0001, 0x00, &[]);
        let mut task = task_with(vec![frame]);
        let (ctx, _mock) = CuContext::new_mock_clock();
        let msg = drive_with(&mut task, &ctx);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "wrong cmd_id");
    }

    #[test]
    fn seam_bad_frame_clears_and_flags() {
        // Garbage bytes (not a valid 24-byte control frame) → "bad frame".
        let mut task = task_with(vec![vec![0xFFu8; 8]]);
        let (ctx, _mock) = CuContext::new_mock_clock();
        let msg = drive_with(&mut task, &ctx);
        assert!(msg.payload().is_none());
        assert_eq!(msg.metadata.status_txt.0.as_str(), "bad frame");
    }

    #[test]
    fn seam_goes_stale_after_timeout() {
        // No frames: idle before the timeout is silent; one ns past STATE_STALE_NANOS
        // the liveness watchdog flags "stale" — now reached via the seam's Ok(None).
        let mut task = task_with(vec![]);
        let (ctx, mock) = CuContext::new_mock_clock();
        task.last_state_at = Some(t(0));

        mock.set_value(STATE_STALE_NANOS); // exactly at the timeout → not yet stale
        let msg = drive_with(&mut task, &ctx);
        assert!(
            msg.metadata.status_txt.0.as_str().is_empty(),
            "not stale at the boundary"
        );

        mock.set_value(STATE_STALE_NANOS + 1);
        let msg = drive_with(&mut task, &ctx);
        assert_eq!(msg.metadata.status_txt.0.as_str(), "stale");
        assert!(msg.payload().is_none());
    }

    /// A valid `0x0102` state push carrying only `work_state`.
    fn state_frame(work_state: u8) -> Vec<u8> {
        // key_num 1, reserved, then {0x8006, len 1, work_state}.
        let payload = [1, 0, 0, 0, 0x06, 0x80, 1, 0, work_state];
        build_frame(0, CMD_PUSH_STATE, 0x00, &payload)
    }

    /// A health task on a capture ring delivers none of the state frames
    /// queued before `start()` or before its first cycle (which here comes
    /// 6 s later: other tasks' bring-up blocked), and its stale watchdog
    /// stays quiet until its normal timeout, counted from that first cycle.
    #[test]
    fn ring_backed_health_discards_old_state_and_stays_quiet() {
        let (mut p, c) = crate::ring::ring(8, 1024);
        let from = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 56200);
        for _ in 0..3 {
            assert!(p.push(&state_frame(7), from, None, None));
        }
        let mut task =
            Mid360Health::with_source(None, Box::new(crate::capture::RingSource::with_slots(c, 8)))
                .unwrap();
        let (ctx, mock) = CuContext::new_mock_clock();
        task.start(&ctx).expect("start");
        for _ in 0..3 {
            assert!(p.push(&state_frame(8), from, None, None));
        }
        let first = 6_000_000_000u64;
        mock.set_value(first);
        let msg = drive_with(&mut task, &ctx);
        assert!(msg.payload().is_none(), "no old state delivered");
        assert!(
            msg.metadata.status_txt.0.as_str().is_empty(),
            "not stale: {:?}",
            msg.metadata.status_txt.0.as_str()
        );
        mock.set_value(first + STATE_STALE_NANOS);
        let msg = drive_with(&mut task, &ctx);
        assert!(msg.payload().is_none());
        assert!(msg.metadata.status_txt.0.as_str().is_empty(), "quiet");
        mock.set_value(first + STATE_STALE_NANOS + 1);
        let msg = drive_with(&mut task, &ctx);
        assert_eq!(msg.metadata.status_txt.0.as_str(), "stale", "then fires");
        assert!(p.push(&state_frame(1), from, None, None));
        let msg = drive_with(&mut task, &ctx);
        assert_eq!(msg.payload().map(|h| h.work_state), Some(1), "fresh state");
    }
}
