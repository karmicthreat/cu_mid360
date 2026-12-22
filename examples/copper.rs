//! A complete Copper application: the lidar and IMU tasks, and a task of its own
//! that prints one line per second. It replays a recording, so it needs no
//! lidar; `examples/copper.ron` says what to change for a real one.
//!
//!   cargo run --release --example copper      # Ctrl-C stops it
use cu_mid360::Mid360PointCloud;
use cu_sensor_payloads::ImuPayload;
use cu29::prelude::*;
use cu29::units::si::acceleration::meter_per_second_squared;
use cu29::units::si::length::meter;

/// Prints what arrived in each second.
#[derive(Default, Reflect)]
struct Print {
    points: usize,
    samples: usize,
    nearest_m: Option<f32>,
    accel_z: f32,
    since: CuTime,
}

impl Freezable for Print {}

impl CuSinkTask for Print {
    type Resources<'r> = ();
    type Input<'m> = input_msg!('m, Mid360PointCloud, ImuPayload);

    fn new(_config: Option<&ComponentConfig>, _res: Self::Resources<'_>) -> CuResult<Self> {
        Ok(Self::default())
    }

    fn start(&mut self, ctx: &CuContext) -> CuResult<()> {
        self.since = ctx.now();
        Ok(())
    }

    fn process(&mut self, ctx: &CuContext, input: &Self::Input<'_>) -> CuResult<()> {
        let (cloud, imu) = *input;
        // There is no payload in a cycle without a packet.
        if let Some(cloud) = cloud.payload() {
            self.points += cloud.len;
            for i in 0..cloud.len {
                let [x, y, z] = [cloud.x[i], cloud.y[i], cloud.z[i]].map(|v| v.get::<meter>());
                let range = (x * x + y * y + z * z).sqrt();
                // The lidar sends a point with no echo as (0, 0, 0).
                if range > 0.0 {
                    self.nearest_m = Some(self.nearest_m.map_or(range, |n| n.min(range)));
                }
            }
        }
        if let Some(imu) = imu.payload() {
            self.samples += 1;
            self.accel_z = imu.accel_z.get::<meter_per_second_squared>();
        }
        if ctx.now() - self.since >= CuDuration::from_secs(1) {
            let nearest = self.nearest_m.map_or("-".into(), |m| format!("{m:.2} m"));
            println!(
                "{} points, nearest {nearest}; {} IMU samples, last z acceleration {:.2} m/s²",
                self.points, self.samples, self.accel_z
            );
            *self = Self {
                since: ctx.now(),
                ..Self::default()
            };
        }
        Ok(())
    }
}

#[copper_runtime(config = "examples/copper.ron")]
struct App {}

fn main() -> CuResult<()> {
    cu29::install_shutdown_handler()?;
    let log = std::env::temp_dir().join("cu_mid360_example.copper");
    App::builder()
        .with_log_path(&log, Some(64 * 1024 * 1024))?
        .build()?
        .run_until_shutdown()?;
    Ok(())
}
