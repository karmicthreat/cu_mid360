//! Compile-time proof that the opt-in `Mid360LidarWithStats` /
//! `Mid360ImuWithStats` tasks wire into a cu29 graph: the
//! `copper_runtime` macro type-checks every connection in
//! `tests/config/stats_graph.ron` against the tasks' `output_msg!(A, B)` tuples.
//! The app is never run (that would bind real sockets); building this test
//! target is the check.

use cu_mid360::{Mid360PointCloud, Mid360StreamStats};
use cu_sensor_payloads::ImuPayload;
use cu29::prelude::*;

macro_rules! sink {
    ($name:ident, $ty:ty) => {
        #[derive(Reflect)]
        pub struct $name;
        impl Freezable for $name {}
        impl CuSinkTask for $name {
            type Resources<'r> = ();
            type Input<'m> = input_msg!($ty);
            fn new(_c: Option<&ComponentConfig>, _r: Self::Resources<'_>) -> CuResult<Self> {
                Ok(Self)
            }
            fn process(&mut self, _ctx: &CuContext, _i: &Self::Input<'_>) -> CuResult<()> {
                Ok(())
            }
        }
    };
}

sink!(CloudSink, Mid360PointCloud);
sink!(ImuSink, ImuPayload);
sink!(StatsSink, Mid360StreamStats);

#[copper_runtime(config = "tests/config/stats_graph.ron")]
struct StatsGraphApp {}

#[test]
fn with_stats_tasks_wire_into_a_graph() {
    // Reaching here means the graph above type-checked.
    let _ = std::mem::size_of::<StatsGraphApp>();
}
