//! Compile-time proof that the batch tasks and the statistics relay wire into a
//! copper graph (`tests/config/batch_graph.ron`), with logging switched off
//! for the point-batch task only: the `copper_runtime` macro type-checks every
//! connection against the tasks' `output_msg!` / `input_msg!` types. The app is
//! never run (that would bind real sockets); building this target is the check.
//! (`touch` this file after editing the RON: cargo does not track it.)

use cu_mid360::{Mid360ImuBatch, Mid360PointBatch, Mid360StreamStats};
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

sink!(PointBatchSink, Mid360PointBatch);
sink!(ImuBatchSink, Mid360ImuBatch);
sink!(StatsSink, Mid360StreamStats);

#[copper_runtime(config = "tests/config/batch_graph.ron")]
struct BatchGraphApp {}

#[test]
fn batch_tasks_and_relay_wire_into_a_graph() {
    let _ = std::mem::size_of::<BatchGraphApp>();
}

/// Copper's debug tools look tasks up by type path, so the two batch tasks, one
/// generic type, must not share one.
#[cfg(feature = "reflect")]
#[test]
fn reflection_names_each_batch_task() {
    use cu_mid360::{Mid360ImuBatchSource, Mid360PointBatchSource};
    assert_eq!(
        Mid360PointBatchSource::type_path(),
        "cu_mid360::Mid360PointBatchSource"
    );
    assert_eq!(
        Mid360ImuBatchSource::type_path(),
        "cu_mid360::Mid360ImuBatchSource"
    );
}
