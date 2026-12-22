fn main() {
    // What Copper's log macros and runtime need at compile time.
    #[cfg(feature = "copper")]
    cu29_build::setup();
}
