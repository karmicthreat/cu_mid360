// cu29's `debug!`/log macros need LOG_INDEX_DIR set at compile time (it's where
// the structured-log string index is written). Point it at this crate's OUT_DIR,
// matching cu29's own crates. Required for any crate that uses cu29 log macros.
fn main() {
    println!(
        "cargo:rustc-env=LOG_INDEX_DIR={}",
        std::env::var("OUT_DIR").unwrap()
    );
}
