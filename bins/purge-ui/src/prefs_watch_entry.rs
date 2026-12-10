//! Main-thread host regression; unit tests run in their ordinary harness.
#![allow(dead_code, unused_imports)]

fn main() {
    prefs_watch_host::run();
}

mod prefs_watch_host;
include!("main_body.rs");
