//! `Purge.exe`, the window (docs/UI_RUST_PLAN.md), on the shared Rust toolkit `mdshared-ui`. Its
//! look is the approved mockup's (`mockup/rust-ui`, 1225d9a): one combined design and Bold, the
//! colour presets in light and dark, the page transitions, high contrast.
//!
//! The shell (UI-SHELL) is the host loop, the accessibility tree, the title row, the rail, the
//! pages, the settings and the launch markers. The Programs page is fed by the engine
//! (`purge-engine.exe` beside this exe) through `link` (UI-WIRE); the other pages wait for wave 2
//! (`model`).
#![windows_subsystem = "windows"]

fn main() {
    main_impl();
}

include!("main_body.rs");
