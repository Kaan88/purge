//! The Rust UI's view models (docs/UI_RUST_PLAN.md, packages UI-MODEL-*): plain state machines that
//! take engine and broker results in and give requests and view state out. No I/O, no toolkit.

pub mod assist;
pub mod broker_link;
mod call_error;
use purge_rpc::casefold;
pub mod history;
pub mod info_bar;
pub mod keep;
pub mod leftovers;
pub mod level;
pub mod local_time;
pub mod pipeline;
pub mod programs;
pub mod records;
pub mod registry_label;
pub mod vault;

pub use call_error::CallError;
