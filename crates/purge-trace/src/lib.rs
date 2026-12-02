//! Watching an uninstaller (docs/M5_PLAN.md §2.1 to §2.4): the pure half. The broker's session thread
//! (M5-BROKER) hands every event to a [`Reducer`]; at the end the reducer gives the trace document
//! `purge.trace/1` ([`purge_model::TraceDoc`]) that goes into the fingerprint.
//!
//! - [`RawEvent`] (`raw.rs`): the input, a mirror of M5-ETW's `purge_win::etw::RawEvent`.
//! - [`layouts`]: the hand-written event layouts, read from this PC's provider metadata.
//! - [`decode()`]: one payload by its layout, behind a version gate.
//! - [`tree`]: the watched processes (§2.3); [`keys`]: the key-object table; [`paths`]: kernel names
//!   to canonical targets; [`helpers`]: the Windows programs a child may be.
//! - [`reduce`]: [`Reducer::push`] per event, [`Reducer::finish`] to the document; [`store`]: its
//!   memory budget and target index.
//! - [`record`]: `purge.etw-rec/1`, a stream saved as JSON lines, to replay a VM capture in a test.
//! - `fixture` (feature `fixture`, and in this crate's tests): synthetic events from the layouts.
//!
//! What holds for this crate (M5-CONTRACT):
//!
//! - No unsafe code (T7): the event payloads come from the kernel but are parsed as untrusted bytes, in
//!   bounds-checked safe Rust only. The Win32 calls live in `purge-win` behind its `etw` feature.
//! - Only the broker links it (T10, `xtask check-deps`): no other workspace member depends on it, under
//!   any feature, as any kind of dependency, and it depends on no `purge-win`.
#![forbid(unsafe_code)]

pub mod decode;
#[cfg(any(test, feature = "fixture"))]
pub mod fixture;
pub mod helpers;
pub mod keys;
pub mod layouts;
pub mod paths;
pub mod raw;
pub mod record;
pub mod reduce;
pub mod store;
pub mod tree;

#[cfg(test)]
mod tests;

pub use decode::{Event, decode};
pub use raw::{Guid, RawEvent};
pub use reduce::{Config, Reducer, reduce};
pub use tree::{Root, Rules};
