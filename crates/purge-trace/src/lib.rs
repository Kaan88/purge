//! Watching an uninstaller (docs/M5_PLAN.md §2.1 to §2.4): the pure half. **Empty** until package
//! M5-PARSE fills it with the decoder of the hand-written event layouts, the process tree, the key-object
//! table, the path mapping, the reducer to `purge_model::TraceDoc` and the `purge.etw-rec/1` record form.
//!
//! What holds for this crate from the start (M5-CONTRACT):
//!
//! - No unsafe code (T7): the event payloads come from the kernel but are parsed as untrusted bytes, in
//!   bounds-checked safe Rust only. The Win32 calls live in `purge-win` behind its `etw` feature.
//! - Only the broker links it (T10, `xtask check-deps`): no other workspace member depends on it, under
//!   any feature, as any kind of dependency, and it depends on no `purge-win`.
#![forbid(unsafe_code)]
