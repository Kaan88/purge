//! M4-SCAN-COM: the CLS-AUTOPLAY and COM-MEDIA scanners and the places COM-SHELLEX reads since M4,
//! run through the sealing driver as the pipeline runs them. Every source is a fixture; the shared
//! data is read over it as the pipeline reads it, and the real policy bands what the scanners return.
//!
//! - `autoplay.rs`: AutoPlay handlers by ProgID and by class, and their event entries.
//! - `media.rs`: DirectShow filter instances and Media Foundation transforms; the category rule.
//! - `shellex.rs`: COM-SHELLEX's M4 places, the sync root rule and the unchanged M1b places.
//! - `common.rs`: the common list of docs/M4_PLAN.md §5.2 for all three.
//!
//! Every new item any test sees is checked by `World::check`: never Safe nor ticked in any mode, the
//! `NewScanner` row mark, an action of the existing executor pairs, no structural container as a key.

mod autoplay;
mod common;
mod media;
mod shellex;
mod world;
