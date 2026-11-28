//! Knowledge packs: the format, the compiled-in set and the lint (ENGINE_PLAN.md §5.9, docs/M4_PLAN.md
//! §4.2 package 3). Matching packs against a fingerprint is `X-KB`'s (package 12), not this crate's.
//!
//! - [`Pack`]: one pack document (`kb/packs/*.json`), parsed ([`pack`] has the format).
//! - [`Template`]: a location of a pack: a whitelisted [`purge_model::PlaceToken`], then segments with
//!   the placeholders `{guid} {sid} {ver} {install_hash}` and at most one `*` ([`template`]).
//! - [`lint()`] / [`lint_json`]: what a pack may name, checked by `purge-guard` against a [`DenyList`]
//!   ([`mod@lint`] has the rules). [`LintError`] names each problem and the field it is in.
//! - [`PackSet`]: the packs a scan may use. Only [`PackSet::shipped`] (and [`PackSet::compiled`] over
//!   `&'static` texts) makes one, so raising rules load only from the compiled-in set (I6).
//!
//! # What this crate never does (I6, I10)
//!
//! No I/O: it reads no file, no directory, no environment variable, no registry (a test holds its
//! sources to that). The packs are `include_str!` text; the CLI's `kb lint` reads the file it is given
//! and hands the text here. It depends on `purge-model` and `purge-guard` only.
//!
//! # A pack only suggests (I6)
//!
//! Nothing here can make a rule Tier A or preselected: a pack declares no tier, only a `max_weight`
//! capped at [`MAX_PACK_WEIGHT`] (the weight of `KnowledgeRule` evidence), and the evidence kind's tier
//! is `purge-model`'s data (Tier B, package M4-POLICY).
//!
//! [`DenyList`]: purge_guard::deny::DenyList

pub mod lint;
pub mod pack;
mod set;
mod shipped;
pub mod template;

pub use lint::{BLOCKED_DOTFILES, Field, LintError, lint, lint_json};
pub use pack::{FileAssoc, LeftoverRule, MAX_PACK_WEIGHT, MatchRule, NamePattern, Pack};
pub use set::{PackSet, PackSetError, ShippedPack};
pub use shipped::SHIPPED;
pub use template::{ExpandError, Placeholder, Template, TemplateError, Values};
