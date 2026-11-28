//! The set of packs a scan may use: compiled in, never read from a file (invariants I6 and I10).
//!
//! [`PackSet::shipped`] parses the packs of `kb/packs` that [`SHIPPED`] embeds with `include_str!`, as
//! `purge_identity::kbdata` embeds its data, and lints each again at load against the deny list of a
//! sample system. A pack that fails is not loaded and the whole set is an error: the shipped data is
//! tested (`tests/shipped.rs`), so this happens only in a build whose packs were never run through the
//! lint.
//!
//! There is no constructor from a path, a directory, an environment variable or a run-time string:
//! [`PackSet::compiled`] takes `&'static` texts, which in practice means text compiled into the binary.
//! Raising rules therefore load only from the compiled-in set (I6), and the broker, which links this
//! crate, reads no pack from a place the user can write (I10). The CLI's `kb lint` reads a given file
//! into a [`Pack`] for the lint; a `Pack` never becomes part of a `PackSet` that way.

use std::sync::OnceLock;

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;

use crate::lint::{LintError, lint_json};
use crate::pack::Pack;
use crate::shipped::SHIPPED;

/// One pack compiled into the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShippedPack {
    /// The file name under `kb/packs` (`mozilla.json`).
    pub file: &'static str,
    /// The file's text, from `include_str!`.
    pub json: &'static str,
}

/// Why a compiled-in set did not load.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackSetError {
    /// A pack failed the lint (or did not parse).
    #[error("{file}: {}", .errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Lint {
        /// The pack's file.
        file: &'static str,
        /// Every problem.
        errors: Vec<LintError>,
    },
    /// Two packs have one id.
    #[error("{file}: pack id {id:?} is used by another pack")]
    DuplicateId {
        /// The second pack's file.
        file: &'static str,
        /// The id.
        id: String,
    },
}

/// The packs a scan may use.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackSet {
    packs: Vec<Pack>,
}

impl PackSet {
    /// The packs shipped with this build (`kb/packs`, through [`SHIPPED`]), loaded once.
    pub fn shipped() -> Result<&'static PackSet, &'static PackSetError> {
        static SET: OnceLock<Result<PackSet, PackSetError>> = OnceLock::new();
        SET.get_or_init(|| PackSet::compiled(SHIPPED)).as_ref()
    }

    /// Parses and lints compiled-in packs. Each must pass the lint against the deny list of
    /// [`GuardEnv::sample`] (the real system's facts are checked again by the guard at scan time), and
    /// ids must be unique.
    pub fn compiled(files: &'static [ShippedPack]) -> Result<PackSet, PackSetError> {
        let deny = DenyList::compile(&GuardEnv::sample());
        let mut packs: Vec<Pack> = Vec::with_capacity(files.len());
        for file in files {
            let pack = lint_json(file.json, &deny).map_err(|errors| PackSetError::Lint {
                file: file.file,
                errors,
            })?;
            if packs.iter().any(|p| p.id == pack.id) {
                return Err(PackSetError::DuplicateId {
                    file: file.file,
                    id: pack.id,
                });
            }
            packs.push(pack);
        }
        Ok(PackSet { packs })
    }

    /// The packs, in the order of their files.
    pub fn packs(&self) -> &[Pack] {
        &self.packs
    }

    /// The pack with this id.
    pub fn get(&self, id: &str) -> Option<&Pack> {
        self.packs.iter().find(|p| p.id == id)
    }

    /// The number of packs.
    pub fn len(&self) -> usize {
        self.packs.len()
    }

    /// Whether there is no pack.
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }
}
