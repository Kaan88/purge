//! What the reducer may hold while it runs (Fable review of M5-PARSE, B1): one memory budget over
//! everything a hostile stream can make it store (the key-object table, file names seen before a
//! rename, the created entries, the containers and removals waiting for the end), and
//! the index that finds a stored target without a second copy of its path.
//!
//! The caps on entries alone do not bound memory: names may be 32 767 characters, so 100 000 key
//! objects or 80 000 created files would need gigabytes, and a failed allocation aborts the broker
//! past any panic catch. Past the budget the reducer counts instead of storing, stops remembering
//! key names, and the trace has a gap.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};

use purge_model::TraceTarget;

/// Most bytes the reducer's stored names and their bookkeeping may take (an estimate: each
/// stored name counts its length and [`OVERHEAD`]).
pub const MAX_MEMORY: usize = 64 << 20;
/// What one stored name costs beyond its bytes: its allocation, its map entry, its record.
pub const OVERHEAD: usize = 96;

/// The memory budget.
#[derive(Debug, Default)]
pub struct Mem {
    used: usize,
    starved: bool,
}

impl Mem {
    /// The cost of storing `s`.
    #[must_use]
    pub fn cost(s: &str) -> usize {
        s.len().saturating_add(OVERHEAD)
    }

    /// Takes `bytes` from the budget, or refuses and remembers that something was not stored.
    pub fn charge(&mut self, bytes: usize) -> bool {
        let charged = self.try_charge(bytes);
        self.starved |= !charged;
        charged
    }

    /// Takes `bytes` for optional name caching. Refusal alone does not mark a trace gap.
    pub(crate) fn try_charge(&mut self, bytes: usize) -> bool {
        match self.used.checked_add(bytes) {
            Some(total) if total <= MAX_MEMORY => {
                self.used = total;
                true
            }
            _ => false,
        }
    }

    /// Gives `bytes` back when a stored name is discarded.
    pub fn refund(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }

    /// The bytes in use, by the estimate.
    #[must_use]
    pub fn used(&self) -> usize {
        self.used
    }

    /// Whether anything was not stored for want of memory (a gap).
    #[must_use]
    pub fn starved(&self) -> bool {
        self.starved
    }
}

/// No next record.
pub const END: u32 = u32::MAX;

/// A stored record with a target, chained to the next record of the same hash.
pub trait Chained {
    /// Its target.
    fn target(&self) -> &TraceTarget;
    /// The next record in its hash chain, or [`END`].
    fn next(&self) -> u32;
}

/// Finds records by target, case-insensitively, keeping only a hash per record: the path is
/// stored once, in the record.
#[derive(Debug, Default)]
pub struct Index {
    state: RandomState,
    heads: HashMap<u64, u32>,
}

impl Index {
    /// The hash of a target's kind and folded path.
    #[must_use]
    pub fn hash(&self, key: bool, path: &str) -> u64 {
        let mut h = self.state.build_hasher();
        key.hash(&mut h);
        for c in path.chars().flat_map(char::to_lowercase) {
            c.hash(&mut h);
        }
        h.finish()
    }

    /// The record of `items` whose target is (`key`, `path`).
    #[must_use]
    pub fn find<T: Chained>(&self, items: &[T], key: bool, path: &str) -> Option<u32> {
        self.find_hashed(items, key, path, self.hash(key, path))
    }

    fn find_hashed<T: Chained>(
        &self,
        items: &[T],
        key: bool,
        path: &str,
        hash: u64,
    ) -> Option<u32> {
        let mut at = *self.heads.get(&hash)?;
        while let Some(item) = items.get(at as usize) {
            let t = item.target();
            if matches!(t, TraceTarget::RegKey { .. }) == key && eq_fold(t.path(), path) {
                return Some(at);
            }
            at = item.next();
        }
        None
    }

    /// Checks a DOS path and its whole-component ancestors against an append-only snapshot.
    /// Hash each component once, even when the path has thousands of separators.
    pub fn contains_path_or_ancestor<T: Chained>(
        &self,
        items: &[T],
        path: &str,
        before: usize,
    ) -> bool {
        if before == 0 {
            return false;
        }
        let contains = |prefix, hash| {
            self.find_hashed(items, false, prefix, hash)
                .is_some_and(|ix| (ix as usize) < before)
        };
        let mut h = self.state.build_hasher();
        false.hash(&mut h);
        for (at, ch) in path.char_indices() {
            if ch == '\\' && at > 2 && contains(&path[..at], h.finish()) {
                return true;
            }
            for folded in ch.to_lowercase() {
                folded.hash(&mut h);
            }
            if at == 2 && ch == '\\' && contains(&path[..3], h.finish()) {
                return true;
            }
        }
        contains(path, h.finish())
    }

    /// Makes record `ix` the head of its chain; gives the old head, for the record's `next`.
    pub fn insert(&mut self, key: bool, path: &str, ix: u32) -> u32 {
        let h = self.hash(key, path);
        self.heads.insert(h, ix).unwrap_or(END)
    }
}

/// Whether two names are the same but for case.
#[must_use]
pub fn eq_fold(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// The kind of a target as the index keys it.
#[must_use]
pub fn is_key(t: &TraceTarget) -> bool {
    matches!(t, TraceTarget::RegKey { .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct R(TraceTarget, u32);
    impl Chained for R {
        fn target(&self) -> &TraceTarget {
            &self.0
        }
        fn next(&self) -> u32 {
            self.1
        }
    }

    #[test]
    fn the_index_finds_by_kind_and_folded_path() {
        let mut ix = Index::default();
        let mut items = Vec::new();
        for (key, p) in [(false, r"C:\A"), (true, r"HKLM\A"), (false, r"C:\B")] {
            let t = if key {
                TraceTarget::RegKey { path: p.into() }
            } else {
                TraceTarget::Path { path: p.into() }
            };
            let next = ix.insert(key, p, items.len() as u32);
            items.push(R(t, next));
        }
        assert_eq!(ix.find(&items, false, r"c:\a"), Some(0));
        assert_eq!(ix.find(&items, true, r"hklm\a"), Some(1));
        assert_eq!(ix.find(&items, true, r"C:\A"), None);
        assert_eq!(ix.find(&items, false, r"C:\C"), None);
        let mut m = Mem::default();
        assert!(m.charge(MAX_MEMORY));
        assert!(!m.charge(1) && m.starved());
        m.refund(10);
        assert_eq!(m.used(), MAX_MEMORY - 10);
    }
}
