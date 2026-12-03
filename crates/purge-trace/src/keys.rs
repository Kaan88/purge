//! The key-object table (docs/M5_PLAN.md §2.4): registry delete events name their key by its kernel
//! object, often with an empty name. The table maps an object to the kernel name it was opened as,
//! filled from the tree's successful `CreateKey` and `OpenKey` and emptied by its `CloseKey`. An object
//! not in it is never guessed at; the reducer counts it in `unresolved`. Every name is charged to the
//! reducer's memory budget ([`Mem`]): past it, no new object is remembered.

use std::collections::HashMap;

use purge_model::MAX_TRACE_KEY_OBJECTS;

use crate::store::Mem;

/// Object → kernel name (`\REGISTRY\MACHINE\…`), at most [`MAX_TRACE_KEY_OBJECTS`] entries.
#[derive(Debug, Default)]
pub struct KeyTable {
    names: HashMap<u64, String>,
}

impl KeyTable {
    /// Remembers `object` as `name`, charging `mem`. When the table is full or the budget is spent a
    /// new object is not remembered (whatever it names later is unresolved, and the budget records
    /// the gap); an object already in it is renamed, since the kernel reuses an address once the key
    /// was closed even if the close was lost.
    /// Returns false when a tracking limit refuses the name.
    pub fn insert(&mut self, object: u64, name: String, mem: &mut Mem) -> bool {
        if object == 0 {
            return true;
        }
        if let Some(old) = self.names.remove(&object) {
            mem.refund(Mem::cost(&old));
        } else if self.names.len() >= MAX_TRACE_KEY_OBJECTS {
            return false;
        }
        if mem.charge(Mem::cost(&name)) {
            self.names.insert(object, name);
            true
        } else {
            false
        }
    }

    /// The name of `object`, if it is open.
    #[must_use]
    pub fn get(&self, object: u64) -> Option<&str> {
        self.names.get(&object).map(String::as_str)
    }

    /// Forgets `object` (a `CloseKey`), giving its name's cost back to `mem`.
    pub fn remove(&mut self, object: u64, mem: &mut Mem) {
        if let Some(old) = self.names.remove(&object) {
            mem.refund(Mem::cost(&old));
        }
    }

    /// How many objects are open.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The kernel name a `CreateKey` / `OpenKey` opened: `relative` itself when it is absolute
    /// (`\REGISTRY\…`); else `relative` below `base_name` when that is absolute; else below the
    /// name of `base_object` from the table. `None` when none of these holds.
    #[must_use]
    pub fn resolve_open(
        &self,
        base_object: u64,
        base_name: &str,
        relative: &str,
    ) -> Option<String> {
        if is_absolute(relative) {
            return Some(relative.to_owned());
        }
        let base = if is_absolute(base_name) {
            base_name
        } else if base_object != 0 {
            self.get(base_object)?
        } else {
            return None;
        };
        Some(join(base, relative))
    }

    /// The kernel name of the key a delete, set or close event names: its `key_name` when that is
    /// absolute, else the table's name of `object`.
    #[must_use]
    pub fn resolve(&self, object: u64, key_name: &str) -> Option<String> {
        if is_absolute(key_name) {
            return Some(key_name.to_owned());
        }
        self.get(object).map(str::to_owned)
    }
}

/// Whether a kernel registry name starts at the root (`\REGISTRY\`, any case).
fn is_absolute(name: &str) -> bool {
    name.get(..10)
        .is_some_and(|h| h.eq_ignore_ascii_case(r"\REGISTRY\"))
}

/// `relative` below `base` (an empty `relative` is `base` itself).
fn join(base: &str, relative: &str) -> String {
    if relative.is_empty() {
        return base.to_owned();
    }
    format!("{}\\{relative}", base.strip_suffix('\\').unwrap_or(base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_resolve_from_absolute_names_or_open_objects_only() {
        let mut t = KeyTable::default();
        let m = &mut Mem::default();
        t.insert(0x10, r"\REGISTRY\MACHINE\SOFTWARE".into(), m);
        assert_eq!(
            t.resolve_open(0, "", r"\REGISTRY\MACHINE\SOFTWARE\A")
                .as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE\A")
        );
        assert_eq!(
            t.resolve_open(0x99, r"\Registry\Machine\SOFTWARE", "B")
                .as_deref(),
            Some(r"\Registry\Machine\SOFTWARE\B")
        );
        assert_eq!(
            t.resolve_open(0x10, "", r"Vendor\App").as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE\Vendor\App")
        );
        assert_eq!(
            t.resolve_open(0x10, "SOFTWARE", "").as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE")
        );
        // Never guessed: an unknown base, a relative base name, no base at all.
        assert_eq!(t.resolve_open(0x11, "", "x"), None);
        assert_eq!(t.resolve_open(0, "SOFTWARE", "x"), None);
        assert_eq!(t.resolve_open(0, "", "SOFTWARE\\x"), None);
        assert_eq!(
            t.resolve(0x10, "").as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE")
        );
        assert_eq!(
            t.resolve(0x10, "Other").as_deref(),
            Some(r"\REGISTRY\MACHINE\SOFTWARE")
        );
        assert_eq!(
            t.resolve(0x11, r"\REGISTRY\USER\S-1-5-18\X").as_deref(),
            Some(r"\REGISTRY\USER\S-1-5-18\X")
        );
        assert_eq!(t.resolve(0x11, ""), None);
        t.remove(0x10, m);
        assert_eq!(t.resolve(0x10, ""), None);
        assert!(t.is_empty());
        assert_eq!(m.used(), 0);
        t.insert(0, "x".into(), m);
        assert!(t.is_empty(), "a null object is never remembered");
    }

    #[test]
    fn the_table_is_capped() {
        let mut t = KeyTable::default();
        let m = &mut Mem::default();
        for i in 1..=(MAX_TRACE_KEY_OBJECTS as u64 + 10) {
            t.insert(i, String::new(), m);
        }
        assert_eq!(t.len(), MAX_TRACE_KEY_OBJECTS);
        t.insert(1, "renamed".into(), m);
        assert_eq!(t.get(1), Some("renamed"));
        assert_eq!(t.get(MAX_TRACE_KEY_OBJECTS as u64 + 1), None);
        // Long names: the budget binds long before the count does.
        let mut t = KeyTable::default();
        let m = &mut Mem::default();
        let long = "k".repeat(32_000);
        for i in 1..=5_000u64 {
            t.insert(i, long.clone(), m);
        }
        assert!(m.used() <= crate::store::MAX_MEMORY && m.starved());
        assert!(t.len() < 5_000);
    }
}
