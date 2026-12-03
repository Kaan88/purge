//! Always keep rules and their restricted wire form.

use purge_model::exec::op::Sha256Hex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{casefold, methods::ItemKind};

/// The maximum number of rules the client can save and pass to the broker.
pub const MAX_RULES: usize = 1000;
/// The maximum byte length of a rule's name.
pub const MAX_NAME: usize = 2048;

/// One Always keep rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepRule {
    /// The kind of item the rule names.
    pub kind: ItemKind,
    /// The broker's display name for the target.
    pub name: String,
}

impl KeepRule {
    /// Creates a rule from a displayed name, trimming surrounding whitespace.
    pub fn new(kind: ItemKind, name: &str) -> Option<Self> {
        let rule = Self {
            kind,
            name: name.trim().to_owned(),
        };
        rule.is_valid().then_some(rule)
    }

    /// Validates a stored rule before applying it.
    pub fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= MAX_NAME
            && self.name == self.name.trim()
            && !self.name.chars().any(char::is_control)
    }

    /// Whether the rule keeps the row itself or a row within the rule's descendant scope.
    pub fn keeps(&self, kind: ItemKind, name: &str) -> bool {
        family(self.kind) == family(kind)
            && (casefold::eq_ignore_case(
                name.trim_end_matches('\\'),
                self.name.trim_end_matches('\\'),
            ) || (keeps_descendants(self.kind) && strictly_inside(name, &self.name)))
    }

    /// Whether this rule names something strictly inside a potential whole-tree target.
    pub fn lies_inside(&self, kind: ItemKind, name: &str) -> bool {
        let parent = family(kind);
        (parent == Family::Path || kind == ItemKind::RegistryKey)
            && family(self.kind) == parent
            && strictly_inside(&self.name, name)
    }

    /// The rule's label in Settings.
    pub fn text(&self) -> String {
        format!("{} · {}", self.kind.label(), self.name)
    }

    /// Converts a local rule into a restriction that can only match broker-owned scan rows.
    pub fn restriction(&self) -> KeepRestriction {
        KeepRestriction {
            kind: self.kind,
            name: digest_name(&self.name),
        }
    }
}

/// An Always keep restriction submitted with plan creation. The name digest cannot name an
/// executable target. The broker can only compare it against paths or names in its own scan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeepRestriction {
    kind: ItemKind,
    name: Sha256Hex,
}

impl KeepRestriction {
    /// Whether any restriction covers this broker-owned scan row.
    pub fn covers(rules: &[Self], kind: ItemKind, name: &str) -> bool {
        let family = family(kind);
        let matching = rules
            .iter()
            .filter(|rule| self::family(rule.kind) == family);
        let exact = digest_name(name);
        if matching.clone().any(|rule| rule.name == exact) {
            return true;
        }
        let trees = matching.filter(|rule| keeps_descendants(rule.kind));
        if trees.clone().next().is_none() {
            return false;
        }
        for (at, _) in name.match_indices('\\') {
            let ancestor = digest_name(&name[..at]);
            if trees.clone().any(|rule| rule.name == ancestor) {
                return true;
            }
        }
        false
    }
}

fn digest_name(name: &str) -> Sha256Hex {
    let name = casefold::to_upper_invariant(name.trim_end_matches('\\'));
    let mut hash = Sha256::new();
    hash.update(b"Purge Always keep v1\0");
    hash.update(name);
    Sha256Hex(hash.finalize().into())
}

fn keeps_descendants(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Folder | ItemKind::Unknown | ItemKind::RegistryKey
    )
}

fn strictly_inside(child: &str, parent: &str) -> bool {
    let parent = parent.trim_end_matches('\\');
    child.chars().nth(parent.chars().count()) == Some('\\')
        && casefold::starts_with_ignore_case(child, parent)
}

#[derive(PartialEq, Eq)]
enum Family {
    Path,
    Registry,
    Other(ItemKind),
}

fn family(kind: ItemKind) -> Family {
    match kind {
        ItemKind::File | ItemKind::Folder | ItemKind::Unknown => Family::Path,
        ItemKind::RegistryKey | ItemKind::RegistryValue | ItemKind::RegistryData => {
            Family::Registry
        }
        other => Family::Other(other),
    }
}
