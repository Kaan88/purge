//! Always keep rules and their restricted wire form.

use std::collections::HashSet;

use purge_model::exec::op::Sha256Hex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{casefold, methods::ItemKind};

/// The maximum number of rules the client can save and pass to the broker.
pub const MAX_RULES: usize = 1000;
/// The maximum byte length of a rule's name.
pub const MAX_NAME: usize = 2048;
/// Total ancestor digests per request. At 67 JSON bytes each this leaves room in the 4 MiB pipe
/// frame for the rules themselves and the selection.
pub const MAX_ANCESTOR_DIGESTS: usize = 32_768;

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
        let ancestors = match family(self.kind) {
            Family::Path | Family::Registry => {
                ancestor_names(&self.name).map(digest_name).collect()
            }
            Family::Other(_) => Vec::new(),
        };
        KeepRestriction {
            kind: self.kind,
            name: digest_name(&self.name),
            ancestors,
        }
    }

    /// Encodes the whole list, or refuses it if it cannot fit. Never omits a rule or ancestor.
    pub fn restrictions(rules: &[Self]) -> Option<Vec<KeepRestriction>> {
        if rules.len() > MAX_RULES {
            return None;
        }
        let mut budget = MAX_ANCESTOR_DIGESTS;
        rules
            .iter()
            .map(|rule| {
                let restriction = rule.restriction();
                budget = budget.checked_sub(restriction.ancestors.len())?;
                Some(restriction)
            })
            .collect()
    }
}

/// An Always keep restriction submitted with plan creation. The name digest cannot name an
/// executable target. The broker can only compare it against paths or names in its own scan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeepRestriction {
    kind: ItemKind,
    name: Sha256Hex,
    /// Digests of strict ancestor prefixes. Required so an older rule payload cannot silently
    /// leave an ancestor unprotected.
    ancestors: Vec<Sha256Hex>,
}

impl KeepRestriction {
    /// Checks both the rule count and the per-rule and total ancestor counts.
    pub fn within_limits(rules: &[Self]) -> bool {
        rules.len() <= MAX_RULES
            && rules.iter().all(|rule| rule.ancestors.len() <= MAX_NAME)
            && rules.iter().map(|rule| rule.ancestors.len()).sum::<usize>() <= MAX_ANCESTOR_DIGESTS
    }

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
        for name in ancestor_names(name) {
            let ancestor = digest_name(name);
            if trees.clone().any(|rule| rule.name == ancestor) {
                return true;
            }
        }
        false
    }
}

/// The submitted strict ancestors, indexed once per plan request.
pub struct KeepAncestors(HashSet<(Family, Sha256Hex)>);

impl KeepAncestors {
    /// Indexes ancestors of filesystem and registry rules.
    pub fn new(rules: &[KeepRestriction]) -> Self {
        Self(
            rules
                .iter()
                .filter(|rule| matches!(family(rule.kind), Family::Path | Family::Registry))
                .flat_map(|rule| {
                    rule.ancestors
                        .iter()
                        .map(move |&digest| (family(rule.kind), digest))
                })
                .collect(),
        )
    }

    /// Whether a broker-owned row would remove something strictly below it that a rule keeps.
    pub fn contains(&self, kind: ItemKind, name: &str) -> bool {
        !self.0.is_empty() && self.0.contains(&(family(kind), digest_name(name)))
    }
}

fn ancestor_names(name: &str) -> impl Iterator<Item = &str> {
    let name = name.trim_end_matches('\\');
    name.match_indices('\\')
        .map(|(at, _)| &name[..at])
        .filter(|prefix| !prefix.is_empty() && !prefix.ends_with('\\'))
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
    ancestor_names(child).any(|prefix| casefold::eq_ignore_case(prefix, parent))
}

#[derive(PartialEq, Eq, Hash)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestors_are_strict_folded_and_scoped_to_the_kind_family() {
        let rule = KeepRule::new(ItemKind::Unknown, r"c:\Straße\App\Profiles\").unwrap();
        let restriction = rule.restriction();
        let ancestors = KeepAncestors::new(std::slice::from_ref(&restriction));
        assert!(ancestors.contains(ItemKind::Folder, r"C:\STRAßE\APP\"));
        assert!(ancestors.contains(ItemKind::Unknown, r"c:\Straße"));
        assert!(!ancestors.contains(ItemKind::Folder, r"C:\Straße\App\Profiles"));
        assert!(!ancestors.contains(ItemKind::Folder, r"C:\Straße\Ap"));
        assert!(!ancestors.contains(ItemKind::RegistryKey, r"C:\Straße\App"));
        assert!(
            serde_json::from_value::<KeepRestriction>(serde_json::json!({
                "kind": "unknown", "name": restriction.name,
            }))
            .is_err(),
            "old rule payload without ancestors"
        );
    }

    #[test]
    fn request_limits_count_rules_and_ancestor_digests() {
        let rule = KeepRule::new(ItemKind::Folder, &format!("C:\\{}", "a\\".repeat(40))).unwrap();
        let restriction = rule.restriction();
        assert!(KeepRestriction::within_limits(std::slice::from_ref(
            &restriction
        )));
        assert!(!KeepRestriction::within_limits(&vec![
            restriction;
            MAX_RULES
        ]));
        assert!(KeepRule::restrictions(&vec![rule; MAX_RULES]).is_none());
        let flat = KeepRule::new(ItemKind::Service, "a").unwrap().restriction();
        assert!(!KeepRestriction::within_limits(&vec![flat; MAX_RULES + 1]));
    }
}
