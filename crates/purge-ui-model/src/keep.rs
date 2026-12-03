//! "Always keep" (docs/M4_PLAN.md F6, S3): the user's rules of leftovers Purge must never tick.
//!
//! A rule names one item as the broker named it (`CandidateRow::display_name`) and the kind of thing
//! it is. A row of a later scan that the rule names, or that lies inside a kept folder or key, is
//! "Kept by your rule": unticked and not tickable. Rules only ever take ticks away.
//!
//! The UI saves the rules in `%LOCALAPPDATA%\Purge\keep.json` and sends them as restrictions with
//! `plan.create`. The broker applies them to its own scan. This module does no I/O.
//!
//! A file that is there but cannot be read as a whole (bad JSON, a newer version, a rule that is not
//! well formed, too many rules) keeps **nothing** and is **never written over**: it may hold rules a
//! newer Purge wrote, and an empty list saved over it would lose them. [`KeepList::to_json`] answers
//! `None` then, and every change is refused.

pub use purge_rpc::keep::{KeepRule, MAX_NAME, MAX_RULES};
use purge_rpc::methods::ItemKind;
use serde::{Deserialize, Serialize};

use crate::casefold;

/// The file's name in Purge's folder of `%LOCALAPPDATA%`.
pub const FILE_NAME: &str = "keep.json";

/// The file's format. A file of a higher version is not read (and so never written over).
pub const VERSION: u32 = 1;

/// The file as written.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    rules: Vec<KeepRule>,
}

/// Why a change of the rules was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepRefused {
    /// The file could not be read, so it is left as it is and nothing is changed.
    Unreadable,
    /// [`MAX_RULES`] rules already.
    Full,
}

/// The user's rules, as the file gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeepList {
    rules: Vec<KeepRule>,
    unreadable: bool,
}

impl KeepList {
    /// The rules of the file's text; `None` is no file (no rules yet). A text that is not a whole,
    /// well-formed file of this version gives a list that keeps nothing and is never written.
    pub fn from_file(text: Option<&str>) -> KeepList {
        match text.map(parse) {
            None => KeepList::default(),
            Some(Some(rules)) => KeepList {
                rules,
                unreadable: false,
            },
            Some(None) => KeepList::unreadable(),
        }
    }

    /// A file that is there but could not be read: nothing is kept, and it is never written over.
    pub fn unreadable() -> KeepList {
        KeepList {
            rules: Vec::new(),
            unreadable: true,
        }
    }

    /// The file could not be read: nothing is kept and nothing may change.
    pub fn is_unreadable(&self) -> bool {
        self.unreadable
    }

    /// The rules, in the order they were made.
    pub fn rules(&self) -> &[KeepRule] {
        &self.rules
    }

    /// Whether any rule keeps an item of `kind` named `name`.
    pub fn keeps(&self, kind: ItemKind, name: &str) -> bool {
        self.rules.iter().any(|r| r.keeps(kind, name))
    }

    /// Adds `rule`; `Ok(false)` when the same rule is there already.
    pub fn add(&mut self, rule: KeepRule) -> Result<bool, KeepRefused> {
        if self.unreadable {
            return Err(KeepRefused::Unreadable);
        }
        if self
            .rules
            .iter()
            .any(|r| r.kind == rule.kind && casefold::eq_ignore_case(&r.name, &rule.name))
        {
            return Ok(false);
        }
        if self.rules.len() >= MAX_RULES {
            return Err(KeepRefused::Full);
        }
        self.rules.push(rule);
        Ok(true)
    }

    /// Removes the rule at `index`.
    pub fn remove(&mut self, index: usize) -> Result<Option<KeepRule>, KeepRefused> {
        if self.unreadable {
            return Err(KeepRefused::Unreadable);
        }
        Ok((index < self.rules.len()).then(|| self.rules.remove(index)))
    }

    /// The file's text; `None` for a list from a file that could not be read, which must not be
    /// written over.
    pub fn to_json(&self) -> Option<String> {
        if self.unreadable {
            return None;
        }
        let file = File {
            version: VERSION,
            rules: self
                .rules
                .iter()
                .cloned()
                .map(|mut rule| {
                    if rule.kind == ItemKind::Unknown {
                        // Every reader of this file version understands the same scope as Folder.
                        rule.kind = ItemKind::Folder;
                    }
                    rule
                })
                .collect(),
        };
        serde_json::to_string_pretty(&file).ok()
    }
}

/// The rules of a whole, well-formed file of this version; `None` otherwise.
fn parse(text: &str) -> Option<Vec<KeepRule>> {
    let file: File = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let good = file.version == VERSION
        && file.rules.len() <= MAX_RULES
        && file.rules.iter().all(KeepRule::is_valid);
    good.then_some(file.rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: ItemKind, name: &str) -> KeepRule {
        KeepRule::new(kind, name).expect("a good rule")
    }

    #[test]
    fn unknown_is_read_but_written_as_a_downgrade_safe_folder() {
        let list = KeepList::from_file(Some(
            r#"{"version":1,"rules":[
            {"kind":"unknown","name":"C:\\Vendor\\Profiles"},
            {"kind":"file","name":"C:\\Vendor\\keep.db"}
        ]}"#,
        ));
        assert_eq!(list.rules()[0].kind, ItemKind::Unknown);
        let saved = list.to_json().unwrap();
        let read = KeepList::from_file(Some(&saved));
        assert_eq!(read.rules()[0].kind, ItemKind::Folder);
        assert_eq!(read.rules()[1], list.rules()[1]);
        assert!(read.keeps(ItemKind::File, r"C:\Vendor\Profiles\prefs.db"));
    }

    #[test]
    fn a_rule_keeps_its_item_and_what_lies_inside_it() {
        let folder = rule(
            ItemKind::Folder,
            r"C:\Users\Sample\AppData\Roaming\Notepad++",
        );
        assert!(folder.keeps(
            ItemKind::Folder,
            r"c:\users\sample\appdata\roaming\NOTEPAD++"
        ));
        assert!(folder.keeps(
            ItemKind::File,
            r"C:\Users\Sample\AppData\Roaming\Notepad++\backup\a.txt"
        ));
        assert!(!folder.keeps(
            ItemKind::Folder,
            r"C:\Users\Sample\AppData\Roaming\Notepad++Plus"
        ));
        assert!(!folder.keeps(
            ItemKind::RegistryKey,
            r"C:\Users\Sample\AppData\Roaming\Notepad++"
        ));
        let key = rule(ItemKind::RegistryKey, r"HKCU\Software\Vendor");
        assert!(key.keeps(ItemKind::RegistryValue, r"HKCU\Software\Vendor\App"));
        assert!(!key.keeps(ItemKind::RegistryKey, r"HKCU\Software\VendorTwo"));
        // A file or a value keeps itself only.
        let file = rule(ItemKind::File, r"C:\a\b.txt");
        assert!(!file.keeps(ItemKind::File, r"C:\a\b.txt\c"));
        // A service is never a path.
        let service = rule(ItemKind::Service, "Vendor Update");
        assert!(service.keeps(ItemKind::Service, "vendor update"));
        assert!(!service.keeps(ItemKind::Task, "Vendor Update"));
    }

    #[test]
    fn a_rule_refuses_a_name_no_item_has() {
        assert!(KeepRule::new(ItemKind::File, "").is_none());
        assert!(KeepRule::new(ItemKind::File, "   ").is_none());
        assert!(KeepRule::new(ItemKind::File, "a\u{0}b").is_none());
        assert!(KeepRule::new(ItemKind::File, &"a".repeat(MAX_NAME + 1)).is_none());
        assert_eq!(
            KeepRule::new(ItemKind::File, " C:\\x ").map(|r| r.name),
            Some("C:\\x".to_owned())
        );
    }

    #[test]
    fn the_file_round_trips() {
        let mut list = KeepList::from_file(None);
        assert!(!list.is_unreadable());
        assert_eq!(list.add(rule(ItemKind::Folder, r"C:\x")), Ok(true));
        assert_eq!(list.add(rule(ItemKind::Folder, r"c:\X")), Ok(false));
        assert_eq!(list.add(rule(ItemKind::Service, "Svc")), Ok(true));
        let text = list.to_json().expect("written");
        let back = KeepList::from_file(Some(&text));
        assert_eq!(back, list);
        assert_eq!(back.rules().len(), 2);
        assert_eq!(list.remove(0), Ok(Some(rule(ItemKind::Folder, r"C:\x"))));
        assert_eq!(list.remove(5), Ok(None));
        assert_eq!(list.rules(), [rule(ItemKind::Service, "Svc")]);
    }

    /// Package 16: a damaged `keep.json` keeps nothing and is not written over.
    #[test]
    fn a_damaged_file_keeps_nothing_and_is_never_written_over() {
        let good = r#"{"version":1,"rules":[{"kind":"folder","name":"C:\\x"}]}"#;
        assert!(KeepList::from_file(Some(good)).keeps(ItemKind::Folder, r"C:\x"));
        let damaged = [
            "",
            "{",
            r#"{"version":1,"rules":[{"kind":"folder","name":"C:\\x"}"#,
            r#"{"version":2,"rules":[{"kind":"folder","name":"C:\\x"}]}"#,
            r#"{"version":1,"rules":[{"kind":"thing","name":"C:\\x"}]}"#,
            r#"{"version":1,"rules":[{"kind":"folder","name":""}]}"#,
            r#"{"version":1,"rules":[{"kind":"folder","name":" C:\\x"}]}"#,
            r#"{"version":1,"rules":[{"kind":"folder","name":"C:\\x\u0007"}]}"#,
            r#"{"version":1,"rules":[],"extra":true}"#,
            r#"{"rules":[]}"#,
            "[]",
        ];
        for text in damaged {
            let mut list = KeepList::from_file(Some(text));
            assert!(list.is_unreadable(), "{text:?}");
            assert!(!list.keeps(ItemKind::Folder, r"C:\x"), "{text:?}");
            assert_eq!(list.to_json(), None, "{text:?} is never written over");
            assert_eq!(
                list.add(rule(ItemKind::Folder, r"C:\y")),
                Err(KeepRefused::Unreadable)
            );
            assert_eq!(list.remove(0), Err(KeepRefused::Unreadable));
            assert_eq!(list.to_json(), None);
        }
        let too_many = format!(
            r#"{{"version":1,"rules":[{}]}}"#,
            vec![r#"{"kind":"file","name":"a"}"#; MAX_RULES + 1].join(",")
        );
        assert!(KeepList::from_file(Some(&too_many)).is_unreadable());
        assert!(KeepList::unreadable().to_json().is_none());
    }

    #[test]
    fn a_full_list_takes_no_more() {
        let mut list = KeepList::default();
        for i in 0..MAX_RULES {
            assert_eq!(list.add(rule(ItemKind::File, &format!("f{i}"))), Ok(true));
        }
        assert_eq!(
            list.add(rule(ItemKind::File, "one more")),
            Err(KeepRefused::Full)
        );
    }
}
