//! `%LOCALAPPDATA%\Purge\keep.json`: where the "Always keep" rules are saved (M4 F6,
//! `purge_ui_model::keep`). Only this window reads and writes it; the broker never does (I10).
//!
//! A file that is there but cannot be read, or reads as damaged, keeps nothing and is never
//! written over this run ([`purge_ui_model::keep::KeepList::to_json`] gives nothing to write), so
//! rules a newer Purge or a hand edit left in it are not lost to an empty list.

use std::path::{Path, PathBuf};

use mdshared_app::settings;
use purge_ui_model::keep::{FILE_NAME, KeepList};

/// Where the rules are kept.
pub struct KeepFile {
    path: Option<PathBuf>,
}

impl KeepFile {
    /// `%LOCALAPPDATA%\Purge\keep.json`.
    pub fn user() -> KeepFile {
        KeepFile {
            path: settings::data_dir("Purge").map(|d| d.join(FILE_NAME)),
        }
    }

    /// No file: no rules at start, and the rules made live for this run only (the scripted walk,
    /// tests).
    pub fn none() -> KeepFile {
        KeepFile { path: None }
    }

    /// The file at `path` (tests).
    #[cfg(test)]
    pub fn at(path: PathBuf) -> KeepFile {
        KeepFile { path: Some(path) }
    }

    /// The rules of the file: none when there is no file, a list that keeps nothing and is never
    /// written when it cannot be read or is damaged.
    pub fn load(&self) -> KeepList {
        let Some(path) = &self.path else {
            return KeepList::default();
        };
        match settings::read_patiently(path) {
            Ok(text) => {
                let list = KeepList::from_file(text.as_deref());
                if list.is_unreadable() {
                    eprintln!(
                        "Purge: {} is damaged; no \"Always keep\" rule applies and the file is left as it is",
                        path.display()
                    );
                }
                list
            }
            Err(e) => {
                eprintln!(
                    "Purge: {} could not be read ({e}); no \"Always keep\" rule applies and the file is left as it is",
                    path.display()
                );
                KeepList::unreadable()
            }
        }
    }

    /// Writes `list`. False when nothing was written: the list came from a file that could not be
    /// read, or the write failed (said on stderr). Without a file it is always true.
    pub fn save(&self, list: &KeepList) -> bool {
        let Some(text) = list.to_json() else {
            return false;
        };
        let Some(path) = &self.path else {
            return true;
        };
        write(path, &text)
    }
}

fn write(path: &Path, text: &str) -> bool {
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("Purge: {} could not be made ({e})", dir.display());
        return false;
    }
    match settings::write_atomic(path, text) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("Purge: {} could not be written ({e})", path.display());
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::methods::ItemKind;
    use purge_ui_model::keep::KeepRule;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("purge-keep-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[test]
    fn rules_round_trip_through_the_file() {
        let d = dir("round");
        let file = KeepFile::at(d.join(FILE_NAME));
        let mut list = file.load();
        assert!(list.rules().is_empty() && !list.is_unreadable());
        let rule =
            KeepRule::new(ItemKind::Folder, r"C:\Users\t\AppData\Roaming\App").expect("rule");
        assert_eq!(list.add(rule.clone()), Ok(true));
        assert!(file.save(&list));
        assert_eq!(file.load().rules(), [rule]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Package 16: a damaged `keep.json` keeps nothing and is not written over.
    #[test]
    fn a_damaged_file_keeps_nothing_and_is_not_written_over() {
        let d = dir("damaged");
        let path = d.join(FILE_NAME);
        let damaged = r#"{"version":1,"rules":[{"kind":"folder","name":"C:\\x"}"#;
        std::fs::write(&path, damaged).expect("write");
        let file = KeepFile::at(path.clone());
        let mut list = file.load();
        assert!(list.is_unreadable());
        assert!(!list.keeps(ItemKind::Folder, r"C:\x"));
        let rule = KeepRule::new(ItemKind::Folder, r"C:\y").expect("rule");
        assert!(list.add(rule).is_err());
        assert!(!file.save(&list));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), damaged);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn without_a_file_the_rules_live_for_the_run() {
        let file = KeepFile::none();
        let mut list = file.load();
        assert_eq!(
            list.add(KeepRule::new(ItemKind::File, r"C:\a").expect("rule")),
            Ok(true)
        );
        assert!(file.save(&list));
    }
}
