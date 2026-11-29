//! `kb.list` (docs/M4_PLAN.md §3.1, F6): the knowledge packs compiled into the engine, for the
//! Settings card "Knowledge packs". Packs are compiled in (`purge_kb::PackSet::shipped`), so the
//! medium engine lists them without the broker and reads no file to do it.

use purge_kb::{Pack, PackSet};
use purge_rpc::error::ErrorObject;
use purge_rpc::methods::{KbList, KbPackInfo};
use serde_json::Value;

/// `kb.list`: one entry per shipped pack, in the set's (file-name) order. A set that does not load
/// (a build whose packs never passed the lint) is a runtime error naming the pack.
pub fn list() -> Result<Value, ErrorObject> {
    let set = PackSet::shipped().map_err(|e| ErrorObject::runtime(format!("kb.list: {e}")))?;
    serde_json::to_value(packs(set)).map_err(|e| ErrorObject::runtime(e.to_string()))
}

/// The `kb.list` answer for `set`.
pub fn packs(set: &PackSet) -> KbList {
    KbList {
        packs: set.packs().iter().map(info).collect(),
    }
}

fn info(pack: &Pack) -> KbPackInfo {
    KbPackInfo {
        id: pack.id.clone(),
        version: pack.version,
        title: pack.title.clone(),
        programs: pack.programs(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// `kb.list` matches the files of `kb/packs`: every file once, with its id, version, title and
    /// the programs of its `match` rules, read here from the file itself.
    #[test]
    fn kb_list_matches_the_files() {
        let value = list().expect("the shipped packs load");
        let listed: KbList = serde_json::from_value(value).expect("a kb.list answer");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kb/packs");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .expect("kb/packs")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        assert!(!files.is_empty());
        assert_eq!(listed.packs.len(), files.len());
        for (row, file) in listed.packs.iter().zip(&files) {
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(file).expect("pack file"))
                    .expect("pack json");
            assert_eq!(doc["id"], row.id.as_str(), "{}", file.display());
            assert_eq!(doc["version"], row.version, "{}", file.display());
            assert_eq!(doc["title"], row.title.as_str(), "{}", file.display());
            let mut programs: Vec<String> = Vec::new();
            for rule in doc["match"].as_array().expect("match") {
                let program = rule["program"].as_str().expect("program").to_owned();
                if !programs.contains(&program) {
                    programs.push(program);
                }
            }
            assert_eq!(row.programs, programs, "{}", file.display());
        }
    }
}
