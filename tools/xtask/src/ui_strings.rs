//! `ui-strings`: none of our user-visible text may equal a string of the reference product
//! (ENGINE_PLAN.md §11.4).
//!
//! The reference language file is read from the path in `PURGE_UT_STRINGS`. It stays outside the repo; its
//! strings are only held in memory, and the only one ever printed is the literal of ours that matched.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::lex::{self, Literal};

/// Literals shorter than this many characters are not compared.
const MIN_CHARS: usize = 12;
const ENV: &str = "PURGE_UT_STRINGS";

/// Exact source literals that name Windows objects. Keep the same wording checked in other files.
const WINDOWS_IDENTIFIERS: &[(&str, &str)] = &[
    // Start menu directory protected by the deny rules.
    ("crates/purge-guard/src/deny/rules.rs", "System Tools"),
    // The Windows Classes\Applications registry key. The lint uses its lowercase form.
    ("crates/purge-guard/src/deny/tests.rs", "Applications"),
    ("crates/purge-harvest/src/anchors.rs", "Applications"),
    ("crates/purge-kb/src/lint.rs", "applications"),
    ("crates/purge-scan/src/cls_progid.rs", "Applications"),
    ("crates/purge-scan/src/framework.rs", "Applications"),
    (
        "crates/purge-ui-model/src/registry_label.rs",
        "Applications",
    ),
];

/// Case-folds, collapses whitespace and strips trailing punctuation.
pub fn normalize(s: &str) -> String {
    let lower = s.to_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .trim_end_matches(|c: char| {
            c.is_whitespace() || c.is_ascii_punctuation() || "…。、：；！？".contains(c)
        })
        .to_string()
}

fn long_enough(s: &str) -> bool {
    s.chars().count() >= MIN_CHARS
}

fn parse_xml(text: &str) -> Result<roxmltree::Document<'_>> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    Ok(roxmltree::Document::parse_with_options(text, opts)?)
}

/// Normalised text values (text and CDATA nodes) of 12+ characters from the reference file.
fn reference_strings(path: &Path) -> Result<HashSet<String>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {ENV}={}", path.display()))?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let doc = parse_xml(text).with_context(|| format!("parsing {}", path.display()))?;
    Ok(doc
        .descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .filter(|t| long_enough(t))
        .map(normalize)
        .filter(|n| !n.is_empty())
        .collect())
}

/// Whether `dir` (a directory found while walking) is build output or tool state rather than source.
///
/// Only real build output is skipped, so `src/bin/*.rs` binaries and a module directory named `target`
/// are still checked:
/// - a Cargo target directory, recognised by the `CACHEDIR.TAG` Cargo writes into it;
/// - .git metadata.
fn is_build_output(dir: &Path) -> bool {
    dir.file_name().is_some_and(|name| name == ".git") || dir.join("CACHEDIR.TAG").is_file()
}

/// Rust source files under `dir`, skipping build output ([`is_build_output`]).
fn files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            if !is_build_output(&path) {
                files(&path, out)?;
            }
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Every literal of ours that ui-strings checks, by file.
fn our_literals(root: &Path) -> Result<Vec<(PathBuf, Vec<Literal>)>> {
    let mut rs = Vec::new();
    files(&root.join("crates"), &mut rs)?;
    files(&root.join("bins"), &mut rs)?;
    let mut out = Vec::new();
    for path in rs {
        let src = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        out.push((path, lex::rust_literals(&src)));
    }
    Ok(out)
}

/// `(file, line, literal)` of every literal of ours whose normalised text is in `reference`.
fn find_matches(
    root: &Path,
    ours: &[(PathBuf, Vec<Literal>)],
    reference: &HashSet<String>,
) -> Vec<(PathBuf, usize, String)> {
    let mut hits = Vec::new();
    for (path, lits) in ours {
        let relative = path.strip_prefix(root).unwrap_or(path);
        for lit in lits.iter().filter(|l| long_enough(&l.text)) {
            if reference.contains(&normalize(&lit.text))
                && !WINDOWS_IDENTIFIERS.iter().any(|&(file, identifier)| {
                    relative == Path::new(file) && lit.text == identifier
                })
            {
                hits.push((path.clone(), lit.line, lit.text.clone()));
            }
        }
    }
    hits
}

/// Runs the check; `Ok(false)` on any match.
pub fn run(root: &Path) -> Result<bool> {
    let Some(xml) = std::env::var_os(ENV).filter(|v| !v.is_empty()) else {
        println!("ui-strings: skipped ({ENV} not set)");
        return Ok(true);
    };
    let reference = reference_strings(Path::new(&xml))?;
    let ours = our_literals(root)?;
    let checked: usize = ours
        .iter()
        .map(|(_, l)| l.iter().filter(|l| long_enough(&l.text)).count())
        .sum();
    let hits = find_matches(root, &ours, &reference);
    for (path, line, text) in &hits {
        let rel = path.strip_prefix(root).unwrap_or(path);
        eprintln!(
            "ui-strings: {}:{line}: matches the reference product: {text:?}",
            rel.display()
        );
    }
    println!(
        "ui-strings: {} match(es); {checked} literals of {MIN_CHARS}+ chars in {} Rust files vs {} reference strings",
        hits.len(),
        ours.len(),
        reference.len(),
    );
    Ok(hits.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        assert_eq!(normalize("  Hello\t\n  World...  "), "hello world");
        assert_eq!(normalize("Remove the item?!"), "remove the item");
        assert_eq!(normalize("Wait…"), "wait");
        assert_eq!(normalize("50%"), "50");
        assert_eq!(normalize("C:\\Path\\"), "c:\\path");
    }

    #[test]
    fn matches_after_normalisation_only_when_long_enough() {
        let reference: HashSet<String> = ["Some reference sentence.", "short one"]
            .iter()
            .map(|s| normalize(s))
            .collect();
        let ours = vec![(
            PathBuf::from("x.rs"),
            lex::rust_literals(
                "let a = \"some   REFERENCE sentence!\"; let b = \"short one\"; let c = \"unrelated text here\";",
            ),
        )];
        let hits = find_matches(Path::new(""), &ours, &reference);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, 1);
    }

    #[test]
    fn registry_identifier_exception_is_specific_to_the_file_and_spelling() {
        let root = Path::new("repo");
        let registry = root.join("crates/purge-scan/src/framework.rs");
        let screen = root.join("bins/purge-ui/src/screen.rs");
        let ours = vec![
            (
                registry.clone(),
                lex::rust_literals("\"Applications\"\n\"APPLICATIONS\""),
            ),
            (screen.clone(), lex::rust_literals("\"Applications\"")),
        ];
        let reference = [normalize("Applications")].into();
        assert_eq!(
            find_matches(root, &ours, &reference),
            [
                (registry, 2, "APPLICATIONS".into()),
                (screen, 1, "Applications".into()),
            ]
        );
    }

    /// A fresh, empty directory for one test.
    fn scratch_dir(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("purge-xtask-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn walks_src_bin_and_target_modules_but_not_build_output() {
        let root = scratch_dir("walk");
        let lit = "let s = \"A synthetic reference sentence\";";
        // Source: must all be checked.
        write(&root, "crates/demo/src/lib.rs", lit);
        write(&root, "crates/demo/src/bin/tool.rs", lit);
        write(&root, "crates/demo/src/target/mod.rs", lit);
        write(&root, "bins/app/src/bin/extra.rs", lit);
        // Build output: must be skipped.
        write(
            &root,
            "crates/demo/target/CACHEDIR.TAG",
            "Signature: 8a477f597d28d172789f06886806bc55",
        );
        write(&root, "crates/demo/target/debug/build/out/gen.rs", lit);
        write(&root, "crates/demo/.git/x.rs", lit);

        let reference: HashSet<String> = [normalize("A synthetic reference sentence")].into();
        let ours = our_literals(&root).unwrap();
        let mut hit_files: Vec<String> = find_matches(&root, &ours, &reference)
            .into_iter()
            .map(|(p, _, _)| {
                p.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        hit_files.sort();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            hit_files,
            [
                "bins/app/src/bin/extra.rs",
                "crates/demo/src/bin/tool.rs",
                "crates/demo/src/lib.rs",
                "crates/demo/src/target/mod.rs",
            ]
        );
    }
}
