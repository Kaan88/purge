//! `xtask gen-dto`: the current Rust RPC schemas, including the pipe, stdio and bridge methods.
//! The old WinUI client's hand-written models and source-generation context are a separate snapshot.
//! Regenerating its C# context from the current RPC methods would reference types it does not define.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

const SCHEMA_DIR: &str = "ui/Purge.Client/Schema";

pub fn run(root: &Path, args: &[String]) -> Result<bool> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => bail!("gen-dto: expected no arguments or --check"),
    };
    let fixtures = purge_rpc::methods::dtos();
    let fixture_stems: BTreeSet<_> = fixtures.iter().map(|d| &d.stem).collect();
    if fixture_stems.len() != fixtures.len() {
        bail!("gen-dto: a fixture stem is used twice");
    }

    let dir = root.join(SCHEMA_DIR);
    let schemas = purge_rpc::methods::schemas();
    let mut outputs: Vec<(PathBuf, String)> = Vec::with_capacity(schemas.len());
    for export in &schemas {
        let text = serde_json::to_string_pretty(&export.schema)
            .with_context(|| format!("serialising the schema of {}", export.name))?
            + "\n";
        outputs.push((dir.join(format!("{}.json", export.name)), text));
    }

    if !check {
        std::fs::create_dir_all(&dir)?;
        for (path, text) in &outputs {
            std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        }
    }
    let expected: BTreeSet<_> = outputs.iter().map(|(path, _)| path).collect();
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
            && !expected.contains(&path)
        {
            if check {
                stale.push(path);
            } else {
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing {}", path.display()))?;
            }
        }
    }
    if check {
        for (path, text) in &outputs {
            if !std::fs::read_to_string(path).is_ok_and(|disk| disk == *text) {
                stale.push(path.clone());
            }
        }
    }
    if !stale.is_empty() {
        stale.sort();
        for path in &stale {
            eprintln!("gen-dto: stale: {}", path.display());
        }
        bail!(
            "{} generated file(s) differ; run `cargo xtask gen-dto`",
            stale.len()
        );
    }
    println!(
        "gen-dto: {} schema(s) {}",
        schemas.len(),
        if check { "checked" } else { "written" }
    );
    Ok(true)
}
