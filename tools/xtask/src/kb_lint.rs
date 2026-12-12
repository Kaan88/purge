//! `kb-lint`: checks every knowledge pack under `kb/packs/*.json` against the format, deny list,
//! shipped clean-Windows baselines under `kb/baselines/`, committed footprints under
//! `vm/truth/m1b-evidence/*-fp.json`, and any extra `--fp <fp.json>` footprints
//! (ENGINE_PLAN.md §5.9, docs/M4M6_VM_PLAN.md package D, invariant I6).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use purge_engine::cli::Exit;
use purge_engine::cli::args::KbLintArgs;
use purge_engine::cli::kb::lint_standalone;

/// Runs `kb lint` on every `kb/packs/*.json` against `kb/baselines/`, every committed
/// `vm/truth/m1b-evidence/*-fp.json` footprint, and any extra `--fp <fp.json>` files in `args`.
pub fn run(root: &Path, args: &[String]) -> Result<bool> {
    let extra_fps = parse_args(args)?;
    let packs_dir = root.join("kb").join("packs");
    let baselines = root.join("kb").join("baselines");
    if !baselines.is_dir() {
        bail!("baselines directory missing: {}", baselines.display());
    }
    let packs = sorted_files(&packs_dir, |name| {
        name.to_ascii_lowercase().ends_with(".json")
    })?;
    if packs.is_empty() {
        bail!("no pack (*.json) files found in {}", packs_dir.display());
    }
    let fp_dir = root.join("vm").join("truth").join("m1b-evidence");
    let mut footprints = sorted_files(&fp_dir, |name| {
        name.to_ascii_lowercase().ends_with("-fp.json")
    })?;
    if footprints.is_empty() {
        bail!(
            "no committed footprint (*-fp.json) files found in {}",
            fp_dir.display()
        );
    }
    footprints.extend(extra_fps);
    let lint_args = KbLintArgs {
        packs,
        baselines: Some(baselines),
        footprints,
    };
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr();
    Ok(lint_standalone(&lint_args, &mut out, &mut err) == Exit::Ok)
}

fn sorted_files(dir: &Path, keep: impl Fn(&str) -> bool) -> Result<Vec<PathBuf>> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if keep(&name) {
            entries.push((name, path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries.into_iter().map(|(_, p)| p).collect())
}

fn parse_args(args: &[String]) -> Result<Vec<PathBuf>> {
    let mut footprints = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--fp" {
            let value = it
                .next()
                .ok_or_else(|| anyhow::anyhow!("kb-lint: --fp needs a value"))?;
            if value.is_empty() {
                bail!("kb-lint: --fp needs a non-empty value");
            }
            footprints.push(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--fp=") {
            if value.is_empty() {
                bail!("kb-lint: --fp needs a non-empty value");
            }
            footprints.push(PathBuf::from(value));
        } else {
            bail!("kb-lint: unknown argument {arg} (only repeatable --fp <fp.json> is accepted)");
        }
    }
    Ok(footprints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_fp_arguments() {
        assert_eq!(parse_args(&[]).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(
            parse_args(&["--fp".into(), "a.json".into(), "--fp=b.json".into()]).unwrap(),
            vec![PathBuf::from("a.json"), PathBuf::from("b.json")]
        );
        assert!(parse_args(&["--fp".into()]).is_err());
        assert!(parse_args(&["--fp=".into()]).is_err());
        assert!(parse_args(&["--unknown".into()]).is_err());
    }
}
