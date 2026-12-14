//! rigtool: the Purge VM rig's capture, truth and scoring tool. Contract: `vm\RIG.md`.

mod ambient;
mod baseline;
mod baseline_diff;
mod canon;
#[cfg(windows)]
mod capture;
mod convert;
mod deep;
mod deny;
mod diff;
mod err;
mod escape;
mod execdiff;
mod fidelity;
mod invdiff;
mod items;
mod jsonio;
mod score;
mod snap;
mod target;
#[cfg(test)]
mod testutil;
mod traps;
mod truth;

use err::{Context, Result, bail};
/// The SHA-256 of the sources this binary was built from (build.rs; `truth/m1b.sh` compares it with the tree,
/// review R5 S1).
const SOURCE_SHA256: &str = env!("RIGTOOL_SOURCE_SHA256");
use std::path::PathBuf;

const USAGE: &str = "\
rigtool - Purge VM rig tool (contract: vm\\RIG.md)

  rigtool snap [--root SPEC]... [--extra-root SPEC]... [--no-values] [--threads N] -o FILE.tsv.gz
  rigtool diff A.tsv.gz B.tsv.gz [--json]
  rigtool truth --s0 F [--s1 F] [--s2 F] [--force] --lists0 F [--lists1 F] [--lists2 F] --run run.json
                [--reinstall-fp F --reinstall-baselines DIR]
                [--ambient ambient.json] [--labels labels.json...] [--deny deny.json] [--sid SID] -o truth.json
                (--force: snap-1 minus snap-0 for R-force runs; requires --s1, --s2/--lists2 optional)
  rigtool ambient --null DIR... -o ambient.json
  rigtool ambient --m2 --null DIR... -o m2-ambient.json   (M2: removed/changed records of null runs)
  rigtool ambient --m2 --added --null DIR... -o m1b-exec-ambient.json   (M1b exec: added records too)
  rigtool score --set APPDIR... [--deny deny.json] [--sid SID] [--classes] [--scanner-roots FILE] --json out.json --md out.md
  rigtool score --plan plan.json [--plan ...] --truth truth.json --s0 F --s2 F [--lists0 F]
                [--deny deny.json] [--sid SID] [--classes] [--scanner-roots FILE] --json out.json --md out.md
                (--classes: reporting classes blocking / unticked / preexisting_value_ref / old_empty_ext_key;
                 --scanner-roots: purge.scanner-roots/1 JSON from `cargo xtask scanner-roots --json` for per-scanner recall;
                 --lists0: lists whose packages, tasks, services and firewall rules count as pre-existing;
                 --set reads <dir>/lists-*-0.json)
  rigtool convert (--clone FILE | --removed FILE --tool ut|bcu) --app ID -o plan.json
  rigtool baseline --snap snap-0.tsv.gz -o FILE.tsv.gz|DIR\\
  rigtool baseline-diff --truth SHIPPED.tsv.gz --local LOCAL.tsv.gz [--neighbour SHIPPED.tsv.gz...]
                        --areas kb/baselines/view.json --out report.json
                (purge.baseline-diff/1, RIG.md §8a: per area truth keys, covered local / merged, false absent, extra)
  rigtool invdiff --inv inventory.json --lists lists-<run>-<phase>.json [--explain inventory-explain.json]
                  [--sid SID] [--json out.json] [--md out.md]     (exit 1 = unexplained differences)
  rigtool deep --scope FILE... [--sid SID] -o deep.json
                (FILE: purge.rig.deepscope/0, purge.rig.targets/0 or an m2-traps / m2-fixtures manifest)
  rigtool fidelity --before A.json --after C.json --journal journal.jsonl [--ambient ambient.json]
                   [--sid SID] [--keep-items ID...] -o fidelity.json
                   (exit 1 = a differing object or an unverifiable row; --keep-items: ops of these items were
                   left quarantined on purpose, reported as row 'kept quarantined', not compared)
  rigtool execdiff --before A.tsv.gz --after B.tsv.gz --journal journal.jsonl --report report.json
                   [--traps m2-traps.json [m2-fixtures.json]...] [--group main ...] [--ambient ambient.json]
                   [--deep-before A.json --deep-after B.json] [--sid SID] -o execdiff.json
                (exit 1 = a guard escape, collateral, a missing effect, a trap outcome mismatch,
                 an unverified canary or a report/journal inconsistency)
  rigtool traps --plan scan.json --traps m1b-traps.json --app ID [--sid SID] --out out.json
                (M1b scan traps; --plan: purge.scan/0 or purge.plan/0; --app: the run's app id, a plan of
                 another app is an error. exit 1 = escapes or missed_owned > 0; exit 2 = an input error,
                 including a trap file with zero cases)
  rigtool version   (also --version: the version and the SHA-256 of the sources it was built from, build.rs)
";

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Vec<String>)>,
}

impl Args {
    fn parse(argv: &[String], bools: &[&str], multis: &[&str], singles: &[&str]) -> Result<Args> {
        let mut a = Args { pos: Vec::new(), flags: Vec::new() };
        let is_flag = |s: &str| s.starts_with("--") || s == "-o";
        let mut i = 0;
        while i < argv.len() {
            let raw = &argv[i];
            i += 1;
            if !is_flag(raw) {
                a.pos.push(raw.clone());
                continue;
            }
            let (name, inline) = match raw.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (raw.clone(), None),
            };
            if bools.contains(&name.as_str()) {
                a.flags.push((name, vec![]));
            } else if multis.contains(&name.as_str()) {
                let mut v: Vec<String> = inline.into_iter().collect();
                while i < argv.len() && !is_flag(&argv[i]) {
                    v.push(argv[i].clone());
                    i += 1;
                }
                if v.is_empty() {
                    bail!("{name} needs at least one value");
                }
                a.flags.push((name, v));
            } else if singles.contains(&name.as_str()) {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        let v = argv.get(i).cloned().with_context(|| format!("{name} needs a value"))?;
                        i += 1;
                        v
                    }
                };
                a.flags.push((name, vec![v]));
            } else {
                bail!("unknown option {name}\n\n{USAGE}");
            }
        }
        Ok(a)
    }
    fn has(&self, n: &str) -> bool {
        self.flags.iter().any(|(k, _)| k == n)
    }
    fn all(&self, n: &str) -> Vec<String> {
        self.flags.iter().filter(|(k, _)| k == n).flat_map(|(_, v)| v.iter().cloned()).collect()
    }
    fn get(&self, n: &str) -> Option<String> {
        self.all(n).pop()
    }
    fn path(&self, n: &str) -> Option<PathBuf> {
        self.get(n).map(PathBuf::from)
    }
    fn req(&self, n: &str) -> Result<PathBuf> {
        self.path(n).with_context(|| format!("missing {n}\n\n{USAGE}"))
    }
}

#[cfg(windows)]
fn cmd_snap(a: &Args) -> Result<()> {
    let out = a.req("-o")?;
    let specs = a.all("--root");
    let extras = a.all("--extra-root");
    let sid = capture::current_user_sid();
    let (mut roots, excludes) = if specs.is_empty() {
        capture::default_roots()
    } else {
        (specs.iter().map(|s| snap::RootSpec::parse(s, sid.as_deref())).collect(), Vec::new())
    };
    for ex in extras {
        let parsed = snap::RootSpec::parse(&ex, sid.as_deref());
        if !roots
            .iter()
            .any(|r| r.reg == parsed.reg && r.depth1 == parsed.depth1 && canon::ci_eq(&r.path, &parsed.path))
        {
            roots.push(parsed);
        }
    }
    let threads = match a.get("--threads") {
        Some(t) => t.parse().context("--threads")?,
        None => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16),
    };
    let opts = capture::SnapOpts { roots, excludes, values: !a.has("--no-values"), threads };
    let st = capture::run_snap(&opts, &out)?;
    let codes = st.errors_by_code.iter().map(|(c, n)| format!("{c}:{n}")).collect::<Vec<_>>().join(" ");
    eprintln!(
        "snap: {} records, {} errors (win32 code:count {}), {:.1} s, {} roots -> {}",
        st.records,
        st.errors,
        if codes.is_empty() { "-".to_string() } else { codes },
        st.seconds,
        opts.roots.len(),
        out.display()
    );
    Ok(())
}

#[cfg(not(windows))]
fn cmd_snap(_: &Args) -> Result<()> {
    bail!("snap runs on Windows only")
}

fn run(argv: Vec<String>) -> Result<()> {
    let Some(cmd) = argv.first().cloned() else {
        print!("{USAGE}");
        return Ok(());
    };
    let rest = &argv[1..];
    match cmd.as_str() {
        "snap" => cmd_snap(&Args::parse(rest, &["--no-values"], &[], &["--root", "--extra-root", "-o", "--threads"])?),
        "diff" => {
            let a = Args::parse(rest, &["--json"], &[], &[])?;
            if a.pos.len() != 2 {
                bail!("diff needs two snap files\n\n{USAGE}");
            }
            diff::cmd_diff(&PathBuf::from(&a.pos[0]), &PathBuf::from(&a.pos[1]), a.has("--json"))
        }
        "truth" => {
            let a = Args::parse(
                rest,
                &["--force"],
                &["--labels"],
                &[
                    "--s0",
                    "--s1",
                    "--s2",
                    "--lists0",
                    "--lists1",
                    "--lists2",
                    "--run",
                    "--reinstall-fp",
                    "--reinstall-baselines",
                    "--ambient",
                    "--deny",
                    "--sid",
                    "-o",
                ],
            )?;
            let force = a.has("--force");
            let s1 = if force { Some(a.req("--s1")?) } else { a.path("--s1") };
            let s2 = if force { a.path("--s2") } else { Some(a.req("--s2")?) };
            let lists1 = a.path("--lists1");
            let lists2 = if force { a.path("--lists2") } else { Some(a.req("--lists2")?) };
            if force && lists1.is_none() && lists2.is_none() {
                bail!("truth --force requires --lists1 or --lists2\n\n{USAGE}");
            }
            truth::cmd_truth(&truth::TruthArgs {
                s0: a.req("--s0")?,
                s1,
                s2,
                force,
                // Required: kept_owner anchors come from lists-2 (or lists-1 in --force) minus lists-0 and run.json's entries_left.
                lists0: Some(a.req("--lists0")?),
                lists1,
                lists2,
                run: Some(a.req("--run")?),
                reinstall_fp: a.path("--reinstall-fp"),
                reinstall_baselines: a.path("--reinstall-baselines"),
                ambient: a.path("--ambient"),
                labels: a.all("--labels").into_iter().map(PathBuf::from).collect(),
                deny: a.path("--deny"),
                sid: a.get("--sid"),
                out: a.req("-o")?,
            })
        }
        "ambient" => {
            let a = Args::parse(rest, &["--m2", "--added"], &["--null"], &["-o"])?;
            let dirs: Vec<PathBuf> = a.all("--null").into_iter().map(PathBuf::from).collect();
            if dirs.is_empty() {
                bail!("ambient needs --null DIR...");
            }
            if a.has("--added") && !a.has("--m2") {
                bail!("ambient --added is for --m2 sets only");
            }
            if a.has("--m2") {
                ambient::cmd_ambient_m2(&dirs, &a.req("-o")?, a.has("--added"))
            } else {
                ambient::cmd_ambient(&dirs, &a.req("-o")?)
            }
        }
        "score" => {
            let a = Args::parse(
                rest,
                &["--classes"],
                &["--set"],
                &[
                    "--plan",
                    "--truth",
                    "--s0",
                    "--s2",
                    "--deny",
                    "--sid",
                    "--json",
                    "--md",
                    "--lists0",
                    "--scanner-roots",
                ],
            )?;
            score::cmd_score(&score::ScoreArgs {
                set: a.all("--set").into_iter().map(PathBuf::from).collect(),
                plans: a.all("--plan").into_iter().map(PathBuf::from).collect(),
                truth: a.path("--truth"),
                s0: a.path("--s0"),
                s2: a.path("--s2"),
                deny: a.path("--deny"),
                sid: a.get("--sid"),
                json: a.path("--json"),
                md: a.path("--md"),
                lists0: a.path("--lists0"),
                classes: a.has("--classes"),
                scanner_roots: a.path("--scanner-roots"),
            })
        }
        "convert" => {
            let a = Args::parse(rest, &[], &[], &["--clone", "--removed", "--tool", "--app", "-o"])?;
            let app = a.get("--app").context("convert needs --app ID")?;
            convert::cmd_convert(
                a.path("--clone").as_deref(),
                a.path("--removed").as_deref(),
                a.get("--tool").as_deref(),
                &app,
                &a.req("-o")?,
            )
        }
        "baseline" => {
            let a = Args::parse(rest, &[], &[], &["--snap", "-o"])?;
            baseline::cmd_baseline(&a.req("--snap")?, &a.req("-o")?)
        }
        "baseline-diff" => {
            let a = Args::parse(rest, &[], &["--neighbour"], &["--truth", "--local", "--areas", "--out", "-o"])?;
            let out = a.path("--out").or_else(|| a.path("-o")).with_context(|| format!("missing --out\n\n{USAGE}"))?;
            baseline_diff::cmd_baseline_diff(&baseline_diff::DiffArgs {
                truth: a.req("--truth")?,
                local: a.req("--local")?,
                neighbours: a.all("--neighbour").into_iter().map(PathBuf::from).collect(),
                areas: a.req("--areas")?,
                out,
            })
        }
        "invdiff" => {
            let a = Args::parse(rest, &[], &[], &["--inv", "--lists", "--explain", "--sid", "--json", "--md"])?;
            let rep = invdiff::cmd_invdiff(&invdiff::InvdiffArgs {
                inv: a.req("--inv")?,
                lists: a.req("--lists")?,
                explain: a.path("--explain"),
                sid: a.get("--sid"),
                json: a.path("--json"),
                md: a.path("--md"),
            })?;
            if rep.exit_code() != 0 {
                bail!("invdiff: {} unexplained differences", rep.unexplained());
            }
            Ok(())
        }
        "deep" => {
            let a = Args::parse(rest, &[], &["--scope"], &["--sid", "-o"])?;
            deep::cmd_deep(&deep::DeepArgs {
                scopes: a.all("--scope").into_iter().map(PathBuf::from).collect(),
                sid: a.get("--sid"),
                out: a.req("-o")?,
            })
        }
        "fidelity" => {
            let a = Args::parse(
                rest,
                &[],
                &["--keep-items"],
                &["--before", "--after", "--journal", "--ambient", "--sid", "-o"],
            )?;
            let rep = fidelity::cmd_fidelity(&fidelity::FidelityArgs {
                before: a.req("--before")?,
                after: a.req("--after")?,
                journal: a.req("--journal")?,
                ambient: a.path("--ambient"),
                sid: a.get("--sid"),
                keep_items: a.all("--keep-items"),
                out: a.req("-o")?,
            })?;
            if !rep.ok {
                bail!("fidelity: {} differing objects, {} failing rows", rep.differences.len(), rep.failing_rows());
            }
            Ok(())
        }
        "execdiff" => {
            let a = Args::parse(
                rest,
                &[],
                &["--traps", "--group"],
                &[
                    "--before",
                    "--after",
                    "--journal",
                    "--report",
                    "--ambient",
                    "--deep-before",
                    "--deep-after",
                    "--sid",
                    "-o",
                ],
            )?;
            let rep = execdiff::cmd_execdiff(&execdiff::ExecdiffArgs {
                before: a.req("--before")?,
                after: a.req("--after")?,
                journal: a.req("--journal")?,
                report: a.req("--report")?,
                traps: a.all("--traps").into_iter().map(PathBuf::from).collect(),
                ambient: a.path("--ambient"),
                deep_before: a.path("--deep-before"),
                deep_after: a.path("--deep-after"),
                groups: a.all("--group"),
                sid: a.get("--sid"),
                out: a.req("-o")?,
            })?;
            if !rep.ok {
                let c = &rep.counts;
                bail!(
                    "execdiff: {} guard escapes, {} collateral, {} missing effects, {} changed though not done, \
                     {} trap mismatches, {} unverified canaries, {} inconsistencies",
                    c.guard_escapes,
                    c.collateral,
                    c.missing_effects,
                    c.changed_not_done,
                    c.trap_mismatches,
                    c.unverified_canaries,
                    c.inconsistencies
                );
            }
            Ok(())
        }
        "version" | "--version" => {
            println!("rigtool {} source-sha256 {}", env!("CARGO_PKG_VERSION"), SOURCE_SHA256);
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => bail!("unknown command {other:?}\n\n{USAGE}"),
    }
}

/// `rigtool traps`: exit code 0 = every expectation passed, 1 = escapes or missed owned items, 2 = an input error.
fn run_traps(rest: &[String]) -> i32 {
    let go = || -> Result<bool> {
        let a = Args::parse(rest, &[], &[], &["--plan", "--traps", "--app", "--sid", "--out", "-o"])?;
        let out = a.path("--out").or_else(|| a.path("-o")).with_context(|| format!("missing --out\n\n{USAGE}"))?;
        let rep = traps::cmd_traps(&traps::TrapsArgs {
            plan: a.req("--plan")?,
            traps: a.req("--traps")?,
            app: a.get("--app").with_context(|| format!("missing --app (the run's app id)\n\n{USAGE}"))?,
            sid: a.get("--sid"),
            out,
        })?;
        Ok(rep.ok)
    };
    match go() {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("rigtool traps: {e}");
            2
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("traps") {
        std::process::exit(run_traps(&argv[1..]));
    }
    if let Err(e) = run(argv) {
        eprintln!("rigtool: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_parsing() {
        let v: Vec<String> = ["--set", "a", "b", "--plan", "p1", "--plan=p2", "-o", "x", "--json", "j"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let a = Args::parse(&v, &[], &["--set"], &["--plan", "-o", "--json"]).unwrap();
        assert_eq!(a.all("--set"), vec!["a", "b"]);
        assert_eq!(a.all("--plan"), vec!["p1", "p2"]);
        assert_eq!(a.get("-o").as_deref(), Some("x"));
        assert!(Args::parse(&["--nope".to_string()], &[], &[], &[]).is_err());
    }
}
