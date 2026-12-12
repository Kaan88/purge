//! `kb lint`: format, deny-list, baseline and footprint conflict checks for knowledge packs
//! (ENGINE_PLAN.md §5.9, docs/M4M6_VM_PLAN.md package D, invariant I6).
//!
//! Every pack file given on the command line is parsed and checked by `purge_kb::lint_json` against
//! the deny list of a sample system (`GuardEnv::sample`), so the verdict is identical on every
//! machine and in CI. When `--baselines <dir-or-file>` is given, every raising rule (`leftovers`,
//! `parent_if_empty`, `file_assoc`, `vendor_aliases`) and `user_data` rule of each valid pack is
//! streamed against each clean-Windows baseline (`*.tsv.gz` / `*.tsv`). When `--fp <fp.json>` is
//! given, those rules are also checked against each footprint whose app the pack does not apply to
//! (`!x_kb::applies`), so a pack rule that would match another app's Tier A item is rejected.
//!
//! `protect` rules are not flagged against baselines or other apps' footprints: they only add a
//! hard `DenyListed` blocker to prevent deletion (following `purge_kb::lint`'s protective-rule
//! intent), so naming a shared location or sibling app's folder in `protect` is safe by design.
//!
//! Files are read here, never by `purge-kb`, and nothing read here enters any `PackSet` a scan
//! uses (I6, I10). Any lint error, conflict or unreadable input exits with [`Exit::Usage`] (2).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_guard::prefix;
use purge_identity::tokenizer::vendor_key;
use purge_index::baseline::{
    Baseline, BaselineRecord, SID_PLACEHOLDER, normalised_key, normalised_path,
};
use purge_kb::template::Segment;
use purge_kb::{Field, Pack, Template};
use purge_model::{Fingerprint, MsiKeyPath, PlaceKind, PlaceToken, Target};
use purge_scan::x_kb;

use super::args::KbLintArgs;
use super::{Env, Exit, output};

/// The largest pack file `kb lint` reads; a pack is a few kilobytes.
const MAX_PACK_BYTES: u64 = 1 << 20;

/// Direct children of `HKLM\SOFTWARE` shared or reflected between 64-bit and 32-bit views
/// (mirrors `purge_index::baseline::SHARED_SOFTWARE_KEYS`).
const SHARED_SOFTWARE_KEYS: [&str; 6] = [
    "classes",
    "clients",
    "microsoft",
    "policies",
    "registeredapplications",
    "wow6432node",
];

/// Structural container keys directly under `Classes` that are not ProgIDs.
const NON_PROGID_CLASSES_CONTAINERS: [&str; 17] = [
    "wow6432node",
    "clsid",
    "interface",
    "typelib",
    "appid",
    "appusermodelid",
    "applications",
    "systemfileassociations",
    "directory",
    "drive",
    "folder",
    "allfilesystemobjects",
    "desktopbackground",
    "libraryfolder",
    "installer",
    "mime",
    "local settings",
];

/// Filesystem bases under which `FS-APPDATA` and `FS-VENDORPARENT` match top-level vendor folders.
const FS_VENDOR_BASES: [&str; 8] = [
    "c:\\users\\<user>\\appdata\\roaming\\",
    "c:\\users\\<user>\\appdata\\local\\",
    "c:\\users\\<user>\\appdata\\locallow\\",
    "c:\\programdata\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\users\\<user>\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\",
    "c:\\programdata\\microsoft\\windows\\start menu\\programs\\",
];

/// Direct children of an app-data base that `FS-APPDATA` skips as shared containers (not owned by a
/// single app's footprint when checking `vendor_aliases` against another app's paths).
const FS_FOOTPRINT_VENDOR_SKIPPED: [&str; 13] = [
    "microsoft",
    "windows",
    "packages",
    "temp",
    "programs",
    "virtualstore",
    "package cache",
    "application data",
    "desktop",
    "documents",
    "start menu",
    "templates",
    "favorites",
];

/// Registry bases under which `REG-SOFTWARE` matches top-level vendor keys.
const REG_VENDOR_BASES: [&str; 4] = [
    "hklm\\software\\",
    "hklm\\software\\wow6432node\\",
    "hku\\<sid>\\software\\",
    "hku\\<sid>\\software\\wow6432node\\",
];

/// Direct children of a `Software` base that `REG-SOFTWARE` skips as vendor containers when
/// attributing footprint keys to another app.
const REG_FOOTPRINT_VENDOR_SKIPPED: [&str; 3] = ["classes", "wow6432node", "microsoft"];

/// Where a conflicting item came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictSource {
    /// A clean-Windows baseline (`kb/baselines/*.tsv.gz`).
    Baseline {
        /// The baseline's header name (`<EditionID>-<build>.<ubr>`).
        name: String,
        /// The baseline file that held the conflicting record.
        file: PathBuf,
    },
    /// Another app's harvested footprint (`purge.fp/0`).
    Footprint {
        /// The footprint file that held the conflicting item.
        file: PathBuf,
        /// The other app's display name (or program id when display name is blank).
        app: String,
    },
}

/// One conflict between a pack rule and a baseline or another app's footprint item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The pack's id.
    pub pack_id: String,
    /// Where in the pack the conflicting rule sits.
    pub field: Field,
    /// A concise rendering of the rule (template, value, alias or ProgID prefix).
    pub rule: String,
    /// Which baseline or footprint held the conflicting item.
    pub source: ConflictSource,
    /// What kind of item conflicted (`key`, `value`, `dir`, `file`, `root`, `progid`, `vendor`).
    pub item_kind: &'static str,
    /// The conflicting item, in normalised baseline form.
    pub item: String,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            ConflictSource::Baseline { name, .. } => write!(
                f,
                "{}: {} conflicts with baseline {name} ({} {})",
                self.field, self.rule, self.item_kind, self.item
            ),
            ConflictSource::Footprint { file, app } => write!(
                f,
                "{}: {} conflicts with footprint {} ({app}, {} {})",
                self.field,
                self.rule,
                file.display(),
                self.item_kind,
                self.item
            ),
        }
    }
}

/// `kb lint` verb entry point called by [`super::run`].
pub(crate) fn lint_verb(a: &KbLintArgs, env: &mut Env<'_>) -> Exit {
    lint_standalone(a, env.stdout, env.stderr)
}

/// Runs `kb lint` directly against `stdout` and `stderr` (used by both the CLI and `xtask`).
pub fn lint_standalone(a: &KbLintArgs, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit {
    let baseline_files = match &a.baselines {
        Some(path) => match collect_baseline_files(path) {
            Ok(files) => files,
            Err(e) => {
                let _ = writeln!(stderr, "purge-engine: error: {e}");
                return Exit::Usage;
            }
        },
        None => Vec::new(),
    };

    let mut footprints: Vec<(PathBuf, Fingerprint)> = Vec::with_capacity(a.footprints.len());
    for fp_path in &a.footprints {
        match output::read_json::<Fingerprint>(fp_path) {
            Ok(fp) => footprints.push((fp_path.clone(), fp)),
            Err(e) => {
                let _ = writeln!(
                    stderr,
                    "purge-engine: error: cannot read footprint {}: {e}",
                    fp_path.display()
                );
                return Exit::Usage;
            }
        }
    }

    let deny = DenyList::compile(&GuardEnv::sample());
    let mut results: Vec<PackOutcome> = Vec::with_capacity(a.packs.len());
    let mut valid_indices: Vec<usize> = Vec::new();

    for path in &a.packs {
        let text = match read_pack(path) {
            Ok(text) => text,
            Err(e) => {
                let _ = writeln!(
                    stderr,
                    "purge-engine: error: cannot read {}: {e}",
                    path.display()
                );
                return Exit::Usage;
            }
        };
        match purge_kb::lint_json(&text, &deny) {
            Ok(pack) => {
                valid_indices.push(results.len());
                results.push(PackOutcome::Valid {
                    path: path.clone(),
                    pack: Box::new(pack),
                    conflicts: Vec::new(),
                });
            }
            Err(errors) => {
                results.push(PackOutcome::LintFailed {
                    path: path.clone(),
                    errors: errors.into_iter().map(|e| e.to_string()).collect(),
                });
            }
        }
    }

    if !valid_indices.is_empty() && (!baseline_files.is_empty() || !footprints.is_empty()) {
        let compiled: Vec<CompiledPack> = valid_indices
            .iter()
            .map(|&idx| match &results[idx] {
                PackOutcome::Valid { pack, .. } => CompiledPack::compile(pack),
                PackOutcome::LintFailed { .. } => unreachable!(),
            })
            .collect();

        for baseline_path in &baseline_files {
            match check_compiled_against_baseline_file(&compiled, baseline_path) {
                Ok(per_pack) => {
                    for (&res_idx, mut found) in valid_indices.iter().zip(per_pack) {
                        if let PackOutcome::Valid { conflicts, .. } = &mut results[res_idx] {
                            conflicts.append(&mut found);
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(
                        stderr,
                        "purge-engine: error: cannot read baseline {}: {e}",
                        baseline_path.display()
                    );
                    return Exit::Usage;
                }
            }
        }

        for (fp_path, fp) in &footprints {
            for (slot, &res_idx) in valid_indices.iter().enumerate() {
                if let PackOutcome::Valid {
                    pack, conflicts, ..
                } = &mut results[res_idx]
                {
                    if !x_kb::applies(pack, fp) {
                        let items = FootprintItems::extract(fp, pack);
                        conflicts.extend(compiled[slot].check_footprint(&items, fp_path, fp));
                    }
                }
            }
        }
    }

    let mut failed = false;
    for outcome in results {
        match outcome {
            PackOutcome::LintFailed { path, errors } => {
                failed = true;
                for e in errors {
                    let _ = writeln!(stderr, "{}: {e}", path.display());
                }
            }
            PackOutcome::Valid {
                path,
                pack,
                conflicts,
            } => {
                if conflicts.is_empty() {
                    let _ = writeln!(
                        stdout,
                        "ok {}: {} v{}",
                        path.display(),
                        pack.id,
                        pack.version
                    );
                } else {
                    failed = true;
                    for c in conflicts {
                        let _ = writeln!(stderr, "{}: {c}", path.display());
                    }
                }
            }
        }
    }

    if failed { Exit::Usage } else { Exit::Ok }
}

/// Checks `packs` against a single in-memory baseline (plain text or gzipped), returning one
/// conflict list per pack in the same order as `packs`.
pub fn check_packs_against_baseline_bytes(
    packs: &[&Pack],
    baseline_bytes: &[u8],
    baseline_file: &Path,
) -> Result<Vec<Vec<Conflict>>, purge_index::baseline::BaselineError> {
    let compiled: Vec<CompiledPack> = packs.iter().map(|p| CompiledPack::compile(p)).collect();
    let mut state = BaselineCheckState::new(&compiled);
    let header = Baseline::visit_bytes(baseline_bytes, |record| {
        state.observe(&compiled, record);
    })?;
    Ok(state.finish(&compiled, &header.name(), baseline_file))
}

/// Checks one `pack` against one `Fingerprint`, returning any conflicts. Returns empty when the
/// pack applies to `fp`'s own app (`purge_scan::x_kb::applies`).
pub fn check_pack_against_footprint(
    pack: &Pack,
    fp: &Fingerprint,
    fp_file: &Path,
) -> Vec<Conflict> {
    if x_kb::applies(pack, fp) {
        return Vec::new();
    }
    let compiled = CompiledPack::compile(pack);
    let items = FootprintItems::extract(fp, pack);
    compiled.check_footprint(&items, fp_file, fp)
}

enum PackOutcome {
    Valid {
        path: PathBuf,
        pack: Box<Pack>,
        conflicts: Vec<Conflict>,
    },
    LintFailed {
        path: PathBuf,
        errors: Vec<String>,
    },
}

fn read_pack(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a file".into());
    }
    if meta.len() > MAX_PACK_BYTES {
        return Err(format!("larger than {MAX_PACK_BYTES} bytes"));
    }
    std::fs::read_to_string(path).map_err(|e| e.to_string())
}

fn collect_baseline_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot read --baselines {}: {e}", path.display()))?;
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Err(format!(
            "--baselines {} is neither a file nor a directory",
            path.display()
        ));
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let entries = std::fs::read_dir(path)
        .map_err(|e| format!("cannot list --baselines {}: {e}", path.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("cannot list --baselines {}: {e}", path.display()))?;
        let entry_path = entry.path();
        if !entry_path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".tsv.gz") || lower.ends_with(".tsv") {
            files.push((name, entry_path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.is_empty() {
        return Err(format!(
            "no baseline (*.tsv.gz or *.tsv) files in {}",
            path.display()
        ));
    }
    Ok(files.into_iter().map(|(_, p)| p).collect())
}

fn check_compiled_against_baseline_file(
    compiled: &[CompiledPack],
    baseline_path: &Path,
) -> Result<Vec<Vec<Conflict>>, purge_index::baseline::BaselineError> {
    let mut state = BaselineCheckState::new(compiled);
    let header = Baseline::visit_file(baseline_path, |record| {
        state.observe(compiled, record);
    })?;
    Ok(state.finish(compiled, &header.name(), baseline_path))
}

// -------------------------------------------------------------------------------------------------
// Compiled rule matchers
// -------------------------------------------------------------------------------------------------

/// A location pattern normalised to the baseline's canonical lower-case spelling.
#[derive(Debug, Clone)]
struct PathPattern {
    base_segs: Vec<&'static str>,
    rule_segs: Vec<Segment>,
    /// Pre-folded `base_segs` + leading literal `rule_segs` whose `prefix::fold` equals
    /// `to_lowercase()`, joined with `\`.
    literal_prefix: String,
    /// Index in `rule_segs` of the first segment that is variable or has folding differences
    /// between `prefix::fold` and `to_lowercase()` (`rule_segs.len()` if all segments are in
    /// `literal_prefix`).
    tail_start: usize,
}

impl PathPattern {
    fn new(base_segs: &[&'static str], rule_segs: &[Segment]) -> PathPattern {
        let mut literal_prefix = base_segs.join("\\");
        let mut tail_start = 0;
        for seg in rule_segs {
            if let Some(lit) = seg.literal() {
                let folded = prefix::fold(lit);
                if folded == lit.to_lowercase() {
                    literal_prefix.push('\\');
                    literal_prefix.push_str(&folded);
                    tail_start += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        PathPattern {
            base_segs: base_segs.to_vec(),
            rule_segs: rule_segs.to_vec(),
            literal_prefix,
            tail_start,
        }
    }

    /// Whether `item` (already normalised & folded) matches this pattern exactly (`exact == true`)
    /// or sits at/inside this pattern (`exact == false`).
    fn matches(&self, item: &str, exact: bool, sid_placeholder: Option<&str>) -> bool {
        let Some(rest) = item.strip_prefix(self.literal_prefix.as_str()) else {
            return false;
        };
        let tail = if rest.is_empty() {
            ""
        } else if let Some(after) = rest.strip_prefix('\\') {
            after
        } else {
            return false;
        };
        if self.tail_start == self.rule_segs.len() {
            return !exact || tail.is_empty();
        }
        if tail.is_empty() {
            return false;
        }
        let mut item_segs = tail.split('\\');
        for seg in &self.rule_segs[self.tail_start..] {
            let Some(item_seg) = item_segs.next() else {
                return false;
            };
            if !seg.matches_any_folded(item_seg, sid_placeholder) {
                return false;
            }
        }
        !exact || item_segs.next().is_none()
    }

    /// Whether this pattern lies strictly below `ancestor` (for catching rules reaching inside
    /// another app's install root or owned registry subtree).
    fn is_strictly_inside(&self, ancestor: &str, sid_placeholder: Option<&str>) -> bool {
        let anc_segs: Vec<&str> = ancestor.split('\\').filter(|s| !s.is_empty()).collect();
        let total = self.base_segs.len() + self.rule_segs.len();
        if anc_segs.is_empty() || anc_segs.len() >= total {
            return false;
        }
        for (i, &anc_seg) in anc_segs.iter().enumerate() {
            if i < self.base_segs.len() {
                if self.base_segs[i] != anc_seg {
                    return false;
                }
            } else if !self.rule_segs[i - self.base_segs.len()]
                .matches_any_folded(anc_seg, sid_placeholder)
            {
                return false;
            }
        }
        true
    }
}

/// Registry key pattern with optional 64-bit / 32-bit twin spellings.
#[derive(Debug, Clone)]
struct KeyPatterns {
    primary: PathPattern,
    baseline_twin: Option<PathPattern>,
    footprint_twin: Option<PathPattern>,
}

impl KeyPatterns {
    fn matches_baseline(&self, key: &str, exact: bool) -> bool {
        self.primary.matches(key, exact, Some(SID_PLACEHOLDER))
            || self
                .baseline_twin
                .as_ref()
                .is_some_and(|t| t.matches(key, exact, Some(SID_PLACEHOLDER)))
    }

    fn matches_footprint(&self, key: &str, exact: bool) -> bool {
        self.primary.matches(key, exact, Some(SID_PLACEHOLDER))
            || self
                .footprint_twin
                .as_ref()
                .is_some_and(|t| t.matches(key, exact, Some(SID_PLACEHOLDER)))
    }

    fn is_strictly_inside_footprint(&self, owned_key: &str) -> bool {
        self.primary
            .is_strictly_inside(owned_key, Some(SID_PLACEHOLDER))
            || self
                .footprint_twin
                .as_ref()
                .is_some_and(|t| t.is_strictly_inside(owned_key, Some(SID_PLACEHOLDER)))
    }
}

fn dir_base_segs(token: PlaceToken) -> Option<&'static [&'static str]> {
    Some(match token {
        PlaceToken::AppData => &["c:", "users", "<user>", "appdata", "roaming"],
        PlaceToken::LocalAppData => &["c:", "users", "<user>", "appdata", "local"],
        PlaceToken::ProgramData => &["c:", "programdata"],
        PlaceToken::ProgramFiles => &["c:", "program files"],
        PlaceToken::ProgramFilesX86 => &["c:", "program files (x86)"],
        PlaceToken::CommonProgramFiles => &["c:", "program files", "common files"],
        PlaceToken::UserProfile => &["c:", "users", "<user>"],
        PlaceToken::Public => &["c:", "users", "public"],
        _ => return None,
    })
}

fn is_lit_ci(seg: &Segment, word: &str) -> bool {
    seg.literal().is_some_and(|l| l.eq_ignore_ascii_case(word))
}

fn first_is_shared_or_var(segs: &[Segment]) -> bool {
    segs.first().is_none_or(|s| match s.literal() {
        Some(lit) => SHARED_SOFTWARE_KEYS.contains(&prefix::fold(lit).as_str()),
        None => true,
    })
}

/// Normalises a registry [`Template`] case-insensitively using the same rules as
/// `purge_index::baseline::normalise_key` and `key_forms`: `Classes` and `WOW6432Node` are
/// recognised regardless of casing even when `PlaceToken::split_prefix` parsed a shorter token
/// (such as `HKCU\Software\classes\...` or `HKLM\SOFTWARE\Wow6432Node\Classes\...`).
fn compile_key_patterns(template: &Template) -> Option<KeyPatterns> {
    let segs = template.segments();
    match template.base() {
        PlaceToken::HklmSoftware => compile_hklm_software(segs),
        PlaceToken::HklmSoftwareWow => compile_hklm_wow(segs),
        PlaceToken::HklmClasses => Some(compile_hklm_classes(segs)),
        PlaceToken::HkcuSoftware => Some(compile_hkcu_software(segs)),
        PlaceToken::HkcuClasses => Some(compile_hkcu_classes(segs)),
        _ => None,
    }
}

fn compile_hklm_software(segs: &[Segment]) -> Option<KeyPatterns> {
    if segs.first().is_some_and(|s| is_lit_ci(s, "WOW6432Node")) {
        return compile_hklm_wow(&segs[1..]);
    }
    if segs.first().is_some_and(|s| is_lit_ci(s, "Classes")) {
        return Some(compile_hklm_classes(&segs[1..]));
    }
    let primary = PathPattern::new(&["hklm", "software"], segs);
    // Shared/reflected keys under HKLM\SOFTWARE (Clients, RegisteredApplications, Policies,
    // Microsoft) can be recorded under WOW6432Node in 32-bit footprints (`TypedTarget::key_path`).
    let footprint_twin = first_is_shared_or_var(segs)
        .then(|| PathPattern::new(&["hklm", "software", "wow6432node"], segs));
    Some(KeyPatterns {
        primary,
        baseline_twin: None,
        footprint_twin,
    })
}

fn compile_hklm_wow(segs: &[Segment]) -> Option<KeyPatterns> {
    if segs.first().is_some_and(|s| is_lit_ci(s, "Classes")) {
        let tail = &segs[1..];
        let twin = PathPattern::new(&["hklm", "software", "classes"], tail);
        return Some(KeyPatterns {
            primary: PathPattern::new(&["hklm", "software", "classes", "wow6432node"], tail),
            baseline_twin: Some(twin.clone()),
            footprint_twin: Some(twin),
        });
    }
    let twin = PathPattern::new(&["hklm", "software"], segs);
    let footprint_twin = first_is_shared_or_var(segs).then(|| twin.clone());
    Some(KeyPatterns {
        primary: PathPattern::new(&["hklm", "software", "wow6432node"], segs),
        baseline_twin: Some(twin),
        footprint_twin,
    })
}

fn compile_hklm_classes(segs: &[Segment]) -> KeyPatterns {
    if segs.first().is_some_and(|s| is_lit_ci(s, "WOW6432Node")) {
        let tail = &segs[1..];
        let twin = PathPattern::new(&["hklm", "software", "classes"], tail);
        KeyPatterns {
            primary: PathPattern::new(&["hklm", "software", "classes", "wow6432node"], tail),
            baseline_twin: Some(twin.clone()),
            footprint_twin: Some(twin),
        }
    } else {
        KeyPatterns {
            primary: PathPattern::new(&["hklm", "software", "classes"], segs),
            baseline_twin: None,
            footprint_twin: Some(PathPattern::new(
                &["hklm", "software", "classes", "wow6432node"],
                segs,
            )),
        }
    }
}

fn compile_hkcu_software(segs: &[Segment]) -> KeyPatterns {
    if segs.len() >= 2 && is_lit_ci(&segs[0], "WOW6432Node") && is_lit_ci(&segs[1], "Classes") {
        let tail = &segs[2..];
        let twin = PathPattern::new(&["hku", "<sid>_classes"], tail);
        return KeyPatterns {
            primary: PathPattern::new(&["hku", "<sid>_classes", "wow6432node"], tail),
            baseline_twin: Some(twin.clone()),
            footprint_twin: Some(twin),
        };
    }
    if segs.first().is_some_and(|s| is_lit_ci(s, "Classes")) {
        return compile_hkcu_classes(&segs[1..]);
    }
    KeyPatterns {
        primary: PathPattern::new(&["hku", "<sid>", "software"], segs),
        baseline_twin: None,
        footprint_twin: None,
    }
}

fn compile_hkcu_classes(segs: &[Segment]) -> KeyPatterns {
    if segs.first().is_some_and(|s| is_lit_ci(s, "WOW6432Node")) {
        let tail = &segs[1..];
        let twin = PathPattern::new(&["hku", "<sid>_classes"], tail);
        KeyPatterns {
            primary: PathPattern::new(&["hku", "<sid>_classes", "wow6432node"], tail),
            baseline_twin: Some(twin.clone()),
            footprint_twin: Some(twin),
        }
    } else {
        KeyPatterns {
            primary: PathPattern::new(&["hku", "<sid>_classes"], segs),
            baseline_twin: None,
            footprint_twin: Some(PathPattern::new(
                &["hku", "<sid>_classes", "wow6432node"],
                segs,
            )),
        }
    }
}

#[derive(Debug, Clone)]
struct DirRule {
    field: Field,
    rule_text: String,
    pattern: PathPattern,
    /// `parent_if_empty` removes only if empty, so a footprint descendant does not conflict with
    /// it (exact matches and rules inside another app's root still do).
    parent_if_empty: bool,
}

#[derive(Debug, Clone)]
struct KeyRule {
    field: Field,
    rule_text: String,
    patterns: KeyPatterns,
    parent_if_empty: bool,
}

#[derive(Debug, Clone)]
struct ValueRule {
    field: Field,
    rule_text: String,
    patterns: KeyPatterns,
    value_folded: String,
    value_lower: String,
}

impl ValueRule {
    fn matches_name(&self, folded_name: &str) -> bool {
        self.value_folded == folded_name || self.value_lower == folded_name.to_lowercase()
    }
}

#[derive(Debug, Clone)]
struct ProgIdRule {
    field: Field,
    rule_text: String,
    prefix_folded: String,
    prefix_lower: String,
}

impl ProgIdRule {
    fn matches_progid(&self, folded_progid: &str) -> bool {
        folded_progid.starts_with(self.prefix_folded.as_str())
            || folded_progid
                .to_lowercase()
                .starts_with(self.prefix_lower.as_str())
    }
}

/// A compiled `vendor_aliases` entry checked against top-level vendor folders/keys that
/// `x_kb::with_pack_aliases` feeds to `FS-APPDATA`, `FS-VENDORPARENT`, and `REG-SOFTWARE`.
#[derive(Debug, Clone)]
struct VendorAliasRule {
    field: Field,
    rule_text: String,
    alias_key: String,
    alias_folded: String,
    alias_lower: String,
}

impl VendorAliasRule {
    fn new(field: Field, alias: &str) -> VendorAliasRule {
        let trimmed = alias.trim();
        VendorAliasRule {
            field,
            rule_text: format!("vendor alias {alias:?}"),
            alias_key: vendor_key(trimmed),
            alias_folded: prefix::fold(trimmed),
            alias_lower: trimmed.to_lowercase(),
        }
    }

    fn matches_name(&self, name: &str) -> bool {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return false;
        }
        (!self.alias_key.is_empty() && vendor_key(trimmed) == self.alias_key)
            || prefix::fold(trimmed) == self.alias_folded
            || trimmed.to_lowercase() == self.alias_lower
    }

    /// Matches a registry vendor segment, including domain-style variants (`mozilla.org` for
    /// `Mozilla`, matching `reg_software::vendor_variant`).
    fn matches_reg_segment(&self, segment: &str) -> bool {
        if self.matches_name(segment) {
            return true;
        }
        if self.alias_key.is_empty() {
            return false;
        }
        let mut stem = segment.trim();
        for _ in 0..2 {
            let Some((head, label)) = stem.rsplit_once('.') else {
                break;
            };
            let is_label =
                (2..=6).contains(&label.len()) && label.chars().all(|c| c.is_ascii_alphabetic());
            if !is_label
                || head.is_empty()
                || head.ends_with(|c: char| c == '.' || c.is_whitespace())
            {
                break;
            }
            stem = head;
            if vendor_key(stem) == self.alias_key {
                return true;
            }
        }
        false
    }
}

/// All conflict-checked rules of one validated [`Pack`], compiled for fast matching against
/// baselines and footprints. (`protect` rules are omitted because they only block deletion.)
#[derive(Debug, Clone)]
struct CompiledPack {
    id: String,
    dir_rules: Vec<DirRule>,
    key_rules: Vec<KeyRule>,
    value_rules: Vec<ValueRule>,
    progid_rules: Vec<ProgIdRule>,
    vendor_alias_rules: Vec<VendorAliasRule>,
}

impl CompiledPack {
    fn compile(pack: &Pack) -> CompiledPack {
        let mut dir_rules = Vec::new();
        let mut key_rules = Vec::new();
        let mut value_rules = Vec::new();
        let mut progid_rules = Vec::new();
        let mut vendor_alias_rules = Vec::new();

        for (i, rule) in pack.leftovers.iter().enumerate() {
            let field = Field::at("leftovers", i);
            let tpl = &rule.at;
            match (tpl.base().kind(), &rule.value) {
                (PlaceKind::Dir, None) => {
                    if let Some(base) = dir_base_segs(tpl.base()) {
                        dir_rules.push(DirRule {
                            field,
                            rule_text: format!("{:?}", tpl.to_string()),
                            pattern: PathPattern::new(base, tpl.segments()),
                            parent_if_empty: false,
                        });
                    }
                }
                (PlaceKind::Key, None) => {
                    if let Some(patterns) = compile_key_patterns(tpl) {
                        key_rules.push(KeyRule {
                            field,
                            rule_text: format!("{:?}", tpl.to_string()),
                            patterns,
                            parent_if_empty: false,
                        });
                    }
                }
                (PlaceKind::Key, Some(val_name)) => {
                    if let Some(patterns) = compile_key_patterns(tpl) {
                        value_rules.push(ValueRule {
                            field,
                            rule_text: format!("{:?} (value {:?})", tpl.to_string(), val_name),
                            patterns,
                            value_folded: prefix::fold(val_name),
                            value_lower: val_name.to_lowercase(),
                        });
                    }
                }
                _ => {}
            }
        }

        let mut push_template = |name: &'static str, list: &[Template], parent_if_empty: bool| {
            for (i, tpl) in list.iter().enumerate() {
                let field = Field::at(name, i);
                match tpl.base().kind() {
                    PlaceKind::Dir => {
                        if let Some(base) = dir_base_segs(tpl.base()) {
                            dir_rules.push(DirRule {
                                field,
                                rule_text: format!("{:?}", tpl.to_string()),
                                pattern: PathPattern::new(base, tpl.segments()),
                                parent_if_empty,
                            });
                        }
                    }
                    PlaceKind::Key => {
                        if let Some(patterns) = compile_key_patterns(tpl) {
                            key_rules.push(KeyRule {
                                field,
                                rule_text: format!("{:?}", tpl.to_string()),
                                patterns,
                                parent_if_empty,
                            });
                        }
                    }
                    PlaceKind::Redaction => {}
                }
            }
        };

        push_template("parent_if_empty", &pack.parent_if_empty, true);
        // `protect` rules are deliberately not flagged: they block scanners from removing a
        // location, which may legitimately be a shared Windows location or a sibling app's folder
        // (`crates/purge-kb/src/lint.rs`). `user_data` marks the app's own user-data folders and
        // stays checked against baselines and other apps' footprints.
        push_template("user_data", &pack.user_data, false);

        for (i, assoc) in pack.file_assoc.iter().enumerate() {
            progid_rules.push(ProgIdRule {
                field: Field::at("file_assoc", i),
                rule_text: format!("progid prefix {:?}", assoc.progid_prefix),
                prefix_folded: prefix::fold(&assoc.progid_prefix),
                prefix_lower: assoc.progid_prefix.to_lowercase(),
            });
        }

        for (i, alias) in pack.vendor_aliases.iter().enumerate() {
            vendor_alias_rules.push(VendorAliasRule::new(Field::at("vendor_aliases", i), alias));
        }

        CompiledPack {
            id: pack.id.clone(),
            dir_rules,
            key_rules,
            value_rules,
            progid_rules,
            vendor_alias_rules,
        }
    }

    fn check_footprint(
        &self,
        items: &FootprintItems,
        fp_file: &Path,
        fp: &Fingerprint,
    ) -> Vec<Conflict> {
        let app = if fp.app.display_name.trim().is_empty() {
            fp.app.program_id.to_string()
        } else {
            fp.app.display_name.clone()
        };
        let source = || ConflictSource::Footprint {
            file: fp_file.to_path_buf(),
            app: app.clone(),
        };
        let mut out = Vec::new();

        for rule in &self.dir_rules {
            let exact = rule.parent_if_empty;
            let hit = items
                .roots
                .iter()
                .find_map(|root| {
                    let mapped = as_c_drive(root);
                    (rule.pattern.matches(&mapped, exact, None)
                        || rule.pattern.is_strictly_inside(&mapped, None))
                    .then(|| ("root", root.clone()))
                })
                .or_else(|| {
                    items.paths.iter().find_map(|path| {
                        let mapped = as_c_drive(path);
                        rule.pattern
                            .matches(&mapped, exact, None)
                            .then(|| ("path", path.clone()))
                    })
                });
            if let Some((item_kind, item)) = hit {
                out.push(Conflict {
                    pack_id: self.id.clone(),
                    field: rule.field.clone(),
                    rule: rule.rule_text.clone(),
                    source: source(),
                    item_kind,
                    item,
                });
            }
        }

        for rule in &self.key_rules {
            let exact = rule.parent_if_empty;
            let hit = items
                .owned_keys
                .iter()
                .find_map(|key| {
                    (rule.patterns.matches_footprint(key, exact)
                        || rule.patterns.is_strictly_inside_footprint(key))
                    .then(|| ("key", key.clone()))
                })
                .or_else(|| {
                    items.values.iter().find_map(|(key, name)| {
                        rule.patterns
                            .matches_footprint(key, exact)
                            .then(|| ("value", format_value(key, name)))
                    })
                });
            if let Some((item_kind, item)) = hit {
                out.push(Conflict {
                    pack_id: self.id.clone(),
                    field: rule.field.clone(),
                    rule: rule.rule_text.clone(),
                    source: source(),
                    item_kind,
                    item,
                });
            }
        }

        for rule in &self.value_rules {
            let hit = items
                .values
                .iter()
                .find_map(|(key, name)| {
                    (rule.matches_name(name) && rule.patterns.matches_footprint(key, true))
                        .then(|| ("value", format_value(key, name)))
                })
                .or_else(|| {
                    items.owned_keys.iter().find_map(|key| {
                        (rule.patterns.matches_footprint(key, true)
                            || rule.patterns.is_strictly_inside_footprint(key))
                        .then(|| ("key", key.clone()))
                    })
                });
            if let Some((item_kind, item)) = hit {
                out.push(Conflict {
                    pack_id: self.id.clone(),
                    field: rule.field.clone(),
                    rule: rule.rule_text.clone(),
                    source: source(),
                    item_kind,
                    item,
                });
            }
        }

        for rule in &self.progid_rules {
            let hit = items
                .progids
                .iter()
                .find_map(|progid| {
                    rule.matches_progid(progid)
                        .then(|| ("progid", progid.clone()))
                })
                .or_else(|| {
                    items.owned_keys.iter().find_map(|key| {
                        classes_progid(key)
                            .filter(|p| rule.matches_progid(p))
                            .map(|_| ("key", key.clone()))
                    })
                });
            if let Some((item_kind, item)) = hit {
                out.push(Conflict {
                    pack_id: self.id.clone(),
                    field: rule.field.clone(),
                    rule: rule.rule_text.clone(),
                    source: source(),
                    item_kind,
                    item,
                });
            }
        }

        for rule in &self.vendor_alias_rules {
            let hit = items
                .vendors
                .iter()
                .find_map(|vendor| {
                    rule.matches_name(vendor)
                        .then(|| ("vendor", vendor.clone()))
                })
                .or_else(|| {
                    items.roots.iter().chain(&items.paths).find_map(|path| {
                        let mapped = as_c_drive(path);
                        let (base, seg) = fs_vendor_top_segment(&mapped)?;
                        if FS_FOOTPRINT_VENDOR_SKIPPED.contains(&seg) {
                            return None;
                        }
                        rule.matches_name(seg)
                            .then(|| ("dir", format!("{base}{seg}")))
                    })
                })
                .or_else(|| {
                    items
                        .owned_keys
                        .iter()
                        .chain(items.values.iter().map(|(k, _)| k))
                        .find_map(|key| {
                            let (base, seg) = reg_vendor_top_segment(key)?;
                            if REG_FOOTPRINT_VENDOR_SKIPPED.contains(&seg) {
                                return None;
                            }
                            rule.matches_reg_segment(seg)
                                .then(|| ("key", format!("{base}{seg}")))
                        })
                });
            if let Some((item_kind, item)) = hit {
                out.push(Conflict {
                    pack_id: self.id.clone(),
                    field: rule.field.clone(),
                    rule: rule.rule_text.clone(),
                    source: source(),
                    item_kind,
                    item,
                });
            }
        }

        out
    }
}

// -------------------------------------------------------------------------------------------------
// Streaming baseline check (single pass per baseline file across all packs)
// -------------------------------------------------------------------------------------------------

struct RuleHit {
    item_kind: &'static str,
    item: String,
}

struct PackBaselineHits {
    dir: Vec<Option<RuleHit>>,
    key: Vec<Option<RuleHit>>,
    value: Vec<Option<RuleHit>>,
    progid: Vec<Option<RuleHit>>,
    vendor_alias: Vec<Option<RuleHit>>,
}

struct BaselineCheckState {
    packs: Vec<PackBaselineHits>,
    open_dirs: usize,
    open_keys: usize,
    open_values: usize,
    open_progids: usize,
    open_vendor_aliases: usize,
}

impl BaselineCheckState {
    fn new(compiled: &[CompiledPack]) -> BaselineCheckState {
        let mut open_dirs = 0;
        let mut open_keys = 0;
        let mut open_values = 0;
        let mut open_progids = 0;
        let mut open_vendor_aliases = 0;
        let packs = compiled
            .iter()
            .map(|p| {
                open_dirs += p.dir_rules.len();
                open_keys += p.key_rules.len();
                open_values += p.value_rules.len();
                open_progids += p.progid_rules.len();
                open_vendor_aliases += p.vendor_alias_rules.len();
                PackBaselineHits {
                    dir: (0..p.dir_rules.len()).map(|_| None).collect(),
                    key: (0..p.key_rules.len()).map(|_| None).collect(),
                    value: (0..p.value_rules.len()).map(|_| None).collect(),
                    progid: (0..p.progid_rules.len()).map(|_| None).collect(),
                    vendor_alias: (0..p.vendor_alias_rules.len()).map(|_| None).collect(),
                }
            })
            .collect();
        BaselineCheckState {
            packs,
            open_dirs,
            open_keys,
            open_values,
            open_progids,
            open_vendor_aliases,
        }
    }

    fn observe(&mut self, compiled: &[CompiledPack], record: BaselineRecord<'_>) {
        match record {
            BaselineRecord::Dir(path) | BaselineRecord::File(path) => {
                let is_dir = matches!(record, BaselineRecord::Dir(_));
                if self.open_dirs == 0 && (!is_dir || self.open_vendor_aliases == 0) {
                    return;
                }
                let kind = if is_dir { "dir" } else { "file" };
                if self.open_dirs > 0 {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.dir_rules.iter().zip(&mut hits.dir) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.pattern.matches(path, false, None) {
                                *slot = Some(RuleHit {
                                    item_kind: kind,
                                    item: path.to_owned(),
                                });
                                self.open_dirs -= 1;
                            }
                        }
                    }
                }
                if is_dir
                    && self.open_vendor_aliases > 0
                    && let Some((_, seg)) = fs_vendor_direct_child(path)
                {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in
                            pack.vendor_alias_rules.iter().zip(&mut hits.vendor_alias)
                        {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.matches_name(seg) {
                                *slot = Some(RuleHit {
                                    item_kind: "dir",
                                    item: path.to_owned(),
                                });
                                self.open_vendor_aliases -= 1;
                            }
                        }
                    }
                }
            }
            BaselineRecord::Key(key) => {
                if self.open_keys == 0 && self.open_progids == 0 && self.open_vendor_aliases == 0 {
                    return;
                }
                if self.open_keys > 0 {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.key_rules.iter().zip(&mut hits.key) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.patterns.matches_baseline(key, false) {
                                *slot = Some(RuleHit {
                                    item_kind: "key",
                                    item: key.to_owned(),
                                });
                                self.open_keys -= 1;
                            }
                        }
                    }
                }
                if self.open_progids > 0
                    && let Some(progid) = classes_progid(key)
                {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.progid_rules.iter().zip(&mut hits.progid) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.matches_progid(progid) {
                                *slot = Some(RuleHit {
                                    item_kind: "key",
                                    item: key.to_owned(),
                                });
                                self.open_progids -= 1;
                            }
                        }
                    }
                }
                if self.open_vendor_aliases > 0
                    && let Some((_, seg)) = reg_vendor_direct_child(key)
                {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in
                            pack.vendor_alias_rules.iter().zip(&mut hits.vendor_alias)
                        {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.matches_reg_segment(seg) {
                                *slot = Some(RuleHit {
                                    item_kind: "key",
                                    item: key.to_owned(),
                                });
                                self.open_vendor_aliases -= 1;
                            }
                        }
                    }
                }
            }
            BaselineRecord::Value { key, name } => {
                if self.open_keys == 0 && self.open_values == 0 && self.open_progids == 0 {
                    return;
                }
                if self.open_keys > 0 {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.key_rules.iter().zip(&mut hits.key) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.patterns.matches_baseline(key, false) {
                                *slot = Some(RuleHit {
                                    item_kind: "value",
                                    item: format_value(key, name),
                                });
                                self.open_keys -= 1;
                            }
                        }
                    }
                }
                if self.open_values > 0 {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.value_rules.iter().zip(&mut hits.value) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.matches_name(name) && rule.patterns.matches_baseline(key, true)
                            {
                                *slot = Some(RuleHit {
                                    item_kind: "value",
                                    item: format_value(key, name),
                                });
                                self.open_values -= 1;
                            }
                        }
                    }
                }
                if self.open_progids > 0
                    && let Some(progid) = classes_progid(key)
                {
                    for (pack, hits) in compiled.iter().zip(&mut self.packs) {
                        for (rule, slot) in pack.progid_rules.iter().zip(&mut hits.progid) {
                            if slot.is_some() {
                                continue;
                            }
                            if rule.matches_progid(progid) {
                                *slot = Some(RuleHit {
                                    item_kind: "value",
                                    item: format_value(key, name),
                                });
                                self.open_progids -= 1;
                            }
                        }
                    }
                }
            }
        }
    }

    fn finish(
        self,
        compiled: &[CompiledPack],
        baseline_name: &str,
        baseline_file: &Path,
    ) -> Vec<Vec<Conflict>> {
        let source = || ConflictSource::Baseline {
            name: baseline_name.to_owned(),
            file: baseline_file.to_path_buf(),
        };
        compiled
            .iter()
            .zip(self.packs)
            .map(|(pack, hits)| {
                let mut out = Vec::new();
                for (rule, hit) in pack.dir_rules.iter().zip(hits.dir) {
                    if let Some(hit) = hit {
                        out.push(Conflict {
                            pack_id: pack.id.clone(),
                            field: rule.field.clone(),
                            rule: rule.rule_text.clone(),
                            source: source(),
                            item_kind: hit.item_kind,
                            item: hit.item,
                        });
                    }
                }
                for (rule, hit) in pack.key_rules.iter().zip(hits.key) {
                    if let Some(hit) = hit {
                        out.push(Conflict {
                            pack_id: pack.id.clone(),
                            field: rule.field.clone(),
                            rule: rule.rule_text.clone(),
                            source: source(),
                            item_kind: hit.item_kind,
                            item: hit.item,
                        });
                    }
                }
                for (rule, hit) in pack.value_rules.iter().zip(hits.value) {
                    if let Some(hit) = hit {
                        out.push(Conflict {
                            pack_id: pack.id.clone(),
                            field: rule.field.clone(),
                            rule: rule.rule_text.clone(),
                            source: source(),
                            item_kind: hit.item_kind,
                            item: hit.item,
                        });
                    }
                }
                for (rule, hit) in pack.progid_rules.iter().zip(hits.progid) {
                    if let Some(hit) = hit {
                        out.push(Conflict {
                            pack_id: pack.id.clone(),
                            field: rule.field.clone(),
                            rule: rule.rule_text.clone(),
                            source: source(),
                            item_kind: hit.item_kind,
                            item: hit.item,
                        });
                    }
                }
                for (rule, hit) in pack.vendor_alias_rules.iter().zip(hits.vendor_alias) {
                    if let Some(hit) = hit {
                        out.push(Conflict {
                            pack_id: pack.id.clone(),
                            field: rule.field.clone(),
                            rule: rule.rule_text.clone(),
                            source: source(),
                            item_kind: hit.item_kind,
                            item: hit.item,
                        });
                    }
                }
                out
            })
            .collect()
    }
}

// -------------------------------------------------------------------------------------------------
// Footprint Tier A item extraction
// -------------------------------------------------------------------------------------------------

/// The Tier A paths, keys, values, ProgIDs and vendors owned by another app's [`Fingerprint`].
#[derive(Debug, Default)]
struct FootprintItems {
    roots: BTreeSet<String>,
    paths: BTreeSet<String>,
    owned_keys: BTreeSet<String>,
    values: BTreeSet<(String, String)>,
    progids: BTreeSet<String>,
    vendors: BTreeSet<String>,
}

impl FootprintItems {
    fn extract(fp: &Fingerprint, against_pack: &Pack) -> FootprintItems {
        let mut items = FootprintItems::default();
        items.collect(fp, against_pack);
        items
    }

    fn add_root(&mut self, path: &str) {
        let norm = normalised_path(path);
        if !norm.is_empty() {
            self.roots.insert(norm);
        }
    }

    fn add_path(&mut self, path: &str) {
        let norm = normalised_path(path);
        if !norm.is_empty() {
            self.paths.insert(norm);
        }
    }

    fn add_owned_key(&mut self, key: &str) {
        let norm = normalise_fp_key(key);
        if !norm.is_empty() {
            self.owned_keys.insert(norm);
        }
    }

    fn add_value(&mut self, key: &str, name: &str) {
        let norm = normalise_fp_key(key);
        if !norm.is_empty() {
            self.values.insert((norm, prefix::fold(name)));
        }
    }

    fn collect(&mut self, fp: &Fingerprint, against_pack: &Pack) {
        for vendor in &fp.identity.vendors {
            let trimmed = vendor.trim();
            if !trimmed.is_empty() {
                self.vendors.insert(trimmed.to_owned());
            }
        }
        for root in &fp.roots {
            self.add_root(&root.path);
        }
        for exe in &fp.exes {
            self.add_path(&exe.path);
        }
        for file in &fp.outside_root_files {
            self.add_path(&file.path);
        }
        for unins in &fp.uninstallers {
            self.add_path(unins);
        }

        if !fp.app.program_id.is_folder() {
            self.add_owned_key(&fp.app.program_id.key_path());
        }

        for progid in &fp.anchors.progids {
            let trimmed = progid.trim();
            if !trimmed.is_empty() {
                self.progids.insert(prefix::fold(trimmed));
                self.add_owned_key(&format!(r"HKLM\SOFTWARE\Classes\{trimmed}"));
                self.add_owned_key(&format!(r"HKCU\Software\Classes\{trimmed}"));
            }
        }
        for clsid in &fp.anchors.clsids {
            let trimmed = clsid.trim();
            if !trimmed.is_empty() {
                self.add_owned_key(&format!(r"HKLM\SOFTWARE\Classes\CLSID\{trimmed}"));
                self.add_owned_key(&format!(
                    r"HKLM\SOFTWARE\Classes\WOW6432Node\CLSID\{trimmed}"
                ));
                self.add_owned_key(&format!(r"HKCU\Software\Classes\CLSID\{trimmed}"));
                self.add_owned_key(&format!(
                    r"HKCU\Software\Classes\WOW6432Node\CLSID\{trimmed}"
                ));
            }
        }
        for appid in &fp.anchors.appids {
            let trimmed = appid.trim();
            if !trimmed.is_empty() {
                self.add_owned_key(&format!(r"HKLM\SOFTWARE\Classes\AppID\{trimmed}"));
                self.add_owned_key(&format!(r"HKCU\Software\Classes\AppID\{trimmed}"));
            }
        }
        for typelib in &fp.anchors.typelibs {
            let trimmed = typelib.trim();
            if !trimmed.is_empty() {
                self.add_owned_key(&format!(r"HKLM\SOFTWARE\Classes\TypeLib\{trimmed}"));
                self.add_owned_key(&format!(r"HKCU\Software\Classes\TypeLib\{trimmed}"));
            }
        }
        for aumid in &fp.anchors.aumids {
            let trimmed = aumid.trim();
            if !trimmed.is_empty() {
                self.add_owned_key(&format!(r"HKLM\SOFTWARE\Classes\AppUserModelId\{trimmed}"));
                self.add_owned_key(&format!(r"HKCU\Software\Classes\AppUserModelId\{trimmed}"));
            }
        }
        for run in &fp.anchors.run_entries {
            self.add_value(&run.key, &run.name);
        }

        for rec in &fp.inno {
            if rec.existed_before {
                continue;
            }
            match &rec.target {
                Target::Path { path } => {
                    if rec.kind == purge_model::InnoRecordKind::DeleteDirOrFiles
                        && !path.contains(['*', '?'])
                    {
                        self.add_root(path);
                    } else {
                        self.add_path(path);
                    }
                }
                Target::RegKey { path } => self.add_owned_key(path),
                Target::RegValue { path, name }
                | Target::RegValueChanged { path, name, .. }
                | Target::RegMultiSzSegment { path, name, .. } => self.add_value(path, name),
                _ => {}
            }
        }

        for msi in &fp.msi {
            for dir in &msi.source_dirs {
                self.add_root(dir);
            }
            if let Some(pkg) = &msi.local_package {
                self.add_path(pkg);
            }
            for comp in &msi.components {
                match &comp.key_path {
                    MsiKeyPath::File { path } => self.add_path(path),
                    MsiKeyPath::Registry { key, name: None } => self.add_owned_key(key),
                    MsiKeyPath::Registry {
                        key,
                        name: Some(name),
                    } => self.add_value(key, name),
                    MsiKeyPath::None => {}
                }
            }
            for row in &msi.registry_rows {
                if row.whole_key || row.name.is_none() {
                    self.add_owned_key(&row.key);
                }
                if let Some(name) = &row.name {
                    self.add_value(&row.key, name);
                }
            }
        }

        if let Some(burn) = &fp.burn {
            if let Some(cache) = &burn.cache_path {
                self.add_root(cache);
            }
            for pkg in &burn.packages {
                if let Some(cache) = &pkg.cache_dir {
                    self.add_root(cache);
                }
            }
            for linked in &burn.linked {
                self.add_root(&linked.cache_dir);
            }
        }

        for entry in &fp.ref_snapshot {
            match &entry.target {
                Target::RegValue { path, name }
                | Target::RegValueChanged { path, name, .. }
                | Target::RegMultiSzSegment { path, name, .. } => self.add_value(path, name),
                Target::RegKey { path } => self.add_owned_key(path),
                Target::Path { path } => self.add_path(path),
                _ => {}
            }
        }

        for subtree in &fp.subtrees {
            if !subtree.fully_attributed {
                continue;
            }
            self.add_owned_key(&subtree.key);
            for sub in &subtree.subkeys {
                if !sub.is_empty() {
                    self.add_owned_key(&format!(r"{}\{sub}", subtree.key));
                }
            }
            for val in &subtree.values {
                if val.subkey.is_empty() {
                    self.add_value(&subtree.key, &val.name);
                } else {
                    self.add_value(&format!(r"{}\{}", subtree.key, val.subkey), &val.name);
                }
            }
        }

        for ext in &fp.ext_journal {
            for progid in &ext.openwith_ours {
                self.add_value(&format!(r"{}\OpenWithProgids", ext.key), progid);
            }
            for toast in &ext.toast_values {
                self.add_value(
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\ApplicationAssociationToasts",
                    toast,
                );
            }
        }

        for svc in &fp.sys.services {
            if let Some(program) = &svc.program {
                self.add_path(program);
            }
            self.add_owned_key(&format!(
                r"HKLM\SYSTEM\CurrentControlSet\Services\{}",
                svc.identity.name
            ));
        }
        for task in &fp.sys.tasks {
            if let Some(program) = &task.program {
                self.add_path(program);
            }
        }
        for rule in &fp.sys.firewall_rules {
            if let Some(program) = &rule.program {
                self.add_path(program);
            }
        }

        for co in &fp.co_removed {
            if let Some(co_fp) = &co.fingerprint
                && !x_kb::applies(against_pack, co_fp)
            {
                self.collect(co_fp, against_pack);
            }
        }
    }
}

/// Maps a normalised footprint path rooted under a well-known Windows system-drive base
/// (`<drive>:\program files`, `<drive>:\program files (x86)`, `<drive>:\programdata`,
/// `<drive>:\users`) onto drive `c:` so pack directory templates (`%PROGRAMFILES%`, `%APPDATA%`,
/// etc.) match footprints taken on non-`C:` Windows installations without falsely mapping data
/// folders like `D:\Tools\App`.
fn as_c_drive(norm: &str) -> Cow<'_, str> {
    let b = norm.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[0] != b'c' && b[1] == b':' && b[2] == b'\\' {
        let tail = &norm[3..];
        let is_system_base = [
            "program files",
            "program files (x86)",
            "programdata",
            "users",
        ]
        .iter()
        .any(|root| {
            tail.strip_prefix(root)
                .is_some_and(|r| r.is_empty() || r.starts_with('\\'))
        });
        if is_system_base {
            return Cow::Owned(format!("c:\\{tail}"));
        }
    }
    Cow::Borrowed(norm)
}

/// Returns `(base_with_sep, direct_child_name)` when `norm_path` is a direct child of one of
/// [`FS_VENDOR_BASES`] (no further `\` below it).
fn fs_vendor_direct_child(norm_path: &str) -> Option<(&'static str, &str)> {
    for base in FS_VENDOR_BASES {
        if let Some(rest) = norm_path.strip_prefix(base)
            && !rest.is_empty()
            && !rest.contains('\\')
        {
            return Some((base, rest));
        }
    }
    None
}

/// Returns `(base_with_sep, first_segment)` when `norm_path` sits at or below one of
/// [`FS_VENDOR_BASES`].
fn fs_vendor_top_segment(norm_path: &str) -> Option<(&'static str, &str)> {
    // Check longer bases (Start Menu\Programs) before their parents (`AppData\Roaming`,
    // `ProgramData`) so `Start Menu\Programs\Vendor` yields `Vendor`, not `Microsoft`.
    for base in FS_VENDOR_BASES.iter().rev() {
        if let Some(rest) = norm_path.strip_prefix(base) {
            let first = rest.split('\\').next().unwrap_or("");
            if !first.is_empty() {
                return Some((base, first));
            }
        }
    }
    None
}

/// Returns `(base_with_sep, direct_child_name)` when `norm_key` is a direct child of one of
/// [`REG_VENDOR_BASES`].
fn reg_vendor_direct_child(norm_key: &str) -> Option<(&'static str, &str)> {
    for base in REG_VENDOR_BASES {
        if let Some(rest) = norm_key.strip_prefix(base)
            && !rest.is_empty()
            && !rest.contains('\\')
        {
            return Some((base, rest));
        }
    }
    None
}

/// Returns `(base_with_sep, first_segment)` when `norm_key` sits at or below one of
/// [`REG_VENDOR_BASES`]. Checks `WOW6432Node` bases before their parent `Software` base.
fn reg_vendor_top_segment(norm_key: &str) -> Option<(&'static str, &str)> {
    for base in [
        "hklm\\software\\wow6432node\\",
        "hklm\\software\\",
        "hku\\<sid>\\software\\wow6432node\\",
        "hku\\<sid>\\software\\",
    ] {
        if let Some(rest) = norm_key.strip_prefix(base) {
            let first = rest.split('\\').next().unwrap_or("");
            if !first.is_empty() {
                return Some((base, first));
            }
        }
    }
    None
}

/// Normalises a registry key from a [`Fingerprint`] to the baseline spelling, turning MSI's
/// per-user `HKU\*` / `HKU\*_Classes` wildcard user segment into the baseline user SID placeholder.
fn normalise_fp_key(key: &str) -> String {
    const SYNTHETIC_SID: &str = "S-1-5-21-0-0-0-1000";
    let trimmed = key.trim().trim_start_matches('\\');
    let mut parts = trimmed.splitn(3, '\\');
    if let (Some(root), Some(user), Some(rest)) = (parts.next(), parts.next(), parts.next())
        && (root.eq_ignore_ascii_case("HKU") || root.eq_ignore_ascii_case("HKEY_USERS"))
    {
        if user == "*" {
            return normalised_key(&format!(r"HKU\{SYNTHETIC_SID}\{rest}"));
        }
        if user.eq_ignore_ascii_case("*_Classes") {
            return normalised_key(&format!(r"HKU\{SYNTHETIC_SID}_Classes\{rest}"));
        }
    }
    normalised_key(trimmed)
}

/// The top-level ProgID segment of a normalised Classes key (`HKLM\SOFTWARE\Classes\<name>` or
/// `HKU\<sid>_Classes\<name>`, with or without `WOW6432Node`), skipping extensions, `*`, and
/// structural container names (`clsid`, `appid`, `typelib`, `interface`, `appusermodelid`, ...).
fn classes_progid(normalised: &str) -> Option<&str> {
    for prefix in [
        "hklm\\software\\classes\\wow6432node\\",
        "hklm\\software\\classes\\",
        "hku\\<sid>_classes\\wow6432node\\",
        "hku\\<sid>_classes\\",
    ] {
        if let Some(rest) = normalised.strip_prefix(prefix) {
            let first = rest.split('\\').next().unwrap_or("");
            if !first.is_empty()
                && !first.starts_with('.')
                && first != "*"
                && !NON_PROGID_CLASSES_CONTAINERS.contains(&first)
            {
                return Some(first);
            }
            return None;
        }
    }
    None
}

fn format_value(key: &str, name: &str) -> String {
    if name.is_empty() {
        format!("{key} :: (default)")
    } else {
        format!("{key} :: {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_model::{
        AnchorKind, AnchorRef, Anchors, AppRef, CoRemovedProduct, ExeFile, ExtJournalEntry,
        FileTime, FingerprintSchema, IdentitySnapshot, InnoRecord, InnoRecordKind,
        MsiComponentFact, MsiContext, MsiFacts, MsiRegRow, OsInfo, ProgramId, RefCarrier,
        RefSnapEntry, Root, RootKind, SourceTrust, TimeWindow, View,
    };

    fn parse_pack(json: &str) -> Pack {
        let deny = DenyList::compile(&GuardEnv::sample());
        purge_kb::lint_json(json, &deny).unwrap_or_else(|e| panic!("pack failed lint: {e:?}"))
    }

    fn fixture_baseline(records: &[&[&str]]) -> Vec<u8> {
        let mut text =
            String::from("#purge-baseline 1\t2026-12-12T00:00:00Z\tTEST\tFixture\t1.0\n");
        for rec in records {
            let escaped: Vec<String> = rec.iter().map(|f| f.replace('\\', "\\\\")).collect();
            text.push_str(&escaped.join("\t"));
            text.push('\n');
        }
        text.into_bytes()
    }

    fn sample_fp(name: &str, vendors: &[&str], root: &str) -> Fingerprint {
        Fingerprint {
            schema: FingerprintSchema,
            app: AppRef {
                program_id: ProgramId::machine(View::K64, name).unwrap(),
                display_name: name.to_owned(),
            },
            identity: IdentitySnapshot {
                names: vec![name.to_owned()],
                vendors: vendors.iter().map(|v| (*v).to_owned()).collect(),
                tokens: Vec::new(),
                mega_vendor: false,
            },
            roots: vec![Root {
                path: root.to_owned(),
                kind: RootKind::InstallRoot,
                source: purge_model::RootSource::ArpInstallLocation,
                trust: SourceTrust::AdminOnly,
                volume_serial: None,
                parent_existed: true,
            }],
            exes: vec![ExeFile {
                path: format!(r"{root}\app.exe"),
                main: true,
            }],
            outside_root_files: Vec::new(),
            uninstallers: Vec::new(),
            older_keys: Vec::new(),
            anchors: Anchors::default(),
            tokens: Vec::new(),
            inno: Vec::new(),
            ref_snapshot: Vec::new(),
            subtrees: Vec::new(),
            ext_journal: Vec::new(),
            co_removed: Vec::new(),
            os: OsInfo {
                edition: "Fixture".into(),
                build: 1,
                ubr: 0,
            },
            user_sid: GuardEnv::SAMPLE_SID.to_owned(),
            window: TimeWindow::default(),
            verify_gone: None,
            warnings: Vec::new(),
            msi: Vec::new(),
            burn: None,
            sys: Default::default(),
            baseline_view: None,
            trace: None,
        }
    }

    #[test]
    fn clean_pack_passes_fixture_baseline() {
        let baseline = fixture_baseline(&[
            &["D", r"C:\Program Files\Windows Media Player"],
            &["D", r"C:\Users\tester\AppData\Roaming\Microsoft\Windows"],
            &["K", r"HKLM\SOFTWARE\Mozilla"],
            &[
                "V",
                r"HKU\S-1-5-21-1-2-3-1000\Software\Vendor\Shared",
                "WindowsVal",
                "1",
                "0123456789abcdef",
            ],
            &["K", r"HKLM\SOFTWARE\Classes\txtfile"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "clean-app", "version": 1, "title": "Clean",
              "match": [{ "program": "Clean", "arp_name": "Clean App*" }],
              "vendor_aliases": ["CleanCorp"],
              "leftovers": [
                { "at": "%APPDATA%\\CleanApp" },
                { "at": "%PROGRAMDATA%\\CleanApp\\updates\\{install_hash}" },
                { "at": "HKLM\\SOFTWARE\\Mozilla\\CleanPlugin" },
                { "at": "HKCU\\Software\\Vendor\\Shared", "value": "CleanVal" }
              ],
              "parent_if_empty": ["%PROGRAMDATA%\\CleanApp"],
              "user_data": ["%APPDATA%\\CleanApp\\backup"],
              "protect": ["%APPDATA%\\CleanApp\\keys"],
              "file_assoc": [{ "progid_prefix": "CleanAppFile" }],
              "max_weight": 4
            }"#,
        );
        let conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        assert_eq!(conflicts, vec![Vec::new()]);
    }

    #[test]
    fn conflicting_rules_fail_against_fixture_baseline() {
        let baseline = fixture_baseline(&[
            &["D", r"C:\Program Files\SampleVendor\InboxTool"],
            &[
                "F",
                r"C:\ProgramData\Widget\updates\308046B0AF4A39CB\status.txt",
            ],
            &["D", r"C:\Users\alice\AppData\Roaming\Widget\Cache"],
            &["K", r"HKLM\SOFTWARE\SampleVendor\InboxKey"],
            &[
                "V",
                r"HKU\S-1-5-21-1-2-3-1000\Software\SampleVendor\Cfg",
                "DefaultSetting",
                "1",
                "0123456789abcdef",
            ],
            &["K", r"HKLM\SOFTWARE\Classes\SampleInbox.Doc"],
            &["F", r"C:\Users\alice\.inbox_rc"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "bad-baseline", "version": 1, "title": "Bad",
              "match": [{ "program": "Bad", "arp_name": "Bad App*" }],
              "leftovers": [
                { "at": "%PROGRAMFILES%\\SampleVendor\\InboxTool" },
                { "at": "%PROGRAMDATA%\\Widget\\updates\\{install_hash}" },
                { "at": "%APPDATA%\\Widget\\*\\Cache" },
                { "at": "HKLM\\SOFTWARE\\WOW6432Node\\SampleVendor\\InboxKey" },
                { "at": "HKCU\\Software\\SampleVendor\\Cfg", "value": "DefaultSetting" }
              ],
              "parent_if_empty": ["%PROGRAMFILES%\\SampleVendor"],
              "user_data": ["%USERPROFILE%\\.inbox_rc"],
              "file_assoc": [{ "progid_prefix": "SampleInbox." }],
              "max_weight": 4
            }"#,
        );
        // Note: `%APPDATA%\Widget\*\Cache` has 4 segments vs `Widget\Cache` (3 segments), so it
        // does not match; all other 7 rules conflict.
        let conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        let found = &conflicts[0];
        let fields: Vec<String> = found.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec![
                "leftovers[0]",
                "leftovers[1]",
                "parent_if_empty[0]",
                "user_data[0]",
                "leftovers[3]",
                "leftovers[4]",
                "file_assoc[0]",
            ],
            "{found:#?}"
        );
    }

    /// Regression (round 2 HIGH 1): non-canonical casing of `Classes` and `WOW6432Node` under
    /// `HKCU\Software` and `HKLM\SOFTWARE` must still normalise identically to `baseline.rs` and
    /// catch baseline/footprint conflicts.
    #[test]
    fn non_canonical_classes_and_wow6432node_casing_catches_conflicts() {
        let baseline = fixture_baseline(&[
            &["K", r"HKU\S-1-5-21-1-2-3-1000_Classes\SampleUser.Doc"],
            &["K", r"HKLM\SOFTWARE\Classes\SampleMachine.Doc"],
            &["K", r"HKLM\SOFTWARE\SampleVendor\InboxKey"],
            &["K", r"HKLM\SOFTWARE\Classes\SampleWow.Doc"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "mixed-case-reg", "version": 1, "title": "Mixed",
              "match": [{ "program": "Mixed", "arp_name": "Mixed*" }],
              "leftovers": [
                { "at": "HKCU\\Software\\classes\\SampleUser.Doc" },
                { "at": "HKLM\\SOFTWARE\\Wow6432Node\\Classes\\SampleMachine.Doc" },
                { "at": "HKLM\\SOFTWARE\\Wow6432Node\\SampleVendor\\InboxKey" },
                { "at": "HKLM\\SOFTWARE\\classes\\WOW6432Node\\SampleWow.Doc" }
              ],
              "max_weight": 4
            }"#,
        );
        let conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        let fields: Vec<String> = conflicts[0].iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec![
                "leftovers[0]",
                "leftovers[1]",
                "leftovers[2]",
                "leftovers[3]",
            ],
            "{:#?}",
            conflicts[0]
        );
    }

    /// Regression (round 2 HIGH 2): U+212A (Kelvin sign) folds to ASCII `'k'` under runtime
    /// `Segment::matches` (`to_lowercase()`), so both wildcard and literal templates using it
    /// must be caught against ASCII baseline/footprint items.
    #[test]
    fn unicode_kelvin_sign_wildcards_and_literals_catch_ascii_conflicts() {
        let baseline = fixture_baseline(&[
            &["D", r"C:\Users\alice\AppData\Roaming\Vendor\keys"],
            &["D", r"C:\Users\alice\AppData\Roaming\Vendor\other\kdir"],
        ]);
        let pack = parse_pack(
            "{\
              \"id\": \"kelvin-pack\", \"version\": 1, \"title\": \"Kelvin\",\
              \"match\": [{ \"program\": \"Kelvin\", \"arp_name\": \"Kelvin*\" }],\
              \"leftovers\": [\
                { \"at\": \"%APPDATA%\\\\Vendor\\\\\u{212A}ey*\" },\
                { \"at\": \"%APPDATA%\\\\Vendor\\\\other\\\\\u{212A}dir\" }\
              ],\
              \"max_weight\": 4\
            }",
        );
        let conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        let fields: Vec<String> = conflicts[0].iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec!["leftovers[0]", "leftovers[1]"],
            "{:#?}",
            conflicts[0]
        );
    }

    /// Regression (round 2 MEDIUM 3): `vendor_aliases` are checked against top-level vendor
    /// folders/keys in baselines and footprints, plus other apps' recorded vendors.
    #[test]
    fn vendor_aliases_conflict_against_baseline_and_other_app_footprints() {
        let baseline = fixture_baseline(&[
            &["D", r"C:\ProgramData\Microsoft"],
            &["K", r"HKLM\SOFTWARE\SampleOrg.org"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "alias-pack", "version": 1, "title": "Alias",
              "match": [{ "program": "Alias", "arp_name": "Alias*" }],
              "vendor_aliases": ["Microsoft", "SampleOrg", "OtherMaker", "OtherFolder"],
              "max_weight": 4
            }"#,
        );
        let bl_conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        let bl_fields: Vec<String> = bl_conflicts[0]
            .iter()
            .map(|c| c.field.to_string())
            .collect();
        assert_eq!(
            bl_fields,
            vec!["vendor_aliases[0]", "vendor_aliases[1]"],
            "{:#?}",
            bl_conflicts[0]
        );

        let mut other = sample_fp(
            "Other 1.0",
            &["OtherMaker Inc."],
            r"C:\Program Files\OtherFolder",
        );
        other.subtrees.push(purge_model::SubtreeBaseline {
            key: r"HKLM\SOFTWARE\OtherFolder".into(),
            values: Vec::new(),
            subkeys: Vec::new(),
            lwt: FileTime(0),
            ti_owned: false,
            fully_attributed: true,
        });
        let fp_conflicts = check_pack_against_footprint(&pack, &other, Path::new("other.fp.json"));
        let fp_fields: Vec<String> = fp_conflicts.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fp_fields,
            vec!["vendor_aliases[2]", "vendor_aliases[3]"],
            "{fp_conflicts:#?}"
        );
    }

    /// Regression (round 2 MEDIUM 4): `HKLM\SOFTWARE\<shared>` rules match 32-bit footprints
    /// recorded under `HKLM\SOFTWARE\WOW6432Node\<shared>`.
    #[test]
    fn hklm_software_shared_key_catches_32bit_wow6432node_footprint() {
        let pack = parse_pack(
            r#"{
              "id": "browser-pack", "version": 1, "title": "Browser",
              "match": [{ "program": "MyBrowser", "arp_name": "MyBrowser*" }],
              "leftovers": [
                { "at": "HKLM\\SOFTWARE\\Clients\\StartMenuInternet\\OtherBrowser" },
                { "at": "HKLM\\SOFTWARE\\RegisteredApplications", "value": "OtherBrowser" }
              ],
              "max_weight": 4
            }"#,
        );
        let mut other = sample_fp(
            "OtherBrowser 1.0",
            &["Other Inc"],
            r"C:\Program Files (x86)\OtherBrowser",
        );
        other.subtrees.push(purge_model::SubtreeBaseline {
            key: r"HKLM\SOFTWARE\WOW6432Node\Clients\StartMenuInternet\OtherBrowser".into(),
            values: Vec::new(),
            subkeys: Vec::new(),
            lwt: FileTime(0),
            ti_owned: false,
            fully_attributed: true,
        });
        other.ref_snapshot.push(RefSnapEntry {
            target: Target::RegValue {
                path: r"HKLM\SOFTWARE\WOW6432Node\RegisteredApplications".into(),
                name: "OtherBrowser".into(),
            },
            carrier: RefCarrier::ValueName,
            anchor: AnchorRef {
                kind: AnchorKind::Token,
                text: "OtherBrowser".into(),
            },
            parent_values: 1,
            parent_subkeys: 0,
            data_hash: None,
        });
        let conflicts = check_pack_against_footprint(&pack, &other, Path::new("other32.fp.json"));
        let fields: Vec<String> = conflicts.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec!["leftovers[0]", "leftovers[1]"],
            "{conflicts:#?}"
        );
    }

    /// Regression (round 2 MEDIUM 5): `parent_if_empty` catches exact-key matches against
    /// `items.values` (without falsely flagging ancestor containers), and `anchors.aumids` is
    /// extracted from footprints.
    #[test]
    fn parent_if_empty_catches_exact_value_key_and_aumids_are_extracted() {
        let pack = parse_pack(
            r#"{
              "id": "ps-conflict", "version": 1, "title": "PSConflict",
              "match": [{ "program": "Mine", "arp_name": "Mine*" }],
              "parent_if_empty": [
                "HKLM\\SOFTWARE\\OtherVendor\\App7",
                "HKLM\\SOFTWARE\\OtherVendor"
              ],
              "leftovers": [
                { "at": "HKLM\\SOFTWARE\\Classes\\AppUserModelId\\Other.App.Id" }
              ],
              "max_weight": 4
            }"#,
        );
        let mut other = sample_fp("Other 7", &["OtherVendor"], r"C:\Program Files\Other7");
        other.anchors.aumids.push("Other.App.Id".into());
        // Partially attributed key (absent from owned_keys, present only via ref_snapshot value).
        other.ref_snapshot.push(RefSnapEntry {
            target: Target::RegValue {
                path: r"HKLM\SOFTWARE\OtherVendor\App7".into(),
                name: "InstallPath".into(),
            },
            carrier: RefCarrier::Data,
            anchor: AnchorRef {
                kind: AnchorKind::Root,
                text: r"C:\Program Files\Other7".into(),
            },
            parent_values: 2,
            parent_subkeys: 0,
            data_hash: None,
        });
        let conflicts = check_pack_against_footprint(&pack, &other, Path::new("other7.fp.json"));
        let fields: Vec<String> = conflicts.iter().map(|c| c.field.to_string()).collect();
        // Exact value key `parent_if_empty[0]` and AUMID `leftovers[0]` conflict; ancestor
        // container `parent_if_empty[1]` (`OtherVendor`) does not.
        assert_eq!(
            fields,
            vec!["leftovers[0]", "parent_if_empty[0]"],
            "{conflicts:#?}"
        );
    }

    /// Regression (round 2 MEDIUM 7): footprints harvested on a non-`C:` system drive (`D:`) still
    /// conflict with `%PROGRAMFILES%` and `%APPDATA%` rules, while unrelated data folders like
    /// `D:\Tools\...` do not falsely match.
    #[test]
    fn non_c_system_drive_footprints_are_checked() {
        let pack = parse_pack(
            r#"{
              "id": "d-drive-pack", "version": 1, "title": "DDrive",
              "match": [{ "program": "Mine", "arp_name": "Mine*" }],
              "leftovers": [
                { "at": "%PROGRAMFILES%\\OtherApp" },
                { "at": "%APPDATA%\\OtherApp\\Cache" },
                { "at": "%PROGRAMFILES%\\DataDriveOnly" }
              ],
              "max_weight": 4
            }"#,
        );
        let mut other = sample_fp("OtherApp 1.0", &["Other Inc"], r"D:\Program Files\OtherApp");
        other.inno.push(InnoRecord {
            kind: InnoRecordKind::DeleteFile,
            target: Target::Path {
                path: r"D:\Users\alice\AppData\Roaming\OtherApp\Cache\index.dat".into(),
            },
            view: None,
            user_hive: false,
            existed_before: false,
            shared: false,
            key_create: false,
        });
        other.roots.push(Root {
            path: r"D:\Tools\DataDriveOnly".into(),
            kind: RootKind::InstallRoot,
            source: purge_model::RootSource::ArpInstallLocation,
            trust: SourceTrust::AdminOnly,
            volume_serial: None,
            parent_existed: true,
        });
        let conflicts = check_pack_against_footprint(&pack, &other, Path::new("d-other.fp.json"));
        let fields: Vec<String> = conflicts.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec!["leftovers[0]", "leftovers[1]"],
            "{conflicts:#?}"
        );
        assert!(
            conflicts[0].item.starts_with("d:\\program files\\otherapp"),
            "{:?}",
            conflicts[0]
        );
    }

    /// Regression (round 2 LOW): `protect` rules block deletion and may legitimately name a shared
    /// baseline location or sibling app's folder without triggering baseline or footprint conflicts.
    #[test]
    fn protect_rules_do_not_conflict_with_baselines_or_other_apps() {
        let baseline = fixture_baseline(&[
            &["K", r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts"],
            &["D", r"C:\Users\alice\AppData\Roaming\Microsoft\Credentials"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "protective-pack", "version": 1, "title": "Protective",
              "match": [{ "program": "AppA", "arp_name": "AppA*" }],
              "protect": [
                "HKLM\\SOFTWARE\\Mozilla\\NativeMessagingHosts",
                "%APPDATA%\\Microsoft\\Credentials",
                "%PROGRAMFILES%\\SiblingApp"
              ],
              "max_weight": 4
            }"#,
        );
        let bl_conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        assert_eq!(bl_conflicts, vec![Vec::new()]);

        let sibling = sample_fp(
            "SiblingApp 1.0",
            &["Vendor"],
            r"C:\Program Files\SiblingApp",
        );
        assert!(check_pack_against_footprint(&pack, &sibling, Path::new("sib.fp.json")).is_empty());
    }

    /// Regression (round 2 LOW): `classes_progid` ignores structural containers (`clsid`, `appid`,
    /// `typelib`, `interface`, `appusermodelid`, extensions, `*`) and returns real ProgIDs.
    #[test]
    fn classes_progid_skips_structural_containers() {
        for structural in [
            r"hklm\software\classes\clsid\{11111111-2222-3333-4444-555555555555}",
            r"hklm\software\classes\wow6432node\clsid\{11111111-2222-3333-4444-555555555555}",
            r"hklm\software\classes\appid\{11111111-2222-3333-4444-555555555555}",
            r"hklm\software\classes\typelib\{11111111-2222-3333-4444-555555555555}",
            r"hklm\software\classes\interface\{11111111-2222-3333-4444-555555555555}",
            r"hklm\software\classes\appusermodelid\my.app",
            r"hku\<sid>_classes\.txt",
            r"hklm\software\classes\*",
        ] {
            assert_eq!(classes_progid(structural), None, "{structural}");
        }
        assert_eq!(
            classes_progid(r"hklm\software\classes\sample.doc\shell\open"),
            Some("sample.doc")
        );
        assert_eq!(
            classes_progid(r"hku\<sid>_classes\wow6432node\sample.doc"),
            Some("sample.doc")
        );
    }

    #[test]
    fn wildcard_and_sid_placeholder_catch_baseline_matches() {
        let baseline = fixture_baseline(&[
            &["D", r"C:\Users\bob\AppData\Local\Vendor\SubA\Cache"],
            &["K", r"HKLM\SOFTWARE\Vendor\S-1-5-21-9-9-9-1001\State"],
        ]);
        let pack = parse_pack(
            r#"{
              "id": "wild-pack", "version": 1, "title": "Wild",
              "match": [{ "program": "Wild", "arp_name": "Wild App*" }],
              "leftovers": [
                { "at": "%LOCALAPPDATA%\\Vendor\\*\\Cache" },
                { "at": "HKLM\\SOFTWARE\\Vendor\\{sid}\\State" }
              ],
              "max_weight": 4
            }"#,
        );
        let conflicts =
            check_packs_against_baseline_bytes(&[&pack], &baseline, Path::new("fixture.tsv"))
                .unwrap();
        assert_eq!(conflicts[0].len(), 2, "{:#?}", conflicts[0]);
    }

    #[test]
    fn footprint_conflict_ignores_own_app_and_catches_other_apps() {
        let pack = parse_pack(
            r#"{
              "id": "alpha", "version": 1, "title": "Alpha",
              "match": [{ "program": "Alpha", "arp_name": "Alpha*", "publisher": ["Alpha Inc"] }],
              "leftovers": [
                { "at": "%PROGRAMFILES%\\AlphaSuite\\Alpha" },
                { "at": "HKLM\\SOFTWARE\\AlphaSuite\\Alpha" }
              ],
              "file_assoc": [{ "progid_prefix": "AlphaDoc" }],
              "max_weight": 4
            }"#,
        );

        // Own app's footprint: matches `pack.match`, so zero conflicts.
        let mut own = sample_fp(
            "Alpha 1.0",
            &["Alpha Inc"],
            r"C:\Program Files\AlphaSuite\Alpha",
        );
        own.anchors.progids.push("AlphaDoc.1".into());
        own.subtrees.push(purge_model::SubtreeBaseline {
            key: r"HKLM\SOFTWARE\AlphaSuite\Alpha".into(),
            values: Vec::new(),
            subkeys: Vec::new(),
            lwt: FileTime(0),
            ti_owned: false,
            fully_attributed: true,
        });
        assert!(check_pack_against_footprint(&pack, &own, Path::new("own.fp.json")).is_empty());

        // Another app with unrelated paths: zero conflicts.
        let other_clean = sample_fp("Beta 2.0", &["Beta Inc"], r"C:\Program Files\Beta");
        assert!(
            check_pack_against_footprint(&pack, &other_clean, Path::new("beta.fp.json")).is_empty()
        );

        // Another app whose root, owned key and ProgID collide with Alpha's pack rules.
        let mut other_bad = sample_fp("Gamma 1.0", &["Gamma Inc"], r"C:\Program Files\AlphaSuite");
        other_bad.anchors.progids.push("AlphaDoc.Shared".into());
        other_bad.subtrees.push(purge_model::SubtreeBaseline {
            key: r"HKLM\SOFTWARE\AlphaSuite\Alpha".into(),
            values: Vec::new(),
            subkeys: Vec::new(),
            lwt: FileTime(0),
            ti_owned: false,
            fully_attributed: true,
        });
        let conflicts = check_pack_against_footprint(&pack, &other_bad, Path::new("gamma.fp.json"));
        let fields: Vec<String> = conflicts.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec!["leftovers[0]", "leftovers[1]", "file_assoc[0]"],
            "{conflicts:#?}"
        );
    }

    /// Covers MSI rows/components, Inno `DeleteDirOrFiles`, `ext_journal`, `ValueRule`, and
    /// `co_removed` footprints.
    #[test]
    fn footprint_extracts_msi_inno_ext_journal_and_co_removed_items() {
        let pack = parse_pack(
            r#"{
              "id": "probe-fp", "version": 1, "title": "ProbeFp",
              "match": [{ "program": "Mine", "arp_name": "Mine*" }],
              "leftovers": [
                { "at": "HKCU\\Software\\MsiApp\\Cfg", "value": "MsiVal" },
                { "at": "%PROGRAMDATA%\\InnoDir\\sub" },
                { "at": "HKLM\\SOFTWARE\\Classes\\.xyz\\OpenWithProgids", "value": "Other.Xyz" },
                { "at": "%PROGRAMFILES%\\CoRemovedHelper" }
              ],
              "max_weight": 4
            }"#,
        );
        let mut other = sample_fp("Other 1.0", &["Other Inc"], r"C:\Program Files\OtherMain");
        other.msi.push(MsiFacts {
            product_code: "{11111111-2222-3333-4444-555555555555}".into(),
            packed_code: "11111111222233334444555555555555".into(),
            upgrade_code: None,
            context: MsiContext::Machine,
            user_sid: None,
            local_package: None,
            package_readable: true,
            components: vec![MsiComponentFact {
                component_id: "{AAAAAAAA-0000-0000-0000-000000000001}".into(),
                key_path: MsiKeyPath::None,
                other_clients: Vec::new(),
                shared_dll: false,
            }],
            registry_rows: vec![MsiRegRow {
                key: r"HKU\*\Software\MsiApp\Cfg".into(),
                name: Some("MsiVal".into()),
                whole_key: false,
                component: "Main".into(),
                row: "r1".into(),
            }],
            services: Vec::new(),
            source_dirs: Vec::new(),
            custom_actions: 0,
            unresolved_rows: 0,
        });
        other.inno.push(InnoRecord {
            kind: InnoRecordKind::DeleteDirOrFiles,
            target: Target::Path {
                path: r"C:\ProgramData\InnoDir".into(),
            },
            view: None,
            user_hive: false,
            existed_before: false,
            shared: false,
            key_create: false,
        });
        other.ext_journal.push(ExtJournalEntry {
            ext: ".xyz".into(),
            key: r"HKLM\SOFTWARE\Classes\.xyz".into(),
            openwith_ours: vec!["Other.Xyz".into()],
            openwith_others: Vec::new(),
            subkey_count: 1,
            default: None,
            previous_default: None,
            other_values: Vec::new(),
            other_subkeys: Vec::new(),
            ti_owned: false,
            vendor_backup: None,
            file_exts_key: None,
            toast_values: Vec::new(),
        });
        let co_fp = sample_fp(
            "CoRemovedHelper",
            &["Other Inc"],
            r"C:\Program Files\CoRemovedHelper",
        );
        other.co_removed.push(CoRemovedProduct {
            app: co_fp.app.clone(),
            fingerprint: Some(Box::new(co_fp)),
        });

        let conflicts = check_pack_against_footprint(&pack, &other, Path::new("rich.fp.json"));
        let fields: Vec<String> = conflicts.iter().map(|c| c.field.to_string()).collect();
        assert_eq!(
            fields,
            vec![
                "leftovers[1]",
                "leftovers[3]",
                "leftovers[0]",
                "leftovers[2]",
            ],
            "{conflicts:#?}"
        );
    }

    #[test]
    fn unattributed_subtree_in_footprint_does_not_cause_false_conflict() {
        let pack = parse_pack(
            r#"{
              "id": "alpha", "version": 1, "title": "Alpha",
              "match": [{ "program": "Alpha", "arp_name": "Alpha*" }],
              "leftovers": [{ "at": "HKLM\\SOFTWARE\\AlphaOnly" }],
              "max_weight": 4
            }"#,
        );
        let mut other = sample_fp("Other 1.0", &["Other Inc"], r"C:\Program Files\Other");
        // An unattributed parent subtree (as harvest records for shared containers) is not owned.
        other.subtrees.push(purge_model::SubtreeBaseline {
            key: r"HKLM\SOFTWARE".into(),
            values: Vec::new(),
            subkeys: Vec::new(),
            lwt: FileTime(0),
            ti_owned: false,
            fully_attributed: false,
        });
        assert!(check_pack_against_footprint(&pack, &other, Path::new("other.fp.json")).is_empty());
    }

    #[test]
    fn shipped_packs_pass_against_shipped_baselines() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let packs_dir = root.join("kb").join("packs");
        let baselines_dir = root.join("kb").join("baselines");
        let packs: Vec<PathBuf> = purge_kb::SHIPPED
            .iter()
            .map(|p| packs_dir.join(p.file))
            .collect();
        let shipped = purge_kb::PackSet::shipped().expect("shipped packs load");
        let args = KbLintArgs {
            packs,
            baselines: Some(baselines_dir),
            footprints: Vec::new(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = lint_standalone(&args, &mut out, &mut err);
        let out_text = String::from_utf8(out).unwrap();
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(exit, Exit::Ok, "stdout:\n{out_text}\nstderr:\n{err_text}");
        assert!(err_text.is_empty(), "{err_text}");
        for pack in shipped.packs() {
            assert!(
                out_text.contains(&format!(": {} v{}", pack.id, pack.version)),
                "missing {} in:\n{out_text}",
                pack.id
            );
        }
    }

    #[test]
    fn shipped_packs_pass_against_committed_m1b_footprints() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let packs_dir = root.join("kb").join("packs");
        let fp_dir = root.join("vm").join("truth").join("m1b-evidence");
        let packs: Vec<PathBuf> = purge_kb::SHIPPED
            .iter()
            .map(|p| packs_dir.join(p.file))
            .collect();
        let mut footprints: Vec<PathBuf> = std::fs::read_dir(&fp_dir)
            .expect("m1b-evidence")
            .map(|e| e.expect("entry").path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("-fp.json"))
            })
            .collect();
        footprints.sort();
        assert!(!footprints.is_empty(), "expected m1b evidence footprints");
        let args = KbLintArgs {
            packs,
            baselines: None,
            footprints,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = lint_standalone(&args, &mut out, &mut err);
        let out_text = String::from_utf8(out).unwrap();
        let err_text = String::from_utf8(err).unwrap();
        assert_eq!(exit, Exit::Ok, "stdout:\n{out_text}\nstderr:\n{err_text}");
        assert!(err_text.is_empty(), "{err_text}");
    }

    /// Negative test against real committed baseline and footprint data: verifies `kb lint`
    /// rejects real dir, key, ProgID, vendor-alias and footprint conflicts with exit code 2.
    #[test]
    fn conflicting_pack_fails_against_real_baseline_and_footprint() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let baseline = root
            .join("kb")
            .join("baselines")
            .join("EnterpriseSEval-26100.1742.tsv.gz");
        let fp = root
            .join("vm")
            .join("truth")
            .join("m1b-evidence")
            .join("clean-7zip-fp.json");

        let dir =
            std::env::temp_dir().join(format!("purge-kb-real-conflict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pack_path = dir.join("bad-real.json");
        std::fs::write(
            &pack_path,
            r#"{
              "id": "bad-real", "version": 1, "title": "BadReal",
              "match": [{ "program": "BadReal", "arp_name": "BadReal*" }],
              "vendor_aliases": ["Oracle", "Igor Pavlov"],
              "leftovers": [
                { "at": "%PROGRAMFILES%\\Windows Media Player" },
                { "at": "HKLM\\SOFTWARE\\ODBC" },
                { "at": "%PROGRAMFILES%\\7-Zip" },
                { "at": "HKLM\\SOFTWARE\\7-Zip", "value": "Path" }
              ],
              "file_assoc": [{ "progid_prefix": "txtfile" }],
              "max_weight": 4
            }"#,
        )
        .unwrap();

        let args = KbLintArgs {
            packs: vec![pack_path],
            baselines: Some(baseline),
            footprints: vec![fp],
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = lint_standalone(&args, &mut out, &mut err);
        let err_text = String::from_utf8(err).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(exit, Exit::Usage, "{err_text}");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        for needle in [
            "leftovers[0]:",
            "leftovers[1]:",
            "leftovers[2]:",
            "leftovers[3]:",
            "file_assoc[0]:",
            "vendor_aliases[0]:",
            "vendor_aliases[1]:",
            "conflicts with baseline EnterpriseSEval-26100.1742",
            "conflicts with footprint",
            "7-Zip 24.08 (x64 edition)",
        ] {
            assert!(
                err_text.contains(needle),
                "missing {needle:?} in:\n{err_text}"
            );
        }
    }
}
