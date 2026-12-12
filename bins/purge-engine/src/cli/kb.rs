//! `kb lint`: format, deny-list, baseline and footprint conflict checks for knowledge packs
//! (ENGINE_PLAN.md §5.9, docs/M4M6_VM_PLAN.md package D, invariant I6).
//!
//! Every pack file given on the command line is parsed and checked by `purge_kb::lint_json` against
//! the deny list of a sample system (`GuardEnv::sample`), so the verdict is identical on every
//! machine and in CI. When `--baselines <dir-or-file>` is given, every rule of each valid pack
//! (`leftovers`, `parent_if_empty`, `protect`, `user_data`, `file_assoc`) is also streamed against
//! each clean-Windows baseline (`*.tsv.gz` / `*.tsv`). When `--fp <fp.json>` is given, every rule
//! is checked against each footprint whose app the pack does not apply to (`!x_kb::applies`), so a
//! pack rule that would match another app's Tier A item is rejected.
//!
//! Files are read here, never by `purge-kb`, and nothing read here enters any `PackSet` a scan
//! uses (I6, I10). Any lint error, conflict or unreadable input exits with [`Exit::Usage`] (2).

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_guard::prefix;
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
    /// A concise rendering of the rule (template, value or ProgID prefix).
    pub rule: String,
    /// Which baseline or footprint held the conflicting item.
    pub source: ConflictSource,
    /// What kind of item conflicted (`key`, `value`, `dir`, `file`, `root`, `progid`).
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
    /// Pre-folded `base_segs` + leading literal `rule_segs`, joined with `\`.
    literal_prefix: String,
    /// Index in `rule_segs` of the first non-literal segment (`rule_segs.len()` if fully literal).
    tail_start: usize,
}

impl PathPattern {
    fn new(base_segs: &[&'static str], rule_segs: &[Segment]) -> PathPattern {
        let mut literal_prefix = base_segs.join("\\");
        let mut tail_start = 0;
        for seg in rule_segs {
            if let Some(lit) = seg.literal() {
                literal_prefix.push('\\');
                literal_prefix.push_str(&prefix::fold(lit));
                tail_start += 1;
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

/// Registry key pattern with optional 64-bit / non-WOW6432Node twin spellings.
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

fn compile_key_patterns(template: &Template) -> Option<KeyPatterns> {
    let segs = template.segments();
    match template.base() {
        PlaceToken::HklmSoftware => Some(KeyPatterns {
            primary: PathPattern::new(&["hklm", "software"], segs),
            baseline_twin: None,
            footprint_twin: None,
        }),
        PlaceToken::HklmSoftwareWow => {
            if segs.first().is_some_and(|s| is_lit_ci(s, "Classes")) {
                let tail = &segs[1..];
                let twin = PathPattern::new(&["hklm", "software", "classes"], tail);
                Some(KeyPatterns {
                    primary: PathPattern::new(
                        &["hklm", "software", "classes", "wow6432node"],
                        tail,
                    ),
                    baseline_twin: Some(twin.clone()),
                    footprint_twin: Some(twin),
                })
            } else {
                let twin = PathPattern::new(&["hklm", "software"], segs);
                let shared_for_fp = segs.first().is_none_or(|s| match s.literal() {
                    Some(lit) => SHARED_SOFTWARE_KEYS.contains(&prefix::fold(lit).as_str()),
                    None => true,
                });
                Some(KeyPatterns {
                    primary: PathPattern::new(&["hklm", "software", "wow6432node"], segs),
                    baseline_twin: Some(twin.clone()),
                    footprint_twin: shared_for_fp.then_some(twin),
                })
            }
        }
        PlaceToken::HklmClasses => {
            let primary = PathPattern::new(&["hklm", "software", "classes"], segs);
            let twin = segs
                .first()
                .is_some_and(|s| is_lit_ci(s, "WOW6432Node"))
                .then(|| PathPattern::new(&["hklm", "software", "classes"], &segs[1..]));
            Some(KeyPatterns {
                primary,
                baseline_twin: twin.clone(),
                footprint_twin: twin,
            })
        }
        PlaceToken::HkcuSoftware => {
            if segs.len() >= 2
                && is_lit_ci(&segs[0], "WOW6432Node")
                && is_lit_ci(&segs[1], "Classes")
            {
                let tail = &segs[2..];
                let twin = PathPattern::new(&["hku", "<sid>_classes"], tail);
                Some(KeyPatterns {
                    primary: PathPattern::new(&["hku", "<sid>_classes", "wow6432node"], tail),
                    baseline_twin: Some(twin.clone()),
                    footprint_twin: Some(twin),
                })
            } else {
                Some(KeyPatterns {
                    primary: PathPattern::new(&["hku", "<sid>", "software"], segs),
                    baseline_twin: None,
                    footprint_twin: None,
                })
            }
        }
        PlaceToken::HkcuClasses => {
            let primary = PathPattern::new(&["hku", "<sid>_classes"], segs);
            let twin = segs
                .first()
                .is_some_and(|s| is_lit_ci(s, "WOW6432Node"))
                .then(|| PathPattern::new(&["hku", "<sid>_classes"], &segs[1..]));
            Some(KeyPatterns {
                primary,
                baseline_twin: twin.clone(),
                footprint_twin: twin,
            })
        }
        _ => None,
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
}

#[derive(Debug, Clone)]
struct ProgIdRule {
    field: Field,
    rule_text: String,
    prefix_folded: String,
}

/// All rules of one validated [`Pack`], compiled for fast matching against baselines and footprints.
#[derive(Debug, Clone)]
struct CompiledPack {
    id: String,
    dir_rules: Vec<DirRule>,
    key_rules: Vec<KeyRule>,
    value_rules: Vec<ValueRule>,
    progid_rules: Vec<ProgIdRule>,
}

impl CompiledPack {
    fn compile(pack: &Pack) -> CompiledPack {
        let mut dir_rules = Vec::new();
        let mut key_rules = Vec::new();
        let mut value_rules = Vec::new();
        let mut progid_rules = Vec::new();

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
        push_template("protect", &pack.protect, false);
        push_template("user_data", &pack.user_data, false);

        for (i, assoc) in pack.file_assoc.iter().enumerate() {
            progid_rules.push(ProgIdRule {
                field: Field::at("file_assoc", i),
                rule_text: format!("progid prefix {:?}", assoc.progid_prefix),
                prefix_folded: prefix::fold(&assoc.progid_prefix),
            });
        }

        CompiledPack {
            id: pack.id.clone(),
            dir_rules,
            key_rules,
            value_rules,
            progid_rules,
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
                    (rule.pattern.matches(root, exact, None)
                        || rule.pattern.is_strictly_inside(root, None))
                    .then(|| ("root", root.clone()))
                })
                .or_else(|| {
                    items.paths.iter().find_map(|path| {
                        rule.pattern
                            .matches(path, exact, None)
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
                    if rule.parent_if_empty {
                        return None;
                    }
                    items.values.iter().find_map(|(key, name)| {
                        rule.patterns
                            .matches_footprint(key, false)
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
                    (*name == rule.value_folded && rule.patterns.matches_footprint(key, true))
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
                    progid
                        .starts_with(rule.prefix_folded.as_str())
                        .then(|| ("progid", progid.clone()))
                })
                .or_else(|| {
                    items.owned_keys.iter().find_map(|key| {
                        classes_progid(key)
                            .filter(|p| p.starts_with(rule.prefix_folded.as_str()))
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
}

struct BaselineCheckState {
    packs: Vec<PackBaselineHits>,
    open_dirs: usize,
    open_keys: usize,
    open_values: usize,
    open_progids: usize,
}

impl BaselineCheckState {
    fn new(compiled: &[CompiledPack]) -> BaselineCheckState {
        let mut open_dirs = 0;
        let mut open_keys = 0;
        let mut open_values = 0;
        let mut open_progids = 0;
        let packs = compiled
            .iter()
            .map(|p| {
                open_dirs += p.dir_rules.len();
                open_keys += p.key_rules.len();
                open_values += p.value_rules.len();
                open_progids += p.progid_rules.len();
                PackBaselineHits {
                    dir: (0..p.dir_rules.len()).map(|_| None).collect(),
                    key: (0..p.key_rules.len()).map(|_| None).collect(),
                    value: (0..p.value_rules.len()).map(|_| None).collect(),
                    progid: (0..p.progid_rules.len()).map(|_| None).collect(),
                }
            })
            .collect();
        BaselineCheckState {
            packs,
            open_dirs,
            open_keys,
            open_values,
            open_progids,
        }
    }

    fn observe(&mut self, compiled: &[CompiledPack], record: BaselineRecord<'_>) {
        match record {
            BaselineRecord::Dir(path) | BaselineRecord::File(path) => {
                if self.open_dirs == 0 {
                    return;
                }
                let kind = if matches!(record, BaselineRecord::Dir(_)) {
                    "dir"
                } else {
                    "file"
                };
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
            BaselineRecord::Key(key) => {
                if self.open_keys == 0 && self.open_progids == 0 {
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
                            if progid.starts_with(rule.prefix_folded.as_str()) {
                                *slot = Some(RuleHit {
                                    item_kind: "key",
                                    item: key.to_owned(),
                                });
                                self.open_progids -= 1;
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
                            if rule.value_folded == name
                                && rule.patterns.matches_baseline(key, true)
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
                            if progid.starts_with(rule.prefix_folded.as_str()) {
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
                out
            })
            .collect()
    }
}

// -------------------------------------------------------------------------------------------------
// Footprint Tier A item extraction
// -------------------------------------------------------------------------------------------------

/// The Tier A paths, keys, values and ProgIDs owned by another app's [`Fingerprint`].
#[derive(Debug, Default)]
struct FootprintItems {
    roots: BTreeSet<String>,
    paths: BTreeSet<String>,
    owned_keys: BTreeSet<String>,
    values: BTreeSet<(String, String)>,
    progids: BTreeSet<String>,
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
/// `HKU\<sid>_Classes\<name>`, with or without `WOW6432Node`).
fn classes_progid(normalised: &str) -> Option<&str> {
    for prefix in [
        "hklm\\software\\classes\\wow6432node\\",
        "hklm\\software\\classes\\",
        "hku\\<sid>_classes\\wow6432node\\",
        "hku\\<sid>_classes\\",
    ] {
        if let Some(rest) = normalised.strip_prefix(prefix) {
            let first = rest.split('\\').next().unwrap_or("");
            if !first.is_empty() && first != "wow6432node" {
                return Some(first);
            }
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
        Anchors, AppRef, ExeFile, FingerprintSchema, IdentitySnapshot, OsInfo, ProgramId, Root,
        RootKind, SourceTrust, TimeWindow, View,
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
            lwt: purge_model::FileTime(0),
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
            lwt: purge_model::FileTime(0),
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
            lwt: purge_model::FileTime(0),
            ti_owned: false,
            fully_attributed: false,
        });
        assert!(check_pack_against_footprint(&pack, &other, Path::new("other.fp.json")).is_empty());
    }

    #[test]
    #[ignore = "reads the full shipped baselines; run via `cargo xtask kb-lint` or `--ignored`"]
    fn shipped_packs_pass_against_shipped_baselines() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let packs_dir = root.join("kb").join("packs");
        let baselines_dir = root.join("kb").join("baselines");
        let mut packs: Vec<PathBuf> = std::fs::read_dir(&packs_dir)
            .expect("kb/packs")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        packs.sort();
        assert_eq!(packs.len(), 5, "expected five shipped packs: {packs:?}");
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
        for id in [
            "git",
            "mozilla-firefox",
            "notepad-plus-plus",
            "vscode",
            "vscode-insiders",
        ] {
            assert!(out_text.contains(id), "missing {id} in:\n{out_text}");
        }
    }

    #[test]
    fn shipped_packs_pass_against_committed_m1b_footprints() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let packs_dir = root.join("kb").join("packs");
        let fp_dir = root.join("vm").join("truth").join("m1b-evidence");
        let mut packs: Vec<PathBuf> = std::fs::read_dir(&packs_dir)
            .expect("kb/packs")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        packs.sort();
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
}
