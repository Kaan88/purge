//! X-KB (ENGINE_PLAN.md §5.9, docs/M4_PLAN.md §4.2 package 12): the knowledge-pack matcher.
//!
//! A knowledge pack (`kb/packs/*.json`, `purge_kb`) names what a well-known program leaves behind
//! and where its user's data lives. X-KB applies the packs of the compiled-in set
//! ([`ScanExt::packs`](crate::framework::ScanExt::packs), handed over by the pipeline) to the app
//! being cleaned.
//!
//! # When a pack applies
//!
//! Only when one rule of its `match` holds for the **fingerprint** ([`applies`]): the ARP display name
//! the harvest recorded matches the rule's glob, and, when the rule gives them, one of its
//! publishers and one of its signers is among the vendor strings the harvest recorded for the app
//! (`IdentitySnapshot::vendors`: the ARP `Publisher`, the signer CN and `CompanyName` of its main
//! executables), and its installer kind is the one the fingerprint shows ([`installer_kind`]). A
//! pack that does not apply adds nothing, marks nothing and blocks nothing.
//!
//! `signer` is compared with the same vendor strings as `publisher`, not with a signature, so for
//! now it is a synonym of `publisher` and gives no signer assurance; shipped packs may not use it
//! (`tests/kb/shipped.rs`, Fable review F3).
//!
//! # What a pack adds (raising rules), and what it can never do
//!
//! - `leftovers`: a location that exists now becomes a candidate of X-KB with `KnowledgeRule`
//!   evidence (Tier B, weight at most 4, the pack's id and version in its facts for the why-line
//!   "knowledge pack <id> v<n>") and [`Origin::Signature`](purge_model::Origin::Signature). A
//!   directory or file is quarantined, a key deleted, a named value deleted.
//! - `parent_if_empty`: a directory or key that exists now is offered `RemoveDirIfEmpty`, which
//!   the executor carries out only when it is empty at its turn.
//! - `vendor_aliases` feed the identity of the scan ([`with_pack_aliases`]). That identity is what
//!   validated scanners match vendor folders and keys on (FS-APPDATA, REG-SOFTWARE), with full
//!   evidence that is not a suggestion, so an alias is an uncapped raising path. Shipped packs may
//!   therefore not use aliases (`tests/kb/shipped.rs`, Fable review F2) until alias-derived evidence
//!   is stamped as a suggestion; the code path stays for that.
//! - `file_assoc` is not used in M4: the app's ProgIDs come from its fingerprint (CLS-PROGID), and
//!   reading ProgIDs by prefix would mean listing a whole Classes root.
//!
//! Every candidate X-KB itself emits is suggestion-only three times over: `KnowledgeRule` is Tier B
//! and a suggestion to the policy (`purge_policy::band::is_suggestion`), a `Signature` candidate is
//! at most Likely, and X-KB is in `UNVALIDATED_SCANNERS` (I5). So no `leftovers` or
//! `parent_if_empty` rule makes anything Safe or ticked, in any mode (I6), even a delete-if-empty
//! container the rest of the plan empties (`EmptyAfterPlan`, `purge-plan/tests/m4_kb.rs`). This
//! does not cover `vendor_aliases` (above). A pack adds its own rows where another scanner has no
//! candidate. Conflicting filesystem observations are kept as report-only ([`settle`]).
//!
//! The dedupe is by target, whatever the action: when another scanner has only a delete-if-empty
//! row on a target the pack names as a leftover (quarantine), the pack's quarantine row is dropped
//! and the delete-if-empty row stays. That errs safe: the folder is removed only if empty, never
//! taken whole on the pack's word (Fable review F5).
//!
//! A location is only offered when it expands to a well-formed, canonical location (placeholders
//! take only values of their own shape from the fingerprint, a wildcard only a single name read from
//! the source), is not a structural value container, and passes the blockers every scanner applies
//! (`common_blockers`); one inside another installed app's root is not offered at all.
//!
//! # What a pack marks and blocks (protective rules)
//!
//! [`settle`] runs once over the candidates of **every** scanner, after the catalog:
//!
//! - `user_data` location L: a candidate at L, inside L, or containing L while L exists gets the
//!   `UserData` soft blocker and the `UserData` category: never Safe, never ticked, the user may still
//!   tick it;
//! - `protect` location L: a candidate at or inside L is Blocked (hard blocker
//!   `DenyListed { rule: "pack:<id>" }`, [`PROTECT_RULE_PREFIX`]); one that contains L while L exists
//!   is marked user data as above, so taking the whole folder is the user's own choice and never the
//!   pack's.
//!
//! A delete-if-empty candidate that contains L is left alone (L keeps it from being empty). Protective
//! rules add blockers and make the category stricter, nothing else; they never make a row Safe or
//! ticked, but they can lift a row from Weak to Likely (Fable review F6): a Weak path row with
//! `ProductSubfolderOfVendor` evidence that becomes user data meets the policy's product-data-folder
//! rule (`purge_policy::band`, "the app's own data folder") and is shown Likely, still unticked.
//!
//! # Placeholders
//!
//! `{install_hash}` takes each 16-hex token the harvest kept for the app, `{guid}` each GUID token
//! (braced), `{sid}` the fingerprint's user. The fingerprint records no version, so a template with
//! `{ver}` never expands in M4.

use std::collections::BTreeSet;

use purge_guard::canon::{canon_key, canon_path};
use purge_guard::containers;
use purge_guard::prefix::{self, Relation};
use purge_identity::identity::AppIdentity;
use purge_kb::{MatchRule, Pack, PackSet, Placeholder, Template, Values};
use purge_model::{
    Action, Blocker, Candidate, Category, EvidenceKind, Facts, Fingerprint, InstallerKind, Target,
};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner, default_harm};
use crate::fs_installdir::{emit, is_plain_dir, measure, sized};

/// The scanner's catalog id.
pub const ID: &str = "X-KB";

/// The rule name of the hard blocker a `protect` rule gives: `pack:<pack id>`. Not a rule of the
/// guard's deny list (those are `fs.*`, `reg.*`, `kb.*`); `purge_policy::explain` renders it as the
/// pack's.
pub const PROTECT_RULE_PREFIX: &str = purge_policy::explain::KB_PROTECT_RULE_PREFIX;

/// The most values one template is expanded with (the product of its placeholders' values).
const MAX_EXPANSIONS: usize = 32;

/// The longest name a wildcard takes from a listing (a template segment's limit).
const MAX_STAR_CHARS: usize = purge_kb::template::MAX_SEGMENT_CHARS;

/// The locations packs may name: every place token packs may use (`PlaceToken::in_packs`), each read
/// as deep as a template reaches.
const ROOTS: &[RootSpec] = &[
    RootSpec::fs(r"%APPDATA%", None),
    RootSpec::fs(r"%LOCALAPPDATA%", None),
    RootSpec::fs(r"%USERPROFILE%", None),
    RootSpec::fs(r"%ProgramData%", None),
    RootSpec::fs(r"%ProgramFiles%", None),
    RootSpec::fs(r"%PROFILES%\Public", None),
    RootSpec::reg(r"*\SOFTWARE", None),
];

/// The X-KB scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XKb;

impl Scanner for XKb {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let mut out = Vec::new();
        let Some(packs) = ctx.ext.packs() else {
            return out;
        };
        for pack in applying(packs, ctx.fp) {
            for rule in &pack.leftovers {
                for place in resolve(ctx, &rule.at) {
                    offer(ctx, pack, &place, rule.value.as_deref(), false, &mut out);
                }
            }
            for template in &pack.parent_if_empty {
                for place in resolve(ctx, template) {
                    offer(ctx, pack, &place, None, true, &mut out);
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------------------------------------

/// The packs of `packs` that apply to `fp`'s app, in the set's order.
pub fn applying<'p>(packs: &'p PackSet, fp: &Fingerprint) -> Vec<&'p Pack> {
    packs.packs().iter().filter(|p| applies(p, fp)).collect()
}

/// Whether `pack` applies to `fp`'s app: one of its `match` rules holds (see the module docs).
pub fn applies(pack: &Pack, fp: &Fingerprint) -> bool {
    pack.r#match.iter().any(|rule| rule_holds(rule, fp))
}

fn rule_holds(rule: &MatchRule, fp: &Fingerprint) -> bool {
    let name = fp.app.display_name.trim();
    let recorded = |wanted: &[String]| {
        wanted.is_empty()
            || wanted.iter().any(|w| {
                fp.identity
                    .vendors
                    .iter()
                    .any(|v| prefix::eq_ci(v.trim(), w.trim()))
            })
    };
    !name.is_empty()
        && rule.arp_name.matches(name)
        && recorded(&rule.publisher)
        && recorded(&rule.signer)
        && (rule.installer.is_empty() || rule.installer.contains(&installer_kind(fp)))
}

/// The installer kind the fingerprint shows: `Msi` with MSI products, `Burn` with a bundle, `Inno`
/// with uninstall-log records or an Uninstall key named `<AppId>_is1`; otherwise `Unknown`. The
/// fingerprint does not tell NSIS from the other kinds, so a `match` rule naming only `Nsis` never
/// holds.
pub fn installer_kind(fp: &Fingerprint) -> InstallerKind {
    if fp.burn.is_some() {
        InstallerKind::Burn
    } else if !fp.msi.is_empty() {
        InstallerKind::Msi
    } else if !fp.inno.is_empty()
        || fp
            .app
            .program_id
            .key_name()
            .to_ascii_lowercase()
            .ends_with("_is1")
    {
        InstallerKind::Inno
    } else {
        InstallerKind::Unknown
    }
}

/// `app` with the `vendor_aliases` of the packs that apply to `fp`'s app added to its identity
/// (ENGINE_PLAN.md §5.9: a raising rule, from the compiled-in set only). Unchanged without packs or
/// aliases. Validated scanners match on the result with full evidence, so shipped packs may not use
/// aliases yet (see the module docs).
pub fn with_pack_aliases(
    mut app: AppIdentityView,
    packs: Option<&PackSet>,
    fp: &Fingerprint,
) -> AppIdentityView {
    let Some(packs) = packs else {
        return app;
    };
    let aliases: Vec<&str> = applying(packs, fp)
        .iter()
        .flat_map(|p| p.vendor_aliases.iter().map(String::as_str))
        .collect();
    if !aliases.is_empty() {
        let identity: AppIdentity = app.identity.clone();
        app.identity = identity.with_kb_aliases(&aliases);
    }
    app
}

// ---------------------------------------------------------------------------------------------------------
// Expanding templates
// ---------------------------------------------------------------------------------------------------------

/// One concrete location a template named.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// A canonical path or key.
    location: String,
    /// Whether it is a path (otherwise a key).
    is_path: bool,
}

/// The values each placeholder takes for `fp`'s app.
fn placeholder_values(fp: &Fingerprint, placeholder: Placeholder) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |v: String| {
        if placeholder.accepts(&v) && !out.iter().any(|o| o.eq_ignore_ascii_case(&v)) {
            out.push(v);
        }
    };
    match placeholder {
        Placeholder::InstallHash => fp
            .tokens
            .iter()
            .for_each(|t| push(t.token.trim().to_owned())),
        Placeholder::Guid => fp
            .tokens
            .iter()
            .for_each(|t| push(format!("{{{}}}", t.token.trim()))),
        Placeholder::Sid => push(fp.user_sid.trim().to_owned()),
        Placeholder::Ver => {}
    }
    out
}

/// Every set of values `template` expands with: one value per placeholder it uses, at most
/// [`MAX_EXPANSIONS`] sets. Empty when a placeholder has no value.
fn value_sets(fp: &Fingerprint, template: &Template) -> Vec<Values> {
    let used: BTreeSet<Placeholder> = template.placeholders().collect();
    let mut sets = vec![Values::none()];
    for placeholder in used {
        let values = placeholder_values(fp, placeholder);
        let mut next = Vec::new();
        for set in &sets {
            for value in &values {
                let mut with = set.clone();
                if with.set(placeholder, value).is_ok() && next.len() < MAX_EXPANSIONS {
                    next.push(with);
                }
            }
        }
        sets = next;
    }
    sets
}

/// The canonical spelling of a location written `<token>\...`, for the scan user; `None` when the
/// guard refuses it (a `..`, a device name, an 8.3 name, a token it cannot expand).
fn canonical(ctx: &ScanCtx<'_>, text: &str, is_path: bool) -> Option<String> {
    let sid = Some(ctx.fp.user_sid.as_str()).filter(|s| !s.trim().is_empty());
    if is_path {
        let canon = canon_path(text, ctx.guard, sid).ok()?;
        (!canon.needs_long_name).then_some(canon.path)
    } else {
        canon_key(text, None, ctx.guard, sid)
            .ok()
            .map(|k| k.key_path())
    }
}

/// The concrete locations `template` names for the app that exist now: each set of placeholder
/// values, and for a wildcard each name of the listing of the wildcard's parent that the segment
/// matches. Without a wildcard a location is returned whether it exists or not (the callers check).
fn resolve(ctx: &ScanCtx<'_>, template: &Template) -> Vec<Place> {
    let is_path = template.is_path();
    let mut out: Vec<Place> = Vec::new();
    let mut push = |location: String| {
        if !out.iter().any(|p| prefix::is_same(&p.location, &location)) {
            out.push(Place { location, is_path });
        }
    };
    let star = template.segments().iter().position(|s| s.is_wildcard());
    for values in value_sets(ctx.fp, template) {
        match star {
            None => {
                if let Some(location) = template
                    .expand(&values, None)
                    .ok()
                    .and_then(|text| canonical(ctx, &text, is_path))
                {
                    push(location);
                }
            }
            Some(at) => {
                for name in wildcard_names(ctx, template, at, &values) {
                    if let Some(location) = template
                        .expand(&values, Some(&name))
                        .ok()
                        .and_then(|text| canonical(ctx, &text, is_path))
                    {
                        push(location);
                    }
                }
            }
        }
    }
    out
}

/// The names the listing of the wildcard segment's parent holds that could stand for it: single,
/// plain names no longer than a segment may be. Whether one matches the segment is
/// `Template::expand`'s check.
fn wildcard_names(
    ctx: &ScanCtx<'_>,
    template: &Template,
    at: usize,
    values: &Values,
) -> Vec<String> {
    if at == 0 {
        return Vec::new();
    }
    let parent_text = std::iter::once(template.base().text().into_owned())
        .chain(template.segments()[..at].iter().map(ToString::to_string))
        .collect::<Vec<_>>()
        .join("\\");
    let Some(parent) = Template::parse(&parent_text)
        .ok()
        .and_then(|t| t.expand(values, None).ok())
        .and_then(|text| canonical(ctx, &text, template.is_path()))
    else {
        return Vec::new();
    };
    let names: Vec<String> = if template.is_path() {
        match ctx.fs.list_dir(&parent) {
            Ok(entries) if entries.len() <= ctx.limits.max_dir_entries => {
                entries.into_iter().map(|e| e.name).collect()
            }
            _ => Vec::new(),
        }
    } else {
        match ctx.reg.subkeys(&parent) {
            Ok(keys) if keys.len() <= ctx.limits.max_key_children => keys,
            _ => Vec::new(),
        }
    };
    names
        .into_iter()
        .filter(|n| {
            !n.is_empty()
                && n.chars().count() <= MAX_STAR_CHARS
                && !n.contains(['\\', '/'])
                && !n.chars().any(char::is_control)
                && n.trim_matches('.').len() == n.len()
                && n.trim_end() == n
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------
// Offering
// ---------------------------------------------------------------------------------------------------------

/// Offers `place` (with `value` for a named value of a key) as a leftover of `pack`, or as a
/// delete-if-empty container with `if_empty`, when it exists now.
fn offer(
    ctx: &ScanCtx<'_>,
    pack: &Pack,
    place: &Place,
    value: Option<&str>,
    if_empty: bool,
    out: &mut Vec<Candidate>,
) {
    if place.is_path {
        offer_path(ctx, pack, &place.location, if_empty, out);
    } else {
        offer_key(ctx, pack, &place.location, value, if_empty, out);
    }
}

fn offer_path(
    ctx: &ScanCtx<'_>,
    pack: &Pack,
    path: &str,
    if_empty: bool,
    out: &mut Vec<Candidate>,
) {
    let Ok(meta) = ctx.fs.metadata(path) else {
        return;
    };
    // A link is never followed, and never offered (the guard refuses it as well).
    if meta.is_reparse_point() || (if_empty && !is_plain_dir(&meta)) {
        return;
    }
    let action = if if_empty {
        Action::RemoveDirIfEmpty
    } else {
        Action::Quarantine
    };
    let target = Target::Path {
        path: path.to_owned(),
    };
    let mut b = ctx.candidate(ID, target, action, Category::AppData);
    if !b.knowledge_rule(&pack.id, pack.version, pack.max_weight) {
        return;
    }
    if action == Action::Quarantine {
        let measured = measure(ctx, path, &meta);
        sized(&mut b, &measured);
        if measured.executables > 0 {
            b.negative(
                EvidenceKind::ExecutablesPresent,
                Facts::new()
                    .with("path", path)
                    .with("count", measured.executables.to_string()),
            );
        }
        if measured.modified_after > 0 {
            let first = measured.first_modified_after.as_deref().unwrap_or(path);
            b.negative(
                EvidenceKind::ModifiedAfterUninstall,
                Facts::new().with("path", first),
            );
        }
    } else {
        b.path_metadata(&meta);
    }
    b.common_blockers();
    emit(out, b);
}

fn offer_key(
    ctx: &ScanCtx<'_>,
    pack: &Pack,
    key: &str,
    value: Option<&str>,
    if_empty: bool,
    out: &mut Vec<Candidate>,
) {
    if ctx.reg.key_info(key).is_err() {
        return;
    }
    let (target, action) = match value {
        // A named value is a leftover; a value is never a container.
        Some(_) if if_empty => return,
        Some(name) => {
            if ctx.reg.value(key, name).is_err() {
                return;
            }
            (
                Target::RegValue {
                    path: key.to_owned(),
                    name: name.to_owned(),
                },
                Action::DeleteValue,
            )
        }
        None => {
            let target = Target::RegKey {
                path: key.to_owned(),
            };
            // A structural container is never a candidate as a key (I2).
            if containers::check(&target, ctx.guard).is_some() {
                return;
            }
            let action = if if_empty {
                Action::RemoveDirIfEmpty
            } else {
                Action::DeleteKey
            };
            (target, action)
        }
    };
    let mut b = ctx.candidate(ID, target, action, Category::Registration);
    if !b.knowledge_rule(&pack.id, pack.version, pack.max_weight) {
        return;
    }
    b.common_blockers();
    emit(out, b);
}

// ---------------------------------------------------------------------------------------------------------
// The pass over every scanner's candidates
// ---------------------------------------------------------------------------------------------------------

/// What a protective rule does at a location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// `user_data`.
    UserData,
    /// `protect`.
    Protect,
}

/// One concrete protective location.
#[derive(Debug, Clone)]
struct Guarded<'p> {
    pack: &'p Pack,
    mark: Mark,
    place: Place,
    /// Whether the location exists now (unknown counts as existing).
    exists: bool,
}

/// The protective locations of the packs that apply to the app, concrete.
fn guarded<'p>(ctx: &ScanCtx<'_>, packs: &[&'p Pack]) -> Vec<Guarded<'p>> {
    let mut out = Vec::new();
    for pack in packs {
        let rules = pack
            .user_data
            .iter()
            .map(|t| (Mark::UserData, t))
            .chain(pack.protect.iter().map(|t| (Mark::Protect, t)));
        for (mark, template) in rules {
            for place in resolve(ctx, template) {
                let exists = if place.is_path {
                    !ctx.fs.exists(&place.location).is_absent()
                } else {
                    !ctx.reg.key_exists(&place.location).is_absent()
                };
                out.push(Guarded {
                    pack,
                    mark,
                    place,
                    exists,
                });
            }
        }
    }
    out
}

/// The last step of X-KB, run by the pipeline once over the candidates of every scanner, after the
/// catalog (see the module docs):
///
/// 1. compatible X-KB duplicates are suppressed (a merged `Signature` origin would lower the
///    other scanner's row). Conflicting path observations are kept for a report-only merge;
/// 2. the `user_data` and `protect` rules of the packs that apply mark or block candidates of any
///    scanner.
///
/// Nothing happens without packs or when none applies.
pub fn settle(ctx: &ScanCtx<'_>, candidates: &mut Vec<Candidate>) {
    let Some(packs) = ctx.ext.packs() else {
        return;
    };
    let applying = applying(packs, ctx.fp);
    if applying.is_empty() {
        return;
    }
    let others: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| c.scanner != ID && c.scanner != purge_policy::band::TRACE_SCANNER)
        .collect();
    let conflicts: Vec<Target> = candidates
        .iter()
        .filter(|c| c.scanner == ID)
        .filter(|c| {
            others.iter().any(|other| {
                ctx.same_target(&other.target, &c.target) && c.path_observation_conflicts(other)
            })
        })
        .map(|c| c.target.clone())
        .collect();
    let other_targets: Vec<Target> = others.into_iter().map(|c| c.target.clone()).collect();
    let conflicts_at = |candidate: &Candidate| {
        conflicts
            .iter()
            .any(|target| ctx.same_target(target, &candidate.target))
    };
    candidates.retain(|c| {
        c.scanner != ID
            || conflicts_at(c)
            || !other_targets.iter().any(|t| ctx.same_target(t, &c.target))
    });
    let guarded = guarded(ctx, &applying);
    for candidate in candidates.iter_mut() {
        for g in &guarded {
            apply(ctx, g, candidate);
        }
        if conflicts_at(candidate) {
            candidate.mark_path_conflict();
        }
    }
}

/// How `target` relates to the protective location `place`: `Same`, `Inside` (the target is below
/// it), `Ancestor` (the target contains it) or `Unrelated`. A value is related through its key, and
/// never contains anything.
fn relation(ctx: &ScanCtx<'_>, target: &Target, place: &Place) -> Relation {
    match target {
        Target::Path { path } if place.is_path => prefix::relation(path, &place.location),
        Target::RegKey { path } if !place.is_path => ctx.key_relation(path, &place.location),
        Target::RegValue { path, .. }
        | Target::RegValueChanged { path, .. }
        | Target::RegMultiSzSegment { path, .. }
            if !place.is_path =>
        {
            match ctx.key_relation(path, &place.location) {
                Relation::Same | Relation::Inside => Relation::Inside,
                _ => Relation::Unrelated,
            }
        }
        _ => Relation::Unrelated,
    }
}

fn apply(ctx: &ScanCtx<'_>, g: &Guarded<'_>, candidate: &mut Candidate) {
    let at_or_inside = match relation(ctx, &candidate.target, &g.place) {
        Relation::Same | Relation::Inside => true,
        // Removing an ancestor removes the location with it; an ancestor that is only removed when
        // empty cannot be, while the location is in it.
        Relation::Ancestor
            if g.exists
                && !matches!(
                    candidate.action,
                    Action::RemoveDirIfEmpty | Action::ReportOnly
                ) =>
        {
            false
        }
        _ => return,
    };
    if at_or_inside && g.mark == Mark::Protect {
        push_blocker(
            candidate,
            Blocker::DenyListed {
                rule: format!("{PROTECT_RULE_PREFIX}{}", g.pack.id),
            },
        );
    } else {
        mark_user_data(candidate);
    }
}

fn push_blocker(candidate: &mut Candidate, blocker: Blocker) {
    if !candidate.blockers.contains(&blocker) {
        candidate.blockers.push(blocker);
    }
}

/// The `UserData` soft blocker and category; the harm becomes at least the user-data harm of the
/// action. Never Safe or ticked after this, but a Weak path row with `ProductSubfolderOfVendor`
/// evidence is shown Likely by the policy's product-data-folder rule (see the module docs).
fn mark_user_data(candidate: &mut Candidate) {
    push_blocker(candidate, Blocker::UserData);
    candidate.category = Category::UserData;
    candidate.harm = candidate
        .harm
        .max(default_harm(Category::UserData, candidate.action));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::testkit::World;
    use purge_model::{HarvestedToken, ProgramId, View};
    use purge_source::fixture::Fixture;

    fn pack(json: &'static str) -> &'static PackSet {
        let files: &'static [purge_kb::ShippedPack] =
            Box::leak(Box::new([purge_kb::ShippedPack {
                file: "t.json",
                json,
            }]));
        Box::leak(Box::new(
            PackSet::compiled(files).unwrap_or_else(|e| panic!("{e}")),
        ))
    }

    const FIREFOX_LIKE: &str = r#"{"id":"t-pack","version":3,"title":"T","match":[
        {"program":"Alpha","arp_name":"Alpha (*)","publisher":["Alpha Ltd"]},
        {"program":"Alpha Tools","arp_name":"Alpha Tools","installer":["Inno"]}],
        "vendor_aliases":["Alpha Software"],
        "leftovers":[{"at":"%PROGRAMDATA%\\Alpha\\updates\\{install_hash}"}],"max_weight":3}"#;

    fn fp(name: &str, vendors: &[&str]) -> Fingerprint {
        let mut world = World::new(Fixture::new());
        world.fp.app.display_name = name.into();
        world.fp.identity.vendors = vendors.iter().map(|v| (*v).to_owned()).collect();
        world.fp.inno.clear();
        world.fp.msi.clear();
        world.fp.burn = None;
        world.fp.app.program_id = ProgramId::machine(View::K64, "Alpha").unwrap();
        world.fp
    }

    #[test]
    fn a_pack_applies_on_its_name_publisher_and_installer_only() {
        let set = pack(FIREFOX_LIKE);
        let p = &set.packs()[0];
        assert!(applies(p, &fp("Alpha (x64 en-US)", &["Alpha Ltd"])));
        assert!(applies(p, &fp("alpha (x64)", &[" alpha ltd "])));
        // The name alone is not enough when the rule names a publisher.
        assert!(!applies(p, &fp("Alpha (x64 en-US)", &["Somebody Else"])));
        assert!(!applies(p, &fp("Alpha", &["Alpha Ltd"])));
        assert!(!applies(p, &fp("Alpha Beta (x64)", &["Alpha Ltd"])));
        assert!(!applies(p, &fp("", &["Alpha Ltd"])));
        // The second rule needs an Inno fingerprint.
        let mut tools = fp("Alpha Tools", &[]);
        assert_eq!(installer_kind(&tools), InstallerKind::Unknown);
        assert!(!applies(p, &tools));
        tools.app.program_id = ProgramId::machine(View::K64, "{ABC}_is1").unwrap();
        assert_eq!(installer_kind(&tools), InstallerKind::Inno);
        assert!(applies(p, &tools));
    }

    #[test]
    fn aliases_feed_the_identity_only_of_an_app_the_pack_applies_to() {
        let set = pack(FIREFOX_LIKE);
        let world = World::new(Fixture::new());
        let base = AppIdentityView::from_fingerprint(&world.fp, &world.env);
        let other = with_pack_aliases(base.clone(), Some(set), &world.fp);
        assert_eq!(
            other.identity.vendor_aliases(),
            base.identity.vendor_aliases()
        );
        let alpha = fp("Alpha (x64)", &["Alpha Ltd"]);
        let view = AppIdentityView::from_fingerprint(&alpha, &world.env);
        let with = with_pack_aliases(view.clone(), Some(set), &alpha);
        assert!(
            with.identity
                .vendors()
                .iter()
                .any(|v| v == "Alpha Software"),
            "{:?}",
            with.identity.vendors()
        );
        let without = with_pack_aliases(view, None, &alpha);
        assert!(
            !without
                .identity
                .vendors()
                .iter()
                .any(|v| v == "Alpha Software")
        );
    }

    #[test]
    fn placeholders_take_only_values_of_their_shape() {
        let mut f = fp("Alpha (x64)", &["Alpha Ltd"]);
        f.tokens = [
            "308046B0AF4A39CB",
            "..\\..",
            "CON",
            "771FD6B0-FA20-440A-A002-3B3BAC16DC50",
        ]
        .iter()
        .map(|t| HarvestedToken {
            token: (*t).into(),
            source: "arp:key".into(),
        })
        .collect();
        f.tokens.push(HarvestedToken {
            token: "A".repeat(300),
            source: "arp:key".into(),
        });
        assert_eq!(
            placeholder_values(&f, Placeholder::InstallHash),
            ["308046B0AF4A39CB"]
        );
        assert_eq!(
            placeholder_values(&f, Placeholder::Guid),
            ["{771FD6B0-FA20-440A-A002-3B3BAC16DC50}"]
        );
        assert!(placeholder_values(&f, Placeholder::Ver).is_empty());
        let t = Template::parse(r"%PROGRAMDATA%\Alpha\{install_hash}\{ver}").unwrap();
        assert!(value_sets(&f, &t).is_empty());
    }

    #[test]
    fn the_shared_context_never_holds_packs() {
        let ext = crate::framework::ScanExt::none();
        assert!(ext.packs().is_none());
        assert!(!ext.set_packs(pack(FIREFOX_LIKE)));
        assert!(ext.packs().is_none());
    }
}
