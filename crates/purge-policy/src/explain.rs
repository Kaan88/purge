//! Explanations: fixed templates rendered from evidence, blockers and policy notes (ENGINE_PLAN.md
//! §5.8.6). Pure.
//!
//! Nothing here is free text. Every line is one of the templates below; the only variable parts are the
//! owner's display name and a few detail values the producer recorded in [`Facts`] (a root, an anchor, a
//! token), which are stripped of control characters and cut to [`MAX_FACT_CHARS`] before use.
//!
//! Detail keys the templates understand (all optional): `root`, `path`, `anchor`, `token`, `baseline`,
//! and `place` (`shared`: the evidence was lowered because the value is not in a place of the app's own,
//! which adds [`shared_place_line`]), for a knowledge rule (M4) [`KB_PACK_KEY`] and
//! [`KB_PACK_VERSION_KEY`], and for trace evidence (M5) [`TRACE_REMOVED_KEY`].
//!
//! Detail keys of the baseline trust cap (BASELINE_LOCAL_DESIGN.md §4.4), written by the scanner layer
//! beside `baseline` when an absence was inferred: [`BASELINE_TRUST_KEY`] (`merged` or `local`),
//! [`BASELINE_NEIGHBOURS_KEY`] (the names of the shipped neighbours the view merged, `, `-separated) and
//! [`WINDOWS_BUILD_KEY`] (the host's `<build>.<ubr>`). With an inferred absence the skeleton line reads
//! "not in this PC's Windows component list, nor in clean Windows <neighbours>" in place of "not on clean
//! Windows <baseline>", and the blocker `BaselineInferred` (or, without it, the policy note of P-BL-1)
//! reads "Not preselected: there is no verified clean-install list for Windows build <build.ubr>".
//!
//! A Blocked candidate is explained by its hard blockers only ("Kept: …"). Any other candidate lists its
//! evidence from the strongest kind down, then what speaks against it, then the soft blockers and the
//! policy notes. Evidence of tier `Ai` is never rendered: AI notes are shown separately by the UI.

use purge_model::{
    Band, BaselineTrust, Blocker, Candidate, Evidence, EvidenceKind, ManifestKind, Tier,
};

use crate::score::effective_weight;

/// What joins the lines of an explanation into the one string stored in a decision.
pub const SEPARATOR: &str = " · ";

/// The longest detail value a template takes over, in characters.
pub const MAX_FACT_CHARS: usize = 160;

/// Detail key by which a scanner marks reference evidence it lowered because the value lies in a place
/// that is not the app's own (`purge_scan::framework::SHARED_PLACE_KEY`).
pub const SHARED_PLACE_KEY: &str = "place";
/// Detail value of [`SHARED_PLACE_KEY`].
pub const SHARED_PLACE_VALUE: &str = "shared";

/// Detail key of [`EvidenceKind::KnowledgeRule`] evidence naming the pack the rule comes from (its `id`).
pub const KB_PACK_KEY: &str = "pack";
/// Detail key of [`EvidenceKind::KnowledgeRule`] evidence holding the pack's version (`<n>`).
pub const KB_PACK_VERSION_KEY: &str = "pack_version";

/// Detail key of [`EvidenceKind::TracedCleared`] evidence holding how many direct children the
/// uninstaller removed from the target (`TraceCleared::removed`, a decimal number). Anything that is not a
/// whole number above zero is left out of the line, never printed.
pub const TRACE_REMOVED_KEY: &str = "removed";

/// The start of the rule name of the hard blocker a knowledge pack's `protect` rule gives
/// (`Blocker::DenyListed { rule: "pack:<pack id>" }`, M4-KB-MATCH, `purge_scan::x_kb`). No rule of the
/// guard's deny list is spelled so (those are `fs.*`, `reg.*`, `kb.*`).
pub const KB_PROTECT_RULE_PREFIX: &str = "pack:";

/// Whether a knowledge pack found or marked `candidate`, for the `KbPack` row mark (docs/M4_PLAN.md
/// §3.1): it carries `KnowledgeRule` evidence, or a pack's `protect` rule blocks it.
#[must_use]
pub fn is_kb_pack_item(candidate: &Candidate) -> bool {
    candidate
        .evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::KnowledgeRule)
        || candidate.blockers.iter().any(|b| {
            matches!(b, Blocker::DenyListed { rule } if rule.starts_with(KB_PROTECT_RULE_PREFIX))
        })
}

/// Detail key naming the scanner a piece of evidence came from when `purge-plan` merged it into a
/// candidate listed under another scanner. The same string as `purge_plan::decide::SCANNER_KEY` (a test
/// there holds them equal); `purge-policy` cannot depend on `purge-plan`, so it is spelled here too. The
/// cap on unvalidated scanners reads it ([`crate::band::UNVALIDATED_SCANNERS`]).
pub const SCANNER_KEY: &str = "scanner";

/// The line shown for an item whose reference evidence was lowered for lying in a shared place.
#[must_use]
pub fn shared_place_line(owner: &str) -> String {
    format!(
        "In a place other software and you also write to; nothing shows that {} put it there",
        clean_name(owner)
    )
}

/// Detail key naming the baseline (view) an absence was answered from; `Professional-26340.9882` for an
/// exact baseline.
pub const BASELINE_KEY: &str = "baseline";
/// Detail key by which the scanner layer records the trust an absence was answered with
/// ([`BaselineTrust::as_fact`]). Any value other than `exact` declares the absence inferred
/// ([`declares_inferred`]).
pub const BASELINE_TRUST_KEY: &str = "baseline_trust";
/// Detail key holding the names of the shipped neighbour baselines of a merged view, `, `-separated.
pub const BASELINE_NEIGHBOURS_KEY: &str = "baseline_neighbours";
/// Detail key holding the host's Windows build as `<build>.<ubr>`, for the line of the trust cap.
pub const WINDOWS_BUILD_KEY: &str = "windows_build";

/// Whether `evidence` says of itself that its absence was inferred: it carries [`BASELINE_TRUST_KEY`] with
/// any value other than `exact` (compared trimmed, without regard to case). An unknown or empty value
/// counts as inferred, the safe side. Evidence without the key declares nothing.
#[must_use]
pub fn declares_inferred(evidence: &Evidence) -> bool {
    evidence
        .detail
        .get(BASELINE_TRUST_KEY)
        .is_some_and(|trust| {
            !trust
                .trim()
                .eq_ignore_ascii_case(BaselineTrust::Exact.as_fact())
        })
}

/// The line of the baseline trust cap: of the blocker `BaselineInferred` and of the policy note
/// [`Note::BaselineInferred`]. `build` is the host's `<build>.<ubr>`, when a fact names it.
#[must_use]
pub fn baseline_inferred_line(build: Option<&str>) -> String {
    match build.and_then(clean_text) {
        Some(build) => format!(
            "Not preselected: there is no verified clean-install list for Windows build {build}"
        ),
        None => BASELINE_INFERRED_LINE.to_owned(),
    }
}

/// [`baseline_inferred_line`] without a build.
const BASELINE_INFERRED_LINE: &str =
    "Not preselected: there is no verified clean-install list for this Windows build";

/// A remark of the policy itself on how it reached a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Note {
    /// Forced mode: nothing is preselected and Safe is shown as Likely (§5.8.3).
    ForcedMode,
    /// Verify-gone failed: nothing is preselected and Safe is shown as Likely (§5.8.3).
    NotVerifiedGone,
    /// External mode and the proof does not come from an admin-only source (§5.8.3).
    ExternalNeedsAdminSource,
    /// Rule T lowered evidence from a user-writable source for a machine-wide target (§5.3).
    UserWritableSource,
    /// There is Tier A evidence, but none about this type of target (§5.8.2).
    ScopeMismatch,
    /// The declared-segment exception applied: the edit counts as harm Low (see `harm`).
    DeclaredSegment,
    /// The category (user data, system) is never preselected.
    CategoryNeverPreselected,
    /// The harm is above Low.
    HarmAboveLow,
    /// A knowledge-pack signature that is not shipped and anchored is at most Likely (§5.8.2).
    SignatureCap,
    /// An item proposed by an agent starts unticked (§5.8.2).
    AgentProposed,
    /// The item is report-only, or its action does not fit its target.
    NotActionable,
    /// A negative AI note moved the item down one band (§5.8.1).
    AiLowered,
    /// The removal cannot be undone and no `ReversibilityNone` blocker says so already.
    CannotBeUndone,
    /// A typed object's undo is only partial and no `ReversibilityPartial` blocker says so already.
    PartialUndo,
    /// P-BL-1: evidence that rests on inferred absence did not support Safe, and no `BaselineInferred`
    /// blocker says so already (BASELINE_LOCAL_DESIGN.md §4.4 layer 3).
    BaselineInferred,
    /// I5 (M4): the item comes from a scanner in [`crate::band::UNVALIDATED_SCANNERS`], or evidence of
    /// such a scanner was needed to reach Safe, so it is at most Likely and never preselected.
    ScannerNotValidated,
    /// T5 (M5): seeing the uninstaller change this place does not make it Safe.
    TraceNotValidated,
    /// I6 (M4): only a knowledge pack's suggestion would have carried the item to Safe; a pack never
    /// ticks anything.
    KnowledgeRuleOnly,
}

/// The line of a policy note.
#[must_use]
pub fn note_line(note: Note) -> &'static str {
    match note {
        Note::ForcedMode => "Not ticked: the uninstaller did not run, so nothing is preselected",
        Note::NotVerifiedGone => "Not ticked: the app still looks installed",
        Note::ExternalNeedsAdminSource => {
            "Not ticked: removed outside Purge and the proof is not from an admin-only record"
        }
        Note::UserWritableSource => {
            "A record the user can change does not prove a machine-wide item"
        }
        Note::ScopeMismatch => "The proof is about a different kind of item than this one",
        Note::DeclaredSegment => {
            "Only this one entry is taken out of the list; the installer added it"
        }
        Note::CategoryNeverPreselected => "Items of this category are never ticked for you",
        Note::HarmAboveLow => {
            "Not ticked: removing it by mistake would cost more than a cache or log"
        }
        Note::SignatureCap => "Matched by a rule that is not verified for this app",
        Note::AgentProposed => "Proposed by an assistant, so it starts unticked",
        Note::NotActionable => "Shown for information only",
        Note::AiLowered => "Moved down after an assistant's note",
        // The same line as `Blocker::ReversibilityNone`.
        Note::CannotBeUndone => "Removing it cannot be undone",
        // The same line as `Blocker::ReversibilityPartial`.
        Note::PartialUndo => "Undo cannot bring back all of it",
        // The same line as `Blocker::BaselineInferred`; [`render`] names the build when a fact has it.
        Note::BaselineInferred => BASELINE_INFERRED_LINE,
        // The text of docs/M4_PLAN.md F4.
        Note::ScannerNotValidated => "Not ticked: this kind of leftover is new in this version",
        Note::TraceNotValidated => {
            "Not ticked: watching the uninstaller does not prove this item is safe to remove"
        }
        Note::KnowledgeRuleOnly => {
            "Not ticked: a knowledge pack only suggests it; packs never tick anything"
        }
    }
}

/// A detail value made safe for a template: control characters dropped, cut to [`MAX_FACT_CHARS`].
fn fact(evidence: &Evidence, key: &str) -> Option<String> {
    clean_text(evidence.detail.get(key)?)
}

/// `raw` made safe for a template (control characters dropped, cut to [`MAX_FACT_CHARS`], trimmed);
/// `None` when nothing is left.
fn clean_text(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FACT_CHARS)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// The owner's name as the templates print it (same cleaning as detail values).
fn clean_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FACT_CHARS)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        "the app".to_owned()
    } else {
        clean.to_owned()
    }
}

/// The lines one piece of evidence contributes, for an owner called `owner`. An absence the evidence
/// declares inferred ([`declares_inferred`]) is worded as such.
#[must_use]
pub fn evidence_lines(evidence: &Evidence, owner: &str) -> Vec<String> {
    evidence_lines_at(evidence, owner, declares_inferred(evidence))
}

/// What a skeleton says about the baseline: with an inferred absence the lists it was looked up in, with
/// a proven one the exact baseline's name (and nothing when no fact names it, as before).
fn baseline_line(evidence: &Evidence, inferred: bool) -> Option<String> {
    if inferred {
        return Some(match fact(evidence, BASELINE_NEIGHBOURS_KEY) {
            Some(neighbours) => format!(
                "not in this PC's Windows component list, nor in clean Windows {neighbours}"
            ),
            None => "not in this PC's Windows component list".to_owned(),
        });
    }
    fact(evidence, BASELINE_KEY).map(|baseline| format!("not on clean Windows {baseline}"))
}

/// [`evidence_lines`], with `inferred` saying whether the absence the evidence rests on was inferred
/// (the evidence declares it, or the candidate is under the trust cap).
fn evidence_lines_at(evidence: &Evidence, owner: &str, inferred: bool) -> Vec<String> {
    use EvidenceKind::*;
    let owner = clean_name(owner);
    let e = evidence;
    let line = match e.kind {
        InsideInstallRoot => match fact(e, "root") {
            Some(root) => format!("Inside {owner}'s install folder {root}"),
            None => format!("Inside {owner}'s install folder"),
        },
        InstallerManifest(ManifestKind::Inno) => format!("Named in {owner}'s uninstall log"),
        InstallerManifest(ManifestKind::Msi | ManifestKind::Burn) => {
            format!("Named in {owner}'s installer record")
        }
        OwnedSystemObject => format!("Runs a program that belongs to {owner}"),
        InPreUninstallRefSnapshot => match fact(e, "anchor").or_else(|| fact(e, "path")) {
            Some(anchor) => format!("Pointed to {anchor} before uninstall"),
            None => format!("Pointed to {owner} before uninstall"),
        },
        ProvenOwnedSkeleton => {
            let mut lines = vec![
                format!("Everything in it belonged to {owner}"),
                "now empty".to_owned(),
            ];
            lines.extend(baseline_line(e, inferred));
            return lines;
        }
        DanglingRef => match fact(e, "path") {
            Some(path) => format!("Points to {path}, which no longer exists"),
            None => "Points to a location that no longer exists".to_owned(),
        },
        PointsIntoInstallRoot => match fact(e, "path") {
            Some(path) => format!("Points to {path} in {owner}'s install folder"),
            None => format!("Points into {owner}'s install folder"),
        },
        HarvestedToken => match fact(e, "token") {
            Some(token) => format!("Carries {owner}'s identifier {token}"),
            None => format!("Carries an identifier unique to {owner}"),
        },
        AppNamedKeyWithRootRef => {
            format!("Named after {owner} and refers to its install folder")
        }
        ComKeyOwnership => format!("Component registration served from {owner}'s install folder"),
        UninstallerArtifact => format!("{owner}'s own uninstall entry or uninstaller"),
        AppxExternalLocation => format!("Package registered from {owner}'s install folder"),
        ChainedRef => match fact(e, "anchor") {
            Some(anchor) => format!("Refers to {anchor}, which belongs to {owner}"),
            None => format!("Refers to an item that belongs to {owner}"),
        },
        // The why-line of docs/M4_PLAN.md F6; M4-KB-MATCH fills the facts.
        KnowledgeRule => match (fact(e, KB_PACK_KEY), fact(e, KB_PACK_VERSION_KEY)) {
            (Some(pack), Some(version)) => {
                format!("Known leftover of {owner} (knowledge pack {pack} v{version})")
            }
            (Some(pack), None) => format!("Known leftover of {owner} (knowledge pack {pack})"),
            _ => format!("Known leftover of {owner} (knowledge pack)"),
        },
        // The lines of docs/M5_PLAN.md §2.5. The count is a number or nothing: no free text.
        Traced => "Created by the uninstaller while it ran".to_owned(),
        TracedCleared => match fact(e, TRACE_REMOVED_KEY).and_then(|n| n.parse::<u32>().ok()) {
            Some(1) => "The uninstaller removed 1 item from here and left this behind".to_owned(),
            Some(n) if n > 1 => {
                format!("The uninstaller removed {n} items from here and left this behind")
            }
            _ => "The uninstaller removed items from here and left this behind".to_owned(),
        },
        ReferencedByApp => format!("{owner} was set up to keep data here"),
        ProductSubfolderOfVendor => format!("{owner}'s product name under its vendor's name"),
        ExactFullName => format!("Named exactly like {owner}"),
        NameTokenExact => format!("Name matches {owner}"),
        VendorContainer => "Vendor container, removed only if it is empty".to_owned(),
        TimeWindow => format!("Created or changed while {owner} was being installed or removed"),
        EmptyAfterPlan => "Empty once the ticked items inside it are removed".to_owned(),
        ExecutablesPresent => "Against: it contains programs".to_owned(),
        ManyFiles => "Against: it contains many files".to_owned(),
        GenericName => "Against: the name is a common word".to_owned(),
        NameFuzzy => "Against: the name is only similar".to_owned(),
        ModifiedAfterUninstall => "Against: changed after the uninstall finished".to_owned(),
        Ai => match fact(e, "note") {
            Some(note) => format!("Assistant note: {note}"),
            None => "Reviewed by an assistant".to_owned(),
        },
    };
    vec![line]
}

/// The line of a blocker. Hard blockers start with "Kept:".
#[must_use]
pub fn blocker_line(blocker: &Blocker) -> String {
    use Blocker::*;
    let s = |text: &str| text.to_owned();
    match blocker {
        // M4-KB-MATCH: a knowledge pack's `protect` rule.
        DenyListed { rule } if rule.starts_with(KB_PROTECT_RULE_PREFIX) => {
            let pack = clean_name(&rule[KB_PROTECT_RULE_PREFIX.len()..]);
            format!("Kept: knowledge pack {pack} protects this location")
        }
        DenyListed { rule } => format!("Kept: protected location (rule {})", clean_name(rule)),
        StructuralContainer => s("Kept: other software lives inside this container"),
        WindowsBaseline => s("Kept: part of a clean Windows installation"),
        OwnedByInstalledMsi { product, row } => format!(
            "Kept: owned by installed product {} ({})",
            clean_name(product),
            clean_name(row)
        ),
        ReferencedByOtherApp { app } => format!("Kept: still used by {}", clean_name(app)),
        InsideOtherApp { app } => format!("Kept: it is inside {}", clean_name(app)),
        ContainsOtherApp { app } => format!("Kept: it contains {}", clean_name(app)),
        SharedRefcount => s("Kept: a shared component that is still counted as in use"),
        MsiProductStillRegistered => {
            s("Kept: the product is still registered with Windows Installer")
        }
        BurnDependentsRemain => s("Kept: other installed bundles depend on it"),
        ExistedBeforeInstall => s("Kept: it existed before the app was installed"),
        TrustedInstallerOwned => s("Kept: owned by Windows (TrustedInstaller)"),
        MicrosoftSystemTarget => s("Kept: refers to a Microsoft system file that exists"),
        SharedIid => s("Kept: a shared interface other software relies on"),
        SyncRoot => s("Kept: inside a cloud-synced folder"),
        HardLinkOutsidePlan => s("Kept: the file has another hard link elsewhere"),
        RegLink => s("Kept: the key is a registry link"),
        ReparseMismatch => s("Kept: the path leads somewhere else through a link"),
        WindowsManagedOpaque => s("Kept: managed by Windows"),
        CannotBackUp => s("Kept: it cannot be backed up, so it is only reported"),
        NotGone => s("Kept: the app still appears to be installed"),
        UnmatchedChildren { n: 1 } => s("Holds 1 item not known to belong to the app"),
        UnmatchedChildren { n } => format!("Holds {n} items not known to belong to the app"),
        UserData => s("May hold your own data"),
        TooLarge => s("Very large; look before removing"),
        OlderThanInstall => s("Older than the app's install"),
        MultiTargetOwner => s("Shared by several apps that are being removed"),
        ReversibilityNone => s("Removing it cannot be undone"),
        InUse => s("Currently in use"),
        MsiPackageUnreadable => {
            s("Purge could not finish checking whether a Windows Installer product owns this item")
        }
        ChangedSinceScan => s("Changed since the scan"),
        Driver => s("Kept: it is a driver"),
        HasDependents { names } => format!(
            "Kept: other services depend on it ({})",
            names
                .iter()
                .map(|n| clean_name(n))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ObjectChangedSinceHarvest => s("Kept: it changed since the app was examined"),
        ReversibilityPartial => s("Undo cannot bring back all of it"),
        ProgramUnresolved => s("Its program could not be pinned to one file"),
        // [`render`] names the build when a fact of the candidate has it.
        BaselineInferred => baseline_inferred_line(None),
        // The text of docs/M4_PLAN.md F5, worded as a "Kept:" line.
        OtherProfile { user } => format!(
            "Kept: in {}'s profile. Purge does not change other users' files; that user can remove it \
             by running Purge",
            clean_text(user).unwrap_or_else(|| "another user".to_owned())
        ),
        ContainsPathConflict => s("Kept: a path inside it had conflicting scan observations"),
        KeepRule { descendant: true } => {
            s("Kept: it contains an item covered by an Always keep rule")
        }
        KeepRule { descendant: false } => s("Kept: an Always keep rule covers this item"),
    }
}

fn push_unique(lines: &mut Vec<String>, line: String) {
    if !lines.contains(&line) {
        lines.push(line);
    }
}

/// The explanation of `candidate` as a list of lines, given the band it is shown in and the policy's notes.
///
/// The result depends only on its arguments, and is never empty.
#[must_use]
pub fn render(candidate: &Candidate, band: Band, notes: &[Note]) -> Vec<String> {
    let mut lines = Vec::new();
    if band == Band::Blocked {
        for b in candidate.blockers.iter().filter(|b| b.is_hard()) {
            push_unique(&mut lines, blocker_line(b));
        }
        if lines.is_empty() {
            lines.push("Kept: protected".to_owned());
        }
        return lines;
    }
    let owner = candidate.owner.display_name.as_str();
    let mut shown: Vec<&Evidence> = candidate
        .evidence
        .iter()
        .filter(|e| e.tier != Tier::Ai)
        .collect();
    // Strongest first; the negatives (below zero) end up last. The sort is stable.
    shown.sort_by_key(|e| std::cmp::Reverse(effective_weight(e)));
    // The trust cap is on the candidate: by its carrier, or by the policy's own note (P-BL-1). Its
    // absence-dependent evidence is then worded as inferred, whether or not each piece says so itself.
    let under_cap = candidate
        .blockers
        .iter()
        .any(|b| matches!(b, Blocker::BaselineInferred))
        || notes.contains(&Note::BaselineInferred);
    let cap_line = || {
        let build = shown.iter().find_map(|e| fact(e, WINDOWS_BUILD_KEY));
        baseline_inferred_line(build.as_deref())
    };
    let mut shared_place = false;
    for e in &shown {
        let inferred =
            declares_inferred(e) || (under_cap && e.is_absence_dependent(&candidate.target));
        for line in evidence_lines_at(e, owner, inferred) {
            push_unique(&mut lines, line);
        }
        shared_place |= e.detail.get(SHARED_PLACE_KEY) == Some(SHARED_PLACE_VALUE);
    }
    if shared_place {
        push_unique(&mut lines, shared_place_line(owner));
    }
    for b in candidate.blockers.iter().filter(|b| !b.is_hard()) {
        let line = match b {
            Blocker::BaselineInferred => cap_line(),
            other => blocker_line(other),
        };
        push_unique(&mut lines, line);
    }
    for note in notes {
        let line = match note {
            Note::BaselineInferred => cap_line(),
            other => note_line(*other).to_owned(),
        };
        push_unique(&mut lines, line);
    }
    if lines.is_empty() {
        lines.push("Nothing ties it to the app".to_owned());
    }
    lines
}

/// [`render`], joined with [`SEPARATOR`] into the string a decision stores.
#[must_use]
pub fn render_joined(candidate: &Candidate, band: Band, notes: &[Note]) -> String {
    render(candidate, band, notes).join(SEPARATOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_model::{Facts, Scope, SourceTrust};

    fn ev(kind: EvidenceKind) -> Evidence {
        let scope = kind.scope().iter().next().unwrap();
        Evidence::new(kind, scope, SourceTrust::AdminOnly, "s").unwrap()
    }

    #[test]
    fn every_kind_has_a_line_naming_no_placeholder() {
        for kind in EvidenceKind::ALL {
            let lines = evidence_lines(&ev(kind), "Git");
            assert!(!lines.is_empty(), "{kind:?}");
            for line in lines {
                assert!(!line.is_empty() && !line.contains('{'), "{kind:?}: {line}");
            }
        }
    }

    #[test]
    fn detail_values_fill_the_templates() {
        let snap = ev(EvidenceKind::InPreUninstallRefSnapshot).with_detail(
            Facts::new().with("anchor", r"C:\Program Files\Microsoft VS Code\Code.exe"),
        );
        assert_eq!(
            evidence_lines(&snap, "VS Code"),
            [r"Pointed to C:\Program Files\Microsoft VS Code\Code.exe before uninstall"]
        );
        let skeleton = ev(EvidenceKind::ProvenOwnedSkeleton)
            .with_detail(Facts::new().with("baseline", "11 Pro 26300"));
        assert_eq!(
            evidence_lines(&skeleton, "Git").join(SEPARATOR),
            "Everything in it belonged to Git · now empty · not on clean Windows 11 Pro 26300"
        );
        assert_eq!(
            evidence_lines(
                &ev(EvidenceKind::InstallerManifest(ManifestKind::Inno)),
                "Git"
            ),
            ["Named in Git's uninstall log"]
        );
    }

    #[test]
    fn detail_values_are_cleaned_and_cut() {
        let long = format!("C:\\x\r\n\u{7}{}", "a".repeat(500));
        let e = ev(EvidenceKind::DanglingRef).with_detail(Facts::new().with("path", long));
        let line = &evidence_lines(&e, "App")[0];
        assert!(!line.chars().any(char::is_control));
        assert!(line.chars().count() < MAX_FACT_CHARS + 60);
        let blank = ev(EvidenceKind::DanglingRef).with_detail(Facts::new().with("path", " \n "));
        assert_eq!(
            evidence_lines(&blank, "App"),
            ["Points to a location that no longer exists"]
        );
        assert_eq!(
            evidence_lines(&ev(EvidenceKind::NameTokenExact), "\n"),
            ["Name matches the app"]
        );
    }

    #[test]
    fn hard_blockers_say_kept_and_soft_ones_do_not() {
        let all = [
            Blocker::DenyListed {
                rule: "windir".into(),
            },
            Blocker::StructuralContainer,
            Blocker::WindowsBaseline,
            Blocker::OwnedByInstalledMsi {
                product: "{P}".into(),
                row: "Registry:r1".into(),
            },
            Blocker::ReferencedByOtherApp {
                app: "Mozilla Thunderbird".into(),
            },
            Blocker::InsideOtherApp { app: "A".into() },
            Blocker::ContainsOtherApp { app: "A".into() },
            Blocker::SharedRefcount,
            Blocker::MsiProductStillRegistered,
            Blocker::BurnDependentsRemain,
            Blocker::ExistedBeforeInstall,
            Blocker::TrustedInstallerOwned,
            Blocker::MicrosoftSystemTarget,
            Blocker::SharedIid,
            Blocker::SyncRoot,
            Blocker::HardLinkOutsidePlan,
            Blocker::RegLink,
            Blocker::ReparseMismatch,
            Blocker::WindowsManagedOpaque,
            Blocker::CannotBackUp,
            Blocker::NotGone,
            Blocker::UnmatchedChildren { n: 1 },
            Blocker::UnmatchedChildren { n: 3 },
            Blocker::UserData,
            Blocker::TooLarge,
            Blocker::OlderThanInstall,
            Blocker::MultiTargetOwner,
            Blocker::ReversibilityNone,
            Blocker::InUse,
            Blocker::MsiPackageUnreadable,
            Blocker::ChangedSinceScan,
            Blocker::BaselineInferred,
            Blocker::OtherProfile { user: "bob".into() },
            Blocker::ContainsPathConflict,
            Blocker::KeepRule { descendant: true },
            Blocker::KeepRule { descendant: false },
        ];
        for b in &all {
            assert_eq!(blocker_line(b).starts_with("Kept: "), b.is_hard(), "{b:?}");
        }
        assert_eq!(
            blocker_line(&all[4]),
            "Kept: still used by Mozilla Thunderbird"
        );
        assert_eq!(
            blocker_line(&all[22]),
            "Holds 3 items not known to belong to the app"
        );
    }

    /// BL-POLICY, design §4.4: the two templates of the trust cap, and the facts that fill them.
    #[test]
    fn baseline_inferred_templates() {
        // The blocker and the note share one line; neither says "Kept".
        let generic =
            "Not preselected: there is no verified clean-install list for this Windows build";
        assert_eq!(blocker_line(&Blocker::BaselineInferred), generic);
        assert_eq!(note_line(Note::BaselineInferred), generic);
        assert_eq!(baseline_inferred_line(None), generic);
        assert_eq!(baseline_inferred_line(Some(" \r\n")), generic);
        assert_eq!(
            baseline_inferred_line(Some("26300.9974\u{7}")),
            "Not preselected: there is no verified clean-install list for Windows build 26300.9974"
        );
        assert!(!Blocker::BaselineInferred.is_hard());

        // The evidence line: exact names the baseline, inferred names the lists.
        let skeleton = |facts: Facts| ev(EvidenceKind::ProvenOwnedSkeleton).with_detail(facts);
        let last = |e: &Evidence| evidence_lines(e, "Git").pop().unwrap();
        let exact = skeleton(
            Facts::new()
                .with(BASELINE_KEY, "Professional-26340.9882")
                .with(BASELINE_TRUST_KEY, "exact"),
        );
        assert!(!declares_inferred(&exact));
        assert_eq!(last(&exact), "not on clean Windows Professional-26340.9882");
        let merged = skeleton(
            Facts::new()
                .with(BASELINE_KEY, "local-Professional-26300.9974-ab12+2")
                .with(BASELINE_TRUST_KEY, "merged")
                .with(
                    BASELINE_NEIGHBOURS_KEY,
                    "Professional-26340.9882, EnterpriseSEval-26100.1742",
                ),
        );
        assert!(declares_inferred(&merged));
        assert_eq!(
            evidence_lines(&merged, "Git").join(SEPARATOR),
            "Everything in it belonged to Git · now empty · not in this PC's Windows component \
             list, nor in clean Windows Professional-26340.9882, EnterpriseSEval-26100.1742"
        );
        let local = skeleton(Facts::new().with(BASELINE_TRUST_KEY, "local"));
        assert!(declares_inferred(&local));
        assert_eq!(last(&local), "not in this PC's Windows component list");
        // An inferred absence is never worded as the exact one, whatever `baseline` holds.
        for line in evidence_lines(&merged, "Git")
            .iter()
            .chain(&evidence_lines(&local, "Git"))
        {
            assert!(!line.contains("not on clean Windows"), "{line}");
        }
        // Any trust value but `exact` declares the absence inferred; no key declares nothing.
        for (value, inferred) in [
            ("exact", false),
            (" Exact ", false),
            ("merged", true),
            ("local", true),
            ("none", true),
            ("", true),
            ("proven", true),
        ] {
            let e = skeleton(Facts::new().with(BASELINE_TRUST_KEY, value));
            assert_eq!(declares_inferred(&e), inferred, "{value:?}");
        }
        assert!(!declares_inferred(&skeleton(Facts::new())));
        assert_eq!(BaselineTrust::Merged.as_fact(), "merged");
    }

    /// M4-POLICY: the lines of the knowledge rule, the other-profile blocker and the two M4 notes.
    #[test]
    fn m4_templates() {
        let kr = |facts: Facts| ev(EvidenceKind::KnowledgeRule).with_detail(facts);
        assert_eq!(
            evidence_lines(
                &kr(Facts::new()
                    .with(KB_PACK_KEY, "notepadpp")
                    .with(KB_PACK_VERSION_KEY, "3")),
                "Notepad++"
            ),
            ["Known leftover of Notepad++ (knowledge pack notepadpp v3)"]
        );
        assert_eq!(
            evidence_lines(&kr(Facts::new().with(KB_PACK_KEY, "git\r\n")), "Git"),
            ["Known leftover of Git (knowledge pack git)"]
        );
        assert_eq!(
            evidence_lines(&kr(Facts::new()), "Git"),
            ["Known leftover of Git (knowledge pack)"]
        );
        let line = |user: &str| {
            blocker_line(&Blocker::OtherProfile {
                user: user.to_owned(),
            })
        };
        assert_eq!(
            line("bob"),
            "Kept: in bob's profile. Purge does not change other users' files; that user can \
             remove it by running Purge"
        );
        assert!(line(" \u{7} ").starts_with("Kept: in another user's profile."));
        assert!(!line(&"x\n".repeat(400)).contains('\n'));
        assert_eq!(
            note_line(Note::ScannerNotValidated),
            "Not ticked: this kind of leftover is new in this version"
        );
        assert!(note_line(Note::KnowledgeRuleOnly).starts_with("Not ticked: "));
    }

    /// A key candidate with `evidence` and `blockers`.
    fn candidate(evidence: Vec<Evidence>, blockers: Vec<Blocker>) -> Candidate {
        use purge_model::{
            Action, AppRef, CandidateId, Category, Harm, Origin, ProgramId, Reversibility, Target,
            View,
        };
        Candidate {
            id: CandidateId("c".into()),
            target: Target::RegKey {
                path: r"HKLM\SOFTWARE\App".into(),
            },
            action: Action::DeleteKey,
            owner: AppRef {
                program_id: ProgramId::machine(View::K64, "App").unwrap(),
                display_name: "App".into(),
            },
            origin: Origin::Scanner,
            scanner: "TEST".into(),
            category: Category::Registration,
            evidence,
            blockers,
            harm: Harm::Low,
            reversibility: Reversibility::Full,
            children: Vec::new(),
            size_bytes: None,
            child_count: None,
            path_kind: None,
            decision: None,
            item_fp: None,
            object_fp: None,
            display_name: None,
            owner_program: None,
        }
    }

    /// M4-KB-MATCH: the line of a pack's `protect` rule, and which candidates carry the `KbPack` mark.
    #[test]
    fn kb_pack_lines_and_marks() {
        let protect = |pack: &str| Blocker::DenyListed {
            rule: format!("{KB_PROTECT_RULE_PREFIX}{pack}"),
        };
        assert_eq!(
            blocker_line(&protect("mozilla-firefox")),
            "Kept: knowledge pack mozilla-firefox protects this location"
        );
        assert!(blocker_line(&protect("x\r\n")).starts_with("Kept: knowledge pack x"));
        assert!(!blocker_line(&protect(&"y\n".repeat(400))).contains('\n'));
        // A rule of the guard keeps its own line.
        assert_eq!(
            blocker_line(&Blocker::DenyListed {
                rule: "kb.mozilla-vendor-key".into()
            }),
            "Kept: protected location (rule kb.mozilla-vendor-key)"
        );
        let mut c = candidate(vec![ev(EvidenceKind::InsideInstallRoot)], vec![]);
        assert!(!is_kb_pack_item(&c));
        c.blockers.push(Blocker::DenyListed {
            rule: "fs.windir".into(),
        });
        assert!(!is_kb_pack_item(&c));
        c.blockers.push(protect("git"));
        assert!(is_kb_pack_item(&c));
        let kr = candidate(vec![ev(EvidenceKind::KnowledgeRule)], vec![]);
        assert!(is_kb_pack_item(&kr));
    }

    #[test]
    fn scope_of_the_helper_evidence_is_valid() {
        // Guards the test helper itself: the first allowed scope of each kind.
        assert_eq!(ev(EvidenceKind::InsideInstallRoot).scope, Scope::Path);
    }
    /// M5-CONTRACT: the window recognises trace evidence by its line (`purge_model::is_trace_line`):
    /// every line of the two trace kinds passes, no line of another kind does.
    #[test]
    fn only_trace_lines_read_as_trace_lines() {
        for kind in EvidenceKind::ALL {
            let trace = matches!(kind, EvidenceKind::Traced | EvidenceKind::TracedCleared);
            let mut lines = evidence_lines(&ev(kind), "Git");
            if kind == EvidenceKind::TracedCleared {
                for n in ["1", "14", "x"] {
                    let e = ev(kind).with_detail(Facts::new().with(TRACE_REMOVED_KEY, n));
                    lines.extend(evidence_lines(&e, "Git"));
                }
            }
            for line in lines {
                assert_eq!(purge_model::is_trace_line(&line), trace, "{kind:?}: {line}");
            }
        }
    }

    /// M5-CONTRACT: the two trace lines of docs/M5_PLAN.md §2.5; the count is printed only as a number.
    #[test]
    fn trace_templates() {
        assert_eq!(
            evidence_lines(&ev(EvidenceKind::Traced), "Tool"),
            ["Created by the uninstaller while it ran"]
        );
        let cleared = |facts: Facts| {
            evidence_lines(&ev(EvidenceKind::TracedCleared).with_detail(facts), "Tool")
        };
        assert_eq!(
            cleared(Facts::new().with(TRACE_REMOVED_KEY, "14")),
            ["The uninstaller removed 14 items from here and left this behind"]
        );
        assert_eq!(
            cleared(Facts::new().with(TRACE_REMOVED_KEY, "1")),
            ["The uninstaller removed 1 item from here and left this behind"]
        );
        for odd in [
            "0",
            "-3",
            "14 files",
            "",
            "\r\n",
            "99999999999",
            "1e3",
            r"C:\x",
        ] {
            assert_eq!(
                cleared(Facts::new().with(TRACE_REMOVED_KEY, odd)),
                ["The uninstaller removed items from here and left this behind"],
                "{odd:?}"
            );
        }
        assert_eq!(
            cleared(Facts::new()),
            ["The uninstaller removed items from here and left this behind"]
        );
        // Surrounding blanks are trimmed like every detail value.
        assert_eq!(
            cleared(Facts::new().with(TRACE_REMOVED_KEY, " 3 ")),
            ["The uninstaller removed 3 items from here and left this behind"]
        );
    }
}
