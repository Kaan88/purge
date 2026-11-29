//! Scanner CLS-AUTOPLAY (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-COM): the app's AutoPlay handlers and
//! the events they are listed under.
//!
//! # What is looked at
//!
//! Nothing is walked. Below `...\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers` of
//! `HKLM\SOFTWARE`, `HKLM\SOFTWARE\WOW6432Node` and each user's `Software` the reference walk covered:
//!
//! - `Handlers\<name>`: a handler key the walk saw referring to the app, through its `InvokeProgID`
//!   value (one of the app's ProgIDs, `fp.anchors.progids`), its `CLSID` value or its
//!   `DropTarget\CLSID` value (one of the app's classes, `fp.anchors.clsids`). Per handler found: its
//!   values, its subkey names and those of `DropTarget`.
//! - `EventHandlers\<event>`: per software root with a handler offered, one listing of the events and
//!   the values of each (at most [`MAX_EVENTS`]); the value named after the handler is the handler's
//!   entry for that event.
//!
//! # When a handler is the app's
//!
//! Every reference the handler holds is the app's (a ProgID or class of anybody else's makes it that
//! program's: not offered), it holds at least one, its references name one class at most, its only
//! subkey is `DropTarget` holding nothing but its `CLSID`, and Windows does not have it (the baseline).
//! Then:
//!
//! - by **ProgID**: the ProgID key is absent from the machine's Classes and from every loaded user's
//!   (a user's not covered by the walk that holds it, or one that cannot be read, gives no candidate).
//!   `ChainedRef` to the ProgID, Tier A when a baseline of exactly this Windows shows the handler key is
//!   not Windows' own, Tier B otherwise. A ProgID that is still registered keeps the item at Tier B
//!   (Likely at most). Another installed app claiming the ProgID blocks it.
//! - by **class**: the class is judged as COM-SHELLEX judges a handler's
//!   ([`crate::com_shellex::standing`], for the views the root serves). A class that another app
//!   claims, a shared proxy of `kb/shared-iids.json`, another product's server or another referrer
//!   COM-CLASS saw gives a Blocked candidate ([`crate::com_shellex::class_blockers`]).
//! - a `DefaultIcon` that names a file of another installed app blocks it.
//!
//! The handler key is `DeleteKey`; each event's value named after it is `DeleteValue`, with the same
//! evidence, and only when the handler key itself is offered and not blocked. The lists `Handlers`,
//! `EventHandlers` and every event key are structural (`purge_guard::containers::M4_VALUE_CONTAINERS`)
//! and never candidates. The per-user choices (`EventHandlersDefaultSelection`,
//! `UserChosenExecuteHandlers`) are the user's own choice and are not read.
//!
//! The scanner is in `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A key that cannot be read (anything but "not found") offers nothing from it and gives one scan
//! warning. Without the walk nothing is offered, with a warning; without the KB nothing that names a
//! class is offered.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_model::{Action, AnchorKind, Blocker, Candidate, Category, Target, Tier};
use purge_source::types::{RegValue, SourceError};

use crate::cls_progid::classes;
use crate::com_class::{
    ClassCache, NO_WALK, WALK_INCOMPLETE, bare, is_anchor, is_braced_guid, same_id, shared_iids,
    walk_hits, walked_user_sids, warn_unread,
};
use crate::com_shellex::{
    Emit, SoftwareRoot, Standing, blocked, class_blockers, class_evidence, plain_name,
    software_roots, standing, string_of,
};
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};

/// The scanner's catalog id.
pub const ID: &str = "CLS-AUTOPLAY";

/// The most events of one root looked at; a longer list is not looked at.
pub const MAX_EVENTS: usize = 1024;

/// `Explorer\AutoplayHandlers` below `CurrentVersion`.
const AUTOPLAY: [&str; 2] = ["Explorer", "AutoplayHandlers"];

/// The subkey of a handler that names its drop target class.
const DROP_TARGET: &str = "DropTarget";

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(
        r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\Handlers",
        Some(2),
    ),
    RootSpec::reg(
        r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\EventHandlers",
        Some(1),
    ),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\Handlers",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\EventHandlers",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\EventHandlers\*",
];

/// The CLS-AUTOPLAY scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClsAutoplay;

impl Scanner for ClsAutoplay {
    fn reads_ref_walk(&self) -> bool {
        true
    }

    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn value_containers(&self) -> &[&'static str] {
        VALUE_CONTAINERS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let Some(hits) = walk_hits(ctx) else {
            ctx.ext.warn(ID, NO_WALK);
            return Vec::new();
        };
        if ctx.fp.anchors.progids.is_empty() && ctx.fp.anchors.clsids.is_empty() {
            return Vec::new();
        }
        let software = software_roots(ctx);
        // The handlers the walk saw referring to the app, each once, in the walk's order.
        let mut handlers: Vec<(usize, String)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for hit in hits {
            if !matches!(hit.anchor.kind, AnchorKind::ProgId | AnchorKind::Clsid) {
                continue;
            }
            let found = software.iter().enumerate().find_map(|(i, root)| {
                let tail = root.below(&hit.key)?;
                match tail.as_slice() {
                    [a, b, list, name, rest @ ..]
                        if prefix::eq_ci(a, AUTOPLAY[0])
                            && prefix::eq_ci(b, AUTOPLAY[1])
                            && prefix::eq_ci(list, "Handlers")
                            && (rest.is_empty()
                                || matches!(rest, [d] if prefix::eq_ci(d, DROP_TARGET))) =>
                    {
                        Some((i, (*name).to_owned()))
                    }
                    _ => None,
                }
            });
            let Some((i, name)) = found else {
                continue;
            };
            if plain_name(&name) && seen.insert(format!("{i}|{}", prefix::fold(&name))) {
                handlers.push((i, name));
            }
        }
        let mut classes = shared_iids().map(|kb| ClassCache::new(ctx, ID, hits, kb));
        let mut out: Vec<Candidate> = Vec::new();
        let mut events: Vec<Option<Vec<Event>>> = vec![None; software.len()];
        for (i, name) in handlers {
            let root = &software[i];
            let Some(judged) = judge(ctx, &mut classes, root, &name) else {
                continue;
            };
            let offered = !judged.candidate.has_hard_blocker();
            out.push(judged.candidate);
            let Some(how) = judged.how.filter(|_| offered) else {
                continue;
            };
            let list = events[i].get_or_insert_with(|| read_events(ctx, root));
            for event in list.iter() {
                let Some(value) = event.names.iter().find(|n| prefix::eq_ci(n, &name)) else {
                    continue;
                };
                let target = Target::RegValue {
                    path: event.key.clone(),
                    name: value.clone(),
                };
                if ctx.in_baseline(&target) {
                    continue;
                }
                out.push(how.candidate(ctx, target, &[]));
            }
        }
        out
    }
}

/// One event key and the names of its values.
#[derive(Debug, Clone)]
struct Event {
    key: String,
    names: Vec<String>,
}

/// The events of `root`, each with its value names; empty (with a warning) when they cannot be read.
fn read_events(ctx: &ScanCtx<'_>, root: &SoftwareRoot) -> Vec<Event> {
    let list = root.key(&[AUTOPLAY[0], AUTOPLAY[1], "EventHandlers"]);
    let names = match ctx.reg.subkeys(&list) {
        Ok(names) => names,
        Err(e) => {
            warn_unread(ctx, ID, &list, &e);
            return Vec::new();
        }
    };
    if names.len() > MAX_EVENTS {
        ctx.ext.warn(
            ID,
            format!("{list}: more than {MAX_EVENTS} events; none of them is looked at"),
        );
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in names.iter().filter(|n| plain_name(n)) {
        let key = format!(r"{list}\{name}");
        match ctx.reg.values(&key) {
            Ok(values) => out.push(Event {
                key,
                names: values.into_iter().map(|v| v.name).collect(),
            }),
            Err(e) => warn_unread(ctx, ID, &key, &e),
        }
    }
    out
}

/// How a handler's ProgID stands.
#[derive(Debug, Clone)]
struct ProgIdStanding {
    progid: String,
    tier: Tier,
    why: Option<&'static str>,
    blockers: Vec<Blocker>,
}

/// How a handler is the app's: by its class, its ProgID, or both.
#[derive(Debug, Clone)]
struct How {
    class: Option<(String, Standing)>,
    progid: Option<ProgIdStanding>,
}

impl How {
    /// The candidate on `target` (the handler key, or an event's value) with this evidence and the
    /// `extra` blockers.
    fn candidate(&self, ctx: &ScanCtx<'_>, target: Target, extra: &[Blocker]) -> Candidate {
        let key = match &target {
            Target::RegKey { path } => Some(path.clone()),
            _ => None,
        };
        let action = if key.is_some() {
            Action::DeleteKey
        } else {
            Action::DeleteValue
        };
        let mut b = ctx.candidate(ID, target, action, Category::ShellCom);
        if let Some((clsid, standing)) = &self.class {
            class_evidence(ctx, &mut b, clsid, standing);
            if let Some(blocker) = ctx.other_apps.anchor_blocker(AnchorKind::Clsid, clsid) {
                b.blocker(blocker);
            }
        }
        if let Some(p) = &self.progid {
            b.chained_ref(p.tier, &p.progid);
            // A ProgID not shown gone keeps the whole item at Tier B, whatever the class shows.
            if let Some(why) = p.why {
                b.cap_at_tier_b(why);
            }
            if !ctx.ext.ref_walk_complete() {
                b.cap_at_tier_b(WALK_INCOMPLETE);
            }
            for blocker in &p.blockers {
                b.blocker(blocker.clone());
            }
        }
        for blocker in extra {
            b.blocker(blocker.clone());
        }
        if let Some(key) = &key
            && ctx.predates_install(key)
        {
            b.blocker(Blocker::ExistedBeforeInstall);
        }
        b.common_blockers();
        b.build()
    }
}

/// A handler judged: its candidate, and how it is the app's (`None` for a Blocked candidate).
struct Judged {
    candidate: Candidate,
    how: Option<How>,
}

/// Reads and judges the handler `name` of `root`.
fn judge(
    ctx: &ScanCtx<'_>,
    classes: &mut Option<ClassCache<'_>>,
    root: &SoftwareRoot,
    name: &str,
) -> Option<Judged> {
    let key = root.key(&[AUTOPLAY[0], AUTOPLAY[1], "Handlers", name]);
    let unread = |at: &str, e: SourceError| warn_unread(ctx, ID, at, &e);
    let values: Vec<RegValue> = ctx.reg.values(&key).map_err(|e| unread(&key, e)).ok()?;
    let subkeys = ctx.reg.subkeys(&key).map_err(|e| unread(&key, e)).ok()?;
    if values.iter().any(|v| !v.data.is_complete()) {
        return None;
    }
    // `Some(None)`: the value is there but holds no string.
    let get = |values: &[RegValue], want: &str| {
        values
            .iter()
            .find(|v| prefix::eq_ci(&v.name, want))
            .map(|v| string_of(&v.data))
    };
    let mut class_refs: Vec<String> = Vec::new();
    match subkeys.as_slice() {
        [] => {}
        [d] if prefix::eq_ci(d, DROP_TARGET) => {
            let drop_key = format!(r"{key}\{d}");
            let drop_values: Vec<RegValue> = ctx
                .reg
                .values(&drop_key)
                .map_err(|e| unread(&drop_key, e))
                .ok()?;
            let below = ctx
                .reg
                .subkeys(&drop_key)
                .map_err(|e| unread(&drop_key, e))
                .ok()?;
            if !below.is_empty()
                || drop_values
                    .iter()
                    .any(|v| !prefix::eq_ci(&v.name, "CLSID") || !v.data.is_complete())
            {
                return None;
            }
            class_refs.push(get(&drop_values, "CLSID").flatten()?);
        }
        _ => return None,
    }
    if let Some(clsid) = get(&values, "CLSID") {
        class_refs.push(clsid?);
    }
    let progid = match get(&values, "InvokeProgID") {
        Some(text) => Some(text?),
        None => None,
    };
    // Every reference is the app's, and they name one class at most.
    if let Some(p) = &progid
        && !ctx.fp.anchors.progids.iter().any(|a| prefix::eq_ci(a, p))
    {
        return None;
    }
    if class_refs
        .iter()
        .any(|c| !is_braced_guid(c) || !is_anchor(&ctx.fp.anchors.clsids, c))
    {
        return None;
    }
    let clsid = class_refs.first().map(|c| format!("{{{}}}", bare(c)));
    if let Some(first) = &clsid
        && class_refs.iter().any(|c| !same_id(c, first))
    {
        return None;
    }
    if progid.is_none() && clsid.is_none() {
        return None;
    }
    let target = Target::RegKey { path: key.clone() };
    if ctx.in_baseline(&target) {
        return None;
    }
    // A `DefaultIcon` in another installed app's files makes the handler that app's too.
    let mut extra: Vec<Blocker> = Vec::new();
    if let Some(Some(icon)) = get(&values, "DefaultIcon") {
        extra.extend(
            ctx.other_apps
                .path_blockers(&icon_path(&icon))
                .into_iter()
                .filter(|b| {
                    matches!(
                        b,
                        Blocker::InsideOtherApp { .. } | Blocker::ReferencedByOtherApp { .. }
                    )
                }),
        );
    }
    let class = match &clsid {
        None => None,
        Some(clsid) => {
            // Without the KB no class is judged.
            let classes = classes.as_mut()?;
            let blockers = class_blockers(ctx, classes, clsid);
            if !blockers.is_empty() {
                let emit = Emit {
                    scanner: ID,
                    category: Category::ShellCom,
                    location: None,
                    report_only: false,
                    blockers: extra,
                };
                return Some(Judged {
                    candidate: blocked(ctx, &emit, target, clsid, blockers),
                    how: None,
                });
            }
            Some((clsid.clone(), standing(ctx, classes, clsid, root.bits)?))
        }
    };
    let progid = match &progid {
        None => None,
        Some(p) => Some(progid_standing(ctx, &key, p)?),
    };
    let how = How { class, progid };
    Some(Judged {
        candidate: how.candidate(ctx, target, &extra),
        how: Some(how),
    })
}

/// The file a `DefaultIcon` string names: without quotes and without a `,<index>` at the end.
fn icon_path(icon: &str) -> String {
    let text = icon.trim();
    let text = match text.rsplit_once(',') {
        Some((head, tail)) if tail.trim().trim_start_matches('-').parse::<u32>().is_ok() => head,
        _ => text,
    };
    text.trim().trim_matches('"').to_owned()
}

/// How the handler `key` stands by its ProgID `progid` (one of the app's): `None` when it cannot be
/// told (a Classes root that cannot be read, a hive the walk did not cover holding the ProgID).
fn progid_standing(ctx: &ScanCtx<'_>, key: &str, progid: &str) -> Option<ProgIdStanding> {
    if !plain_name(progid) {
        return None;
    }
    let walked = walked_user_sids(ctx);
    let mut roots: Vec<(String, bool)> = vec![(r"HKLM\SOFTWARE\Classes".to_owned(), true)];
    for sid in classes::user_sids(ctx) {
        let covered = walked.iter().any(|w| prefix::eq_ci(w, &sid));
        roots.push((format!(r"HKU\{sid}_Classes"), covered));
    }
    let mut present = false;
    for (root, covered) in roots {
        let at = format!(r"{root}\{progid}");
        match ctx.reg.key_info(&at) {
            Err(SourceError::NotFound) => {}
            Ok(_) if covered => present = true,
            Ok(_) => return None,
            Err(e) => {
                warn_unread(ctx, ID, &at, &e);
                return None;
            }
        }
    }
    let (tier, why) = if present {
        (Tier::B, Some("the ProgID is still registered"))
    } else if classes::proven_not_windows(ctx, key) {
        (Tier::A, None)
    } else {
        (
            Tier::B,
            Some("the handler key is not proven not Windows' own"),
        )
    };
    Some(ProgIdStanding {
        progid: progid.to_owned(),
        tier,
        why,
        blockers: ctx
            .other_apps
            .anchor_blocker(AnchorKind::ProgId, progid)
            .into_iter()
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        for container in VALUE_CONTAINERS {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
        }
    }

    #[test]
    fn icon_paths() {
        assert_eq!(icon_path(r#""C:\App\app.exe",-101"#), r"C:\App\app.exe");
        assert_eq!(icon_path(r"C:\App\app.exe,0"), r"C:\App\app.exe");
        assert_eq!(icon_path(r"C:\App\a,b.ico"), r"C:\App\a,b.ico");
    }
}
