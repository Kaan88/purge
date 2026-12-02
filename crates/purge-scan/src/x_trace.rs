//! X-TRACE (M5_PLAN §2.5): offer surviving places a post-uninstall watch observed. Trace evidence is
//! a suggestion, and the scanner itself is capped at Likely until rig coverage.

use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::profiles::other_profile_sid;
use purge_guard::{containers, prefix};
use purge_model::{Candidate, EvidenceKind, ScanMode, Target};

use crate::framework::{
    AppIdentityView, RootSpec, ScanCtx, Scanner, TraceObservation, evaluate_trace_location,
};

/// The scanner's catalog id.
pub const ID: &str = "X-TRACE";

/// The post-uninstall trace scanner.
pub struct XTrace;

impl Scanner for XTrace {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        &[]
    }

    fn is_directed(&self) -> bool {
        true
    }

    fn scan(&self, ctx: &ScanCtx<'_>, app: &AppIdentityView) -> Vec<Candidate> {
        if ctx.mode != ScanMode::Post {
            return Vec::new();
        }
        let Some(trace) = ctx.fp.valid_trace() else {
            return Vec::new();
        };
        if trace.created.is_empty() && trace.cleared.is_empty() {
            return Vec::new();
        }
        let deny = DenyList::compile(ctx.guard);
        let exemptions = Exemptions::default();
        TraceObservation::entries(trace)
            .filter_map(|observation| {
                let target = observation.target(ctx)?;
                if deny.check(&target, &exemptions).is_some()
                    || containers::check(&target, ctx.guard).is_some()
                    || other_profile_sid(&target, ctx.guard, Some(&ctx.fp.user_sid)).is_some()
                    || (observation.is_cleared() && ctx.in_baseline(&target))
                    || !path_ancestors_are_plain(ctx, &target)
                {
                    return None;
                }
                let b = evaluate_trace_location(ctx, app, target, &observation);
                b.evidence()
                    .iter()
                    .any(|e| matches!(e.kind, EvidenceKind::Traced | EvidenceKind::TracedCleared))
                    .then(|| b.build())
            })
            .collect()
    }
}

/// File metadata opens the last component itself but can follow an ancestor junction. Check
/// parents shallowest first, before reading the target. The registry source does this on open.
fn path_ancestors_are_plain(ctx: &ScanCtx<'_>, target: &Target) -> bool {
    let Target::Path { path } = target else {
        return true;
    };
    let parents: Vec<_> = prefix::ancestors(path).filter(|at| at.len() > 2).collect();
    parents.into_iter().rev().all(|at| {
        ctx.fs
            .metadata(at)
            .is_ok_and(|meta| meta.is_dir() && !meta.is_reparse_point())
    })
}

#[cfg(test)]
mod tests {
    use purge_guard::canon::ProfileEnv;
    use purge_model::{
        Action, Band, Category, InnoRecord, InnoRecordKind, SourceTrust, TRACE_TIER_CAP, Tier,
        TraceRoute, TraceState, TraceTarget, View,
    };
    use purge_plan::decide::{DecideCtx, decide};
    use purge_policy::band::{is_new_scanner_item, is_suggestion};
    use purge_policy::explain::{SCANNER_KEY, TRACE_REMOVED_KEY};
    use purge_source::fixture::Fixture;
    use purge_source::types::KnownFolder;

    use super::*;
    use crate::catalog;
    use crate::framework::testkit::{World, local_view, watched};
    use crate::fs_appdata::{self, FsAppData};

    const FILE: &str = r"C:\Users\tester\AppData\Local\Temp\~nsu.tmp\Au_.exe";
    const KEY: &str = r"HKLM\SOFTWARE\Maker\OddKey";
    const FOLDER: &str = r"C:\PurgeFixture\OddFolder";

    fn path(path: &str) -> TraceTarget {
        TraceTarget::Path { path: path.into() }
    }

    fn key(path: &str) -> TraceTarget {
        TraceTarget::RegKey { path: path.into() }
    }

    fn scan(world: &World, mode: ScanMode) -> Vec<Candidate> {
        let ctx = ScanCtx {
            mode,
            ..world.ctx()
        };
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        ctx.run(&*catalog::scanner(ID).unwrap(), &app)
    }

    fn plan(world: &World, candidates: Vec<Candidate>) -> Vec<Candidate> {
        let deny = DenyList::compile(&world.guard);
        let mut ctx = DecideCtx::new(&deny, ScanMode::Post, world.verify_gone.unwrap());
        ctx.user_sid = Some(&world.fp.user_sid);
        ctx.baseline_trust = world.ctx().absence_trust();
        decide(candidates, &ctx)
    }

    #[test]
    fn t5_trace_only_is_a_tier_b_suggestion_even_with_gaps_and_is_never_safe() {
        assert_eq!(TRACE_TIER_CAP, Tier::B);
        let fixture = Fixture::builder()
            .file(FILE, 10)
            .key(KEY)
            .dir(FOLDER)
            .build();
        let mut world = World::new(fixture);
        // Presence-only baseline: an unlisted key is not inferred proof of its ownership.
        world.baseline = Some(local_view(&[]));
        for (route, trust) in [
            (TraceRoute::Broker, SourceTrust::AdminOnly),
            (TraceRoute::Medium, SourceTrust::UserWritable),
        ] {
            for lost in [0, 37] {
                let mut trace = watched(&[path(FILE)], &[key(KEY), path(FOLDER)]);
                trace.route = route;
                trace.lost = lost;
                if lost > 0 {
                    trace.state = TraceState::WatchedWithGaps;
                }
                world.fp.trace = Some(trace);
                let found = scan(&world, ScanMode::Post);
                assert_eq!(found.len(), 3, "{found:#?}");
                assert_eq!(found[0].category, Category::Cache);
                assert_eq!(found[0].size_bytes, Some(10));
                assert_eq!(found[2].category, Category::UserData);
                for (c, kind) in found.iter().zip([
                    EvidenceKind::Traced,
                    EvidenceKind::TracedCleared,
                    EvidenceKind::TracedCleared,
                ]) {
                    assert_eq!(c.scanner, ID);
                    assert_eq!(c.evidence.len(), 1);
                    let e = &c.evidence[0];
                    assert_eq!(e.kind, kind);
                    assert_eq!(e.trust, trust);
                    assert_eq!(e.tier, Tier::B);
                    assert!(is_suggestion(e));
                    assert!(is_new_scanner_item(c));
                }
                for c in plan(&world, found) {
                    let decision = c.decision.unwrap();
                    assert_ne!(decision.band, Band::Safe);
                    assert!(!decision.preselected);
                    if c.target == key(KEY).to_target() {
                        assert!(decision.explanation.contains(
                            "The uninstaller removed 2 items from here and left this behind"
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn t6_cleared_protected_places_drop_and_evidence_does_not_spread() {
        const OTHER_PATH: &str = r"C:\Users\bob\Work";
        const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";
        const OTHER_KEY: &str = r"HKU\S-1-5-21-1-2-3-1002\Software\Maker";
        const RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const PROGRAM_FILES: &str = r"C:\Program Files";
        const DESKTOP: &str = r"C:\Users\tester\Desktop";
        const REDIRECTED: &str = r"C:\Redirected";
        const SYSTEM: &str = r"C:\Windows\System32";
        const JUNCTION: &str = r"C:\PurgeFixture\Junction";
        const THROUGH_JUNCTION: &str = r"C:\PurgeFixture\Junction\Odd";
        const WRONG_KIND: &str = r"C:\PurgeFixture\NowAFile";
        let dirs = [
            OTHER_PATH,
            PROGRAM_FILES,
            DESKTOP,
            REDIRECTED,
            SYSTEM,
            FOLDER,
        ];
        let mut fixture = Fixture::builder()
            .reparse_dir(JUNCTION, 0xa000_0003)
            .dir(THROUGH_JUNCTION)
            .file(WRONG_KIND, 1)
            .file(&format!(r"{FOLDER}\unobserved.txt"), 1)
            .key(RUN)
            .key(KEY)
            .key(OTHER_KEY);
        for dir in dirs {
            fixture = fixture.dir(dir);
        }
        let mut world = World::new(fixture.build());
        world.baseline = Some(local_view(&[KEY]));
        world.guard.profiles.push(ProfileEnv {
            sid: OTHER_SID.into(),
            root: r"C:\Users\bob".into(),
            appdata: String::new(),
            local_appdata: String::new(),
            known_folders: Vec::new(),
            user_content_folders: Vec::new(),
        });
        world.guard.profiles[0]
            .known_folders
            .push(REDIRECTED.into());
        let mut cleared: Vec<_> = dirs.into_iter().map(path).collect();
        cleared.extend([
            key(KEY),
            key(RUN),
            key(OTHER_KEY),
            path(r"C:\"),
            path(THROUGH_JUNCTION),
            path(WRONG_KIND),
        ]);
        let trace = watched(&[], &cleared);
        assert!(trace.validate().is_ok());
        world.fp.trace = Some(trace);
        let found = scan(&world, ScanMode::Post);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].target, path(FOLDER).to_target());
        assert_eq!(found[0].evidence[0].kind, EvidenceKind::TracedCleared);
        assert_eq!(
            found[0].evidence[0].detail.get(TRACE_REMOVED_KEY),
            Some("2")
        );
    }

    #[test]
    fn the_builder_refuses_every_target_but_the_observed_one() {
        let trace = watched(&[key(KEY)], &[path(FOLDER)]);
        let world = World::new(Fixture::new());
        let ctx = world.ctx();
        for (observation, targets) in TraceObservation::entries(&trace).zip([
            vec![
                key(r"HKLM\SOFTWARE\Maker").to_target(),
                key(r"HKLM\SOFTWARE\WOW6432Node\Maker\OddKey").to_target(),
                Target::RegValue {
                    path: KEY.into(),
                    name: "Setting".into(),
                },
            ],
            vec![
                path(r"C:\PurgeFixture").to_target(),
                path(&format!(r"{FOLDER}\child")).to_target(),
                path(r"C:\PurgeFixture\OddFolderSibling").to_target(),
            ],
        ]) {
            for target in targets {
                let mut b = ctx.candidate(ID, target, Action::ReportOnly, Category::UserData);
                assert!(!b.trace_evidence(&observation), "{:?}", b.target());
                assert!(b.evidence().is_empty());
            }
        }
    }

    #[test]
    fn gone_targets_are_dropped_from_both_lists() {
        let mut world = World::new(Fixture::new());
        world.fp.trace = Some(watched(
            &[path(FILE), key(KEY)],
            &[path(r"C:\GoneFolder"), key(r"HKLM\SOFTWARE\GoneKey")],
        ));
        assert!(scan(&world, ScanMode::Post).is_empty());
    }

    #[test]
    fn external_and_forced_do_not_read_the_watch() {
        let mut world = World::new(Fixture::builder().file(FILE, 1).dir(FOLDER).build());
        world.fp.trace = Some(watched(&[path(FILE)], &[path(FOLDER)]));
        assert_eq!(scan(&world, ScanMode::Post).len(), 2);
        for mode in [ScanMode::External, ScanMode::Forced] {
            assert!(scan(&world, mode).is_empty(), "{mode:?}");
        }
    }

    #[test]
    fn one_invalid_entry_voids_the_whole_trace() {
        let mut world = World::new(Fixture::builder().file(FILE, 1).dir(FOLDER).build());
        let mut trace = watched(&[path(FILE)], &[path(FOLDER)]);
        trace.cleared[0].removed = 0;
        assert!(trace.validate().is_err());
        world.fp.trace = Some(trace);
        assert!(world.fp.valid_trace().is_none());
        assert!(scan(&world, ScanMode::Post).is_empty());
    }

    #[test]
    fn cleared_appdata_uses_ordinary_names_and_merges_under_fs_appdata() {
        const ROAMING: &str = r"C:\Users\tester\AppData\Roaming";
        const APPDATA: &str = r"C:\Users\tester\AppData\Roaming\Quillstone";
        let fixture = Fixture::builder()
            .known_folder(KnownFolder::RoamingAppData, ROAMING)
            .dir(ROAMING)
            .dir(APPDATA)
            .build();
        let mut world = World::new(fixture);
        world.fp.app.display_name = "Quillstone".into();
        world.fp.identity.names = vec!["Quillstone".into()];
        world.fp.identity.tokens = vec!["quillstone".into()];
        world.fp.trace = Some(watched(&[], &[path(APPDATA)]));
        let ctx = world.ctx();
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        let named = ctx.run(&FsAppData, &app);
        let traced = scan(&world, ScanMode::Post);
        assert_eq!(named.len(), 1, "{named:#?}");
        assert_eq!(traced.len(), 1, "{traced:#?}");
        assert!(
            traced[0]
                .evidence
                .iter()
                .any(|e| e.kind == EvidenceKind::ExactFullName)
        );
        let ordinary = plan(&world, named.clone()).remove(0);
        for input in [
            [named.clone(), traced.clone()].concat(),
            [traced, named].concat(),
        ] {
            let merged = plan(&world, input);
            assert_eq!(merged.len(), 1);
            let c = &merged[0];
            assert_eq!(c.target, path(APPDATA).to_target());
            assert_eq!(c.id, ordinary.id);
            assert_eq!(c.scanner, fs_appdata::ID);
            assert_eq!(c.category, Category::UserData);
            let e = c
                .evidence
                .iter()
                .find(|e| e.kind == EvidenceKind::TracedCleared)
                .unwrap();
            assert_eq!(e.detail.get(SCANNER_KEY), Some(ID));
            assert!(!is_new_scanner_item(c));
            let d = c.decision.as_ref().unwrap();
            assert_eq!(d.band, ordinary.decision.as_ref().unwrap().band);
            assert!(!d.preselected);
        }
    }

    #[test]
    fn trace_does_not_upgrade_an_inno_delete_if_empty_record() {
        let mut world = World::new(Fixture::builder().sz(KEY, "Other", "settings").build());
        world.fp.trace = Some(watched(&[], &[key(KEY)]));
        world.fp.inno.push(InnoRecord {
            kind: InnoRecordKind::RegDeleteKeyIfEmpty,
            target: key(KEY).to_target(),
            view: Some(View::K64),
            user_hive: false,
            existed_before: false,
            shared: false,
            key_create: true,
        });
        let found = scan(&world, ScanMode::Post);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].action, Action::RemoveDirIfEmpty);
        assert_eq!(found[0].evidence[0].kind, EvidenceKind::TracedCleared);
        assert_eq!(found[0].child_count, Some(1));
    }
}
