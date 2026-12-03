//! X-TRACE (M5_PLAN §2.5): offer surviving places a post-uninstall watch observed. Trace evidence is
//! a suggestion, and the scanner itself is capped at Likely until rig coverage.

use purge_guard::containers;
use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::profiles::other_profile_sid;
use purge_index::baseline_view::Absence;
use purge_model::{Candidate, EvidenceKind, ScanMode, Target};

use crate::framework::{
    AppIdentityView, RootSpec, ScanCtx, Scanner, TraceEntry, TracePaths, evaluate_trace_location,
};

/// The scanner's catalog id.
pub const ID: &str = purge_policy::band::TRACE_SCANNER;

/// Bound deep measurements, and also bound the checks when the trace mostly names gone targets.
const MAX_CANDIDATES: usize = 256;
const MAX_CHECKS: usize = 2048;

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
        let Some(entries) = TraceEntry::entries(ctx.fp) else {
            return Vec::new();
        };
        let deny = DenyList::compile(ctx.guard);
        let exemptions = Exemptions::default();
        let mut paths = TracePaths::default();
        let mut found = Vec::new();
        for (checked, entry) in entries.enumerate() {
            if found.len() == MAX_CANDIDATES || checked == MAX_CHECKS {
                ctx.ext.fault(format!(
                    "{ID}: trace scan limit reached ({MAX_CANDIDATES} candidates or {MAX_CHECKS} observations)"
                ));
                break;
            }
            let Some(observation) = entry.bind(ctx, &mut paths) else {
                continue;
            };
            let target = observation.target();
            if deny.check(target, &exemptions).is_some()
                || containers::check(target, ctx.guard).is_some()
                || other_profile_sid(target, ctx.guard, Some(&ctx.fp.user_sid)).is_some()
                || (observation.is_cleared()
                    && (ctx.in_baseline(target)
                        || matches!(target, Target::RegKey { path }
                            if ctx.key_absence(path) != Absence::Proven)))
                || matches!(target, Target::Path { path } if !paths.parents_are_plain(path, ctx))
            {
                continue;
            }
            let b = evaluate_trace_location(ctx, app, &observation);
            if b.evidence()
                .iter()
                .any(|e| matches!(e.kind, EvidenceKind::Traced | EvidenceKind::TracedCleared))
            {
                found.push(b.build());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use purge_guard::canon::ProfileEnv;
    use purge_model::{
        Action, Band, BaselineTrust, Blocker, Category, InnoRecord, InnoRecordKind, SourceTrust,
        TRACE_TIER_CAP, Tier, TraceRoute, TraceState, TraceTarget, View, is_trace_line,
    };
    use purge_plan::collapse::collapse;
    use purge_plan::decide::{DecideCtx, decide};
    use purge_plan::hash::canonical_plan_json;
    use purge_policy::band::{is_new_scanner_item, is_suggestion};
    use purge_policy::explain::{SCANNER_KEY, SEPARATOR, TRACE_REMOVED_KEY};
    use purge_source::fixture::Fixture;
    use purge_source::metered::{Meter, MeteredFileSystem, MeteredRegistry, Op};
    use purge_source::types::KnownFolder;

    use super::*;
    use crate::catalog;
    use crate::framework::testkit::{World, baseline, local_view, merged_view, watched};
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

    #[test]
    fn retains_a_conflicting_child_when_a_path_changes_during_sealing() {
        use purge_model::exec::op::FileIdHex;
        use purge_model::{Evidence, PathKind, Scope};
        use purge_source::filesystem::FileSystemSource;
        use purge_source::types::FILE_ATTRIBUTE_DIRECTORY;

        // The scanner sees the before snapshot. ScanCtx::run seals its response against the after
        // snapshot, as though the target were replaced just as the scanner returned.
        struct Before<'a>(&'a Fixture);

        impl Scanner for Before<'_> {
            fn id(&self) -> &'static str {
                ID
            }

            fn captured_roots(&self) -> &[RootSpec] {
                &[]
            }

            fn scan(&self, ctx: &ScanCtx<'_>, app: &AppIdentityView) -> Vec<Candidate> {
                XTrace.scan(&ScanCtx { fs: self.0, ..*ctx }, app)
            }
        }

        const PARENT: &str = r"C:\Program Files\Acme";
        const CHILD: &str = r"C:\Program Files\Acme\profile.bin";
        let mut fixture = Fixture::builder().file(CHILD, 10).build();
        let mut original = fixture.metadata(CHILD).unwrap();
        original.file_id = Some(1);
        original.volume_serial = Some(17);
        fixture.set_meta(CHILD, original);
        let mut world = World::new(fixture);
        world.fp.trace = Some(watched(&[path(CHILD)], &[]));
        let found = scan(&world, ScanMode::Post);
        let [file] = found.as_slice() else {
            panic!("{found:?}")
        };
        assert_eq!(file.path_kind(), Some(PathKind::File));
        assert_eq!(file.size_bytes, Some(10));
        assert_eq!(file.category, Category::UserData);
        assert!(file.blockers.contains(&Blocker::UserData));
        assert!(
            file.item_fp
                .unwrap()
                .matches(&FileIdHex(1u128.to_le_bytes()), 17)
        );

        let app = AppIdentityView::from_fingerprint(&world.fp, &world.env);
        let mut parent = world
            .ctx()
            .candidate(
                "FS-INSTALLDIR",
                path(PARENT).to_target(),
                Action::Quarantine,
                Category::AppFiles,
            )
            .build();
        parent.evidence.push(
            Evidence::new(
                EvidenceKind::InsideInstallRoot,
                Scope::Path,
                SourceTrust::AdminOnly,
                "install",
            )
            .unwrap(),
        );
        let deny = DenyList::compile(&world.guard);
        let mut decide_ctx = DecideCtx::new(&deny, ScanMode::Post, world.verify_gone.unwrap());
        decide_ctx.user_sid = Some(&world.fp.user_sid);
        let initial = decide(vec![parent.clone()], &decide_ctx);
        let initial = initial[0].decision.as_ref().unwrap();
        assert_eq!((initial.band, initial.preselected), (Band::Safe, true));
        for (attrs, id) in [
            (FILE_ATTRIBUTE_DIRECTORY, 2),
            (FILE_ATTRIBUTE_DIRECTORY, 1),
            (original.attrs, 2),
        ] {
            let mut after = world.fixture.clone();
            after.set_meta(
                CHILD,
                purge_source::types::FileMeta {
                    attrs,
                    file_id: Some(id),
                    ..original
                },
            );
            let ctx = ScanCtx {
                fs: &after,
                ..world.ctx()
            };
            let found = ctx.run(&Before(&world.fixture), &app);
            let [child] = found.as_slice() else {
                panic!("{found:?}")
            };
            assert!(child.has_path_conflict());
            assert_eq!(child.item_fp, None);
            assert_eq!(child.category, Category::UserData);
            assert!(child.blockers.contains(&Blocker::UserData));
            for order in [
                vec![parent.clone(), child.clone()],
                vec![child.clone(), parent.clone()],
            ] {
                let out = collapse(decide(order, &decide_ctx), &decide_ctx);
                assert_eq!(out.top.len(), 2, "{out:?}");
                assert!(out.absorbed.is_empty());
                let parent = out.top.iter().find(|c| c.target == parent.target).unwrap();
                let decision = parent.decision.as_ref().unwrap();
                assert_ne!(decision.band, Band::Safe);
                assert!(!decision.preselected);
            }
        }
    }

    fn plan(world: &World, candidates: Vec<Candidate>) -> Vec<Candidate> {
        let deny = DenyList::compile(&world.guard);
        let mut ctx = DecideCtx::new(&deny, ScanMode::Post, world.verify_gone.unwrap());
        ctx.user_sid = Some(&world.fp.user_sid);
        ctx.baseline_trust = world.ctx().absence_trust();
        decide(candidates, &ctx)
    }

    const VENDOR_FOLDER: &str = r"C:\Program Files\Acme";
    const VENDOR_KEY: &str = r"HKLM\SOFTWARE\Acme";
    const START_MENU: &str =
        r"C:\Users\tester\AppData\Roaming\Microsoft\Windows\Start Menu\Programs";
    const GROUP: &str =
        r"C:\Users\tester\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Quillstone";
    const GROUP_CHILD: &str =
        r"C:\Users\tester\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Quillstone\old";

    fn validated_world() -> World {
        let fixture = Fixture::builder()
            .known_folder(KnownFolder::Programs, START_MENU)
            .dir(VENDOR_FOLDER)
            .key(VENDOR_KEY)
            .dir(GROUP_CHILD)
            .build();
        let mut world = World::new(fixture);
        world.fp.app.display_name = "Quillstone".into();
        world.fp.identity.names = vec!["Quillstone".into()];
        world.fp.identity.tokens = vec!["quillstone".into()];
        world.fp.identity.vendors = vec!["Acme".into()];
        world.fp.inno.push(InnoRecord {
            kind: InnoRecordKind::DeleteGroupOrItem,
            target: path(GROUP).to_target(),
            view: None,
            user_hive: false,
            existed_before: false,
            shared: false,
            key_create: false,
        });
        world
    }

    fn validated(world: &World) -> Vec<Candidate> {
        let ctx = world.ctx();
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        ["FS-VENDORPARENT", "REG-SOFTWARE", "FS-SHORTCUTS"]
            .into_iter()
            .flat_map(|id| ctx.run(&*catalog::scanner(id).unwrap(), &app))
            .collect()
    }

    fn validated_plan(
        world: &World,
        mut found: Vec<Candidate>,
        trust: BaselineTrust,
        trace_first: bool,
    ) -> Vec<Candidate> {
        let mut traced = scan(world, ScanMode::Post);
        if trace_first {
            traced.append(&mut found);
            found = traced;
        } else {
            found.append(&mut traced);
        }
        let deny = DenyList::compile(&world.guard);
        let mut ctx = DecideCtx::new(&deny, ScanMode::Post, world.verify_gone.unwrap());
        ctx.user_sid = Some(&world.fp.user_sid);
        ctx.baseline_trust = trust;
        collapse(decide(found, &ctx), &ctx).top
    }

    fn validated_state(c: &Candidate) -> (Action, Category, &[purge_model::Blocker], Band, bool) {
        let decision = c.decision.as_ref().unwrap();
        (
            c.action,
            c.category,
            &c.blockers,
            decision.band,
            decision.preselected,
        )
    }

    #[test]
    fn b1_validated_container_decisions_do_not_change_when_watched() {
        for trust in [BaselineTrust::Exact, BaselineTrust::Local] {
            check_validated_containers(trust);
        }
    }

    fn check_validated_containers(trust: BaselineTrust) {
        let mut world = validated_world();
        let mut listed = validated(&world);
        if trust.is_inferred() {
            // A non-Safe registry candidate exposes an unwanted baseline note. The cap's
            // explanation is suppressed on Safe candidates even when the cap applies.
            // Keep the scanner's Exact view so it can produce the observation; the plan
            // receives inferred trust separately, as when its harvest has weaker trust.
            let vendor = listed
                .iter_mut()
                .find(|c| c.target == key(VENDOR_KEY).to_target())
                .unwrap();
            vendor.blockers.push(Blocker::TooLarge);
        }
        let without = validated_plan(&world, listed.clone(), trust, false);
        let observed = [path(VENDOR_FOLDER), key(VENDOR_KEY), path(GROUP)];
        world.fp.trace = Some(watched(&[], &observed));
        let mut differences = Vec::new();
        for first in [false, true] {
            let with = validated_plan(&world, listed.clone(), trust, first);
            for (target, scanner, action) in [
                (
                    path(VENDOR_FOLDER),
                    "FS-VENDORPARENT",
                    Action::RemoveDirIfEmpty,
                ),
                (key(VENDOR_KEY), "REG-SOFTWARE", Action::RemoveDirIfEmpty),
                (path(GROUP), "FS-SHORTCUTS", Action::Quarantine),
            ] {
                let target = target.to_target();
                let before = without.iter().find(|c| c.target == target).expect(scanner);
                let after = with.iter().find(|c| c.target == target).expect(scanner);
                assert_eq!(after.scanner, scanner);
                let before_decision = before.decision.as_ref().unwrap();
                let after_decision = after.decision.as_ref().unwrap();
                assert_eq!(before_decision.score, after_decision.score);
                let lines = after_decision.explanation.split(SEPARATOR);
                assert!(lines.clone().any(is_trace_line));
                assert_eq!(
                    lines
                        .filter(|line| !is_trace_line(line))
                        .collect::<Vec<_>>(),
                    before_decision
                        .explanation
                        .split(SEPARATOR)
                        .collect::<Vec<_>>(),
                    "{scanner}, {trust:?}, trace first {first}",
                );
                assert!(
                    after
                        .evidence
                        .iter()
                        .any(|e| e.kind == EvidenceKind::TracedCleared
                            && e.weight == 0
                            && e.detail.get(SCANNER_KEY) == Some(ID))
                );
                let before = validated_state(before);
                let after = validated_state(after);
                let (band, ticked) = if trust.is_inferred() && target == key(VENDOR_KEY).to_target()
                {
                    (Band::Likely, false)
                } else {
                    (Band::Safe, true)
                };
                assert_eq!(
                    (before.0, before.3, before.4),
                    (action, band, ticked),
                    "{scanner}: {before:?}"
                );
                if before != after {
                    differences.push(format!(
                        "{scanner}, trace first {first}: {before:?} -> {after:?}"
                    ));
                }
            }
        }
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }

    #[test]
    fn b1_trace_only_child_does_not_demote_an_independently_safe_group() {
        let mut world = validated_world();
        let without = validated_plan(&world, validated(&world), BaselineTrust::Exact, false);
        let target = path(GROUP).to_target();
        let before = without.iter().find(|c| c.target == target).unwrap();
        assert_eq!(
            (validated_state(before).3, validated_state(before).4),
            (Band::Safe, true)
        );
        world.fp.trace = Some(watched(&[], &[path(GROUP_CHILD)]));
        for first in [false, true] {
            let with = validated_plan(&world, validated(&world), BaselineTrust::Exact, first);
            let after = with.iter().find(|c| c.target == target).unwrap();
            assert_eq!(validated_state(after), validated_state(before));
            assert_eq!(
                canonical_plan_json(&with, "test", ScanMode::Post),
                canonical_plan_json(&without, "test", ScanMode::Post),
                "a trace-only child must not add a selected item or change an ordinary parent's children"
            );
        }
    }

    #[test]
    fn t5_trace_only_is_a_tier_b_suggestion_even_with_gaps_and_is_never_safe() {
        assert_eq!(TRACE_TIER_CAP, Tier::B);
        let fixture = Fixture::builder()
            .file(FILE, 10)
            .sz(KEY, "StillHere", "settings")
            .dir(FOLDER)
            .build();
        let mut world = World::new(fixture);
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
                let file = found
                    .iter()
                    .find(|c| c.target == path(FILE).to_target())
                    .unwrap();
                assert_eq!(file.size_bytes, Some(10));
                for (target, kind, action, category) in [
                    (
                        path(FILE),
                        EvidenceKind::Traced,
                        Action::Quarantine,
                        Category::Cache,
                    ),
                    (
                        path(FOLDER),
                        EvidenceKind::TracedCleared,
                        Action::RemoveDirIfEmpty,
                        Category::UserData,
                    ),
                    (
                        key(KEY),
                        EvidenceKind::TracedCleared,
                        Action::RemoveDirIfEmpty,
                        Category::Registration,
                    ),
                ] {
                    let c = found
                        .iter()
                        .find(|c| c.target == target.to_target())
                        .unwrap();
                    assert_eq!(c.scanner, ID);
                    assert_eq!(c.action, action);
                    assert_eq!(c.category, category);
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
        assert_eq!(found[0].action, Action::RemoveDirIfEmpty);
        assert_eq!(found[0].evidence[0].kind, EvidenceKind::TracedCleared);
        assert_eq!(
            found[0].evidence[0].detail.get(TRACE_REMOVED_KEY),
            Some("2")
        );
    }

    #[test]
    fn the_builder_refuses_every_target_but_the_observed_one() {
        let mut world = World::new(Fixture::new());
        world.fp.trace = Some(watched(&[key(KEY)], &[path(FOLDER)]));
        let ctx = world.ctx();
        let mut paths = TracePaths::default();
        for (entry, targets) in TraceEntry::entries(ctx.fp).unwrap().zip([
            vec![
                path(r"C:\PurgeFixture").to_target(),
                path(&format!(r"{FOLDER}\child")).to_target(),
                path(r"C:\PurgeFixture\OddFolderSibling").to_target(),
            ],
            vec![
                key(r"HKLM\SOFTWARE\Maker").to_target(),
                key(r"HKLM\SOFTWARE\WOW6432Node\Maker\OddKey").to_target(),
                Target::RegValue {
                    path: KEY.into(),
                    name: "Setting".into(),
                },
            ],
        ]) {
            let observation = entry.bind(&ctx, &mut paths).unwrap();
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
        assert!(TraceEntry::entries(&world.fp).is_none());
        assert!(scan(&world, ScanMode::Post).is_empty());
    }

    #[test]
    fn protected_entries_do_not_reach_source_metadata() {
        const RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const PROGRAM_FILES: &str = r"C:\Program Files";
        const DESKTOP: &str = r"C:\Users\tester\Desktop";
        const SYSTEM: &str = r"C:\Windows\System32";
        let fixture = Fixture::builder()
            .dir(PROGRAM_FILES)
            .dir(DESKTOP)
            .dir(SYSTEM)
            .key(RUN)
            .key(KEY)
            .build();
        let mut world = World::new(fixture);
        world.baseline = Some(local_view(&[KEY]));
        world.fp.trace = Some(watched(
            &[],
            &[
                path(PROGRAM_FILES),
                path(DESKTOP),
                path(SYSTEM),
                key(RUN),
                key(KEY),
            ],
        ));
        let meter = Meter::new();
        let fs = MeteredFileSystem::new(&world.fixture, &meter);
        let reg = MeteredRegistry::new(&world.fixture, &meter);
        let ctx = ScanCtx {
            fs: &fs,
            reg: &reg,
            ..world.ctx()
        };
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        assert!(ctx.run(&XTrace, &app).is_empty());
        assert_eq!(meter.snapshot().get(Op::FsMetadata).calls, 0);
        assert_eq!(meter.snapshot().get(Op::RegKeyInfo).calls, 0);
    }

    #[test]
    fn s3_resolves_short_names_and_checks_the_resolved_target() {
        const TEMP: &str = r"C:\Users\Tester Name\AppData\Local\Temp";
        const PROFILE: &str = r"C:\Users\Tester Name";
        const SHORT_FILE: &str = r"C:\Users\TESTER~1\AppData\Local\Temp\~nsu.tmp\Au_.exe";
        let long_file = format!(r"{TEMP}\~nsu.tmp\Au_.exe");
        let fixture = Fixture::builder()
            .short_name(PROFILE, "TESTER~1")
            .file(&long_file, 10)
            .short_name(r"C:\Program Files", "PROGRA~1")
            .build();
        let mut world = World::new(fixture);
        let profile = &mut world.guard.profiles[0];
        profile.root = PROFILE.into();
        profile.local_appdata = format!(r"{PROFILE}\AppData\Local");
        profile.appdata = format!(r"{PROFILE}\AppData\Roaming");
        world.fp.trace = Some(watched(&[path(SHORT_FILE)], &[path(r"C:\PROGRA~1")]));
        let found = scan(&world, ScanMode::Post);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].target, path(&long_file).to_target());
        assert_eq!(found[0].category, Category::Cache);
    }

    #[test]
    fn short_name_resolution_stops_at_another_users_profile() {
        const PROFILE: &str = r"C:\Users\Other User";
        const WORK: &str = r"C:\Users\Other User\Work Folder";
        const SHORT_FILE: &str = r"C:\Users\OTHERU~1\WORKFO~1\leftover.tmp";
        let fixture = Fixture::builder()
            .short_name(PROFILE, "OTHERU~1")
            .short_name(WORK, "WORKFO~1")
            .file(&format!(r"{WORK}\leftover.tmp"), 1)
            .build();
        let mut world = World::new(fixture);
        world.guard.profiles.push(ProfileEnv {
            sid: "S-1-5-21-1-2-3-1002".into(),
            root: PROFILE.into(),
            appdata: String::new(),
            local_appdata: String::new(),
            known_folders: Vec::new(),
            user_content_folders: Vec::new(),
        });
        world.fp.trace = Some(watched(&[path(SHORT_FILE)], &[]));
        let meter = Meter::new();
        let fs = MeteredFileSystem::new(&world.fixture, &meter);
        let ctx = ScanCtx {
            fs: &fs,
            ..world.ctx()
        };
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        assert!(ctx.run(&XTrace, &app).is_empty());
        let reads = meter.snapshot();
        assert_eq!(
            reads.get(Op::FsLongPath).calls,
            1,
            "only the profile alias is expanded"
        );
        assert_eq!(reads.get(Op::FsMetadata).calls, 1, "only C:\\Users is read");
        assert_eq!(reads.get(Op::FsListDir).calls, 0);
    }

    #[test]
    fn created_files_cannot_exhaust_the_budget_before_cleared_targets() {
        let mut fixture = Fixture::builder().dir(FOLDER);
        let mut created = Vec::new();
        for n in 0..MAX_CANDIDATES {
            let file = format!(r"C:\Temp\file{n}.tmp");
            fixture = fixture.file(&file, 1);
            created.push(path(&file));
        }
        let mut world = World::new(fixture.build());
        let ext = crate::framework::ScanExt::new(Default::default(), Default::default());
        for entries in [created, vec![path(r"C:\Gone"); MAX_CHECKS]] {
            world.fp.trace = Some(watched(&entries, &[path(FOLDER)]));
            let ctx = ScanCtx {
                ext: &ext,
                ..world.ctx()
            };
            let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
            let found = ctx.run(&XTrace, &app);
            assert!(found.iter().any(|c| {
                c.target == path(FOLDER).to_target()
                    && c.evidence
                        .iter()
                        .any(|e| e.kind == EvidenceKind::TracedCleared)
            }));
            assert_eq!(ext.take_faults().len(), 1);
        }
    }

    #[test]
    fn s4_cleared_registry_keys_need_proven_absence() {
        let fixture = Fixture::builder().key(KEY).dir(FOLDER).build();
        let mut world = World::new(fixture);
        world.fp.trace = Some(watched(&[key(KEY)], &[key(KEY), path(FOLDER)]));
        let exact = scan(&world, ScanMode::Post);
        assert_eq!(exact.len(), 3, "{exact:#?}");
        assert!(exact.iter().any(|c| {
            c.target == key(KEY).to_target()
                && c.evidence
                    .iter()
                    .any(|e| e.kind == EvidenceKind::TracedCleared)
        }));
        for view in [
            None,
            Some(local_view(&[])),
            Some(merged_view(&[], &[])),
            Some(baseline("OtherEdition", &[])),
        ] {
            world.baseline = view;
            let found = scan(&world, ScanMode::Post);
            assert_eq!(found.len(), 2, "{found:#?}");
            assert_eq!(found[0].target, path(FOLDER).to_target());
            assert_eq!(found[1].target, key(KEY).to_target());
            assert_eq!(found[1].evidence[0].kind, EvidenceKind::Traced);
        }
    }

    #[test]
    fn s5_limits_deep_reads_and_reuses_ancestor_checks() {
        let mut fixture = Fixture::builder();
        let mut created = Vec::new();
        for n in 0..=MAX_CANDIDATES {
            let file = format!(r"{FOLDER}\file{n}.tmp");
            fixture = fixture.file(&file, 1);
            created.push(path(&file));
        }
        let mut world = World::new(fixture.build());
        world.fp.trace = Some(watched(&created, &[]));
        let meter = Meter::new();
        let fs = MeteredFileSystem::new(&world.fixture, &meter);
        let ext = crate::framework::ScanExt::new(Default::default(), Default::default());
        let ctx = ScanCtx {
            fs: &fs,
            ext: &ext,
            ..world.ctx()
        };
        let app = AppIdentityView::from_fingerprint(ctx.fp, ctx.env);
        let found = ctx.run(&XTrace, &app);
        assert_eq!(found.len(), MAX_CANDIDATES);
        // Two shared ancestors, then one evaluation and one seal metadata call per file.
        assert_eq!(
            meter.snapshot().get(Op::FsMetadata).calls,
            (2 + MAX_CANDIDATES * 2) as u64
        );
        assert_eq!(ext.take_faults().len(), 1);

        world.fp.trace = Some(watched(&vec![path(r"C:\Gone"); MAX_CHECKS + 1], &[]));
        let ctx = ScanCtx {
            fs: &fs,
            ext: &ext,
            ..world.ctx()
        };
        let before = meter.snapshot();
        assert!(ctx.run(&XTrace, &app).is_empty());
        assert_eq!(
            meter.snapshot().since(&before).get(Op::FsMetadata).calls,
            MAX_CHECKS as u64
        );
        assert_eq!(ext.take_faults().len(), 1);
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
            assert_eq!(e.weight, 0);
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
