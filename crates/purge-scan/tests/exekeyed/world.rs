//! The world the REG-EXEKEYED and REG-NOTIFY tests run in: a fixture machine with drive `C:`, an app
//! whose InstallRoot `C:\Program Files\App` is gone, another installed product in
//! `C:\Program Files\Other` that ships an `acmeview.exe` of its own, the shared data the pipeline reads
//! once, and the policy that bands what the scanners return. Built like `tests/privacy/world.rs`.

use std::collections::BTreeMap;

use purge_guard::canon::GuardEnv;
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_index::ownership::{MACHINE_SID, OwnershipLimits, USERDATA};
use purge_model::{
    Action, Anchors, AppRef, Band, BaselineTrust, Candidate, EvidenceKind, ExeFile, Fingerprint,
    FingerprintSchema, IdentitySnapshot, OsInfo, ProgramId, Root, RootKind, RootSource, ScanMode,
    SourceTrust, Target, Tier, TimeWindow, VerifyGone, View,
};
use purge_policy::band::{PolicyCtx, TargetScope, decide, is_new_scanner_item};
use purge_scan::framework::{AppIdentityView, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits};
use purge_scan::reg_exekeyed::RegExeKeyed;
use purge_scan::reg_notify::RegNotify;
use purge_source::fixture::Fixture;
use purge_source::types::{KnownFolder, RegData};

/// The interactive user (the fingerprint's user).
pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

/// The app's InstallRoot, gone after the uninstall.
pub const ROOT: &str = r"C:\Program Files\App";
/// Another installed product's folder, present, with an `acmeview.exe` of its own.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
/// The other product's name.
pub const OTHER: &str = "Other Product";

/// The machine's `SOFTWARE`, both views.
pub const HKLM_SW: &str = r"HKLM\SOFTWARE";
pub const HKLM_SW32: &str = r"HKLM\SOFTWARE\WOW6432Node";

/// A file of the app's (gone) InstallRoot.
pub fn app_file(rel: &str) -> String {
    format!(r"{ROOT}\{rel}")
}

/// The app's main program.
pub fn app_exe() -> String {
    app_file("acmeview.exe")
}

/// A file of the other product.
pub fn other_file(rel: &str) -> String {
    format!(r"{OTHER_ROOT}\{rel}")
}

/// The user's `Software`.
pub fn hkcu() -> String {
    format!(r"HKU\{SID}\Software")
}

/// `FeatureControl` below a `SOFTWARE` key.
pub fn feature_control(software: &str) -> String {
    format!(r"{software}\Microsoft\Internet Explorer\Main\FeatureControl")
}

/// One `FEATURE_*` key below a `SOFTWARE` key.
pub fn feature(software: &str, name: &str) -> String {
    format!(r"{}\{name}", feature_control(software))
}

/// `ShimInclusionList` below a machine `SOFTWARE` key.
pub fn shim_list(software: &str) -> String {
    format!(r"{software}\Microsoft\MediaPlayer\ShimInclusionList")
}

/// One `Low Rights` list (`ElevationPolicy` or `DragDrop`) below a `SOFTWARE` key.
pub fn low_rights(software: &str, list: &str) -> String {
    format!(r"{software}\Microsoft\Internet Explorer\Low Rights\{list}")
}

/// The game bar's `Children` of the user.
pub fn children() -> String {
    format!(r"HKU\{SID}\System\GameConfigStore\Children")
}

/// The machine's `DirectInput`.
pub const DIRECTINPUT_MACHINE: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput";

/// The user's `DirectInput`.
pub fn direct_input_user() -> String {
    format!(
        r"HKU\{SID}\System\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput"
    )
}

/// The user's `Notifications\Settings`.
pub fn notify_settings(sid: &str) -> String {
    format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings")
}

/// The user's `PushNotifications\Backup`.
pub fn push_backup(sid: &str) -> String {
    format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup")
}

/// GUIDs for entries.
pub const GUID1: &str = "{11111111-2222-3333-4444-555555555555}";
pub const GUID2: &str = "{66666666-7777-8888-9999-AAAAAAAAAAAA}";
pub const CHILD1: &str = "00659a73-0947-45b7-a047-53a5a1de9b68";
pub const CHILD2: &str = "02a7cf9c-1021-4d49-ac4b-cdd94f07c850";

/// The app: machine-wide, one admin-only InstallRoot that existed at harvest, three programs.
pub fn fingerprint() -> Fingerprint {
    let exe = |path: String, main: bool| ExeFile { path, main };
    Fingerprint {
        baseline_view: None,
        schema: FingerprintSchema,
        app: AppRef {
            program_id: ProgramId::machine(View::K64, "App").unwrap(),
            display_name: "App".into(),
        },
        identity: IdentitySnapshot {
            names: vec!["App".into()],
            vendors: vec!["Vendor".into()],
            tokens: Vec::new(),
            mega_vendor: false,
        },
        roots: vec![Root {
            path: ROOT.into(),
            kind: RootKind::InstallRoot,
            source: RootSource::ArpInstallLocation,
            trust: SourceTrust::AdminOnly,
            volume_serial: Some(SERIAL),
            parent_existed: true,
        }],
        exes: vec![
            exe(app_exe(), true),
            exe(app_file(r"bin\acmesync.exe"), false),
            exe(app_file(r"bin\setup.exe"), false),
            exe(app_file(r"bin\cmd.exe"), false),
        ],
        outside_root_files: Vec::new(),
        uninstallers: Vec::new(),
        older_keys: Vec::new(),
        anchors: Anchors {
            aumids: vec!["Vendor.App".into()],
            ..Anchors::default()
        },
        tokens: Vec::new(),
        inno: Vec::new(),
        ref_snapshot: Vec::new(),
        subtrees: Vec::new(),
        ext_journal: Vec::new(),
        co_removed: Vec::new(),
        msi: Vec::new(),
        burn: None,
        sys: Default::default(),
        os: OsInfo {
            edition: EDITION.into(),
            build: BUILD,
            ubr: UBR,
        },
        user_sid: SID.into(),
        window: TimeWindow::default(),
        verify_gone: None,
        warnings: Vec::new(),
        trace: None,
    }
}

/// A per-user app in the user's profile (Rule T, I9): its root and exes are user-writable.
pub fn per_user_fingerprint() -> Fingerprint {
    let root = r"C:\Users\tester\AppData\Local\Programs\App";
    let mut fp = fingerprint();
    fp.app.program_id = ProgramId::user(SID, View::K64, "App").unwrap();
    fp.roots[0].path = root.into();
    fp.roots[0].trust = SourceTrust::UserWritable;
    fp.exes = vec![ExeFile {
        path: format!(r"{root}\acmeview.exe"),
        main: true,
    }];
    fp
}

/// An empty baseline of this Windows.
pub fn baseline() -> BaselineView {
    let text = format!("#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\n");
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

/// The machine after the uninstall: drive `C:`, `C:\Program Files` without the app's folder, the other
/// product's folder with its programs, Windows with `cmd.exe`, the user's hives and no packages.
pub fn machine() -> Fixture {
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(OTHER_ROOT)
        .file(&other_file("acmeview.exe"), 10)
        .file(&other_file("other.exe"), 10)
        .dir(r"C:\Windows\System32")
        .file(r"C:\Windows\System32\cmd.exe", 10)
        .dir(r"C:\Users\tester\AppData\Local\Programs")
        .known_folder(KnownFolder::ProgramFiles, r"C:\Program Files")
        .known_folder(KnownFolder::ProgramFilesX86, r"C:\Program Files (x86)")
        .known_folder(KnownFolder::Windows, r"C:\Windows")
        .known_folder(KnownFolder::System, r"C:\Windows\System32")
        .known_folder(KnownFolder::LocalAppData, r"C:\Users\tester\AppData\Local")
        .key(&format!(r"HKU\{SID}\Software"))
        .key(&format!(r"HKU\{SID}_Classes"))
        .key(r"HKLM\SOFTWARE\Classes")
        .build();
    fx.set_current_control_set(1);
    fx.add_key(&format!(r"{USERDATA}\{MACHINE_SID}\Components"));
    fx.set_msi_tables_captured(true);
    fx.set_packages(Some(Vec::new()));
    fx
}

/// Writes a string value.
pub fn sz(fx: &mut Fixture, key: &str, name: &str, data: &str) {
    fx.set_value(key, name, RegData::from_sz(data));
}

/// Writes a DWORD value.
pub fn dword(fx: &mut Fixture, key: &str, name: &str, data: u32) {
    fx.set_value(key, name, RegData::from_dword(data));
}

/// A `Low Rights` entry naming `dir\name`.
pub fn low_rights_entry(fx: &mut Fixture, list: &str, guid: &str, dir: &str, name: &str) -> String {
    let key = format!(r"{list}\{guid}");
    sz(fx, &key, "AppName", name);
    sz(fx, &key, "AppPath", dir);
    dword(fx, &key, "Policy", 3);
    key
}

/// A game bar record matching `exe`, with the values Windows writes beside it.
pub fn game_child(fx: &mut Fixture, guid: &str, exe: &str) -> String {
    let key = format!(r"{}\{guid}", children());
    dword(fx, &key, "Type", 1);
    dword(fx, &key, "Revision", 2691);
    dword(fx, &key, "Flags", 17);
    fx.set_value(&key, "Parent", RegData::from_binary(vec![1, 0, 0, 0]));
    sz(fx, &key, "ExeParentDirectory", "App");
    sz(
        fx,
        &key,
        "GameDVR_GameGUID",
        "a2553857-6df9-4f0f-a220-fae24a207991",
    );
    sz(fx, &key, "MatchedExeFullPath", exe);
    key
}

/// Everything a [`ScanCtx`] borrows.
pub struct World {
    pub fixture: Fixture,
    pub fp: Fingerprint,
    pub baseline: Option<BaselineView>,
    pub env: BTreeMap<String, String>,
    pub guard: GuardEnv,
    pub other_apps: OtherApps,
    pub ext: ScanExt,
    pub mode: ScanMode,
    pub verify_gone: Option<VerifyGone>,
}

impl World {
    /// A world over `fixture` with the app's fingerprint, an empty baseline of this Windows and the
    /// other product installed (its root, and its `acmeview.exe` among its exe anchors only when a test
    /// adds it).
    pub fn new(fixture: Fixture) -> Self {
        Self::with(fixture, fingerprint())
    }

    /// [`World::new`] with another fingerprint.
    pub fn with(fixture: Fixture, fp: Fingerprint) -> Self {
        let mut env = BTreeMap::new();
        env.insert(
            "LOCALAPPDATA".to_owned(),
            r"C:\Users\tester\AppData\Local".to_owned(),
        );
        Self {
            fixture,
            fp,
            baseline: Some(baseline()),
            env,
            guard: GuardEnv::sample(),
            other_apps: OtherApps::new(vec![OtherApp {
                name: OTHER.into(),
                roots: vec![OTHER_ROOT.into()],
                ..OtherApp::default()
            }]),
            ext: ScanExt::new(Default::default(), Default::default()),
            mode: ScanMode::Post,
            verify_gone: Some(VerifyGone::new(true, true, true)),
        }
        .ready()
    }

    /// Reads the shared data as the pipeline does: the one reference walk and the ownership index.
    pub fn ready(mut self) -> Self {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        self.ext = ScanExt::build(
            &self.fixture,
            &self.fixture,
            &self.fixture,
            &self.fp,
            &app,
            &[],
            &[],
            None,
            OwnershipLimits::default(),
        );
        self
    }

    /// The context.
    pub fn ctx(&self) -> ScanCtx<'_> {
        ScanCtx {
            reg: &self.fixture,
            fs: &self.fixture,
            sys: &self.fixture,
            fp: &self.fp,
            baseline: BaselineView::or_empty(self.baseline.as_ref()),
            mode: self.mode,
            verify_gone: self.verify_gone,
            env: &self.env,
            guard: &self.guard,
            other_apps: &self.other_apps,
            limits: ScanLimits::default(),
            ext: &self.ext,
        }
    }

    /// What REG-EXEKEYED returns through the sealing driver, as the pipeline runs it.
    pub fn exekeyed(&self) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let found = self.ctx().run(&RegExeKeyed, &app);
        self.check(&found, "REG-EXEKEYED");
        found
    }

    /// What REG-NOTIFY returns through the sealing driver.
    pub fn notify(&self) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let found = self.ctx().run(&RegNotify, &app);
        self.check(&found, "REG-NOTIFY");
        for c in &found {
            assert!(matches!(c.target, Target::RegKey { .. }), "{c:#?}");
            assert_eq!(c.action, Action::DeleteKey);
        }
        found
    }

    /// What every candidate of the two scanners holds to, in every world: its scanner, no band, an
    /// action that pairs with its target (no new executor operation), no structural container as a
    /// key, and never Safe nor ticked in any mode (I5), with the `NewScanner` row mark.
    fn check(&self, found: &[Candidate], id: &str) {
        for c in found {
            assert_eq!(c.scanner, id);
            assert!(c.decision.is_none(), "scanners never decide a band");
            assert!(c.action.pairs_with(&c.target), "{c:#?}");
            assert!(
                matches!(
                    c.action,
                    Action::DeleteKey | Action::DeleteValue | Action::ReportOnly
                ),
                "{c:#?}"
            );
            assert_eq!(
                purge_guard::containers::check(&c.target, &self.guard),
                None,
                "a container is never a candidate: {c:#?}"
            );
            assert!(is_new_scanner_item(c), "{c:#?}");
            for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
                for trust in [BaselineTrust::Exact, BaselineTrust::None] {
                    let d = decide_in(c, mode, trust);
                    assert_ne!(d.0, Band::Safe, "{mode:?} {trust:?}: {c:#?}");
                    assert!(!d.1, "{mode:?} {trust:?}: ticked {c:#?}");
                }
            }
        }
    }
}

/// The scope the policy is told for `c`'s target.
pub fn scope_of(c: &Candidate) -> TargetScope {
    TargetScope::PerUser.or_machine_for(&c.target)
}

/// The band and tick the policy gives `c` in `mode`, after a passed verify-gone.
pub fn decide_in(c: &Candidate, mode: ScanMode, trust: BaselineTrust) -> (Band, bool) {
    let d = decide(
        c,
        &PolicyCtx {
            baseline_trust: trust,
            mode,
            verify_gone: VerifyGone::new(true, true, true),
            target_scope: scope_of(c),
        },
    );
    (d.band, d.preselected)
}

/// The band and tick in post mode with an exact baseline.
pub fn post(c: &Candidate) -> (Band, bool) {
    decide_in(c, ScanMode::Post, BaselineTrust::Exact)
}

/// `key` or `key|name` of a candidate.
pub fn spot(c: &Candidate) -> String {
    match &c.target {
        Target::RegValue { path, name } => format!("{path}|{name}"),
        Target::RegKey { path } => path.clone(),
        other => panic!("not a registry target: {other:?}"),
    }
}

/// The candidate at `at` (compared ignoring case), if any.
pub fn find<'c>(found: &'c [Candidate], at: &str) -> Option<&'c Candidate> {
    found.iter().find(|c| spot(c).eq_ignore_ascii_case(at))
}

/// The candidate at `at`; panics with the list when there is none.
pub fn get<'c>(found: &'c [Candidate], at: &str) -> &'c Candidate {
    find(found, at).unwrap_or_else(|| {
        let spots: Vec<String> = found.iter().map(spot).collect();
        panic!("no candidate at {at}; found {spots:#?}")
    })
}

/// Asserts that nothing at all was offered.
pub fn assert_none(found: &[Candidate]) {
    let spots: Vec<String> = found.iter().map(spot).collect();
    assert!(
        spots.is_empty(),
        "nothing must be offered; found {spots:#?}"
    );
}

/// Asserts that nothing at `at` was offered.
pub fn assert_absent(found: &[Candidate], at: &str) {
    assert!(find(found, at).is_none(), "{at} must not be offered");
}

/// Whether `c` carries evidence of `kind` at `tier`.
pub fn has(c: &Candidate, kind: EvidenceKind, tier: Tier) -> bool {
    c.evidence.iter().any(|e| e.kind == kind && e.tier == tier)
}

/// Asserts the name-only shape: `ChainedRef` and nothing at Tier A, Likely, unticked, unblocked.
pub fn assert_by_name(c: &Candidate) {
    assert!(has(c, EvidenceKind::ChainedRef, Tier::B), "{c:#?}");
    assert!(c.evidence.iter().all(|e| e.tier != Tier::A), "{c:#?}");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
}

/// Asserts the by-path shape: `ChainedRef` at Tier A, yet Likely and unticked (I5), unblocked.
pub fn assert_by_path(c: &Candidate) {
    assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
}
