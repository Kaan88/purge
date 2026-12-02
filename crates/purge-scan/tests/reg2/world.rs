//! The world the M4-SCAN-REG2 tests run in: a fixture machine with drive `C:`, an app whose InstallRoot
//! `C:\Program Files\App` is gone, another installed product in `C:\Program Files\Other`, the shared
//! data the pipeline reads once (the reference walk, the ownership index), and the policy that bands
//! what the scanners return. Built like `tests/exekeyed/world.rs`.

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
use purge_scan::framework::{
    AppIdentityView, NewLocation, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits, Scanner,
};
use purge_scan::reg_activesetup::RegActiveSetup;
use purge_scan::reg_browserext::RegBrowserExt;
use purge_scan::reg_diag::RegDiag;
use purge_scan::reg_nmh::RegNmh;
use purge_scan::reg_officeaddin::RegOfficeAddin;
use purge_scan::reg_privacy::RegPrivacy;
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
/// Another installed product's folder, present.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
/// The other product's name.
pub const OTHER: &str = "Other Product";
/// A per-user app's root (Rule T, I9).
pub const USER_ROOT: &str = r"C:\Users\tester\AppData\Local\Programs\App";

/// The machine's `SOFTWARE`, both views.
pub const HKLM_SW: &str = r"HKLM\SOFTWARE";
pub const HKLM_SW32: &str = r"HKLM\SOFTWARE\WOW6432Node";

/// The app's AUMID, CLSID and ProgID anchors.
pub const AUMID: &str = "Vendor.App";
pub const CLSID: &str = "{A0A0A0A0-0000-4000-8000-0000000000A1}";
pub const PROGID: &str = "Vendor.Addin";
/// The app's native-messaging host and Chromium extension id.
pub const HOST: &str = "com.vendor.app";
pub const EXT_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
/// The app's Active Setup component id.
pub const COMPONENT: &str = "{11111111-2222-3333-4444-555555555555}";
/// The app's event publisher.
pub const PUBLISHER: &str = "{22222222-3333-4444-5555-666666666666}";

/// `FOLDERID_ProgramFilesX64`, the same for every user.
pub const PF_X64: &str = "{6D809377-6AF0-444B-8957-A3773F02200E}";
/// `FOLDERID_LocalAppData`, one per user.
pub const LOCAL_APPDATA: &str = "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}";

/// Defender's native-messaging host.
pub const DEFENDER: &str = "com.microsoft.defender.browser_extension.native_message_host";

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

/// The Active Setup list below a `SOFTWARE` key.
pub fn active_setup(software: &str) -> String {
    format!(r"{software}\Microsoft\Active Setup\Installed Components")
}

/// A browser's native-messaging host list below a `SOFTWARE` key.
pub fn hosts(software: &str, browser: &str) -> String {
    format!(r"{software}\{browser}\NativeMessagingHosts")
}

/// An Office application's add-in list below a `SOFTWARE` key.
pub fn addins(software: &str, app: &str) -> String {
    format!(r"{software}\Microsoft\Office\{app}\Addins")
}

/// A Chromium browser's extension list below a `SOFTWARE` key.
pub fn extensions(software: &str, browser: &str) -> String {
    format!(r"{software}\{browser}\Extensions")
}

/// Firefox's extension list below a `SOFTWARE` key.
pub fn firefox_extensions(software: &str) -> String {
    format!(r"{software}\Mozilla\Firefox\Extensions")
}

/// `FeatureUsage\<store>` of `sid`.
pub fn feature_usage(sid: &str, store: &str) -> String {
    format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\{store}")
}

/// `Search\JumplistData` of `sid`.
pub fn jumplist(sid: &str) -> String {
    format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Search\JumplistData")
}

/// The event publishers.
pub const PUBLISHERS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers";
/// The heap-leak diagnosis list.
pub const HEAP_LEAK: &str =
    r"HKLM\SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications";

/// The audio records of `sid`.
pub fn audio(sid: &str) -> String {
    format!(
        r"HKU\{sid}\Software\Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore"
    )
}

/// The app: machine-wide, one admin-only InstallRoot that existed at harvest, two programs, the
/// anchors above.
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
            exe(app_file(r"bin\acmehost.exe"), false),
        ],
        outside_root_files: Vec::new(),
        uninstallers: Vec::new(),
        older_keys: Vec::new(),
        anchors: Anchors {
            aumids: vec![AUMID.into()],
            clsids: vec![CLSID.into()],
            progids: vec![PROGID.into()],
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
    let mut fp = fingerprint();
    fp.app.program_id = ProgramId::user(SID, View::K64, "App").unwrap();
    fp.roots[0].path = USER_ROOT.into();
    fp.roots[0].trust = SourceTrust::UserWritable;
    fp.exes = vec![ExeFile {
        path: format!(r"{USER_ROOT}\acmeview.exe"),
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
/// product's folder with its programs, Windows' folders, the user's hives and no packages.
pub fn machine() -> Fixture {
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(OTHER_ROOT)
        .file(&other_file("acmeview.exe"), 10)
        .file(&other_file("other.exe"), 10)
        .file(&other_file("other.json"), 10)
        .dir(r"C:\Windows\System32")
        .dir(r"C:\Windows\SysWOW64")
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

/// An Active Setup component below `list` running `stub`; its key.
pub fn component(fx: &mut Fixture, list: &str, id: &str, stub: &str) -> String {
    let key = format!(r"{list}\{id}");
    sz(fx, &key, "", "App per-user setup");
    sz(fx, &key, "StubPath", stub);
    sz(fx, &key, "Version", "1,0,0,0");
    dword(fx, &key, "IsInstalled", 1);
    key
}

/// A user's record that the component `id` ran; its key.
pub fn user_component(fx: &mut Fixture, sid: &str, id: &str) -> String {
    let key = format!(r"{}\{id}", active_setup(&format!(r"HKU\{sid}\Software")));
    sz(fx, &key, "Version", "1,0,0,0");
    sz(fx, &key, "Locale", "*");
    key
}

/// A native-messaging host below `list` naming `manifest`; its key.
pub fn host(fx: &mut Fixture, list: &str, name: &str, manifest: &str) -> String {
    let key = format!(r"{list}\{name}");
    sz(fx, &key, "", manifest);
    key
}

/// A VSTO add-in below `list`; its key.
pub fn vsto_addin(fx: &mut Fixture, list: &str, name: &str, manifest: &str) -> String {
    let key = format!(r"{list}\{name}");
    sz(fx, &key, "Description", "App add-in");
    sz(fx, &key, "FriendlyName", "App");
    dword(fx, &key, "LoadBehavior", 3);
    sz(fx, &key, "Manifest", manifest);
    key
}

/// A COM add-in below `list`; its key.
pub fn com_addin(fx: &mut Fixture, list: &str, name: &str) -> String {
    let key = format!(r"{list}\{name}");
    sz(fx, &key, "Description", "App add-in");
    sz(fx, &key, "FriendlyName", "App");
    dword(fx, &key, "LoadBehavior", 3);
    key
}

/// A Chromium external extension below `list` naming `crx`; its key.
pub fn crx(fx: &mut Fixture, list: &str, id: &str, crx: &str) -> String {
    let key = format!(r"{list}\{id}");
    sz(fx, &key, "path", crx);
    sz(fx, &key, "version", "1.0.0");
    key
}

/// An event publisher whose message file is `file`; its key.
pub fn publisher(fx: &mut Fixture, guid: &str, file: &str) -> String {
    let key = format!(r"{PUBLISHERS}\{guid}");
    sz(fx, &key, "", "Vendor-App");
    fx.set_value(&key, "MessageFileName", RegData::from_expand_sz(file));
    fx.set_value(&key, "ResourceFileName", RegData::from_expand_sz(file));
    dword(fx, &key, "Enabled", 1);
    sz(
        fx,
        &format!(r"{key}\ChannelReferences\0"),
        "",
        "Application",
    );
    key
}

/// The audio record default of a program on volume 3.
pub fn audio_text(below_drive: &str) -> String {
    format!(
        r"{{0.0.0.00000000}}.{{8c1f2a3b-0000-4000-8000-000000000001}}|\Device\HarddiskVolume3{below_drive}%b{{00000000-0000-0000-0000-000000000000}}"
    )
}

/// An audio record of `sid` named `entry` for the program at `below_drive` (`\Program Files\...`).
pub fn audio_record(fx: &mut Fixture, sid: &str, entry: &str, below_drive: &str) -> String {
    let key = format!(r"{}\{entry}", audio(sid));
    sz(fx, &key, "", &audio_text(below_drive));
    fx.set_value(
        &key,
        "{219ED5A0-9CBF-4F3A-B927-37C9E5C5F14F},3",
        RegData::from_binary(vec![1, 0, 0, 0]),
    );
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
    /// other product installed (its root).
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
        env.insert("ProgramFiles".to_owned(), r"C:\Program Files".to_owned());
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

    /// What `scanner` returns through the sealing driver, as the pipeline runs it.
    pub fn run(&self, scanner: &dyn Scanner) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        self.ctx().run(scanner, &app)
    }

    /// REG-ACTIVESETUP, checked.
    pub fn active_setup(&self) -> Vec<Candidate> {
        let found = self.run(&RegActiveSetup);
        self.check(&found, "REG-ACTIVESETUP", |_| true);
        found
    }

    /// REG-NMH, checked.
    pub fn nmh(&self) -> Vec<Candidate> {
        let found = self.run(&RegNmh);
        self.check(&found, "REG-NMH", |_| true);
        found
    }

    /// REG-OFFICEADDIN, checked.
    pub fn office(&self) -> Vec<Candidate> {
        let found = self.run(&RegOfficeAddin);
        self.check(&found, "REG-OFFICEADDIN", |_| true);
        found
    }

    /// REG-BROWSEREXT, checked.
    pub fn browser_ext(&self) -> Vec<Candidate> {
        let found = self.run(&RegBrowserExt);
        self.check(&found, "REG-BROWSEREXT", |_| true);
        found
    }

    /// Everything REG-PRIVACY returns; its M4 candidates checked.
    pub fn privacy(&self) -> Vec<Candidate> {
        let found = self.run(&RegPrivacy);
        self.check(&found, "REG-PRIVACY", |c| {
            at_location(c, NewLocation::RegPrivacy)
        });
        found
    }

    /// Everything REG-DIAG returns; its M4 candidates checked.
    pub fn diag(&self) -> Vec<Candidate> {
        let found = self.run(&RegDiag);
        self.check(&found, "REG-DIAG", |c| at_location(c, NewLocation::RegDiag));
        found
    }

    /// The new items of all six: the four new scanners and the M4 places of the two older ones.
    pub fn everything(&self) -> Vec<Candidate> {
        let mut found = self.active_setup();
        found.extend(self.nmh());
        found.extend(self.office());
        found.extend(self.browser_ext());
        found.extend(
            self.privacy()
                .into_iter()
                .filter(|c| at_location(c, NewLocation::RegPrivacy)),
        );
        found.extend(
            self.diag()
                .into_iter()
                .filter(|c| at_location(c, NewLocation::RegDiag)),
        );
        found
    }

    /// What every new item holds to, in every world: its scanner, no band, an action of the existing
    /// executor pairs, no structural container as a key, the `NewScanner` row mark, and never Safe nor
    /// ticked in any mode or baseline trust (I5).
    fn check(&self, found: &[Candidate], id: &str, new: impl Fn(&Candidate) -> bool) {
        for c in found {
            assert_eq!(c.scanner, id);
            assert!(c.decision.is_none(), "scanners never decide a band");
        }
        for c in found.iter().filter(|c| new(c)) {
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
            assert!(is_new_scanner_item(c), "no NewScanner mark: {c:#?}");
            for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
                for trust in [BaselineTrust::Exact, BaselineTrust::None] {
                    let (band, ticked) = decide_in(c, mode, trust);
                    assert_ne!(band, Band::Safe, "{mode:?} {trust:?}: {c:#?}");
                    assert!(!ticked, "{mode:?} {trust:?}: ticked {c:#?}");
                }
            }
        }
    }
}

/// Whether `c` is a candidate of an M4 place of an older scanner, stamped with `location`.
pub fn at_location(c: &Candidate, location: NewLocation) -> bool {
    c.evidence
        .iter()
        .any(|e| NewLocation::of(e) == Some(location))
}

/// Whether `c` carries any M4 location stamp.
pub fn is_m4_location(c: &Candidate) -> bool {
    c.evidence.iter().any(|e| NewLocation::of(e).is_some())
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

/// The spots of `found`.
pub fn spots(found: &[Candidate]) -> Vec<String> {
    found.iter().map(spot).collect()
}

/// The candidate at `at` (compared ignoring case), if any.
pub fn find<'c>(found: &'c [Candidate], at: &str) -> Option<&'c Candidate> {
    found.iter().find(|c| spot(c).eq_ignore_ascii_case(at))
}

/// The candidate at `at`; panics with the list when there is none.
pub fn get<'c>(found: &'c [Candidate], at: &str) -> &'c Candidate {
    find(found, at).unwrap_or_else(|| panic!("no candidate at {at}; found {:#?}", spots(found)))
}

/// Asserts that nothing at all was offered.
pub fn assert_none(found: &[Candidate]) {
    assert!(
        found.is_empty(),
        "nothing must be offered; found {:#?}",
        spots(found)
    );
}

/// Asserts that nothing at `at` was offered.
pub fn assert_absent(found: &[Candidate], at: &str) {
    assert!(
        find(found, at).is_none(),
        "{at} must not be offered; found {:#?}",
        spots(found)
    );
}

/// Whether `c` carries evidence of `kind` at `tier`.
pub fn has(c: &Candidate, kind: EvidenceKind, tier: Tier) -> bool {
    c.evidence.iter().any(|e| e.kind == kind && e.tier == tier)
}

/// Asserts the by-path shape: `ChainedRef` at Tier A, yet Likely and unticked (I5), unblocked.
pub fn assert_by_path(c: &Candidate) {
    assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
}

/// Asserts the by-name shape: `ChainedRef` and nothing at Tier A, Likely, unticked, unblocked.
pub fn assert_by_name(c: &Candidate) {
    assert!(has(c, EvidenceKind::ChainedRef, Tier::B), "{c:#?}");
    assert!(c.evidence.iter().all(|e| e.tier != Tier::A), "{c:#?}");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
}

/// Whether `c` is blocked in post mode.
pub fn is_blocked(c: &Candidate) -> bool {
    post(c).0 == Band::Blocked
}
