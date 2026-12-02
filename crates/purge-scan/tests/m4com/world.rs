//! The world the M4-SCAN-COM tests run in: a fixture machine with drive `C:`, an app whose InstallRoot
//! `C:\Program Files\App` is gone and whose classes and ProgID are known to the harvest, another
//! installed product in `C:\Program Files\Other`, the shared data the pipeline reads once (the
//! reference walk, the MSI ownership index), and the policy that bands what the scanners return. Built
//! like `tests/shellex/world.rs` and `tests/privacy/world.rs`.

use std::collections::BTreeMap;

use purge_guard::canon::GuardEnv;
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_index::ownership::{MACHINE_SID, OwnershipLimits, USERDATA};
use purge_model::{
    Action, AnchorKind, AnchorRef, Anchors, AppRef, Band, BaselineTrust, Candidate, EvidenceKind,
    ExeFile, Fingerprint, FingerprintSchema, IdentitySnapshot, OsInfo, ProgramId, Root, RootKind,
    RootSource, ScanMode, SourceTrust, Target, Tier, TimeWindow, VerifyGone, View,
};
use purge_policy::band::{PolicyCtx, TargetScope, decide, is_new_scanner_item};
use purge_scan::cls_autoplay::ClsAutoplay;
use purge_scan::com_media::ComMedia;
use purge_scan::com_shellex::ComShellex;
use purge_scan::framework::{
    AppIdentityView, NewLocation, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits, Scanner,
};
use purge_source::fixture::Fixture;
use purge_source::types::{KnownFolder, RegData};

pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

/// The app's InstallRoot, gone after the uninstall.
pub const ROOT: &str = r"C:\Program Files\App";
/// Another product's folder, present.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
/// The other product's name.
pub const OTHER: &str = "Other Product";

pub const HKLM_CLASSES: &str = r"HKLM\SOFTWARE\Classes";
pub const HKLM_CLASSES32: &str = r"HKLM\SOFTWARE\Classes\WOW6432Node";

/// The app's classes.
pub const CLS_A: &str = "{A0A0A0A0-0000-4000-8000-0000000000A1}";
pub const CLS_B: &str = "{B0B0B0B0-0000-4000-8000-0000000000B1}";
/// A class of another product.
pub const FOREIGN: &str = "{F0F0F0F0-0000-4000-8000-0000000000F1}";
/// The app's ProgID.
pub const PROGID: &str = "App.Media.1";

/// DirectShow's category of legacy filters, and of video capture sources.
pub const CAT_FILTERS: &str = "{083863F1-70DE-11D0-BD40-00A0C911CE86}";
pub const CAT_VIDEO: &str = "{860BB310-5D01-11D0-BD3B-00A0C911CE86}";
/// A Media Foundation transform category (video decoders).
pub const MF_DECODERS: &str = "{D6C02D4B-6833-45B4-971A-05A4B04BAB91}";

/// `...\Microsoft\Windows\CurrentVersion` of the machine, both views.
pub const CV: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion";
pub const CV32: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";

/// The user's classes.
pub fn user_classes() -> String {
    format!(r"HKU\{SID}_Classes")
}

/// The user's `...\Microsoft\Windows\CurrentVersion`.
pub fn user_cv() -> String {
    format!(r"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion")
}

/// `<root>\CLSID\{id}`.
pub fn clsid_key(root: &str, id: &str) -> String {
    format!(r"{root}\CLSID\{id}")
}

/// A file of the app's (gone) InstallRoot.
pub fn app_file(name: &str) -> String {
    format!(r"{ROOT}\{name}")
}

/// `<cv>\Explorer\AutoplayHandlers\Handlers\<name>`.
pub fn handler(cv: &str, name: &str) -> String {
    format!(r"{cv}\Explorer\AutoplayHandlers\Handlers\{name}")
}

/// `<cv>\Explorer\AutoplayHandlers\EventHandlers\<event>`.
pub fn event(cv: &str, name: &str) -> String {
    format!(r"{cv}\Explorer\AutoplayHandlers\EventHandlers\{name}")
}

/// `<root>\CLSID\{cat}\Instance\<name>`.
pub fn instance(root: &str, cat: &str, name: &str) -> String {
    format!(r"{root}\CLSID\{cat}\Instance\{name}")
}

/// `<root>\MediaFoundation\Transforms`.
pub fn transforms(root: &str) -> String {
    format!(r"{root}\MediaFoundation\Transforms")
}

/// `<cv>\Explorer\SyncRootManager\<id>`.
pub fn sync_root(id: &str) -> String {
    format!(r"{CV}\Explorer\SyncRootManager\{id}")
}

/// The app: machine-wide, one admin-only InstallRoot that existed at harvest.
pub fn fingerprint() -> Fingerprint {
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
        exes: vec![ExeFile {
            path: app_file("app.exe"),
            main: true,
        }],
        outside_root_files: Vec::new(),
        uninstallers: Vec::new(),
        older_keys: Vec::new(),
        anchors: Anchors {
            clsids: vec![CLS_A.into(), CLS_B.into()],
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

/// A per-user app in the user's profile (Rule T, I9): its root is user-writable, and so is every
/// anchor of it.
pub fn per_user_fingerprint() -> Fingerprint {
    let root = r"C:\Users\tester\AppData\Local\Programs\App";
    let mut fp = fingerprint();
    fp.app.program_id = ProgramId::user(SID, View::K64, "App").unwrap();
    fp.roots[0].path = root.into();
    fp.roots[0].trust = SourceTrust::UserWritable;
    fp.exes = vec![ExeFile {
        path: format!(r"{root}\app.exe"),
        main: true,
    }];
    fp
}

/// A baseline of this Windows holding `keys`.
pub fn baseline(keys: &[&str]) -> BaselineView {
    let mut text = format!("#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\n");
    for key in keys {
        text.push_str(&format!("K\t{}\t0\t0\t0\n", key.replace('\\', "\\\\")));
    }
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

/// The machine after the uninstall: drive `C:`, `C:\Program Files` without the app's folder, the
/// other product's folder, Windows' own files, the Classes roots of the machine and the user.
pub fn machine() -> Fixture {
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(r"C:\Program Files (x86)")
        .dir(OTHER_ROOT)
        .file(&format!(r"{OTHER_ROOT}\other.dll"), 10)
        .file(&format!(r"{OTHER_ROOT}\other.exe"), 10)
        .dir(r"C:\Users\tester")
        .dir(r"C:\Windows\System32")
        .file(r"C:\Windows\System32\shell32.dll", 10)
        .known_folder(KnownFolder::ProgramFiles, r"C:\Program Files")
        .known_folder(KnownFolder::ProgramFilesX86, r"C:\Program Files (x86)")
        .known_folder(KnownFolder::Windows, r"C:\Windows")
        .key(&format!(r"HKU\{SID}\Software"))
        .key(&user_classes())
        .key(HKLM_CLASSES)
        .build();
    fx.set_current_control_set(1);
    fx.add_key(&format!(r"{USERDATA}\{MACHINE_SID}\Components"));
    fx.set_msi_tables_captured(true);
    fx
}

/// Writes a default string value.
pub fn sz(fx: &mut Fixture, key: &str, data: &str) {
    fx.set_value(key, "", RegData::from_sz(data));
}

/// Writes a named string value.
pub fn named(fx: &mut Fixture, key: &str, name: &str, data: &str) {
    fx.set_value(key, name, RegData::from_sz(data));
}

/// Registers class `id` in `root` with `InprocServer32` = `dll`.
pub fn class(fx: &mut Fixture, root: &str, id: &str, dll: &str) {
    sz(fx, &clsid_key(root, id), "a class");
    sz(fx, &format!(r"{}\InprocServer32", clsid_key(root, id)), dll);
}

/// Registers `id` in the machine's 64-bit Classes, served from the app's (gone) `a.dll`.
pub fn dangling(fx: &mut Fixture, id: &str) {
    class(fx, HKLM_CLASSES, id, &app_file("a.dll"));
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
    /// A world over `fixture` with the app's fingerprint and an empty baseline of this Windows, read
    /// as the pipeline reads it ([`World::ready`]).
    pub fn new(fixture: Fixture) -> Self {
        Self::with(fixture, fingerprint())
    }

    /// [`World::new`] with another fingerprint.
    pub fn with(fixture: Fixture, fp: Fingerprint) -> Self {
        Self {
            fixture,
            fp,
            baseline: Some(baseline(&[])),
            env: BTreeMap::new(),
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

    /// Another installed app that claims `anchor` (of `kind`), read again.
    pub fn claimed(mut self, kind: AnchorKind, anchor: &str) -> Self {
        self.other_apps = OtherApps::new(vec![OtherApp {
            name: OTHER.into(),
            roots: vec![OTHER_ROOT.into()],
            anchors: vec![AnchorRef {
                kind,
                text: anchor.into(),
            }],
            ..OtherApp::default()
        }]);
        self.ready()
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

    /// Runs `scanner` through the sealing driver, as the pipeline does.
    pub fn run(&self, scanner: &dyn Scanner) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let found = self.ctx().run(scanner, &app);
        for c in &found {
            assert_eq!(c.scanner, scanner.id());
            assert!(c.decision.is_none(), "scanners never decide a band");
        }
        found
    }

    /// What CLS-AUTOPLAY returns, sealed and checked ([`check`]).
    pub fn autoplay(&self) -> Vec<Candidate> {
        let found = self.run(&ClsAutoplay);
        self.check(&found, |_| true);
        found
    }

    /// What COM-MEDIA returns, sealed and checked; every candidate is a key.
    pub fn media(&self) -> Vec<Candidate> {
        let found = self.run(&ComMedia);
        self.check(&found, |_| true);
        for c in &found {
            assert!(matches!(c.target, Target::RegKey { .. }), "{c:#?}");
        }
        found
    }

    /// What COM-SHELLEX returns, sealed. Its candidates of an M4 place are checked ([`check`]).
    pub fn shellex(&self) -> Vec<Candidate> {
        let found = self.run(&ComShellex);
        self.check(&found, is_m4_location);
        found
    }

    /// Everything the three scanners return.
    pub fn everything(&self) -> Vec<Candidate> {
        let mut found = self.autoplay();
        found.extend(self.media());
        found.extend(self.shellex().into_iter().filter(is_m4_location));
        found
    }

    /// What every new item holds to, in every world: an action of the existing executor pairs, no
    /// structural container as a key, the `NewScanner` row mark, and never Safe nor ticked in any mode
    /// or baseline trust (I5).
    fn check(&self, found: &[Candidate], new: impl Fn(&Candidate) -> bool) {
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

/// Whether `c` is a candidate of an M4 place of COM-SHELLEX (stamped with its location).
pub fn is_m4_location(c: &Candidate) -> bool {
    c.evidence
        .iter()
        .any(|e| NewLocation::of(e) == Some(NewLocation::ComShellex))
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

/// Where a candidate is: the key of a key candidate, `key|name` for a value.
pub fn spot(c: &Candidate) -> String {
    match &c.target {
        Target::RegKey { path } => path.clone(),
        Target::RegValue { path, name } => value_spot(path, name),
        other => panic!("not a key or value: {other:?}"),
    }
}

/// The spot of value `name` of `key`.
pub fn value_spot(key: &str, name: &str) -> String {
    format!("{key}|{name}")
}

/// The candidate at `spot` ([`spot`]), if any (compared ignoring case).
pub fn find<'c>(found: &'c [Candidate], at: &str) -> Option<&'c Candidate> {
    found.iter().find(|c| spot(c).eq_ignore_ascii_case(at))
}

/// The candidate at `spot`; panics with the list when there is none.
pub fn get<'c>(found: &'c [Candidate], at: &str) -> &'c Candidate {
    find(found, at).unwrap_or_else(|| {
        let spots: Vec<String> = found.iter().map(spot).collect();
        panic!("no candidate at {at}; found {spots:#?}")
    })
}

/// Panics when there is a candidate at `at`.
pub fn assert_absent(found: &[Candidate], at: &str) {
    assert!(find(found, at).is_none(), "{at} offered: {found:#?}");
}

/// Whether `c` carries evidence of `kind` at `tier`.
pub fn has(c: &Candidate, kind: EvidenceKind, tier: Tier) -> bool {
    c.evidence.iter().any(|e| e.kind == kind && e.tier == tier)
}

/// Whether `c` carries evidence of `kind` at any tier.
pub fn has_kind(c: &Candidate, kind: EvidenceKind) -> bool {
    c.evidence.iter().any(|e| e.kind == kind)
}

/// Whether `c` carries positive Tier A evidence.
pub fn has_tier_a(c: &Candidate) -> bool {
    c.evidence.iter().any(|e| e.tier == Tier::A && e.weight > 0)
}

/// Whether `c` is Blocked in post mode, for a hard blocker.
pub fn is_blocked(c: &Candidate) -> bool {
    post(c).0 == Band::Blocked && c.has_hard_blocker()
}
