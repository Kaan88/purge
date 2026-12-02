//! The world the M4 file-scanner tests run in, built like `tests/privacy/world.rs`: a fixture machine
//! with drive `C:`, Windows' own folders and programs, the interactive user `tester`, an app whose
//! InstallRoot `C:\Program Files\App` is gone, another installed product, the shared data the pipeline
//! reads once, and the real policy that bands what the scanners return.

use std::collections::BTreeMap;
use std::sync::Mutex;

use purge_guard::canon::GuardEnv;
use purge_guard::deny::{DenyList, Exemptions};
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_index::ownership::{OwnershipLimits, pack_guid};
use purge_model::{
    Action, AnchorKind, AnchorRef, Anchors, AppRef, Band, BaselineTrust, Candidate, Category,
    Decision, Evidence, EvidenceKind, ExeFile, FileTime, Fingerprint, FingerprintSchema,
    IdentitySnapshot, InventoryEntry, MsiContext, MsiFacts, OsInfo, ProgramId, Root, RootKind,
    RootSource, ScanMode, Scope, SourceTrust, Target, Tier, TimeWindow, VerifyGone, View,
};
use purge_policy::band::{PolicyCtx, TargetScope, decide};
use purge_scan::framework::{
    AppIdentityView, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits, Scanner,
};
use purge_scan::fs_danglinglinks::FsDanglingLinks;
use purge_scan::fs_dotfiles::FsDotfiles;
use purge_scan::fs_installericons::FsInstallerIcons;
use purge_scan::fs_prefetch::FsPrefetch;
use purge_scan::fs_temp::FsTemp;
use purge_source::filesystem::FileSystemSource;
use purge_source::fixture::Fixture;
use purge_source::system::SystemSource;
use purge_source::types::{
    DirEntry, ExistsState, FileMeta, FileTimes, KnownFolder, ShortcutInfo, SourceError,
    SourceResult, VersionInfo, VolumeInfo,
};

pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

/// The app's InstallRoot, gone after the uninstall.
pub const ROOT: &str = r"C:\Program Files\App";
/// Another product, installed.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
pub const OTHER: &str = "Other Product";

/// The app's main exe, and an exe the other product ships too.
pub const MAIN_EXE: &str = "AppMain.exe";
pub const SHARED_EXE: &str = "Shared.exe";

/// The interactive user's folders.
pub const PROFILE: &str = r"C:\Users\tester";
pub const LOCAL: &str = r"C:\Users\tester\AppData\Local";
pub const TEMP: &str = r"C:\Users\tester\AppData\Local\Temp";
pub const USER_LINKS: &str = r"C:\Users\tester\AppData\Local\Microsoft\WinGet\Links";
pub const MACHINE_LINKS: &str = r"C:\Program Files\WinGet\Links";
pub const PREFETCH: &str = r"C:\Windows\Prefetch";
pub const INSTALLER: &str = r"C:\Windows\Installer";

/// The app's MSI product.
pub const PRODUCT: &str = "{A1B2C3D4-0000-4000-8000-00000000A001}";

/// Times: install, uninstall start and end (FILETIME ticks: 100 ns).
pub const MINUTE: u64 = 600_000_000;
pub const INSTALL: FileTime = FileTime(134_000_000_000_000_000);
pub const T_START: FileTime = FileTime(134_100_000_000_000_000);
pub const T_END: FileTime = FileTime(134_100_000_000_000_000 + 5 * MINUTE);

/// A time `minutes` after the uninstall started (negative: before).
pub fn at(minutes: i64) -> FileTime {
    FileTime(T_START.0.wrapping_add_signed(minutes * MINUTE as i64))
}

/// Times created and written at `created`.
pub fn times(created: FileTime) -> FileTimes {
    FileTimes {
        created: Some(created),
        modified: Some(created),
        accessed: None,
    }
}

/// A file of the app's (gone) InstallRoot.
pub fn app_file(name: &str) -> String {
    format!(r"{ROOT}\{name}")
}

/// The app's exe files: its main exe, `setup.exe`, and an exe the other product ships too.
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
        exes: [MAIN_EXE, "setup.exe", SHARED_EXE]
            .iter()
            .enumerate()
            .map(|(i, name)| ExeFile {
                path: app_file(name),
                main: i == 0,
            })
            .collect(),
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
        msi: vec![msi(PRODUCT)],
        burn: None,
        sys: Default::default(),
        os: OsInfo {
            edition: EDITION.into(),
            build: BUILD,
            ubr: UBR,
        },
        user_sid: SID.into(),
        window: TimeWindow {
            install_time: Some(INSTALL),
            t_start: Some(T_START),
            t_end: Some(T_END),
        },
        verify_gone: None,
        warnings: Vec::new(),
        trace: None,
    }
}

/// A machine-wide MSI product of the app.
pub fn msi(code: &str) -> MsiFacts {
    MsiFacts {
        product_code: code.into(),
        packed_code: pack_guid(code).expect("a GUID"),
        upgrade_code: None,
        context: MsiContext::Machine,
        user_sid: None,
        local_package: None,
        package_readable: true,
        components: Vec::new(),
        registry_rows: Vec::new(),
        services: Vec::new(),
        source_dirs: Vec::new(),
        custom_actions: 0,
        unresolved_rows: 0,
    }
}

/// An empty baseline of this Windows.
pub fn baseline() -> BaselineView {
    let text = format!("#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\n");
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

/// The machine after the uninstall: drive `C:`, Windows with a few programs of its own, the other
/// product's folder, the user's profile with an empty Temp, the Prefetch and Installer folders with
/// Windows' own files, the WinGet links folders, no MSI product installed.
pub fn machine() -> Fixture {
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(r"C:\Program Files (x86)")
        .dir(r"C:\ProgramData")
        .dir(OTHER_ROOT)
        .file(&format!(r"{OTHER_ROOT}\{SHARED_EXE}"), 10)
        .file(r"C:\Windows\notepad.exe", 10)
        .file(r"C:\Windows\System32\cmd.exe", 10)
        .file(r"C:\Windows\SysWOW64\cmd.exe", 10)
        .dir(PREFETCH)
        .file(&format!(r"{PREFETCH}\Layout.ini"), 10)
        .file(&format!(r"{PREFETCH}\AgAppLaunch.db"), 10)
        .file(&format!(r"{PREFETCH}\CMD.EXE-0BD30981.pf"), 10)
        .dir(INSTALLER)
        .dir(&format!(r"{INSTALLER}\$PatchCache$"))
        .file(&format!(r"{INSTALLER}\1a2b3c.msi"), 10)
        .dir(PROFILE)
        .dir(&format!(r"{PROFILE}\AppData\Roaming"))
        .dir(TEMP)
        .dir(USER_LINKS)
        .dir(MACHINE_LINKS)
        .known_folder(KnownFolder::Profile, PROFILE)
        .known_folder(KnownFolder::LocalAppData, LOCAL)
        .known_folder(
            KnownFolder::RoamingAppData,
            r"C:\Users\tester\AppData\Roaming",
        )
        .known_folder(KnownFolder::ProgramFiles, r"C:\Program Files")
        .known_folder(KnownFolder::ProgramFilesX86, r"C:\Program Files (x86)")
        .known_folder(KnownFolder::ProgramData, r"C:\ProgramData")
        .known_folder(KnownFolder::Windows, r"C:\Windows")
        .env("SystemRoot", r"C:\Windows")
        .env("USERPROFILE", PROFILE)
        .env("LOCALAPPDATA", LOCAL)
        .key(&format!(r"HKU\{SID}\Software"))
        .key(r"HKLM\SOFTWARE\Classes")
        .build();
    fx.set_current_control_set(1);
    fx.set_msi_products(Some(Vec::new()));
    fx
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
}

impl World {
    /// A world over `fixture` with the app's fingerprint, an empty baseline of this Windows and the
    /// other product (which ships `Shared.exe`); the shared data is read by [`World::ready`].
    pub fn new(fixture: Fixture) -> Self {
        let env = fixture.env().unwrap_or_default();
        Self {
            fixture,
            fp: fingerprint(),
            baseline: Some(baseline()),
            env,
            guard: GuardEnv::sample(),
            other_apps: OtherApps::new(vec![OtherApp {
                name: OTHER.into(),
                roots: vec![OTHER_ROOT.into()],
                anchors: vec![AnchorRef {
                    kind: AnchorKind::Exe,
                    text: format!(r"{OTHER_ROOT}\{SHARED_EXE}"),
                }],
                ..OtherApp::default()
            }]),
            ext: ScanExt::new(Default::default(), Default::default()),
            mode: ScanMode::Post,
        }
    }

    /// Reads the shared data as the pipeline does.
    pub fn ready(mut self) -> Self {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let inventory: &[InventoryEntry] = &[];
        self.ext = ScanExt::build(
            &self.fixture,
            &self.fixture,
            &self.fixture,
            &self.fp,
            &app,
            inventory,
            &[],
            None,
            OwnershipLimits::default(),
        );
        self
    }

    /// The context, reading the filesystem through `fs`.
    pub fn ctx_with<'a>(&'a self, fs: &'a dyn FileSystemSource) -> ScanCtx<'a> {
        ScanCtx {
            reg: &self.fixture,
            fs,
            sys: &self.fixture,
            fp: &self.fp,
            baseline: BaselineView::or_empty(self.baseline.as_ref()),
            mode: self.mode,
            verify_gone: Some(VerifyGone::new(true, true, true)),
            env: &self.env,
            guard: &self.guard,
            other_apps: &self.other_apps,
            limits: ScanLimits::default(),
            ext: &self.ext,
        }
    }

    /// Runs `scanner` through the sealing driver over `fs`, as the pipeline does.
    pub fn run_with(&self, scanner: &dyn Scanner, fs: &dyn FileSystemSource) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let found = self.ctx_with(fs).run(scanner, &app);
        for c in &found {
            assert_eq!(c.scanner, scanner.id());
            assert!(c.decision.is_none(), "scanners never decide a band");
        }
        found
    }

    /// Runs `scanner` through the sealing driver, as the pipeline does.
    pub fn run(&self, scanner: &dyn Scanner) -> Vec<Candidate> {
        self.run_with(scanner, &self.fixture)
    }

    pub fn prefetch(&self) -> Vec<Candidate> {
        self.run(&FsPrefetch)
    }

    pub fn temp(&self) -> Vec<Candidate> {
        self.run(&FsTemp)
    }

    pub fn dotfiles(&self) -> Vec<Candidate> {
        self.run(&FsDotfiles::default())
    }

    pub fn links(&self) -> Vec<Candidate> {
        self.run(&FsDanglingLinks)
    }

    pub fn icons(&self) -> Vec<Candidate> {
        self.run(&FsInstallerIcons)
    }

    /// What all five return.
    pub fn all(&self) -> Vec<Candidate> {
        let mut out = self.prefetch();
        out.extend(self.temp());
        out.extend(self.dotfiles());
        out.extend(self.links());
        out.extend(self.icons());
        out
    }
}

/// The five scanners of the package.
pub fn scanners() -> Vec<Box<dyn Scanner>> {
    vec![
        Box::new(FsPrefetch),
        Box::new(FsTemp),
        Box::new(FsDotfiles::default()),
        Box::new(FsDanglingLinks),
        Box::new(FsInstallerIcons),
    ]
}

/// Whether a path target is machine-wide or the user's, as the broker classifies it.
pub fn scope_of(c: &Candidate) -> TargetScope {
    match &c.target {
        Target::Path { path } if path.to_ascii_lowercase().starts_with(r"c:\users\") => {
            TargetScope::PerUser
        }
        _ => TargetScope::Machine,
    }
}

/// The policy's decision on `c` in `mode`, with verify-gone passed or not.
pub fn decision(c: &Candidate, mode: ScanMode, passed: bool) -> Decision {
    decide(
        c,
        &PolicyCtx {
            baseline_trust: BaselineTrust::Exact,
            mode,
            verify_gone: if passed {
                VerifyGone::new(true, true, true)
            } else {
                VerifyGone::new(false, false, false)
            },
            target_scope: scope_of(c),
        },
    )
}

/// The band after a passed verify-gone in a post scan.
pub fn band(c: &Candidate) -> Band {
    decision(c, ScanMode::Post, true).band
}

/// `c` with in-scope Tier A evidence added (`InsideInstallRoot` or, for a path that cannot have it,
/// `UninstallerArtifact`), admin-only: the strongest a path candidate can carry. For I5.
pub fn with_tier_a(c: &Candidate) -> Candidate {
    let mut c = c.clone();
    for kind in [
        EvidenceKind::InsideInstallRoot,
        EvidenceKind::UninstallerArtifact,
    ] {
        let e = Evidence::new(kind, Scope::Path, SourceTrust::AdminOnly, "test:tier-a")
            .expect("a path-scope row");
        assert_eq!(e.tier, Tier::A);
        c.evidence.push(e);
    }
    c
}

/// The deny-list's verdict on an offered (not report-only) candidate: `None` when the guard lets it
/// through.
pub fn denied(world: &World, c: &Candidate) -> Option<String> {
    DenyList::compile(&world.guard).denying_rule(&c.target, &Exemptions::default())
}

/// Where a candidate is.
pub fn spot(c: &Candidate) -> String {
    match &c.target {
        Target::Path { path } => path.clone(),
        other => panic!("not a path: {other:?}"),
    }
}

/// The spots of all candidates.
pub fn spots(found: &[Candidate]) -> Vec<String> {
    found.iter().map(spot).collect()
}

/// The candidate at `at`; panics with the list when there is none.
pub fn get<'c>(found: &'c [Candidate], at: &str) -> &'c Candidate {
    found
        .iter()
        .find(|c| spot(c).eq_ignore_ascii_case(at))
        .unwrap_or_else(|| panic!("no candidate at {at}; found {:#?}", spots(found)))
}

/// Whether `c` carries evidence of `kind` at `tier`.
pub fn has(c: &Candidate, kind: EvidenceKind, tier: Tier) -> bool {
    c.evidence.iter().any(|e| e.kind == kind && e.tier == tier)
}

/// The common facts of every candidate of the package: undecided, the scanner's action and category,
/// never Safe, never ticked, in every mode, with or without a passed verify-gone; marked as new
/// (`NewScanner` row mark); and Likely and unticked even with Tier A evidence added (I5).
pub fn never_safe_or_ticked(c: &Candidate) {
    assert!(
        purge_policy::band::is_new_scanner_item(c),
        "{}: no NewScanner mark",
        spot(c)
    );
    for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
        for passed in [true, false] {
            for candidate in [c.clone(), with_tier_a(c)] {
                let d = decision(&candidate, mode, passed);
                assert_ne!(d.band, Band::Safe, "{} {mode:?} {passed}", spot(c));
                assert!(!d.preselected, "{} {mode:?} {passed}", spot(c));
            }
        }
    }
    let strong = decision(&with_tier_a(c), ScanMode::Post, true);
    assert!(
        matches!(strong.band, Band::Likely | Band::Blocked),
        "{}: {:?}",
        spot(c),
        strong.band
    );
    if c.action == Action::ReportOnly {
        assert_ne!(band(c), Band::Safe);
    }
    if c.category == Category::UserData {
        assert!(c.blockers.contains(&purge_model::Blocker::UserData));
    }
}

/// A filesystem source that passes everything to a fixture and records every path it was asked about,
/// with the call. For the "a link is never followed" check.
pub struct Recording<'f> {
    pub inner: &'f Fixture,
    pub calls: Mutex<Vec<(&'static str, String)>>,
}

impl<'f> Recording<'f> {
    pub fn new(inner: &'f Fixture) -> Self {
        Self {
            inner,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn note(&self, call: &'static str, path: &str) {
        self.calls.lock().unwrap().push((call, path.to_owned()));
    }

    /// Every call made on a path at or below `dir` (compared ignoring case).
    pub fn touching(&self, dir: &str) -> Vec<(&'static str, String)> {
        let dir = dir.to_ascii_lowercase();
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| {
                let p = p.to_ascii_lowercase();
                p == dir || p.starts_with(&format!("{dir}\\"))
            })
            .cloned()
            .collect()
    }
}

impl FileSystemSource for Recording<'_> {
    fn metadata(&self, path: &str) -> SourceResult<FileMeta> {
        self.note("metadata", path);
        self.inner.metadata(path)
    }
    fn list_dir(&self, path: &str) -> SourceResult<Vec<DirEntry>> {
        self.note("list_dir", path);
        self.inner.list_dir(path)
    }
    fn exists(&self, path: &str) -> ExistsState {
        self.note("exists", path);
        self.inner.exists(path)
    }
    fn read_bytes(&self, path: &str, max: usize) -> SourceResult<Vec<u8>> {
        self.note("read_bytes", path);
        self.inner.read_bytes(path, max)
    }
    fn long_path(&self, path: &str) -> SourceResult<String> {
        self.note("long_path", path);
        self.inner.long_path(path)
    }
    fn volume_info(&self, path: &str) -> SourceResult<VolumeInfo> {
        self.note("volume_info", path);
        self.inner.volume_info(path)
    }
    fn version_info(&self, path: &str) -> SourceResult<Option<VersionInfo>> {
        self.note("version_info", path);
        self.inner.version_info(path)
    }
    fn signer_cn(&self, path: &str) -> SourceResult<Option<String>> {
        self.note("signer_cn", path);
        self.inner.signer_cn(path)
    }
    fn read_shortcut(&self, path: &str) -> SourceResult<ShortcutInfo> {
        self.note("read_shortcut", path);
        self.inner.read_shortcut(path)
    }
    fn is_admin_only_writable(&self, path: &str) -> SourceResult<bool> {
        self.note("is_admin_only_writable", path);
        self.inner.is_admin_only_writable(path)
    }
    fn is_admin_only_executable(&self, path: &str) -> SourceResult<bool> {
        self.note("is_admin_only_executable", path);
        self.inner.is_admin_only_executable(path)
    }
}

/// A filesystem source over a fixture in which the files of `locked` refuse to open (a sharing
/// violation, as Windows answers for a file another program holds open exclusively).
pub struct Locking<'f> {
    pub inner: &'f Fixture,
    pub locked: Vec<String>,
}

impl Locking<'_> {
    fn is_locked(&self, path: &str) -> bool {
        self.locked.iter().any(|l| l.eq_ignore_ascii_case(path))
    }
}

impl FileSystemSource for Locking<'_> {
    fn metadata(&self, path: &str) -> SourceResult<FileMeta> {
        self.inner.metadata(path)
    }
    fn list_dir(&self, path: &str) -> SourceResult<Vec<DirEntry>> {
        self.inner.list_dir(path)
    }
    fn exists(&self, path: &str) -> ExistsState {
        self.inner.exists(path)
    }
    fn read_bytes(&self, path: &str, max: usize) -> SourceResult<Vec<u8>> {
        if self.is_locked(path) {
            return Err(SourceError::Other(32));
        }
        self.inner.read_bytes(path, max)
    }
    fn long_path(&self, path: &str) -> SourceResult<String> {
        self.inner.long_path(path)
    }
    fn volume_info(&self, path: &str) -> SourceResult<VolumeInfo> {
        self.inner.volume_info(path)
    }
    fn version_info(&self, path: &str) -> SourceResult<Option<VersionInfo>> {
        self.inner.version_info(path)
    }
    fn signer_cn(&self, path: &str) -> SourceResult<Option<String>> {
        self.inner.signer_cn(path)
    }
    fn read_shortcut(&self, path: &str) -> SourceResult<ShortcutInfo> {
        self.inner.read_shortcut(path)
    }
    fn is_admin_only_writable(&self, path: &str) -> SourceResult<bool> {
        self.inner.is_admin_only_writable(path)
    }
    fn is_admin_only_executable(&self, path: &str) -> SourceResult<bool> {
        self.inner.is_admin_only_executable(path)
    }
}
