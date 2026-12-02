//! The world the M4-SCAN-X tests run in, built like `tests/m4com/world.rs` and `tests/fs_m4/world.rs`:
//! a fixture machine with drive `C:`, the interactive user `tester`, an app "Tunnelvision" whose
//! InstallRoot `C:\Program Files\Tunnelvision` is gone, another installed product, the shared data the
//! pipeline reads once, and the real policy that bands what the scanners return.

use std::collections::BTreeMap;

use purge_guard::canon::GuardEnv;
use purge_guard::deny::{DenyList, Exemptions};
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_index::ownership::OwnershipLimits;
use purge_model::{
    Action, AnchorKind, AnchorRef, Anchors, AppRef, Band, BaselineTrust, Candidate, EvidenceKind,
    ExeFile, FileTime, Fingerprint, FingerprintSchema, HarvestedToken, IdentitySnapshot, OsInfo,
    ProgramId, Root, RootKind, RootSource, ScanMode, SourceId, SourceTrust, SubtreeBaseline,
    Target, Tier, TimeWindow, VerifyGone, View,
};
use purge_policy::band::{PolicyCtx, TargetScope, decide, is_new_scanner_item};
use purge_scan::framework::{
    AppIdentityView, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits, Scanner,
};
use purge_scan::sys_defender::SysDefender;
use purge_scan::sys_network::SysNetwork;
use purge_scan::x_clickonce::XClickOnce;
use purge_scan::x_squirrel::XSquirrel;
use purge_scan::x_systidy::XSysTidy;
use purge_source::fixture::Fixture;
use purge_source::system::SystemSource;
use purge_source::types::{KnownFolder, RegData};

pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

/// The app's name, and its InstallRoot (gone after the uninstall).
pub const NAME: &str = "Tunnelvision";
pub const ROOT: &str = r"C:\Program Files\Tunnelvision";
pub const MAIN_EXE: &str = "TunnelVisionSvc.exe";
/// Another product, installed.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
pub const OTHER: &str = "Other Product";

/// The interactive user's folders.
pub const PROFILE: &str = r"C:\Users\tester";
pub const LOCAL: &str = r"C:\Users\tester\AppData\Local";

/// Times (FILETIME ticks).
pub const INSTALL: FileTime = FileTime(134_000_000_000_000_000);
pub const T_START: FileTime = FileTime(134_100_000_000_000_000);
pub const T_END: FileTime = FileTime(134_100_000_000_000_000 + 3_000_000_000);

/// A file of the app's (gone) InstallRoot.
pub fn app_file(name: &str) -> String {
    format!(r"{ROOT}\{name}")
}

/// The user's `Software`.
pub fn user_software() -> String {
    format!(r"HKU\{SID}\Software")
}

/// A harvested token.
pub fn token(text: &str) -> HarvestedToken {
    HarvestedToken {
        token: text.into(),
        source: SourceId("arp:DisplayName".into()),
    }
}

/// A machine-wide app, one admin-only InstallRoot that existed at harvest.
pub fn fingerprint() -> Fingerprint {
    Fingerprint {
        baseline_view: None,
        schema: FingerprintSchema,
        app: AppRef {
            program_id: ProgramId::machine(View::K64, NAME).unwrap(),
            display_name: NAME.into(),
        },
        identity: IdentitySnapshot {
            names: vec![NAME.into()],
            vendors: vec!["Vendor".into()],
            // The name's distinctive token, as the harvest stores it.
            tokens: vec!["tunnelvision".into()],
            mega_vendor: false,
        },
        roots: vec![root(ROOT, SourceTrust::AdminOnly)],
        exes: vec![ExeFile {
            path: app_file(MAIN_EXE),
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
        msi: Vec::new(),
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

/// An InstallRoot at `path`.
pub fn root(path: &str, trust: SourceTrust) -> Root {
    Root {
        path: path.into(),
        kind: RootKind::InstallRoot,
        source: RootSource::ArpInstallLocation,
        trust,
        volume_serial: Some(SERIAL),
        parent_existed: true,
    }
}

/// A per-user app: its root and every anchor of it are user-writable (Rule T, I9).
pub fn per_user_fingerprint(root_path: &str, exe: &str) -> Fingerprint {
    let mut fp = fingerprint();
    fp.app.program_id = ProgramId::user(SID, View::K64, NAME).unwrap();
    fp.roots = vec![root(root_path, SourceTrust::UserWritable)];
    fp.exes = vec![ExeFile {
        path: format!(r"{root_path}\{exe}"),
        main: true,
    }];
    fp
}

/// A fully attributed subtree record of `key`, without owner trouble.
pub fn subtree(key: &str) -> SubtreeBaseline {
    SubtreeBaseline {
        key: key.into(),
        values: Vec::new(),
        subkeys: Vec::new(),
        lwt: T_START,
        ti_owned: false,
        fully_attributed: true,
    }
}

/// A baseline of this Windows holding `keys`.
pub fn baseline(keys: &[&str]) -> BaselineView {
    let mut text = format!("#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\n");
    for key in keys {
        text.push_str(&format!("K\t{}\t0\t0\t0\n", key.replace('\\', "\\\\")));
    }
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

/// The machine after the uninstall: drive `C:`, Program Files without the app's folder, the other
/// product's folder, the user's profile, Windows' own programs, the machine's and the user's
/// `Software`.
pub fn machine() -> Fixture {
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(r"C:\Program Files (x86)")
        .dir(r"C:\ProgramData")
        .dir(OTHER_ROOT)
        .file(&format!(r"{OTHER_ROOT}\other.exe"), 10)
        .file(r"C:\Windows\notepad.exe", 10)
        .file(r"C:\Windows\System32\cmd.exe", 10)
        .dir(r"C:\Windows\SysWOW64")
        .dir(PROFILE)
        .dir(LOCAL)
        .dir(&format!(r"{PROFILE}\AppData\Roaming"))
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
        .env("ProgramFiles", r"C:\Program Files")
        .key(&user_software())
        .key(&format!(r"HKU\{SID}_Classes"))
        .key(r"HKLM\SOFTWARE\Classes")
        .build();
    fx.set_current_control_set(1);
    fx.set_msi_products(Some(Vec::new()));
    fx
}

/// Writes a named string value.
pub fn named(fx: &mut Fixture, key: &str, name: &str, data: &str) {
    fx.set_value(key, name, RegData::from_sz(data));
}

/// Writes a DWORD 0 value named `name` (how Defender lists an exclusion).
pub fn excluded(fx: &mut Fixture, key: &str, name: &str) {
    fx.set_value(key, name, RegData::from_dword(0));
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
    /// A world over `fixture` with the machine-wide app's fingerprint.
    pub fn new(fixture: Fixture) -> Self {
        Self::with(fixture, fingerprint())
    }

    /// [`World::new`] with another fingerprint, read as the pipeline reads it.
    pub fn with(fixture: Fixture, fp: Fingerprint) -> Self {
        let env = fixture.env().unwrap_or_default();
        Self {
            fixture,
            fp,
            baseline: Some(baseline(&[])),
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

    /// Reads the shared data as the pipeline does.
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

    /// Another installed app whose root is `root` and which has `anchors`, read again.
    pub fn other(mut self, root: &str, anchors: Vec<AnchorRef>) -> Self {
        self.other_apps = OtherApps::new(vec![OtherApp {
            name: OTHER.into(),
            roots: vec![root.into()],
            anchors,
            ..OtherApp::default()
        }]);
        self.ready()
    }

    /// Another installed app that claims `anchor` (of `kind`).
    pub fn claimed(self, kind: AnchorKind, anchor: &str) -> Self {
        self.other(
            OTHER_ROOT,
            vec![AnchorRef {
                kind,
                text: anchor.into(),
            }],
        )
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

    /// Runs `scanner` through the sealing driver, as the pipeline does, and checks every candidate
    /// ([`check`]).
    pub fn run(&self, scanner: &dyn Scanner) -> Vec<Candidate> {
        let app = AppIdentityView::from_fingerprint(&self.fp, &self.env);
        let found = self.ctx().run(scanner, &app);
        for c in &found {
            assert_eq!(c.scanner, scanner.id());
            assert!(c.decision.is_none(), "scanners never decide a band");
            check(self, c);
        }
        found
    }

    pub fn squirrel(&self) -> Vec<Candidate> {
        self.run(&XSquirrel)
    }

    pub fn clickonce(&self) -> Vec<Candidate> {
        self.run(&XClickOnce)
    }

    pub fn defender(&self) -> Vec<Candidate> {
        self.run(&SysDefender)
    }

    pub fn network(&self) -> Vec<Candidate> {
        self.run(&SysNetwork)
    }

    pub fn tidy(&self) -> Vec<Candidate> {
        self.run(&XSysTidy)
    }

    /// What all five return.
    pub fn everything(&self) -> Vec<Candidate> {
        let mut out = self.squirrel();
        out.extend(self.clickonce());
        out.extend(self.defender());
        out.extend(self.network());
        out.extend(self.tidy());
        out
    }
}

/// What every new item holds to, in every world: an action of the existing executor pairs, no
/// structural container as a key, the `NewScanner` row mark, and never Safe nor ticked in any mode,
/// baseline trust or verify-gone state, also with Tier A evidence added (I5). An offered (not
/// report-only) item passes the deny-list; a report-only one is never in a plan.
pub fn check(world: &World, c: &Candidate) {
    assert!(c.action.pairs_with(&c.target), "{c:#?}");
    assert!(
        matches!(
            c.action,
            Action::DeleteKey | Action::Quarantine | Action::ReportOnly
        ),
        "{c:#?}"
    );
    assert_eq!(
        purge_guard::containers::check(&c.target, &world.guard),
        None,
        "a container is never a candidate: {c:#?}"
    );
    assert!(is_new_scanner_item(c), "no NewScanner mark: {c:#?}");
    for candidate in [c.clone(), with_tier_a(c)] {
        for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
            for trust in [BaselineTrust::Exact, BaselineTrust::None] {
                for passed in [true, false] {
                    let d = decision(&candidate, mode, trust, passed);
                    assert_ne!(d.band, Band::Safe, "{mode:?} {trust:?} {passed}: {c:#?}");
                    assert!(!d.preselected, "{mode:?} {trust:?} {passed}: ticked {c:#?}");
                }
            }
        }
    }
    if c.action != Action::ReportOnly {
        assert_eq!(denied(world, c), None, "{c:#?}");
    }
}

/// `c` with in-scope, admin-only Tier A evidence added: the strongest its target can carry. For I5.
pub fn with_tier_a(c: &Candidate) -> Candidate {
    use purge_model::{Evidence, Scope};
    let mut c = c.clone();
    let (kind, scope) = match &c.target {
        Target::Path { .. } => (EvidenceKind::InsideInstallRoot, Scope::Path),
        Target::RegKey { .. } => (EvidenceKind::ProvenOwnedSkeleton, Scope::Key),
        _ => (EvidenceKind::InPreUninstallRefSnapshot, Scope::Value),
    };
    let e = Evidence::new(kind, scope, SourceTrust::AdminOnly, "test:tier-a").expect("a row");
    assert_eq!(e.tier, Tier::A);
    c.evidence.push(e);
    c
}

/// The scope the policy is told for `c`'s target.
pub fn scope_of(c: &Candidate) -> TargetScope {
    match &c.target {
        Target::Path { path } if path.to_ascii_lowercase().starts_with(r"c:\users\") => {
            TargetScope::PerUser
        }
        Target::Path { .. } => TargetScope::Machine,
        other => TargetScope::PerUser.or_machine_for(other),
    }
}

/// The policy's decision on `c`.
pub fn decision(
    c: &Candidate,
    mode: ScanMode,
    trust: BaselineTrust,
    passed: bool,
) -> purge_model::Decision {
    decide(
        c,
        &PolicyCtx {
            baseline_trust: trust,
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

/// The band and tick in post mode with an exact baseline and a passed verify-gone.
pub fn post(c: &Candidate) -> (Band, bool) {
    let d = decision(c, ScanMode::Post, BaselineTrust::Exact, true);
    (d.band, d.preselected)
}

/// The deny-list's verdict on `c`: `None` when the guard lets it through.
pub fn denied(world: &World, c: &Candidate) -> Option<String> {
    DenyList::compile(&world.guard).denying_rule(&c.target, &Exemptions::default())
}

/// Where a candidate is: a path, a key, or `key|name` for a value.
pub fn spot(c: &Candidate) -> String {
    match &c.target {
        Target::Path { path } | Target::RegKey { path } => path.clone(),
        Target::RegValue { path, name } => format!("{path}|{name}"),
        other => panic!("not a path, key or value: {other:?}"),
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

/// Whether every piece of `c`'s evidence says `key` = `value` in its detail.
pub fn says(c: &Candidate, key: &str, value: &str) -> bool {
    !c.evidence.is_empty()
        && c.evidence
            .iter()
            .all(|e| e.detail.get(key).is_some_and(|v| v == value))
}

/// Whether `c` is Blocked in post mode by a hard blocker.
pub fn is_blocked(c: &Candidate) -> bool {
    post(c).0 == Band::Blocked && c.has_hard_blocker()
}
