//! The world the probe tests run in, built like `tests/fs_m4/world.rs`: a fixture machine with drive
//! `C:`, the interactive user `tester` (and a second account `bob`), the app "Quillstone" of vendor
//! Acme whose InstallRoot `C:\Program Files\Quillstone` still holds a plugin folder, another installed
//! product, and the guard, policy and plan that every candidate goes through.

use std::collections::BTreeMap;

use purge_guard::canon::{GuardEnv, OtherAppRoot, ProfileEnv};
use purge_guard::deny::DenyList;
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_model::agent::{PlaceSegment, Probe, ProbeBase, ProbeKind, ProbeReason, RedactEnv};
use purge_model::{
    AnchorKind, AnchorRef, Anchors, AppRef, Candidate, FileTime, Fingerprint, FingerprintSchema,
    HarvestedToken, IdentitySnapshot, InnoRecord, InnoRecordKind, OsInfo, PlaceToken, ProgramId,
    Root, RootKind, RootSource, ScanMode, SourceId, SourceTrust, Target, TimeWindow, VerifyGone,
    View,
};
use purge_plan::decide::{DecideCtx, decide};
use purge_scan::framework::{AppIdentityView, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits};
use purge_scan::fs_appdata::FsAppData;
use purge_scan::probe::{ProbeEnv, ProbeOutcome, evaluate, evaluate_all};
use purge_source::fixture::Fixture;
use purge_source::system::SystemSource;
use purge_source::types::{FileTimes, KnownFolder};

pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const BOB_SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

pub const PROFILE: &str = r"C:\Users\tester";
pub const ROAMING: &str = r"C:\Users\tester\AppData\Roaming";
pub const LOCAL: &str = r"C:\Users\tester\AppData\Local";
pub const BOB: &str = r"C:\Users\bob";

/// The app's InstallRoot; it survived the uninstall with a plugin folder in it.
pub const ROOT: &str = r"C:\Program Files\Quillstone";
pub const PLUGINS: &str = r"C:\Program Files\Quillstone\plugins";
/// Another installed product.
pub const OTHER_ROOT: &str = r"C:\Program Files\Other";
pub const OTHER: &str = "Other Product";

/// `%APPDATA%\Acme\Quillstone`: FS-APPDATA lists it (`<Vendor>\<Product>`).
pub const PROFILE_DIR: &str = r"C:\Users\tester\AppData\Roaming\Acme\Quillstone";
/// `%LOCALAPPDATA%\acmenotes-7f3a`: named exactly like a harvested token.
pub const TOKEN: &str = "acmenotes-7f3a";
pub const TOKEN_DIR: &str = r"C:\Users\tester\AppData\Local\acmenotes-7f3a";
/// An existing folder nothing ties to the app.
pub const UNRELATED: &str = r"C:\Users\tester\AppData\Roaming\Unrelated";
/// A junction in the user's profile that leads into bob's.
pub const JUNCTION: &str = r"C:\Users\tester\AppData\Roaming\Shared";
/// The app's own settings key: the installer's log records creating it.
pub const KEY: &str = r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Quillstone";
/// A machine key named after the app and nothing else.
pub const NAMED_KEY: &str = r"HKLM\SOFTWARE\Quillstone";
/// A machine key named after the app that the baseline of this Windows holds.
pub const BASELINE_KEY: &str = r"HKLM\SOFTWARE\WOW6432Node\Quillstone";

/// Times: install, uninstall start and end (FILETIME ticks).
pub const MINUTE: u64 = 600_000_000;
pub const INSTALL: FileTime = FileTime(134_000_000_000_000_000);
pub const T_START: FileTime = FileTime(134_100_000_000_000_000);
pub const T_END: FileTime = FileTime(134_100_000_000_000_000 + 5 * MINUTE);

pub fn fingerprint() -> Fingerprint {
    Fingerprint {
        baseline_view: None,
        schema: FingerprintSchema,
        app: AppRef {
            program_id: ProgramId::machine(View::K64, "Quillstone").unwrap(),
            display_name: "Quillstone".into(),
        },
        identity: IdentitySnapshot {
            names: vec!["Quillstone".into()],
            vendors: vec!["Acme".into()],
            tokens: vec!["quillstone".into()],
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
        exes: Vec::new(),
        outside_root_files: Vec::new(),
        uninstallers: Vec::new(),
        older_keys: Vec::new(),
        anchors: Anchors::default(),
        tokens: vec![HarvestedToken {
            token: TOKEN.into(),
            source: SourceId("arp:test".into()),
        }],
        inno: vec![InnoRecord {
            kind: InnoRecordKind::RegDeleteEntireKey,
            target: Target::RegKey { path: KEY.into() },
            view: Some(View::K64),
            user_hive: true,
            existed_before: false,
            shared: false,
            key_create: true,
        }],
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
        trace: None,
        warnings: Vec::new(),
    }
}

/// The baseline of this Windows: it holds [`BASELINE_KEY`].
pub fn baseline() -> BaselineView {
    let text = format!(
        "#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\nK\t{}\t0\t0\t0\n",
        BASELINE_KEY.replace('\\', "\\\\")
    );
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

fn created(at: FileTime) -> FileTimes {
    FileTimes {
        created: Some(at),
        modified: Some(at),
        accessed: None,
    }
}

/// The machine after the uninstall.
pub fn machine() -> Fixture {
    let during = FileTime(INSTALL.0 + 10 * MINUTE);
    let mut fx = Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(r"C:\Program Files (x86)")
        .dir(r"C:\ProgramData")
        .dir(r"C:\Windows")
        .file(r"C:\Windows\notepad.exe", 10)
        .dir(ROOT)
        .dir(PLUGINS)
        .file(&format!(r"{PLUGINS}\spell.dll"), 100)
        .dir(OTHER_ROOT)
        .file(&format!(r"{OTHER_ROOT}\other.exe"), 10)
        .dir(PROFILE)
        .dir(ROAMING)
        .dir(LOCAL)
        .dir(r"C:\Users\tester\AppData\Roaming\Acme")
        .dir(PROFILE_DIR)
        .file(&format!(r"{PROFILE_DIR}\notes.db"), 4096)
        .dir(TOKEN_DIR)
        .times(TOKEN_DIR, created(during))
        .file(&format!(r"{TOKEN_DIR}\state.json"), 10)
        .dir(UNRELATED)
        .file(&format!(r"{UNRELATED}\file.txt"), 10)
        .file(r"C:\Users\tester\AppData\Roaming\Quillstone.txt", 10)
        .reparse_dir(JUNCTION, 0xA000_0003)
        .dir(BOB)
        .dir(r"C:\Users\bob\AppData\Roaming\Quillstone")
        .known_folder(KnownFolder::Profile, PROFILE)
        .known_folder(KnownFolder::LocalAppData, LOCAL)
        .known_folder(KnownFolder::RoamingAppData, ROAMING)
        .known_folder(KnownFolder::ProgramFiles, r"C:\Program Files")
        .known_folder(KnownFolder::ProgramFilesX86, r"C:\Program Files (x86)")
        .known_folder(KnownFolder::ProgramData, r"C:\ProgramData")
        .known_folder(KnownFolder::Windows, r"C:\Windows")
        .env("SystemRoot", r"C:\Windows")
        .env("USERPROFILE", PROFILE)
        .env("APPDATA", ROAMING)
        .env("LOCALAPPDATA", LOCAL)
        .key(&format!(r"HKU\{SID}\Software"))
        .key(KEY)
        .sz(KEY, "Theme", "dark")
        .key(NAMED_KEY)
        .sz(NAMED_KEY, "Version", "1.0")
        .key(r"HKLM\SOFTWARE\WOW6432Node")
        .key(BASELINE_KEY)
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        .key(r"HKLM\SOFTWARE\Classes")
        .key_lwt(KEY, INSTALL.0 + 10 * MINUTE)
        .key_lwt(NAMED_KEY, INSTALL.0 + 10 * MINUTE)
        .key_lwt(BASELINE_KEY, INSTALL.0 + 10 * MINUTE)
        .build();
    fx.set_current_control_set(1);
    fx.set_msi_products(Some(Vec::new()));
    fx
}

/// The guard's layout: the sample, with bob's profile and the other product's root.
pub fn guard() -> GuardEnv {
    let mut guard = GuardEnv::sample();
    guard.profiles.push(ProfileEnv {
        sid: BOB_SID.into(),
        root: BOB.into(),
        appdata: format!(r"{BOB}\AppData\Roaming"),
        local_appdata: format!(r"{BOB}\AppData\Local"),
        known_folders: Vec::new(),
        user_content_folders: Vec::new(),
    });
    guard.other_app_roots.push(OtherAppRoot {
        app: OTHER.into(),
        path: OTHER_ROOT.into(),
    });
    guard
}

/// Everything a [`ScanCtx`] and a [`ProbeEnv`] borrow.
pub struct World {
    pub fixture: Fixture,
    pub fp: Fingerprint,
    pub baseline: BaselineView,
    pub env: BTreeMap<String, String>,
    pub guard: GuardEnv,
    pub deny: DenyList,
    pub other_apps: OtherApps,
    pub ext: ScanExt,
    pub redact: RedactEnv,
    pub verify_gone: VerifyGone,
    pub mode: ScanMode,
}

impl World {
    pub fn new() -> Self {
        Self::over(machine())
    }

    pub fn over(fixture: Fixture) -> Self {
        let env = fixture.env().unwrap_or_default();
        let guard = guard();
        Self {
            fixture,
            fp: fingerprint(),
            baseline: baseline(),
            env,
            deny: DenyList::compile(&guard),
            guard,
            other_apps: OtherApps::new(vec![OtherApp {
                name: OTHER.into(),
                roots: vec![OTHER_ROOT.into()],
                anchors: vec![AnchorRef {
                    kind: AnchorKind::Exe,
                    text: format!(r"{OTHER_ROOT}\other.exe"),
                }],
                ..OtherApp::default()
            }]),
            ext: ScanExt::new(Default::default(), Default::default()),
            redact: RedactEnv::sample(),
            verify_gone: VerifyGone::new(true, true, true),
            mode: ScanMode::Post,
        }
    }

    pub fn app(&self) -> AppIdentityView {
        AppIdentityView::from_fingerprint(&self.fp, &self.env)
    }

    pub fn ctx(&self) -> ScanCtx<'_> {
        ScanCtx {
            reg: &self.fixture,
            fs: &self.fixture,
            sys: &self.fixture,
            fp: &self.fp,
            baseline: &self.baseline,
            mode: self.mode,
            verify_gone: Some(self.verify_gone),
            env: &self.env,
            guard: &self.guard,
            other_apps: &self.other_apps,
            limits: ScanLimits::default(),
            ext: &self.ext,
        }
    }

    /// What FS-APPDATA lists in this world, through the sealing driver.
    pub fn appdata(&self) -> Vec<Candidate> {
        self.ctx().run(&FsAppData, &self.app())
    }

    /// One probe evaluated against the scan's list `listed`.
    pub fn probe(&self, probe: &Probe, listed: &[Candidate]) -> ProbeOutcome {
        let ctx = self.ctx();
        let app = self.app();
        let env = ProbeEnv {
            scan: &ctx,
            app: &app,
            redact: &self.redact,
            deny: &self.deny,
            listed,
        };
        evaluate(&env, probe)
    }

    /// The probes of one call evaluated against `listed`.
    pub fn probes(&self, probes: &[Probe], listed: &[Candidate]) -> Vec<(u8, ProbeOutcome)> {
        let ctx = self.ctx();
        let app = self.app();
        let env = ProbeEnv {
            scan: &ctx,
            app: &app,
            redact: &self.redact,
            deny: &self.deny,
            listed,
        };
        evaluate_all(&env, probes)
    }

    /// `purge_plan::decide` over the scan's list and `added`, as the broker runs it; the decided
    /// candidates in order.
    pub fn decide(&self, listed: &[Candidate], added: &[Candidate]) -> Vec<Candidate> {
        let mut ctx = DecideCtx::new(&self.deny, self.mode, self.verify_gone);
        ctx.user_sid = Some(SID);
        let all: Vec<Candidate> = listed.iter().chain(added).cloned().collect();
        decide(all, &ctx)
    }
}

/// A probe with segments that pass the [`PlaceSegment`] rules.
pub fn probe(id: u8, kind: ProbeKind, base: PlaceToken, rest: &[&str]) -> Probe {
    Probe {
        id,
        kind,
        base: ProbeBase::new(base).expect("a real base"),
        rest: rest
            .iter()
            .map(|s| s.parse::<PlaceSegment>().expect("a plain segment"))
            .collect(),
        reason: ProbeReason::NamedAfterApp,
    }
}

pub fn dir(id: u8, base: PlaceToken, rest: &[&str]) -> Probe {
    probe(id, ProbeKind::Dir, base, rest)
}

pub fn key(id: u8, base: PlaceToken, rest: &[&str]) -> Probe {
    probe(id, ProbeKind::Key, base, rest)
}
