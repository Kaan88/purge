//! The world the X-KB tests run in: a fixture machine with drive `C:` and the sample profile
//! (`C:\Users\tester`), an app the test names, the shared data the pipeline reads once, the
//! knowledge packs of the scan, and the policy that bands what comes out. Built like
//! `tests/privacy/world.rs`; the catalog is run as the pipeline runs it (`ScanCtx::run` per scanner,
//! then `x_kb::settle`).

use std::collections::BTreeMap;

use purge_guard::canon::GuardEnv;
use purge_index::baseline::Baseline;
use purge_index::baseline_view::BaselineView;
use purge_index::ownership::OwnershipLimits;
use purge_kb::{PackSet, ShippedPack};
use purge_model::{
    Action, Anchors, AppRef, Band, BaselineTrust, Candidate, Category, Evidence, EvidenceKind,
    Fingerprint, FingerprintSchema, Harm, HarvestedToken, IdentitySnapshot, Origin, OsInfo,
    ProgramId, Reversibility, ScanMode, Scope, SourceTrust, Target, TimeWindow, VerifyGone, View,
};
use purge_policy::band::{PolicyCtx, TargetScope, decide};
use purge_scan::catalog::all_scanners;
use purge_scan::framework::{AppIdentityView, OtherApp, OtherApps, ScanCtx, ScanExt, ScanLimits};
use purge_scan::x_kb::{self, XKb};
use purge_source::fixture::{Fixture, FixtureBuilder};
use purge_source::types::KnownFolder;

/// The interactive user (the fingerprint's user).
pub const SID: &str = GuardEnv::SAMPLE_SID;
pub const EDITION: &str = "Professional";
pub const BUILD: u32 = 26340;
pub const UBR: u32 = 9882;
pub const SERIAL: u32 = 0x1234_5678;

pub const PROFILE: &str = r"C:\Users\tester";
pub const ROAMING: &str = r"C:\Users\tester\AppData\Roaming";
pub const LOCAL: &str = r"C:\Users\tester\AppData\Local";

/// Firefox's install hash in the tests, and a second install's (Firefox ESR's, say).
pub const HASH: &str = "308046B0AF4A39CB";
pub const OTHER_HASH: &str = "6F193CCC56814779";
/// Firefox's update root (a fixed name of Mozilla's updater).
pub const MOZ_UPDATE_ROOT: &str = r"C:\ProgramData\Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38";

/// `ROOT\updates`.
pub fn updates() -> String {
    format!(r"{MOZ_UPDATE_ROOT}\updates")
}

/// `ROOT\updates\<hash>`.
pub fn updates_of(hash: &str) -> String {
    format!(r"{MOZ_UPDATE_ROOT}\updates\{hash}")
}

/// `%APPDATA%\Mozilla\Firefox`.
pub fn ff_roaming() -> String {
    format!(r"{ROAMING}\Mozilla\Firefox")
}

/// A machine-wide app named `name` by `vendors`, gone after its uninstall, with `tokens` harvested.
pub fn app(name: &str, vendors: &[&str], tokens: &[&str]) -> Fingerprint {
    Fingerprint {
        baseline_view: None,
        schema: FingerprintSchema,
        app: AppRef {
            program_id: ProgramId::machine(View::K64, name).expect("a program id"),
            display_name: name.into(),
        },
        identity: IdentitySnapshot {
            names: vec![name.into()],
            vendors: vendors.iter().map(|v| (*v).to_owned()).collect(),
            tokens: Vec::new(),
            mega_vendor: false,
        },
        roots: Vec::new(),
        exes: Vec::new(),
        outside_root_files: Vec::new(),
        uninstallers: Vec::new(),
        older_keys: Vec::new(),
        anchors: Anchors::default(),
        tokens: tokens
            .iter()
            .map(|t| HarvestedToken {
                token: (*t).to_owned(),
                source: "arp:key".into(),
            })
            .collect(),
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

/// Firefox as the harvest records it.
pub fn firefox() -> Fingerprint {
    app(
        "Mozilla Firefox (x64 en-US)",
        &["Mozilla", "Mozilla Corporation"],
        &[HASH],
    )
}

/// The same app installed for one user (its Uninstall key in the user's hive: user-writable).
pub fn per_user(mut fp: Fingerprint) -> Fingerprint {
    let name = fp.app.program_id.key_name().to_owned();
    fp.app.program_id = format!("HKU:{SID}|64|{name}")
        .parse()
        .expect("a per-user program id");
    fp
}

/// An empty baseline of this Windows.
pub fn baseline() -> BaselineView {
    let text = format!("#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\n");
    BaselineView::exact(Baseline::from_bytes(text.as_bytes()).expect("the baseline parses"))
}

/// The machine: drive `C:`, the sample profile's folders, the user's hives.
pub fn machine() -> FixtureBuilder {
    Fixture::builder()
        .os(EDITION, BUILD, UBR)
        .user_sid(SID)
        .volume(r"C:\", Some(SERIAL), true, "NTFS")
        .dir(r"C:\Program Files")
        .dir(r"C:\ProgramData")
        .dir(PROFILE)
        .dir(ROAMING)
        .dir(LOCAL)
        .known_folder(KnownFolder::ProgramFiles, r"C:\Program Files")
        .known_folder(KnownFolder::ProgramFilesX86, r"C:\Program Files (x86)")
        .known_folder(KnownFolder::ProgramData, r"C:\ProgramData")
        .known_folder(KnownFolder::Windows, r"C:\Windows")
        .known_folder(KnownFolder::System, r"C:\Windows\System32")
        .known_folder(KnownFolder::LocalAppData, LOCAL)
        .known_folder(KnownFolder::RoamingAppData, ROAMING)
        .known_folder(KnownFolder::Profile, PROFILE)
        .key(&format!(r"HKU\{SID}\Software"))
        .key(&format!(r"HKU\{SID}_Classes"))
        .key(r"HKLM\SOFTWARE\Classes")
}

/// Firefox after its uninstall: its update folder with this install's and another install's
/// update directory, the profile store with one profile, the local cache folder.
pub fn firefox_machine() -> FixtureBuilder {
    machine()
        .dir(MOZ_UPDATE_ROOT)
        .dir(&updates())
        .file(&format!(r"{}\update.status", updates_of(HASH)), 10)
        .file(&format!(r"{}\update.status", updates_of(OTHER_HASH)), 10)
        .dir(&format!(r"{ROAMING}\Mozilla"))
        .file(&format!(r"{}\profiles.ini", ff_roaming()), 100)
        .file(&format!(r"{}\installs.ini", ff_roaming()), 100)
        .file(
            &format!(
                r"{}\Profiles\abcd1234.default-release\places.sqlite",
                ff_roaming()
            ),
            1000,
        )
        .file(
            &format!(r"{LOCAL}\Mozilla\Firefox\Profiles\abcd1234.default-release\cache2\x"),
            10,
        )
}

/// A pack set of `jsons`, compiled and linted as the shipped set is.
pub fn packs(jsons: &[&'static str]) -> &'static PackSet {
    let files: Vec<ShippedPack> = jsons
        .iter()
        .enumerate()
        .map(|(i, json)| ShippedPack {
            file: Box::leak(format!("t{i}.json").into_boxed_str()),
            json,
        })
        .collect();
    let files: &'static [ShippedPack] = Box::leak(files.into_boxed_slice());
    Box::leak(Box::new(
        PackSet::compiled(files).unwrap_or_else(|e| panic!("{e}")),
    ))
}

/// The shipped set.
pub fn shipped() -> &'static PackSet {
    PackSet::shipped().unwrap_or_else(|e| panic!("{e}"))
}

/// Everything a [`ScanCtx`] borrows.
pub struct World {
    pub fixture: Fixture,
    pub fp: Fingerprint,
    pub env: BTreeMap<String, String>,
    pub guard: GuardEnv,
    pub other_apps: OtherApps,
    pub ext: ScanExt,
    pub baseline: BaselineView,
    pub mode: ScanMode,
    pub verify_gone: Option<VerifyGone>,
}

impl World {
    /// A world over `fixture` for `fp`'s app with `packs`, another installed product in
    /// `C:\Program Files\Other`, post mode after a passed verify-gone.
    pub fn new(fixture: Fixture, fp: Fingerprint, packs: Option<&'static PackSet>) -> Self {
        let mut env = BTreeMap::new();
        env.insert("LOCALAPPDATA".to_owned(), LOCAL.to_owned());
        env.insert("APPDATA".to_owned(), ROAMING.to_owned());
        env.insert("USERPROFILE".to_owned(), PROFILE.to_owned());
        env.insert("PROGRAMDATA".to_owned(), r"C:\ProgramData".to_owned());
        let app = AppIdentityView::from_fingerprint(&fp, &env);
        let ext = ScanExt::build(
            &fixture,
            &fixture,
            &fixture,
            &fp,
            &app,
            &[],
            &[],
            None,
            OwnershipLimits::default(),
        );
        if let Some(set) = packs {
            assert!(ext.set_packs(set));
        }
        Self {
            fixture,
            fp,
            env,
            guard: GuardEnv::sample(),
            other_apps: OtherApps::new(vec![OtherApp {
                name: "Other Product".into(),
                roots: vec![r"C:\Program Files\Other".into()],
                ..OtherApp::default()
            }]),
            ext,
            baseline: baseline(),
            mode: ScanMode::Post,
            verify_gone: Some(VerifyGone::new(true, true, true)),
        }
    }

    /// The same world with other installed apps `apps`.
    pub fn with_other_apps(mut self, apps: Vec<OtherApp>) -> Self {
        self.other_apps = OtherApps::new(apps);
        self
    }

    pub fn ctx(&self) -> ScanCtx<'_> {
        ScanCtx {
            reg: &self.fixture,
            fs: &self.fixture,
            sys: &self.fixture,
            fp: &self.fp,
            baseline: &self.baseline,
            mode: self.mode,
            verify_gone: self.verify_gone,
            env: &self.env,
            guard: &self.guard,
            other_apps: &self.other_apps,
            limits: ScanLimits::default(),
            ext: &self.ext,
        }
    }

    fn app(&self) -> AppIdentityView {
        x_kb::with_pack_aliases(
            AppIdentityView::from_fingerprint(&self.fp, &self.env),
            self.ext.packs(),
            &self.fp,
        )
    }

    /// What X-KB alone returns through the sealing driver.
    pub fn x_kb(&self) -> Vec<Candidate> {
        let found = self.ctx().run(&XKb, &self.app());
        for c in &found {
            assert_eq!(c.scanner, x_kb::ID);
            assert!(c.decision.is_none(), "scanners never decide a band");
        }
        found
    }

    /// `extra` (candidates of other scanners, made by hand) and X-KB's, after the pass over every
    /// candidate, as the pipeline runs it.
    pub fn settled(&self, extra: Vec<Candidate>) -> Vec<Candidate> {
        let mut all = extra;
        all.extend(self.x_kb());
        x_kb::settle(&self.ctx(), &mut all);
        all
    }

    /// The whole catalog, then the pass, as the pipeline runs it.
    pub fn catalog(&self) -> Vec<Candidate> {
        let app = self.app();
        let ctx = self.ctx();
        let mut all = Vec::new();
        for scanner in all_scanners() {
            all.extend(ctx.run(scanner.as_ref(), &app));
        }
        x_kb::settle(&ctx, &mut all);
        all
    }
}

/// The scope of `c`'s target as the engine classifies it: a registry target by its hive, a path
/// inside the profile per-user, anything else machine-wide.
pub fn scope_of(c: &Candidate) -> TargetScope {
    let per_user = match &c.target {
        Target::Path { path } => purge_guard::prefix::is_same_or_inside(path, PROFILE),
        _ => false,
    };
    if per_user {
        TargetScope::PerUser
    } else {
        TargetScope::PerUser.or_machine_for(&c.target)
    }
}

/// The band and preselection the policy gives `c` in `mode` with `verify_gone`.
pub fn decided(c: &Candidate, mode: ScanMode, verify_gone: VerifyGone) -> (Band, bool) {
    let d = decide(
        c,
        &PolicyCtx {
            baseline_trust: BaselineTrust::Exact,
            mode,
            verify_gone,
            target_scope: scope_of(c),
        },
    );
    (d.band, d.preselected)
}

/// The band in post mode after a passed verify-gone.
pub fn band(c: &Candidate) -> Band {
    decided(c, ScanMode::Post, VerifyGone::new(true, true, true)).0
}

/// Every mode and verify-gone result.
pub fn every_situation() -> Vec<(ScanMode, VerifyGone)> {
    let mut out = Vec::new();
    for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
        for passed in [true, false] {
            out.push((mode, VerifyGone::new(passed, passed, passed)));
        }
    }
    out
}

/// The candidate on path `path`, if any.
pub fn at<'c>(found: &'c [Candidate], path: &str) -> Option<&'c Candidate> {
    found.iter().find(|c| match &c.target {
        Target::Path { path: p } => p.eq_ignore_ascii_case(path),
        Target::RegKey { path: p } => p.eq_ignore_ascii_case(path),
        _ => false,
    })
}

/// The paths and keys of `found`, for messages.
pub fn spots(found: &[Candidate]) -> Vec<String> {
    found
        .iter()
        .map(|c| format!("{} {:?} {:?}", c.scanner, c.action, c.target))
        .collect()
}

/// A candidate of the validated scanner `scanner` on `target`, with Tier A `InsideInstallRoot`-like
/// evidence that makes it Safe on its own (an `InstallerManifest` record of the right scope), made by
/// hand to stand for any scanner's row.
pub fn safe_row(scanner: &str, target: Target, action: Action, category: Category) -> Candidate {
    let scope = Scope::of(&target).expect("a scope");
    let kind = EvidenceKind::InstallerManifest(purge_model::ManifestKind::Inno);
    Candidate {
        id: purge_scan::framework::candidate_id(&target),
        target,
        action,
        owner: AppRef {
            program_id: ProgramId::machine(View::K64, "App").expect("a program id"),
            display_name: "App".into(),
        },
        origin: Origin::Scanner,
        scanner: scanner.into(),
        category,
        evidence: vec![
            Evidence::new(kind, scope, SourceTrust::AdminOnly, "inno").expect("the scope"),
        ],
        blockers: Vec::new(),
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

/// A path row of `safe_row`.
pub fn safe_path(scanner: &str, path: &str, category: Category) -> Candidate {
    safe_row(
        scanner,
        Target::Path { path: path.into() },
        Action::Quarantine,
        category,
    )
}
