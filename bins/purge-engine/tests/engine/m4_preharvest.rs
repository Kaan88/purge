//! `pipeline::harvest_many` (M4 package 6, `fingerprints.refresh`): N harvests over one reference
//! walk, each the harvest [`pipeline::harvest`] makes alone.
//!
//! `host_inventory_over_one_walk` is `#[ignore]`d: it harvests the inventory of the machine it runs
//! on, read-only, and prints the wall time, what the walk held and the size of each record (the
//! figures of the package's hand-back): `cargo test --release -p purge-engine --test engine
//! m4_preharvest -- --ignored --nocapture`.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};

use purge_engine::pipeline::{self, ManyStep, Settings, Sources};
use purge_identity::kbdata::Kb;
use purge_model::{Fingerprint, ProgramId, View};
use purge_source::fixture::Fixture;
use purge_source::registry::RegistrySource;
use purge_source::types::{KeyInfo, RegData, RegValue, SourceResult};

const SID: &str = "S-1-5-21-1-2-3-1001";
const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// A key that refers to nothing: only a reference walk reads its values.
const PROBE: &str = r"HKLM\SOFTWARE\Unrelated\Probe";

/// A registry that counts the reads of [`PROBE`]'s values.
struct Counting<'f> {
    inner: &'f Fixture,
    reads: AtomicUsize,
}

impl RegistrySource for Counting<'_> {
    fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
        self.inner.key_info(key)
    }
    fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
        self.inner.subkeys(key)
    }
    fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
        if key.eq_ignore_ascii_case(PROBE) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.values(key)
    }
    fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
        self.inner.value(key, name)
    }
    fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
        self.inner.loaded_user_sids()
    }
    fn current_control_set(&self) -> SourceResult<u32> {
        self.inner.current_control_set()
    }
}

/// The folder of the per-user app of [`machine`].
const USER_DIR: &str = r"C:\Users\tester\AppData\Local\UserApp";
/// The Uninstall key below a user's hive.
const USER_UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

/// `n` apps under `Program Files`, each referred to by a value of its own vendor key, and one
/// per-user app in the user's hive ([`user_app`]).
fn machine(n: usize) -> Fixture {
    let mut b = Fixture::builder()
        .os("Professional", 26340, 9882)
        .user_sid(SID)
        .env("SYSTEMDRIVE", "C:")
        .env("WINDIR", r"C:\Windows")
        .env("PROGRAMFILES", r"C:\Program Files")
        .env("PROGRAMDATA", r"C:\ProgramData")
        .sz(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            "ProfilesDirectory",
            r"C:\Users",
        )
        .volume(r"C:\", Some(0x1234_5678), true, "NTFS")
        .sz(PROBE, "Tool", r"C:\Tools\other.exe")
        .key(&format!(r"HKU\{SID}\Software"));
    let user_dir = USER_DIR;
    let user_key = format!(r"HKU\{SID}\{USER_UNINSTALL}\UserApp");
    b = b
        .dir(user_dir)
        .file(&format!(r"{user_dir}\userapp.exe"), 10)
        .file(&format!(r"{user_dir}\uninst.exe"), 10)
        .sz(&user_key, "DisplayName", "User App")
        .sz(&user_key, "InstallLocation", user_dir)
        .sz(
            &user_key,
            "DisplayIcon",
            &format!(r"{user_dir}\userapp.exe"),
        )
        .sz(
            &user_key,
            "UninstallString",
            &format!(r"{user_dir}\uninst.exe"),
        )
        .sz(
            &format!(r"HKU\{SID}\Software\UserVendor"),
            "Last",
            &format!(r"{user_dir}\userapp.exe"),
        );
    for i in 0..n {
        let dir = format!(r"C:\Program Files\App{i}");
        let key = format!(r"{UNINSTALL}\App{i}");
        b = b
            .dir(&dir)
            .file(&format!(r"{dir}\app{i}.exe"), 10)
            .file(&format!(r"{dir}\uninst.exe"), 10)
            .sz(&key, "DisplayName", &format!("App {i}"))
            .sz(&key, "InstallLocation", &dir)
            .sz(&key, "DisplayIcon", &format!(r"{dir}\app{i}.exe"))
            .sz(&key, "UninstallString", &format!(r"{dir}\uninst.exe"))
            .sz(
                &format!(r"HKLM\SOFTWARE\Vendor{i}\App{i}"),
                "Path",
                &format!(r"{dir}\app{i}.exe"),
            )
            .sz(
                &format!(r"HKU\{SID}\Software\Vendor{i}"),
                "Last",
                &format!(r"{dir}\app{i}.exe"),
            );
    }
    b.build()
}

fn id(i: usize) -> ProgramId {
    ProgramId::machine(View::K64, format!("App{i}")).unwrap()
}

/// The per-user app of [`machine`].
fn user_app() -> ProgramId {
    ProgramId::user(SID, View::K64, "UserApp").unwrap()
}

/// Harvests `programs` with a shared walk of at most `cap` bytes, and each of them alone, and
/// checks that each is the harvest of its own; the run and the reads of [`PROBE`] it made.
fn many_matches_alone(
    fixture: &Fixture,
    programs: &[ProgramId],
    cap: usize,
) -> (pipeline::ManyHarvested, usize) {
    let counting = Counting {
        inner: fixture,
        reads: AtomicUsize::new(0),
    };
    let sources = Sources {
        reg: &counting,
        fs: fixture,
        sys: fixture,
    };
    let settings = Settings::default();
    let inventory = pipeline::inventory(sources);
    let mut harvested = Vec::new();
    let many = pipeline::harvest_many_capped(
        sources,
        &inventory,
        programs,
        Kb::shipped(),
        &settings,
        cap,
        &mut |step| {
            if let ManyStep::Done { program, result } = step {
                harvested.push((program.clone(), result.expect("harvest")));
            }
            ControlFlow::Continue(())
        },
    );
    let reads = counting.reads.load(Ordering::SeqCst);
    assert_eq!(harvested.len(), programs.len());
    for (program, many_harvest) in &harvested {
        let alone = pipeline::harvest(
            sources,
            &program.to_string(),
            Kb::shipped(),
            &settings,
            &mut |_| {},
        )
        .unwrap();
        let (a, b) = (&many_harvest.report.fingerprint, &alone.report.fingerprint);
        assert!(
            !a.ref_snapshot.is_empty(),
            "{program}: the snapshot has hits"
        );
        assert_eq!(a.ref_snapshot, b.ref_snapshot, "{program}");
        assert_eq!(comparable(a), comparable(b), "{program}");
    }
    (many, reads)
}

/// What may differ between two harvests of the same machine: the moment they ran.
fn comparable(fp: &Fingerprint) -> serde_json::Value {
    let mut v = serde_json::to_value(fp).unwrap();
    for field in ["harvested_at", "t_harvest", "timings"] {
        if let Some(object) = v.as_object_mut() {
            object.remove(field);
        }
    }
    v
}

#[test]
fn n_harvests_share_one_reference_walk_and_match_their_own_harvests() {
    const N: usize = 5;
    let fixture = machine(N);
    let counting = Counting {
        inner: &fixture,
        reads: AtomicUsize::new(0),
    };
    let sources = Sources {
        reg: &counting,
        fs: &fixture,
        sys: &fixture,
    };
    let settings = Settings::default();
    let inventory = pipeline::inventory(sources);
    let programs: Vec<ProgramId> = (0..N).map(id).collect();
    let mut starts = Vec::new();
    let mut harvested = Vec::new();
    let many = pipeline::harvest_many(
        sources,
        &inventory,
        &programs,
        Kb::shipped(),
        &settings,
        &mut |step| {
            match step {
                ManyStep::Start {
                    program,
                    index,
                    total,
                } => starts.push((program.clone(), index, total)),
                ManyStep::Done { program, result } => {
                    harvested.push((program.clone(), result.expect("harvest")));
                }
            }
            ControlFlow::Continue(())
        },
    );
    assert_eq!(
        counting.reads.load(Ordering::SeqCst),
        1,
        "{N} harvests read the probe key in one walk"
    );
    assert_eq!(many.shared_walks, 1);
    assert!(many.held_bytes.is_some_and(|b| b > 0), "{many:?}");
    assert!(!many.stopped);
    assert_eq!(starts.len(), N);
    assert_eq!(starts[2], (id(2), 2, N));

    // Each is the harvest of its own: the same fingerprint, its reference snapshot included.
    for (program, many_harvest) in &harvested {
        counting.reads.store(0, Ordering::SeqCst);
        let alone = pipeline::harvest(
            sources,
            &program.to_string(),
            Kb::shipped(),
            &settings,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            counting.reads.load(Ordering::SeqCst),
            1,
            "a walk of its own"
        );
        let (a, b) = (&many_harvest.report.fingerprint, &alone.report.fingerprint);
        assert!(
            !a.ref_snapshot.is_empty(),
            "{program}: the snapshot has hits"
        );
        assert_eq!(a.ref_snapshot, b.ref_snapshot, "{program}");
        assert_eq!(comparable(a), comparable(b), "{program}");
        assert_eq!(many_harvest.warnings, alone.warnings, "{program}");
    }
}

/// A per-user app in the caller's hive has the scope of the machine's apps: it shares their walk.
/// Over the walk's cap (M4-PREHARVEST review) every harvest walks on its own and is still the
/// harvest of its own, and the run says so.
#[test]
fn a_per_user_app_shares_the_walk_and_over_the_cap_each_walks_alone() {
    const N: usize = 3;
    let fixture = machine(N);
    let mut programs: Vec<ProgramId> = (0..N).map(id).collect();
    programs.insert(1, user_app());

    let (many, reads) = many_matches_alone(&fixture, &programs, 512 << 20);
    assert_eq!(reads, 1, "one walk for the machine's apps and the user's");
    assert_eq!(many.shared_walks, 1);
    assert!(many.held_bytes.is_some_and(|b| b > 0), "{many:?}");
    assert!(
        !many.warnings.iter().any(|w| w.contains("memory cap")),
        "{many:?}"
    );

    let (many, reads) = many_matches_alone(&fixture, &programs, 0);
    // Each harvest walked on its own (the held walk may have read the probe before it stopped).
    assert!(
        (programs.len()..=programs.len() + 1).contains(&reads),
        "{reads} reads for {} programs",
        programs.len()
    );
    assert_eq!(many.shared_walks, 1);
    assert_eq!(many.held_bytes, None);
    assert!(
        many.warnings
            .iter()
            .any(|w| w.contains("passed its memory cap; each program was walked on its own")),
        "{many:?}"
    );
}

#[test]
fn a_break_stops_the_run_and_an_unknown_program_fails_alone() {
    let fixture = machine(3);
    let sources = Sources::of(&fixture);
    let inventory = pipeline::inventory(sources);
    let unknown = ProgramId::machine(View::K64, "Nobody").unwrap();
    let programs = vec![id(0), unknown.clone(), id(1), id(2)];
    let mut done = Vec::new();
    let many = pipeline::harvest_many(
        sources,
        &inventory,
        &programs,
        Kb::shipped(),
        &Settings::default(),
        &mut |step| match step {
            ManyStep::Start { index: 3, .. } => ControlFlow::Break(()),
            ManyStep::Start { .. } => ControlFlow::Continue(()),
            ManyStep::Done { program, result } => {
                done.push((program.clone(), result.is_ok()));
                ControlFlow::Continue(())
            }
        },
    );
    assert!(many.stopped);
    assert_eq!(done, vec![(id(0), true), (unknown, false), (id(1), true)]);

    // Nothing harvested: no walk at all.
    let none = pipeline::harvest_many(
        sources,
        &inventory,
        &programs,
        Kb::shipped(),
        &Settings::default(),
        &mut |_| ControlFlow::Break(()),
    );
    assert_eq!((none.shared_walks, none.held_bytes), (0, None));
}

/// The host's inventory (machine scope and this account's hive), read-only: the wall time of one
/// shared walk against harvests of their own, what the walk held, and each record's size.
#[test]
#[ignore = "reads the live machine; for the hand-back figures"]
fn host_inventory_over_one_walk() {
    let live = purge_source::live::Live::new();
    let sources = Sources {
        reg: &live.registry,
        fs: &live.fs,
        sys: &live.system,
    };
    let settings = Settings::default();
    let me = purge_source::system::SystemSource::user_sid(&live.system).unwrap_or_default();
    let inventory = pipeline::inventory(sources);
    let programs: Vec<ProgramId> = inventory
        .doc
        .entries
        .iter()
        .filter(|e| {
            e.hive_sid
                .as_deref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&me))
        })
        .map(|e| e.program_id.clone())
        .collect();
    let started = std::time::Instant::now();
    let mut sizes: Vec<(usize, String)> = Vec::new();
    let mut failed = 0usize;
    let many = pipeline::harvest_many(
        sources,
        &inventory,
        &programs,
        Kb::shipped(),
        &settings,
        &mut |step| {
            if let ManyStep::Done { program, result } = step {
                match result {
                    Ok(h) => sizes.push((
                        serde_json::to_vec(&h.report.fingerprint).unwrap().len(),
                        program.to_string(),
                    )),
                    Err(_) => failed += 1,
                }
            }
            ControlFlow::Continue(())
        },
    );
    let shared = started.elapsed();
    sizes.sort();
    let total: usize = sizes.iter().map(|(s, _)| s).sum();
    eprintln!(
        "harvest_many: {} programs in {shared:?} ({failed} failed); walk held {:?} bytes; warnings {:?}",
        programs.len(),
        many.held_bytes,
        many.warnings
    );
    if !sizes.is_empty() {
        eprintln!(
            "record sizes: total {total} bytes, mean {}, median {}, max {} ({})",
            total / sizes.len(),
            sizes[sizes.len() / 2].0,
            sizes[sizes.len() - 1].0,
            sizes[sizes.len() - 1].1
        );
        for (size, program) in sizes.iter().rev().take(5) {
            eprintln!("  {size:>9} {program}");
        }
    }
    // For comparison: three harvests each with a walk of its own.
    let started = std::time::Instant::now();
    for program in programs.iter().take(3) {
        let _ = pipeline::harvest(
            sources,
            &program.to_string(),
            Kb::shipped(),
            &settings,
            &mut |_| {},
        );
    }
    eprintln!(
        "3 harvests alone: {:?} ({:?} each)",
        started.elapsed(),
        started.elapsed() / 3
    );
}
