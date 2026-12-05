//! Temp-dir tests of the store under the relaxed policy. Everything happens below a fresh directory in
//! `%TEMP%` that each test creates and removes; nothing touches `C:\ProgramData\Purge`.

use super::*;
use std::process::Command;

/// A unique scratch directory under `std::env::temp_dir()`, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "purge-store-{tag}-{}-{:016x}",
            std::process::id(),
            sys::random_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // remove_dir_all removes junctions as links and never enters them.
        let _ = std::fs::remove_dir_all(secure::extended_path(&self.0).unwrap());
    }
}

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J {}", link.display());
}

/// A target directory with a canary file; [`Canary::intact`] checks nothing was added or changed.
struct Canary(PathBuf);

impl Canary {
    fn new(dir: PathBuf) -> Canary {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("canary.txt"), b"canary").unwrap();
        Canary(dir)
    }

    fn intact(&self) {
        let names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["canary.txt"], "{}", self.0.display());
        assert_eq!(std::fs::read(self.0.join("canary.txt")).unwrap(), b"canary");
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn real_serial(path: &Path) -> u64 {
    purge_win::fs::file_id(path).unwrap().volume_serial
}

/// Asserts an integrity refusal for a reparse point at `path` that was renamed aside, and returns the
/// new name.
fn assert_renamed_reparse(err: &StorageError, path: &Path) -> PathBuf {
    let StorageError::Integrity {
        path: failed,
        failure,
        renamed_to,
        rename_error,
    } = err
    else {
        panic!("expected an integrity refusal, got {err}");
    };
    assert!(
        same_path(failed, path),
        "{} vs {}",
        failed.display(),
        path.display()
    );
    assert!(
        matches!(failure, IntegrityFailure::ReparsePoint { .. }),
        "{failure}"
    );
    assert_eq!(*rename_error, None);
    let to = renamed_to.clone().expect("renamed aside");
    assert_eq!(to.parent(), path.parent());
    let leaf = to.file_name().unwrap().to_string_lossy().into_owned();
    let prefix = format!("{}.rejected-", path.file_name().unwrap().to_string_lossy());
    assert!(leaf.starts_with(&prefix), "{leaf}");
    // The link itself was moved: it is still a reparse point under its new name.
    assert_ne!(purge_win::fs::metadata(&to).unwrap().reparse_tag, 0);
    assert!(!path.exists());
    assert!(err.to_string().contains("renamed aside"), "{err}");
    to
}

/// Volume facts by path prefix; the longest matching prefix wins.
#[derive(Debug)]
struct FakeVolumes(Vec<VolumeFacts>);

impl VolumeProbe for FakeVolumes {
    fn volume(&self, path: &Path) -> Result<VolumeFacts, FsError> {
        let text = format!(r"{}\", plain(path).to_string_lossy().to_lowercase());
        self.0
            .iter()
            .filter(|v| {
                let root = v.root.to_string_lossy().to_lowercase();
                text.starts_with(&format!(r"{}\", root.trim_end_matches('\\')))
            })
            .max_by_key(|v| v.root.as_os_str().len())
            .cloned()
            .ok_or(FsError::NotFound)
    }
}

fn fake_volume(root: &Path, fixed: bool, fs: &str, total: u64) -> VolumeFacts {
    VolumeFacts {
        root: root.to_path_buf(),
        fixed,
        fs_name: fs.to_owned(),
        total_bytes: total,
    }
}

/// A relaxed store at `<scratch>\data`, with the data root on fake volume `<scratch>`, a second fake
/// volume `<scratch>\volb`, a FAT volume and a removable one.
fn fixture(tag: &str) -> (Scratch, StorageRoots) {
    let s = Scratch::new(tag);
    for vol in ["volb", "volfat", "volusb"] {
        std::fs::create_dir(s.path(vol)).unwrap();
    }
    let probe = FakeVolumes(vec![
        fake_volume(&s.0, true, "NTFS", 100 << 30),
        fake_volume(&s.path("volb"), true, "ReFS", 1000 << 30),
        fake_volume(&s.path("volfat"), true, "FAT32", 1 << 30),
        fake_volume(&s.path("volusb"), false, "NTFS", 1 << 30),
    ]);
    let roots = StorageRoots::install_relaxed(&s.path("data"))
        .unwrap()
        .with_volume_probe(Arc::new(probe));
    (s, roots)
}

#[test]
fn constructors_refuse_paths_that_are_not_absolute_drive_paths() {
    for bad in [
        r"relative\data",
        r"C:data",
        r"\\server\share\Purge",
        r"C:\",
        r"C:\a\..\b",
        "",
    ] {
        assert!(
            matches!(
                StorageRoots::new(Path::new(bad)),
                Err(StorageError::InvalidPath(_))
            ),
            "{bad:?}"
        );
    }
    let roots = StorageRoots::new(Path::new(r"\\?\C:\ProgramData\Purge")).unwrap();
    assert_eq!(roots.data_root(), Path::new(r"C:\ProgramData\Purge"));
    assert!(roots.policy().is_strict());
    assert_eq!(
        roots.sessions_path(),
        Path::new(r"C:\ProgramData\Purge\sessions")
    );
    assert_eq!(
        roots.quarantine_path(),
        Path::new(r"C:\ProgramData\Purge\Quarantine")
    );
    assert_eq!(
        roots.index_path(),
        Path::new(r"C:\ProgramData\Purge\sessions\index.json")
    );
    // Only computes the path; nothing is opened.
    let installed = StorageRoots::installed().unwrap();
    assert!(installed.data_root().ends_with("Purge") && installed.policy().is_strict());
}

#[test]
fn relaxed_install_creates_the_installer_layout() {
    let (s, roots) = fixture("layout");
    assert!(!roots.policy().is_strict());
    assert_eq!(names(&s.path("data")), ["Quarantine", "fp", "sessions"]);
    assert_eq!(names(&roots.sessions_path()), ["index.json"]);
    assert_eq!(std::fs::read(roots.index_path()).unwrap(), b"{}");
    roots.check().unwrap();
    // A second install over an existing tree is refused, never adopted.
    assert!(StorageRoots::install_relaxed(&s.path("data")).is_err());

    // The descriptors are the constants minus the owner, plus the test user.
    let sddl = |p: &Path| secure::handle_sddl(&secure::open_for_security(p).unwrap()).unwrap();
    let index = sddl(&roots.index_path());
    assert!(
        index.contains("D:P") && index.contains("(A;;FR;;;BU)"),
        "{index}"
    );
    let root = sddl(roots.data_root());
    assert!(root.contains("(A;;0x100020;;;BU)"), "{root}");
    assert!(!sddl(&roots.quarantine_path()).contains(";BU)"));
    let fp = sddl(&roots.fp_path());
    assert!(fp.contains("D:P") && !fp.contains(";BU)"), "{fp}");
}

#[test]
fn missing_data_root_is_not_installed_and_missing_children_are_recreated() {
    let s = Scratch::new("missing");
    let roots = StorageRoots::relaxed(&s.path("data")).unwrap();
    assert_eq!(
        roots.check(),
        Err(StorageError::NotInstalled(s.path("data")))
    );
    assert!(matches!(
        roots.create_session(),
        Err(StorageError::NotInstalled(_))
    ));

    let roots = StorageRoots::install_relaxed(&s.path("data")).unwrap();
    std::fs::remove_dir(roots.quarantine_path()).unwrap();
    std::fs::remove_file(roots.index_path()).unwrap();
    std::fs::remove_dir(roots.sessions_path()).unwrap();
    std::fs::remove_dir(roots.fp_path()).unwrap();
    roots.check().unwrap();
    assert_eq!(names(&s.path("data")), ["Quarantine", "fp", "sessions"]);
    // A missing index reads as empty.
    assert_eq!(roots.read_index().unwrap(), SessionIndex::default());
}

/// Elevated, the objects a test creates are owned by Administrators (the elevated token's default
/// owner), which the strict policy accepts. This gives `path` and everything below it to the current
/// user, the owner an unelevated run gets by itself. A token may always name its own user as owner,
/// so no privilege (SeRestorePrivilege, SeTakeOwnershipPrivilege) is needed; the creator holds
/// `WRITE_OWNER` through the descriptor's Administrators entry.
fn give_tree_to_current_user(path: &Path) {
    let sid = purge_win::sid::current_user_sid().unwrap();
    let handle = purge_win::fs_write::MoveHandle::open_with_security_write(
        &secure::extended_path(path).unwrap(),
    )
    .unwrap();
    handle.set_security(&format!("O:{sid}")).unwrap();
    drop(handle);
    if path.is_dir() {
        for e in std::fs::read_dir(path).unwrap() {
            give_tree_to_current_user(&e.unwrap().path());
        }
    }
}

/// Runs unelevated and elevated (ruling G1, docs/M3_FINISH_PLAN.md). Unelevated, the relaxed install
/// is owned by the test user already. Elevated, it would be owned by Administrators and pass the owner
/// rule, so the test hands the tree to the current user first; either way it proves the refusal of a
/// tree a user owns.
#[test]
fn strict_policy_refuses_and_renames_aside_a_tree_owned_by_a_user() {
    let (s, relaxed) = fixture("strict");
    drop(relaxed);
    if purge_win::sid::is_elevated().unwrap() {
        give_tree_to_current_user(&s.path("data"));
    }
    let strict = StorageRoots::new(&s.path("data")).unwrap();
    let err = strict.check().unwrap_err();
    let StorageError::Integrity {
        failure,
        renamed_to,
        ..
    } = &err
    else {
        panic!("{err}");
    };
    // The owner is the test user (by creation unelevated, by the hand-over above elevated), never
    // Administrators or SYSTEM.
    assert!(
        matches!(failure, IntegrityFailure::Owner { .. }),
        "{failure}"
    );
    let to = renamed_to.clone().unwrap();
    assert!(!s.path("data").exists());
    // The renamed directory got the data root's DACL: the user who made it lost every right but
    // the ones an owner always has (it may read and write the DACL), so it re-grants itself here.
    let me = purge_win::sid::current_user_sid().unwrap();
    let sddl = sddl_of(&to);
    let dacl = &sddl[sddl.find("D:").unwrap()..];
    assert!(dacl.starts_with("D:P") && !dacl.contains(&me), "{sddl}");
    let granted = Command::new("icacls")
        .arg(&to)
        .args(["/grant", &format!("*{me}:(OI)(CI)F"), "/q"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(granted.success());
    // Renamed, not recursed into or deleted: the tree is intact under its new name.
    assert_eq!(names(&to), ["Quarantine", "fp", "sessions"]);
    assert_eq!(
        std::fs::read(to.join(r"sessions\index.json")).unwrap(),
        b"{}"
    );
}

#[test]
fn junction_at_the_data_root_is_detected_before_any_write() {
    let s = Scratch::new("jroot");
    let canary = Canary::new(s.path("elsewhere"));
    junction(&s.path("data"), &canary.0);
    let roots = StorageRoots::relaxed(&s.path("data")).unwrap();
    let err = roots.create_session().unwrap_err();
    assert_renamed_reparse(&err, &s.path("data"));
    canary.intact();
    // The next use finds nothing there: not installed.
    assert!(matches!(roots.check(), Err(StorageError::NotInstalled(_))));
}

#[test]
fn junction_at_sessions_or_quarantine_is_detected_before_any_write() {
    for child in [SESSIONS_DIR, QUARANTINE_DIR] {
        let (s, roots) = fixture("jchild");
        let canary = Canary::new(s.path("elsewhere"));
        let path = s.path("data").join(child);
        if child == SESSIONS_DIR {
            std::fs::remove_file(roots.index_path()).unwrap();
        }
        std::fs::remove_dir(&path).unwrap();
        junction(&path, &canary.0);
        let err = roots.create_session().unwrap_err();
        assert_renamed_reparse(&err, &path);
        canary.intact();
        // The next use recreates the directory and works.
        roots.create_session().unwrap();
        canary.intact();
    }
}

#[test]
fn junction_at_a_session_dir_is_detected_on_every_use() {
    let (s, roots) = fixture("jsession");
    let session = roots.create_session().unwrap();
    let id = session.id().clone();
    let canary = Canary::new(s.path("elsewhere"));
    // Swap the session directory for a junction after it was opened.
    let real = session.path().to_path_buf();
    std::fs::rename(&real, s.path("moved-session")).unwrap();
    junction(&real, &canary.0);

    let err = session.create_file(JOURNAL_FILE).unwrap_err();
    let first = assert_renamed_reparse(&err, &real);
    canary.intact();
    assert!(matches!(
        roots.open_session(&id),
        Err(StorageError::SessionNotFound(_))
    ));

    // Planted again, it is caught by open_session and by the listing.
    junction(&real, &canary.0);
    let err = roots.open_session(&id).unwrap_err();
    let second = assert_renamed_reparse(&err, &real);
    assert_ne!(first, second);
    junction(&real, &canary.0);
    let listing = roots.list_sessions().unwrap();
    assert!(listing.sessions.is_empty());
    assert_eq!(listing.rejected.len(), 1);
    assert_renamed_reparse(&listing.rejected[0], &real);
    canary.intact();
}

#[test]
fn session_dir_replaced_by_another_directory_is_refused_without_rename() {
    let (s, roots) = fixture("replaced");
    let session = roots.create_session().unwrap();
    let real = session.path().to_path_buf();
    std::fs::rename(&real, s.path("moved-session")).unwrap();
    // A directory that passes every check, but is not the one opened.
    assert!(roots.make_dir(&real, ObjectKind::Store).unwrap());
    let err = session.recheck().unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Integrity {
                failure: IntegrityFailure::IdentityChanged,
                renamed_to: None,
                ..
            }
        ),
        "{err}"
    );
    assert!(real.exists());
}

#[test]
fn junctions_inside_the_quarantine_are_detected_before_any_move() {
    let (s, roots) = fixture("jquarantine");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    let source = s.path(r"app\file.txt");
    let canary = Canary::new(s.path("elsewhere"));

    // Quarantine\<session> planted before the first op directory.
    let q_session = roots.quarantine_path().join(session.id().as_str());
    junction(&q_session, &canary.0);
    let err = session.create_op_dir(&source, serial, OpId(1)).unwrap_err();
    assert_renamed_reparse(&err, &q_session);
    canary.intact();

    // The op directory itself planted: create-new refuses and renames it aside.
    let op_path = q_session.join(OpId(1).file_stem());
    assert!(roots.make_dir(&q_session, ObjectKind::Store).unwrap());
    junction(&op_path, &canary.0);
    let err = session.create_op_dir(&source, serial, OpId(1)).unwrap_err();
    assert_renamed_reparse(&err, &op_path);
    canary.intact();

    // A fresh op directory works, and a second create of the same op is refused, never adopted.
    let op = session.create_op_dir(&source, serial, OpId(1)).unwrap();
    assert_eq!(op.root(), &QuarantineRoot::DataRoot);
    assert_eq!(op.path(), op_path);
    assert_eq!(op.volume_serial(), serial);
    assert_eq!(
        session.create_op_dir(&source, serial, OpId(1)).unwrap_err(),
        StorageError::OpDirExists(op_path.clone())
    );
    let item = op.item_path("file.txt");
    drop(op);

    // Reopening it for undo checks the chain again; a junction swapped in is caught.
    let (reopened, leaf) = session.open_op_dir(&item, OpId(1), serial).unwrap();
    assert_eq!(
        (reopened.path(), leaf.as_str()),
        (op_path.as_path(), "file.txt")
    );
    drop(reopened);
    std::fs::remove_dir(&op_path).unwrap();
    junction(&op_path, &canary.0);
    let err = session.open_op_dir(&item, OpId(1), serial).unwrap_err();
    assert_renamed_reparse(&err, &op_path);
    canary.intact();
}

#[test]
fn op_dir_receives_a_handle_rename_on_the_same_volume() {
    let (s, roots) = fixture("move");
    let session = roots.create_session().unwrap();
    std::fs::create_dir(s.path("app")).unwrap();
    let source = s.path(r"app\file. ");
    std::fs::write(secure::extended_path(&source).unwrap(), b"payload").unwrap();
    let mover = MoveHandle::open(&source).unwrap();
    let serial = mover.file_id().unwrap().volume_serial;
    let op = session.create_op_dir(&source, serial, OpId(7)).unwrap();
    mover.rename_into(&op, "file. ").unwrap();
    let moved = op.item_path("file. ");
    assert_eq!(
        std::fs::read(secure::extended_path(&moved).unwrap()).unwrap(),
        b"payload"
    );
    assert!(op.path().ends_with(format!(r"{}\000007", session.id())));
    assert!(same_path(Path::new(op.dir().final_path()), op.path()));
}

#[test]
fn wrong_volume_is_detected_by_serial() {
    let (s, roots) = fixture("wrongvol");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    // A source handle that reports another serial than the quarantine directory, on the data
    // root's volume and on another volume.
    for (op, source) in [(1, s.path(r"app\a.txt")), (2, s.path(r"volb\app\a.txt"))] {
        let err = session
            .create_op_dir(&source, serial ^ 1, OpId(op))
            .unwrap_err();
        assert_eq!(
            err,
            StorageError::CannotBackUp {
                path: source.clone(),
                reason: CannotBackUpReason::WrongVolume {
                    source_serial: serial ^ 1,
                    quarantine_serial: serial,
                },
            }
        );
    }
    // A recorded serial that differs on reopen.
    let op = session
        .create_op_dir(&s.path(r"app\b.txt"), serial, OpId(3))
        .unwrap();
    let item = op.item_path("b.txt");
    drop(op);
    assert!(matches!(
        session.open_op_dir(&item, OpId(3), serial ^ 1),
        Err(StorageError::VolumeMismatch { .. })
    ));
}

#[test]
fn unsuitable_volumes_cannot_back_up() {
    let (s, roots) = fixture("unsuitable");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    let reason = |p: &Path| match session.create_op_dir(p, serial, OpId(1)) {
        Err(StorageError::CannotBackUp { reason, .. }) => reason,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        reason(&s.path(r"volfat\x")),
        CannotBackUpReason::FileSystem("FAT32".into())
    );
    assert_eq!(reason(&s.path(r"volusb\x")), CannotBackUpReason::NotFixed);
    // A path on no known volume.
    assert!(matches!(
        reason(Path::new(r"Q:\nowhere\x")),
        CannotBackUpReason::Store(_)
    ));
    assert!(!s.path(r"volfat\.purge-q").exists() && !s.path(r"volusb\.purge-q").exists());
}

#[test]
fn volume_quarantine_is_created_hidden_and_a_precreated_one_is_never_adopted() {
    let (s, roots) = fixture("purgeq");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    let purge_q = s.path(r"volb\.purge-q");
    let source = s.path(r"volb\app\a.txt");
    let inner_error = |err: &StorageError| -> StorageError {
        match err {
            StorageError::CannotBackUp {
                reason: CannotBackUpReason::Store(inner),
                ..
            } => inner.as_ref().clone(),
            other => panic!("{other}"),
        }
    };

    // Pre-created by someone else and held open without delete sharing: it cannot be renamed aside,
    // so the volume is refused, with the step and the Win32 error.
    std::fs::create_dir(&purge_q).unwrap();
    std::fs::write(purge_q.join("planted.txt"), b"x").unwrap();
    let held = open_dir_without_delete_sharing(&purge_q);
    let err = session.create_op_dir(&source, serial, OpId(1)).unwrap_err();
    let inner = inner_error(&err);
    let StorageError::Integrity {
        failure,
        renamed_to: None,
        rename_error: Some(rename_error),
        ..
    } = &inner
    else {
        panic!("{inner}");
    };
    assert_eq!(failure, &IntegrityFailure::UnprotectedDacl);
    assert_eq!(*rename_error, FsError::SharingViolation);
    let text = err.to_string();
    assert!(
        text.contains("renaming it aside failed") && text.contains("Win32 error 32"),
        "{text}"
    );
    drop(held);
    assert_eq!(names(&purge_q), ["planted.txt"]);

    // Once it can be renamed: never adopted, renamed aside with its content, and the store makes its
    // own in its place in the same use.
    let op = session.create_op_dir(&source, serial, OpId(1)).unwrap();
    let aside: Vec<String> = names(&s.path("volb"))
        .into_iter()
        .filter(|n| n.starts_with(".purge-q.rejected-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(names(&s.path("volb").join(&aside[0])), ["planted.txt"]);
    assert_eq!(names(&purge_q), [session.id().as_str()]);
    assert_eq!(
        op.path(),
        purge_q.join(session.id().as_str()).join("000001")
    );
    let item = op.item_path("a.txt");
    drop(op);

    // Attributes stripped by someone are restored on the next use.
    MoveHandle::open_with_attribute_write(&purge_q)
        .unwrap()
        .set_attributes(0, VOLUME_QUARANTINE_ATTRIBUTES)
        .unwrap();
    session.create_op_dir(&source, serial, OpId(2)).unwrap();
    let attrs = purge_win::fs::metadata(&purge_q).unwrap().attributes;
    assert_eq!(
        attrs & VOLUME_QUARANTINE_ATTRIBUTES,
        VOLUME_QUARANTINE_ATTRIBUTES
    );

    let (reopened, leaf) = session.open_op_dir(&item, OpId(1), serial).unwrap();
    assert_eq!(leaf, "a.txt");
    assert_eq!(
        reopened.root(),
        &QuarantineRoot::Volume {
            root: s.path("volb")
        }
    );
}

/// A handle on the directory `path` that shares read and write but not delete.
fn open_dir_without_delete_sharing(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .custom_flags(0x0200_0000)
        .open(path)
        .unwrap()
}

#[test]
fn a_planted_volume_quarantine_junction_is_renamed_aside_and_replaced() {
    let (s, roots) = fixture("purgeqj");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    let purge_q = s.path(r"volb\.purge-q");
    let source = s.path(r"volb\app\a.txt");
    let canary = Canary::new(s.path("elsewhere"));
    junction(&purge_q, &canary.0);

    // The junction is moved aside as a link and a fresh `.purge-q` takes its name: hidden, system,
    // not indexed, nothing written through the link.
    let op = session.create_op_dir(&source, serial, OpId(1)).unwrap();
    assert_eq!(
        op.root(),
        &QuarantineRoot::Volume {
            root: s.path("volb")
        }
    );
    assert_eq!(
        op.path(),
        purge_q.join(session.id().as_str()).join("000001")
    );
    let attrs = purge_win::fs::metadata(&purge_q).unwrap().attributes;
    assert_eq!(
        attrs & VOLUME_QUARANTINE_ATTRIBUTES,
        VOLUME_QUARANTINE_ATTRIBUTES
    );
    assert_eq!(purge_win::fs::metadata(&purge_q).unwrap().reparse_tag, 0);
    canary.intact();
    let aside: Vec<PathBuf> = names(&s.path("volb"))
        .into_iter()
        .filter(|n| n.starts_with(".purge-q.rejected-"))
        .map(|n| s.path("volb").join(n))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_ne!(purge_win::fs::metadata(&aside[0]).unwrap().reparse_tag, 0);
    // Opening it for undo finds the store's own.
    let item = op.item_path("a.txt");
    drop(op);
    session.open_op_dir(&item, OpId(1), serial).unwrap();
}

#[test]
fn open_op_dir_accepts_only_this_sessions_quarantine_paths() {
    let (s, roots) = fixture("opshape");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    let op = session
        .create_op_dir(&s.path(r"app\a"), serial, OpId(3))
        .unwrap();
    let good = op.item_path("a");
    drop(op);
    session.open_op_dir(&good, OpId(3), serial).unwrap();
    let other = SessionId::new(sys::now(), 1);
    let q = roots.quarantine_path();
    let id = session.id().as_str();
    for bad in [
        q.join(other.as_str()).join("000003").join("a"),
        q.join(id).join("000004").join("a"),
        q.join(id).join("000003"),
        s.path("app").join(id).join("000003").join("a"),
        s.path(r"volb\app").join(id).join("000003").join("a"),
        PathBuf::from(r"relative\000003\a"),
    ] {
        assert!(
            matches!(
                session.open_op_dir(&bad, OpId(3), serial),
                Err(StorageError::InvalidPath(_))
            ),
            "{}",
            bad.display()
        );
    }
    // Shaped right, but nothing there.
    let missing = q.join(id).join("000009").join("a");
    assert!(matches!(
        session.open_op_dir(&missing, OpId(9), serial),
        Err(StorageError::Io {
            source: FsError::NotFound,
            ..
        })
    ));
}

#[test]
fn session_files_are_created_new_and_checked_on_open() {
    let (_s, roots) = fixture("files");
    let session = roots.create_session().unwrap();
    let started = session.id().started().to_unix_secs();
    assert!((sys::now().to_unix_secs() - started).abs() < 120);
    let mut file = session.create_file(JOURNAL_FILE).unwrap();
    file.write_all(b"{}\n").unwrap();
    let path = file.report_path();
    let created_id = file.file_id();
    drop(file);
    assert_eq!(path, session.path().join(JOURNAL_FILE));
    let mut opened = session.open_file(JOURNAL_FILE).unwrap();
    assert_eq!(opened.report_path(), path);
    assert_eq!(opened.file_id(), created_id);
    assert_eq!(opened.len_at_open(), 3);
    assert_eq!(opened.read_all(16).unwrap(), b"{}\n");
    drop(opened);
    assert!(matches!(
        session.create_file(JOURNAL_FILE),
        Err(StorageError::Io {
            source: FsError::AlreadyExists,
            ..
        })
    ));

    let rel = backup_rel(BackupKind::Registry, OpId(42));
    assert_eq!(rel, r"reg\000042.regbackup.json");
    assert_eq!(
        backup_rel(BackupKind::Definition, OpId(7)),
        r"def\000007.json"
    );
    let backup = session.create_file(&rel).unwrap();
    assert_eq!(
        backup.report_path(),
        session.path().join(r"reg\000042.regbackup.json")
    );
    assert_eq!(backup.rel(), rel);
    drop(backup);
    session.open_file(&rel).unwrap();
    assert!(matches!(
        session.open_file(r"def\000001.json"),
        Err(StorageError::Io {
            source: FsError::NotFound,
            ..
        })
    ));

    for bad in [
        "",
        r"..\index.json",
        r"reg\..\x",
        r"C:\x",
        "a/b",
        r"other\x",
        r"reg\sub\x",
        "x.",
        r"\x",
        "x:stream",
        "na me",
        "reg",
        "def",
    ] {
        assert!(
            matches!(session.create_file(bad), Err(StorageError::InvalidPath(_))),
            "{bad:?}"
        );
        assert!(
            matches!(session.open_file(bad), Err(StorageError::InvalidPath(_))),
            "{bad:?}"
        );
    }

    // A hard link to a session file is refused: a second name could live anywhere.
    std::fs::hard_link(&path, session.path().join(REPORT_FILE)).unwrap();
    let err = session.open_file(REPORT_FILE).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Integrity {
                failure: IntegrityFailure::HardLinked { n_links: 2 },
                renamed_to: Some(_),
                ..
            }
        ),
        "{err}"
    );

    // Sessions list in id order.
    let second = roots.create_session().unwrap();
    let listing = roots.list_sessions().unwrap();
    let mut expected = vec![session.id().clone(), second.id().clone()];
    expected.sort();
    assert_eq!(listing.sessions, expected);
    assert!(listing.rejected.is_empty());
    assert_eq!(
        roots.open_session(session.id()).unwrap().dir().file_id(),
        session.dir().file_id()
    );
}

fn summary(id: SessionId, serial: u64, bytes: u64) -> purge_model::exec::session::SessionSummary {
    use purge_model::exec::session::{Expiry, SessionState, SessionSummary};
    SessionSummary {
        started: id.started(),
        expires: Expiry::from_start(id.started()),
        id,
        app: "app".into(),
        owner: None,
        plan_hash: purge_model::exec::op::Sha256Hex([7; 32]),
        state: SessionState::Committed,
        finished: None,
        counts: Default::default(),
        undone: 0,
        backup_bytes: bytes,
        usage: vec![VolumeUsage {
            serial,
            root: String::new(),
            bytes,
        }],
        held: None,
        purged: Vec::new(),
        pending_reboot: false,
        journal: None,
    }
}

#[test]
fn index_round_trips_and_keeps_its_descriptor() {
    let (_s, roots) = fixture("index");
    assert_eq!(roots.read_index().unwrap(), SessionIndex::default());
    let session = roots.create_session().unwrap();
    let written = roots
        .update_index(|index| index.upsert(summary(session.id().clone(), 5, 1234)))
        .unwrap();
    assert_eq!(roots.read_index().unwrap(), written);
    assert_eq!(written.bytes_on_volume(5), 1234);
    let sec =
        secure::handle_security(&secure::open_for_security(&roots.index_path()).unwrap()).unwrap();
    assert!(
        sec.dacl_protected && sec.sddl.contains("(A;;FR;;;BU)"),
        "{}",
        sec.sddl
    );
    // The index and the session directory; no temporary file stays behind.
    assert_eq!(names(&roots.sessions_path()).len(), 2);

    // A BOM is tolerated; garbage is a typed error, never an empty index.
    let bytes = std::fs::read(roots.index_path()).unwrap();
    std::fs::write(
        roots.index_path(),
        [b"\xEF\xBB\xBF".as_slice(), &bytes].concat(),
    )
    .unwrap();
    assert_eq!(roots.read_index().unwrap(), written);
    std::fs::write(roots.index_path(), b"{\"sessions\":[").unwrap();
    assert!(matches!(
        roots.read_index(),
        Err(StorageError::IndexMalformed { .. })
    ));
    assert!(matches!(
        roots.update_index(|_| {}),
        Err(StorageError::IndexMalformed { .. })
    ));
    std::fs::write(roots.index_path(), b"{\"schema\":\"purge.sessions/9\"}").unwrap();
    assert!(matches!(
        roots.read_index(),
        Err(StorageError::IndexMalformed { .. })
    ));
    roots.write_index(&written).unwrap();
    assert_eq!(roots.read_index().unwrap(), written);
}

#[test]
fn index_survives_a_crash_between_temp_write_and_rename() {
    let (_s, roots) = fixture("atomic");
    let a = SessionId::new(purge_model::FileTime::from_unix_secs(1_794_737_702), 1);
    let b = SessionId::new(purge_model::FileTime::from_unix_secs(1_794_737_703), 2);
    let mut old = SessionIndex::default();
    old.upsert(summary(a, 1, 10));
    roots.write_index(&old).unwrap();
    let mut new = old.clone();
    new.upsert(summary(b, 1, 20));

    // The "crash": the temporary file is complete and flushed, the rename never happens.
    let crash = || StorageError::Io {
        op: "crash",
        path: PathBuf::new(),
        source: FsError::Other(0),
    };
    let err = roots
        .write_index_with(&new, &mut |step| {
            assert_eq!(step, IndexStep::TempWritten);
            Err(crash())
        })
        .unwrap_err();
    assert_eq!(err, crash());
    let temp = roots.sessions_path().join(INDEX_TEMP_FILE);
    assert!(temp.exists());
    // Readers see the old index, whole.
    assert_eq!(roots.read_index().unwrap(), old);
    // The next write removes the leftover and replaces the index.
    roots.write_index(&new).unwrap();
    assert_eq!(roots.read_index().unwrap(), new);
    assert!(!temp.exists());

    // A torn temporary file (a crash in the middle of the write) changes nothing either.
    let mut torn =
        fs_write::create_file_secure(&temp, &roots.policy().sddl_for(ObjectKind::Index)).unwrap();
    torn.write_all(b"{\"schema\":\"purge.sess").unwrap();
    drop(torn);
    assert_eq!(roots.read_index().unwrap(), new);
    roots.write_index(&old).unwrap();
    assert_eq!(roots.read_index().unwrap(), old);

    // A temporary name taken by something that is not Purge's own file refuses the write.
    let canary = Canary::new(roots.data_root().parent().unwrap().join("elsewhere"));
    junction(&temp, &canary.0);
    let err = roots.write_index(&new).unwrap_err();
    assert_renamed_reparse(&err, &temp);
    canary.intact();
    assert_eq!(roots.read_index().unwrap(), old);
}

#[test]
fn planted_index_objects_are_refused_and_renamed_aside() {
    let (s, roots) = fixture("badindex");
    let index = roots.index_path();
    // A directory where the index belongs.
    std::fs::remove_file(&index).unwrap();
    std::fs::create_dir(&index).unwrap();
    let err = roots.read_index().unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Integrity {
                failure: IntegrityFailure::WrongKind {
                    expected_dir: false
                },
                renamed_to: Some(_),
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(roots.read_index().unwrap(), SessionIndex::default());

    // A second name for the index elsewhere: refused, and the outside name is untouched.
    roots.write_index(&SessionIndex::default()).unwrap();
    std::fs::hard_link(&index, s.path("outside.json")).unwrap();
    assert!(matches!(
        roots.write_index(&SessionIndex::default()),
        Err(StorageError::Integrity {
            failure: IntegrityFailure::HardLinked { .. },
            ..
        })
    ));
    assert_eq!(
        std::fs::read(s.path("outside.json")).unwrap(),
        br#"{"schema":"purge.sessions/1","sessions":[]}"#
    );

    // A file written by an ordinary tool (inherited, unprotected DACL).
    std::fs::write(&index, b"{}").unwrap();
    assert!(matches!(
        roots.read_index(),
        Err(StorageError::Integrity {
            failure: IntegrityFailure::UnprotectedDacl,
            ..
        })
    ));
}

#[test]
fn the_start_check_refuses_an_index_others_can_write_every_time_and_renames_nothing() {
    let (s, roots) = fixture("checkindex");
    let index = roots.index_path();
    roots.check_index_at_start().unwrap();
    // A missing index passes (the installer's `{}` may not exist yet).
    std::fs::remove_file(&index).unwrap();
    roots.check_index_at_start().unwrap();
    // A file written by an ordinary tool (inherited, unprotected DACL) stops the start ...
    std::fs::write(&index, b"{}").unwrap();
    let listing = |dir: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before = listing(index.parent().unwrap());
    for _ in 0..2 {
        let err = roots.check_index_at_start().unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::Integrity {
                    failure: IntegrityFailure::UnprotectedDacl,
                    renamed_to: None,
                    ..
                }
            ),
            "{err}"
        );
        // ... renames nothing aside, so the next start is refused the same way.
        assert_eq!(listing(index.parent().unwrap()), before);
        assert_eq!(std::fs::read(&index).unwrap(), b"{}");
    }
    // The general pre-flight does not look at the index (undo, recovery and history tolerate it).
    roots.check().unwrap();
    let _ = s;
}

#[test]
fn cap_check_uses_the_volume_size() {
    let (s, roots) = fixture("cap");
    let mut index = SessionIndex::default();
    index.upsert(summary(SessionId::new(sys::now(), 3), 9, 4 << 30));
    let planned = |bytes| VolumeUsage {
        serial: 9,
        root: s.0.display().to_string(),
        bytes,
    };
    // The fake data volume has 100 GiB: cap 5 GiB, 4 GiB held.
    roots.check_cap(&index, &[planned(1 << 30)]).unwrap();
    let err = roots
        .check_cap(&index, &[planned((1 << 30) + 1)])
        .unwrap_err();
    let StorageError::Cap(cap) = err else {
        panic!("{err}")
    };
    assert_eq!(
        (cap.held, cap.cap, cap.volume_total),
        (4 << 30, 5 << 30, 100 << 30)
    );
    // On the real temp volume.
    let real = StorageRoots::relaxed(&s.path("data")).unwrap();
    let root = purge_win::fs::volume_info(&s.0).unwrap().root;
    real.check_cap(
        &SessionIndex::default(),
        &[VolumeUsage {
            serial: 1,
            root,
            bytes: 1,
        }],
    )
    .unwrap();
}

#[test]
fn system_volumes_report_the_temp_volume() {
    let temp = std::env::temp_dir();
    let facts = SystemVolumes.volume(&temp).unwrap();
    assert!(facts.fixed, "{facts:?}");
    assert!(facts.quarantine_capable().is_ok(), "{facts:?}");
    assert!(facts.total_bytes > 1 << 30);
    assert!(facts.root.to_string_lossy().ends_with('\\'));
    let ext_form = SystemVolumes
        .volume(&secure::extended_path(&temp).unwrap())
        .unwrap();
    assert_eq!(ext_form.root, facts.root);
}

#[test]
fn layout_names_are_the_guards() {
    // Re-exported from the guard, so `StoreScope` derives the same directories the store creates.
    assert_eq!(SESSIONS_DIR, purge_guard::live::SESSIONS_DIR);
    assert_eq!(QUARANTINE_DIR, purge_guard::live::QUARANTINE_DIR);
    assert_eq!(
        VOLUME_QUARANTINE_DIR,
        purge_guard::live::VOLUME_QUARANTINE_DIR
    );
    assert_eq!(
        [SESSIONS_DIR, QUARANTINE_DIR, VOLUME_QUARANTINE_DIR],
        ["sessions", "Quarantine", ".purge-q"]
    );
}

#[test]
fn store_scope_covers_the_directories_the_store_creates() {
    let (s, roots) = fixture("scope");
    let session = roots.create_session().unwrap();
    let id = session.id().clone();
    let serial = real_serial(&s.0);
    let op = session
        .create_op_dir(&s.path(r"app\a.txt"), serial, OpId(1))
        .unwrap();
    let canonical = |p: &Path| plain(p).to_string_lossy().into_owned();

    // No other volume, or only the data root's own: the session directory and `Quarantine\<id>`.
    for volumes in [Vec::new(), vec![s.0.clone()]] {
        let scope = roots.store_scope(&id, &volumes).unwrap();
        assert_eq!(scope.session(), &id);
        assert!(same_path(Path::new(scope.session_dir()), session.path()));
        assert_eq!(scope.quarantine_dirs().len(), 1);
        assert!(same_path(
            Path::new(&scope.quarantine_dirs()[0]),
            op.path().parent().unwrap()
        ));
        assert!(scope.authorises(&canonical(&op.item_path("a.txt"))));
        assert!(scope.authorises(&canonical(&session.path().join(JOURNAL_FILE))));
        assert!(!scope.authorises(&canonical(&roots.index_path())));
    }

    // Another volume at a drive root: its `.purge-q\<id>` joins the scope (nothing is opened there).
    let scope = roots.store_scope(&id, &[Path::new(r"Z:\")]).unwrap();
    assert_eq!(scope.quarantine_dirs().len(), 2);
    assert!(same_path(
        Path::new(&scope.quarantine_dirs()[1]),
        &Path::new(r"Z:\.purge-q").join(id.as_str())
    ));
    assert!(scope.authorises(&format!(r"Z:\.purge-q\{id}\000001\a.txt")));
    assert!(!scope.authorises(r"Z:\.purge-q\other\000001\a.txt"));

    // A volume mounted in a folder (the fixture's fake volumes are): the guard accepts no
    // `.purge-q` below a drive root, so no scope is built.
    assert!(matches!(
        roots.store_scope(&id, &[s.path("volb")]),
        Err(StorageError::InvalidPath(_))
    ));
}

#[test]
fn path_helpers() {
    assert_eq!(plain(Path::new(r"\\?\C:\a")), Path::new(r"C:\a"));
    assert_eq!(plain(Path::new(r"\\?\UNC\s\x")), Path::new(r"\\s\x"));
    assert_eq!(plain(Path::new(r"C:\a")), Path::new(r"C:\a"));
    assert!(same_path(Path::new(r"\\?\C:\A\b\"), Path::new(r"c:\a\B")));
    assert!(!same_path(Path::new(r"C:\a\b"), Path::new(r"C:\a\bc")));
    for good in ["000001", "journal.jsonl", "x_y-z.json"] {
        assert!(is_store_name(good), "{good}");
    }
    for bad in ["", ".", "..", "a.", "a b", "a:b", "é", "a\\b"] {
        assert!(!is_store_name(bad), "{bad:?}");
    }
}

#[test]
#[ignore = "needs admin rights: creates objects owned by Administrators with the strict constants"]
fn strict_policy_accepts_an_install_shaped_tree() {
    let s = Scratch::new("strict-admin");
    let data = s.path("data");
    let strict = StorageRoots::new(&data).unwrap();
    assert!(strict.make_dir(&data, ObjectKind::DataRoot).unwrap());
    assert!(
        strict
            .make_dir(&strict.sessions_path(), ObjectKind::Sessions)
            .unwrap()
    );
    assert!(
        strict
            .make_dir(&strict.quarantine_path(), ObjectKind::Store)
            .unwrap()
    );
    let session = strict.create_session().unwrap();
    session.create_file(JOURNAL_FILE).unwrap();
    strict.write_index(&SessionIndex::default()).unwrap();
    let sec =
        secure::handle_security(&secure::open_for_security(&strict.index_path()).unwrap()).unwrap();
    assert_eq!(
        sec.owner.as_deref(),
        Some(purge_win::sid::ADMINISTRATORS_SID)
    );
    let serial = real_serial(&data);
    session
        .create_op_dir(&s.path(r"app\a"), serial, OpId(1))
        .unwrap();
}

#[test]
#[ignore = "needs a second fixed NTFS volume: set PURGE_TEST_OTHER_VOLUME_DIR to a writable directory on it (VM only)"]
fn other_volume_gets_its_own_hidden_quarantine() {
    let other = PathBuf::from(std::env::var_os("PURGE_TEST_OTHER_VOLUME_DIR").unwrap());
    let s = Scratch::new("xvol");
    let roots = StorageRoots::install_relaxed(&s.path("data")).unwrap();
    let session = roots.create_session().unwrap();
    let source = other.join(format!("purge-store-xvol-{:016x}.txt", sys::random_u64()));
    std::fs::write(&source, b"x").unwrap();
    let mover = MoveHandle::open(&source).unwrap();
    let serial = mover.file_id().unwrap().volume_serial;
    let op = session.create_op_dir(&source, serial, OpId(1)).unwrap();
    assert!(matches!(op.root(), QuarantineRoot::Volume { .. }));
    mover.rename_into(&op, "moved.txt").unwrap();
    assert!(op.item_path("moved.txt").exists());
    // Only this test's session directory goes; `.purge-q` itself stays.
    let session_q = op.path().parent().unwrap().to_path_buf();
    drop((op, mover));
    std::fs::remove_dir_all(&session_q).unwrap();
}

/// S1: a store file is read and written through the handle that was checked. While it is open, the
/// name cannot be pointed at another file; what is read is what was checked.
#[test]
fn store_files_are_used_through_the_checked_handle() {
    let (s, roots) = fixture("handle");
    let session = roots.create_session().unwrap();
    let rel = backup_rel(BackupKind::Registry, OpId(1));
    let mut file = session.create_file(&rel).unwrap();
    file.write_all(b"checked").unwrap();
    file.sync().unwrap();
    file.sync_dir().unwrap();
    assert_eq!(file.size().unwrap(), 7);
    let path = file.report_path();
    drop(file);

    let mut opened = session.open_file(&rel).unwrap();
    // Swapping the name for another file fails while the checked handle is open.
    std::fs::write(s.path("other.json"), b"planted").unwrap();
    assert!(std::fs::rename(s.path("other.json"), &path).is_err());
    assert!(std::fs::rename(&path, s.path("moved.json")).is_err());
    assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
    assert_eq!(opened.read_all(1 << 10).unwrap(), b"checked");
    drop(opened);

    // The reader's limit is checked before anything is read.
    let mut opened = session.open_file(&rel).unwrap();
    assert!(matches!(
        opened.read_all(6),
        Err(StorageError::TooLarge {
            bytes: 7,
            max: 6,
            ..
        })
    ));
    // Only a file the caller created can be discarded through its handle.
    assert!(matches!(
        opened.discard(),
        Err(StorageError::Io {
            source: FsError::WrongKind,
            ..
        })
    ));
    assert!(path.exists());
    let created = session
        .create_file(&backup_rel(BackupKind::Registry, OpId(2)))
        .unwrap();
    let created_path = created.report_path();
    created.discard().unwrap();
    assert!(!created_path.exists());
    // The name is free again.
    session
        .create_file(&backup_rel(BackupKind::Registry, OpId(2)))
        .unwrap();
}

/// M1: a process holding the index open without the sharing the store needs makes the index
/// busy, never malformed or replaced by an empty one.
#[test]
fn an_index_held_open_by_another_process_is_busy() {
    use std::os::windows::fs::OpenOptionsExt;
    let (_s, roots) = fixture("busy");
    let session = roots.create_session().unwrap();
    let written = roots
        .update_index(|index| index.upsert(summary(session.id().clone(), 5, 10)))
        .unwrap();

    // A reader that shares only reading: the index cannot be replaced.
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(roots.index_path())
        .unwrap();
    let err = roots
        .update_index(|index| index.upsert(summary(session.id().clone(), 5, 20)))
        .unwrap_err();
    assert!(matches!(err, StorageError::IndexBusy { .. }), "{err}");
    assert!(err.is_index_unavailable());
    drop(holder);
    assert_eq!(roots.read_index().unwrap(), written);

    // A holder that shares nothing: the index cannot be read either.
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(roots.index_path())
        .unwrap();
    let err = roots.read_index().unwrap_err();
    assert!(matches!(err, StorageError::IndexBusy { .. }), "{err}");
    drop(holder);
    assert_eq!(roots.read_index().unwrap(), written);
}

/// M2: an index that is missing while sessions exist (rejected and renamed aside, or deleted) is
/// lost, never read as an empty index; writing a rebuilt one ends that.
#[test]
fn a_missing_index_with_sessions_is_lost_not_empty() {
    let (s, roots) = fixture("lost");
    let session = roots.create_session().unwrap();
    let written = roots
        .update_index(|index| index.upsert(summary(session.id().clone(), 5, 10)))
        .unwrap();
    std::fs::hard_link(roots.index_path(), s.path("second-name.json")).unwrap();
    assert!(matches!(
        roots.read_index(),
        Err(StorageError::Integrity {
            failure: IntegrityFailure::HardLinked { .. },
            renamed_to: Some(_),
            ..
        })
    ));
    for _ in 0..2 {
        let err = roots.read_index().unwrap_err();
        assert!(matches!(err, StorageError::IndexLost { .. }), "{err}");
        assert!(err.is_index_unavailable());
    }
    assert!(matches!(
        roots.update_index(|_| {}),
        Err(StorageError::IndexLost { .. })
    ));
    assert!(!roots.index_path().exists());
    roots.write_index(&written).unwrap();
    assert_eq!(roots.read_index().unwrap(), written);

    // Without any session, a missing index is an empty one (a fresh install).
    let (_s, empty) = fixture("lost-empty");
    std::fs::remove_file(empty.index_path()).unwrap();
    assert_eq!(empty.read_index().unwrap(), SessionIndex::default());
}

/// M3: a volume root that is a reparse point is refused before anything is created through it.
#[test]
fn a_volume_root_that_is_a_junction_is_refused() {
    let (s, roots) = fixture("rootjx");
    let canary = Canary::new(s.path("elsewhere"));
    junction(&s.path("voljx"), &canary.0);
    let roots = roots.with_volume_probe(Arc::new(FakeVolumes(vec![
        fake_volume(&s.0, true, "NTFS", 100 << 30),
        fake_volume(&s.path("voljx"), true, "NTFS", 100 << 30),
    ])));
    let session = roots.create_session().unwrap();
    let err = session
        .create_op_dir(&s.path(r"voljx\app\a.txt"), real_serial(&s.0), OpId(1))
        .unwrap_err();
    assert!(
        matches!(
            &err,
            StorageError::CannotBackUp {
                reason: CannotBackUpReason::Store(inner),
                ..
            } if matches!(
                inner.as_ref(),
                StorageError::VolumeRoot {
                    failure: IntegrityFailure::ReparsePoint { .. },
                    ..
                }
            )
        ),
        "{err}"
    );
    canary.intact();
}

/// M4: `.purge-q` is created only at a volume root that nobody but Administrators and SYSTEM can
/// take it away from, and (under the strict policy) only at a drive root.
#[test]
fn a_volume_root_others_could_rearrange_gets_no_quarantine() {
    let (s, roots) = fixture("rootacl");
    let me = purge_win::sid::current_user_sid().unwrap();
    let root = s.path("volbu");
    // Users may delete children of the root: they could rename `.purge-q` away and plant another.
    fs_write::create_dir_secure(
        &secure::extended_path(&root).unwrap(),
        &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;;0x100040;;;BU)"),
    )
    .unwrap();
    let roots = roots.with_volume_probe(Arc::new(FakeVolumes(vec![
        fake_volume(&s.0, true, "NTFS", 100 << 30),
        fake_volume(&root, true, "NTFS", 100 << 30),
    ])));
    let session = roots.create_session().unwrap();
    let err = session
        .create_op_dir(&root.join(r"app\a.txt"), real_serial(&s.0), OpId(1))
        .unwrap_err();
    assert!(
        matches!(
            &err,
            StorageError::CannotBackUp {
                reason: CannotBackUpReason::Store(inner),
                ..
            } if matches!(
                inner.as_ref(),
                StorageError::VolumeRoot {
                    failure: IntegrityFailure::ForeignAccess { sid: Some(sid), mask },
                    ..
                } if sid == "S-1-5-32-545" && mask & 0x40 != 0
            )
        ),
        "{err}"
    );
    assert_eq!(names(&root), Vec::<String>::new());

    // Under the strict policy a volume mounted in a folder gets no `.purge-q` at all; nothing on
    // disk is looked at.
    let SessionDir { id, dir, .. } = session;
    let strict = StorageRoots::new(roots.data_root())
        .unwrap()
        .with_volume_probe(Arc::new(FakeVolumes(vec![
            fake_volume(&s.0, true, "NTFS", 100 << 30),
            fake_volume(&s.path("volb"), true, "NTFS", 100 << 30),
        ])));
    let strict_session = SessionDir {
        roots: strict,
        id,
        dir,
    };
    assert_eq!(
        strict_session
            .create_op_dir(&s.path(r"volb\app\a.txt"), real_serial(&s.0), OpId(1))
            .unwrap_err(),
        StorageError::CannotBackUp {
            path: s.path(r"volb\app\a.txt"),
            reason: CannotBackUpReason::MountedFolder,
        }
    );
    assert_eq!(names(&s.path("volb")), Vec::<String>::new());
}

#[test]
fn a_quarantined_item_is_opened_through_the_op_dir_handle() {
    use std::os::windows::fs::OpenOptionsExt;
    let (s, roots) = fixture("openitem");
    let session = roots.create_session().unwrap();
    let serial = real_serial(&s.0);
    std::fs::create_dir(s.path("app")).unwrap();
    let source = s.path(r"app\held. ");
    std::fs::write(secure::extended_path(&source).unwrap(), b"payload").unwrap();
    let op = session.create_op_dir(&source, serial, OpId(7)).unwrap();
    MoveHandle::open(&source)
        .unwrap()
        .rename_into(&op, "held. ")
        .unwrap();
    let moved = op.item_path("held. ");
    let id = purge_win::fs::file_id(&secure::extended_path(&moved).unwrap()).unwrap();

    // Present: the facts come from the handle, which can rename.
    let item = op.open_item("held. ").unwrap().expect("present");
    assert_eq!(item.leaf(), "held. ");
    assert_eq!(item.file_id(), id);
    assert!(!item.is_dir());
    assert_eq!(item.reparse_tag(), 0);
    assert_eq!(item.n_links(), 1);
    assert_eq!(item.size(), 7);
    assert!(same_path(Path::new(item.final_path()), &moved));
    assert!(item.mover().is_some());
    drop(item);

    // Missing, and names that are not one plain component.
    assert!(op.open_item("gone.txt").unwrap().is_none());
    for bad in ["", "..", r"a\b", "a/b", "x:stream"] {
        assert!(
            matches!(op.open_item(bad), Err(StorageError::InvalidPath(_))),
            "{bad:?}"
        );
    }

    // In use without delete sharing: the facts, but no mover.
    let user = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(secure::extended_path(&moved).unwrap())
        .unwrap();
    let item = op.open_item("held. ").unwrap().expect("present");
    assert_eq!(item.file_id(), id);
    assert!(item.mover().is_none());
    assert!(item.into_mover().is_none());
    drop(user);

    // The mover renames the very object it was opened on.
    let mover = op
        .open_item("held. ")
        .unwrap()
        .unwrap()
        .into_mover()
        .unwrap();
    let back = session.create_op_dir(&source, serial, OpId(8)).unwrap();
    mover.rename_into(&back, "held. ").unwrap();
    drop(mover);
    assert!(op.open_item("held. ").unwrap().is_none());
    let renamed = back.open_item("held. ").unwrap().unwrap();
    assert_eq!(renamed.file_id(), id);

    // A directory and a junction are opened themselves, never followed.
    std::fs::create_dir(op.item_path("sub")).unwrap();
    let dir = op.open_item("sub").unwrap().unwrap();
    assert!(dir.is_dir());
    let canary = Canary::new(s.path("elsewhere"));
    junction(&op.item_path("link"), &canary.0);
    let link = op.open_item("link").unwrap().unwrap();
    assert_ne!(link.reparse_tag(), 0);
    assert!(same_path(
        Path::new(link.final_path()),
        &op.item_path("link")
    ));
    drop(link);
    canary.intact();
}

#[test]
fn an_unstarted_session_dir_is_removed_by_handle() {
    let (_s, roots) = fixture("unstarted");
    // Empty.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    let id = session.id().clone();
    session.remove_unstarted().unwrap();
    assert!(!path.exists());
    assert!(roots.list_sessions().unwrap().sessions.is_empty());
    assert!(roots.open_session(&id).is_err());

    // Only the scan copy.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    let mut scan = session.create_file(SCAN_FILE).unwrap();
    scan.write_all(b"{}").unwrap();
    drop(scan);
    session.remove_unstarted().unwrap();
    assert!(!path.exists());

    // The scan copy and a zero-byte journal (a crash before the header's first byte): removed, both
    // files by handle (M2 recovery fix pass; refused before).
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    session.create_file(SCAN_FILE).unwrap();
    session.create_file(JOURNAL_FILE).unwrap();
    session.remove_unstarted().unwrap();
    assert!(!path.exists());

    // A zero-byte journal alone: removed too.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    session.create_file(JOURNAL_FILE).unwrap();
    session.remove_unstarted().unwrap();
    assert!(!path.exists());

    // A journal with a byte in it (the run started): refused, nothing deleted.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    session.create_file(SCAN_FILE).unwrap();
    let mut journal = session.create_file(JOURNAL_FILE).unwrap();
    journal.write_all(b"{").unwrap();
    drop(journal);
    let err = session.remove_unstarted().unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Io {
                source: FsError::DirNotEmpty,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(names(&path), [JOURNAL_FILE, SCAN_FILE]);

    // Any other entry, even without a journal: refused.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    std::fs::write(path.join("stray.txt"), b"x").unwrap();
    assert!(matches!(
        session.remove_unstarted(),
        Err(StorageError::Io {
            source: FsError::DirNotEmpty,
            ..
        })
    ));
    assert_eq!(names(&path), ["stray.txt"]);

    // A scan copy that fails the store file check is renamed aside, not deleted, and the directory
    // stays.
    let session = roots.create_session().unwrap();
    let path = session.path().to_path_buf();
    session.create_file(SCAN_FILE).unwrap();
    std::fs::hard_link(path.join(SCAN_FILE), _s.path("outside.json")).unwrap();
    assert!(matches!(
        session.remove_unstarted(),
        Err(StorageError::Integrity {
            failure: IntegrityFailure::HardLinked { .. },
            ..
        })
    ));
    assert!(path.exists());
    assert!(_s.path("outside.json").exists());
}

#[test]
fn a_backup_file_is_deleted_by_handle() {
    let (s, roots) = fixture("delbackup");
    let session = roots.create_session().unwrap();
    // The `def` directory does not exist yet.
    let def = backup_rel(BackupKind::Definition, OpId(2));
    assert_eq!(session.delete_backup_file(&def).unwrap(), None);

    let rel = backup_rel(BackupKind::Registry, OpId(1));
    let mut file = session.create_file(&rel).unwrap();
    file.write_all(b"0123456789").unwrap();
    drop(file);
    let path = session.path().join(&rel);
    assert_eq!(session.delete_backup_file(&rel).unwrap(), Some(10));
    assert!(!path.exists());
    assert_eq!(session.delete_backup_file(&rel).unwrap(), None);

    let mut file = session.create_file(&def).unwrap();
    file.write_all(b"{}").unwrap();
    drop(file);
    assert_eq!(session.delete_backup_file(&def).unwrap(), Some(2));

    // Only files in `reg` and `def`.
    session.create_file(JOURNAL_FILE).unwrap();
    for bad in [
        JOURNAL_FILE,
        SCAN_FILE,
        REPORT_FILE,
        "",
        "reg",
        r"reg\..\journal.jsonl",
        r"other\x",
        r"reg\sub\x",
    ] {
        assert!(
            matches!(
                session.delete_backup_file(bad),
                Err(StorageError::InvalidPath(_))
            ),
            "{bad:?}"
        );
    }
    assert!(session.path().join(JOURNAL_FILE).exists());

    // A directory at the name fails the store file check: renamed aside, not deleted.
    let dir_rel = backup_rel(BackupKind::Registry, OpId(3));
    std::fs::create_dir(session.path().join(&dir_rel)).unwrap();
    let err = session.delete_backup_file(&dir_rel).unwrap_err();
    let StorageError::Integrity {
        failure: IntegrityFailure::WrongKind {
            expected_dir: false,
        },
        renamed_to: Some(aside),
        ..
    } = &err
    else {
        panic!("{err}");
    };
    assert!(aside.is_dir());

    // A file with a second name elsewhere fails the store file check: renamed aside, not deleted.
    let linked = backup_rel(BackupKind::Registry, OpId(4));
    session.create_file(&linked).unwrap();
    std::fs::hard_link(session.path().join(&linked), s.path("outside.json")).unwrap();
    let err = session.delete_backup_file(&linked).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Integrity {
                failure: IntegrityFailure::HardLinked { n_links: 2 },
                renamed_to: Some(_),
                ..
            }
        ),
        "{err}"
    );
    assert!(s.path("outside.json").exists());
    assert_eq!(std::fs::metadata(s.path("outside.json")).unwrap().len(), 0);
}

// ---------------------------------------------------------------------------------------------------
// The writer lock (single writer, review R3)
// ---------------------------------------------------------------------------------------------------

/// A second writer is refused while the first holds the lock, waits for it when given the time, and
/// gets it once the first drops it. The lock is a handle that shares nothing, so a second writer in
/// this process is kept out exactly as one in another process.
#[test]
fn a_second_writer_waits_for_the_first_or_is_refused() {
    let (_s, roots) = fixture("writer");
    let first = roots.lock_writer_within(Duration::ZERO).unwrap();
    assert!(roots.writer_busy().unwrap());

    let started = std::time::Instant::now();
    let err = roots
        .lock_writer_within(Duration::from_millis(300))
        .unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(
        err,
        StorageError::WriterBusy {
            path: roots.sessions_path().join(WRITER_LOCK_FILE)
        }
    );

    // A waiting writer gets the lock as soon as the first is dropped.
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let started = std::time::Instant::now();
            let lock = roots.lock_writer_within(Duration::from_secs(10)).unwrap();
            (started.elapsed(), lock)
        });
        std::thread::sleep(Duration::from_millis(400));
        drop(first);
        let (waited, second) = waiter.join().unwrap();
        assert!(waited >= Duration::from_millis(300), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert!(roots.writer_busy().unwrap());
        drop(second);
    });
    assert!(!roots.writer_busy().unwrap());
    roots.lock_writer_within(Duration::ZERO).unwrap();
}

/// A waiter can take the lock during the short gaps between holders.
#[test]
fn a_waiting_writer_catches_short_gaps_between_holders() {
    use std::cell::Cell;

    const ROUNDS: usize = 64;
    let (_s, roots) = fixture("writer-handoff");
    let mut busy = 0;
    for _ in 0..ROUNDS {
        let clock = Cell::new(Duration::ZERO);
        let mut holder = Some(roots.lock_writer().unwrap());
        // Drive the timing in 50 ms periods, with a gap from 8 to 42 ms.
        // Each handoff and each attempt use real handles on writer.lock.
        let outcome = roots.poll_writer_lock(
            Duration::from_millis(200),
            || clock.get(),
            |pause| {
                let previous = clock.get();
                let now = previous + pause;
                clock.set(now);
                let in_gap = (8..42).contains(&(now.as_millis() % 50));
                if in_gap || now.as_millis() / 50 != previous.as_millis() / 50 {
                    drop(holder.take());
                }
                if !in_gap && holder.is_none() {
                    holder = Some(roots.lock_writer().unwrap());
                }
            },
        );
        match outcome {
            Ok(_) => {}
            Err(StorageError::WriterBusy { .. }) => busy += 1,
            Err(err) => panic!("{err}"),
        }
    }
    assert_eq!(busy, 0, "{busy} of {ROUNDS} waiters missed the gap");
}

/// Index updates from many writers at once, each under the writer lock (as every writing operation
/// makes them), keep every entry: the read-modify-write of one writer never overlaps another's.
#[test]
fn index_updates_under_the_writer_lock_keep_every_entry() {
    use std::fmt::Write as _;
    use std::time::Instant;

    let (_s, roots) = fixture("writer-index");
    let ids: Vec<SessionId> = (0..6)
        .map(|_| roots.create_session().unwrap().id().clone())
        .collect();
    let timings = std::thread::scope(|scope| {
        let mut writers = Vec::with_capacity(ids.len());
        for id in &ids {
            let roots = &roots;
            writers.push(scope.spawn(move || {
                let mut attempts = Vec::with_capacity(4);
                for bytes in 1..=4 {
                    let started = Instant::now();
                    let writer = roots.lock_writer_within(Duration::from_secs(30));
                    let acquired = Instant::now();
                    let waited = acquired.duration_since(started);
                    let (held, result) = match writer {
                        Ok(writer) => {
                            let result = roots
                                .update_index(|index| index.upsert(summary(id.clone(), 5, bytes)))
                                .map(drop);
                            drop(writer);
                            (Some(acquired.elapsed()), result)
                        }
                        Err(err) => (None, Err(err)),
                    };
                    let failed = result.is_err();
                    attempts.push((bytes, waited, held, result));
                    if failed {
                        break;
                    }
                }
                (id, attempts)
            }));
        }
        writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>()
    });
    let timing_report = || {
        let mut report = String::new();
        for (id, attempts) in &timings {
            for (bytes, waited, held, result) in attempts {
                writeln!(
                    report,
                    "{id} update {bytes} waited {waited:?}, held {held:?}, result {result:?}"
                )
                .unwrap();
            }
        }
        report
    };
    assert!(
        timings
            .iter()
            .flat_map(|(_, attempts)| attempts)
            .all(|(_, _, _, result)| result.is_ok()),
        "an index writer failed\n{}",
        timing_report()
    );
    let index = roots.read_index().unwrap_or_else(|err| {
        panic!(
            "could not read the final index: {err:?}\n{}",
            timing_report()
        )
    });
    for id in &ids {
        assert_eq!(
            index.get(id).map(|entry| entry.backup_bytes),
            Some(4),
            "{id}\n{}",
            timing_report()
        );
    }
}

/// Readers never take the lock: the layout check, the index, the session listing and a session
/// read while a writer holds it.
#[test]
fn readers_are_not_blocked_by_the_writer_lock() {
    let (_s, roots) = fixture("writer-read");
    let session = roots.create_session().unwrap();
    let written = roots
        .update_index(|index| index.upsert(summary(session.id().clone(), 5, 10)))
        .unwrap();
    let _held = roots.lock_writer().unwrap();
    roots.check().unwrap();
    assert_eq!(roots.read_index().unwrap(), written);
    assert_eq!(
        roots.list_sessions().unwrap().sessions,
        [session.id().clone()]
    );
    roots.open_session(session.id()).unwrap();
}

/// The lock file is created once, empty, with the store file descriptor (under the relaxed policy the
/// test user's stand-in for the admin-only one), stays, and locks nothing while nobody holds it.
#[test]
fn the_lock_file_is_a_checked_store_file_that_stays() {
    let (_s, roots) = fixture("writer-file");
    let path = roots.sessions_path().join(WRITER_LOCK_FILE);
    assert!(!path.exists());
    drop(roots.lock_writer().unwrap());
    assert!(path.is_file());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    let handle = secure::open_for_security(&ext(&path).unwrap()).unwrap();
    let security = secure::handle_security(&handle).unwrap();
    drop(handle);
    let object = ObjectFacts {
        reparse_tag: 0,
        is_dir: false,
        n_links: 1,
        owner: security.owner.clone(),
        dacl_protected: security.dacl_protected,
        dacl: security.dacl,
    };
    verdict(roots.policy(), ObjectKind::StoreFile, &object).unwrap();
    // The index and the session listing do not see it.
    assert_eq!(roots.read_index().unwrap(), SessionIndex::default());
    assert!(roots.list_sessions().unwrap().sessions.is_empty());
    drop(roots.lock_writer_within(Duration::ZERO).unwrap());
}

/// An object planted at the lock's name that fails the store file check (here a directory) refuses
/// that attempt and is renamed aside, never adopted; the next attempt creates the lock file.
#[test]
fn a_planted_lock_object_is_renamed_aside() {
    let (_s, roots) = fixture("writer-planted");
    let path = roots.sessions_path().join(WRITER_LOCK_FILE);
    std::fs::create_dir(&path).unwrap();
    let err = roots.lock_writer_within(Duration::ZERO).unwrap_err();
    let StorageError::Integrity { renamed_to, .. } = &err else {
        panic!("{err}");
    };
    assert!(renamed_to.is_some(), "{err}");
    roots.lock_writer_within(Duration::ZERO).unwrap();
    assert!(path.is_file());
}

/// Set only in the child process of [`a_writer_that_dies_releases_the_lock`]: the data root.
const LOCK_CHILD_ROOT: &str = "PURGE_STORE_LOCK_CHILD_ROOT";

/// The child of [`a_writer_that_dies_releases_the_lock`]: takes the lock, says so, and waits to be
/// killed. Without its environment variable it does nothing.
#[test]
fn writer_lock_child() {
    let Ok(root) = std::env::var(LOCK_CHILD_ROOT) else {
        return;
    };
    let roots = StorageRoots::relaxed(Path::new(&root)).unwrap();
    let _lock = roots.lock_writer_within(Duration::from_secs(10)).unwrap();
    std::fs::write(Path::new(&root).with_extension("locked"), b"1").unwrap();
    std::thread::sleep(Duration::from_secs(120));
}

/// A writer killed while it holds the lock (a crash) releases it: Windows closes the handle when the
/// process ends, and the file left behind locks nothing.
#[test]
fn a_writer_that_dies_releases_the_lock() {
    let (s, roots) = fixture("writer-crash");
    let marker = s.path("data").with_extension("locked");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "storage::tests::writer_lock_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(LOCK_CHILD_ROOT, s.path("data"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !marker.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never took the lock"
        );
        if let Some(status) = child.try_wait().unwrap() {
            panic!("the child ended before it took the lock: {status}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(roots.writer_busy().unwrap());
    assert!(matches!(
        roots.lock_writer_within(Duration::from_millis(100)),
        Err(StorageError::WriterBusy { .. })
    ));
    child.kill().unwrap();
    child.wait().unwrap();
    roots.lock_writer_within(Duration::from_secs(10)).unwrap();
}

/// The probe before a dialog retries for [`WRITER_PROBE_WAIT`]: a lock held for a moment (another
/// broker's probe, a scanner opening the file) is not a busy writer; one held throughout is.
#[test]
fn the_busy_probe_rides_out_a_momentary_holder() {
    let (_s, roots) = fixture("writer-probe");
    let held = roots.lock_writer_within(Duration::ZERO).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(held);
        });
        assert!(!roots.writer_busy().unwrap(), "a 60 ms holder is not busy");
    });
    let _held = roots.lock_writer_within(Duration::ZERO).unwrap();
    let started = std::time::Instant::now();
    assert!(roots.writer_busy().unwrap());
    assert!(started.elapsed() >= WRITER_PROBE_WAIT);
}

/// Set only in the children of [`two_processes_write_the_index_one_at_a_time`]: the data root, and the
/// file the child writes its lock intervals to.
const INDEX_CHILD_ROOT: &str = "PURGE_STORE_INDEX_CHILD_ROOT";
const INDEX_CHILD_LOG: &str = "PURGE_STORE_INDEX_CHILD_LOG";
/// Index updates each child makes.
const INDEX_CHILD_UPDATES: usize = 12;

/// A child of [`two_processes_write_the_index_one_at_a_time`]: each update under the writer lock, as
/// every writing operation makes them, with the time the lock was held logged. Without its environment
/// variables it does nothing.
#[test]
fn writer_index_child() {
    let (Ok(root), Ok(log)) = (
        std::env::var(INDEX_CHILD_ROOT),
        std::env::var(INDEX_CHILD_LOG),
    ) else {
        return;
    };
    let roots = StorageRoots::relaxed(Path::new(&root)).unwrap();
    let nanos = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    };
    let mut lines = String::new();
    for _ in 0..INDEX_CHILD_UPDATES {
        let id = SessionId::new(sys::now(), sys::random_u64());
        let writer = roots.lock_writer_within(Duration::from_secs(60)).unwrap();
        let from = nanos();
        roots
            .update_index(|index| index.upsert(summary(id.clone(), 5, 1)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let to = nanos();
        drop(writer);
        lines.push_str(&format!("{from} {to}\n"));
    }
    std::fs::write(log, lines).unwrap();
}

/// Two processes updating one index at once, each under the writer lock: their lock intervals never
/// overlap and the index keeps every entry of both (single writer, review R3; unlocked, such writers
/// lost entries and failed with sharing violations on the index's temporary file).
#[test]
fn two_processes_write_the_index_one_at_a_time() {
    let (s, roots) = fixture("writer-two-processes");
    let spawn = |log: &str| {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "storage::tests::writer_index_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(INDEX_CHILD_ROOT, s.path("data"))
            .env(INDEX_CHILD_LOG, s.path(log))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut children = [spawn("a.log"), spawn("b.log")];
    for child in &mut children {
        assert!(child.wait().unwrap().success());
    }
    let mut intervals: Vec<(u128, u128)> = ["a.log", "b.log"]
        .iter()
        .flat_map(|log| {
            std::fs::read_to_string(s.path(log))
                .unwrap()
                .lines()
                .map(|line| {
                    let (from, to) = line.split_once(' ').unwrap();
                    (from.parse().unwrap(), to.parse().unwrap())
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(intervals.len(), 2 * INDEX_CHILD_UPDATES);
    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        assert!(
            pair[0].1 <= pair[1].0,
            "two writers held the lock at once: {pair:?}"
        );
    }
    assert_eq!(
        roots.read_index().unwrap().sessions.len(),
        2 * INDEX_CHILD_UPDATES,
        "no index update was lost"
    );
}

// ---- the fingerprint store: `fp` and `fp\msitables` (DECISIONS 2026-11-22, fp checked) ----

const FP_DOC: &str = "fp-aaaa.json";
const FP_TEMP: &str = "fp-aaaa.json.4242-0.tmp";

/// Asserts an integrity refusal at `path` whose failure `failure_is` accepts, which renamed the object
/// aside.
fn assert_renamed(err: &StorageError, path: &Path, failure_is: fn(&IntegrityFailure) -> bool) {
    let StorageError::Integrity {
        path: failed,
        failure,
        renamed_to,
        rename_error,
    } = err
    else {
        panic!("expected an integrity refusal, got {err}");
    };
    assert!(same_path(failed, path), "{}", failed.display());
    assert!(failure_is(failure), "{failure}");
    assert_eq!(*rename_error, None);
    let to = renamed_to.clone().expect("renamed aside");
    assert_eq!(to.parent(), path.parent());
    assert!(!path.exists());
}

fn sddl_of(path: &Path) -> String {
    secure::handle_sddl(&secure::open_for_security(path).unwrap()).unwrap()
}

#[test]
fn fp_and_msitables_are_checked_store_directories() {
    let (_s, roots) = fixture("fpdirs");
    let fp = roots.fp_dir().unwrap();
    assert!(same_path(fp.path(), &roots.fp_path()));
    // `msitables` is created on first use, protected and admin-only (plus the test user).
    assert!(!roots.msi_tables_path().exists());
    let tables = roots.msi_tables_dir().unwrap();
    assert!(same_path(tables.path(), &roots.msi_tables_path()));
    let sddl = sddl_of(&roots.msi_tables_path());
    assert!(sddl.contains("D:P") && !sddl.contains(";BU)"), "{sddl}");
    // A missing `fp` is recreated by the pre-flight, as the installer would.
    drop((fp, tables));
    std::fs::remove_dir(roots.msi_tables_path()).unwrap();
    std::fs::remove_dir(roots.fp_path()).unwrap();
    roots.check().unwrap();
    assert!(roots.fp_path().is_dir());
}

#[test]
fn a_junction_as_fp_or_msitables_is_renamed_aside_and_never_followed() {
    for msitables in [false, true] {
        let (s, roots) = fixture("fpjunction");
        let canary = Canary::new(s.path("elsewhere"));
        let path = if msitables {
            roots.msi_tables_path()
        } else {
            roots.fp_path()
        };
        if path.exists() {
            std::fs::remove_dir(&path).unwrap();
        }
        junction(&path, &canary.0);
        let open = || {
            if msitables {
                roots.msi_tables_dir()
            } else {
                roots.fp_dir()
            }
        };
        let err = open().unwrap_err();
        assert_renamed_reparse(&err, &path);
        canary.intact();
        if !msitables {
            // The broker's start pre-flight recreates `fp`.
            roots.check().unwrap();
        }
        // The next use creates a fresh directory and writes into it, never into the target.
        let dir = open().unwrap();
        dir.replace(FP_DOC, FP_TEMP, b"doc").unwrap();
        assert_eq!(dir.read(FP_DOC, 16).unwrap().unwrap(), b"doc");
        canary.intact();
    }
}

#[test]
fn a_user_writable_fp_is_detected_and_renamed_aside() {
    let (_s, roots) = fixture("fpacl");
    // `fp` as a careless restore or installer might leave it: Users may modify it and all below.
    std::fs::remove_dir(roots.fp_path()).unwrap();
    let open = format!(
        "{}(A;OICI;0x1301bf;;;BU)",
        roots.policy().sddl_for(ObjectKind::Store)
    );
    fs_write::create_dir_secure(&ext(&roots.fp_path()).unwrap(), &open).unwrap();
    std::fs::write(roots.fp_path().join(FP_DOC), b"old").unwrap();
    let err = roots.check().unwrap_err();
    assert_renamed(
        &err,
        &roots.fp_path(),
        |f| matches!(f, IntegrityFailure::ForeignAccess { sid: Some(sid), .. } if sid == "S-1-5-32-545"),
    );
    // Nothing in it was read or written; the next use starts an admin-only `fp`.
    let fp = roots.fp_dir().unwrap();
    assert_eq!(fp.read(FP_DOC, 16).unwrap(), None);
    assert!(!sddl_of(&roots.fp_path()).contains(";BU)"));

    // A `msitables` an older broker made by path (`create_dir_all`: inherited, unprotected DACL) is
    // renamed aside once and replaced by a protected one.
    std::fs::create_dir(roots.msi_tables_path()).unwrap();
    let err = roots.msi_tables_dir().unwrap_err();
    assert_renamed(&err, &roots.msi_tables_path(), |f| {
        matches!(f, IntegrityFailure::UnprotectedDacl)
    });
    roots.msi_tables_dir().unwrap();
}

#[test]
fn fingerprint_files_are_replaced_atomically_and_read_back() {
    let (_s, roots) = fixture("fpwrite");
    let fp = roots.fp_dir().unwrap();
    assert_eq!(fp.read(FP_DOC, 1 << 20).unwrap(), None);
    fp.replace(FP_DOC, FP_TEMP, b"one").unwrap();
    assert_eq!(fp.read(FP_DOC, 1 << 20).unwrap().unwrap(), b"one");
    // A reader holding the old document does not stop the replacement.
    let held = std::fs::File::open(roots.fp_path().join(FP_DOC)).unwrap();
    fp.replace(FP_DOC, "fp-aaaa.json.4242-1.tmp", b"two")
        .unwrap();
    drop(held);
    assert_eq!(fp.read(FP_DOC, 1 << 20).unwrap().unwrap(), b"two");
    assert_eq!(names(&roots.fp_path()), [FP_DOC]);
    // The written file is Purge's: protected, admin-only (plus the test user).
    let sddl = sddl_of(&roots.fp_path().join(FP_DOC));
    assert!(sddl.contains("D:P") && !sddl.contains(";BU)"), "{sddl}");
    // Over the reader's limit: refused, nothing returned.
    assert!(matches!(
        fp.read(FP_DOC, 2),
        Err(StorageError::TooLarge { bytes: 3, .. })
    ));
    // Only plain names Purge generates; never a path, and never the document as its own temporary.
    for bad in [r"..\x.json", "a/b", "x:s", "", "a b", "x."] {
        assert!(
            matches!(fp.read(bad, 16), Err(StorageError::InvalidPath(_))),
            "{bad:?}"
        );
        assert!(fp.replace(bad, FP_TEMP, b"x").is_err(), "{bad:?}");
        assert!(fp.replace(FP_DOC, bad, b"x").is_err(), "{bad:?}");
    }
    assert!(matches!(
        fp.replace(FP_DOC, "FP-AAAA.JSON", b"x"),
        Err(StorageError::InvalidPath(_))
    ));
    // A leftover temporary file of Purge's own (a crash between the write and the rename) goes.
    drop(
        fs_write::create_file_secure(
            &ext(&roots.fp_path().join(FP_TEMP)).unwrap(),
            &roots.policy().sddl_for(ObjectKind::StoreFile),
        )
        .unwrap(),
    );
    fp.replace(FP_DOC, FP_TEMP, b"three").unwrap();
    assert_eq!(fp.read(FP_DOC, 16).unwrap().unwrap(), b"three");
    assert_eq!(names(&roots.fp_path()), [FP_DOC]);
}

#[test]
fn planted_objects_at_a_fingerprint_name_are_renamed_aside_and_never_followed() {
    let (s, roots) = fixture("fpplant");
    let fp = roots.fp_dir().unwrap();
    fp.replace(FP_DOC, FP_TEMP, b"doc").unwrap();
    let canary = Canary::new(s.path("elsewhere"));
    let outside = s.path("outside.txt");
    std::fs::write(&outside, b"outside").unwrap();
    let temp = roots.fp_path().join(FP_TEMP);
    let doc = roots.fp_path().join(FP_DOC);

    // A junction with the temporary name (how the `\RPC Control` trick starts).
    junction(&temp, &canary.0);
    let err = fp.replace(FP_DOC, FP_TEMP, b"new").unwrap_err();
    assert_renamed_reparse(&err, &temp);
    canary.intact();
    assert_eq!(fp.read(FP_DOC, 16).unwrap().unwrap(), b"doc");

    // A hard link with the temporary name: its other name is never written.
    std::fs::hard_link(&outside, &temp).unwrap();
    let err = fp.replace(FP_DOC, FP_TEMP, b"new").unwrap_err();
    assert_renamed(&err, &temp, |f| {
        matches!(f, IntegrityFailure::HardLinked { .. })
    });
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");

    // A symbolic link with the temporary name, where this account may create one.
    if std::os::windows::fs::symlink_file(&outside, &temp).is_ok() {
        let err = fp.replace(FP_DOC, FP_TEMP, b"new").unwrap_err();
        assert_renamed_reparse(&err, &temp);
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    }

    // The same at the document's own name, for a write and for a read.
    std::fs::remove_file(&doc).unwrap();
    junction(&doc, &canary.0);
    let err = fp.replace(FP_DOC, FP_TEMP, b"new").unwrap_err();
    assert_renamed_reparse(&err, &doc);
    canary.intact();
    std::fs::hard_link(&outside, &doc).unwrap();
    let err = fp.read(FP_DOC, 1 << 20).unwrap_err();
    assert_renamed(&err, &doc, |f| {
        matches!(f, IntegrityFailure::HardLinked { .. })
    });
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");

    // Nothing was followed, and the store still works.
    fp.replace(FP_DOC, FP_TEMP, b"new").unwrap();
    assert_eq!(fp.read(FP_DOC, 16).unwrap().unwrap(), b"new");
    canary.intact();
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
}

#[test]
fn the_sweep_deletes_only_old_plain_files_it_opened_by_handle() {
    use std::time::SystemTime;
    let (s, roots) = fixture("fpsweep");
    let fp = roots.fp_dir().unwrap();
    let dir = roots.fp_path();
    let is_temp = |name: &str| name.starts_with("fp-") && name.ends_with(".tmp");
    let old = SystemTime::now() - Duration::from_secs(3600);
    let make = |name: &str, written: SystemTime| {
        let path = dir.join(name);
        let file = std::fs::File::create(&path).unwrap();
        file.set_modified(written).unwrap();
        path
    };
    let stale = make("fp-a.json.1-0.tmp", old);
    let fresh = make("fp-a.json.1-1.tmp", SystemTime::now());
    let document = make(FP_DOC, old);
    let other = make("notes.tmp", old);
    // A directory, a junction, a hard link and a symbolic link with a temporary name: never entered,
    // followed or deleted.
    let folder = dir.join("fp-a.json.2-0.tmp");
    std::fs::create_dir(&folder).unwrap();
    let canary = Canary::new(s.path("elsewhere"));
    let linked_dir = dir.join("fp-a.json.2-1.tmp");
    junction(&linked_dir, &canary.0);
    let outside = s.path("outside.txt");
    std::fs::write(&outside, b"outside").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&outside)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let hard = dir.join("fp-a.json.2-2.tmp");
    std::fs::hard_link(&outside, &hard).unwrap();
    let symlink = dir.join("fp-a.json.2-3.tmp");
    let has_symlink = std::os::windows::fs::symlink_file(&outside, &symlink).is_ok();
    // A temporary file another handle holds open (a write in progress) is left.
    let held_path = dir.join("fp-a.json.3-0.tmp");
    let held = fs_write::create_file_secure(
        &ext(&held_path).unwrap(),
        &roots.policy().sddl_for(ObjectKind::StoreFile),
    )
    .unwrap();
    held.set_modified(old).unwrap();

    let cutoff = SystemTime::now() - Duration::from_secs(60);
    assert_eq!(fp.sweep(is_temp, cutoff), 1);
    assert!(!stale.exists());
    assert!(
        fresh.exists(),
        "younger than the cutoff: a write in progress"
    );
    assert!(document.exists() && other.exists());
    assert!(folder.is_dir());
    assert!(std::fs::symlink_metadata(&linked_dir).is_ok());
    canary.intact();
    assert_eq!(std::fs::read(&hard).unwrap(), b"outside");
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    if has_symlink {
        assert!(std::fs::symlink_metadata(&symlink).is_ok());
    }
    assert!(held_path.exists());
    drop(held);
    // Once closed, the held file is an old plain file like any other.
    assert_eq!(fp.sweep(is_temp, cutoff), 1);
    assert!(!held_path.exists());
    assert_eq!(fp.sweep(is_temp, cutoff), 0);
}

// ---- the local baseline cache: `baseline` (DECISIONS 2026-11-22, baseline checked) ----

const PART: &str = "local-Professional-26100.1-s1-aaaaaaaaaaaaaaaa.tsv.gz";
const PART_TEMP: &str = "local-Professional-26100.1-s1-aaaaaaaaaaaaaaaa.tsv.gz.4242.0.tmp";

#[test]
fn baseline_is_a_checked_store_directory_created_on_first_use() {
    let (_s, roots) = fixture("bldir");
    assert!(!roots.baseline_path().exists());
    let dir = roots.baseline_dir().unwrap();
    assert!(same_path(dir.path(), &roots.baseline_path()));
    let sddl = sddl_of(&roots.baseline_path());
    assert!(sddl.contains("D:P") && !sddl.contains(";BU)"), "{sddl}");
    dir.replace(PART, PART_TEMP, b"part").unwrap();
    assert_eq!(dir.read(PART, 16).unwrap().unwrap(), b"part");
    assert_eq!(names(&roots.baseline_path()), [PART]);
}

#[test]
fn a_junction_as_baseline_is_renamed_aside_and_never_followed() {
    let (s, roots) = fixture("bljunction");
    let canary = Canary::new(s.path("elsewhere"));
    junction(&roots.baseline_path(), &canary.0);
    let err = roots.baseline_dir().unwrap_err();
    assert_renamed_reparse(&err, &roots.baseline_path());
    canary.intact();
    let dir = roots.baseline_dir().unwrap();
    dir.replace(PART, PART_TEMP, b"part").unwrap();
    canary.intact();
}

#[test]
fn a_user_writable_or_inherited_baseline_is_detected_and_renamed_aside() {
    let (_s, roots) = fixture("blacl");
    let open = format!(
        "{}(A;OICI;0x1301bf;;;BU)",
        roots.policy().sddl_for(ObjectKind::Store)
    );
    fs_write::create_dir_secure(&ext(&roots.baseline_path()).unwrap(), &open).unwrap();
    std::fs::write(roots.baseline_path().join(PART), b"planted").unwrap();
    let err = roots.baseline_dir().unwrap_err();
    assert_renamed(
        &err,
        &roots.baseline_path(),
        |f| matches!(f, IntegrityFailure::ForeignAccess { sid: Some(sid), .. } if sid == "S-1-5-32-545"),
    );
    // The next use starts an empty, admin-only cache: nothing of the planted one is read.
    let dir = roots.baseline_dir().unwrap();
    assert_eq!(dir.read(PART, 16).unwrap(), None);
    drop(dir);

    // A cache directory an engine made by path (`create_dir`: inherited, unprotected DACL) is
    // renamed aside once and replaced by a protected one.
    std::fs::remove_dir(roots.baseline_path()).unwrap();
    std::fs::create_dir(roots.baseline_path()).unwrap();
    let err = roots.baseline_dir().unwrap_err();
    assert_renamed(&err, &roots.baseline_path(), |f| {
        matches!(f, IntegrityFailure::UnprotectedDacl)
    });
    roots.baseline_dir().unwrap();
}

#[test]
fn listing_and_removal_follow_nothing() {
    let (s, roots) = fixture("bllist");
    let dir = roots.baseline_dir().unwrap();
    let path = roots.baseline_path();
    dir.replace(PART, PART_TEMP, b"part").unwrap();
    let sets = "local-Professional-26100.1-s1-aaaaaaaaaaaaaaaa.sets";
    dir.replace(
        sets,
        "local-Professional-26100.1-s1-aaaaaaaaaaaaaaaa.sets.1.0.tmp",
        b"s",
    )
    .unwrap();
    let canary = Canary::new(s.path("elsewhere"));
    let outside = s.path("outside.txt");
    std::fs::write(&outside, b"outside").unwrap();
    let linked_dir = "local-Professional-26100.1-s2-aaaaaaaaaaaaaaaa.tsv.gz";
    junction(&path.join(linked_dir), &canary.0);
    let hard = "local-Professional-26100.1-s4-aaaaaaaaaaaaaaaa.tsv.gz";
    std::fs::hard_link(&outside, path.join(hard)).unwrap();
    std::fs::create_dir(path.join("shipped-x.sets")).unwrap();
    let symlink = "shipped-y.sets";
    let has_symlink = std::os::windows::fs::symlink_file(&outside, path.join(symlink)).is_ok();

    // Only the plain files are listed, with their write times.
    let mut listed: Vec<String> = dir.list().unwrap().into_iter().map(|(n, _)| n).collect();
    listed.sort();
    assert_eq!(listed, [sets, PART]);
    let written = dir.list().unwrap()[0].1;
    let age = std::time::SystemTime::now()
        .duration_since(written)
        .unwrap_or_default();
    assert!(age < Duration::from_secs(600), "{age:?}");

    // A removal deletes Purge's own file through its handle; anything else is renamed aside, its
    // other name and its target untouched.
    assert!(dir.remove(sets).unwrap());
    assert!(!path.join(sets).exists());
    assert!(!dir.remove(sets).unwrap());
    let err = dir.remove(linked_dir).unwrap_err();
    assert_renamed_reparse(&err, &path.join(linked_dir));
    canary.intact();
    let err = dir.remove(hard).unwrap_err();
    assert_renamed(&err, &path.join(hard), |f| {
        matches!(f, IntegrityFailure::HardLinked { .. })
    });
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    if has_symlink {
        let err = dir.remove(symlink).unwrap_err();
        assert_renamed_reparse(&err, &path.join(symlink));
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    }
    assert!(matches!(
        dir.remove(r"..\x"),
        Err(StorageError::InvalidPath(_))
    ));
    assert_eq!(dir.read(PART, 16).unwrap().unwrap(), b"part");
}

// ---- review follow-ups (DECISIONS 2026-11-22, "fp checked" review) ----

fn fp_name(c: char) -> String {
    format!("fp-{}.json", c.to_string().repeat(64))
}

/// `fp` as an older broker made it: by path, so its DACL is inherited from the data root (admin-only,
/// not protected).
fn old_fp(roots: &StorageRoots) -> PathBuf {
    let fp = roots.fp_path();
    std::fs::remove_dir(&fp).unwrap();
    std::fs::create_dir(&fp).unwrap();
    assert!(!sddl_of(&fp).contains("D:P"), "{}", sddl_of(&fp));
    fp
}

/// The one `fp.rejected-*` in the data root.
fn rejected_fp(roots: &StorageRoots) -> PathBuf {
    let found: Vec<String> = names(roots.data_root())
        .into_iter()
        .filter(|n| n.starts_with("fp.rejected-"))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    roots.data_root().join(&found[0])
}

#[test]
fn an_old_fp_is_replaced_and_its_fingerprints_move_over_without_a_refusal() {
    let (_s, roots) = fixture("fpupgrade");
    let fp = old_fp(&roots);
    std::fs::write(fp.join(fp_name('a')), b"{\"a\":1}").unwrap();
    std::fs::write(fp.join(fp_name('b')), b"{\"b\":2}").unwrap();
    std::fs::create_dir(fp.join(MSI_TABLES_DIR)).unwrap();
    std::fs::write(fp.join(MSI_TABLES_DIR).join("x.json"), b"cache").unwrap();
    // The broker's start pre-flight passes: no exit 22 for an upgrade.
    roots.check().unwrap();
    let dir = roots.fp_dir().unwrap();
    assert_eq!(dir.read(&fp_name('a'), 64).unwrap().unwrap(), b"{\"a\":1}");
    assert_eq!(dir.read(&fp_name('b'), 64).unwrap().unwrap(), b"{\"b\":2}");
    assert!(sddl_of(&roots.fp_path()).contains("D:P"));
    // The rest (the MSI table cache) stays in the old directory, renamed aside.
    let aside = rejected_fp(&roots);
    assert_eq!(names(&aside), [MSI_TABLES_DIR]);
    assert_eq!(names(&roots.fp_path()), [fp_name('a'), fp_name('b')]);
}

#[test]
fn only_plain_admin_fingerprint_files_move_from_an_old_fp() {
    let (s, roots) = fixture("fpupgrade-planted");
    let fp = old_fp(&roots);
    let canary = Canary::new(s.path("elsewhere"));
    let outside = s.path("outside.json");
    std::fs::write(&outside, b"outside").unwrap();
    std::fs::write(fp.join(fp_name('a')), b"good").unwrap();
    // Not moved: another name, a hard link, a junction, a file Users may write, a directory.
    std::fs::write(fp.join("notes.json"), b"odd name").unwrap();
    std::fs::write(
        fp.join(format!("fp-{}.json", "G".repeat(64))),
        b"upper case",
    )
    .unwrap();
    std::fs::hard_link(&outside, fp.join(fp_name('b'))).unwrap();
    junction(&fp.join(fp_name('c')), &canary.0);
    let writable = format!(
        "{}(A;;FA;;;BU)",
        roots.policy().sddl_for(ObjectKind::StoreFile)
    );
    drop(fs_write::create_file_secure(&ext(&fp.join(fp_name('d'))).unwrap(), &writable).unwrap());
    std::fs::create_dir(fp.join(fp_name('e'))).unwrap();
    let has_symlink = std::os::windows::fs::symlink_file(&outside, fp.join(fp_name('f'))).is_ok();

    roots.check().unwrap();
    assert_eq!(names(&roots.fp_path()), [fp_name('a')]);
    let aside = rejected_fp(&roots);
    let mut left = vec![
        format!("fp-{}.json", "G".repeat(64)),
        fp_name('b'),
        fp_name('c'),
        fp_name('d'),
        fp_name('e'),
        "notes.json".to_owned(),
    ];
    if has_symlink {
        left.push(fp_name('f'));
    }
    left.sort();
    assert_eq!(names(&aside), left);
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    canary.intact();
}

#[test]
fn an_fp_users_could_write_is_never_migrated() {
    let (_s, roots) = fixture("fpupgrade-users");
    std::fs::remove_dir(roots.fp_path()).unwrap();
    // Unprotected (as an old `fp`), but Users may modify it: refused, nothing moves.
    let open = format!(
        "{}(A;OICI;0x1301bf;;;BU)",
        roots
            .policy()
            .sddl_for(ObjectKind::Store)
            .replacen("D:P", "D:", 1)
    );
    fs_write::create_dir_secure(&ext(&roots.fp_path()).unwrap(), &open).unwrap();
    std::fs::write(roots.fp_path().join(fp_name('a')), b"planted").unwrap();
    let err = roots.check().unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Integrity {
                failure: IntegrityFailure::UnprotectedDacl,
                renamed_to: Some(_),
                ..
            }
        ),
        "{err}"
    );
    let fp = roots.fp_dir().unwrap();
    assert_eq!(fp.read(&fp_name('a'), 64).unwrap(), None);
    assert_eq!(names(&rejected_fp(&roots)), [fp_name('a')]);
}

#[test]
fn an_object_renamed_aside_loses_what_users_could_do_with_it() {
    let (_s, roots) = fixture("rejectdacl");
    std::fs::remove_dir(roots.fp_path()).unwrap();
    let open = format!(
        "{}(A;OICI;0x1301bf;;;BU)",
        roots.policy().sddl_for(ObjectKind::Store)
    );
    fs_write::create_dir_secure(&ext(&roots.fp_path()).unwrap(), &open).unwrap();
    let err = roots.check().unwrap_err();
    let StorageError::Integrity {
        renamed_to: Some(aside),
        ..
    } = err
    else {
        panic!("{err}");
    };
    let sddl = sddl_of(&aside);
    assert!(sddl.contains("D:P") && !sddl.contains(";BU)"), "{sddl}");
}

#[test]
fn rejected_objects_past_their_time_are_pruned_without_following_links() {
    let (s, roots) = fixture("prune");
    let root = roots.data_root().to_path_buf();
    let canary = Canary::new(s.path("elsewhere"));
    let recent = SessionId::new(sys::now(), 0);
    let recent = &recent.as_str()[..16];
    // In the data root: two old ones of `fp` and `baseline` go, with what is in them (a junction
    // inside is deleted as a link); a recent one, one of `sessions` and a name without a time stay.
    let old_fp = root.join("fp.rejected-20200101T000000Z");
    std::fs::create_dir_all(old_fp.join(r"msitables\deep")).unwrap();
    std::fs::write(old_fp.join(r"msitables\deep\x.json"), b"x").unwrap();
    std::fs::write(old_fp.join(fp_name('a')), b"a").unwrap();
    junction(&old_fp.join("link"), &canary.0);
    std::fs::write(root.join("baseline.rejected-20200101T000000Z-2"), b"b").unwrap();
    let kept = [
        format!("fp.rejected-{recent}"),
        "sessions.rejected-20200101T000000Z".to_owned(),
        "fp.rejected-later".to_owned(),
    ];
    for name in &kept {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    // Inside the document directories.
    let fp = roots.fp_dir().unwrap();
    std::fs::write(
        roots
            .fp_path()
            .join(format!("{}.rejected-20200101T000000Z", fp_name('b'))),
        b"b",
    )
    .unwrap();
    let tables = roots.msi_tables_dir().unwrap();
    std::fs::write(
        roots
            .msi_tables_path()
            .join("x.json.rejected-20200101T000000Z"),
        b"x",
    )
    .unwrap();
    let baseline = roots.baseline_dir().unwrap();
    std::fs::write(
        roots
            .baseline_path()
            .join(format!("{PART}.rejected-{recent}")),
        b"recent",
    )
    .unwrap();
    drop((fp, tables, baseline));

    assert_eq!(roots.prune_rejected(Duration::from_secs(30 * 24 * 3600)), 4);
    canary.intact();
    let mut expected: Vec<String> = kept.to_vec();
    expected.extend(
        ["Quarantine", "baseline", "fp", "sessions"]
            .iter()
            .map(|s| s.to_string()),
    );
    expected.sort();
    assert_eq!(names(&root), expected);
    assert_eq!(names(&roots.fp_path()), [MSI_TABLES_DIR]);
    assert!(names(&roots.msi_tables_path()).is_empty());
    assert_eq!(
        names(&roots.baseline_path()),
        [format!("{PART}.rejected-{recent}")]
    );
}

#[test]
fn two_writers_of_one_document_never_tear_it() {
    let (_s, roots) = fixture("fprace");
    let fp = roots.fp_dir().unwrap();
    let a = vec![b'a'; 1 << 20];
    let b = vec![b'b'; 1 << 20];
    for round in 0..8 {
        let results = std::thread::scope(|scope| {
            let one = scope.spawn(|| fp.replace(FP_DOC, &format!("{FP_DOC}.1-{round}.tmp"), &a));
            let two = scope.spawn(|| fp.replace(FP_DOC, &format!("{FP_DOC}.2-{round}.tmp"), &b));
            [one.join().unwrap(), two.join().unwrap()]
        });
        // Each write either took effect whole or failed cleanly; the document is one of the two.
        assert!(results.iter().any(Result::is_ok), "{results:?}");
        let doc = fp.read(FP_DOC, 2 << 20).unwrap().unwrap();
        assert!(doc == a || doc == b, "round {round}: a torn document");
        // No temporary file is left behind.
        assert_eq!(names(&roots.fp_path()), [FP_DOC], "round {round}");
    }
}

/// The caches' own names: every name the broker's MSI table cache and local baseline cache write is
/// one `DocDir` accepts, and the cache code itself works over `DocDir` with them (a refused name
/// would leave the cache empty and the view at None without a word).
#[test]
fn the_caches_own_names_go_through_doc_dir() {
    use purge_index::local_baseline::{
        BUILDER_VERSION, CacheFiles, LocalCache, LocalHeader, LocalPartFile, LocalSource, PartIds,
        PartState, Records, SourceLine, SourceStatus, cache_temp_name, file::encode,
        part_file_names, shipped_sets_file_name,
    };
    use purge_index::ownership::cache::{
        CacheKey, MAX_CACHE_FILE, decode_cache_file, encode_cache_file, temp_file_name,
    };

    let (_s, roots) = fixture("cachenames");

    // MSI table cache, as `store_caches::CheckedTableCache` reads and writes it.
    let tables = roots.msi_tables_dir().unwrap();
    let key = CacheKey {
        local_package: r"C:\Windows\Installer\1a2b3c.msi".into(),
        size: 4096,
        mtime: 133_000_000_000_000_000,
    };
    let msi = purge_source::sysobj::MsiTables {
        custom_action_count: 3,
        ..Default::default()
    };
    let bytes = encode_cache_file(&key, &msi).unwrap();
    tables
        .replace(&key.file_name(), &temp_file_name(&key), &bytes)
        .unwrap();
    let back = tables
        .read(&key.file_name(), MAX_CACHE_FILE)
        .unwrap()
        .unwrap();
    assert_eq!(decode_cache_file(&key, &back), Some(msi.limited()));

    // Local baseline cache, through `CacheFiles` delegating to `DocDir` exactly as the broker's
    // `CheckedCacheFiles` does.
    #[derive(Debug)]
    struct Files(DocDir);
    impl CacheFiles for Files {
        fn list(&self) -> Vec<(String, std::time::SystemTime)> {
            self.0.list_files()
        }
        fn read(&self, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
            self.0.read_file(name, max)
        }
        fn replace(&self, name: &str, temp: &str, bytes: &[u8]) -> std::io::Result<()> {
            self.0.replace_file(name, temp, bytes)
        }
        fn remove(&self, name: &str) -> std::io::Result<()> {
            self.0.remove_file(name)
        }
    }
    let os = purge_model::OsInfo {
        edition: "Professional".into(),
        build: 26100,
        ubr: 1742,
    };
    let line = |source| SourceLine {
        source,
        status: SourceStatus::Ok,
        items: 1,
        records: 1,
        skipped: 0,
        reasons: Vec::new(),
        facts: vec![("unreadable".into(), "0".into())],
    };
    let part = |source, id: &str, key: &str| {
        let header = LocalHeader {
            built_at: "2026-11-22T00:00:00Z".into(),
            computer: "PC".into(),
            edition: os.edition.clone(),
            build: os.build,
            ubr: os.ubr,
            builder_version: BUILDER_VERSION.into(),
            source_id: id.into(),
        };
        let mut records = Records::new();
        assert!(records.add_key(key));
        let line = line(source);
        let encoded = encode(&header, std::slice::from_ref(&line), &records).unwrap();
        LocalPartFile {
            source,
            header,
            line,
            counts: records.counts(),
            record_count: encoded.record_count,
            sha256: encoded.sha256,
            bytes: encoded.bytes,
            timings: Default::default(),
            threads: 1,
        }
    };
    let id = "0123456789abcdef";
    let cache = LocalCache::with_files(
        &roots.baseline_path(),
        Arc::new(Files(roots.baseline_dir().unwrap())),
        true,
    );
    for (source, key) in [
        (LocalSource::S1, r"HKLM\SOFTWARE\S1Key"),
        (LocalSource::S2, r"HKU\S-1-5-21-0-0-0-1000\S2Key"),
        (LocalSource::S4, r"HKLM\SOFTWARE\S4Key"),
    ] {
        cache.store_part(&os, &part(source, id, key)).unwrap();
    }
    let mut stored = names(&roots.baseline_path());
    stored.sort();
    let mut expected = Vec::new();
    for source in [LocalSource::S1, LocalSource::S2, LocalSource::S4] {
        let (part, sets) = part_file_names(&os, source, id).unwrap();
        expected.push(part);
        if source == LocalSource::S1 {
            expected.push(sets);
        }
    }
    expected.sort();
    assert_eq!(stored, expected);
    let ids = PartIds {
        s1: Some(id.into()),
        s2: Some(id.into()),
        s4: Some(id.into()),
        ..PartIds::default()
    };
    let mut s3 = Records::new();
    assert!(s3.add_key(r"HKU\.DEFAULT\Software\S3Key"));
    let loaded = cache.load(&os, &ids, (line(LocalSource::S3), s3));
    assert_eq!(
        loaded.parts.map(|(_, state)| state),
        [
            PartState::Hit { derived: true },
            PartState::Hit { derived: false },
            PartState::Hit { derived: false },
        ],
        "{:?}",
        loaded.notes
    );
    assert!(loaded.local.is_some());
    // The other names the cache writes: a shipped neighbour's sets, temporary files.
    let baseline = roots.baseline_dir().unwrap();
    let neighbour = purge_index::baseline_view::NeighbourFile {
        path: PathBuf::from(r"C:\Program Files\Purge\kb\baselines\Professional-26100.1.tsv.gz"),
        edition: "Professional".into(),
        build: 26100,
        ubr: 1,
    };
    for name in [shipped_sets_file_name(&neighbour), expected[0].clone()] {
        let temp = cache_temp_name(&name);
        baseline.replace_file(&name, &temp, b"x").unwrap();
        assert_eq!(baseline.read_file(&name, 16).unwrap(), b"x");
        assert!(baseline.list_files().iter().any(|(n, _)| *n == name));
        baseline.remove_file(&name).unwrap();
        assert_eq!(
            baseline.remove_file(&name).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    // A refusal is never "no such file", so a cache notes it instead of taking it as absent.
    assert_ne!(
        baseline.read_file("a b", 16).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        baseline.read_file("missing.sets", 16).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

/// Under the strict policy (elevated): an old `fp`'s fingerprint owned by a user, not Administrators or
/// SYSTEM, is not moved; one owned by Administrators is.
#[test]
#[ignore = "needs an elevated administrator"]
fn strict_migration_moves_only_admin_owned_fingerprints() {
    let s = Scratch::new("fpstrict");
    let data = s.path("data");
    fs_write::create_dir_secure(&ext(&data).unwrap(), SDDL_DATA_ROOT).unwrap();
    let strict = StorageRoots::new(&data).unwrap();
    strict.check().unwrap();
    let fp = strict.fp_path();
    std::fs::remove_dir(&fp).unwrap();
    std::fs::create_dir(&fp).unwrap();
    std::fs::write(fp.join(fp_name('a')), b"admin").unwrap();
    std::fs::write(fp.join(fp_name('b')), b"user").unwrap();
    let me = purge_win::sid::current_user_sid().unwrap();
    MoveHandle::open_with_security_write(&ext(&fp.join(fp_name('b'))).unwrap())
        .unwrap()
        .set_security(&format!("O:{me}"))
        .unwrap();
    strict.check().unwrap();
    assert_eq!(names(&fp), [fp_name('a')]);
}

// ---- second review follow-ups ----

#[test]
fn a_hard_link_renamed_aside_keeps_the_outside_files_security() {
    let (s, roots) = fixture("hardlinksd");
    let fp = roots.fp_dir().unwrap();
    let outside = s.path("victim.txt");
    std::fs::write(&outside, b"victim").unwrap();
    let before = sddl_of(&outside);
    let temp = roots.fp_path().join(FP_TEMP);
    std::fs::hard_link(&outside, &temp).unwrap();
    let err = fp.replace(FP_DOC, FP_TEMP, b"new").unwrap_err();
    assert_renamed(&err, &temp, |f| {
        matches!(f, IntegrityFailure::HardLinked { .. })
    });
    // Owner, group and DACL of the shared file object are as they were.
    assert_eq!(sddl_of(&outside), before);
    assert_eq!(std::fs::read(&outside).unwrap(), b"victim");
    // A file with one name is still given the store's descriptor.
    std::fs::remove_file(&outside).unwrap();
    std::fs::write(roots.fp_path().join(FP_DOC), b"plain").unwrap();
    let users = format!(
        "{}(A;;FA;;;BU)",
        roots.policy().sddl_for(ObjectKind::StoreFile)
    );
    MoveHandle::open_with_security_write(&ext(&roots.fp_path().join(FP_DOC)).unwrap())
        .unwrap()
        .set_security(&users)
        .unwrap();
    let err = fp.read(FP_DOC, 64).unwrap_err();
    let StorageError::Integrity {
        renamed_to: Some(aside),
        ..
    } = err
    else {
        panic!("{err}");
    };
    assert!(!sddl_of(&aside).contains(";BU)"), "{}", sddl_of(&aside));
}

#[test]
fn an_upgrade_that_stopped_after_the_rename_is_finished_by_the_next_use() {
    let (_s, roots) = fixture("fpinterrupted");
    // What a broker that ended between the rename and the move leaves: no `fp`, and the old one
    // aside with the store's descriptor (given when it was renamed aside) and its fingerprints.
    std::fs::remove_dir(roots.fp_path()).unwrap();
    let older = roots.data_root().join("fp.rejected-20261101T000000Z");
    let newest = roots.data_root().join("fp.rejected-20261122T000000Z-2");
    let middle = roots.data_root().join("fp.rejected-20261122T000000Z");
    for dir in [&older, &newest, &middle] {
        fs_write::create_dir_secure(
            &ext(dir).unwrap(),
            &roots.policy().sddl_for(ObjectKind::Store),
        )
        .unwrap();
    }
    std::fs::write(older.join(fp_name('o')), b"older").unwrap();
    std::fs::write(newest.join(fp_name('a')), b"a").unwrap();
    std::fs::write(newest.join(fp_name('b')), b"b").unwrap();

    let fp = roots.fp_dir().unwrap();
    assert_eq!(names(&roots.fp_path()), [fp_name('a'), fp_name('b')]);
    assert_eq!(fp.read(&fp_name('a'), 64).unwrap().unwrap(), b"a");
    assert!(names(&newest).is_empty());
    assert_eq!(names(&older), [fp_name('o')]);

    // Never twice, never over a newer document: an `fp` with fingerprints takes nothing more, and a
    // name it has is not replaced.
    std::fs::write(newest.join(fp_name('a')), b"stale").unwrap();
    roots.fp_dir().unwrap();
    assert_eq!(fp.read(&fp_name('a'), 64).unwrap().unwrap(), b"a");
    assert_eq!(names(&newest), [fp_name('a')]);
    // An `fp` without a fingerprint (here emptied by hand; other files do not count) takes from the
    // newest again.
    std::fs::remove_file(roots.fp_path().join(fp_name('b'))).unwrap();
    std::fs::write(newest.join(fp_name('b')), b"b again").unwrap();
    std::fs::remove_file(roots.fp_path().join(fp_name('a'))).unwrap();
    std::fs::write(roots.fp_path().join("notes.txt"), b"not a fingerprint").unwrap();
    roots.fp_dir().unwrap();
    assert_eq!(
        names(&roots.fp_path()),
        [fp_name('a'), fp_name('b'), "notes.txt".to_owned()]
    );
    assert_eq!(fp.read(&fp_name('a'), 64).unwrap().unwrap(), b"stale");
}

#[test]
fn a_rejected_fp_that_fails_the_store_verdict_now_gives_nothing() {
    let (_s, roots) = fixture("fpinterrupted-open");
    std::fs::remove_dir(roots.fp_path()).unwrap();
    // A renamed-aside `fp` whose descriptor could not be replaced: Users may still write it.
    let aside = roots.data_root().join("fp.rejected-20261122T000000Z");
    let open = format!(
        "{}(A;OICI;0x1301bf;;;BU)",
        roots.policy().sddl_for(ObjectKind::Store)
    );
    fs_write::create_dir_secure(&ext(&aside).unwrap(), &open).unwrap();
    let admin_only = roots.policy().sddl_for(ObjectKind::StoreFile);
    drop(
        fs_write::create_file_secure(&ext(&aside.join(fp_name('a'))).unwrap(), &admin_only)
            .unwrap(),
    );
    roots.fp_dir().unwrap();
    assert!(names(&roots.fp_path()).is_empty());
    assert_eq!(names(&aside), [fp_name('a')]);
}

#[test]
fn pruning_creates_no_cache_directory() {
    let (_s, roots) = fixture("prune-l3");
    assert_eq!(roots.prune_rejected(Duration::from_secs(1)), 0);
    assert!(!roots.msi_tables_path().exists());
    assert!(!roots.baseline_path().exists());
    assert_eq!(names(roots.data_root()), ["Quarantine", "fp", "sessions"]);
}

#[test]
fn trace_absence_probes_look_through_handles_but_stop_at_junctions() {
    let scratch = Scratch::new("trace-probe");
    let plain = scratch.path("plain");
    std::fs::create_dir(&plain).unwrap();
    let link = scratch.path("link");
    junction(&link, &plain);
    let existing = plain.join("present.txt");
    std::fs::write(&existing, b"present").unwrap();
    assert!(trace_path_may_exist(existing.to_str().unwrap()));
    assert!(!trace_path_may_exist(
        plain.join("absent.txt").to_str().unwrap()
    ));
    assert!(trace_path_may_exist(
        link.join("absent.txt").to_str().unwrap()
    ));
}

#[test]
fn the_checked_store_replaces_an_oversized_watch_marker() {
    let s = Scratch::new("trace-marker");
    let store = StorageRoots::install_relaxed(&s.path("data")).unwrap();
    let fp = store.fp_dir().unwrap();
    let _lease = fp.try_lock_trace().unwrap().unwrap();
    let marker = "trace-session.txt";
    let temp = "trace-session.tmp";
    fp.replace(marker, temp, &[b'x'; 65]).unwrap();
    assert!(matches!(
        fp.read(marker, 64),
        Err(StorageError::TooLarge { .. })
    ));
    let name = b"PurgeTrace-0000000000000000000000000000000f";
    fp.replace(marker, temp, name).unwrap();
    assert_eq!(
        fp.read(marker, 64).unwrap().as_deref(),
        Some(name.as_slice())
    );
}

#[test]
fn the_watch_lease_is_exclusive_and_independent_from_cleanup() {
    let s = Scratch::new("trace-lease");
    let store = StorageRoots::install_relaxed(&s.path("data")).unwrap();
    let fp = store.fp_dir().unwrap();
    let _cleanup = store.lock_writer_within(Duration::ZERO).unwrap();
    let trace = fp.try_lock_trace().unwrap().unwrap();
    assert!(store.fp_dir().unwrap().try_lock_trace().unwrap().is_none());
    drop(trace);
    assert!(fp.try_lock_trace().unwrap().is_some());
}
