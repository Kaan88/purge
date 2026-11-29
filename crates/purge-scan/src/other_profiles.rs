//! Other users' leftovers, shown only (M4-PROFILES, docs/M4_PLAN.md F5 and package 14 (b)).
//!
//! With the scan's `other_profiles` flag, [`scan`] looks for the app's leftovers in every other user's
//! profile **by the same attribution as the interactive user's**: FS-APPDATA for the folders under that
//! user's `%APPDATA%`, `%LOCALAPPDATA%` and LocalLow, REG-SOFTWARE for the keys under that user's
//! `HKU\<SID>\Software`. Each scanner runs on a context re-pointed at that user ([`ProfileSys`],
//! [`ProfileRegistry`], a copy of the fingerprint with that user's SID and an environment with that
//! user's profile variables), so nothing about the matching is written twice.
//!
//! What it finds is never removable:
//!
//! - only folders inside that user's profile and keys of that user's hive are kept; whatever else the
//!   re-pointed scanners find (the machine's `ProgramData` and `HKLM`, which the interactive user's
//!   own scan covers) is dropped, and so are values, list entries and delete-if-empty containers: the
//!   section lists the app's folders and `Software` keys;
//! - every row is [`Action::ReportOnly`] with the hard blocker [`Blocker::OtherProfile`] naming the
//!   user, so the policy decides it Blocked and unticked in every mode, `purge-plan` never puts it in a
//!   plan (and blocks a parent over it), and the plan's own backstop
//!   (`purge_plan::decide::other_profile_blocker`) would mark it even if this module did not.
//!
//! The hive of a user who is not logged on is a read-only snapshot (`purge_source::system::
//! HiveSnapshot`); a key it did not capture is "not captured", never "absent". A profile whose hive
//! could not be read is still searched for folders; its keys are then not captured.

use std::collections::BTreeMap;

use purge_guard::prefix;
use purge_model::{Action, Blocker, Candidate, Fingerprint, Target};
use purge_source::registry::RegistrySource;
use purge_source::sysobj::{MsiTables, TaskInfo};
use purge_source::system::{ProfileHive, SystemSource};
use purge_source::types::{
    FileTime, KeyInfo, KnownFolder, MsiContextState, MsiProduct, OsInfo, PackageInfo, ProcessInfo,
    ProfileInfo, RegData, RegValue, SourceError, SourceResult,
};

use crate::framework::{AppIdentityView, ScanCtx, Scanner};
use crate::fs_appdata::FsAppData;
use crate::reg_software::RegSoftware;

/// One other user's profile, as the pipeline hands it in.
#[derive(Clone, Copy)]
pub struct ProfileView<'a> {
    /// The profile's SID.
    pub sid: &'a str,
    /// The name shown for the user (the profile folder's name).
    pub user: &'a str,
    /// The read-only view of the user's hive, when it could be read.
    pub hive: Option<&'a dyn RegistrySource>,
}

/// The ids of the scanners whose attribution is reused, for the scan's summary line.
pub const REUSED: [&str; 2] = [crate::fs_appdata::ID, crate::reg_software::ID];

/// The app's folders and `Software` keys in every profile of `profiles`, as report-only rows with
/// [`Blocker::OtherProfile`] (see the module documentation). A profile the guard does not know (no
/// folders to look in) is skipped.
pub fn scan(
    ctx: &ScanCtx<'_>,
    app: &AppIdentityView,
    profiles: &[ProfileView<'_>],
) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for profile in profiles {
        if prefix::eq_ci(profile.sid, &ctx.fp.user_sid) {
            continue;
        }
        let Some(places) = ctx.guard.profile(profile.sid) else {
            continue;
        };
        let dirs: Vec<String> = [&places.root, &places.appdata, &places.local_appdata]
            .into_iter()
            .filter(|d| !d.trim().is_empty())
            .cloned()
            .collect();
        if dirs.is_empty() {
            continue;
        }
        let env = profile_env(ctx.env, &places.root, profile.user);
        let sys = ProfileSys {
            inner: ctx.sys,
            sid: profile.sid,
            folders: profile_folders(
                ctx.sys,
                &places.root,
                &places.appdata,
                &places.local_appdata,
            ),
            env: env.clone(),
        };
        let reg = ProfileRegistry {
            main: ctx.reg,
            sid: profile.sid,
            hive: profile.hive,
        };
        let fp = Fingerprint {
            user_sid: profile.sid.to_owned(),
            ..ctx.fp.clone()
        };
        let theirs = ScanCtx {
            reg: &reg,
            sys: &sys,
            fp: &fp,
            env: &env,
            ..*ctx
        };
        let scanners: [&dyn Scanner; 2] = [&FsAppData, &RegSoftware];
        for scanner in scanners {
            for mut candidate in theirs.run(scanner, app) {
                if candidate.action == Action::RemoveDirIfEmpty
                    || !in_profile(&candidate.target, profile.sid, &dirs)
                {
                    continue;
                }
                candidate.action = Action::ReportOnly;
                candidate.children.clear();
                let mark = Blocker::OtherProfile {
                    user: profile.user.to_owned(),
                };
                if !candidate.blockers.contains(&mark) {
                    candidate.blockers.push(mark);
                }
                if !out.iter().any(|c| c.id == candidate.id) {
                    out.push(candidate);
                }
            }
        }
    }
    out
}

/// Whether `target` is a folder inside one of the profile's `dirs` or a key of the hive of `sid`.
fn in_profile(target: &Target, sid: &str, dirs: &[String]) -> bool {
    match target {
        Target::Path { path } => dirs.iter().any(|d| prefix::is_inside(path, d)),
        Target::RegKey { path } => in_hive(path, sid),
        _ => false,
    }
}

/// Whether `key` lies in `HKU\<sid>` or `HKU\<sid>_Classes` (the hive itself included).
fn in_hive(key: &str, sid: &str) -> bool {
    let mut segments = key.split('\\').filter(|s| !s.is_empty());
    let (Some(root), Some(hive)) = (segments.next(), segments.next()) else {
        return false;
    };
    root.eq_ignore_ascii_case("HKU")
        && (hive.eq_ignore_ascii_case(sid)
            || (hive
                .get(..sid.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(sid))
                && hive[sid.len()..].eq_ignore_ascii_case("_Classes")))
}

/// The interactive user's environment with the profile variables of the profile at `root`, at the
/// Windows default layout (the guard lays out other profiles the same way).
fn profile_env(env: &BTreeMap<String, String>, root: &str, user: &str) -> BTreeMap<String, String> {
    let root = root.trim().trim_end_matches('\\');
    let mut out = env.clone();
    for (name, value) in [
        ("USERPROFILE", root.to_owned()),
        ("APPDATA", format!(r"{root}\AppData\Roaming")),
        ("LOCALAPPDATA", format!(r"{root}\AppData\Local")),
        ("TEMP", format!(r"{root}\AppData\Local\Temp")),
        ("TMP", format!(r"{root}\AppData\Local\Temp")),
        ("USERNAME", user.to_owned()),
    ] {
        out.insert(name.to_owned(), value);
    }
    if root.len() >= 2 && root.as_bytes()[1] == b':' {
        out.insert("HOMEDRIVE".to_owned(), root[..2].to_owned());
        out.insert("HOMEPATH".to_owned(), root[2..].to_owned());
    }
    out
}

/// The machine's known folders, and the profile's own at the places the guard gives.
fn profile_folders(
    sys: &dyn SystemSource,
    root: &str,
    appdata: &str,
    local: &str,
) -> BTreeMap<KnownFolder, String> {
    let mut folders: BTreeMap<KnownFolder, String> = sys
        .known_folders()
        .unwrap_or_default()
        .into_iter()
        .filter(|(f, _)| !f.is_per_user())
        .collect();
    let root = root.trim().trim_end_matches('\\');
    for (folder, path) in [
        (KnownFolder::Profile, root.to_owned()),
        (KnownFolder::RoamingAppData, appdata.to_owned()),
        (KnownFolder::LocalAppData, local.to_owned()),
        (
            KnownFolder::LocalAppDataLow,
            format!(r"{root}\AppData\LocalLow"),
        ),
    ] {
        if !path.trim().is_empty() {
            folders.insert(folder, path);
        }
    }
    folders
}

/// The system facts as another user's: that user's SID, known folders and environment; everything
/// else is the machine's.
pub struct ProfileSys<'a> {
    inner: &'a dyn SystemSource,
    sid: &'a str,
    folders: BTreeMap<KnownFolder, String>,
    env: BTreeMap<String, String>,
}

impl SystemSource for ProfileSys<'_> {
    fn os_info(&self) -> SourceResult<OsInfo> {
        self.inner.os_info()
    }

    fn user_sid(&self) -> SourceResult<String> {
        Ok(self.sid.to_owned())
    }

    fn elevated(&self) -> bool {
        self.inner.elevated()
    }

    fn profiles(&self) -> SourceResult<Vec<ProfileInfo>> {
        self.inner.profiles()
    }

    fn known_folders(&self) -> SourceResult<BTreeMap<KnownFolder, String>> {
        Ok(self.folders.clone())
    }

    fn env(&self) -> SourceResult<BTreeMap<String, String>> {
        Ok(self.env.clone())
    }

    fn machine_env(&self) -> SourceResult<BTreeMap<String, String>> {
        self.inner.machine_env()
    }

    fn processes(&self) -> SourceResult<Vec<ProcessInfo>> {
        self.inner.processes()
    }

    fn msi_products(&self) -> SourceResult<Vec<MsiProduct>> {
        self.inner.msi_products()
    }

    fn msi_product_state_all(&self, code: &str) -> SourceResult<Vec<MsiContextState>> {
        self.inner.msi_product_state_all(code)
    }

    fn packages(&self) -> SourceResult<Vec<PackageInfo>> {
        self.inner.packages()
    }

    fn msi_tables(&self, local_package: &str) -> SourceResult<MsiTables> {
        self.inner.msi_tables(local_package)
    }

    fn tasks(&self) -> SourceResult<Vec<TaskInfo>> {
        self.inner.tasks()
    }

    fn now(&self) -> FileTime {
        self.inner.now()
    }

    fn profile_hive(&self, profile: &ProfileInfo) -> SourceResult<ProfileHive<'_>> {
        self.inner.profile_hive(profile)
    }
}

/// The registry with another user's hive read through its view: a key of `HKU\<SID>` (or its
/// `_Classes` hive) goes to the view, and is "not captured" when there is none; every other key goes to
/// the scan's own registry. The other user's keys are never read from the scan's registry, where an
/// unloaded hive would look absent.
pub struct ProfileRegistry<'a> {
    main: &'a dyn RegistrySource,
    sid: &'a str,
    hive: Option<&'a dyn RegistrySource>,
}

impl ProfileRegistry<'_> {
    fn route(&self, key: &str) -> SourceResult<&dyn RegistrySource> {
        if in_hive(key, self.sid) {
            self.hive.ok_or(SourceError::NotCaptured)
        } else {
            Ok(self.main)
        }
    }
}

impl RegistrySource for ProfileRegistry<'_> {
    fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
        self.route(key)?.key_info(key)
    }

    fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
        self.route(key)?.subkeys(key)
    }

    fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
        self.route(key)?.values(key)
    }

    fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
        self.route(key)?.value(key, name)
    }

    fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
        self.main.loaded_user_sids()
    }

    fn current_control_set(&self) -> SourceResult<u32> {
        self.main.current_control_set()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "S-1-5-21-1000000000-2000000000-3000000000-1002";

    #[test]
    fn keys_of_a_hive() {
        assert!(in_hive(&format!(r"HKU\{BOB}\Software\X"), BOB));
        assert!(in_hive(&format!(r"hku\{BOB}_classes\X"), BOB));
        assert!(in_hive(&format!(r"HKU\{BOB}"), BOB));
        assert!(!in_hive(&format!(r"HKU\{BOB}0\X"), BOB));
        assert!(!in_hive(&format!(r"HKU\{BOB}_ClassesX\X"), BOB));
        assert!(!in_hive(r"HKLM\SOFTWARE\X", BOB));
        let dirs = vec![r"C:\Users\bob".to_owned()];
        assert!(in_profile(
            &Target::Path {
                path: r"C:\Users\bob\AppData\Roaming\App".into()
            },
            BOB,
            &dirs
        ));
        assert!(!in_profile(
            &Target::Path {
                path: r"C:\Users\bob".into()
            },
            BOB,
            &dirs
        ));
        assert!(!in_profile(
            &Target::RegValue {
                path: format!(r"HKU\{BOB}\Software\X"),
                name: "v".into()
            },
            BOB,
            &dirs
        ));
    }
}
