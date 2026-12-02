//! Whose account a canonical target belongs to (M4-PROFILES, I7): the one place that tells a path or key
//! of another account's profile from the cleaned user's own. `purge_plan::decide::other_profile_blocker`
//! (the plan's backstop) and `purge_scan::probe` (an assistant's suggestion) both read it, so the two
//! cannot drift (review N2 of M6-PROBE).

use purge_model::Target;

use crate::canon::{CanonError, GuardEnv, canon_key, canon_path};
use crate::prefix;

/// The SID of the other account whose place `target` (canonical) lies in, if it lies in one:
///
/// - a key or value in a hive `HKU\<SID>` or `HKU\<SID>_Classes` whose SID is not `user_sid`
///   (`HKU\.DEFAULT` too); a user hive spelled so that it does not canonicalise is judged by its
///   second segment;
/// - a path inside a profile of `env` that is not `user_sid`'s (its root, roaming or local
///   application data). The profile directories are canonicalised here, as the deny-list
///   canonicalises its facts, so `C:/Users/bob\` is `C:\Users\bob`. When profiles nest, the deepest
///   one that holds the path decides (on a tie the cleaned user's own entry wins), so the cleaned
///   user's own profile inside another stays theirs. Another account's directory that does not
///   canonicalise (other than a UNC path, which holds no local path) owns every path: where its files
///   are is unknown.
///
/// **Fail closed:** with no usable `user_sid` (`None`, or blank) every profile and every user hive is
/// another's. `None` for a target outside every profile and hive, and for services, tasks, firewall
/// rules and packages.
#[must_use]
pub fn other_profile_sid(
    target: &Target,
    env: &GuardEnv,
    user_sid: Option<&str>,
) -> Option<String> {
    let me = user_sid.map(str::trim).filter(|s| !s.is_empty());
    let mine = |sid: &str| me.is_some_and(|me| me.eq_ignore_ascii_case(sid.trim()));
    match target {
        Target::Path { path } => {
            let bare = GuardEnv::default();
            let mut owner: Option<(&str, usize)> = None;
            for profile in &env.profiles {
                for dir in [&profile.root, &profile.appdata, &profile.local_appdata] {
                    if dir.trim().is_empty() {
                        continue;
                    }
                    let dir = match canon_path(dir, &bare, None) {
                        Ok(canon) => canon.path,
                        // A UNC folder holds no local path.
                        Err(CanonError::Unc) => continue,
                        Err(_) if mine(&profile.sid) => continue,
                        Err(_) => return Some(profile.sid.clone()),
                    };
                    if prefix::is_same_or_inside(path, &dir) {
                        let depth = prefix::depth(&dir);
                        if owner.is_none_or(|(held, deepest)| {
                            depth > deepest
                                || (depth == deepest && mine(&profile.sid) && !mine(held))
                        }) {
                            owner = Some((profile.sid.as_str(), depth));
                        }
                    }
                }
            }
            let (sid, _) = owner?;
            (!mine(sid)).then(|| sid.to_owned())
        }
        Target::RegKey { path }
        | Target::RegValue { path, .. }
        | Target::RegValueChanged { path, .. }
        | Target::RegMultiSzSegment { path, .. } => match canon_key(path, None, env, me) {
            Ok(key) => {
                let sid = key.hive.sid()?;
                (!mine(sid)).then(|| sid.to_owned())
            }
            Err(_) => {
                let mut segments = path.split('\\').filter(|s| !s.is_empty());
                let in_hku = segments
                    .next()
                    .is_some_and(|root| root.eq_ignore_ascii_case("HKU"));
                let sid = segments.next().unwrap_or_default();
                (in_hku && !mine(sid)).then(|| sid.to_owned())
            }
        },
        Target::Service { .. }
        | Target::Task { .. }
        | Target::FirewallRule { .. }
        | Target::AppxPackage { .. } => None,
    }
}
