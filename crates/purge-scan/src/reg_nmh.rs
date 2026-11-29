//! Scanner REG-NMH (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG2): the native-messaging hosts an app
//! registered with the browsers, so that a browser extension can start one of its programs.
//!
//! # Where
//!
//! `<SOFTWARE>\<browser>\NativeMessagingHosts\<host name>` for the browsers of [`BROWSERS`] (Chrome,
//! Chromium, Edge, Brave, Firefox), below the machine's `SOFTWARE` in both views and below each user's
//! `Software` (`reg_privacy::user_sids`: a machine-wide app's every loaded user, a per-user app's own
//! user only). Each list is read with one `subkeys()`; each host looked at with one `values()` and one
//! `key_info()`. The key's default value is the path of the host's JSON manifest, which names the
//! program the browser starts.
//!
//! # When a host is the app's
//!
//! By its manifest's path only: the key holds exactly its default value, a plain full path (no `%`,
//! `/`, `.`/`..` segment, device or short name) of a `.json` file at or under an InstallRoot or of the
//! app's files, that did not outlive the uninstall unnamed by the installer's log
//! (`ScanCtx::survived_unproven`), and the key has no subkey. The manifest itself is not read: it lives
//! where the user can write, and after the uninstall it is gone. A manifest anywhere else is not the
//! app's, whatever the host is called.
//!
//! Hosts are often shared by a vendor's products (one host name for a desktop app and its helper):
//! when any list holds the same host name with a manifest that is not shown to be the app's (another
//! path, another shape, a key that cannot be read), the host is offered in no list.
//!
//! # Never
//!
//! - Defender's host ([`DEFENDER_HOST`]), and any host named `com.microsoft.*`: Windows' own.
//! - Anything the deny-list refuses: the machine's 64-bit `Mozilla\NativeMessagingHosts` is denied whole
//!   (`kb/deny.json` `mozilla-native-messaging-hosts`, Defender registers there on clean Windows), so no
//!   host of it is ever offered.
//! - The lists themselves: structural (`purge_guard::containers::M4_VALUE_CONTAINERS`).
//! - A host of the clean Windows of this build.
//!
//! # What a candidate says
//!
//! `Target::RegKey`, `Action::DeleteKey`, `Category::Registration`, `ChainedRef` (Key scope) to the
//! manifest, Tier A; blockers: the manifest's (another app's root at or around it, another app's record
//! of it, another product's MSI component on it) and the common ones. The scanner is in
//! `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A list with more than `reg_activesetup::MAX_ENTRIES` entries is not looked at; a key that cannot be
//! read (anything but "not found") offers nothing; each adds one scan warning.

use std::collections::HashSet;

use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, RootKind, Target, Tier};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::has_extension;
use crate::reg_activesetup::{entries, file_blockers, has_no_subkey, own_file, push, values};
use crate::reg_exekeyed::{MACHINE_SOFTWARE, plain_path};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-NMH";

/// The browsers whose host lists are read, below a `SOFTWARE` key.
pub const BROWSERS: [&str; 5] = [
    r"Google\Chrome",
    "Chromium",
    r"Microsoft\Edge",
    r"BraveSoftware\Brave-Browser",
    "Mozilla",
];

/// The host list below a browser's key.
pub const HOSTS: &str = "NativeMessagingHosts";

/// Windows Defender's browser-extension host (on clean Windows below the machine's 64-bit Mozilla key).
pub const DEFENDER_HOST: &str = "com.microsoft.defender.browser_extension.native_message_host";

/// The prefix of host names Microsoft's own products use.
pub const MICROSOFT_PREFIX: &str = "com.microsoft.";

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(r"*\SOFTWARE\Google\Chrome\NativeMessagingHosts", Some(1)),
    RootSpec::reg(r"*\SOFTWARE\Chromium\NativeMessagingHosts", Some(1)),
    RootSpec::reg(r"*\SOFTWARE\Microsoft\Edge\NativeMessagingHosts", Some(1)),
    RootSpec::reg(
        r"*\SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        Some(1),
    ),
    RootSpec::reg(r"*\SOFTWARE\Mozilla\NativeMessagingHosts", Some(1)),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"*\SOFTWARE\Google\Chrome\NativeMessagingHosts",
    r"*\SOFTWARE\Chromium\NativeMessagingHosts",
    r"*\SOFTWARE\Microsoft\Edge\NativeMessagingHosts",
    r"*\SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    r"*\SOFTWARE\Mozilla\NativeMessagingHosts",
];

/// The REG-NMH scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegNmh;

impl Scanner for RegNmh {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn value_containers(&self) -> &[&'static str] {
        VALUE_CONTAINERS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let has_root = ctx.fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot);
        if !has_root && ctx.fp.exes.is_empty() {
            return Vec::new();
        }
        // Every host of every list: (name as stored, key, the app's manifest if the host is the app's).
        let mut hosts: Vec<(String, String, Option<String>)> = Vec::new();
        for list in lists(ctx) {
            let Some(names) = entries(ctx, ID, &list) else {
                continue;
            };
            for name in names {
                if is_microsoft_host(&name) {
                    continue;
                }
                let key = format!(r"{list}\{name}");
                let manifest = host_manifest(ctx, &key);
                hosts.push((name, key, manifest));
            }
        }
        // A host name with a manifest of anybody else in any list is shared: offered nowhere.
        let shared: Vec<String> = hosts
            .iter()
            .filter(|(_, _, manifest)| manifest.is_none())
            .map(|(name, _, _)| prefix::fold(name))
            .collect();
        let deny = DenyList::compile(ctx.guard);
        let mut out: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (name, key, manifest) in hosts {
            let Some(manifest) = manifest else {
                continue;
            };
            if shared.contains(&prefix::fold(&name)) {
                continue;
            }
            let target = Target::RegKey { path: key };
            if deny.check(&target, &Exemptions::default()).is_some() || ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            if !b.chained_ref(Tier::A, &manifest) {
                continue;
            }
            for blocker in file_blockers(ctx, &manifest) {
                b.blocker(blocker);
            }
            b.common_blockers();
            push(&mut out, &mut seen, b);
        }
        out
    }
}

/// Every host list looked at: each browser below the machine's `SOFTWARE` (both views) and each user's.
fn lists(ctx: &ScanCtx<'_>) -> Vec<String> {
    let software: Vec<String> = MACHINE_SOFTWARE
        .iter()
        .map(|s| (*s).to_owned())
        .chain(
            user_sids(ctx)
                .into_iter()
                .map(|sid| format!(r"HKU\{sid}\Software")),
        )
        .collect();
    software
        .iter()
        .flat_map(|base| {
            BROWSERS
                .iter()
                .map(move |browser| format!(r"{base}\{browser}\{HOSTS}"))
        })
        .collect()
}

/// Whether `name` is Defender's host or another host of Microsoft's: never offered.
pub fn is_microsoft_host(name: &str) -> bool {
    prefix::eq_ci(name, DEFENDER_HOST)
        || name
            .get(..MICROSOFT_PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(MICROSOFT_PREFIX))
}

/// The app's manifest the host `key` names, when the host is the app's (see the module documentation);
/// `None` otherwise.
fn host_manifest(ctx: &ScanCtx<'_>, key: &str) -> Option<String> {
    let values = values(ctx, ID, key)?;
    let [value] = values.as_slice() else {
        return None;
    };
    if !value.name.is_empty() || !value.data.is_complete() || value.data.has_text_after_nul() {
        return None;
    }
    let text = value.data.string()?;
    let manifest = plain_path(ctx, text.trim())?;
    let json = prefix::leaf(&manifest).is_some_and(|leaf| has_extension(leaf, &["json"]));
    (json && own_file(ctx, &manifest) && has_no_subkey(ctx, ID, key)).then_some(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        for container in VALUE_CONTAINERS {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
            assert!(ROOTS.iter().any(|r| r.pattern == *container), "{container}");
        }
    }

    #[test]
    fn microsoft_hosts() {
        assert!(is_microsoft_host(DEFENDER_HOST));
        assert!(is_microsoft_host(
            "COM.MICROSOFT.DEFENDER.BROWSER_EXTENSION.NATIVE_MESSAGE_HOST"
        ));
        assert!(is_microsoft_host("com.microsoft.browsercore"));
        assert!(!is_microsoft_host("com.vendor.app"));
        assert!(!is_microsoft_host("com.microsoftx"));
    }
}
