//! Scanner REG-BROWSEREXT (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG2): the browser extensions an app
//! registered from its own files ("external extensions"), which the browser installs from that path.
//!
//! # Where
//!
//! Below the machine's `SOFTWARE` in both views and below each user's `Software`
//! (`reg_privacy::user_sids`):
//!
//! - `<browser>\Extensions\<id>` for the Chromium browsers of [`CHROMIUM_BROWSERS`] (Chrome, Chromium,
//!   Edge, Brave): one key per extension, `path` (the `.crx` file) and `version`. Each list is read with
//!   one `subkeys()`, each extension looked at with one `values()` and one `key_info()`.
//! - `Mozilla\Firefox\Extensions`: one value per extension, named by its id, its data the extension's
//!   `.xpi` file or folder. Each list is read with one `values()`.
//!
//! # When an extension is the app's
//!
//! By its path only, which must be a plain full path (no `%`, `/`, `.`/`..` segment, device or short
//! name) at or under an InstallRoot or of the app's files, that did not outlive the uninstall unnamed
//! by the installer's log (`ScanCtx::survived_unproven`):
//!
//! - a Chromium extension: the id is 32 letters `a` to `p`, the key holds `path` (a `.crx` file) and at
//!   most `version` beside it, all read in full, and has no subkey. An extension from the Web Store
//!   (`update_url`, no path) names nothing of the app and is not offered;
//! - a Firefox extension: the id is a plain name and the data one string, read in full.
//!
//! Extensions are often registered by several of a vendor's products: when any list of the same kind
//! holds the same id in a shape that is not shown to be the app's (another path, an `update_url`, a
//! key that cannot be read), the extension is offered in no list. A path in another app's root, one
//! another app's records name, or another product's MSI component on it blocks it.
//!
//! # What a candidate says
//!
//! | Location | Target, action | Evidence |
//! |---|---|---|
//! | `<browser>\Extensions\<id>` | key, `DeleteKey` | `ChainedRef` (Key) to the `.crx`, Tier A |
//! | `Mozilla\Firefox\Extensions` `<id>` | value, `DeleteValue` | `ChainedRef` (Value) to the path, Tier A |
//!
//! `Category::Registration`; the common blockers (keys) or the baseline, existed-before and other-app
//! ones (values); an extension of the clean Windows of this build is not offered at all. The lists are
//! structural (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never candidates. The scanner is in
//! `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A list with more than `reg_activesetup::MAX_ENTRIES` entries is not looked at; a key that cannot be
//! read (anything but "not found") offers nothing; each adds one scan warning.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, RootKind, Target, Tier};
use purge_source::types::RegValue;

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::has_extension;
use crate::reg_activesetup::{
    MAX_ENTRIES, entries, file_blockers, has_no_subkey, own_file, push, values,
};
use crate::reg_exekeyed::{MACHINE_SOFTWARE, plain_name, plain_path};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-BROWSEREXT";

/// The Chromium browsers whose extension lists are read, below a `SOFTWARE` key.
pub const CHROMIUM_BROWSERS: [&str; 4] = [
    r"Google\Chrome",
    "Chromium",
    r"Microsoft\Edge",
    r"BraveSoftware\Brave-Browser",
];

/// Firefox's extension list, below a `SOFTWARE` key.
pub const FIREFOX_EXTENSIONS: &str = r"Mozilla\Firefox\Extensions";

/// The value of a Chromium extension that names its package.
pub const CRX_PATH: &str = "path";

/// The other value a Chromium extension key may hold.
pub const CRX_VERSION: &str = "version";

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(r"*\SOFTWARE\Google\Chrome\Extensions", Some(1)),
    RootSpec::reg(r"*\SOFTWARE\Chromium\Extensions", Some(1)),
    RootSpec::reg(r"*\SOFTWARE\Microsoft\Edge\Extensions", Some(1)),
    RootSpec::reg(
        r"*\SOFTWARE\BraveSoftware\Brave-Browser\Extensions",
        Some(1),
    ),
    RootSpec::reg(r"*\SOFTWARE\Mozilla\Firefox\Extensions", Some(0)),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"*\SOFTWARE\Google\Chrome\Extensions",
    r"*\SOFTWARE\Chromium\Extensions",
    r"*\SOFTWARE\Microsoft\Edge\Extensions",
    r"*\SOFTWARE\BraveSoftware\Brave-Browser\Extensions",
    r"*\SOFTWARE\Mozilla\Firefox\Extensions",
];

/// The REG-BROWSEREXT scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegBrowserExt;

/// One extension found: its id as stored, its target, and its path when it is the app's.
struct Found {
    id: String,
    target: Target,
    path: Option<String>,
}

impl Scanner for RegBrowserExt {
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
        if !ctx.fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot) && ctx.fp.exes.is_empty() {
            return Vec::new();
        }
        let software: Vec<String> = MACHINE_SOFTWARE
            .iter()
            .map(|s| (*s).to_owned())
            .chain(
                user_sids(ctx)
                    .into_iter()
                    .map(|sid| format!(r"HKU\{sid}\Software")),
            )
            .collect();
        let mut chromium: Vec<Found> = Vec::new();
        let mut firefox: Vec<Found> = Vec::new();
        for base in &software {
            for browser in CHROMIUM_BROWSERS {
                let list = format!(r"{base}\{browser}\Extensions");
                let Some(ids) = entries(ctx, ID, &list) else {
                    continue;
                };
                for id in ids {
                    if !is_chromium_id(&id) {
                        continue;
                    }
                    let key = format!(r"{list}\{id}");
                    let path = crx_path(ctx, &key);
                    chromium.push(Found {
                        id,
                        target: Target::RegKey { path: key },
                        path,
                    });
                }
            }
            let list = format!(r"{base}\{FIREFOX_EXTENSIONS}");
            let Some(found) = values(ctx, ID, &list) else {
                continue;
            };
            if found.len() > MAX_ENTRIES {
                ctx.ext.warn(
                    ID,
                    format!("{list}: more than {MAX_ENTRIES} entries; none of them is looked at"),
                );
                continue;
            }
            for value in found {
                if !plain_name(&value.name) {
                    continue;
                }
                let path = firefox_path(ctx, &value);
                firefox.push(Found {
                    id: value.name.clone(),
                    target: Target::RegValue {
                        path: list.clone(),
                        name: value.name,
                    },
                    path,
                });
            }
        }
        let mut out: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for kind in [chromium, firefox] {
            // An id with an entry of anybody else in any list of its kind is shared: offered nowhere.
            let shared: Vec<String> = kind
                .iter()
                .filter(|f| f.path.is_none())
                .map(|f| prefix::fold(&f.id))
                .collect();
            for found in kind {
                let Some(path) = found.path else {
                    continue;
                };
                if shared.contains(&prefix::fold(&found.id)) || ctx.in_baseline(&found.target) {
                    continue;
                }
                let value = matches!(found.target, Target::RegValue { .. });
                let action = if value {
                    Action::DeleteValue
                } else {
                    Action::DeleteKey
                };
                let mut b = ctx.candidate(ID, found.target, action, Category::Registration);
                if !b.chained_ref(Tier::A, &path) {
                    continue;
                }
                for blocker in file_blockers(ctx, &path) {
                    b.blocker(blocker);
                }
                if value {
                    b.baseline_blocker()
                        .existed_before_blocker()
                        .other_app_blockers();
                } else {
                    b.common_blockers();
                }
                push(&mut out, &mut seen, b);
            }
        }
        out
    }
}

/// Whether `id` is a Chromium extension id: 32 letters `a` to `p` (either case).
pub fn is_chromium_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| matches!(b.to_ascii_lowercase(), b'a'..=b'p'))
}

/// The app's `.crx` a Chromium extension key names, when the extension is the app's; `None`
/// otherwise.
fn crx_path(ctx: &ScanCtx<'_>, key: &str) -> Option<String> {
    let values = values(ctx, ID, key)?;
    let mut path: Option<String> = None;
    for value in &values {
        if !value.data.is_complete() {
            return None;
        }
        if prefix::eq_ci(&value.name, CRX_PATH) && path.is_none() {
            if value.data.has_text_after_nul() {
                return None;
            }
            path = Some(value.data.string()?);
        } else if !prefix::eq_ci(&value.name, CRX_VERSION) {
            // `update_url`, `external_update_url`, anything else: not a package of the app's.
            return None;
        }
    }
    let path = plain_path(ctx, path?.trim())?;
    let crx = prefix::leaf(&path).is_some_and(|leaf| has_extension(leaf, &["crx"]));
    (crx && own_file(ctx, &path) && has_no_subkey(ctx, ID, key)).then_some(path)
}

/// The app's file or folder a Firefox extension value names, when the extension is the app's.
fn firefox_path(ctx: &ScanCtx<'_>, value: &RegValue) -> Option<String> {
    if !value.data.is_complete() || value.data.has_text_after_nul() {
        return None;
    }
    let text = value.data.string()?;
    let path = plain_path(ctx, text.trim().trim_end_matches(prefix::SEP))?;
    own_file(ctx, &path).then_some(path)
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
    fn chromium_ids() {
        assert!(is_chromium_id("abcdefghijklmnopabcdefghijklmnop"));
        assert!(is_chromium_id("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"));
        assert!(!is_chromium_id("abcdefghijklmnopabcdefghijklmnoq"));
        assert!(!is_chromium_id("abcdefghijklmnop"));
        assert!(!is_chromium_id(r"..\abcdefghijklmnopabcdefghijklm"));
    }
}
