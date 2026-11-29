//! Scanner FS-INSTALLERICONS (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-FS): the `%WINDIR%\Installer\
//! {ProductCode}` folders (the icons and transforms Windows Installer keeps for an installed product)
//! of the removed app's MSI products. **Report-only** (I7): the folder lies under `%WINDIR%`, which the
//! guard denies whole.
//!
//! # What is looked at
//!
//! `%WINDIR%\Installer`, listed once. An entry is looked at when it is a plain folder (not a reparse
//! point) whose name is `{GUID}` equal, ignoring case, to the product code of one of the app's MSI
//! products (`fp.msi`), and Windows Installer knows that product in no context for any user now
//! ([`ScanCtx::product_gone`]: an error or "cannot tell" is "still there"). Nothing else of the folder
//! is ever a candidate: not `Installer` itself, not `$PatchCache$`, not the cached `.msi`/`.msp`
//! packages.
//!
//! # What a candidate says
//!
//! `Target::Path` (the folder), **`Action::ReportOnly`**, `Category::Package`. Evidence:
//! `UninstallerArtifact` (the folder is named by the product code the harvest recorded for the app),
//! Tier A, which a report-only item can never turn into a removal. Size and file count from one bounded
//! walk. Never in a plan.

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, Target};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{emit, is_plain_dir, join, measure, sized};
use crate::fs_prefetch::{canonical, listing, same_canonical};

/// The scanner's catalog id.
pub const ID: &str = "FS-INSTALLERICONS";

/// The Windows Installer cache below `%WINDIR%`.
pub const INSTALLER_DIR: &str = "Installer";

/// The locations the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::fs(r"%WINDIR%\Installer", None)];

/// The FS-INSTALLERICONS scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsInstallerIcons;

impl Scanner for FsInstallerIcons {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let codes: Vec<&str> = ctx
            .fp
            .msi
            .iter()
            .map(|m| m.product_code.trim())
            .filter(|c| is_braced_guid(c))
            .collect();
        if codes.is_empty() {
            return Vec::new();
        }
        let Some(dir) = canonical(ctx, &join(&ctx.guard.windir, INSTALLER_DIR)) else {
            return Vec::new();
        };
        let Some(entries) = listing(ctx, ID, &dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &entries {
            if !is_plain_dir(&entry.meta) || !is_braced_guid(&entry.name) {
                continue;
            }
            let Some(code) = codes.iter().find(|c| prefix::eq_ci(c, &entry.name)) else {
                continue;
            };
            if !ctx.product_gone(code) {
                continue;
            }
            let Some(path) = same_canonical(ctx, &join(&dir, &entry.name)) else {
                continue;
            };
            let measured = measure(ctx, &path, &entry.meta);
            let mut b = ctx.candidate(
                ID,
                Target::Path { path },
                Action::ReportOnly,
                Category::Package,
            );
            b.uninstaller_artifact(&format!(r"Installer\{code}"));
            sized(&mut b, &measured);
            b.common_blockers();
            emit(&mut out, b);
        }
        out
    }
}

/// Whether `s` is `{8-4-4-4-12}` hex digits.
pub fn is_braced_guid(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn braced_guids() {
        assert!(is_braced_guid("{A1B2C3D4-0000-4000-8000-00000000A001}"));
        assert!(is_braced_guid("{a1b2c3d4-0000-4000-8000-00000000a001}"));
        for bad in [
            "A1B2C3D4-0000-4000-8000-00000000A001",
            "{A1B2C3D4-0000-4000-8000-00000000A001",
            "{A1B2C3D4-0000-4000-8000-00000000A00G}",
            "{A1B2C3D4-0000-4000-8000-00000000A0011}",
            "$PatchCache$",
            "{}",
            "",
        ] {
            assert!(!is_braced_guid(bad), "{bad}");
        }
    }
}
