//! The shipped packs: every one passes the lint (it loads), names only places X-KB declares as read,
//! and uses only what X-KB acts on.

use purge_kb::{Placeholder, SHIPPED, Template};
use purge_model::{InstallerKind, PlaceToken};
use purge_scan::framework::Scanner;
use purge_scan::x_kb::XKb;

use crate::world::shipped;

/// The root pattern of X-KB that covers a place token.
fn root_of(token: PlaceToken) -> &'static str {
    match token {
        PlaceToken::AppData => "%APPDATA%",
        PlaceToken::LocalAppData => "%LOCALAPPDATA%",
        PlaceToken::UserProfile => "%USERPROFILE%",
        PlaceToken::ProgramData => "%ProgramData%",
        PlaceToken::ProgramFiles | PlaceToken::ProgramFilesX86 | PlaceToken::CommonProgramFiles => {
            "%ProgramFiles%"
        }
        PlaceToken::Public => r"%PROFILES%\Public",
        PlaceToken::HkcuSoftware
        | PlaceToken::HkcuClasses
        | PlaceToken::HklmSoftware
        | PlaceToken::HklmSoftwareWow
        | PlaceToken::HklmClasses => r"*\SOFTWARE",
        other => panic!("{other:?} is not a token packs may use"),
    }
}

#[test]
fn every_shipped_pack_passes_the_lint_and_loads() {
    let set = shipped();
    assert_eq!(set.len(), SHIPPED.len());
    for id in [
        "mozilla-firefox",
        "vscode",
        "vscode-insiders",
        "notepad-plus-plus",
        "git",
    ] {
        assert!(set.get(id).is_some(), "{id}");
    }
}

/// Every place a shipped pack names lies under a root X-KB declares (so `xtask scanner-coverage`
/// sees it), and X-KB declares a root for every token packs may use.
#[test]
fn every_shipped_place_is_under_a_declared_root() {
    let roots: Vec<&str> = XKb.captured_roots().iter().map(|r| r.pattern).collect();
    for pack in shipped().packs() {
        let templates: Vec<&Template> = pack
            .leftovers
            .iter()
            .map(|r| &r.at)
            .chain(&pack.parent_if_empty)
            .chain(&pack.protect)
            .chain(&pack.user_data)
            .collect();
        for t in templates {
            let root = root_of(t.base());
            assert!(roots.contains(&root), "{}: {t} ({root})", pack.id);
        }
    }
    for token in PlaceToken::FIXED.iter().filter(|t| t.in_packs()) {
        assert!(roots.contains(&root_of(*token)), "{token:?}");
    }
}

/// No shipped pack uses what X-KB does not act on in M4: `file_assoc`, `{ver}` (the fingerprint
/// records no version), or a `match` rule that can never hold (one naming only `Nsis`, which the
/// fingerprint cannot show). Nor what X-KB acts on without the assurance it seems to give (Fable
/// review F2, F3): `vendor_aliases`, which join the scan's identity and so the vendor matching of
/// validated scanners (FS-APPDATA, REG-SOFTWARE) with full evidence, an uncapped raising path,
/// until alias-derived evidence is stamped as a suggestion; and a `match` rule's `signer`, which is
/// compared with the same vendor strings as `publisher` (a synonym of it), not with a signature.
#[test]
fn no_shipped_pack_uses_what_x_kb_ignores() {
    for pack in shipped().packs() {
        assert!(pack.file_assoc.is_empty(), "{}", pack.id);
        assert!(
            pack.vendor_aliases.is_empty(),
            "{}: vendor_aliases are refused in shipped packs",
            pack.id
        );
        for t in pack
            .leftovers
            .iter()
            .map(|r| &r.at)
            .chain(&pack.parent_if_empty)
            .chain(&pack.protect)
            .chain(&pack.user_data)
        {
            assert!(
                t.placeholders().all(|p| p != Placeholder::Ver),
                "{}: {t}",
                pack.id
            );
        }
        for rule in &pack.r#match {
            assert!(
                rule.signer.is_empty(),
                "{}: signer is a synonym of publisher, refused in shipped packs",
                pack.id
            );
            assert!(
                rule.installer.is_empty()
                    || rule.installer.iter().any(|k| *k != InstallerKind::Nsis),
                "{}",
                pack.id
            );
        }
    }
}
