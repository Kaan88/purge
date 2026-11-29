//! REG-OFFICEADDIN (VSTO manifests, COM classes) and REG-BROWSEREXT (Chromium and Firefox external
//! extensions): by path into the roots, or by the app's class; shared registrations offered nowhere.

use purge_model::{Action, AnchorKind, AnchorRef, Blocker, Category, EvidenceKind, Tier};
use purge_scan::framework::{OtherApp, OtherApps};
use purge_source::types::RegData;

use crate::world::*;

fn vsto() -> String {
    app_file(r"addin\AcmeAddIn.vsto")
}

fn vsto_url() -> String {
    format!("file:///{}|vstolocal", vsto().replace('\\', "/"))
}

// ---- Office ---------------------------------------------------------------------------------------------

/// A VSTO add-in whose manifest lies in the roots, as a `file:///` URL or a plain path: offered by path.
/// A COM add-in whose class is the app's CLSID, or whose ProgID (class gone) is the app's: offered on the
/// harvest's word (Tier B).
#[test]
fn office_addins_of_the_app() {
    let mut fx = machine();
    let excel = vsto_addin(
        &mut fx,
        &addins(&hkcu(), "Excel"),
        "Acme.Excel",
        &vsto_url(),
    );
    let word = vsto_addin(
        &mut fx,
        &addins(HKLM_SW, "Word"),
        "Acme.Word",
        &format!("{}|vstolocal", vsto()),
    );
    let outlook = com_addin(&mut fx, &addins(HKLM_SW32, "Outlook"), "Acme.Connect");
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\Acme.Connect\CLSID",
        "",
        CLSID,
    );
    let gone = com_addin(&mut fx, &addins(&hkcu(), "PowerPoint"), PROGID);
    let found = World::new(fx).office();
    assert_eq!(found.len(), 4, "{:#?}", spots(&found));
    for key in [&excel, &word] {
        let c = get(&found, key);
        assert_eq!(c.category, Category::Registration);
        assert_by_path(c);
    }
    for key in [&outlook, &gone] {
        assert_by_name(get(&found, key));
    }
}

/// Not the app's: a manifest elsewhere, a class with another CLSID, a ProgID key without a CLSID, a
/// ProgID nobody knows, a ProgID shared with another add-in elsewhere, an add-in of another shape.
#[test]
fn office_addins_not_shown_to_be_the_apps() {
    let mut fx = machine();
    let list = addins(HKLM_SW, "Excel");
    vsto_addin(
        &mut fx,
        &list,
        "Other.Excel",
        &format!("{}|vstolocal", other_file("Other.vsto")),
    );
    vsto_addin(
        &mut fx,
        &list,
        "Acme.Env",
        r"%ProgramFiles%\App\addin\AcmeAddIn.vsto|vstolocal",
    );
    vsto_addin(&mut fx, &list, "Acme.Exe", &app_exe());
    com_addin(&mut fx, &list, "Other.Connect");
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\Other.Connect\CLSID",
        "",
        "{B0B0B0B0-0000-4000-8000-0000000000B1}",
    );
    com_addin(&mut fx, &list, "Bare.Connect");
    sz(&mut fx, r"HKLM\SOFTWARE\Classes\Bare.Connect", "", "Bare");
    com_addin(&mut fx, &list, "Nobody.Connect");
    // The app's manifest in Excel, somebody else's under the same ProgID in Outlook.
    vsto_addin(&mut fx, &list, "Acme.Shared", &vsto_url());
    vsto_addin(
        &mut fx,
        &addins(&hkcu(), "Outlook"),
        "Acme.Shared",
        &format!("{}|vstolocal", other_file("Other.vsto")),
    );
    // The app's manifest, but a value nobody documents, or a subkey.
    let odd = vsto_addin(&mut fx, &list, "Acme.Odd", &vsto_url());
    sz(&mut fx, &odd, "Server", "x");
    let deep = vsto_addin(&mut fx, &list, "Acme.Deep", &vsto_url());
    fx.add_key(&format!(r"{deep}\Sub"));
    assert_none(&World::new(fx).office());
}

/// Another app with the ProgID or the CLSID among its anchors: Blocked.
#[test]
fn office_addin_of_an_anchor_another_app_has_is_blocked() {
    let mut fx = machine();
    let key = com_addin(&mut fx, &addins(HKLM_SW, "Excel"), "Acme.Connect");
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\Acme.Connect\CLSID",
        "",
        CLSID,
    );
    let mut world = World::new(fx);
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: OTHER.into(),
        roots: vec![OTHER_ROOT.into()],
        anchors: vec![AnchorRef {
            kind: AnchorKind::Clsid,
            text: CLSID.into(),
        }],
        ..OtherApp::default()
    }]);
    let found = world.office();
    let c = get(&found, &key);
    assert!(
        c.blockers
            .iter()
            .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
        "{c:#?}"
    );
    assert!(is_blocked(c));
}

// ---- Browser extensions ----------------------------------------------------------------------------------

fn crx_file() -> String {
    app_file(r"browser\acme.crx")
}

/// The app's `.crx` registered with Chrome (machine) and Edge (user), and its `.xpi` with Firefox: a key
/// each for Chromium, a value for Firefox, by path.
#[test]
fn browser_extensions_of_the_app() {
    let mut fx = machine();
    let chrome = crx(
        &mut fx,
        &extensions(HKLM_SW, r"Google\Chrome"),
        EXT_ID,
        &crx_file(),
    );
    let edge = crx(
        &mut fx,
        &extensions(&hkcu(), r"Microsoft\Edge"),
        EXT_ID,
        &crx_file(),
    );
    let firefox = firefox_extensions(HKLM_SW32);
    sz(
        &mut fx,
        &firefox,
        "acme@vendor.example",
        &app_file(r"browser\acme.xpi"),
    );
    let found = World::new(fx).browser_ext();
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));
    for key in [&chrome, &edge] {
        let c = get(&found, key);
        assert_eq!(c.action, Action::DeleteKey);
        assert_by_path(c);
    }
    let c = get(&found, &format!("{firefox}|acme@vendor.example"));
    assert_eq!(c.action, Action::DeleteValue);
    assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
    assert_by_path(c);
}

/// Not the app's: a Web Store extension (`update_url`, no path), a `.crx` elsewhere, a key whose name is
/// no extension id, an id another list holds for another path, a key of another shape, a Firefox value
/// naming somebody else's file.
#[test]
fn browser_extensions_not_shown_to_be_the_apps() {
    let mut fx = machine();
    let chrome = extensions(HKLM_SW, r"Google\Chrome");
    sz(
        &mut fx,
        &format!(r"{chrome}\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        "update_url",
        "https://clients2.google.com/service/update2/crx",
    );
    crx(
        &mut fx,
        &chrome,
        "cccccccccccccccccccccccccccccccc",
        &other_file("other.crx"),
    );
    crx(&mut fx, &chrome, "not-an-extension-id", &crx_file());
    crx(
        &mut fx,
        &chrome,
        "dddddddddddddddddddddddddddddddd",
        &app_exe(),
    );
    // The app's package in Chrome, somebody else's under the same id in Edge.
    crx(&mut fx, &chrome, EXT_ID, &crx_file());
    crx(
        &mut fx,
        &extensions(HKLM_SW, r"Microsoft\Edge"),
        EXT_ID,
        &other_file("other.crx"),
    );
    let odd = crx(
        &mut fx,
        &chrome,
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        &crx_file(),
    );
    sz(&mut fx, &odd, "update_url", "https://example.invalid/");
    let deep = crx(
        &mut fx,
        &chrome,
        "ffffffffffffffffffffffffffffffff",
        &crx_file(),
    );
    fx.add_key(&format!(r"{deep}\Sub"));
    let firefox = firefox_extensions(HKLM_SW);
    sz(
        &mut fx,
        &firefox,
        "other@vendor.example",
        &other_file("o.xpi"),
    );
    fx.set_value(&firefox, "num@vendor.example", RegData::from_dword(1));
    sz(
        &mut fx,
        &firefox,
        "env@vendor.example",
        r"%ProgramFiles%\App\browser\acme.xpi",
    );
    assert_none(&World::new(fx).browser_ext());
}
