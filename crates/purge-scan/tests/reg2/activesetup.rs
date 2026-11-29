//! REG-ACTIVESETUP: components by the program their `StubPath` runs, the users' records beside them,
//! and the commands that are not the app's.

use purge_model::{Blocker, Category};
use purge_scan::framework::{OtherApp, OtherApps};

use crate::world::*;

fn stub(rel: &str, args: &str) -> String {
    format!(r#""{}" {args}"#, app_file(rel))
}

/// The app's component in both views and the user's record of it: each offered as a key; the machine
/// ones by path (Tier A), the user's record by the component's id alone (Tier B).
#[test]
fn a_component_that_runs_the_apps_program() {
    let mut fx = machine();
    let own = component(
        &mut fx,
        &active_setup(HKLM_SW),
        COMPONENT,
        &stub("acmeview.exe", "/userinit"),
    );
    let own32 = component(
        &mut fx,
        &active_setup(HKLM_SW32),
        "{33333333-2222-3333-4444-555555555555}",
        &stub(r"bin\acmehost.exe", "--configure-user"),
    );
    let record = user_component(&mut fx, SID, COMPONENT);
    // A record of a component nobody offers is left alone.
    let lone = user_component(&mut fx, SID, "{44444444-2222-3333-4444-555555555555}");
    let found = World::new(fx).active_setup();
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));
    for key in [&own, &own32] {
        let c = get(&found, key);
        assert_eq!(c.category, Category::Registration);
        assert_by_path(c);
    }
    assert_by_name(get(&found, &record));
    assert_absent(&found, &lone);
}

/// A component whose `StubPath` is another program's is not offered: another product's program, a
/// host that runs the app's DLL, Windows' own registration commands, an environment reference, an
/// argument naming somebody else's file. Nor is a component of an unknown shape.
#[test]
fn a_component_whose_stub_is_another_programs_is_not_offered() {
    let mut fx = machine();
    let list = active_setup(HKLM_SW);
    let stubs = [
        format!(r#""{}" /install"#, other_file("other.exe")),
        format!(
            r#"C:\Windows\System32\rundll32.exe "{}",Setup"#,
            app_file("acme.dll")
        ),
        "regsvr32.exe /s /n /i:U shell32.dll".to_owned(),
        "msiexec /fu {AAAAAAAA-0000-4000-8000-000000000001} /qn".to_owned(),
        r"%ProgramFiles%\App\acmeview.exe /userinit".to_owned(),
        format!(r#""{}" /config "{}""#, app_exe(), other_file("x.ini")),
        format!(r#"cmd /c "{}""#, app_exe()),
        String::new(),
    ];
    let mut keys = Vec::new();
    for (i, text) in stubs.iter().enumerate() {
        let id = format!("{{{i:08X}-2222-3333-4444-555555555555}}");
        keys.push(component(&mut fx, &list, &id, text));
        user_component(&mut fx, SID, &id);
    }
    // The app's program, but a value nobody documents for a component, or a subkey.
    let odd = component(&mut fx, &list, "Vendor.Odd", &stub("acmeview.exe", ""));
    sz(&mut fx, &odd, "RunAs", "admin");
    let deep = component(&mut fx, &list, "Vendor.Deep", &stub("acmeview.exe", ""));
    fx.add_key(&format!(r"{deep}\Sub"));
    // The app's program in one view, somebody else's under the same id in the other.
    component(&mut fx, &list, "Vendor.Twin", &stub("acmeview.exe", ""));
    component(
        &mut fx,
        &active_setup(HKLM_SW32),
        "Vendor.Twin",
        &format!(r#""{}""#, other_file("other.exe")),
    );
    assert_none(&World::new(fx).active_setup());
}

/// The program lies in another app's root inside the app's: that app's component, Blocked.
#[test]
fn a_component_of_another_app_inside_the_root_is_blocked() {
    let mut fx = machine();
    let key = component(
        &mut fx,
        &active_setup(HKLM_SW),
        COMPONENT,
        &stub(r"plugins\Tool\tool.exe", ""),
    );
    let record = user_component(&mut fx, SID, COMPONENT);
    let mut world = World::new(fx);
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: "Tool".into(),
        roots: vec![app_file(r"plugins\Tool")],
        ..OtherApp::default()
    }]);
    let found = world.active_setup();
    assert_eq!(found.len(), 2, "{:#?}", spots(&found));
    for at in [&key, &record] {
        let c = get(&found, at);
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::InsideOtherApp { .. })),
            "{c:#?}"
        );
        assert!(is_blocked(c));
    }
}

/// The program is still there and no installer log names it: a file of the user's own, not the app's.
#[test]
fn a_program_that_outlived_the_uninstall_unlogged_is_not_the_apps() {
    let mut fx = machine();
    fx.add_dir(ROOT);
    fx.add_file(&app_exe(), 10);
    component(
        &mut fx,
        &active_setup(HKLM_SW),
        COMPONENT,
        &stub("acmeview.exe", ""),
    );
    assert_none(&World::new(fx).active_setup());
}
