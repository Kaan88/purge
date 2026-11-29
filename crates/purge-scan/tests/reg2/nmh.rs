//! REG-NMH: native-messaging hosts by their manifest's path; Defender's host and the deny-listed
//! Mozilla list; hosts shared with somebody else.

use purge_guard::containers;
use purge_guard::deny::{self, Exemptions};
use purge_model::{Category, Target};

use crate::world::*;

fn manifest() -> String {
    app_file(r"browser\com.vendor.app.json")
}

/// M4_PLAN package 10: a manifest that points into the roots is attributed, in every browser's list
/// of the machine (both views) and the user; one that points elsewhere is not.
#[test]
fn a_manifest_in_the_roots_is_attributed_and_one_elsewhere_is_not() {
    let mut fx = machine();
    let chrome = host(
        &mut fx,
        &hosts(HKLM_SW, r"Google\Chrome"),
        HOST,
        &manifest(),
    );
    let edge = host(
        &mut fx,
        &hosts(&hkcu(), r"Microsoft\Edge"),
        HOST,
        &manifest(),
    );
    let firefox32 = host(&mut fx, &hosts(HKLM_SW32, "Mozilla"), HOST, &manifest());
    let brave = host(
        &mut fx,
        &hosts(&hkcu(), r"BraveSoftware\Brave-Browser"),
        HOST,
        &manifest(),
    );
    let chromium = host(&mut fx, &hosts(HKLM_SW, "Chromium"), HOST, &manifest());
    // Elsewhere: another product's folder, the user's roaming profile, a file of the right name in a
    // sibling folder.
    let other = host(
        &mut fx,
        &hosts(HKLM_SW, r"Google\Chrome"),
        "com.other.app",
        &other_file("other.json"),
    );
    let roaming = host(
        &mut fx,
        &hosts(&hkcu(), r"Google\Chrome"),
        "com.vendor.sync",
        r"C:\Users\tester\AppData\Roaming\Vendor\sync.json",
    );
    let sibling = host(
        &mut fx,
        &hosts(HKLM_SW, r"Microsoft\Edge"),
        "com.vendor.two",
        r"C:\Program Files\App2\two.json",
    );
    let found = World::new(fx).nmh();
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));
    for key in [&chrome, &edge, &firefox32, &brave, &chromium] {
        let c = get(&found, key);
        assert_eq!(c.category, Category::Registration);
        assert_by_path(c);
    }
    for key in [&other, &roaming, &sibling] {
        assert_absent(&found, key);
    }
}

/// M4_PLAN package 10: Defender's `Mozilla\NativeMessagingHosts` host is never offered, and the
/// `NativeMessagingHosts` key itself never whole. The machine's 64-bit Mozilla list is denied whole,
/// so the app's own host there is not offered either; the same host in the 32-bit view is.
#[test]
fn defenders_host_never_and_the_list_never_whole() {
    let mut fx = machine();
    let mozilla = hosts(HKLM_SW, "Mozilla");
    // Defender's host, even if it named a file of the app's root, and another Microsoft host.
    let defender = host(&mut fx, &mozilla, DEFENDER, &manifest());
    let defender_chrome = host(
        &mut fx,
        &hosts(HKLM_SW, r"Google\Chrome"),
        DEFENDER,
        &manifest(),
    );
    let microsoft = host(
        &mut fx,
        &hosts(&hkcu(), r"Microsoft\Edge"),
        "com.microsoft.browsercore",
        &manifest(),
    );
    let denied = host(&mut fx, &mozilla, HOST, &manifest());
    let allowed = host(&mut fx, &hosts(HKLM_SW32, "Mozilla"), HOST, &manifest());
    let world = World::new(fx);
    let found = world.nmh();
    assert_eq!(found.len(), 1, "{:#?}", spots(&found));
    assert_by_path(get(&found, &allowed));
    for key in [&defender, &defender_chrome, &microsoft, &denied] {
        assert_absent(&found, key);
    }
    assert!(
        deny::check(
            &Target::RegKey {
                path: denied.clone()
            },
            &world.guard,
            &Exemptions::default()
        )
        .is_some()
    );
    for list in [
        mozilla,
        hosts(HKLM_SW32, "Mozilla"),
        hosts(HKLM_SW, r"Google\Chrome"),
        hosts(&hkcu(), r"Microsoft\Edge"),
    ] {
        assert_absent(&found, &list);
        assert!(
            containers::check(&Target::RegKey { path: list.clone() }, &world.guard).is_some(),
            "{list}"
        );
    }
}

/// A host name that another list holds with a manifest of somebody else is shared: offered nowhere.
#[test]
fn a_host_shared_with_another_manifest_is_offered_nowhere() {
    let mut fx = machine();
    host(
        &mut fx,
        &hosts(HKLM_SW, r"Google\Chrome"),
        HOST,
        &manifest(),
    );
    host(
        &mut fx,
        &hosts(HKLM_SW, r"Microsoft\Edge"),
        HOST,
        &other_file("other.json"),
    );
    assert_none(&World::new(fx).nmh());
}

/// Not the shape of one host: a second value, a subkey, a manifest that is no `.json`, an empty or
/// overlong default, an environment reference, a URL.
#[test]
fn a_host_of_another_shape_is_not_offered() {
    let mut fx = machine();
    let list = hosts(HKLM_SW, r"Google\Chrome");
    let extra = host(&mut fx, &list, "com.vendor.extra", &manifest());
    sz(&mut fx, &extra, "Note", "x");
    let deep = host(&mut fx, &list, "com.vendor.deep", &manifest());
    fx.add_key(&format!(r"{deep}\Sub"));
    host(&mut fx, &list, "com.vendor.exe", &app_exe());
    host(&mut fx, &list, "com.vendor.empty", "");
    host(
        &mut fx,
        &list,
        "com.vendor.env",
        r"%ProgramFiles%\App\browser\com.vendor.app.json",
    );
    host(
        &mut fx,
        &list,
        "com.vendor.url",
        "file:///C:/Program Files/App/browser/com.vendor.app.json",
    );
    host(
        &mut fx,
        &list,
        "com.vendor.long",
        &format!(r"{ROOT}\{}.json", "x".repeat(2000)),
    );
    assert_none(&World::new(fx).nmh());
}
