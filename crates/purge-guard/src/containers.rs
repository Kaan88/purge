//! Derived structural containers (ENGINE_PLAN.md §5.10): keys that a value-level scanner reads values
//! from. Such a key is shared by every app that registers there, so it is never deleted as a key, however
//! empty it looks; only single values (or segments of one) inside it are offered.
//!
//! [`VALUE_CONTAINERS`] is the table for the M1a scanners. `purge-scan` checks that the union of its
//! scanners' `value_containers()` equals this table, so a scanner that starts reading values from a new
//! key cannot ship without the key becoming structural. The strings use the key-pattern syntax of the
//! deny-list: `*\` for either hive (`HKLM` or `HKU\<SID>`), `HKU\*\` for any user hive, `*` for one
//! segment, no `WOW6432Node` (both views are covered), and `CurrentControlSet` for any control set.
//!
//! `FileExts\*\OpenWithProgids` is deliberately absent: an app's own `OpenWithProgids` key can be removed
//! once it is a proven owned skeleton (§5.7.1).
//!
//! [`M1B_VALUE_CONTAINERS`] holds the containers of the M1b scanners: every path-keyed store of
//! C-PATHSTORES, the shell-extension lists (`Shell Extensions\Approved` and `Cached`,
//! `ShellExecuteHooks`, `SharedTaskScheduler`) and the MSI `UpgradeCodes` and `Components` keys. The
//! guard treats them as structural ([`value_container`], [`check`]). `purge-scan` and
//! `xtask scanner-coverage` require the catalog's containers to equal [`all_value_containers`], the
//! tables in order (M1B-SCAN-INTEG).
//!
//! [`M4_VALUE_CONTAINERS`] holds the containers of the M4 scanners (docs/M4_PLAN.md §3.3), the third
//! table of [`all_value_containers`]. Besides keys whose single values are read (every
//! `FeatureControl\FEATURE_*` key), it lists the lists an M4 scanner takes single entries from
//! (`Low Rights\ElevationPolicy`, `GameConfigStore\Children`, `Notifications\Settings`,
//! `AutoplayHandlers\Handlers`, `CLSID\{cat}\Instance`, `MediaFoundation\Transforms`, `SyncRootManager`,
//! ...), as the M1a table already does for `MediaPlayer\ShimInclusionList`: each is shared by every
//! program that has an
//! entry there, so it is never deleted as a key.

use purge_model::{Blocker, Target};

use crate::canon::{GuardEnv, canon_key};
use crate::deny::RegLogical;
use crate::deny::pattern::{Rel, parse_key_pattern, relate};

/// The value containers of the M1a scanners.
pub const VALUE_CONTAINERS: &[&str] = &[
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\*",
    r"HKU\*\Environment",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts\*\OpenWithList",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\ApplicationAssociationToasts",
    r"*\SOFTWARE\RegisteredApplications",
    r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
];

/// The value containers of the M1b scanners (C-PATHSTORES and C-GUARD). Same syntax as
/// [`VALUE_CONTAINERS`]; the patterns are view-agnostic, so each covers the `WOW6432Node` view too, and a
/// user's Classes matches both `HKU\<sid>\Software\Classes` and `HKU\<sid>_Classes`.
pub const M1B_VALUE_CONTAINERS: &[&str] = &[
    // C-PATHSTORES: SharedDlls (both views).
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    // InstallerFolders.
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
    // AppCompatLayers (HKLM and every user).
    r"*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
    // PcaStore and PcaPersisted.
    r"HKU\*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
    r"HKU\*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted",
    // MuiCache.
    r"HKU\*\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    // UserAssist.
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\*\Count",
    // FeatureUsage.
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppBadgeUpdated",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppLaunch",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView",
    // Shell extension approvals (both views, HKLM and every user).
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    // The other shell-extension lists COM-SHELLEX offers single values from (R3a M10): the per-user
    // cache of approved handlers, and the Explorer hook lists (both views, HKLM and every user).
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Cached",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
    // MSI upgrade codes and component client lists.
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes\*",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\*\Components\*",
    r"HKLM\SOFTWARE\Classes\Installer\UpgradeCodes\*",
];

/// The value containers of the M4 scanners (docs/M4_PLAN.md §3.3; M4-SCAN-REG1 created the table, the
/// later M4 scanner packages append to it). Same syntax as [`VALUE_CONTAINERS`].
pub const M4_VALUE_CONTAINERS: &[&str] = &[
    // REG-EXEKEYED: Internet Explorer's feature control list and each of its `FEATURE_*` keys, whose
    // values are named after programs (both views, HKLM and every user).
    r"*\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\*",
    // REG-EXEKEYED: the protected-mode policy lists, one `{GUID}` entry per program.
    r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\ElevationPolicy",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\DragDrop",
    // REG-EXEKEYED: the game bar's per-program records.
    r"HKU\*\System\GameConfigStore\Children",
    // REG-EXEKEYED: DirectInput's per-program keys (the machine's, and the one in each user hive).
    // A user hive's `System\CurrentControlSet` is a plain key, which the pattern syntax's
    // `CurrentControlSet` (any `ControlSet00N`) does not match: `*` stands for it there.
    r"HKLM\SYSTEM\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput",
    r"HKU\*\System\*\Control\MediaProperties\PrivateProperties\DirectInput",
    // REG-NOTIFY: the per-app notification settings and push-channel backups.
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
    // M4-SCAN-COM. CLS-AUTOPLAY: the AutoPlay handler list (one key per handler), the event list and
    // each event, whose values are named after handlers (both views, HKLM and every user).
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\Handlers",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\EventHandlers",
    r"*\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\EventHandlers\*",
    // COM-MEDIA: a DirectShow category's instance list, the Media Foundation transform list, its
    // category list and each category (both views of the machine's and every user's Classes).
    r"*\SOFTWARE\Classes\CLSID\*\Instance",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms\Categories",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms\Categories\*",
    // COM-SHELLEX (its M4 places): the property handlers of the extensions (both views) and the sync
    // root registrations, one key per registration.
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\PropertySystem\PropertyHandlers",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager",
    // M4-SCAN-REG2. REG-ACTIVESETUP: the Active Setup component list, one key per component (both
    // views of the machine's, and each user's record of the components that ran for it).
    r"*\SOFTWARE\Microsoft\Active Setup\Installed Components",
    // REG-NMH: each browser's native-messaging host list, one key per host (both views, HKLM and
    // every user). The machine's 64-bit Mozilla list holds Defender's host on clean Windows.
    r"*\SOFTWARE\Google\Chrome\NativeMessagingHosts",
    r"*\SOFTWARE\Chromium\NativeMessagingHosts",
    r"*\SOFTWARE\Microsoft\Edge\NativeMessagingHosts",
    r"*\SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    r"*\SOFTWARE\Mozilla\NativeMessagingHosts",
    // REG-OFFICEADDIN: each Office application's add-in list, one key per add-in.
    r"*\SOFTWARE\Microsoft\Office\*\Addins",
    // REG-BROWSEREXT: the Chromium browsers' external-extension lists (one key per extension) and
    // Firefox's, whose values are named after extensions.
    r"*\SOFTWARE\Google\Chrome\Extensions",
    r"*\SOFTWARE\Chromium\Extensions",
    r"*\SOFTWARE\Microsoft\Edge\Extensions",
    r"*\SOFTWARE\BraveSoftware\Brave-Browser\Extensions",
    r"*\SOFTWARE\Mozilla\Firefox\Extensions",
    // REG-PRIVACY (its M4 places): the jump-list usage store, whose values are named by AUMID or path.
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Search\JumplistData",
    // REG-DIAG (its M4 places): the event publishers (one key per publisher GUID), the heap-leak
    // diagnosis list (one key per exe name) and each user's per-program audio settings.
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers",
    r"HKLM\SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications",
    r"HKU\*\SOFTWARE\Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore",
    // M4-SCAN-X. SYS-DEFENDER: Microsoft Defender's exclusion lists, the user's own and those set by
    // policy; each exclusion is a value.
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
    // SYS-NETWORK: the network profiles and signatures, the NRPT rules (local and set by policy) and
    // the network adapters' driver instances, one key per entry.
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged",
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}",
];

/// Every value container the guard enforces: [`VALUE_CONTAINERS`], then [`M1B_VALUE_CONTAINERS`], then
/// [`M4_VALUE_CONTAINERS`].
pub fn all_value_containers() -> impl Iterator<Item = &'static str> {
    VALUE_CONTAINERS
        .iter()
        .chain(M1B_VALUE_CONTAINERS)
        .chain(M4_VALUE_CONTAINERS)
        .copied()
}

/// The entry of [`VALUE_CONTAINERS`], [`M1B_VALUE_CONTAINERS`] or [`M4_VALUE_CONTAINERS`] that names
/// `key_path`, if any. The key
/// is canonicalised first; one that does not canonicalise is not a container (the deny-list refuses it
/// anyway).
pub fn value_container(key_path: &str, env: &GuardEnv) -> Option<&'static str> {
    let logical = RegLogical::new(canon_key(key_path, None, env, None).ok()?);
    all_value_containers().find(|pattern| {
        parse_key_pattern(pattern).is_ok_and(|(base, segs)| {
            logical
                .segs_for(base)
                .is_some_and(|target| relate(&segs, target) == Some(Rel::Exact))
        })
    })
}

/// Whether `key_path` is a value container.
pub fn is_value_container(key_path: &str, env: &GuardEnv) -> bool {
    value_container(key_path, env).is_some()
}

/// [`Blocker::StructuralContainer`] when the target is the deletion of a value container as a key.
/// Values and segments inside a container, and every non-key target, pass.
pub fn check(target: &Target, env: &GuardEnv) -> Option<Blocker> {
    match target {
        Target::RegKey { path } if is_value_container(path, env) => {
            Some(Blocker::StructuralContainer)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = GuardEnv::SAMPLE_SID;

    fn key(path: &str) -> Target {
        Target::RegKey { path: path.into() }
    }

    #[test]
    fn every_pattern_parses() {
        for pattern in all_value_containers() {
            assert!(parse_key_pattern(pattern).is_ok(), "{pattern}");
        }
    }

    #[test]
    fn containers_are_blocked_as_keys() {
        let env = GuardEnv::sample();
        let cv = r"Software\Microsoft\Windows\CurrentVersion";
        let blocked = [
            format!(r"HKLM\{cv}\Run"),
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            format!(r"HKEY_LOCAL_MACHINE\{cv}\RunOnce"),
            format!(r"HKU\{SID}\{cv}\Run"),
            format!(r"HKU\{SID}\{cv}\Explorer\StartupApproved\Run"),
            format!(r"HKLM\{cv}\Explorer\StartupApproved\Run32"),
            format!(r"HKU\{SID}\Environment"),
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment".to_owned(),
            r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment".to_owned(),
            format!(r"HKU\{SID}\{cv}\Explorer\FileExts\.txt\OpenWithList"),
            format!(r"HKU\{SID}\{cv}\ApplicationAssociationToasts"),
            r"HKLM\SOFTWARE\RegisteredApplications".to_owned(),
            format!(r"HKU\{SID}\Software\RegisteredApplications"),
            r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList".to_owned(),
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\MediaPlayer\ShimInclusionList".to_owned(),
            format!(r"HKLM\{cv}\App Paths"),
        ];
        for path in &blocked {
            assert_eq!(
                check(&key(path), &env),
                Some(Blocker::StructuralContainer),
                "{path}"
            );
        }
    }

    #[test]
    fn neighbours_and_values_pass() {
        let env = GuardEnv::sample();
        let cv = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
        let allowed = [
            format!(r"HKLM\{cv}\App Paths\code.exe"),
            format!(r"HKLM\{cv}\RunNotification"),
            format!(r"HKU\{SID}\{cv}\Explorer\FileExts\.txt\OpenWithProgids"),
            format!(r"HKU\{SID}\{cv}\Explorer\FileExts\.txt"),
            format!(r"HKU\{SID}\{cv}\Explorer\StartupApproved"),
            format!(r"HKU\{SID}\{cv}\Explorer\StartupApproved\Run\Sub"),
            r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList\app.exe".to_owned(),
            r"HKLM\SOFTWARE\Vendor\Environment".to_owned(),
            // Machine-wide FileExts and a user-hive ShimInclusionList are not in the table.
            format!(r"HKLM\{cv}\Explorer\FileExts\.txt\OpenWithList"),
            format!(r"HKU\{SID}\Software\Microsoft\MediaPlayer\ShimInclusionList"),
        ];
        for path in &allowed {
            assert_eq!(check(&key(path), &env), None, "{path}");
        }
        let value = Target::RegValue {
            path: format!(r"HKLM\{cv}\Run"),
            name: "App".into(),
        };
        assert_eq!(check(&value, &env), None);
        let segment = Target::RegMultiSzSegment {
            path: format!(r"HKU\{SID}\Environment"),
            name: "Path".into(),
            segment: r"C:\App\bin".into(),
            index: None,
        };
        assert_eq!(check(&segment, &env), None);
        assert_eq!(
            check(
                &Target::Path {
                    path: r"C:\X".into()
                },
                &env
            ),
            None
        );
    }

    /// M4-SCAN-REG1 (I2): the M4 lists are structural as keys, in both views, in every user hive and
    /// whatever the control set is called; their entries, single values in them and their neighbours
    /// pass.
    #[test]
    fn m4_containers_are_blocked_as_keys_and_their_entries_pass() {
        let env = GuardEnv::sample();
        let ie = r"Software\Microsoft\Internet Explorer";
        let ie32 = r"SOFTWARE\WOW6432Node\Microsoft\Internet Explorer";
        let cv = r"Software\Microsoft\Windows\CurrentVersion";
        let di = r"Control\MediaProperties\PrivateProperties\DirectInput";
        let blocked = [
            format!(r"HKLM\{ie}\Main\FeatureControl"),
            format!(r"HKLM\{ie32}\Main\FeatureControl"),
            format!(r"HKU\{SID}\{ie}\Main\FeatureControl"),
            format!(r"HKLM\{ie}\Main\FeatureControl\FEATURE_BROWSER_EMULATION"),
            format!(r"HKLM\{ie32}\Main\FeatureControl\FEATURE_BROWSER_EMULATION"),
            format!(r"HKU\{SID}\{ie}\Main\FeatureControl\FEATURE_GPU_RENDERING"),
            format!(r"HKLM\{ie}\Low Rights\ElevationPolicy"),
            format!(r"HKLM\{ie32}\Low Rights\DragDrop"),
            format!(r"HKU\{SID}\{ie}\Low Rights\DragDrop"),
            format!(r"HKU\{SID}\System\GameConfigStore\Children"),
            format!(r"HKLM\SYSTEM\CurrentControlSet\{di}"),
            format!(r"HKLM\SYSTEM\ControlSet001\{di}"),
            format!(r"HKU\{SID}\System\CurrentControlSet\{di}"),
            format!(r"HKU\{SID}\{cv}\Notifications\Settings"),
            format!(r"HKU\{SID}\{cv}\PushNotifications\Backup"),
        ];
        for path in &blocked {
            assert_eq!(
                check(&key(path), &env),
                Some(Blocker::StructuralContainer),
                "{path}"
            );
        }
        let allowed = [
            format!(
                r"HKLM\{ie}\Low Rights\ElevationPolicy\{{00000000-0000-0000-0000-000000000001}}"
            ),
            format!(
                r"HKU\{SID}\System\GameConfigStore\Children\00659a73-0947-45b7-a047-53a5a1de9b68"
            ),
            format!(r"HKU\{SID}\System\GameConfigStore\Parents"),
            format!(r"HKU\{SID}\{cv}\Notifications\Settings\Vendor.App"),
            format!(r"HKU\{SID}\{cv}\PushNotifications\Backup\Vendor.App"),
            format!(r"HKU\{SID}\{cv}\Notifications"),
            format!(r"HKU\{SID}\System\CurrentControlSet\{di}\APP.EXE5F3A2B1C00012345"),
            format!(r"HKLM\{ie}\Main"),
        ];
        for path in &allowed {
            assert_eq!(check(&key(path), &env), None, "{path}");
        }
        let value = Target::RegValue {
            path: format!(r"HKLM\{ie}\Main\FeatureControl\FEATURE_BROWSER_EMULATION"),
            name: "app.exe".into(),
        };
        assert_eq!(check(&value, &env), None);
    }

    /// M4-SCAN-COM (I2): the AutoPlay, DirectShow, Media Foundation, property handler and sync root
    /// lists are structural as keys, in both views and every user's Classes; their entries and their
    /// neighbours pass.
    #[test]
    fn m4_com_containers_are_blocked_as_keys_and_their_entries_pass() {
        let env = GuardEnv::sample();
        let cv = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
        let cv32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";
        let ap = r"Explorer\AutoplayHandlers";
        let cat = "{083863F1-70DE-11D0-BD40-00A0C911CE86}";
        let x = "{A0A0A0A0-0000-4000-8000-0000000000A1}";
        let mf = r"MediaFoundation\Transforms";
        let blocked = [
            format!(r"HKLM\{cv}\{ap}\Handlers"),
            format!(r"HKLM\{cv32}\{ap}\Handlers"),
            format!(r"HKU\{SID}\{cv}\{ap}\Handlers"),
            format!(r"HKLM\{cv}\{ap}\EventHandlers"),
            format!(r"HKLM\{cv}\{ap}\EventHandlers\PlayMusicFilesOnArrival"),
            format!(r"HKU\{SID}\{cv}\{ap}\EventHandlers\HandleCDBurningOnArrival"),
            format!(r"HKLM\SOFTWARE\Classes\CLSID\{cat}\Instance"),
            format!(r"HKLM\SOFTWARE\Classes\WOW6432Node\CLSID\{cat}\Instance"),
            format!(r"HKU\{SID}_Classes\CLSID\{cat}\Instance"),
            format!(r"HKLM\SOFTWARE\Classes\{mf}"),
            format!(r"HKLM\SOFTWARE\Classes\WOW6432Node\{mf}"),
            format!(r"HKLM\SOFTWARE\Classes\{mf}\Categories"),
            format!(r"HKLM\SOFTWARE\Classes\{mf}\Categories\{cat}"),
            format!(r"HKLM\{cv}\PropertySystem\PropertyHandlers"),
            format!(r"HKLM\{cv32}\PropertySystem\PropertyHandlers"),
            format!(r"HKLM\{cv}\Explorer\SyncRootManager"),
        ];
        for path in &blocked {
            assert_eq!(
                check(&key(path), &env),
                Some(Blocker::StructuralContainer),
                "{path}"
            );
        }
        let allowed = [
            format!(r"HKLM\{cv}\{ap}\Handlers\AppPlayOnArrival"),
            format!(r"HKLM\SOFTWARE\Classes\CLSID\{cat}\Instance\{x}"),
            format!(r"HKLM\SOFTWARE\Classes\CLSID\{cat}"),
            format!(r"HKLM\SOFTWARE\Classes\CLSID\{x}"),
            format!(r"HKLM\SOFTWARE\Classes\{mf}\{x}"),
            format!(r"HKLM\SOFTWARE\Classes\{mf}\Categories\{cat}\{x}"),
            format!(r"HKLM\{cv}\PropertySystem\PropertyHandlers\.appdoc"),
            format!(r"HKLM\{cv}\Explorer\SyncRootManager\App!{SID}!Account"),
        ];
        for path in &allowed {
            assert_eq!(check(&key(path), &env), None, "{path}");
        }
        let value = Target::RegValue {
            path: format!(r"HKLM\{cv}\{ap}\EventHandlers\PlayMusicFilesOnArrival"),
            name: "AppPlayOnArrival".into(),
        };
        assert_eq!(check(&value, &env), None);
    }

    /// M4-SCAN-REG2 (I2): the Active Setup, native-messaging, Office add-in, browser extension,
    /// jump-list, event publisher, heap-leak and audio lists are structural as keys, in both views and
    /// every user hive; their entries, single values in them and their neighbours pass.
    #[test]
    fn m4_reg2_containers_are_blocked_as_keys_and_their_entries_pass() {
        let env = GuardEnv::sample();
        let sw32 = r"HKLM\SOFTWARE\WOW6432Node";
        let user = format!(r"HKU\{SID}\Software");
        let cv = r"Microsoft\Windows\CurrentVersion";
        let audio = r"Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore";
        let blocked = [
            r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components".to_owned(),
            format!(r"{sw32}\Microsoft\Active Setup\Installed Components"),
            format!(r"{user}\Microsoft\Active Setup\Installed Components"),
            r"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts".to_owned(),
            format!(r"{sw32}\Google\Chrome\NativeMessagingHosts"),
            format!(r"{user}\Google\Chrome\NativeMessagingHosts"),
            r"HKLM\SOFTWARE\Chromium\NativeMessagingHosts".to_owned(),
            r"HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts".to_owned(),
            format!(r"{user}\BraveSoftware\Brave-Browser\NativeMessagingHosts"),
            r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts".to_owned(),
            format!(r"{sw32}\Mozilla\NativeMessagingHosts"),
            format!(r"{user}\Mozilla\NativeMessagingHosts"),
            r"HKLM\SOFTWARE\Microsoft\Office\Excel\Addins".to_owned(),
            format!(r"{sw32}\Microsoft\Office\Outlook\Addins"),
            format!(r"{user}\Microsoft\Office\Word\Addins"),
            r"HKLM\SOFTWARE\Google\Chrome\Extensions".to_owned(),
            format!(r"{sw32}\Google\Chrome\Extensions"),
            format!(r"{user}\Microsoft\Edge\Extensions"),
            r"HKLM\SOFTWARE\Chromium\Extensions".to_owned(),
            r"HKLM\SOFTWARE\BraveSoftware\Brave-Browser\Extensions".to_owned(),
            r"HKLM\SOFTWARE\Mozilla\Firefox\Extensions".to_owned(),
            format!(r"{user}\Mozilla\Firefox\Extensions"),
            format!(r"{user}\{cv}\Search\JumplistData"),
            format!(r"HKLM\SOFTWARE\{cv}\WINEVT\Publishers"),
            r"HKLM\SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications".to_owned(),
            format!(r"{user}\{audio}"),
        ];
        for path in &blocked {
            assert_eq!(
                check(&key(path), &env),
                Some(Blocker::StructuralContainer),
                "{path}"
            );
        }
        let allowed = [
            r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{11111111-2222-3333-4444-555555555555}".to_owned(),
            format!(r"{user}\Microsoft\Active Setup\Installed Components\App"),
            r"HKLM\SOFTWARE\Microsoft\Active Setup".to_owned(),
            r"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.vendor.app".to_owned(),
            r"HKLM\SOFTWARE\Google\Chrome".to_owned(),
            r"HKLM\SOFTWARE\Microsoft\Office\Excel\Addins\Vendor.Addin".to_owned(),
            r"HKLM\SOFTWARE\Microsoft\Office\Excel".to_owned(),
            r"HKLM\SOFTWARE\Google\Chrome\Extensions\abcdefghijklmnopabcdefghijklmnop".to_owned(),
            r"HKLM\SOFTWARE\Mozilla\Firefox".to_owned(),
            format!(r"{user}\{cv}\Search"),
            format!(r"HKLM\SOFTWARE\{cv}\WINEVT\Publishers\{{11111111-2222-3333-4444-555555555555}}"),
            format!(r"HKLM\SOFTWARE\{cv}\WINEVT\Channels"),
            r"HKLM\SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications\app.exe".to_owned(),
            format!(r"{user}\{audio}\0c3a0e3a_0"),
        ];
        for path in &allowed {
            assert_eq!(check(&key(path), &env), None, "{path}");
        }
        let value = Target::RegValue {
            path: r"HKLM\SOFTWARE\Mozilla\Firefox\Extensions".into(),
            name: "addon@vendor.example".into(),
        };
        assert_eq!(check(&value, &env), None);
    }

    #[test]
    fn open_with_progids_is_not_a_container() {
        assert!(
            !VALUE_CONTAINERS
                .iter()
                .any(|p| p.contains("OpenWithProgids"))
        );
    }

    #[test]
    fn value_container_reports_the_table_entry() {
        let env = GuardEnv::sample();
        assert_eq!(
            value_container(r"HKCU\Environment", &env),
            None,
            "an unbound HKCU does not canonicalise"
        );
        assert_eq!(
            value_container(&format!(r"hku\{SID}\environment"), &env),
            Some(r"HKU\*\Environment")
        );
    }
}
