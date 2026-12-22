//! Check the real binary's staging markers without running it. The release requires the toolkit
//! usage line and no rig trigger. Run with defaults, `--no-default-features`, and `--features rig-panic`.

use std::path::{Path, PathBuf};

use purge_broker::args::{TASKDIALOG_ONLY_MARKER, TOOLKIT_MARKER};

/// The file the rig's consent panic is read from (`consent::toolkit::rig::PANIC_FILE`), written out
/// here because a release build has no such constant to name.
const RIG_PANIC_FILE: &str = "rig-consent-panic.json";

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the repository root")
        .to_path_buf()
}

#[test]
fn the_built_broker_carries_the_marker_of_its_build() {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_purge-broker"));
    let bytes = std::fs::read(&exe).expect("the built broker");
    for (marker, expected) in [
        (TOOLKIT_MARKER, cfg!(feature = "toolkit-consent")),
        (TASKDIALOG_ONLY_MARKER, !cfg!(feature = "toolkit-consent")),
        (RIG_PANIC_FILE, cfg!(feature = "rig-panic")),
    ] {
        assert_eq!(
            contains(&bytes, marker),
            expected,
            "{}: {marker}",
            exe.display()
        );
    }
}

#[cfg(feature = "rig-panic")]
#[test]
fn the_rig_panic_file_is_the_one_checked_for() {
    assert_eq!(
        purge_broker::consent::toolkit::rig::PANIC_FILE,
        RIG_PANIC_FILE
    );
}

#[test]
fn the_staging_checks_name_the_brokers_strings() {
    let install = std::fs::read_to_string(repo().join("install").join("install.ps1")).unwrap();
    for (variable, marker) in [
        ("BrokerToolkitMarker", TOOLKIT_MARKER),
        ("BrokerTaskDialogOnlyMarker", TASKDIALOG_ONLY_MARKER),
        ("BrokerRigPanicMarker", RIG_PANIC_FILE),
    ] {
        assert!(
            install.contains(&format!("$script:{variable} = '{marker}'")),
            "install.ps1: {variable}"
        );
    }
    let release =
        std::fs::read_to_string(repo().join(".github").join("workflows").join("release.yml"))
            .unwrap();
    assert!(
        release.contains("Assert-ReleaseBroker"),
        "the release workflow does not check the staged broker"
    );
    let inno = std::fs::read_to_string(
        repo()
            .join("install")
            .join("inno")
            .join("build-installer.ps1"),
    )
    .unwrap();
    assert!(
        inno.contains("Assert-ReleaseBroker"),
        "build-installer.ps1 does not check the staged broker"
    );
    assert!(
        inno.contains("Assert-EngineWithoutExecutor $PackedEngine"),
        "build-installer.ps1 does not check the staged engine"
    );
}
