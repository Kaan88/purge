//! The model parts of `ProgramsPageTests.cs` (patches, details, icons, the list rules), the column theory
//! of `UninstallQueueTests.cs`, and the Programs page's own behaviour (`ProgramsView.xaml.cs` had no tests;
//! these pin what it did). The wire client, the icon atlas and the sample engine are `purge-client`'s.

use purge_model::{
    FileTime, InstallTimeEvidence, InstallTimeSource, InstallerKind, ProgramId, WritableBy,
};
use purge_rpc::methods::{
    Icon, IconBatch, InventoryChanges, ProgramDetails, ProgramPatch, ProgramRow as WireRow,
    ProgramsBatch, ProgramsPatch, SizeReady,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::page::{IconWanted, ProgramsNotice};
use super::rules::{self, fit_columns};
use super::*;
use crate::pipeline::{CallError, NoticeKind, RemovedRequest, UninstallTarget};

const HKLM: &str = "HKLM|64|";

fn wire<T: DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("a wire value")
}

/// A file of the repository, by its path from the root.
fn fixture<T: DeserializeOwned>(path: &str) -> T {
    let path = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("the fixture");
    serde_json::from_str(&text).expect("the fixture's shape")
}

fn pid(key: &str) -> ProgramId {
    format!("{HKLM}{key}").parse().expect("a program id")
}

fn row(key: &str, name: &str) -> WireRow {
    wire(json!({
        "program_id": format!("{HKLM}{key}"),
        "name": name,
        "publisher": "Vendor",
        "version": "1.0",
        "scope": "Machine",
    }))
}

fn patch(v: Value) -> ProgramPatch {
    wire(v)
}

fn entry(key: &str, name: &str) -> ProgramEntry {
    ProgramEntry::from_row(&row(key, name))
}

fn with_parent(mut e: ProgramEntry, parent: &str) -> ProgramEntry {
    e.entry.flags.parent_key = Some(parent.to_owned());
    e
}

const TODAY: CivilDate = CivilDate::new(2026, 11, 21);

fn clock() -> Clock {
    Clock {
        today: TODAY,
        offset: LocalOffset::Fixed(0),
    }
}

fn class(e: &ProgramEntry) -> rules::ProgramClass {
    rules::classify(&e.entry, None, TODAY)
}

// ---- patches and details ----------------------------------------------------------------------------

#[test]
fn patches_fill_in_installer_msi_burn_appx_system_and_unnamed() {
    let rows = [
        row("Plain", "Plain App"),
        row("Msi", "Msi App"),
        row("Burn", "Burn Bundle"),
        row("Child", "Burn Child"),
        row("Store", "Store App"),
        row("Sys", "System Thing"),
        row("{AAAA}", "{AAAA}"),
    ];
    let bundle = format!("{HKLM}Burn");
    let patches = [
        patch(json!({ "program_id": format!("{HKLM}Plain"), "installer": "Inno" })),
        patch(
            json!({ "program_id": format!("{HKLM}Msi"), "installer": "Msi", "product_code": "{PC}" }),
        ),
        patch(json!({ "program_id": bundle, "installer": "Burn", "bundle": bundle })),
        patch(json!({
            "program_id": format!("{HKLM}Child"), "installer": "Burn", "bundle": bundle,
            "parent_key": "Burn",
        })),
        patch(json!({ "program_id": format!("{HKLM}Store"), "appx": true })),
        patch(json!({ "program_id": format!("{HKLM}Sys"), "system_component": true })),
        patch(json!({ "program_id": format!("{HKLM}{{AAAA}}"), "unnamed": true })),
        // A patch for an id the list did not send is dropped.
        patch(json!({ "program_id": format!("{HKLM}Other"), "unnamed": true })),
    ];
    let entries = ProgramEntry::from_list(&rows, &patches);
    assert_eq!(entries.len(), 7);
    let e = |key: &str| {
        entries
            .iter()
            .find(|x| *x.id() == pid(key))
            .expect("the entry")
    };

    assert_eq!(e("Plain").entry.installer_kind, InstallerKind::Inno);
    assert_eq!(e("Msi").entry.installer_kind, InstallerKind::Msi);
    assert_eq!(e("Msi").entry.product_code.as_deref(), Some("{PC}"));
    assert!(e("Msi").entry.flags.windows_installer);
    assert_eq!(e("Burn").entry.installer_kind, InstallerKind::Burn);
    assert!(e("Burn").entry.flags.parent_key.is_none());
    assert_eq!(e("Child").entry.flags.parent_key.as_deref(), Some("Burn"));
    assert!(e("Store").appx);
    assert!(!e("Plain").appx);
    assert!(e("Sys").entry.flags.system_component);
    assert!(!e("{AAAA}").entry.flags.has_display_name);

    // The tabs follow from the patched flags.
    assert!(class(e("Plain")).is_app);
    assert!(class(e("Store")).is_app);
    assert!(class(e("Burn")).is_app);
    let child = class(e("Child"));
    assert!(child.is_component && child.is_child && !child.is_app);
    assert!(class(e("Sys")).is_component);
    let unnamed = class(e("{AAAA}"));
    assert!(unnamed.is_unnamed && !unnamed.is_app && !unnamed.is_component);
}

#[test]
fn a_bundle_other_than_its_own_id_makes_the_entry_a_child_of_that_bundle() {
    let mut e = entry("Child", "Child");
    e.apply_patch(&patch(
        json!({ "program_id": format!("{HKLM}Child"), "bundle": format!("{HKLM}Bundle") }),
    ));
    assert_eq!(e.entry.flags.parent_key.as_deref(), Some("Bundle"));
}

#[test]
fn a_row_without_a_patch_reads_as_a_named_app() {
    let entries = ProgramEntry::from_list(&[row("Plain", "Plain App")], &[]);
    assert!(class(&entries[0]).is_app);
    assert_eq!(entries[0].entry.installer_kind, InstallerKind::Unknown);
}

#[test]
fn a_late_patch_applies_to_the_entry() {
    let mut e = entry("Sys", "System Thing");
    e.apply_patch(&patch(
        json!({ "program_id": format!("{HKLM}Sys"), "system_component": true }),
    ));
    assert!(e.entry.flags.system_component);
}

#[test]
fn the_list_fixtures_read_as_entries() {
    let batch: ProgramsBatch =
        fixture("crates/purge-rpc/fixtures/notification.programs.batch.json");
    let patches: ProgramsPatch =
        fixture("crates/purge-rpc/fixtures/notification.programs.patch.json");
    let entries = ProgramEntry::from_list(&batch.rows, &patches.patches);
    let git = &entries[0];
    assert_eq!(git.entry.display_name, "Git");
    assert_eq!(git.entry.installer_kind, InstallerKind::Inno);
    assert!(!git.appx);
    assert!(rules::install_date(&git.entry, &clock()).is_some());
}

#[test]
fn details_fill_in_the_uninstaller() {
    let details: ProgramDetails =
        fixture("crates/purge-rpc/fixtures/stdio.programs.get.result.json");
    let mut e = ProgramEntry::from_row(&wire(
        json!({ "program_id": "HKLM|64|Git_is1", "name": "Git", "scope": "Machine" }),
    ));
    e.apply_details(&details);
    assert_eq!(
        e.entry.install_location.as_deref(),
        Some(r"C:\Program Files\Git\")
    );
    assert_eq!(
        e.entry.uninstall_string.as_deref(),
        Some(r#""C:\Program Files\Git\unins000.exe""#)
    );
    assert_eq!(
        e.entry.quiet_uninstall_string.as_deref(),
        Some(r#""C:\Program Files\Git\unins000.exe" /SILENT"#)
    );
    assert_eq!(e.entry.installer_kind, InstallerKind::Inno);
    assert_eq!(e.entry.writable_by, WritableBy::Admin);
}

#[test]
fn icons_are_decoded_and_a_failed_or_malformed_one_has_no_pixels() {
    let batch: IconBatch = fixture("crates/purge-rpc/fixtures/notification.icon.batch.json");
    let icons: Vec<ProgramIcon> = batch.icons.iter().map(ProgramIcon::from_wire).collect();
    // 1 px = 4 bytes; "AAAA/w==" is 00 00 00 FF.
    assert_eq!(icons[0].bgra.as_deref(), Some(&[0u8, 0, 0, 255][..]));
    assert!(icons[1].bgra.is_none());
    let wrong: Icon =
        wire(json!({ "program_id": format!("{HKLM}C"), "px": 24, "bgra": "AAAA/w==" }));
    assert!(
        ProgramIcon::from_wire(&wrong).bgra.is_none(),
        "24 px asked for, 4 bytes given"
    );
    let bad: Icon = wire(json!({ "program_id": format!("{HKLM}C"), "px": 1, "bgra": "AA*A/w==" }));
    assert!(ProgramIcon::from_wire(&bad).bgra.is_none());
}

// ---- list rules -------------------------------------------------------------------------------------

#[test]
fn children_stay_under_their_parent_in_every_sort_and_an_orphan_sorts_alone() {
    let parent = entry("Zeta", "Zeta Suite");
    let child = with_parent(entry("Alpha-Update", "Alpha Update"), "Zeta");
    let other = entry("Beta", "Beta");
    let orphan = with_parent(entry("Orphan", "Aardvark"), "Missing");
    let all = [child.clone(), other.clone(), parent, orphan];
    let names = |v: Vec<ProgramEntry>| -> Vec<String> {
        v.into_iter().map(|e| e.entry.display_name).collect()
    };
    let by_name = |rows: &[ProgramEntry], descending| {
        rules::order(
            rows,
            |e| &e.entry,
            |a, b| rules::compare_text(&a.entry.display_name, &b.entry.display_name),
            descending,
        )
    };

    assert_eq!(
        names(by_name(&all, false)),
        ["Aardvark", "Beta", "Zeta Suite", "Alpha Update"]
    );
    assert_eq!(
        names(by_name(&all, true)),
        ["Zeta Suite", "Alpha Update", "Beta", "Aardvark"]
    );
    // A tab or search that hides the parent shows the child like any other row.
    assert_eq!(
        names(by_name(&[child, other], false)),
        ["Alpha Update", "Beta"]
    );
}

#[test]
fn search_reads_name_publisher_version_and_folder() {
    let mut e = entry("A", "Firefox");
    e.entry.install_location = Some(r"C:\Apps\Fox".into());
    for q in ["", "fire", "VENDOR", "1.0", r"apps\fox"] {
        assert!(rules::matches(&e.entry, q), "{q}");
    }
    assert!(!rules::matches(&e.entry, "chrome"));
}

#[test]
fn recent_is_an_app_installed_within_fourteen_days() {
    let app = entry("A", "A");
    let recent = |e: &ProgramEntry, d| rules::classify(&e.entry, d, TODAY).is_recent;
    assert!(recent(&app, Some(TODAY.add_days(-14))));
    assert!(!recent(&app, Some(TODAY.add_days(-15))));
    assert!(!recent(&app, None));
    let mut system = entry("S", "S");
    system.entry.flags.system_component = true;
    assert!(!recent(&system, Some(TODAY)));
}

#[test]
fn a_damaged_install_time_is_no_date() {
    let mut e = entry("A", "A");
    e.entry.install_time_evidence = vec![InstallTimeEvidence {
        source: InstallTimeSource::ArpInstallDate,
        time: FileTime(u64::MAX),
    }];
    assert!(rules::install_date(&e.entry, &clock()).is_none());
    e.entry.install_time_evidence = vec![InstallTimeEvidence {
        source: InstallTimeSource::KeyLastWrite,
        time: FileTime(134_076_753_020_000_000),
    }];
    assert!(rules::install_date(&e.entry, &clock()).is_some());
}

#[test]
fn sizes_read_in_the_unit_that_fits() {
    assert_eq!(rules::format_size(0), "0 B");
    assert!(rules::format_size(5 * 1024 * 1024).contains("MB"));
    assert!(rules::format_size(3 * 1024 * 1024 * 1024).contains("GB"));
    assert_eq!(rules::format_size(345_000_000), "329 MB");
    assert_eq!(rules::format_size(1536), "1.5 KB");
}

#[test]
fn narrow_lists_drop_installed_then_leftovers_then_size_and_keep_the_name() {
    let base = rules::LIST_CHROME + rules::MIN_NAME_WIDTH;
    for (width, size, leftovers, installed) in [
        (2000.0, true, true, true),
        (base + 342.0, true, true, true),
        (base + 341.0, true, true, false),
        (base + 249.0, true, false, false),
        (base + 99.0, false, false, false),
        (120.0, false, false, false),
    ] {
        assert_eq!(
            fit_columns(width),
            ListColumns {
                size,
                leftovers,
                installed
            },
            "{width}"
        );
    }
}

#[test]
fn the_page_layout_follows_the_width() {
    let narrow = PageLayout::fit(600.0);
    assert!(narrow.stack_tools && !narrow.details);
    assert_eq!(narrow.details_width, 0.0);
    let middle = PageLayout::fit(800.0);
    assert!(middle.stack_tools && middle.details);
    assert_eq!(middle.details_width, 280.0);
    let wide = PageLayout::fit(1200.0);
    assert!(!wide.stack_tools);
    assert_eq!(wide.details_width, 330.0);
    assert_eq!(wide.spacing, 16.0);
}

// ---- the page ---------------------------------------------------------------------------------------

const LIVE: EngineState = EngineState {
    live: true,
    can_change_pc: true,
};

fn entries() -> Vec<ProgramEntry> {
    let mut sys = entry("Sys", "System Thing");
    sys.entry.flags.system_component = true;
    let mut unnamed = entry("{AAAA}", "{AAAA}");
    unnamed.entry.flags.has_display_name = false;
    let mut firefox = entry("Firefox", "Mozilla Firefox");
    firefox.entry.publisher = Some("Mozilla".into());
    let mut service = entry("Maint", "Mozilla Maintenance Service");
    service.entry.publisher = Some("Mozilla".into());
    let mut user = entry("User", "User Tool");
    user.entry.scope = purge_model::InstallScope::User;
    vec![
        entry("Beta", "Beta"),
        firefox,
        entry("Alpha", "alpha"),
        sys,
        unnamed,
        service,
        user,
    ]
}

/// A live page with the list in and its first frame out; the requests of that start are returned too.
fn page() -> (ProgramsModel, Vec<ProgramsRequest>) {
    let mut m = ProgramsModel::new(clock(), LIVE, |_| true);
    let mut out = m.on_list(Ok(entries()));
    out.extend(m.on_first_frame());
    (m, out)
}

fn shown_names(m: &ProgramsModel) -> Vec<String> {
    m.view()
        .shown
        .iter()
        .map(|id| m.row(id).expect("a row").name().to_owned())
        .collect()
}

fn scan() -> purge_rpc::methods::ScanResult {
    fixture("crates/purge-rpc/fixtures/pipe.leftovers.scan.result.json")
}

#[test]
fn the_first_frame_starts_icons_sizes_and_forecasts_in_list_order() {
    let mut m = ProgramsModel::new(clock(), LIVE, |_| true);
    assert!(
        m.on_list(Ok(entries())).is_empty(),
        "nothing before the first frame"
    );
    let out = m.on_first_frame();
    let [
        ProgramsRequest::Icons {
            generation: 1,
            wanted,
        },
        ProgramsRequest::Sizes {
            generation: 1,
            program_ids,
        },
        ProgramsRequest::Forecasts {
            program_ids: forecast,
        },
    ] = out.as_slice()
    else {
        panic!("{out:?}");
    };
    // What the list shows first (Apps by name), then the rest in list order.
    let first: Vec<&ProgramId> = wanted.iter().map(|w: &IconWanted| &w.program_id).collect();
    assert_eq!(first[0], &pid("Alpha"));
    assert_eq!(wanted.len(), 7);
    assert_eq!(program_ids.len(), 7);
    assert_eq!(forecast.len(), 7);
    assert!(m.on_first_frame().is_empty(), "once");
    assert_eq!(
        m.view().status_right,
        "Engine connected · measuring sizes 0 of 7"
    );
}

#[test]
fn the_apps_tab_sorts_by_name_and_the_counts_follow_the_tabs() {
    let (m, _) = page();
    assert_eq!(
        shown_names(&m),
        [
            "alpha",
            "Beta",
            "Mozilla Firefox",
            "Mozilla Maintenance Service",
            "User Tool"
        ]
    );
    let v = m.view();
    let counts: Vec<(&str, usize)> = v.tabs.iter().map(|t| (t.label, t.count)).collect();
    assert_eq!(
        counts,
        [
            ("Apps", 5),
            ("Components", 1),
            ("Unnamed", 1),
            ("Recent", 0)
        ]
    );
    assert_eq!(v.all_label, "ALL APPS · 5");
    assert_eq!(v.summary, "7 entries · 0 B");
    assert_eq!(v.status_left, "5 apps · 0 B");
    assert_eq!(v.sort.name, "Name ↑");
    assert_eq!(v.sort.button, "Sort: Name");
    assert_eq!(v.filter_text, "Filter");
    assert!(v.no_match.is_none());
    assert!(v.details.is_none(), "nothing is picked for the user");
}

#[test]
fn search_and_filters_say_why_nothing_matches() {
    let (mut m, _) = page();
    m.set_search("  zzz ");
    let v = m.view();
    assert_eq!(v.query, "zzz");
    assert_eq!(
        v.no_match,
        Some((
            "No programs match \u{201C}zzz\u{201D} in Apps.".to_owned(),
            "Try fewer letters, another tab, or press Esc to clear the search."
        ))
    );
    assert!(v.tabs.iter().all(|t| t.count == 0));

    m.set_search("");
    m.set_filter(Filter::Bits32, true);
    let v = m.view();
    assert_eq!(v.filter_text, "Filter · 1");
    assert_eq!(
        v.no_match,
        Some((
            "No programs in Apps match the filters.".to_owned(),
            "Turn a filter off, or try another tab."
        ))
    );
    m.set_search("beta");
    assert_eq!(
        m.view().no_match.map(|n| n.0),
        Some("No programs match \u{201C}beta\u{201D} and the filters in Apps.".to_owned())
    );

    m.set_search("");
    m.set_filter(Filter::Bits32, false);
    m.set_filter(Filter::PerUser, true);
    assert_eq!(shown_names(&m), ["User Tool"]);
}

#[test]
fn the_headers_turn_the_order_around_and_a_new_key_starts_descending_for_size() {
    let (mut m, _) = page();
    m.sort_by_header(SortKey::Name);
    assert_eq!(m.view().sort.name, "Name ↓");
    assert_eq!(shown_names(&m)[0], "User Tool");

    m.sort_by_header(SortKey::Size);
    let v = m.view();
    assert!(v.sort.descending);
    assert_eq!(v.sort.size, "Size ↓");
    assert_eq!(v.sort.name, "Name");
    assert_eq!(v.sort.button, "Sort: Size");

    m.sort_by_menu(SortKey::Publisher);
    assert!(!m.view().sort.descending);
    assert_eq!(m.view().sort.button, "Sort: Publisher");
}

#[test]
fn sizes_fill_the_rows_and_the_footer_and_the_last_chunk_ends_the_measuring() {
    let (mut m, out) = page();
    let Some(ProgramsRequest::Sizes { generation, .. }) = out
        .iter()
        .find(|r| matches!(r, ProgramsRequest::Sizes { .. }))
    else {
        panic!("{out:?}");
    };
    let generation = *generation;
    let ready: SizeReady = wire(json!({
        "request": 4,
        "sizes": [
            { "program_id": format!("{HKLM}Beta"), "bytes": 345000000u64 },
            { "program_id": format!("{HKLM}Alpha"), "bytes": null },
        ],
    }));
    assert!(
        m.on_sizes(generation + 1, &ready.sizes).is_empty(),
        "another load's"
    );
    m.on_sizes(generation, &ready.sizes);
    let beta = m.row(&pid("Beta")).expect("a row");
    assert_eq!(beta.size_text(), "329 MB");
    assert_eq!(beta.bar_width, row::BAR_MAX);
    assert_eq!(m.view().summary, "7 entries · 329 MB");
    assert!(m.view().status_right.ends_with("measuring sizes 2 of 7"));

    // One chunk of 7 (fewer than 16): its reply ends the measuring.
    assert!(m.on_sizes_done(generation, Ok(())).is_empty());
    assert_eq!(m.view().status_right, "Engine connected");
}

#[test]
fn a_selection_asks_for_the_details_once_and_the_pane_reads_them() {
    let (mut m, _) = page();
    let fox = pid("Firefox");
    let out = m.on_selection_changed(std::slice::from_ref(&fox), &[]);
    assert_eq!(
        out,
        vec![ProgramsRequest::Details {
            program_id: fox.clone()
        }]
    );
    let d = m.view().details.expect("the pane");
    assert_eq!(d.uninstaller, "Reading…");
    assert_eq!(d.location, "Reading…");
    assert_eq!(d.uninstall_command, "…");
    assert_eq!(d.size, "Measuring…");
    assert_eq!(d.owns, "Mozilla Maintenance Service");
    assert_eq!(d.sub, "Mozilla · 1.0 · Other");
    assert_eq!(d.installed, "all users");
    assert_eq!(d.platform, "64-bit");
    assert_eq!(
        d.expects[0].text,
        "Checking what this program is expected to leave…"
    );

    let details: ProgramDetails =
        fixture("crates/purge-rpc/fixtures/stdio.programs.get.result.json");
    m.on_details(&fox, Ok(Some(details)));
    let d = m.view().details.expect("the pane");
    assert_eq!(d.uninstaller, "Inno Setup · quiet mode available");
    assert_eq!(d.location, r"C:\Program Files\Git\");
    assert_eq!(
        d.quiet_command,
        r#""C:\Program Files\Git\unins000.exe" /SILENT"#
    );
    assert_eq!(d.product_code, None);

    // Unticked, the pane closes; ticked again, no second request.
    m.on_selection_changed(&[], std::slice::from_ref(&fox));
    assert!(m.view().details.is_none());
    assert!(
        m.on_selection_changed(std::slice::from_ref(&fox), &[])
            .is_empty()
    );

    // The forecast answered nothing for it: "not known yet".
    m.on_forecasts(Ok(vec![]));
    assert!(
        m.view().details.expect("the pane").expects[0]
            .text
            .starts_with("No record yet.")
    );
}

#[test]
fn a_gone_program_keeps_what_the_list_knew() {
    let (mut m, _) = page();
    let beta = pid("Beta");
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    m.on_details(&beta, Ok(None));
    let d = m.view().details.expect("the pane");
    assert_eq!(d.uninstaller, "None registered");
    assert_eq!(d.location, "Not recorded");
    assert_eq!(d.uninstall_command, "None");
}

#[test]
fn ticking_several_shows_the_count_and_uninstalls_them_in_list_order() {
    let (mut m, _) = page();
    m.on_selection_changed(&[pid("User"), pid("Beta")], &[]);
    let v = m.view();
    assert_eq!(v.selected_count, "2 selected");
    assert_eq!(v.commands.uninstall_label, "Uninstall 2");
    assert_eq!(v.commands.uninstall_name, "Uninstall 2 programs");
    assert!(v.commands.uninstall_enabled);
    assert_eq!(v.details.map(|d| d.name), Some("Beta".to_owned()));

    // One leaves the list: it stays ticked, and the count says so.
    m.set_search("user");
    assert_eq!(m.view().selected_count, "2 selected · 1 hidden by filter");
    assert_eq!(m.hidden_count(), 1);
    let targets = m.targets();
    let named: Vec<(&str, bool)> = targets
        .iter()
        .map(|t| (t.name.as_str(), t.hidden))
        .collect();
    assert_eq!(
        named,
        [("User Tool", false), ("Beta", true)],
        "shown first, then hidden"
    );
    let out = m.run_command(ProgramCommand::Uninstall);
    assert_eq!(
        out,
        vec![ProgramsRequest::Uninstall {
            targets: vec![
                UninstallTarget::new(pid("User"), "User Tool"),
                UninstallTarget::new(pid("Beta"), "Beta"),
            ]
        }]
    );
}

#[test]
fn the_panes_uninstall_acts_on_the_program_it_shows_not_the_ticked_one() {
    let (mut m, _) = page();
    m.on_selection_changed(&[pid("Beta")], &[]);
    // The arrows inspect another program without ticking it.
    m.inspect(&pid("User"));
    assert_eq!(
        m.view().details.map(|d| d.name),
        Some("User Tool".to_owned())
    );
    assert_eq!(
        m.run_command(ProgramCommand::UninstallShown),
        vec![ProgramsRequest::Uninstall {
            targets: vec![UninstallTarget::new(pid("User"), "User Tool")]
        }]
    );
    // The header's Uninstall N is still the ticked set's.
    assert_eq!(
        m.run_command(ProgramCommand::Uninstall),
        vec![ProgramsRequest::Uninstall {
            targets: vec![UninstallTarget::new(pid("Beta"), "Beta")]
        }]
    );
}

#[test]
fn commands_without_a_program_or_a_folder_say_so() {
    let (mut m, _) = page();
    assert!(m.run_command(ProgramCommand::OpenFolder).is_empty());
    assert_eq!(
        m.view().notice,
        Some(ProgramsNotice {
            kind: NoticeKind::Info,
            message: "Select a program first.".into()
        })
    );
    assert!(m.run_command(ProgramCommand::Uninstall).is_empty());
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Select a program to uninstall first.".into())
    );
    assert!(m.run_command(ProgramCommand::UninstallShown).is_empty());
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Select a program to uninstall first.".into())
    );
    let v = m.view();
    assert!(!v.commands.uninstall_enabled);
    assert_eq!(
        v.commands.uninstall_tooltip,
        Some("Select a program to uninstall.")
    );

    m.on_selection_changed(&[pid("Firefox")], &[]);
    assert!(m.run_command(ProgramCommand::OpenFolder).is_empty());
    assert_eq!(
        m.view().notice.map(|n| (n.kind, n.message)),
        Some((
            NoticeKind::Warning,
            "The install folder is not recorded for this program, or is not on this PC any more."
                .into()
        ))
    );
    assert_eq!(
        m.run_command(ProgramCommand::Web),
        vec![ProgramsRequest::OpenWeb {
            url: "https://www.bing.com/search?q=Mozilla%20Firefox%20Mozilla".into()
        }]
    );
    assert_eq!(
        m.run_command(ProgramCommand::Refresh),
        vec![ProgramsRequest::List]
    );
    m.dismiss_notice();
    assert!(m.view().notice.is_none());
}

#[test]
fn sample_data_cannot_refresh_or_uninstall() {
    let mut m = ProgramsModel::new(clock(), EngineState::default(), |_| true);
    m.on_list(Ok(entries()));
    m.on_first_frame();
    assert_eq!(m.view().status_right, "Sample data · engine not connected");
    assert!(m.run_command(ProgramCommand::Refresh).is_empty());
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Sample data: there is no engine to read the list from.".into())
    );
    // Sample rows need no programs.get.
    assert!(m.on_selection_changed(&[pid("Beta")], &[]).is_empty());
    assert_eq!(
        m.view().details.map(|d| d.uninstaller),
        Some("None registered".into())
    );
    let v = m.view();
    assert!(!v.commands.uninstall_enabled);
    assert_eq!(
        v.commands.uninstall_tooltip,
        Some("Sample data: no engine is connected.")
    );
    m.run_command(ProgramCommand::Uninstall);
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Sample data: no engine is connected.".into())
    );
}

#[test]
fn reveal_switches_to_the_programs_tab_and_clears_the_search() {
    let (mut m, _) = page();
    m.set_search("beta");
    let out = m.reveal(&pid("Sys"));
    assert!(out.contains(&ProgramsRequest::ScrollIntoView(pid("Sys"))));
    assert_eq!(m.tab(), ProgramTab::Components);
    assert_eq!(m.query(), "");
    assert_eq!(m.view().selected, vec![pid("Sys")]);
}

#[test]
fn the_first_rows_shown_are_the_apps_tab_once_the_patches_after_the_reply_are_in() {
    // The engine's reply carries raw rows only; the patches that say which rows are system
    // components, children or unnamed follow it. The start hands the list over with them
    // (purge_client::startup::PATCH_WAIT), so the first view is the sorted Apps tab.
    let rows = [
        row("AddressBook", "AddressBook"),
        row("Zeta", "Zeta"),
        row("KB1", "Update for Zeta"),
        row("Sys", "System Thing"),
        row("Beta", "Beta"),
    ];
    let late = [
        patch(json!({ "program_id": format!("{HKLM}AddressBook"), "unnamed": true })),
        patch(json!({ "program_id": format!("{HKLM}KB1"), "parent_key": "Zeta" })),
        patch(json!({ "program_id": format!("{HKLM}Sys"), "system_component": true })),
        patch(json!({ "program_id": format!("{HKLM}Beta"), "installer": "Msi" })),
        patch(json!({ "program_id": format!("{HKLM}Zeta") })),
    ];
    let first = |patches: &[ProgramPatch]| {
        let mut m = ProgramsModel::new(clock(), LIVE, |_| true);
        m.on_list(Ok(ProgramEntry::from_list(&rows, patches)));
        m
    };
    let m = first(&late);
    assert_eq!(shown_names(&m), ["Beta", "Zeta"]);
    let tabs = m.view().tabs;
    assert!(tabs[0].selected && tabs[0].tab == ProgramTab::Apps);
    assert_eq!(
        tabs.iter().map(|t| t.count).collect::<Vec<_>>(),
        [2, 2, 1, 0]
    );
    // Without them every raw row reads as a named app: the list the window must not show.
    assert_eq!(shown_names(&first(&[])).len(), rows.len());
}

#[test]
fn a_late_patch_moves_a_row_to_its_tab() {
    let (mut m, _) = page();
    m.on_late_patches(&[patch(
        json!({ "program_id": format!("{HKLM}Beta"), "system_component": true }),
    )]);
    assert!(!shown_names(&m).contains(&"Beta".to_owned()));
    assert_eq!(m.view().tabs[1].count, 2);
}

#[test]
fn a_failed_reload_keeps_the_list_and_says_why() {
    let (mut m, _) = page();
    m.on_list(Err(CallError::link("The engine ended.", false)));
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Couldn't read the program list: The engine ended.".into())
    );
    assert_eq!(m.rows().len(), 7);
}

#[test]
fn a_reload_measures_again_with_a_new_generation_and_keeps_the_ticked_rows() {
    let (mut m, _) = page();
    m.on_selection_changed(&[pid("Beta")], &[]);
    let out = m.on_list(Ok(entries()));
    // The new rows ask for the pane's details again, then the enrichment starts over.
    assert!(matches!(out[0], ProgramsRequest::Details { .. }));
    assert!(matches!(
        out[1],
        ProgramsRequest::Icons { generation: 2, .. }
    ));
    assert!(matches!(
        out[2],
        ProgramsRequest::Sizes { generation: 2, .. }
    ));
    assert_eq!(m.view().selected, vec![pid("Beta")]);
}

#[test]
fn the_web_search_escapes_like_escape_data_string() {
    assert_eq!(page::escape_data("A&B C/ü~"), "A%26B%20C%2F%C3%BC~");
}

// ---- the "removed outside Purge" group --------------------------------------------------------------

fn changes() -> InventoryChanges {
    fixture("crates/purge-rpc/fixtures/stdio.inventory.changes.result.json")
}

fn git() -> ProgramId {
    pid("Git_is1")
}

#[test]
fn the_removed_group_shows_once_with_its_rows() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    let group = m.view().removed.expect("the group");
    assert_eq!(group.header, "REMOVED OUTSIDE PURGE · 1");
    let r = &group.rows[0];
    assert_eq!(r.name, "Git");
    assert_eq!(r.initial, "G");
    assert_eq!(
        r.detail,
        "Removed outside Purge · Purge recorded it, so it can look for what it left"
    );
    assert_eq!(r.button_text, "Review leftovers");
    assert!(r.can_check);
    assert_eq!(
        r.check_hint,
        Some("Asks for administrator permission, then looks for what it left on the PC")
    );

    // No record: no button.
    let mut none = ProgramsModel::new(clock(), LIVE, |_| false);
    none.on_list(Ok(entries()));
    none.on_changes(Some(changes()));
    assert!(none.view().removed.is_none(), "not before the first frame");
    none.on_first_frame();
    let r = &none.view().removed.expect("the group").rows[0];
    assert!(!r.button_visible);
    assert!(
        r.detail
            .ends_with("no record, so leftovers cannot be attributed")
    );
}

#[test]
fn a_finished_check_opens_the_leftovers_and_the_row_leaves_the_group() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    let out = m.check_removed(&git());
    assert_eq!(
        out,
        vec![
            ProgramsRequest::Check(RemovedRequest::Launch),
            ProgramsRequest::CheckRunningChanged
        ]
    );
    assert!(m.check_running());
    let v = m.view();
    assert_eq!(
        v.removed.expect("the group").rows[0].detail,
        "Removed outside Purge · Purge is asking for administrator permission…"
    );
    assert_eq!(
        v.commands.details_uninstall_tooltip,
        Some("A leftovers check is running. Uninstall when it has finished.")
    );

    let out = m.on_check_launch(Ok(crate::pipeline::LaunchResult::started()));
    assert_eq!(
        out,
        vec![ProgramsRequest::Check(RemovedRequest::Stored {
            program_ids: vec![git()]
        })]
    );
    m.on_check_stored(Ok(vec![git()]));
    m.on_check_progress("reading roots");
    let r = &m.view().removed.expect("the group").rows[0];
    assert_eq!(r.detail, "Looking for what it left · reading roots");
    assert_eq!(r.button_text, "Stop");
    assert_eq!(r.check_hint, Some("Stops the check; nothing is changed"));
    assert!(!r.can_dismiss);

    let out = m.on_check_scan(Ok(scan()));
    assert!(matches!(out[0], ProgramsRequest::OpenLeftovers(ref o) if o.program_id == git()));
    assert!(out.contains(&ProgramsRequest::Forget {
        program_ids: vec![git()]
    }));
    assert!(out.contains(&ProgramsRequest::CheckRunningChanged));
    assert!(m.view().removed.is_none(), "the group is empty");
}

#[test]
fn a_check_waits_for_an_uninstall_or_a_leftovers_change() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    m.set_broker_users(BrokerUsers {
        uninstall_busy: true,
        leftovers_changing: false,
    });
    let r = &m.view().removed.expect("the group").rows[0];
    assert!(!r.can_check);
    assert_eq!(
        r.check_hint,
        Some("Waits until the running uninstall has finished")
    );
    assert!(m.check_removed(&git()).is_empty());
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("An uninstall is running. Check for leftovers when it has finished.".into())
    );

    m.set_broker_users(BrokerUsers {
        uninstall_busy: false,
        leftovers_changing: true,
    });
    assert!(m.check_removed(&git()).is_empty());
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some(
            "The Leftovers page is applying a change. Check for leftovers when it has finished."
                .into()
        )
    );
}

#[test]
fn a_scan_that_cannot_go_to_the_leftovers_page_ends_its_session_and_keeps_the_row() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    m.check_removed(&git());
    m.on_check_launch(Ok(crate::pipeline::LaunchResult::started()));
    m.on_check_stored(Ok(vec![git()]));
    m.set_broker_users(BrokerUsers {
        uninstall_busy: false,
        leftovers_changing: true,
    });
    let out = m.on_check_scan(Ok(scan()));
    assert!(out.contains(&ProgramsRequest::CloseCheckSession));
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("The Leftovers page is still applying another change, so the leftovers of Git were not opened. Nothing was changed; check again when it has finished.".into())
    );
    assert!(m.view().removed.is_some());
}

#[test]
fn a_cancelled_prompt_shows_the_checks_bar_on_the_page() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    m.check_removed(&git());
    m.on_check_launch(Ok(crate::pipeline::LaunchResult::of(
        crate::pipeline::LaunchState::Cancelled,
        "",
    )));
    assert_eq!(
        m.view().notice.map(|n| n.message),
        Some("Not checked: administrator permission was not given. The Windows prompt was cancelled. Nothing was changed.".into())
    );
    assert!(!m.check_running());
}

#[test]
fn stop_on_the_running_row_cancels_the_check() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    m.check_removed(&git());
    assert_eq!(
        m.check_removed(&git()),
        vec![ProgramsRequest::Check(RemovedRequest::Cancel)]
    );
}

#[test]
fn dismiss_takes_a_row_out_and_the_engine_forgets_it() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    assert_eq!(
        m.dismiss_removed(&git()),
        vec![ProgramsRequest::Forget {
            program_ids: vec![git()]
        }]
    );
    assert!(m.view().removed.is_none());
}

fn not_saved(m: &ProgramsModel) -> Option<String> {
    m.view().list_not_saved.map(|n| n.message)
}

#[test]
fn a_list_that_was_not_saved_shows_one_bar_until_a_list_is_saved() {
    let (mut m, _) = page();
    assert_eq!(not_saved(&m), None);
    m.on_list_saved(false);
    assert_eq!(
        not_saved(&m).as_deref(),
        Some(
            "Purge couldn't save its list of programs. It may miss programs removed outside Purge, and ones you dismissed may come back."
        )
    );
    // It leaves the page's other bar alone, and that one leaves it.
    m.show_engine_notice("Purge's engine stopped.");
    m.dismiss_notice();
    assert!(not_saved(&m).is_some());

    // Closed, it does not come back with every refresh.
    m.dismiss_list_not_saved();
    m.on_list(Ok(entries()));
    m.on_list_saved(false);
    assert_eq!(not_saved(&m), None);

    // A failure after a save is a new one.
    m.on_list_saved(true);
    assert_eq!(not_saved(&m), None);
    m.on_list_saved(false);
    assert!(not_saved(&m).is_some());
    m.on_list_saved(true);
    assert_eq!(not_saved(&m), None);
}

#[test]
fn a_dismissal_that_was_not_saved_shows_the_same_bar() {
    let (mut m, _) = page();
    m.on_changes(Some(changes()));
    m.dismiss_removed(&git());
    m.on_forget(false);
    assert!(not_saved(&m).is_some());
    m.on_forget(true);
    assert_eq!(not_saved(&m), None);

    // A saved dismissal does not save the list; a saved list settles both.
    m.on_list_saved(false);
    m.on_forget(false);
    m.on_forget(true);
    assert!(not_saved(&m).is_some());
    m.on_forget(false);
    m.on_list_saved(true);
    assert_eq!(not_saved(&m), None);

    // The user's own action failing opens a closed bar once, not each time.
    m.on_list_saved(false);
    m.dismiss_list_not_saved();
    m.on_forget(false);
    assert!(not_saved(&m).is_some());
    m.dismiss_list_not_saved();
    m.on_forget(false);
    assert_eq!(not_saved(&m), None);
}

#[test]
fn an_uninstall_by_purge_forgets_the_program_and_reads_the_list_again() {
    let (mut m, _) = page();
    assert_eq!(
        m.on_uninstall_run_ended(&pid("Beta"), true),
        vec![
            ProgramsRequest::Forget {
                program_ids: vec![pid("Beta")]
            },
            ProgramsRequest::List
        ]
    );
    assert_eq!(
        m.on_uninstall_run_ended(&pid("Beta"), false),
        vec![ProgramsRequest::List]
    );

    // The changes answer arrives after Purge uninstalled one of them: it is not shown as removed outside.
    let mut late = ProgramsModel::new(clock(), LIVE, |_| true);
    late.on_list(Ok(entries()));
    late.on_uninstall_run_ended(&git(), true);
    late.on_first_frame();
    let out = late.on_changes(Some(changes()));
    assert!(out.contains(&ProgramsRequest::Forget {
        program_ids: vec![git()]
    }));
    assert!(late.view().removed.is_none());
}

// ---- forced removal (M4-FORCE-UI) ---------------------------------------------------------------

/// The details of `key`, from the `programs.get` fixture, with `command` as its uninstall command.
fn details_with(key: &str, command: Option<&str>) -> ProgramDetails {
    let mut v: Value = fixture("crates/purge-rpc/fixtures/stdio.programs.get.result.json");
    v["program_id"] = json!(format!("{HKLM}{key}"));
    v["uninstall_command"] = json!(command);
    v["quiet_uninstall_command"] = Value::Null;
    wire(v)
}

#[test]
fn a_program_with_no_uninstall_command_cannot_be_uninstalled_and_says_why() {
    let (mut m, _) = page();
    let beta = pid("Beta");
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    assert_eq!(
        m.view().commands.details_no_uninstaller,
        None,
        "not before the details are read"
    );
    m.on_details(&beta, Ok(Some(details_with("Beta", None))));
    let c = m.view().commands;
    assert_eq!(
        c.details_no_uninstaller,
        Some("No uninstaller is registered.")
    );
    assert!(!c.details_uninstall_enabled);
    assert_eq!(
        c.details_uninstall_tooltip,
        Some("No uninstaller is registered.")
    );
    assert!(c.force_enabled, "Force remove stays");
}

#[test]
fn a_missing_uninstaller_the_broker_found_disables_uninstall_too() {
    let (mut m, _) = page();
    let fox = pid("Firefox");
    m.on_selection_changed(std::slice::from_ref(&fox), &[]);
    m.on_details(&fox, Ok(Some(details_with("Firefox", Some("x.exe")))));
    assert!(m.view().commands.details_uninstall_enabled);
    m.on_uninstaller_state(&fox, purge_rpc::methods::UninstallerState::FileMissing);
    let c = m.view().commands;
    assert_eq!(
        c.details_no_uninstaller,
        Some("Its uninstaller is missing.")
    );
    assert!(!c.details_uninstall_enabled);
    m.on_uninstaller_state(&fox, purge_rpc::methods::UninstallerState::Present);
    assert!(m.view().commands.details_uninstall_enabled);
}

#[test]
fn force_remove_asks_for_its_dialog_for_the_details_program_only() {
    use crate::pipeline::force::ForceProgramIntent;
    let (mut m, _) = page();
    m.on_selection_changed(&[pid("User"), pid("Beta")], &[]);
    let out = m.run_command(ProgramCommand::ForceRemove(ForceProgramIntent::Remove));
    assert_eq!(
        out,
        vec![ProgramsRequest::ForceRemove {
            target: UninstallTarget::new(pid("Beta"), "Beta"),
            msi: false,
            intent: ForceProgramIntent::Remove,
        }],
        "one program, never the ticked ones, and no Uninstall"
    );
    assert_eq!(
        m.run_command(ProgramCommand::ForceFolder),
        vec![ProgramsRequest::ForceFolder]
    );
}

#[test]
fn force_remove_needs_an_engine_that_can_change_the_pc() {
    use crate::pipeline::force::ForceProgramIntent;
    let mut m = ProgramsModel::new(clock(), EngineState::default(), |_| true);
    let _ = m.on_list(Ok(entries()));
    let _ = m.on_first_frame();
    m.on_selection_changed(&[pid("Beta")], &[]);
    for c in [
        ProgramCommand::ForceRemove(ForceProgramIntent::Remove),
        ProgramCommand::ForceRemove(ForceProgramIntent::ScanForLeftovers),
        ProgramCommand::ForceFolder,
    ] {
        let out = m.run_command(c);
        assert!(
            out.iter().all(|r| !matches!(
                r,
                ProgramsRequest::ForceRemove { .. } | ProgramsRequest::ForceFolder
            )),
            "{out:?}"
        );
        assert!(m.view().notice.is_some());
    }
}

// ---- Programs step 3 (docs/DESIGN_1_0.md, "Programs and scan intake") -------------------------------

/// The page with sizes measured: Beta 300 MB, Mozilla Firefox 100 MB, alpha 1 KB, User Tool unknown.
fn sized() -> (ProgramsModel, u64) {
    let (mut m, out) = page();
    let generation = out
        .iter()
        .find_map(|r| match r {
            ProgramsRequest::Sizes { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("a size load");
    let ready: SizeReady = wire(json!({
        "request": 4,
        "sizes": [
            { "program_id": format!("{HKLM}Beta"), "bytes": 314_572_800u64 },
            { "program_id": format!("{HKLM}Firefox"), "bytes": 104_857_600u64 },
            { "program_id": format!("{HKLM}Alpha"), "bytes": 1024u64 },
            { "program_id": format!("{HKLM}Maint"), "bytes": 2_097_152u64 },
            { "program_id": format!("{HKLM}User"), "bytes": null },
        ],
    }));
    m.on_sizes(generation, &ready.sizes);
    (m, generation)
}

fn forecast(
    key: &str,
    verdict: ForecastVerdict,
    bytes: Option<i64>,
    what: &str,
) -> LeftoverForecast {
    LeftoverForecast {
        program_id: pid(key),
        verdict,
        estimate_bytes: bytes,
        what: (!what.is_empty()).then(|| what.to_owned()),
        holds_user_data: false,
        lines: vec![
            ForecastLine {
                kind: ForecastLineKind::Removed,
                text: "Uninstaller removes program files".into(),
                detail: None,
            },
            ForecastLine {
                kind: ForecastLineKind::UserData,
                text: "Profile folder stays in AppData".into(),
                detail: Some("2.1 GB".into()),
            },
        ],
        locations: vec![ForecastLocation {
            kind: LocationKind::Folder,
            path: r"AppData\Roaming\Mozilla\Firefox".into(),
            detail: Some("2.1 GB".into()),
        }],
    }
}

#[test]
fn the_size_bar_is_a_share_of_the_largest_program_the_list_shows() {
    let (mut m, _) = sized();
    let bar = |m: &ProgramsModel, key: &str| m.row(&pid(key)).expect("a row").bar_width;
    assert_eq!(bar(&m, "Beta"), row::BAR_MAX);
    assert!((bar(&m, "Firefox") - row::BAR_MAX / 3.0).abs() < 0.01);
    // Beta filtered out: Firefox is the largest visible one now.
    m.set_search("mozilla");
    assert_eq!(bar(&m, "Firefox"), row::BAR_MAX);
    assert!(bar(&m, "Maint") < row::BAR_MAX / 10.0 && bar(&m, "Maint") >= 2.0);
}

#[test]
fn inspecting_shows_the_pane_and_changes_no_tick() {
    let (mut m, _) = page();
    m.on_selection_changed(&[pid("Beta")], &[]);
    m.inspect(&pid("Alpha"));
    let v = m.view();
    assert_eq!(v.details.map(|d| d.name), Some("alpha".to_owned()));
    assert_eq!(m.ticked().len(), 1);
    assert!(m.ticked().contains(&pid("Beta")));
    assert_eq!(v.commands.uninstall_label, "Uninstall");
    assert_eq!(m.hidden_count(), 0, "an inspected row is not a hidden tick");
    assert!(m.inspect(&pid("Nope")).is_empty());
}

#[test]
fn uninstall_waits_for_a_tick_and_unticking_a_hidden_target_recounts() {
    let (mut m, _) = page();
    m.inspect(&pid("Beta"));
    let v = m.view();
    assert!(
        !v.commands.uninstall_enabled,
        "nothing ticked: Uninstall is off"
    );
    assert_eq!(v.selected_count, "");
    m.on_selection_changed(&[pid("Beta"), pid("User")], &[]);
    m.set_search("user");
    assert_eq!(m.view().commands.uninstall_label, "Uninstall 2");
    assert_eq!(m.view().selected_count, "2 selected · 1 hidden by filter");
    m.untick(&pid("Beta"));
    let v = m.view();
    assert_eq!(v.selected_count, "1 selected");
    assert_eq!(v.commands.uninstall_label, "Uninstall");
    assert_eq!(m.hidden_count(), 0);
    assert_eq!(m.targets().len(), 1);
    assert!(m.untick(&pid("Beta")).is_empty(), "not ticked any more");
}

#[test]
fn one_program_is_one_app() {
    assert_eq!(
        strings::status_left(1, ProgramTab::Apps, "3.4 GB"),
        "1 app · 3.4 GB"
    );
    assert_eq!(
        strings::status_left(2, ProgramTab::Apps, "3.4 GB"),
        "2 apps · 3.4 GB"
    );
    assert_eq!(
        strings::status_left(1, ProgramTab::Components, "1 MB"),
        "1 component · 1 MB"
    );
}

#[test]
fn clear_filters_returns_to_the_plain_apps_list() {
    let (mut m, _) = page();
    assert!(m.plain_list());
    m.select_tab(ProgramTab::Components);
    assert!(!m.plain_list());
    m.set_search("zzz");
    m.set_filter(Filter::PerUser, true);
    m.clear_filters();
    assert!(m.plain_list());
    assert_eq!(m.view().shown.len(), 5);
    assert_eq!(m.view().filters.count(), 0);
}

#[test]
fn the_chip_says_the_forecast_or_why_there_is_none() {
    let (mut m, _) = sized();
    m.on_forecasts(Ok(vec![
        forecast(
            "Firefox",
            ForecastVerdict::Some,
            Some(2_254_857_830),
            "profile",
        ),
        forecast(
            "Beta",
            ForecastVerdict::Large,
            Some(6_442_450_944),
            "WSL data",
        ),
        forecast("Alpha", ForecastVerdict::Clean, None, ""),
    ]));
    let chip = |key: &str| m.row(&pid(key)).expect("a row").leftover_chip();
    assert_eq!(
        chip("Firefox"),
        LeftoverChip {
            text: "~2.1 GB profile".into(),
            tone: ChipTone::Warn
        }
    );
    assert_eq!(chip("Beta").tone, ChipTone::Bad);
    assert_eq!(chip("Beta").text, "~6.0 GB WSL data");
    assert_eq!(chip("Alpha").text, "Clean");
    assert_eq!(chip("Alpha").tone, ChipTone::Ok);
    assert_eq!(chip("User").text, "Not known yet");
    assert_eq!(chip("User").tone, ChipTone::Neutral);
    assert_eq!(chip("Sys").text, "Protected");
    assert_eq!(chip("Sys").tone, ChipTone::Outline);
}

#[test]
fn the_checklist_has_state_words_short_figures_and_a_basis() {
    let (mut m, _) = sized();
    m.on_forecasts(Ok(vec![forecast(
        "Firefox",
        ForecastVerdict::Some,
        Some(2_254_857_830),
        "profile",
    )]));
    m.inspect(&pid("Firefox"));
    let d = m.view().details.expect("the pane");
    assert_eq!(d.basis, "from its record · estimate");
    let lines: Vec<(&str, &str, &str)> = d
        .expects
        .iter()
        .map(|l| (l.state.word(), l.detail.as_str(), l.accessible.as_str()))
        .collect();
    assert_eq!(
        lines,
        [
            (
                "Expected",
                "100 MB",
                "Expected: Uninstaller removes program files, 100 MB"
            ),
            (
                "May stay",
                "2.1 GB",
                "May stay: Profile folder stays in AppData, 2.1 GB"
            ),
        ]
    );
    assert_eq!(d.locations.len(), 1);
    assert!(!d.locations[0].key);
    assert_eq!(d.size_fact, "100 MB · 64-bit");
    assert_eq!(d.installed, "all users");
    // No forecast: one note, "no record".
    m.inspect(&pid("User"));
    let d = m.view().details.expect("the pane");
    assert_eq!(d.basis, "no record");
    assert_eq!(d.expects.len(), 1);
    assert_eq!(d.expects[0].state, page::ExpectState::Note);
    assert_eq!(
        d.expects[0].accessible,
        format!("Note: {}", d.expects[0].text)
    );
    assert_eq!(d.size_fact, "Not measured · 64-bit");
    assert!(d.locations.is_empty());
}

#[test]
fn the_footprint_tiles_measured_programs_largest_first_and_lists_unknown_sizes_apart() {
    let (mut m, _) = sized();
    m.on_forecasts(Ok(vec![forecast(
        "Firefox",
        ForecastVerdict::Some,
        Some(209_715_200),
        "profile",
    )]));
    let f = m.footprint();
    let names: Vec<&str> = f.tiles.iter().map(|t| t.name.as_str()).collect();
    // alpha's 1 KB is under the share for a tile of its own, but alone it keeps one.
    assert_eq!(
        names,
        [
            "Beta",
            "Mozilla Firefox",
            "Mozilla Maintenance Service",
            "alpha"
        ]
    );
    assert_eq!(f.rest, None);
    assert_eq!(f.unknown.len(), 1);
    assert_eq!(f.unknown[0].1, "User Tool");
    assert_eq!(
        f.unknown_text().as_deref(),
        Some("1 program's size is not measured yet")
    );
    let fox = &f.tiles[1];
    assert_eq!(fox.hatch, 1.0, "clamped to the tile");
    assert_eq!(
        fox.accessible,
        "Mozilla Firefox, 100 MB, expected leftovers ~200 MB profile"
    );
    assert_eq!(fox.tooltip, "Mozilla Firefox · 100 MB");
    assert_eq!(
        f.tiles[0].accessible,
        "Beta, 300 MB, expected leftovers not known yet"
    );
    assert_eq!(f.tiles[0].hatch, 0.0);
    assert_eq!(f.total, 314_572_800 + 104_857_600 + 1024 + 2_097_152);
    // The list's rows say the same parts to a reader, after the name and the sub line.
    let row = m.row(&pid("Firefox")).expect("the row");
    let said = row.list_said();
    assert!(
        said.starts_with(&format!("{}, ", row.accessible_name())),
        "{said}"
    );
    assert!(
        said.contains(", 100 MB, expected leftovers ~200 MB profile"),
        "{said}"
    );
    let beta = m.row(&pid("Beta")).expect("the row").list_said();
    assert!(
        beta.contains(", 300 MB, expected leftovers not known yet"),
        "{beta}"
    );
}

#[test]
fn many_small_programs_share_one_tile_last() {
    let rows: Vec<ProgramRow> = (0..60)
        .map(|k| {
            let e = entry(&format!("P{k}"), &format!("Program {k:02}"));
            let size = if k < 3 { 1_000_000_000 } else { 1000 + k };
            ProgramRow::new(e, Some(size), None, TODAY)
        })
        .collect();
    let refs: Vec<&ProgramRow> = rows.iter().collect();
    let f = footprint::footprint(&refs);
    assert_eq!(f.tiles.len(), 3);
    let rest = f.rest.expect("the smaller programs");
    assert_eq!(rest.label, "57 smaller programs");
    assert_eq!(rest.ids.len(), 57);
    assert_eq!(rest.ids[0], pid("P59"), "largest first");
}

#[test]
fn at_most_forty_tiles_and_equal_sizes_stay_together() {
    // 45 programs of falling sizes, each well over the share: the first 40 are tiles.
    let rows: Vec<ProgramRow> = (0..45)
        .map(|k| {
            let e = entry(&format!("P{k}"), &format!("Program {k:02}"));
            ProgramRow::new(e, Some(1_000_000 - k * 1000), None, TODAY)
        })
        .collect();
    let refs: Vec<&ProgramRow> = rows.iter().collect();
    let f = footprint::footprint(&refs);
    assert_eq!(f.tiles.len(), footprint::MAX_TILES);
    assert_eq!(f.rest.as_ref().map(|r| r.ids.len()), Some(5));
    assert!(f.group_below > footprint::MIN_SHARE);
    // The share separates the two exactly as the treemap's test does.
    let max = 1_000_000.0_f64;
    let sum: f64 = (0..45)
        .map(|k| (1_000_000.0 - f64::from(k) * 1000.0) / max)
        .sum();
    let g = |k: i32| (1_000_000.0 - f64::from(k) * 1000.0) / max;
    assert!(g(39) >= f64::from(f.group_below) * sum);
    assert!(g(40) < f64::from(f.group_below) * sum);
    // 45 of one size: all are tiles, none is "smaller".
    let same: Vec<ProgramRow> = (0..45)
        .map(|k| {
            let e = entry(&format!("S{k}"), &format!("Same {k:02}"));
            ProgramRow::new(e, Some(5_000_000), None, TODAY)
        })
        .collect();
    let refs: Vec<&ProgramRow> = same.iter().collect();
    let f = footprint::footprint(&refs);
    assert_eq!((f.tiles.len(), f.rest.is_none()), (45, true));
}

#[test]
fn show_all_lists_every_removed_program() {
    let (mut m, _) = page();
    let mut changes = changes();
    let first = changes.disappeared[0].clone();
    for k in 0..6 {
        let mut p = first.clone();
        p.program_id = pid(&format!("Gone{k}"));
        p.name = format!("Gone {k}");
        changes.disappeared.push(p);
    }
    m.on_changes(Some(changes));
    let shown = m.view().removed.expect("the group");
    assert_eq!((shown.rows.len(), shown.total), (5, 7));
    // "Needs attention" counts the two held back and offers Show all.
    let attn = super::overview::attention(true, Some(&shown), &[], &[], false).expect("the group");
    assert_eq!(attn.label, "Needs attention · 7");
    assert_eq!(attn.more.as_deref(), Some("Show all 7"));
    m.show_all_removed(true);
    assert!(m.removed_all());
    assert_eq!(m.view().removed.expect("the group").rows.len(), 7);
    m.show_all_removed(false);
    assert_eq!(m.view().removed.expect("the group").rows.len(), 5);
}

fn many_removed_changes(n: usize) -> InventoryChanges {
    let mut c = changes();
    let template = c.disappeared[0].clone();
    c.disappeared.clear();
    for k in 0..n {
        let mut p = template.clone();
        p.program_id = pid(&format!("Gone{k}"));
        p.name = format!("Gone {k}");
        c.disappeared.push(p);
    }
    c
}

#[test]
fn removed_rows_toggle_selection_and_disabled_when_empty() {
    let (mut m, _) = page();
    m.on_changes(Some(many_removed_changes(4)));

    // Initially nothing is selected: Dismiss selected is disabled and emits nothing.
    let g = m.view().removed.expect("the group");
    assert_eq!(g.selected_count, 0);
    assert_eq!(g.dismissable_count, 4);
    assert!(!g.all_selected);
    assert!(!g.can_dismiss_selected);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected");
    assert!(g.rows.iter().all(|r| !r.selected));
    assert!(m.dismiss_selected_removed().is_empty());

    // Plain click toggles rows independently (multi-select toggle).
    m.toggle_removed(&pid("Gone0"));
    m.toggle_removed(&pid("Gone2"));
    let g = m.view().removed.expect("the group");
    assert_eq!(g.selected_count, 2);
    assert!(!g.all_selected);
    assert!(g.can_dismiss_selected);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected (2)");
    assert!(g.rows[0].selected);
    assert!(!g.rows[1].selected);
    assert!(g.rows[2].selected);
    assert!(!g.rows[3].selected);

    // Toggling an already-selected row deselects only that row.
    m.toggle_removed(&pid("Gone0"));
    let g = m.view().removed.expect("the group");
    assert_eq!(g.selected_count, 1);
    assert!(!g.rows[0].selected);
    assert!(g.rows[2].selected);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected (1)");

    // Toggling the last selected row disables Dismiss selected again.
    m.toggle_removed(&pid("Gone2"));
    let g = m.view().removed.expect("the group");
    assert_eq!(g.selected_count, 0);
    assert!(!g.can_dismiss_selected);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected");
}

#[test]
fn removed_select_all_clear_and_batch_dismiss_persists_once_and_leaves_others_untouched() {
    let (mut m, _) = page();
    m.on_changes(Some(many_removed_changes(43)));

    // Select all selects every dismissable removed program, even those behind "Show all", and
    // discloses the hidden count while collapsed.
    m.select_all_removed();
    let g = m.view().removed.expect("the group");
    assert_eq!(g.total, 43);
    assert_eq!(g.selected_count, 43);
    assert_eq!(g.hidden_selected_count, 38);
    assert!(g.all_selected);
    assert!(g.can_dismiss_selected);
    assert_eq!(
        g.dismiss_selected_label,
        "Dismiss selected (43 \u{b7} 38 hidden)"
    );
    assert!(g.rows.iter().all(|r| r.selected));

    // Overview propagates bulk state including the hidden count.
    let attn = super::overview::attention(true, Some(&g), &[], &[], false).expect("attention view");
    let bulk = attn.removed_bulk.expect("removed bulk controls");
    assert_eq!(bulk.selected_count, 43);
    assert_eq!(bulk.hidden_selected_count, 38);
    assert_eq!(bulk.dismissable_count, 43);
    assert!(bulk.all_selected);
    assert!(bulk.can_dismiss);
    assert_eq!(bulk.dismiss_label, "Dismiss selected (43 \u{b7} 38 hidden)");

    // Expanding Show all drops the hidden suffix while keeping all 43 selected.
    m.show_all_removed(true);
    let g = m.view().removed.expect("the group");
    assert_eq!(g.hidden_selected_count, 0);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected (43)");
    m.show_all_removed(false);

    // Clear resets selection and disables Dismiss selected.
    m.clear_removed_selection();
    let g = m.view().removed.expect("the group");
    assert_eq!(g.selected_count, 0);
    assert_eq!(g.hidden_selected_count, 0);
    assert!(!g.all_selected);
    assert!(!g.can_dismiss_selected);
    assert_eq!(g.dismiss_selected_label, "Dismiss selected");

    // Pick a subset across visible and hidden rows, then dismiss selected in one batch write.
    m.toggle_removed(&pid("Gone1"));
    m.toggle_removed(&pid("Gone3"));
    m.toggle_removed(&pid("Gone40"));
    let out = m.dismiss_selected_removed();
    assert_eq!(
        out,
        vec![ProgramsRequest::Forget {
            program_ids: vec![pid("Gone1"), pid("Gone3"), pid("Gone40")],
        }],
        "one batch Forget in group order"
    );

    // Selection is cleared, dismissed rows are gone, and the other 40 rows remain untouched.
    assert!(m.removed_selected().is_empty());
    m.show_all_removed(true);
    let g = m.view().removed.expect("the group");
    assert_eq!(g.total, 40);
    assert_eq!(g.rows.len(), 40);
    assert_eq!(g.selected_count, 0);
    assert!(!g.can_dismiss_selected);
    assert!(!g.rows.iter().any(|r| r.program_id == pid("Gone1")));
    assert!(!g.rows.iter().any(|r| r.program_id == pid("Gone3")));
    assert!(!g.rows.iter().any(|r| r.program_id == pid("Gone40")));
    assert!(g.rows.iter().any(|r| r.program_id == pid("Gone0")));
    assert!(g.rows.iter().any(|r| r.program_id == pid("Gone42")));
}

#[test]
fn removed_dismiss_all_43_in_one_batch_empties_group() {
    let (mut m, _) = page();
    m.on_changes(Some(many_removed_changes(43)));
    m.select_all_removed();
    let out = m.dismiss_selected_removed();
    assert_eq!(out.len(), 1, "one batch request");
    match &out[0] {
        ProgramsRequest::Forget { program_ids } => {
            assert_eq!(program_ids.len(), 43);
            assert_eq!(program_ids[0], pid("Gone0"));
            assert_eq!(program_ids[42], pid("Gone42"));
        }
        other => panic!("expected Forget, got {other:?}"),
    }
    assert!(m.view().removed.is_none());
    assert!(m.removed_selected().is_empty());
}

#[test]
fn a_row_whose_check_is_running_cannot_be_selected_or_bulk_dismissed() {
    let (mut m, _) = page();
    m.on_changes(Some(many_removed_changes(3)));
    m.select_all_removed();
    assert_eq!(m.removed_selected().len(), 3);

    // Starting a check on Gone0 clears its selection and excludes it from dismissable rows.
    m.check_removed(&pid("Gone0"));
    let g = m.view().removed.expect("the group");
    assert!(!g.rows[0].can_dismiss);
    assert!(!g.rows[0].selected);
    assert_eq!(g.dismissable_count, 2);
    assert_eq!(g.selected_count, 2);
    assert!(g.all_selected);

    // Toggling the checking row does nothing.
    m.toggle_removed(&pid("Gone0"));
    assert!(!m.removed_selected().contains(&pid("Gone0")));

    // Dismiss selected forgets only the two non-checking rows and keeps Gone0 running.
    let out = m.dismiss_selected_removed();
    assert_eq!(
        out,
        vec![ProgramsRequest::Forget {
            program_ids: vec![pid("Gone1"), pid("Gone2")],
        }]
    );
    let g = m.view().removed.expect("the group");
    assert_eq!(g.total, 1);
    assert_eq!(g.rows[0].program_id, pid("Gone0"));
    assert_eq!(g.selected_count, 0);
    assert!(!g.can_dismiss_selected);
}

#[test]
fn pending_reboot_program_is_marked_blocks_uninstall_and_clears_when_gone() {
    let (mut m, _) = page();
    let beta = pid("Beta");
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    assert!(m.view().commands.uninstall_enabled);
    assert!(m.view().commands.details_uninstall_enabled);

    // Mark Beta as finishing removal after a restart.
    m.mark_pending_reboot(&beta);
    assert!(m.is_pending_reboot(&beta));
    assert!(!m.ticked().contains(&beta), "stale tick is cleared");

    let row = m.row(&beta).expect("Beta stays listed");
    assert!(row.is_pending_reboot());
    assert_eq!(row.sub_line(), strings::REMOVAL_FINISHES_AFTER_RESTART);
    assert_eq!(row.leftover_chip().text, strings::PENDING_REBOOT_CHIP);
    assert_eq!(row.leftover_chip().tone, ChipTone::Warn);
    assert!(
        row.accessible_name()
            .contains(strings::REMOVAL_FINISHES_AFTER_RESTART)
    );

    // Details pane disables Uninstall and states why; neither Uninstall nor UninstallShown runs it.
    let v = m.view();
    assert!(!v.commands.details_uninstall_enabled);
    assert_eq!(
        v.commands.details_no_uninstaller,
        Some(strings::REMOVAL_FINISHES_AFTER_RESTART)
    );
    assert!(!v.commands.uninstall_enabled);
    assert!(m.uninstall_targets().is_empty());
    assert!(m.shown_target().is_none());
    let reqs = m.run_command(ProgramCommand::UninstallShown);
    assert!(reqs.is_empty(), "{reqs:?}");
    assert_eq!(
        m.view().notice.as_ref().map(|n| n.message.as_str()),
        Some(strings::REMOVAL_FINISHES_AFTER_RESTART)
    );

    // Even if re-ticked, toolbar Uninstall stays disabled and targets skip Beta.
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    assert!(!m.view().commands.uninstall_enabled);
    assert_eq!(
        m.view().commands.uninstall_tooltip,
        Some(strings::REMOVAL_FINISHES_AFTER_RESTART)
    );
    assert!(m.uninstall_targets().is_empty());

    // Surviving a programs.list refresh while Beta is still in the registry keeps the mark.
    m.on_list(Ok(entries()));
    assert!(m.is_pending_reboot(&beta));
    assert_eq!(
        m.row(&beta).unwrap().sub_line(),
        strings::REMOVAL_FINISHES_AFTER_RESTART
    );

    // Once Beta disappears from the list (after restart), the pending-reboot mark clears.
    let without_beta: Vec<ProgramEntry> =
        entries().into_iter().filter(|e| e.id() != &beta).collect();
    m.on_list(Ok(without_beta));
    assert!(!m.is_pending_reboot(&beta));
}

#[test]
fn pending_reboot_survives_the_post_run_list_timestamp_change() {
    let (mut m, _) = page();
    let beta = pid("Beta");
    let list = |seconds| {
        let mut wire_row = row("Beta", "Beta");
        wire_row.install_time = Some(FileTime::from_unix_secs(seconds));
        ProgramEntry::from_list(&[wire_row], &[])
    };
    m.on_list(Ok(list(1_795_000_000)));
    m.mark_pending_reboot(&beta);
    assert_eq!(
        m.on_uninstall_run_ended(&beta, false),
        [ProgramsRequest::List]
    );

    m.on_list(Ok(list(1_795_000_100)));
    assert!(m.row(&beta).unwrap().is_pending_reboot());
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    assert!(!m.view().commands.details_uninstall_enabled);
}

#[test]
fn pending_reboot_mark_awaits_the_list_when_the_row_is_missing() {
    let (mut m, _) = page();
    let beta = pid("Beta");
    m.on_list(Ok(Vec::new()));
    m.mark_pending_reboot(&beta);
    m.on_list(Ok(entries()));
    assert!(m.row(&beta).unwrap().is_pending_reboot());
}

/// M3: reinstalling the program (changed version, display name, or install date/time) clears the
/// pending-reboot mark and re-enables Uninstall (failed on 2e7f11fc).
#[test]
fn m3_pending_reboot_mark_clears_when_reinstalled_with_new_identity() {
    let (mut m, _) = page();
    let beta = pid("Beta");

    // 1. Version change clears the mark.
    m.mark_pending_reboot(&beta);
    m.on_list(Ok(entries()));
    assert!(m.is_pending_reboot(&beta));
    let mut updated = entries();
    updated
        .iter_mut()
        .find(|e| e.id() == &beta)
        .unwrap()
        .entry
        .version = Some("2.0.0".into());
    m.on_list(Ok(updated));
    assert!(
        !m.is_pending_reboot(&beta),
        "new version must clear pending-reboot mark"
    );
    m.on_selection_changed(std::slice::from_ref(&beta), &[]);
    assert!(m.view().commands.details_uninstall_enabled);

    // 2. Display name change clears the mark.
    m.mark_pending_reboot(&beta);
    m.on_list(Ok(entries()));
    assert!(m.is_pending_reboot(&beta));
    let mut renamed = entries();
    renamed
        .iter_mut()
        .find(|e| e.id() == &beta)
        .unwrap()
        .entry
        .display_name = "Beta Pro".into();
    m.on_list(Ok(renamed));
    assert!(
        !m.is_pending_reboot(&beta),
        "new display name must clear pending-reboot mark"
    );

    // 3. Install date/time change clears the mark.
    m.mark_pending_reboot(&beta);
    m.on_list(Ok(entries()));
    assert!(m.is_pending_reboot(&beta));
    let mut reinstalled = entries();
    reinstalled
        .iter_mut()
        .find(|e| e.id() == &beta)
        .unwrap()
        .entry
        .install_time_evidence = vec![InstallTimeEvidence {
        source: InstallTimeSource::ArpInstallDate,
        time: FileTime::from_unix_secs(1_795_000_000),
    }];
    m.on_list(Ok(reinstalled));
    assert!(
        !m.is_pending_reboot(&beta),
        "new install date/time must clear pending-reboot mark"
    );
}

#[test]
fn checking_a_removed_row_past_five_keeps_its_program_name() {
    let (mut m, _) = page();
    m.on_changes(Some(many_removed_changes(7)));
    m.show_all_removed(true);
    m.check_removed(&pid("Gone6"));
    m.on_check_launch(Ok(crate::pipeline::LaunchResult::started()));
    m.on_check_stored(Ok(vec![pid("Gone6")]));
    let out = m.on_check_scan(Ok(scan()));
    assert!(
        out.iter().any(|r| matches!(
            r,
            ProgramsRequest::OpenLeftovers(o)
                if o.program_id == pid("Gone6") && o.program_name == "Gone 6"
        )),
        "scan outcome keeps the name of a row past five: {out:?}"
    );
}
