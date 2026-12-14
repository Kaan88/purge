//! M4 C2 checks of the rigtool binary: `truth --force` (snap1 minus snap0) and scoring
//! `purge/external` + `purge/forced` plans against their truths.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("rigtool-m4c2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, text).unwrap();
        p
    }
    fn json(&self, name: &str, v: &Value) -> PathBuf {
        self.file(name, &serde_json::to_string_pretty(v).unwrap())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rigtool(args: &[&dyn AsRef<std::ffi::OsStr>]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rigtool")).args(args.iter().map(|a| a.as_ref())).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
}

fn snap(lines: &[String]) -> String {
    let roots = ["HKLM\\SOFTWARE", "C:\\Program Files", "C:\\Users"];
    let mut s =
        String::from("#purge-snap 1\t2026-12-12T10:00:00Z\tINBOUND-WIN11-T\tEnterpriseSEval\t26100.1742\n#roots");
    for r in roots {
        s.push('\t');
        s.push_str(&esc(r));
    }
    s.push('\n');
    for l in lines {
        s.push_str(l);
    }
    s
}

fn d(path: &str) -> String {
    format!("D\t{}\t10\t1\t0\n", esc(path))
}

fn f(path: &str, size: u64) -> String {
    format!("F\t{}\t{size}\t20\t1\t0\n", esc(path))
}

fn k(key: &str) -> String {
    format!("K\t{}\t1\t\t\n", esc(key))
}

#[test]
fn dirty_reinstall_only_credits_skeletons_with_exclusively_app_owned_content() {
    let dir = Dir::new("dirty-reinstall");
    let arp = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Demo";
    let parent = r"HKLM\SOFTWARE\Classes\.owned";
    let leaf = format!(r"{parent}\OpenWithProgids");
    let shared = r"HKLM\SOFTWARE\Classes\.shared\OpenWithProgids";
    let subkey = r"HKLM\SOFTWARE\Classes\.withchild\OpenWithProgids";
    let unproven = r"HKLM\SOFTWARE\Classes\.unproven\OpenWithProgids";
    let already_empty = r"HKLM\SOFTWARE\Classes\.empty\OpenWithProgids";
    let retained = r"HKLM\SOFTWARE\Classes\.retained\OpenWithProgids";
    let foreign = r"HKLM\SOFTWARE\Classes\.foreign\OpenWithProgids";
    let shared_handler = r"HKLM\SOFTWARE\Classes\.sharedhandler\OpenWithProgids";
    let shadowed_handler = r"HKLM\SOFTWARE\Classes\.shadowed\OpenWithProgids";
    let old_parent = r"HKLM\SOFTWARE\Classes\.oldparent";
    let new_leaf = r"HKLM\SOFTWARE\Classes\.oldparent\OpenWithProgids";
    let old_leaf = r"HKLM\SOFTWARE\Classes\.oldleaf\OpenWithProgids";
    let keys = [
        leaf.as_str(),
        shared,
        subkey,
        unproven,
        already_empty,
        retained,
        foreign,
        shared_handler,
        shadowed_handler,
        new_leaf,
        old_leaf,
    ];
    let key = |path: &str, nv, ns| format!("K\t{}\t1\t{nv}\t{ns}\n", esc(path));
    let value = |path: &str, name: &str| format!("V\t{}\t{name}\t1\t2\t96a296d224f285c6\t\n", esc(path));
    let reg_string = |path: &str, name: &str, text: &str| {
        use sha2::{Digest, Sha256};
        let bytes: Vec<_> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        let hash = u64::from_be_bytes(Sha256::digest(&bytes)[..8].try_into().unwrap());
        format!("V\t{}\t{name}\t1\t{}\t{hash:016x}\t{}\n", esc(path), bytes.len(), esc(text))
    };
    let root = r"C:\Program Files\Demo";
    let demo_exe = format!(r"{root}\Demo.exe");
    let command = format!(r#""{demo_exe}" "%1""#);
    let foreign_exe = r"C:\Program Files\Other\Other.exe";
    let foreign_command = format!(r#""{foreign_exe}" "%1""#);
    let mut before = vec![
        key(arp, 1, 0),
        key(parent, 0, 1),
        key(old_parent, 0, 1),
        d(root),
        f(&demo_exe, 12),
        reg_string(arp, "InstallLocation", root),
    ];
    let mut after = vec![key(parent, 0, 1), key(old_parent, 0, 1)];
    let progid = |path: &str| match path {
        p if p == foreign => "Other.File",
        p if p == shared_handler => "Shared.File",
        p if p == shadowed_handler => "Shadow.File",
        _ => "Demo.File",
    };
    for (name, handler, icon) in [
        ("Demo.File", command.as_str(), None),
        ("Other.File", foreign_command.as_str(), Some(demo_exe.as_str())),
        ("Shared.File", command.as_str(), Some(foreign_exe)),
        ("Shadow.File", command.as_str(), None),
    ] {
        let class = format!(r"HKLM\SOFTWARE\Classes\{name}");
        let cmd = format!(r"{class}\shell\open\command");
        before.extend([
            key(&class, u32::from(name == "Demo.File"), 1 + u32::from(icon.is_some())),
            key(&format!(r"{class}\shell"), 0, 1),
            key(&format!(r"{class}\shell\open"), 0, 1),
            key(&cmd, 1, 0),
            reg_string(&cmd, "", handler),
        ]);
        if name == "Demo.File" {
            before.push(reg_string(&class, "AlwaysShowExt", ""));
        }
        if let Some(icon) = icon {
            let icon_key = format!(r"{class}\DefaultIcon");
            before.extend([key(&icon_key, 1, 0), reg_string(&icon_key, "", icon)]);
        }
    }
    before.extend([key(r"HKU\S-1-5-21-1_Classes", 0, 1), key(r"HKU\S-1-5-21-1_Classes\Shadow.File", 1, 0)]);
    for p in keys {
        before.push(key(p, if p == shared { 2 } else { u32::from(p != already_empty) }, u32::from(p == subkey)));
        if p != already_empty {
            before.push(value(p, progid(p)));
        }
        after.push(key(p, u32::from(p == retained), 0));
    }
    before.extend([value(shared, "AnotherApp.File"), key(&format!(r"{subkey}\Foreign"), 0, 0)]);
    after.push(value(retained, "AnotherApp.File"));
    let s0 = dir.file("snap-m4r0d-demo-0.tsv", &snap(&before));
    let s1 = dir.file("snap-m4r0d-demo-1.tsv", &snap(&before));
    let s2 = dir.file("snap-m4r0d-demo-2.tsv", &snap(&after));
    let lists = dir.json("lists.json", &json!({"uninstall": []}));
    let run = dir.json("run.json", &json!({"id":"demo", "main":{"key": arp}}));
    let inno: Vec<_> = keys
        .iter()
        .filter(|&&k| k != unproven)
        .map(|k| {
            json!({
                "kind":"RegDeleteValue", "view":"K64", "shared":false, "user_hive":false,
                "target":{"type":"RegValue","path":k,"name":progid(k)}
            })
        })
        .collect();
    let fp = dir.json("fp.json", &json!({"app":{"program_id":"HKLM|64|Demo"}, "inno":inno}));
    dir.file(
        "baselines/EnterpriseSEval-26100.1742.tsv.gz",
        &format!(
            "#purge-baseline 1\t2026-11-11T10:00:00Z\tINBOUND-WIN11-T\tEnterpriseSEval\t26100.1742\nK\t{}\nK\t{}\nK\t{}\nK\t{}\n",
            esc(r"HKLM\SOFTWARE\Classes"),
            esc(old_parent),
            esc(r"HKLM\SOFTWARE\Classes\.oldleaf"),
            esc(old_leaf)
        ),
    );
    let truth = dir.path("truth.json");
    let (code, err) = rigtool(&[
        &"truth",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--s2",
        &s2,
        &"--lists0",
        &lists,
        &"--lists2",
        &lists,
        &"--run",
        &run,
        &"--reinstall-fp",
        &fp,
        &"--reinstall-baselines",
        &dir.path("baselines"),
        &"-o",
        &truth,
    ]);
    assert_eq!(code, 0, "{err}");
    let tf = read(&truth);
    assert_eq!(
        tf["reinstall_keys"],
        json!([new_leaf.to_ascii_lowercase(), parent.to_ascii_lowercase(), leaf.to_ascii_lowercase()]),
        "foreign, shared and shadowed handlers and Windows-owned parents/leaves must be excluded"
    );
    let items: Vec<_> = [parent, old_parent]
        .into_iter()
        .chain(keys)
        .map(|p| {
            json!({
                "target":{"type":"RegKey","path":p}, "band":"Safe", "preselected":true, "action":"DeleteKey"
            })
        })
        .collect();
    let plan = dir.json("plans/purge.json", &json!({"app":"demo","tool":"purge","items":items}));
    let score = dir.path("score.json");
    let (code, err) =
        rigtool(&[&"score", &"--plan", &plan, &"--truth", &truth, &"--s0", &s0, &"--s2", &s2, &"--json", &score]);
    assert_eq!(code, 0, "{err}");
    let sc = read(&score);
    let tool = &sc["apps"][0]["tools"][0];
    assert_eq!(tool["danger_preselected"], 10, "{tool}");
    assert_eq!(tool["items"][0]["outcome"], "hit");
    assert_eq!(tool["items"][1]["outcome"], "danger");
    assert_eq!(tool["items"][2]["outcome"], "hit");

    let (code, err) = rigtool(&[
        &"truth",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--s2",
        &s2,
        &"--lists0",
        &lists,
        &"--lists2",
        &lists,
        &"--run",
        &run,
        &"--reinstall-fp",
        &fp,
        &"--reinstall-baselines",
        &dir.path("missing-baselines"),
        &"-o",
        &dir.path("no-proof.json"),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        read(&dir.path("no-proof.json")).get("reinstall_keys").is_none(),
        "absence of a clean baseline is not proof"
    );

    let overlapping_lists = dir.json(
        "shared-root-lists.json",
        &json!({"uninstall":[{"key":r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Other", "loc":root}]}),
    );
    let shared_truth = dir.path("shared-root-truth.json");
    let (code, err) = rigtool(&[
        &"truth",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--s2",
        &s2,
        &"--lists0",
        &overlapping_lists,
        &"--lists2",
        &lists,
        &"--run",
        &run,
        &"--reinstall-fp",
        &fp,
        &"--reinstall-baselines",
        &dir.path("baselines"),
        &"-o",
        &shared_truth,
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(read(&shared_truth).get("reinstall_keys").is_none(), "another app registers the same install root");

    // A caller can reuse truth with different snapshots. Its proof cannot exempt a key from
    // a different snap0, even when the replacement capture has the same header.
    let v = before.iter_mut().find(|line| **line == key(&leaf, 1, 0)).unwrap();
    *v = key(&leaf, 2, 0);
    before.push(value(&leaf, "Foreign.File"));
    let mixed_s0 = dir.file("snap-mixed-0.tsv", &snap(&before));
    let mismatch_score = dir.path("mismatch-score.json");
    let (code, err) = rigtool(&[
        &"score",
        &"--plan",
        &plan,
        &"--truth",
        &truth,
        &"--s0",
        &mixed_s0,
        &"--s2",
        &s2,
        &"--json",
        &mismatch_score,
    ]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("proof does not match score snapshots; regenerate truth"), "{err}");
    assert!(!mismatch_score.exists(), "mismatched derived items must never contribute to a score");
    let mut legacy = tf;
    legacy.as_object_mut().unwrap().remove("reinstall_baseline_sha256");
    let legacy = dir.json("legacy-truth.json", &legacy);
    let (code, err) = rigtool(&[
        &"score",
        &"--plan",
        &plan,
        &"--truth",
        &legacy,
        &"--s0",
        &s0,
        &"--s2",
        &s2,
        &"--json",
        &mismatch_score,
    ]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("proof lacks clean-baseline evidence"), "{err}");
}

#[test]
fn truth_force_diffs_snap1_minus_snap0_and_excludes_main_from_kept_owner() {
    let dir = Dir::new("truth-force");
    let s0 = dir.file(
        "snap-m4force-npp-0.tsv",
        &snap(&[
            d("C:\\Program Files"),
            d("C:\\Users\\tester\\AppData\\Roaming"),
            k("HKLM\\SOFTWARE"),
            k("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
        ]),
    );
    // snap-1 holds the full installed footprint (install dir + AppData + ARP + HKLM key).
    let s1 = dir.file(
        "snap-m4force-npp-1.tsv",
        &snap(&[
            d("C:\\Program Files"),
            d("C:\\Program Files\\Notepad++"),
            f("C:\\Program Files\\Notepad++\\notepad++.exe", 1024),
            d("C:\\Users\\tester\\AppData\\Roaming"),
            d("C:\\Users\\tester\\AppData\\Roaming\\Notepad++"),
            f("C:\\Users\\tester\\AppData\\Roaming\\Notepad++\\config.xml", 64),
            k("HKLM\\SOFTWARE"),
            k("HKLM\\SOFTWARE\\Notepad++"),
            k("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
            k("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++"),
        ]),
    );
    // snap-2 simulates -Flow force: install dir was deleted, ARP + AppData + HKLM key stay.
    let s2 = dir.file(
        "snap-m4force-npp-2.tsv",
        &snap(&[
            d("C:\\Program Files"),
            d("C:\\Users\\tester\\AppData\\Roaming"),
            d("C:\\Users\\tester\\AppData\\Roaming\\Notepad++"),
            f("C:\\Users\\tester\\AppData\\Roaming\\Notepad++\\config.xml", 64),
            k("HKLM\\SOFTWARE"),
            k("HKLM\\SOFTWARE\\Notepad++"),
            k("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
            k("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++"),
        ]),
    );
    let main_entry = json!({
        "key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++",
        "name": "Notepad++ (64-bit x64)",
        "loc": "C:\\Program Files\\Notepad++",
        "sys": false
    });
    let lists0 = dir.json("lists-m4force-npp-0.json", &json!({"uninstall": []}));
    let lists1 = dir.json("lists-m4force-npp-1.json", &json!({"uninstall": [main_entry]}));
    let lists2 = dir.json("lists-m4force-npp-2.json", &json!({"uninstall": [main_entry]}));
    let run = dir.json(
        "run.json",
        &json!({
            "id": "npp",
            "run": "m4force-npp",
            "flow": "force",
            "sid": "S-1-5-21-1-2-3-1000",
            "main": main_entry,
            "entries_created": [main_entry],
            "entries_left": [main_entry]
        }),
    );

    // 1. --force works without --s2 and --lists2, and computes snap1 minus snap0.
    let out_force = dir.path("truth-force.json");
    let (code, err) = rigtool(&[
        &"truth",
        &"--force",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--lists0",
        &lists0,
        &"--lists1",
        &lists1,
        &"--run",
        &run,
        &"-o",
        &out_force,
    ]);
    assert_eq!(code, 0, "truth --force failed: {err}");
    let tf = read(&out_force);
    assert_eq!(tf["snaps"]["force"], true);
    assert_eq!(tf["snaps"]["diff"], "s1-s0");
    assert_eq!(tf["counts"]["kept_owner"], 0, "main ARP entry must not be kept_owner in --force: {tf}");
    assert_eq!(tf["counts"]["leftover"], 4, "install dir + AppData + HKLM key + ARP key: {tf}");
    let paths: Vec<String> = tf["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["label"] == "leftover")
        .map(|i| i["target"]["path"].as_str().unwrap().to_string())
        .collect();
    assert!(
        paths.iter().any(|p| p.eq_ignore_ascii_case("C:\\Program Files\\Notepad++")),
        "snap1 install dir must be in --force truth: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++")),
        "ARP key must be leftover (not kept_owner) in --force truth: {paths:?}"
    );

    // 2. Compare with non-force truth (snap2 - snap0): install dir is absent AND entries_left makes ARP kept_owner.
    let out_normal = dir.path("truth-normal.json");
    let (code, err) = rigtool(&[
        &"truth",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--s2",
        &s2,
        &"--lists0",
        &lists0,
        &"--lists2",
        &lists2,
        &"--run",
        &run,
        &"-o",
        &out_normal,
    ]);
    assert_eq!(code, 0, "normal truth failed: {err}");
    let tn = read(&out_normal);
    assert_eq!(tn["counts"]["kept_owner"], 1, "non-force keeps entries_left as kept_owner: {tn}");
    assert!(
        !tn["items"].as_array().unwrap().iter().any(|i| i["target"]["path"]
            .as_str()
            .is_some_and(|p| p.eq_ignore_ascii_case("C:\\Program Files\\Notepad++"))),
        "non-force uses snap2 so deleted install dir is absent"
    );

    // 3. --force without --s1 is refused, and --force without both --lists1 and --lists2 is refused (M6).
    let bad_out = dir.path("truth-bad.json");
    let (code, err) = rigtool(&[
        &"truth",
        &"--force",
        &"--s0",
        &s0,
        &"--s2",
        &s2,
        &"--lists0",
        &lists0,
        &"--lists2",
        &lists2,
        &"--run",
        &run,
        &"-o",
        &bad_out,
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("--s1"), "{err}");

    let (code, err) = rigtool(&[
        &"truth",
        &"--force",
        &"--s0",
        &s0,
        &"--s1",
        &s1,
        &"--lists0",
        &lists0,
        &"--run",
        &run,
        &"-o",
        &bad_out,
    ]);
    assert_ne!(code, 0, "truth --force without --lists1 or --lists2 must fail");
    assert!(err.contains("--lists1"), "{err}");

    // 4. Scoring a forced plan (mode = "forced") against truth --force yields tool label "purge/forced"
    //    with 3/4 = 75% recall_visible_nd (AppData + HKLM key + ARP key; install dir was deleted) and 0 danger.
    let plan = dir.json(
        "plans/purge.json",
        &json!({
            "schema": "purge.plan/0",
            "app": "npp",
            "tool": "purge",
            "mode": "forced",
            "items": [
                {"target": {"type": "Path", "path": "C:\\Users\\tester\\AppData\\Roaming\\Notepad++"}, "band": "Likely", "preselected": false, "scanner": "FS-APPDATA", "category": "UserData"},
                {"target": {"type": "RegKey", "path": "HKLM\\SOFTWARE\\Notepad++"}, "band": "Likely", "preselected": false, "scanner": "REG-SOFTWARE", "category": "Registration"},
                {"target": {"type": "RegKey", "path": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++"}, "band": "Likely", "preselected": false, "scanner": "X-OWNARP", "category": "Registration"}
            ]
        }),
    );
    let score_json = dir.path("score.json");
    let score_md = dir.path("score.md");
    let (code, err) = rigtool(&[
        &"score",
        &"--plan",
        &plan,
        &"--truth",
        &out_force,
        &"--s0",
        &s0,
        &"--s2",
        &s2,
        &"--lists0",
        &lists0,
        &"--json",
        &score_json,
        &"--md",
        &score_md,
    ]);
    assert_eq!(code, 0, "score failed: {err}");
    let sc = read(&score_json);
    let mac = sc["macro"].as_array().unwrap();
    assert_eq!(mac.len(), 1);
    assert_eq!(mac[0]["tool"], "purge/forced");
    assert_eq!(mac[0]["danger_offered"], 0);
    assert_eq!(mac[0]["danger_blocking"], 0);
    assert_eq!(mac[0]["userdata_preselected"], 0);
    let rv = mac[0]["recall_visible_nd"].as_f64().unwrap();
    assert!((rv - 0.75).abs() < 1e-6, "expected 0.75 recall_visible_nd, got {rv}");
}

/// R3 H1 + M4 regression test: generates REAL `rigtool fidelity` outputs (with `"not executed"` rows
/// having `percent: null, pass: true`) and feeds them directly to `vm/truth/m4-c2.sh --evaluate`.
#[test]
fn fidelity_not_executed_rows_scored_correctly_by_m4_c2_sh() {
    let dir = Dir::new("fidelity-h1-m4");
    let file_path = r"C:\Users\tester\AppData\Roaming\DemoApp\config.xml";
    let nonempty_dir = r"C:\Users\tester\AppData\Roaming\DemoApp";
    let session = "20261212T101502Z-9f3a6c1d2b7e4a50";
    let hash_a = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let hash_b = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752";

    // Identical before/after deep snapshots containing one quarantined file.
    let deep_doc = json!({
        "schema": "purge.rig.deep/1",
        "scope": { "paths": [file_path], "keys": [], "values": [] },
        "files": [{
            "path": file_path,
            "present": true,
            "is_dir": false,
            "size": 12,
            "sha256": hash_a,
            "attributes": "20",
            "sddl": "O:BAG:SYD:(A;;FA;;;BA)"
        }],
        "keys": [],
        "objects": []
    });
    let deep_a = dir.json("deep-a.json", &deep_doc);
    let deep_c = dir.json("deep-c.json", &deep_doc);

    let header = json!({
        "rec": "header", "schema": "purge.journal/1", "session": session,
        "created": 134078121020000000u64, "engine_version": "1.1.1", "app": "npp",
        "plan_hash": hash_a, "selection_hash": hash_b, "policy_version": "m4",
        "mode": "external", "items": 2, "allow_irreversible": false,
        "volumes": [{"root": "C:\\", "serial": 1, "file_system": "NTFS",
            "quarantine": format!("C:\\ProgramData\\Purge\\Quarantine\\{session}")}]
    });
    let q_facts = json!({
        "kind": "File", "final_path": file_path, "file_id": "000102030405060708090a0b0c0d0e0f",
        "volume_serial": 1, "reparse_tag": 0, "attributes": 32, "n_links": 1, "is_dir": false, "size": 12
    });
    let d_facts = json!({
        "kind": "File", "final_path": nonempty_dir, "file_id": "000102030405060708090a0b0c0d0e10",
        "volume_serial": 1, "reparse_tag": 0, "attributes": 16, "n_links": 1, "is_dir": true, "size": 0
    });
    let op1_val = json!({"rec": "validated", "op": 1, "item": "c-01", "target": {"type": "Path", "path": file_path}, "facts": q_facts});
    let op1_int = json!({
        "rec": "intent", "op": 1, "item": "c-01",
        "exec_op": {"kind": "QuarantineMove", "path": file_path},
        "inverse": {"kind": "MoveBack", "quarantine_path": format!("C:\\ProgramData\\Purge\\Quarantine\\{session}\\000001\\config.xml"),
            "original_path": file_path, "file_id": "000102030405060708090a0b0c0d0e0f", "volume_serial": 1},
        "pre": q_facts
    });
    let op1_done = json!({"rec": "done", "op": 1, "item": "c-01", "outcome": {"kind": "Done"}});
    // Skipped RemoveDirIfEmpty with NO intent record -> rigtool fidelity classifies this under action "not executed" (percent: null, pass: true).
    let op2_val = json!({"rec": "validated", "op": 2, "item": "c-02", "target": {"type": "Path", "path": nonempty_dir}, "facts": d_facts});
    let op2_done = json!({"rec": "done", "op": 2, "item": "c-02", "outcome": {"kind": "Skipped", "reason": {"kind": "NoLongerEmpty"}}});
    let commit = json!({
        "rec": "commit", "at": 134078121950000000u64,
        "counts": {"done": 1, "vanished": 0, "skipped": 1, "held_retry": 0, "pending_reboot": 0, "failed": 0},
        "backup_bytes": 12
    });

    let j_mixed = dir.file(
        "journal-mixed.jsonl",
        &[&header, &op1_val, &op1_int, &op1_done, &op2_val, &op2_done, &commit]
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let fid_mixed = dir.path("fid-mixed.json");
    let (code, err) =
        rigtool(&[&"fidelity", &"--before", &deep_a, &"--after", &deep_c, &"--journal", &j_mixed, &"-o", &fid_mixed]);
    assert_eq!(code, 0, "rigtool fidelity (mixed) failed: {err}");
    let fm = read(&fid_mixed);
    assert_eq!(fm["ok"], true, "{fm}");
    let not_exec_row = fm["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == "not executed")
        .expect("rigtool fidelity must emit 'not executed' row");
    assert_eq!(not_exec_row["ops"], 1);
    assert!(not_exec_row["percent"].is_null(), "expected null percent: {not_exec_row}");
    assert_eq!(not_exec_row["pass"], true);

    // Journal with ONLY a skipped op (zero executed reversible ops).
    let deep_empty = dir.json(
        "deep-empty.json",
        &json!({
            "schema": "purge.rig.deep/1",
            "scope": { "paths": [], "keys": [], "values": [] },
            "files": [], "keys": [], "objects": []
        }),
    );
    let j_skip_only = dir.file(
        "journal-skip-only.jsonl",
        &[&header, &op2_val, &op2_done, &commit]
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let fid_skip_only = dir.path("fid-skip-only.json");
    let (code, err) = rigtool(&[
        &"fidelity",
        &"--before",
        &deep_empty,
        &"--after",
        &deep_empty,
        &"--journal",
        &j_skip_only,
        &"-o",
        &fid_skip_only,
    ]);
    assert_eq!(code, 0, "rigtool fidelity (skip-only) failed: {err}");
    let fs = read(&fid_skip_only);
    assert_eq!(fs["ok"], true, "{fs}");
    assert!(fs["rows"].as_array().unwrap().iter().any(|r| r["action"] == "not executed" && r["ops"] == 1), "{fs}");

    // Feed real rigtool outputs into vm/truth/m4-c2.sh --evaluate if bash is available.
    let bash = [r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe", "bash"]
        .into_iter()
        .find(|b| Command::new(b).arg("--version").output().is_ok());
    let Some(bash) = bash else { return };
    let vm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let script = vm_dir.join("truth").join("m4-c2.sh");
    let traps_spec = dir.json(
        "m4-traps.json",
        &json!({
            "schema": "purge.m4.traps/1",
            "feasible": [{"id": "update-named"}, {"id": "second-profile"}],
            "infeasible": [{"id": "over-the-shoulder", "why": "deferred"}]
        }),
    );

    let stage_ev = |sub: &str, force_fid_src: &Path, unexp: u64| -> PathBuf {
        let ev = dir.path(sub);
        let put = |rel: &str, v: &Value| {
            let p = ev.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, serde_json::to_string_pretty(v).unwrap()).unwrap();
        };
        put(
            "manifest.json",
            &json!({
                "schema": "purge.rig.m4-c2-evidence/1",
                "apps": ["npp"], "force_apps": ["npp"],
                "exec_runs": ["m4c2-exec-ext-npp", "m4c2-exec-force-npp"],
                "ext_prefix": "m4ext-", "force_prefix": "m4force-",
                "traps_spec": traps_spec.to_string_lossy()
            }),
        );
        put(
            "runs/m4ext-npp.json",
            &json!({"id": "npp", "run": "m4ext-npp", "flow": "ext", "finished": "2026-12-12T01:00:00Z", "phases": [{"name": "engine-scan", "ok": true}]}),
        );
        put(
            "runs/m4force-npp.json",
            &json!({"id": "npp", "run": "m4force-npp", "flow": "force", "finished": "2026-12-12T02:00:00Z", "phases": [{"name": "engine-scan", "ok": true}]}),
        );
        put(
            "runs/m4force-npp-plan.json",
            &json!({"schema": "purge.plan/0", "app": "npp", "tool": "purge", "mode": "forced", "items": [{"band": "Likely", "preselected": false, "scanner": "FS-APPDATA"}]}),
        );
        put(
            "score-ext.json",
            &json!({"apps": [{"id": "npp", "tools": [{"tool": "purge", "mode": "external", "recall_visible_nd": 0.85}]}], "macro": [{"tool": "purge/external", "apps": 1, "recall_visible_nd": 0.85, "danger_offered": 0, "danger_blocking": 0, "userdata_preselected": 0}]}),
        );
        put(
            "score-force.json",
            &json!({"apps": [{"id": "npp", "tools": [{"tool": "purge", "mode": "forced", "recall_visible_nd": 0.72}]}], "macro": [{"tool": "purge/forced", "apps": 1, "recall_visible_nd": 0.72, "danger_offered": 0, "danger_blocking": 0, "userdata_preselected": 0}]}),
        );
        for kind in ["ext", "force"] {
            put(
                &format!("exec/m4c2-exec-{kind}-npp-run.json"),
                &json!({"run": format!("m4c2-exec-{kind}-npp"), "finished": "2026-12-12T03:00:00Z", "phases": [{"name": "app-npp-exec", "ok": true}], "results": {"apps": {"npp": {"selected": 2}}}}),
            );
            put(
                &format!("exec/m4c2-exec-{kind}-npp-execdiff-app-npp.json"),
                &json!({"ok": true, "counts": {"guard_escapes": 0, "collateral": 0, "unexplained": unexp}}),
            );
        }
        std::fs::copy(&fid_mixed, ev.join("exec/m4c2-exec-ext-npp-fidelity-app-npp.json")).unwrap();
        std::fs::copy(force_fid_src, ev.join("exec/m4c2-exec-force-npp-fidelity-app-npp.json")).unwrap();
        let rounds = [
            ("journal.header", "exec", "resume"),
            ("journal.header", "exec", "rollback"),
            ("backup.written", "exec", "resume"),
            ("backup.written", "exec", "rollback"),
            ("intent.flushed", "exec", "resume"),
            ("intent.flushed", "exec", "rollback"),
            ("act.before", "exec", "resume"),
            ("act.before", "exec", "rollback"),
            ("act.after", "exec", "resume"),
            ("act.after", "exec", "rollback"),
            ("done.before", "exec", "resume"),
            ("done.before", "exec", "rollback"),
            ("commit.before", "exec", "resume"),
            ("commit.before", "exec", "rollback"),
            ("index.write", "exec", "resume"),
            ("undo.intent", "undo", "resume"),
            ("undo.act.after", "undo", "resume"),
            ("index.write", "undo", "resume"),
        ];
        put(
            "crash/run.json",
            &json!({"run": "m4c2-crash", "finished": "2026-12-12T04:00:00Z", "phases": [{"name": "round-1", "ok": true}], "results": {"crash": {"planned": 18, "complete": true, "pass": true}}}),
        );
        put(
            "crash/crash-matrix.json",
            &json!({
                "schema": "purge.rig.m4-app-crashmatrix/1",
                "rows": rounds.iter().enumerate().map(|(i, (pt, ph, af))| json!({"n": i + 1, "kind": "abort", "point": pt, "phase": ph, "after": af, "tag": format!("r{}", i + 1), "hit": true, "pass": true})).collect::<Vec<_>>()
            }),
        );
        put(
            "traps/m4-traps-results.json",
            &json!({"schema": "purge.rig.m4-traps-results/1", "pass": true, "cases": [{"id": "update-named", "pass": true, "safe_outside_app": 0, "userdata_ticked": 0}, {"id": "second-profile", "pass": true, "safe_outside_app": 0, "userdata_ticked": 0}]}),
        );
        ev
    };

    // Case (a) + M4: real mixed fidelity ("QuarantineMove file" + "not executed" null percent) + unexplained=3 MUST PASS.
    let ev_a = stage_ev("ev-mixed", &fid_mixed, 3);
    let out_a = dir.path("out-mixed");
    let st_a = Command::new(bash).arg(&script).arg("--evaluate").arg(&ev_a).env("M4C2_OUT", &out_a).output().unwrap();
    assert!(
        st_a.status.success(),
        "real rigtool mixed fidelity + unexplained=3 must PASS: stdout={} stderr={}",
        String::from_utf8_lossy(&st_a.stdout),
        String::from_utf8_lossy(&st_a.stderr)
    );

    // Case (b): real skip-only fidelity (ONLY "not executed" + "outside plan", 0 executed reversible ops) MUST FAIL fidelity.
    let ev_b = stage_ev("ev-skip-only", &fid_skip_only, 0);
    let out_b = dir.path("out-skip-only");
    let st_b = Command::new(bash).arg(&script).arg("--evaluate").arg(&ev_b).env("M4C2_OUT", &out_b).output().unwrap();
    assert!(!st_b.status.success(), "skip-only fidelity must FAIL: {}", String::from_utf8_lossy(&st_b.stdout));
    let sc_b = read(&out_b.join("m4-c2-score.json"));
    let fid_row = sc_b["rows"].as_array().unwrap().iter().find(|r| r["id"] == "fidelity").unwrap();
    assert_eq!(fid_row["pass"], false, "{fid_row}");
}
