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
