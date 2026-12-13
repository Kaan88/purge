//! Records the SHA-256 of rigtool's own sources in the binary (`rigtool version`) for the truth scorers.
//!
//! Hash `Cargo.toml`, `Cargo.lock`, `build.rs` and the regular files under `src/`, skipping `target/`
//! directories and symlinks in the source walk. Sort by UTF-8 relative path with `/` separators.
//! For each file, normalize CRLF to LF and emit `<lowercase SHA-256>  <path>\n`. Hash those UTF-8
//! lines to get the stamp. Keep this in sync with `../truth/rigtool_source.py`.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const ROOT_FILES: [&str; 3] = ["Cargo.toml", "Cargo.lock", "build.rs"];

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    for entry in std::fs::read_dir(dir).expect("read source directory") {
        let entry = entry.expect("dir entry");
        let kind = entry.file_type().expect("source entry type");
        let p = entry.path();
        if kind.is_dir() && entry.file_name() != "target" {
            walk(root, &p, out);
        } else if kind.is_file() {
            let rel = p
                .strip_prefix(root)
                .expect("under root")
                .to_str()
                .expect("UTF-8 source path")
                .replace(std::path::MAIN_SEPARATOR, "/");
            out.push((rel, p));
        }
    }
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = ROOT_FILES.iter().map(|f| (f.to_string(), root.join(f))).collect();
    walk(&root, &root.join("src"), &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut lines = String::new();
    for (rel, p) in &files {
        let bytes = std::fs::read(p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
        let mut lf = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                i += 1;
                continue;
            }
            lf.push(bytes[i]);
            i += 1;
        }
        lines.push_str(&format!("{}  {rel}\n", hex(&Sha256::digest(&lf))));
    }
    println!("cargo:rustc-env=RIGTOOL_SOURCE_SHA256={}", hex(&Sha256::digest(lines.as_bytes())));
    for f in ROOT_FILES.into_iter().chain(["src"]) {
        println!("cargo:rerun-if-changed={f}");
    }
}
