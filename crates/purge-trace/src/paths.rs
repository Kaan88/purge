//! From the kernel's names to the engine's canonical spelling (docs/M5_PLAN.md §2.4).
//!
//! - Files: `\Device\HarddiskVolumeN\…` through the drive table read at session start
//!   (`purge_win::etw::device_map`, `\Device\HarddiskVolume3` → `C:`). Any other device, a network
//!   path, `\??\` or `\\?\` names are not mapped.
//! - Keys: `\REGISTRY\MACHINE\…` → `HKLM\…`, `\REGISTRY\USER\<hive>\…` → `HKU\<hive>\…`. Anything else
//!   (an application hive `\REGISTRY\A\…`, a silo's `\REGISTRY\WC\…`) is not mapped.
//!
//! A mapped name is then held to [`TraceTarget::is_canonical`] by the reducer, which drops `..`,
//! streams, empty parts, `HKU\.DEFAULT` and the like into `unresolved` (DECISIONS, M5-CONTRACT F1).
//! Nothing here guesses: a name that does not map is `None`.

use purge_model::TraceTarget;

/// The drive table: NT device names and their drive letters.
#[derive(Debug, Clone, Default)]
pub struct DeviceMap {
    /// `(\device\harddiskvolume3 folded, "C:")`, longest device first so a prefix never wins.
    devices: Vec<(String, String)>,
}

impl DeviceMap {
    /// From `(device, drive)` pairs as `device_map()` gives them. A pair whose drive is not one letter
    /// and a colon, or whose device does not start with `\Device\`, is left out.
    #[must_use]
    pub fn new(pairs: &[(String, String)]) -> Self {
        let mut devices: Vec<(String, String)> = pairs
            .iter()
            .filter(|(device, drive)| {
                let d = drive.as_bytes();
                d.len() == 2
                    && d[0].is_ascii_alphabetic()
                    && d[1] == b':'
                    && fold(device).starts_with(r"\device\")
                    && !device.ends_with('\\')
            })
            .map(|(device, drive)| (fold(device), drive.to_ascii_uppercase()))
            .collect();
        devices.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Self { devices }
    }

    /// The DOS path of a kernel file name, or `None` if its device is not in the table. A trailing
    /// `\` is dropped (`C:\` stays).
    #[must_use]
    pub fn map(&self, kernel: &str) -> Option<String> {
        for (device, drive) in &self.devices {
            let Some(rest) = strip_prefix_folded(kernel, device) else {
                continue;
            };
            if !(rest.is_empty() || rest.starts_with('\\')) {
                continue;
            }
            let rest = rest.strip_prefix('\\').unwrap_or(rest);
            let rest = rest.strip_suffix('\\').unwrap_or(rest);
            return Some(format!("{drive}\\{rest}"));
        }
        None
    }
}

/// `s` after a prefix whose folded form is `folded` (folding goes character by character, so a
/// character that lowers to two never shifts the cut).
fn strip_prefix_folded<'a>(s: &'a str, folded: &str) -> Option<&'a str> {
    if folded.is_empty() {
        return Some(s);
    }
    let mut acc = String::new();
    for (i, c) in s.char_indices() {
        acc.extend(c.to_lowercase());
        if acc.len() >= folded.len() {
            return (acc == folded).then(|| &s[i + c.len_utf8()..]);
        }
        if !folded.starts_with(acc.as_str()) {
            return None;
        }
    }
    None
}

/// The canonical key path of a kernel registry name, or `None` for any other root.
#[must_use]
pub fn map_key(kernel: &str) -> Option<String> {
    let rest = strip_prefix_ci(kernel, r"\REGISTRY\")?;
    if let Some(r) = strip_prefix_ci(rest, "MACHINE") {
        if r.is_empty() || r.starts_with('\\') {
            return Some(format!("HKLM{r}"));
        }
    }
    if let Some(r) = strip_prefix_ci(rest, "USER") {
        if r.starts_with('\\') {
            return Some(format!("HKU{r}"));
        }
    }
    None
}

/// The direct parent of a target: the directory or key it is in. `None` for a drive root or a key
/// path without a `\`.
#[must_use]
pub fn parent(target: &TraceTarget) -> Option<TraceTarget> {
    match target {
        TraceTarget::Path { path } => {
            let cut = path.rfind('\\')?;
            if cut + 1 == path.len() {
                return None; // `C:\`
            }
            let parent = if cut == 2 { &path[..3] } else { &path[..cut] };
            Some(TraceTarget::Path {
                path: parent.to_owned(),
            })
        }
        TraceTarget::RegKey { path } => {
            let cut = path.rfind('\\')?;
            Some(TraceTarget::RegKey {
                path: path[..cut].to_owned(),
            })
        }
    }
}

/// The last part of a path (`Au_.exe` of `\Device\…\~nsu.tmp\Au_.exe`).
#[must_use]
pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// Whether `path` is `dir` or inside it (case-insensitive, on whole parts).
#[must_use]
pub fn is_within(path: &str, dir: &str) -> bool {
    let (p, d) = (fold(path), fold(dir));
    let d = d.strip_suffix('\\').unwrap_or(&d);
    p == d || p.strip_prefix(d).is_some_and(|r| r.starts_with('\\'))
}

/// The case-folded form used as a map key (Windows names are case-insensitive).
#[must_use]
pub fn fold(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// A key of a target for maps: its kind and its folded path.
#[must_use]
pub fn target_key(target: &TraceTarget) -> (bool, String) {
    (
        matches!(target, TraceTarget::RegKey { .. }),
        fold(target.path()),
    )
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> DeviceMap {
        DeviceMap::new(&[
            (r"\Device\HarddiskVolume3".into(), "C:".into()),
            (r"\Device\HarddiskVolume30".into(), "d:".into()),
            (r"\Device\Mup".into(), "Z".into()),
            (r"\??\X:".into(), "X:".into()),
        ])
    }

    #[test]
    fn devices_map_to_drives_on_whole_parts() {
        let m = map();
        for (kernel, dos) in [
            (
                r"\Device\HarddiskVolume3\Users\u\a.txt",
                Some(r"C:\Users\u\a.txt"),
            ),
            (r"\device\harddiskvolume3\Temp\", Some(r"C:\Temp")),
            (r"\Device\HarddiskVolume3", Some(r"C:\")),
            (r"\Device\HarddiskVolume3\", Some(r"C:\")),
            (r"\Device\HarddiskVolume30\x", Some(r"D:\x")),
            (r"\Device\HarddiskVolume300\x", None),
            (r"\Device\HarddiskVolume4\x", None),
            (r"\Device\Mup\server\share\x", None),
            (r"\??\C:\x", None),
            (r"\\?\C:\x", None),
            (r"C:\x", None),
            ("", None),
        ] {
            assert_eq!(m.map(kernel).as_deref(), dos, "{kernel}");
        }
        // A character whose lower case is longer never shifts the cut.
        let m = DeviceMap::new(&[("\\Device\\İ".into(), "E:".into())]);
        assert_eq!(m.map("\\Device\\İ\\a").as_deref(), Some(r"E:\a"));
    }

    #[test]
    fn registry_roots_map_and_others_do_not() {
        for (kernel, key) in [
            (r"\REGISTRY\MACHINE\SOFTWARE\A", Some(r"HKLM\SOFTWARE\A")),
            (r"\Registry\Machine\Software\A", Some(r"HKLM\Software\A")),
            (r"\REGISTRY\MACHINE", Some("HKLM")),
            (r"\REGISTRY\MACHINEX\A", None),
            (
                r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\A",
                Some(r"HKU\S-1-5-21-1-2-3-1001\Software\A"),
            ),
            (
                r"\REGISTRY\USER\S-1-5-21-1-2-3-1001_Classes\CLSID",
                Some(r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID"),
            ),
            (r"\REGISTRY\USER", None),
            (r"\REGISTRY\A\{guid}\x", None),
            (r"\REGISTRY\WC\Silo\x", None),
            (r"HKLM\SOFTWARE", None),
            ("", None),
            ("\\REGISTRY\\MACHİNE", None),
        ] {
            assert_eq!(map_key(kernel).as_deref(), key, "{kernel}");
        }
    }

    #[test]
    fn parents_are_direct() {
        let p = |s: &str| TraceTarget::Path { path: s.into() };
        let k = |s: &str| TraceTarget::RegKey { path: s.into() };
        assert_eq!(parent(&p(r"C:\a\b\c.txt")), Some(p(r"C:\a\b")));
        assert_eq!(parent(&p(r"C:\a")), Some(p(r"C:\")));
        assert_eq!(parent(&p(r"C:\")), None);
        assert_eq!(parent(&k(r"HKLM\SOFTWARE\A")), Some(k(r"HKLM\SOFTWARE")));
        assert_eq!(parent(&k(r"HKLM\SOFTWARE")), Some(k("HKLM")));
        assert_eq!(parent(&k("HKLM")), None);
        assert_eq!(file_name(r"\Device\X\~nsu.tmp\Au_.exe"), "Au_.exe");
        assert_eq!(file_name("a.exe"), "a.exe");
        assert!(is_within(
            r"C:\Program Files\App\u.exe",
            r"c:\program files\app"
        ));
        assert!(is_within(r"C:\Program Files\App", r"C:\Program Files\App\"));
        assert!(!is_within(
            r"C:\Program Files\App2\u.exe",
            r"C:\Program Files\App"
        ));
    }
}
