//! The Windows helper programs a child of the tree may be and still belong to the uninstall
//! (docs/M5_PLAN.md §2.3 rule c). Reviewed data: each is a program uninstallers are seen to start to
//! do part of their work (`cmd /c del`, `regsvr32 /u`, `msiexec /x`, `schtasks /delete`, …), and
//! each sits in `%SystemRoot%\System32` (or `SysWOW64`), which only administrators can write.
//!
//! A program not on this list, or the same name anywhere else, is a foreign child (T3): a browser
//! opened on a survey page, an updater, a crash reporter.

use crate::paths::{fold, is_within};

/// The helpers, as paths below `System32` / `SysWOW64`.
pub const HELPERS: &[&str] = &[
    "msiexec.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "cmd.exe",
    "reg.exe",
    "sc.exe",
    "schtasks.exe",
    "taskkill.exe",
    "icacls.exe",
    "netsh.exe",
    "wevtutil.exe",
    r"WindowsPowerShell\v1.0\powershell.exe",
    "conhost.exe",
];

/// Whether `image` (a DOS path) is one of [`HELPERS`] in `system_root`'s `System32` or `SysWOW64`.
#[must_use]
pub fn is_helper(image: &str, system_root: &str) -> bool {
    let root = system_root.strip_suffix('\\').unwrap_or(system_root);
    if root.is_empty() || !is_within(image, root) {
        return false;
    }
    let image = fold(image);
    ["System32", "SysWOW64"].iter().any(|dir| {
        HELPERS
            .iter()
            .any(|h| image == fold(&format!("{root}\\{dir}\\{h}")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_programs_in_the_system_folders() {
        let root = r"C:\Windows";
        for yes in [
            r"C:\Windows\System32\cmd.exe",
            r"c:\windows\system32\CMD.EXE",
            r"C:\Windows\SysWOW64\msiexec.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\conhost.exe",
        ] {
            assert!(is_helper(yes, root), "{yes}");
            assert!(is_helper(yes, r"C:\Windows\"), "{yes}");
        }
        for no in [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\cmd.exe",
            r"C:\Windows\System32\sub\cmd.exe",
            r"C:\Users\u\AppData\Local\Temp\cmd.exe",
            r"D:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\powershell.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Windows\System32\cmd.exe\x",
        ] {
            assert!(!is_helper(no, root), "{no}");
        }
        assert!(!is_helper(r"C:\Windows\System32\cmd.exe", ""));
    }
}
