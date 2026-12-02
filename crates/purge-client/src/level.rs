//! Purge's level against the desktop shell's, and its start of itself at the user's level
//! (UI-LEVEL; the decision is `purge_ui_model::level`).
//!
//! - [`facts`]: this process's token and the shell owner's (`GetShellWindow`), the same facts the
//!   medium engine's level rule compares (M3 design 3.5), read before the engine is started (the
//!   engine inherits this process's token).
//! - [`relaunch_at_user_level`]: asks the desktop shell to start this `Purge.exe` again with the
//!   same arguments plus [`RESTARTED_FLAG`], so the new copy runs with the shell's token
//!   (`purge_win::shell_exec`). Nothing else is handed over: no settings, no state; the new copy
//!   starts fresh. The caller ends this copy once it returns `Ok`.

use std::path::Path;

pub use purge_win::shell_exec::ShellExecError;
use purge_win::token;
pub use purge_win::token::TokenFacts;

/// The switch a copy started by [`relaunch_at_user_level`] carries. A copy with it never starts
/// itself again on its own, so the two can never loop.
pub const RESTARTED_FLAG: &str = "--level-restarted";

/// This process's token facts and the shell owner's (`None`: no shell window), or why they could
/// not be read.
pub fn facts() -> Result<(TokenFacts, Option<TokenFacts>), String> {
    let own = token::current_process_facts().map_err(|e| e.to_string())?;
    let shell = token::shell_owner_facts().map_err(|e| e.to_string())?;
    Ok((own, shell))
}

/// Starts this `Purge.exe` again through the desktop shell, at the shell's level, with `args`
/// (this run's arguments, without the program name) and [`RESTARTED_FLAG`], in the exe's folder.
/// `Ok` means the shell took the request.
pub fn relaunch_at_user_level(args: &[String]) -> Result<(), ShellExecError> {
    let exe = std::env::current_exe().map_err(|_| ShellExecError {
        step: "GetModuleFileName",
        hresult: 0x8000_4005,
    })?;
    let directory = exe.parent().map_or_else(|| exe.clone(), Path::to_path_buf);
    purge_win::shell_exec::shell_execute_as_desktop_user(
        &exe,
        &relaunch_parameters(args),
        &directory,
    )
}

/// The parameters of a relaunch: `args` as they were, each quoted so `CommandLineToArgvW` (and
/// Rust's `std::env::args`) reads it back unchanged, then [`RESTARTED_FLAG`] once.
pub fn relaunch_parameters(args: &[String]) -> String {
    args.iter()
        .filter(|a| a.as_str() != RESTARTED_FLAG)
        .map(|a| quote_arg(a))
        .chain(std::iter::once(RESTARTED_FLAG.to_owned()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One argument quoted by the rules `CommandLineToArgvW` reads: left as it is when it has no space,
/// tab, newline or quote and is not empty; otherwise in quotes, with each quote escaped and the
/// backslashes before a quote (or before the closing quote) doubled.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    use super::*;

    /// What `CommandLineToArgvW` makes of `exe` followed by `parameters`, without the exe.
    fn argv(parameters: &str) -> Vec<String> {
        let line: Vec<u16> = OsString::from(format!("Purge.exe {parameters}"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut n = 0i32;
        // SAFETY: a NUL-terminated line; the array is freed with LocalFree below.
        let list = unsafe { CommandLineToArgvW(line.as_ptr(), &mut n) };
        assert!(!list.is_null());
        let mut out = Vec::new();
        for k in 1..n as usize {
            // SAFETY: `k < n` entries, each NUL-terminated.
            let p = unsafe { *list.add(k) };
            let mut len = 0;
            // SAFETY: walks to the NUL of a string CommandLineToArgvW wrote.
            while unsafe { *p.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `len` units read above.
            let units = unsafe { std::slice::from_raw_parts(p, len) };
            out.push(OsString::from_wide(units).into_string().unwrap());
        }
        // SAFETY: the array CommandLineToArgvW allocated.
        unsafe { LocalFree(list.cast()) };
        out
    }

    #[test]
    fn arguments_come_back_unchanged_with_the_flag_once() {
        let args: Vec<String> = [
            "--page",
            "settings",
            "",
            "two words",
            r"C:\Program Files\x\",
            r#"say "hi""#,
            r#"a\"b"#,
            r"\\server\share\",
            "tab\there",
            RESTARTED_FLAG,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parameters = relaunch_parameters(&args);
        let mut expected: Vec<String> = args
            .iter()
            .filter(|a| a.as_str() != RESTARTED_FLAG)
            .cloned()
            .collect();
        expected.push(RESTARTED_FLAG.into());
        assert_eq!(argv(&parameters), expected, "{parameters}");
    }

    #[test]
    fn no_arguments_is_the_flag_alone() {
        assert_eq!(relaunch_parameters(&[]), RESTARTED_FLAG);
        assert_eq!(quote_arg("--sample"), "--sample");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg(r"a b\"), r#""a b\\""#);
    }

    #[test]
    fn own_facts_are_readable() {
        let (own, _shell) = facts().unwrap();
        assert!(own.user_sid.starts_with("S-1-"), "{own:?}");
    }
}
