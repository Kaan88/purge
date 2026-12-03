//! Resolve a service's configured image and live process image through filesystem handles.

use std::path::{Component, Path, PathBuf};

use crate::fs::{FileHandle, FileId};
use crate::known_folders::system_windows_dir;
use crate::secure::extended_path;

/// The executable's normalized local path and the identity returned by its file handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedImage {
    /// Plain DOS path as returned by the executable's handle, with long component names.
    pub path: String,
    /// Volume serial and file ID of the executable.
    pub id: FileId,
}

const UNRESOLVED: &str = "The service executable could not be resolved";

pub(super) fn configured(command: &str) -> Result<ResolvedImage, String> {
    let windows = system_windows_dir().map_err(|_| UNRESOLVED)?;
    resolve_command(command, &windows, plain_image)
}

pub(super) fn live(path: &Path) -> Result<ResolvedImage, String> {
    plain_image(path)?.ok_or_else(|| UNRESOLVED.into())
}

fn drive_path(raw: &str, windows: &Path) -> Option<PathBuf> {
    let raw = raw
        .strip_prefix(r"\??\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(raw);
    let expanded = [r"%SystemRoot%\", r"\SystemRoot\", r"%WINDIR%\"]
        .into_iter()
        .find_map(|prefix| {
            let (start, rest) = raw.split_at_checked(prefix.len())?;
            (start.eq_ignore_ascii_case(prefix) && !rest.starts_with(['\\', '/']))
                .then(|| windows.join(rest))
        });
    let path = expanded.unwrap_or_else(|| PathBuf::from(raw));
    let text = path.to_str()?;
    if !matches!(text.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
        || text.contains(['%', '/', '"', '\0'])
        || path.components().any(|part| matches!(part, Component::Normal(s) if s.to_str().is_none_or(|s| s.ends_with([' ', '.']))))
    {
        return None;
    }
    extended_path(&path).ok()?;
    Some(path)
}

fn resolve_command(
    command: &str,
    windows: &Path,
    mut probe: impl FnMut(&Path) -> Result<Option<ResolvedImage>, String>,
) -> Result<ResolvedImage, String> {
    let command = command.trim();
    let mut candidate = |name| -> Result<Option<ResolvedImage>, String> {
        let mut path = drive_path(name, windows).ok_or(UNRESOLVED)?;
        let exact = probe(&path)?;
        if path.extension().is_none() {
            path.set_extension("exe");
            match (exact, probe(&path)?) {
                (Some(_), Some(_)) => Err("The service executable path is ambiguous".into()),
                (exact, implicit) => Ok(exact.or(implicit)),
            }
        } else {
            Ok(exact)
        }
    };
    if let Some(quoted) = command.strip_prefix('"') {
        let (path, args) = quoted.split_once('"').ok_or(UNRESOLVED)?;
        if !args.is_empty() && !args.starts_with(char::is_whitespace) {
            return Err(UNRESOLVED.into());
        }
        return candidate(path)?.ok_or_else(|| UNRESOLVED.into());
    }

    // An unquoted command can name an executable at any whitespace boundary. Probe each
    // possible prefix, including the implicit .exe spelling, and refuse competing files.
    let name = match command.split_once('"') {
        Some((prefix, _)) if prefix.ends_with(char::is_whitespace) => prefix.trim_end(),
        Some(_) => return Err(UNRESOLVED.into()),
        None => command,
    };
    let boundaries = name
        .char_indices()
        .filter_map(|(at, c)| c.is_whitespace().then_some(at));
    let mut found = None;
    for (index, end) in boundaries.chain([name.len()]).enumerate() {
        if index == 128 {
            return Err(UNRESOLVED.into());
        }
        let prefix = name[..end].trim_end();
        if prefix.len() != end {
            continue;
        }
        if found.is_some() && drive_path(prefix, windows).is_none() {
            // A path containing a stream colon or another invalid component cannot be a larger
            // executable name. The remainder of the command is arguments.
            break;
        }
        if let Some(image) = candidate(prefix)? {
            if found.is_some() {
                return Err("The unquoted service executable path is ambiguous".into());
            }
            found = Some(image);
        }
    }
    found.ok_or_else(|| UNRESOLVED.into())
}

fn plain_image(path: &Path) -> Result<Option<ResolvedImage>, String> {
    let extended = extended_path(path).map_err(|_| UNRESOLVED)?;
    let handle = match FileHandle::open(&extended) {
        Ok(handle) => handle,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(_) => return Err(UNRESOLVED.into()),
    };
    let meta = handle.metadata().map_err(|_| UNRESOLVED)?;
    if meta.is_dir && !meta.is_reparse_point() {
        return Ok(None);
    }
    if meta.is_reparse_point()
        || meta.reparse_tag != 0
        || meta.file_id.id == [0; 16]
        || meta.file_id.id == [255; 16]
        || meta.file_id.volume_serial == 0
    {
        return Err(UNRESOLVED.into());
    }
    // OPEN_REPARSE_POINT applies to the last component only. Open each named ancestor as its
    // own last component before accepting an alias or trusting the normalized path.
    for ancestor in path
        .ancestors()
        .skip(1)
        .filter(|path| !path.as_os_str().is_empty())
    {
        let path = extended_path(ancestor).map_err(|_| UNRESOLVED)?;
        let parent = FileHandle::open(&path).map_err(|_| UNRESOLVED)?;
        if parent.reparse_tag().map_err(|_| UNRESOLVED)? != 0 {
            return Err(UNRESOLVED.into());
        }
    }
    let path = handle.final_path().map_err(|_| UNRESOLVED)?;
    let path = path.strip_prefix(r"\\?\").ok_or(UNRESOLVED)?;
    if path.contains('\u{fffd}')
        || !matches!(path.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
    {
        return Err(UNRESOLVED.into());
    }
    Ok(Some(ResolvedImage {
        path: path.into(),
        id: meta.file_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_image_aliases_resolve_by_identity_and_competing_prefixes_are_refused() {
        let windows = Path::new(r"D:\Windows");
        let canonical = r"D:\Windows\Vendor Files\service.exe";
        let id = FileId {
            id: [8; 16],
            volume_serial: 9,
        };
        let probe = |path: &Path| {
            Ok(
                matches!(path.to_str(), Some(path) if path.eq_ignore_ascii_case(canonical)
                || path == r"D:\Windows\VENDOR~1\SERVICE.EXE")
                .then(|| ResolvedImage {
                    path: canonical.into(),
                    id,
                }),
            )
        };
        for command in [
            r#""D:\windows\vendor files\SERVICE.exe" --run"#,
            r"D:\Windows\Vendor Files\service.exe -service",
            r"%SystemRoot%\Vendor Files\service.exe -service",
            r"\SystemRoot\Vendor Files\service.exe -service",
            r"\??\D:\Windows\Vendor Files\service.exe -service",
            r"D:\Windows\VENDOR~1\SERVICE.EXE -service",
        ] {
            let image = resolve_command(command, windows, probe)
                .unwrap_or_else(|e| panic!("{command}: {e}"));
            assert_eq!(image.id, id);
            assert_eq!(image.path, canonical);
        }
        assert!(
            resolve_command(r"D:\Windows\Vendor Files\service.exe", windows, |path| {
                if path == Path::new(r"D:\Windows\Vendor.exe") {
                    Ok(Some(ResolvedImage {
                        path: path.to_string_lossy().into(),
                        id: FileId { id: [6; 16], ..id },
                    }))
                } else {
                    probe(path)
                }
            })
            .unwrap_err()
            .contains("ambiguous")
        );
        assert!(resolve_command(r"%TEMP%\service.exe", windows, probe).is_err());
        assert!(resolve_command(r"\??\UNC\server\service.exe", windows, probe).is_err());
    }
}
