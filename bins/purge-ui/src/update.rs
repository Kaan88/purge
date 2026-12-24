//! Updates: whether GitHub's newest release is newer than this copy, its setup downloaded and
//! checked, and that setup opened.
//!
//! The toolkit reads the manifest, compares the versions and keeps the bar's state
//! (`mdshared_app::updater`). It is not used to install: it swaps programs in the user's own
//! folder, and Purge is in Program Files, with protected trees only its setup makes. So the setup
//! itself runs, and Windows asks for administrator rights. It stops Purge when it goes on, so it
//! is never opened while an uninstall, a scan or a restore runs ([`BUSY`]).
//!
//! Nothing here starts by itself: the window queues a [`Task`], runs it on a thread and hands the
//! [`Msg`] back (`PurgeApp::pump_updates`). Sample runs, the walk and the bench look for nothing.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mdshared_app::update::{Version, verify_sha256};
use mdshared_app::updater::{self, Fetch, Offer, Stage, Updates};

/// Purge as the toolkit's updater knows it.
pub const APP: updater::App = updater::App {
    name: "Purge",
    version: env!("CARGO_PKG_VERSION"),
    manifest_url: "https://github.com/Kaan88/purge/releases/latest/download/purge-update.txt",
    // Debug builds only; the setup it names must still be this repository's release.
    manifest_env: "PURGE_UPDATE_MANIFEST",
    engine: None,
    extras: &[],
    uninstall_key: None,
};

/// What Update says while a step runs that the setup would cut off.
pub const BUSY: &str = "Purge is still working. Update again when it has finished.";

const MAX_SETUP_BYTES: u64 = 256 * 1024 * 1024;
const SETUP_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const SETUP_PREFIX: &str = "Purge-Setup-";

/// What a thread is asked to do.
#[derive(Debug)]
pub enum Task {
    /// Look for a newer version; `manual` when the user asked.
    Check { manual: bool },
    /// Download the setup and check it.
    Prepare(Box<Offer>),
    /// Open the checked setup; it waits for Windows' administrator prompt.
    Open(Setup),
}

/// What it answers.
#[derive(Debug)]
pub enum Msg {
    Checked {
        manual: bool,
        result: Result<Option<Offer>, String>,
    },
    Prepared(Result<Setup, String>),
    Opened(Result<(), String>),
}

/// The window's transport for [`Task::run`].
pub fn fetch(url: &str, max_bytes: usize, timeout: Duration) -> Result<Vec<u8>, String> {
    mdshared_fetch::fetch_file("purge", url, max_bytes, timeout)
}

impl Task {
    /// Does it; blocking, so on a thread of its own.
    pub fn run(self, fetch: Fetch) -> Msg {
        match self {
            Task::Check { manual } => Msg::Checked {
                manual,
                result: updater::check(&APP, fetch).and_then(|offer| match offer {
                    Some(offer) => setup_size(&offer).map(|_| Some(offer)),
                    None => Ok(None),
                }),
            },
            Task::Prepare(offer) => Msg::Prepared(
                updates_dir()
                    .ok_or_else(|| "LOCALAPPDATA is not set".to_string())
                    .and_then(|dir| prepare(&offer, &dir, fetch)),
            ),
            Task::Open(setup) => Msg::Opened(setup.open()),
        }
    }
}

fn setup_name(version: &Version) -> String {
    format!("{SETUP_PREFIX}{version}.exe")
}

/// The size of the setup an offer names. An offer of anything but the setup of that very release
/// is refused.
fn setup_size(offer: &Offer) -> Result<u64, String> {
    let (v, name) = (&offer.version, setup_name(&offer.version));
    if offer.app.url != format!("https://github.com/Kaan88/purge/releases/download/v{v}/{name}") {
        return Err("the release names an unexpected setup".into());
    }
    offer
        .app
        .size()
        .filter(|size| *size <= MAX_SETUP_BYTES)
        .ok_or_else(|| "the release does not say how large its setup is".into())
}

fn updates_dir() -> Option<PathBuf> {
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local
        .is_absolute()
        .then(|| local.join("Purge").join("updates"))
}

/// A downloaded and checked setup. While this lives, the file cannot be changed or replaced, so
/// what gets administrator rights is what was checked.
#[derive(Debug)]
pub struct Setup {
    path: PathBuf,
    _held: File,
}

impl Setup {
    /// Opens the setup's window, without its "This will install..." question.
    fn open(&self) -> Result<(), String> {
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        shell_open(&self.path, "/SP-", SW_SHOWNORMAL).map_err(|e| {
            const ERROR_CANCELLED: i32 = 1223;
            if e.raw_os_error() == Some(ERROR_CANCELLED) {
                "the setup was not allowed to run".into()
            } else {
                format!("the setup did not start: {e}")
            }
        })
    }
}

/// Starts the program at `path` through the shell, which asks for administrator rights when the
/// program needs them.
fn shell_open(path: &Path, arguments: &str, show: i32) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<u16>>();
    let verb = wide("open".as_ref());
    let file = wide(path.as_os_str());
    let arguments = wide(arguments.as_ref());
    let folder = wide(path.parent().unwrap_or(path).as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // The thread ends right after the call, and the window says what went wrong.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: arguments.as_ptr(),
        lpDirectory: folder.as_ptr(),
        nShow: show,
        ..Default::default()
    };
    // SAFETY: `info` has its own size, and every string in it is NUL-terminated and lives across
    // the call; the other pointers are null, which the function accepts.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Opened so that nobody else can write, rename or delete the file.
fn hold(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

fn prepare(offer: &Offer, dir: &Path, fetch: Fetch) -> Result<Setup, String> {
    let size = setup_size(offer)?;
    let good = |bytes: &[u8]| bytes.len() as u64 == size && verify_sha256(bytes, &offer.app.sha256);
    let bytes = fetch(&offer.app.url, size as usize, SETUP_TIMEOUT)?;
    if !good(&bytes) {
        return Err("the download is not the file the release describes".into());
    }
    let path = dir.join(setup_name(&offer.version));
    std::fs::create_dir_all(dir)
        .and_then(|()| File::create(&path))
        .and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all()))
        .map_err(|e| format!("the setup could not be saved: {e}"))?;
    drop(bytes);
    // Read again through the handle that now keeps others from changing it.
    let mut saved = Vec::new();
    let held = hold(&path)
        .and_then(|file| {
            (&file).take(size + 1).read_to_end(&mut saved)?;
            Ok(file)
        })
        .map_err(|e| format!("the setup could not be read: {e}"))?;
    if !good(&saved) {
        return Err("the saved setup was changed".into());
    }
    Ok(Setup { path, _held: held })
}

/// Removes the setups earlier updates left. One that still runs stays.
fn clean_up(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(SETUP_PREFIX) && name.ends_with(".exe") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The update as the window has it.
#[derive(Default)]
pub struct State {
    /// The version offered, and whether its bar shows.
    pub updates: Updates,
    checking: bool,
    tasks: Vec<Task>,
}

/// What an answer asks of the window.
#[derive(Debug, PartialEq, Eq)]
pub enum After {
    Nothing,
    Say(String),
    /// The setup is open: Purge closes, so its files are free.
    Close,
}

impl State {
    /// The window of an installed copy opened: old setups go and, when `look`, a check starts. A
    /// check that fails says nothing.
    pub fn start(&mut self, look: bool) {
        if updater::installed_files(&APP).is_none() {
            return;
        }
        if let Some(dir) = updates_dir() {
            clean_up(&dir);
        }
        if look {
            self.check(false);
        }
    }

    /// Looks for a newer version, one look at a time.
    pub fn check(&mut self, manual: bool) {
        if !self.checking {
            self.checking = true;
            self.tasks.push(Task::Check { manual });
        }
    }

    /// The bar's Update button: the setup's download, or why not.
    pub fn begin(&mut self, installed: bool, busy: bool) -> After {
        if !installed {
            return After::Say(updater::NOT_INSTALLED.into());
        }
        if busy {
            return After::Say(BUSY.into());
        }
        if let Some(offer) = self.updates.begin() {
            self.tasks.push(Task::Prepare(Box::new(offer)));
        }
        After::Nothing
    }

    /// The tasks to run, each once.
    pub fn take_tasks(&mut self) -> Vec<Task> {
        std::mem::take(&mut self.tasks)
    }

    /// Takes a thread's answer. `busy`: a step runs now that the setup would cut off.
    pub fn done(&mut self, msg: Msg, busy: bool) -> After {
        match msg {
            Msg::Checked { manual, result } => {
                self.checking = false;
                self.updates
                    .checked(&APP, manual, result)
                    .map_or(After::Nothing, After::Say)
            }
            Msg::Prepared(Ok(_)) if busy => {
                self.offer_again();
                After::Say(BUSY.into())
            }
            Msg::Prepared(Ok(setup)) => {
                self.tasks.push(Task::Open(setup));
                After::Nothing
            }
            Msg::Opened(Ok(())) => {
                // The setup can still be cancelled, so nothing says it is installed.
                self.offer_again();
                After::Close
            }
            Msg::Prepared(Err(e)) | Msg::Opened(Err(e)) => {
                let mut reason = e.clone();
                if let Some(first) = reason.get_mut(..1) {
                    first.make_ascii_uppercase();
                }
                self.updates
                    .finished(&APP, Err(e))
                    .map_or(After::Nothing, |text| {
                        After::Say(format!("{text} {reason}."))
                    })
            }
        }
    }

    fn offer_again(&mut self) {
        if let Stage::Installing(offer) = self.updates.stage().clone() {
            self.updates = Updates::default();
            self.updates.checked(&APP, false, Ok(Some(offer)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdshared_app::update::sha256_hex;

    const BODY: &[u8] = b"a setup";

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let dir =
                std::env::temp_dir().join(format!("purge-update-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Folder(dir)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// As `install/inno/write-update-manifest.ps1` writes it.
    fn manifest(version: &str, repo: &str, size: usize) -> String {
        format!(
            "manifest: 1\nversion: {version}\nnotes: Faster.\n\
             windows-x86_64.asset: Purge-Setup-{version}.exe\n\
             windows-x86_64.url: https://github.com/{repo}/releases/download/v{version}/Purge-Setup-{version}.exe\n\
             windows-x86_64.sha256: {}\nwindows-x86_64.size: {size}\n",
            sha256_hex(BODY)
        )
    }

    fn check(manifest: String) -> Result<Option<Offer>, String> {
        let task = Task::Check { manual: true };
        match task.run(&move |_, _, _| Ok(manifest.clone().into_bytes())) {
            Msg::Checked { result, .. } => result,
            other => panic!("{other:?}"),
        }
    }

    fn offer() -> Offer {
        check(manifest("99.0.0", "Kaan88/purge", BODY.len()))
            .unwrap()
            .unwrap()
    }

    fn offering() -> State {
        let mut state = State::default();
        let found = Msg::Checked {
            manual: false,
            result: Ok(Some(offer())),
        };
        assert_eq!(state.done(found, false), After::Nothing);
        state
    }

    fn setup(dir: &Folder) -> Setup {
        prepare(&offer(), &dir.0, &|_, _, _| Ok(BODY.to_vec())).unwrap()
    }

    #[test]
    fn only_the_setup_of_a_newer_release_is_offered() {
        assert_eq!(offer().version.to_string(), "99.0.0");
        assert_eq!(check(manifest(APP.version, "Kaan88/purge", 7)), Ok(None));
        assert!(check(manifest("99.0.0", "someone/purge", 7)).is_err());
        let large = MAX_SETUP_BYTES as usize + 1;
        assert!(check(manifest("99.0.0", "Kaan88/purge", large)).is_err());
        let sizeless =
            manifest("99.0.0", "Kaan88/purge", 1).replace("windows-x86_64.size: 1\n", "");
        assert!(check(sizeless).is_err());
    }

    #[test]
    fn a_wrong_download_is_never_saved() {
        let dir = Folder::new("wrong");
        for wrong in [&b"a setuq"[..], b"a setup and more", b""] {
            assert!(prepare(&offer(), &dir.0, &|_, _, _| Ok(wrong.to_vec())).is_err());
        }
        assert!(prepare(&offer(), &dir.0, &|_, _, _| Err("no network".into())).is_err());
        assert!(!dir.0.exists());
    }

    #[test]
    fn a_checked_setup_cannot_be_changed_until_it_is_let_go() {
        let dir = Folder::new("held");
        let held = setup(&dir);
        let path = dir.0.join("Purge-Setup-99.0.0.exe");
        assert!(std::fs::write(&path, b"other").is_err());
        assert!(std::fs::rename(&path, dir.0.join("moved.exe")).is_err());
        clean_up(&dir.0);
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        drop(held);
        std::fs::write(dir.0.join("notes.txt"), "kept").unwrap();
        clean_up(&dir.0);
        assert!(!path.exists() && dir.0.join("notes.txt").exists());
    }

    /// The lock of [`Setup`] must not keep the shell from starting the file.
    #[test]
    fn a_held_program_starts_through_the_shell() {
        let dir = Folder::new("start");
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("where.exe");
        std::fs::copy(r"C:\Windows\System32\where.exe", &path).unwrap();
        let _held = hold(&path).unwrap();
        const SW_HIDE: i32 = 0;
        shell_open(&path, "where.exe", SW_HIDE).unwrap();
        assert!(shell_open(&dir.0.join("missing.exe"), "", SW_HIDE).is_err());
        // The folder goes with the test: let the program end first.
        std::thread::sleep(Duration::from_millis(500));
    }

    #[test]
    fn update_downloads_once_then_opens_the_setup_and_closes_purge() {
        let dir = Folder::new("flow");
        let mut state = offering();
        assert_eq!(state.begin(true, false), After::Nothing);
        assert_eq!(state.begin(true, false), After::Nothing);
        assert!(matches!(state.take_tasks()[..], [Task::Prepare(_)]));
        let ready = Msg::Prepared(Ok(setup(&dir)));
        assert_eq!(state.done(ready, false), After::Nothing);
        assert!(matches!(state.take_tasks()[..], [Task::Open(_)]));
        assert_eq!(state.done(Msg::Opened(Ok(())), false), After::Close);
        assert!(matches!(state.updates.bar(), Some(Stage::Available(_))));
    }

    #[test]
    fn a_running_step_is_never_cut_off() {
        let dir = Folder::new("busy");
        let mut state = offering();
        assert_eq!(state.begin(true, true), After::Say(BUSY.into()));
        assert!(state.take_tasks().is_empty());
        // It began while the setup was downloading.
        state.begin(true, false);
        state.take_tasks();
        let ready = Msg::Prepared(Ok(setup(&dir)));
        assert_eq!(state.done(ready, true), After::Say(BUSY.into()));
        assert!(state.take_tasks().is_empty());
        assert!(matches!(state.updates.bar(), Some(Stage::Available(_))));
    }

    #[test]
    fn a_failure_says_why_and_offers_the_version_again() {
        let mut state = offering();
        state.begin(true, false);
        let refused = Msg::Opened(Err("the setup was not allowed to run".into()));
        let After::Say(text) = state.done(refused, false) else {
            panic!("nothing was said")
        };
        assert!(
            text.ends_with("The setup was not allowed to run."),
            "{text}"
        );
        assert!(matches!(state.updates.bar(), Some(Stage::Available(_))));
        assert_eq!(
            offering().begin(false, false),
            After::Say(updater::NOT_INSTALLED.into())
        );
    }

    #[test]
    fn only_a_look_that_was_asked_for_speaks_when_there_is_nothing() {
        let mut state = State::default();
        state.check(false);
        state.check(true);
        assert!(matches!(
            state.take_tasks()[..],
            [Task::Check { manual: false }]
        ));
        for result in [Ok(None), Err("offline".to_string())] {
            let msg = Msg::Checked {
                manual: false,
                result,
            };
            assert_eq!(state.done(msg, false), After::Nothing);
        }
        let msg = Msg::Checked {
            manual: true,
            result: Ok(None),
        };
        assert!(matches!(state.done(msg, false), After::Say(t) if t.contains("newest version")));
    }
}
