//! Starting a program with the desktop shell's token (feature `shell`; UI-LEVEL).
//!
//! An elevated `Purge.exe` whose user is the shell's user starts itself again at that user's level
//! and ends (the medium engine runs a medium-route uninstaller only at the shell's level, M3 design
//! 3.5). Windows has no API to drop an elevated token to its linked limited half and start a process
//! with it that is not also a privileged operation, so the documented way is to ask the shell to do
//! the start: the process Explorer starts gets Explorer's token.
//!
//! [`shell_execute_as_desktop_user`] is that way, as Raymond Chen describes it ("How can I launch an
//! unelevated process from my elevated process and vice versa?", The Old New Thing, 2013-11-18):
//!
//! 1. `CoCreateInstance(CLSID_ShellWindows)` in the local server (Explorer), as `IShellWindows`;
//! 2. `FindWindowSW(CSIDL_DESKTOP, SWC_DESKTOP, SWFO_NEEDDISPATCH)`: the desktop's window, as
//!    `IDispatch`;
//! 3. `IServiceProvider::QueryService(SID_STopLevelBrowser)` → `IShellBrowser`;
//! 4. `IShellBrowser::QueryActiveShellView` → `IShellView`;
//! 5. `IShellView::GetItemObject(SVGIO_BACKGROUND)` → `IDispatch`, cast to `IShellFolderViewDual`;
//! 6. `IShellFolderViewDual::Application` → `IDispatch`, cast to `IShellDispatch2`;
//! 7. `IShellDispatch2::ShellExecute(file, parameters, directory, "", SW_SHOWNORMAL)`: Explorer starts
//!    the program.
//!
//! The calls go through the `windows` crate's typed COM interfaces (no hand-written vtables), on a
//! thread of their own that is a single-threaded apartment for its duration, as the shell requires.
//! Nothing here changes a token, enables a privilege or duplicates a handle: the start is Explorer's.
//!
//! What the caller cannot learn: `ShellExecute` through the shell's dispatch object hands back no
//! process. `Ok` means Explorer took the request; it does not prove the program started.
#![cfg(feature = "shell")]

use std::mem::ManuallyDrop;
use std::path::Path;

use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoUninitialize, IDispatch, IServiceProvider,
};
use windows::Win32::System::Variant::{VARIANT, VT_BSTR, VT_I4, VariantClear};
use windows::Win32::UI::Shell::{
    IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView, IShellWindows,
    SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellWindows,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{BSTR, Interface};

/// `CSIDL_DESKTOP`: the location `FindWindowSW` looks for.
const CSIDL_DESKTOP: i32 = 0;

/// Which step of [`shell_execute_as_desktop_user`] failed, and its `HRESULT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{step} failed (0x{hresult:08X})")]
pub struct ShellExecError {
    /// The step, in the words of the module comment (`"FindWindowSW"`, ...).
    pub step: &'static str,
    /// Its `HRESULT`, as the bits Windows reports.
    pub hresult: u32,
}

impl ShellExecError {
    fn at(step: &'static str) -> impl FnOnce(windows::core::Error) -> ShellExecError {
        move |e| ShellExecError {
            step,
            hresult: e.code().0 as u32,
        }
    }
}

/// Asks the desktop shell to start `file` with `parameters` in `directory`, so the program runs with
/// the shell's token (module comment). Blocks until Explorer has taken the request, on a thread of
/// its own.
pub fn shell_execute_as_desktop_user(
    file: &Path,
    parameters: &str,
    directory: &Path,
) -> Result<(), ShellExecError> {
    let file = file.as_os_str().to_string_lossy().into_owned();
    let parameters = parameters.to_owned();
    let directory = directory.as_os_str().to_string_lossy().into_owned();
    in_apartment(move || {
        let shell = desktop_shell()?;
        let arguments = Variant::bstr(&parameters);
        let dir = Variant::bstr(&directory);
        let verb = Variant::bstr("");
        let show = Variant::i4(SW_SHOWNORMAL.0);
        // SAFETY: a COM call on a live interface; the VARIANTs live to the end of the call and are
        // cleared by `Variant`.
        unsafe { shell.ShellExecute(&BSTR::from(file), &arguments.0, &dir.0, &verb.0, &show.0) }
            .map_err(ShellExecError::at("ShellExecute"))
    })
}

/// `E_FAIL`, for a failure that has no `HRESULT` of its own.
const E_FAIL: u32 = 0x8000_4005;

/// Runs `work` on a new thread that is a single-threaded apartment while it runs, and waits for it.
fn in_apartment<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ShellExecError> + Send + 'static,
) -> Result<T, ShellExecError> {
    std::thread::Builder::new()
        .name("purge-shell-exec".into())
        .spawn(move || {
            // SAFETY: plain call on this new thread; balanced below when it worked.
            let entered =
                unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }
                    .is_ok();
            let result = work();
            if entered {
                // SAFETY: balances this thread's successful CoInitializeEx; `work` has returned, so
                // every interface it held is released.
                unsafe { CoUninitialize() };
            }
            result
        })
        .map_err(|_| ShellExecError {
            step: "thread start",
            hresult: E_FAIL,
        })?
        .join()
        .map_err(|_| ShellExecError {
            step: "thread",
            hresult: E_FAIL,
        })?
}

/// Steps 1 to 6 of the module comment: the desktop's `IShellDispatch2`, in Explorer. Called on a
/// thread in a single-threaded apartment.
fn desktop_shell() -> Result<IShellDispatch2, ShellExecError> {
    // SAFETY (the whole block): every call is a COM method on an interface the call before
    // returned and that lives to the end of the block; the out-pointer of `FindWindowSW` is a
    // local, and the VARIANTs are owned by `Variant`, which clears them.
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)
            .map_err(ShellExecError::at("CoCreateInstance(ShellWindows)"))?;
        let location = Variant::i4(CSIDL_DESKTOP);
        let root = Variant::empty();
        let mut hwnd = 0i32;
        let desktop: IDispatch = windows
            .FindWindowSW(
                &location.0,
                &root.0,
                SWC_DESKTOP,
                &mut hwnd,
                SWFO_NEEDDISPATCH,
            )
            .map_err(ShellExecError::at("FindWindowSW"))?;
        let services: IServiceProvider = desktop
            .cast()
            .map_err(ShellExecError::at("IServiceProvider"))?;
        let browser: IShellBrowser = services
            .QueryService(&SID_STopLevelBrowser)
            .map_err(ShellExecError::at("QueryService(SID_STopLevelBrowser)"))?;
        let view: IShellView = browser
            .QueryActiveShellView()
            .map_err(ShellExecError::at("QueryActiveShellView"))?;
        let background: IDispatch = view
            .GetItemObject(SVGIO_BACKGROUND)
            .map_err(ShellExecError::at("GetItemObject(SVGIO_BACKGROUND)"))?;
        let folder_view: IShellFolderViewDual = background
            .cast()
            .map_err(ShellExecError::at("IShellFolderViewDual"))?;
        folder_view
            .Application()
            .map_err(ShellExecError::at("Application"))?
            .cast()
            .map_err(ShellExecError::at("IShellDispatch2"))
    }
}

/// A VARIANT this module made, cleared (its string freed) when dropped.
struct Variant(VARIANT);

impl Variant {
    fn empty() -> Variant {
        Variant(VARIANT::default())
    }

    fn i4(value: i32) -> Variant {
        let mut v = VARIANT::default();
        // SAFETY: a zeroed VARIANT is VT_EMPTY; setting the tag and the matching arm of the union
        // makes it a valid VT_I4.
        unsafe {
            let inner = &mut *v.Anonymous.Anonymous;
            inner.vt = VT_I4;
            inner.Anonymous.lVal = value;
        }
        Variant(v)
    }

    fn bstr(text: &str) -> Variant {
        let mut v = VARIANT::default();
        // SAFETY: as in `i4`; the BSTR is handed to the VARIANT, which owns it from here on and frees
        // it in `VariantClear` (`Drop`).
        unsafe {
            let inner = &mut *v.Anonymous.Anonymous;
            inner.vt = VT_BSTR;
            inner.Anonymous.bstrVal = ManuallyDrop::new(BSTR::from(text));
        }
        Variant(v)
    }
}

impl Drop for Variant {
    fn drop(&mut self) {
        // SAFETY: a VARIANT this module initialised (VT_EMPTY, VT_I4 or VT_BSTR it owns); after the
        // call it is VT_EMPTY again and nothing else refers to its string.
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_are_made_and_cleared() {
        let v = Variant::bstr("--level-restarted");
        // SAFETY: reading the arm `bstr` wrote.
        let (vt, text) = unsafe {
            let inner = &v.0.Anonymous.Anonymous;
            (inner.vt, inner.Anonymous.bstrVal.to_string())
        };
        assert_eq!(vt, VT_BSTR);
        assert_eq!(text, "--level-restarted");
        drop(v);
        let n = Variant::i4(5);
        // SAFETY: reading the arm `i4` wrote.
        assert_eq!(unsafe { n.0.Anonymous.Anonymous.Anonymous.lVal }, 5);
    }

    /// Steps 1 to 6 against the live desktop, without starting anything: the chain of interfaces
    /// is there. A test run without a desktop shell (a service session) has nothing to find.
    #[test]
    fn the_desktop_shell_is_found_without_starting_anything() {
        // SAFETY: plain call.
        if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetShellWindow() }.is_null() {
            println!("no shell window on this desktop");
            return;
        }
        in_apartment(|| desktop_shell().map(drop)).unwrap();
    }

    #[test]
    fn an_error_names_its_step() {
        let e = ShellExecError {
            step: "FindWindowSW",
            hresult: E_FAIL,
        };
        assert_eq!(e.to_string(), "FindWindowSW failed (0x80004005)");
    }
}
