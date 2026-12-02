//! Operations on top-level windows of this process. Both consent renderers centre themselves on the
//! cursor's monitor, ask for the foreground and filter queued close commands.
//!
//! Nothing here takes the foreground by a trick: [`raise`] is a plain `SetForegroundWindow`, which
//! works when the UI called `AllowSetForegroundWindow` for this process, and flashes the taskbar
//! button when it does not.

use std::{cell::Cell, io, ptr::null_mut};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, GetKeyState, VK_CONTROL, VK_F4};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GA_ROOT, GetAncestor,
    GetCursorPos, GetWindowRect, GetWindowThreadProcessId, HC_ACTION, HHOOK, MSG, SC_CLOSE,
    SW_HIDE, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetForegroundWindow,
    SetWindowPos, SetWindowsHookExW, ShowWindow, UnhookWindowsHookEx, WH_GETMESSAGE, WH_KEYBOARD,
    WM_CLOSE, WM_NULL, WM_SYSCOMMAND,
};

/// A work area or a window, device px: `(left, top, right, bottom)`.
pub type Area = (i32, i32, i32, i32);

/// Top-left corner that centres a `w` x `h` window on `work` and, when it is larger than the work area,
/// keeps its top left corner (title bar and first lines) on screen.
pub fn centered(work: Area, w: i32, h: i32) -> (i32, i32) {
    let (left, top, right, bottom) = work;
    let x = left + ((right - left) - w) / 2;
    let y = top + ((bottom - top) - h) / 2;
    (x.max(left), y.max(top))
}

/// Work area of the monitor that holds the cursor, nearest monitor when it is in none.
pub fn cursor_work_area() -> Option<Area> {
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: `pt` is a valid out pointer.
    if unsafe { GetCursorPos(&mut pt) } == 0 {
        return None;
    }
    // SAFETY: plain value argument.
    let monitor = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
    if monitor.is_null() {
        return None;
    }
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` has its size set and is a valid out pointer.
    if unsafe { GetMonitorInfoW(monitor, &mut info) } == 0 {
        return None;
    }
    let w = info.rcWork;
    Some((w.left, w.top, w.right, w.bottom))
}

/// Moves window `hwnd` to the centre of `work` without resizing, restacking or activating it. False
/// when the window's rectangle cannot be read or it cannot be moved.
pub fn center_on(hwnd: isize, work: Area) -> bool {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `rect` is a valid out pointer; a stale handle just fails.
    if unsafe { GetWindowRect(hwnd as HWND, &mut rect) } == 0 {
        return false;
    }
    let (x, y) = centered(work, rect.right - rect.left, rect.bottom - rect.top);
    // SAFETY: moves a window of this process; a stale handle just fails.
    unsafe {
        SetWindowPos(
            hwnd as HWND,
            std::ptr::null_mut(),
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        ) != 0
    }
}

/// Asks for the foreground for `hwnd`, and flashes its taskbar button three times when the system
/// refuses. True when the window is in the foreground.
pub fn raise(hwnd: isize) -> bool {
    // SAFETY: plain window calls; a stale handle just fails.
    unsafe {
        if SetForegroundWindow(hwnd as HWND) != 0 {
            return true;
        }
        let info = FLASHWINFO {
            cbSize: size_of::<FLASHWINFO>() as u32,
            hwnd: hwnd as HWND,
            dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
            uCount: 3,
            dwTimeout: 0,
        };
        FlashWindowEx(&info);
    }
    false
}

/// Hides window `hwnd` at once. Call it on the thread that owns the window. For a window whose
/// thread is about to stop for good (a panic on it): what it shows is nobody's any more, and it
/// will not paint or answer again. A stale handle just fails.
pub fn hide(hwnd: isize) {
    // SAFETY: plain window call; a stale handle just fails.
    unsafe {
        ShowWindow(hwnd as HWND, SW_HIDE);
    }
}

thread_local! {
    static FILTERED_WINDOW: Cell<isize> = const { Cell::new(0) };
}

/// Blocks queued close commands for one window on its owning thread, until dropped. Direct
/// calls are unaffected, and Alt+F4 from keyboard input delivers a direct close. Keep the guard
/// tied to the window's lifetime; its hook handles are neither `Send` nor `Sync`.
pub struct QueuedCloseFilter {
    messages: HHOOK,
    keyboard: HHOOK,
}

impl QueuedCloseFilter {
    /// Installs the filter on a live window owned by the calling thread. Only one window can be
    /// filtered on a thread at a time.
    pub fn install(hwnd: isize) -> io::Result<Self> {
        // SAFETY: no arguments.
        let thread = unsafe { GetCurrentThreadId() };
        // SAFETY: no out pointer; a null or stale handle has no owner thread.
        if unsafe { GetWindowThreadProcessId(hwnd as HWND, null_mut()) } != thread {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "queued close filter needs a window on this thread",
            ));
        }
        FILTERED_WINDOW.with(|window| {
            if window.get() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a queued close filter is already installed on this thread",
                ));
            }
            // SAFETY: the callback lives in this process and the hook is confined to this thread.
            let messages = unsafe {
                SetWindowsHookExW(WH_GETMESSAGE, Some(filter_queued_close), null_mut(), thread)
            };
            if messages.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: likewise, this callback and the target thread are both in this process.
            let keyboard = unsafe {
                SetWindowsHookExW(WH_KEYBOARD, Some(close_on_alt_f4), null_mut(), thread)
            };
            if keyboard.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: we installed this hook on the current thread just above.
                unsafe { UnhookWindowsHookEx(messages) };
                return Err(error);
            }
            window.set(hwnd);
            Ok(Self { messages, keyboard })
        })
    }
}

impl Drop for QueuedCloseFilter {
    fn drop(&mut self) {
        let _ = FILTERED_WINDOW.try_with(|window| window.set(0));
        // SAFETY: this guard owns the hooks and is dropped on the installing thread.
        unsafe {
            UnhookWindowsHookEx(self.keyboard);
            UnhookWindowsHookEx(self.messages);
        }
    }
}

unsafe extern "system" fn filter_queued_close(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: for HC_ACTION, Win32 passes a writable MSG retrieved by GetMessage/PeekMessage.
        let msg = unsafe { &mut *(lparam as *mut MSG) };
        let window = FILTERED_WINDOW.try_with(Cell::get).unwrap_or(0);
        if window != 0
            && msg.hwnd as isize == window
            && (msg.message == WM_CLOSE
                || (msg.message == WM_SYSCOMMAND && msg.wParam & 0xfff0 == SC_CLOSE as WPARAM))
        {
            msg.message = WM_NULL;
            msg.wParam = 0;
            msg.lParam = 0;
        }
    }
    // SAFETY: forward the arguments to the hook chain. Windows ignores the hook-handle argument.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

const ALT_DOWN: LPARAM = 1 << 29;
const KEY_WAS_DOWN: LPARAM = 1 << 30;
const KEY_RELEASED: LPARAM = 1 << 31;

unsafe extern "system" fn close_on_alt_f4(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // DefWindowProc posts SC_CLOSE for Alt+F4 on Windows. Handle the real keystroke first:
    // WH_KEYBOARD sees keyboard input, not a WM_SYSKEYDOWN supplied via PostMessage or SendMessage.
    if code == HC_ACTION as i32
        && wparam == VK_F4 as WPARAM
        && lparam & (ALT_DOWN | KEY_WAS_DOWN | KEY_RELEASED) == ALT_DOWN
    {
        let window = FILTERED_WINDOW.try_with(Cell::get).unwrap_or(0);
        // SAFETY: these calls query the current thread's focus and keyboard state. A TaskDialog
        // has child controls with focus; the toolkit window itself has focus.
        if window != 0
            && unsafe { GetAncestor(GetFocus(), GA_ROOT) } == window as HWND
            && unsafe { GetKeyState(VK_CONTROL as i32) } >= 0
        {
            // SAFETY: this is a same-thread send to the focused window, with no pointer arguments.
            unsafe { SendMessageW(window as HWND, WM_CLOSE, 0, 0) };
            return 1;
        }
    }
    // SAFETY: forward the arguments to the hook chain. Windows ignores the hook-handle argument.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetActiveWindow, SetFocus};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, DispatchMessageW, IsWindow, PM_REMOVE, PeekMessageW,
        PostMessageW, SendMessageW, WINDOW_STYLE, WM_SYSKEYDOWN, WS_CHILD, WS_OVERLAPPEDWINDOW,
    };

    #[test]
    fn centring_on_a_work_area() {
        // A second monitor to the left, with a negative origin.
        assert_eq!(centered((-1920, 0, 0, 1040), 520, 400), (-1220, 320));
        assert_eq!(centered((0, 0, 1920, 1040), 520, 400), (700, 320));
        // Taller than the work area: the top stays on screen.
        assert_eq!(centered((0, 40, 1280, 760), 600, 1500), (340, 40));
        // Wider than the work area: the left edge stays on screen.
        assert_eq!(centered((100, 0, 900, 700), 1000, 300), (100, 200));
    }

    #[test]
    fn a_window_that_is_not_there_is_neither_moved_nor_raised() {
        assert!(!center_on(0, (0, 0, 800, 600)));
        assert!(!raise(0));
        hide(0);
    }

    pub(crate) struct HiddenWindow(pub HWND);

    impl HiddenWindow {
        pub(crate) fn new() -> Self {
            Self::create(WS_OVERLAPPEDWINDOW, null_mut())
        }

        fn create(style: WINDOW_STYLE, parent: HWND) -> Self {
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            // SAFETY: STATIC is a predefined class, and the class name is NUL-terminated.
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    style,
                    0,
                    0,
                    100,
                    100,
                    parent,
                    null_mut(),
                    null_mut(),
                    std::ptr::null(),
                )
            };
            assert!(!hwnd.is_null(), "{}", io::Error::last_os_error());
            Self(hwnd)
        }

        pub(crate) fn is_alive(&self) -> bool {
            // SAFETY: the handle came from CreateWindowExW; a destroyed handle returns false.
            unsafe { IsWindow(self.0) != 0 }
        }
    }

    impl Drop for HiddenWindow {
        fn drop(&mut self) {
            // SAFETY: the window belongs to this thread, and destroying a stale handle just fails.
            unsafe { DestroyWindow(self.0) };
        }
    }

    pub(crate) fn post_and_dispatch(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> u32 {
        let mut msg = MSG::default();
        // SAFETY: these messages have no pointer parameters; PeekMessage initializes msg on success.
        unsafe {
            assert_ne!(PostMessageW(hwnd, message, wparam, lparam), 0);
            assert_ne!(PeekMessageW(&mut msg, hwnd, message, message, PM_REMOVE), 0);
            DispatchMessageW(&msg);
        }
        msg.message
    }

    #[test]
    fn only_the_target_windows_queued_closes_are_blocked() {
        let target = HiddenWindow::new();
        let other = HiddenWindow::new();
        let filter = QueuedCloseFilter::install(target.0 as isize).unwrap();
        assert_eq!(post_and_dispatch(target.0, WM_CLOSE, 0, 0), WM_NULL);
        assert_eq!(
            post_and_dispatch(target.0, WM_SYSCOMMAND, SC_CLOSE as WPARAM | 0xf, 0),
            WM_NULL
        );
        let other_command = post_and_dispatch(target.0, WM_SYSCOMMAND, 0, 0);
        assert_eq!(other_command, WM_SYSCOMMAND);
        assert!(target.is_alive());
        assert_eq!(post_and_dispatch(other.0, WM_CLOSE, 0, 0), WM_CLOSE);
        assert!(!other.is_alive());

        drop(filter);
        assert_eq!(post_and_dispatch(target.0, WM_CLOSE, 0, 0), WM_CLOSE);
        assert!(!target.is_alive());
    }

    #[test]
    fn direct_close_and_the_default_system_close_bypass_the_queue() {
        let target = HiddenWindow::new();
        let filter = QueuedCloseFilter::install(target.0 as isize).unwrap();
        // SAFETY: this same-thread send has no pointer parameters.
        unsafe { SendMessageW(target.0, WM_CLOSE, 0, 0) };
        assert!(!target.is_alive());
        drop(filter);

        let target = HiddenWindow::new();
        let _filter = QueuedCloseFilter::install(target.0 as isize).unwrap();
        // SAFETY: this same-thread send has no pointer parameters.
        unsafe { SendMessageW(target.0, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0) };
        assert!(!target.is_alive());
    }

    #[test]
    fn alt_f4_closes_from_the_keyboard_hook_and_not_from_a_post() {
        let target = HiddenWindow::new();
        let _filter = QueuedCloseFilter::install(target.0 as isize).unwrap();
        // SAFETY: set the focus within this test thread; the window stays hidden.
        unsafe {
            SetActiveWindow(target.0);
            SetFocus(target.0);
        }
        assert_eq!(
            post_and_dispatch(target.0, WM_SYSKEYDOWN, VK_F4 as WPARAM, ALT_DOWN),
            WM_SYSKEYDOWN
        );
        assert!(target.is_alive());

        // Invoke the callback as Windows would for the first Alt+F4 key down from keyboard input.
        // SAFETY: the keyboard hook takes integer keystroke data, not a pointer.
        assert_eq!(
            unsafe { close_on_alt_f4(HC_ACTION as i32, VK_F4 as WPARAM, ALT_DOWN) },
            1
        );
        assert!(!target.is_alive());
    }

    #[test]
    fn alt_f4_closes_the_filtered_window_with_a_focused_child() {
        let target = HiddenWindow::new();
        let child = HiddenWindow::create(WS_CHILD, target.0);
        let _filter = QueuedCloseFilter::install(target.0 as isize).unwrap();
        // SAFETY: use the focus on this test thread, and model a keyboard hook key-down callback.
        unsafe {
            SetActiveWindow(target.0);
            SetFocus(child.0);
            assert_eq!(GetFocus(), child.0);
            assert_eq!(
                close_on_alt_f4(HC_ACTION as i32, VK_F4 as WPARAM, ALT_DOWN),
                1
            );
        }
        assert!(!target.is_alive());
    }
}
