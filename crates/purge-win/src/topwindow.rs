//! Window placement and protection for the two consent renderers. The client window supplies
//! geometry only. Each consent window is an independent top-level window of this process.
//!
//! Nothing here takes the foreground by a trick: [`raise`] is a plain `SetForegroundWindow`, which
//! works when the UI called `AllowSetForegroundWindow` for this process, and flashes the taskbar
//! button when it does not.

use std::{
    cell::Cell,
    io,
    ptr::{null, null_mut},
    sync::Mutex,
};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
    MonitorFromRect, MonitorFromWindow,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, GetKeyState, VK_CONTROL, VK_F4};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CWPSTRUCT, CallNextHookEx, CreateWindowExW, DestroyWindow, EnumChildWindows, EnumWindows,
    FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FindWindowExW, FlashWindowEx, GA_PARENT, GA_ROOT,
    GW_OWNER, GWL_EXSTYLE, GetAncestor, GetCursorPos, GetWindow, GetWindowLongW, GetWindowRect,
    GetWindowThreadProcessId, HC_ACTION, HCBT_CREATEWND, HHOOK, HOOKPROC, HWND_MESSAGE,
    ISMEX_NOSEND, InSendMessageEx, IsIconic, IsWindowVisible, MSG, SC_CLOSE, SMTO_ABORTIFHUNG,
    SMTO_BLOCK, SW_HIDE, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SendMessageTimeoutW,
    SendMessageW, SetForegroundWindow, SetWindowPos, SetWindowsHookExW, ShowWindow,
    UnhookWindowsHookEx, WH_CALLWNDPROC, WH_CBT, WH_GETMESSAGE, WH_KEYBOARD, WINDOWS_HOOK_ID,
    WM_CLOSE, WM_NCDESTROY, WM_NULL, WM_SYSCOMMAND, WS_EX_TOOLWINDOW,
};
use windows_sys::core::BOOL;

/// A work area or a window, device px: `(left, top, right, bottom)`.
pub type Area = (i32, i32, i32, i32);

/// Centre on the anchor and keep the whole window in the work area where it fits. An oversized
/// axis starts at the work-area edge so the title bar and first lines remain on screen.
fn centered(anchor: Area, work: Area, (w, h): (i32, i32)) -> (i32, i32) {
    fn axis(start: i32, end: i32, work_start: i32, work_end: i32, size: i32) -> i32 {
        let ideal = (i64::from(start) + i64::from(end) - i64::from(size)).div_euclid(2);
        let lo = i64::from(work_start);
        let hi = (i64::from(work_end) - i64::from(size)).max(lo);
        ideal.clamp(lo, hi) as i32
    }
    (
        axis(anchor.0, anchor.2, work.0, work.2, w),
        axis(anchor.1, anchor.3, work.1, work.3, h),
    )
}

fn work_area(monitor: HMONITOR) -> Option<Area> {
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

fn window_rect(hwnd: HWND) -> Option<Area> {
    let mut rect = RECT::default();
    // SAFETY: `rect` is a valid out pointer; a stale handle just fails.
    (unsafe { GetWindowRect(hwnd, &mut rect) } != 0).then_some((
        rect.left,
        rect.top,
        rect.right,
        rect.bottom,
    ))
}

fn is_cloaked(hwnd: HWND) -> bool {
    let mut flags = 0u32;
    // SAFETY: DWMWA_CLOAKED writes a DWORD, and `flags` is valid writable storage for it.
    let result = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut flags as *mut u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    result >= 0 && flags != 0
}

#[derive(Clone, Copy)]
struct Candidate {
    pid: u32,
    visible: bool,
    owned: bool,
    minimized: bool,
    tool: bool,
    cloaked: bool,
    bounds: Area,
}

impl Candidate {
    fn score(self, client_pid: u32) -> Option<u64> {
        let (left, top, right, bottom) = self.bounds;
        (self.pid == client_pid
            && self.visible
            && !self.owned
            && !self.minimized
            && !self.tool
            && !self.cloaked
            && right > left
            && bottom > top)
            .then(|| {
                let width = (i64::from(right) - i64::from(left)) as u64;
                let height = (i64::from(bottom) - i64::from(top)) as u64;
                width * height
            })
    }
}

fn keep_largest<T>(largest: &mut Option<(T, u64)>, candidate: T, score: u64) {
    if largest.as_ref().is_none_or(|(_, best)| score > *best) {
        *largest = Some((candidate, score));
    }
}

fn client_window(client_pid: u32) -> Option<(HWND, Area)> {
    struct Search {
        client_pid: u32,
        largest: Option<((HWND, Area), u64)>,
    }

    unsafe extern "system" fn visit(hwnd: HWND, data: LPARAM) -> BOOL {
        // SAFETY: EnumWindows is synchronous and passes our live Search pointer back to us.
        let search = unsafe { &mut *(data as *mut Search) };
        let mut pid = 0;
        // SAFETY: system-provided handle and a valid out pointer.
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid == search.client_pid
            && let Some(bounds) = window_rect(hwnd)
        {
            // SAFETY: queries of Win32 window metadata; no messages are sent to the client.
            let candidate = unsafe {
                Candidate {
                    pid,
                    visible: IsWindowVisible(hwnd) != 0,
                    owned: !GetWindow(hwnd, GW_OWNER).is_null(),
                    minimized: IsIconic(hwnd) != 0,
                    // Winit marks its invisible event target WS_VISIBLE so it gets WM_PAINT.
                    tool: GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW != 0,
                    cloaked: is_cloaked(hwnd),
                    bounds,
                }
            };
            if let Some(score) = candidate.score(search.client_pid) {
                keep_largest(&mut search.largest, (hwnd, bounds), score);
            }
        }
        1
    }

    let mut search = Search {
        client_pid,
        largest: None,
    };
    // SAFETY: the callback and stack context are valid throughout this synchronous enumeration.
    if unsafe { EnumWindows(Some(visit), (&mut search as *mut Search) as LPARAM) } == 0 {
        return None;
    }
    search.largest.map(|(window, _)| window)
}

/// The monitor that currently holds a window, or its nearest monitor if it is off-screen.
pub fn window_monitor(hwnd: isize) -> HMONITOR {
    // SAFETY: a plain query; an invalid window handle yields a null monitor.
    unsafe { MonitorFromWindow(hwnd as HWND, MONITOR_DEFAULTTONEAREST) }
}

/// The anchor and work area for one prompt, in device pixels on a per-monitor-DPI-aware thread.
#[derive(Clone, Copy)]
pub struct Placement {
    anchor: Area,
    work: Area,
    monitor: HMONITOR,
}

impl Placement {
    /// Finds the largest eligible window of the verified pipe client. Without one, uses the
    /// cursor's monitor (or the primary monitor if the cursor is inaccessible).
    pub fn for_client(client_pid: Option<u32>) -> Option<Self> {
        if let Some((_, anchor)) = client_pid.and_then(client_window) {
            let (left, top, right, bottom) = anchor;
            let rect = RECT {
                left,
                top,
                right,
                bottom,
            };
            // SAFETY: `rect` is a valid input. Use the same snapshot for the monitor and anchor.
            let monitor = unsafe { MonitorFromRect(&rect, MONITOR_DEFAULTTONEAREST) };
            if let Some(work) = work_area(monitor) {
                return Some(Self {
                    anchor,
                    work,
                    monitor,
                });
            }
        }
        let mut point = POINT::default();
        // SAFETY: valid out pointer and plain monitor query. (0, 0) is on the primary monitor.
        let monitor = unsafe {
            if GetCursorPos(&mut point) == 0 {
                point = POINT::default();
            }
            MonitorFromPoint(point, MONITOR_DEFAULTTONEAREST)
        };
        let work = work_area(monitor)?;
        Some(Self {
            anchor: work,
            work,
            monitor,
        })
    }

    /// Work-area height in device pixels.
    pub fn work_height(self) -> i32 {
        self.work.3 - self.work.1
    }

    /// Before sizing the hidden toolkit window, put it on the destination monitor so winit
    /// handles any DPI transition. Its DPI handler can resize and reposition it synchronously.
    pub fn prepare_hidden(self, hwnd: isize) -> bool {
        if window_monitor(hwnd) == self.monitor {
            return true;
        }
        let Some((left, top, right, bottom)) = window_rect(hwnd as HWND) else {
            return false;
        };
        let size = (right - left, bottom - top);
        set_position(
            hwnd,
            centered(self.work, self.work, size),
            (0, 0),
            SWP_NOSIZE,
        )
    }

    /// Positions and sizes the broker's own window in one call using its final physical size.
    pub fn size_and_center(self, hwnd: isize, size: (i32, i32)) -> bool {
        set_position(hwnd, centered(self.anchor, self.work, size), size, 0)
    }

    /// Centres an already sized native dialog. A monitor change can cause Windows to resize it
    /// during the move, so read back the resulting bounds and correct the position if needed.
    pub(crate) fn center_window(self, hwnd: isize) {
        for _ in 0..2 {
            let Some((left, top, right, bottom)) = window_rect(hwnd as HWND) else {
                return;
            };
            let size = (right - left, bottom - top);
            let position = centered(self.anchor, self.work, size);
            if position == (left, top) || !set_position(hwnd, position, (0, 0), SWP_NOSIZE) {
                return;
            }
        }
    }
}

fn set_position(hwnd: isize, (x, y): (i32, i32), (w, h): (i32, i32), flags: u32) -> bool {
    // SAFETY: moves only the caller's own dialog window. A stale handle fails.
    unsafe {
        SetWindowPos(
            hwnd as HWND,
            null_mut(),
            x,
            y,
            w,
            h,
            flags | SWP_NOZORDER | SWP_NOACTIVATE,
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

/// Guards the consent window's dedicated thread against queued and cross-thread close commands.
/// An actual Alt+F4 keystroke sends a close on the owning thread. Drop the guard on that thread.
pub struct ConsentCloseGuard {
    _keyboard: ThreadHook,
    thread: WindowThreadGuard,
    companion: Option<WindowThreadGuard>,
}

impl ConsentCloseGuard {
    /// Installs for every window on the calling thread, with Alt+F4 routed to `hwnd`.
    pub fn install(hwnd: isize) -> io::Result<Self> {
        // SAFETY: no out pointer; a stale handle has no owner thread.
        if unsafe { GetWindowThreadProcessId(hwnd as HWND, null_mut()) != GetCurrentThreadId() } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "consent close guard needs a window on this thread",
            ));
        }
        FILTERED_WINDOW.with(|window| {
            if window.get() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a consent close guard is already installed on this thread",
                ));
            }
            let thread = WindowThreadGuard::install(hwnd as HWND)?;
            let keyboard = ThreadHook::install(thread.owner, WH_KEYBOARD, Some(close_on_alt_f4))?;
            window.set(hwnd);
            Ok(Self {
                _keyboard: keyboard,
                thread,
                companion: None,
            })
        })
    }

    /// Also protects the toolkit's dedicated contrast watcher, which has a separate message loop.
    pub fn protect_companion(&mut self, class: &str) -> io::Result<()> {
        if self.companion.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let class: Vec<u16> = class.encode_utf16().chain(Some(0)).collect();
        let mut hwnd = null_mut();
        loop {
            // SAFETY: the class is NUL terminated; only the class and our PID are considered.
            hwnd = unsafe { FindWindowExW(null_mut(), hwnd, class.as_ptr(), null()) };
            if hwnd.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "consent companion window",
                ));
            }
            let mut pid = 0;
            // SAFETY: `pid` is writable. A vanished window leaves it unequal to our PID.
            let thread = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid == unsafe { GetCurrentProcessId() } {
                if thread != self.thread.owner {
                    self.companion = Some(WindowThreadGuard::install(hwnd)?);
                }
                return Ok(());
            }
        }
    }
}

impl Drop for ConsentCloseGuard {
    fn drop(&mut self) {
        let _ = FILTERED_WINDOW.try_with(|window| window.set(0));
    }
}

struct ThreadHook(HHOOK);

impl ThreadHook {
    fn install(thread: u32, kind: WINDOWS_HOOK_ID, proc: HOOKPROC) -> io::Result<Self> {
        // SAFETY: our static callback and the target thread are both in this process.
        let hook = unsafe { SetWindowsHookExW(kind, proc, null_mut(), thread) };
        if hook.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(hook))
        }
    }
}

impl Drop for ThreadHook {
    fn drop(&mut self) {
        // SAFETY: this guard owns the hook. HHOOK is a raw pointer, making the guard !Send and
        // !Sync; its installer also owns the decision to tear it down.
        unsafe { UnhookWindowsHookEx(self.0) };
    }
}

struct WindowThreadGuard {
    anchor: HWND,
    owner: u32,
    creation: Option<ThreadHook>,
    _queue: ThreadHook,
}

impl WindowThreadGuard {
    fn install(anchor: HWND) -> io::Result<Self> {
        let mut pid = 0;
        // SAFETY: the output is writable and a stale anchor has no owner.
        let owner = unsafe { GetWindowThreadProcessId(anchor, &mut pid) };
        if owner == 0 || pid != unsafe { GetCurrentProcessId() } {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let guard = Self {
            anchor,
            owner,
            _queue: ThreadHook::install(owner, WH_GETMESSAGE, Some(filter_queued_close))?,
            creation: Some(ThreadHook::install(owner, WH_CBT, Some(guard_new_window))?),
        };
        guard.sweep(true)?;
        Ok(guard)
    }

    fn sweep(&self, install: bool) -> io::Result<()> {
        // SAFETY: no arguments.
        let ok = if self.owner == unsafe { GetCurrentThreadId() } {
            subclass_thread_windows(install)
        } else {
            sweep_companion(self.anchor, self.owner, install)?
        };
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(
                "could not subclass consent thread windows",
            ))
        }
    }
}

impl Drop for WindowThreadGuard {
    fn drop(&mut self) {
        // Unhook creation first so detaching can't be followed by a new subclass on this thread.
        drop(self.creation.take());
        let _ = self.sweep(false);
    }
}

// SetWindowSubclass is thread-affine. Ask the already-running companion's own thread to do
// the same sweep, using a temporary hook and a no-op message. No pointer is passed in the message.
struct CompanionSweep {
    anchor: isize,
    install: bool,
    result: Option<bool>,
}
static COMPANION_SWEEP: Mutex<Option<CompanionSweep>> = Mutex::new(None);

fn sweep_companion(anchor: HWND, owner: u32, install: bool) -> io::Result<bool> {
    {
        let mut pending = COMPANION_SWEEP
            .lock()
            .map_err(|_| io::Error::other("companion sweep lock"))?;
        if pending.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        *pending = Some(CompanionSweep {
            anchor: anchor as isize,
            install,
            result: None,
        });
    }
    let hook = ThreadHook::install(owner, WH_CALLWNDPROC, Some(companion_sweep_proc));
    if hook.is_ok() {
        // SAFETY: scalar WM_NULL to the in-process companion. The caller does not hold the lock.
        unsafe {
            SendMessageTimeoutW(
                anchor,
                WM_NULL,
                0,
                0,
                SMTO_BLOCK | SMTO_ABORTIFHUNG,
                2_000,
                null_mut(),
            )
        };
    }
    let sweep = COMPANION_SWEEP
        .lock()
        .map_err(|_| io::Error::other("companion sweep lock"))?
        .take();
    let _hook = hook?;
    sweep
        .and_then(|s| s.result)
        .ok_or_else(|| io::Error::other("consent companion did not answer"))
}

unsafe extern "system" fn companion_sweep_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: for HC_ACTION Windows passes a CWPSTRUCT valid for this call.
        let msg = unsafe { &*(lparam as *const CWPSTRUCT) };
        if msg.message == WM_NULL
            && let Ok(mut pending) = COMPANION_SWEEP.try_lock()
            && let Some(sweep) = pending.as_mut()
            && sweep.anchor == msg.hwnd as isize
            && sweep.result.is_none()
        {
            sweep.result = Some(subclass_thread_windows(sweep.install));
        }
    }
    // SAFETY: pass through to the next hook.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

struct SubclassSweep {
    thread: u32,
    install: bool,
    ok: bool,
}

fn subclass_thread_windows(install: bool) -> bool {
    let mut sweep = SubclassSweep {
        // SAFETY: no arguments.
        thread: unsafe { GetCurrentThreadId() },
        install,
        ok: true,
    };
    let context = (&mut sweep as *mut SubclassSweep) as LPARAM;
    // Visit all desktop roots, including children parented to a window on a different thread.
    // SAFETY: enumeration is synchronous and `context` lives for both callbacks.
    if unsafe { EnumWindows(Some(visit_root), context) } == 0 {
        sweep.ok = false;
    }
    let complete = enum_message_windows(|hwnd| {
        // SAFETY: the enumeration is synchronous and `context` belongs to this sweep.
        unsafe { visit_window(hwnd, context) };
    });
    complete && sweep.ok
}

/// `HWND_MESSAGE` is a pseudo-handle; neither it nor `EnumThreadWindows` enumerates
/// message-only windows. Keep a window of our own alive to get the real parent HWND. Win32's
/// `EnumChildWindows` walk skips destroyed entries without relying on a surviving cursor;
/// the creation hook already covers windows made after the walk starts.
fn enum_message_windows<F: FnMut(HWND)>(visit: F) -> bool {
    struct Walk<F> {
        anchor: HWND,
        saw_anchor: bool,
        visit: F,
    }

    unsafe extern "system" fn next<F: FnMut(HWND)>(hwnd: HWND, context: LPARAM) -> BOOL {
        // SAFETY: EnumChildWindows calls back synchronously with the live Walk.
        let walk = unsafe { &mut *(context as *mut Walk<F>) };
        if hwnd == walk.anchor {
            walk.saw_anchor = true;
        } else {
            (walk.visit)(hwnd);
        }
        1
    }

    let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
    // SAFETY: STATIC is a predefined class; this window belongs to the calling thread.
    let anchor = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            null_mut(),
            null(),
        )
    };
    if anchor.is_null() {
        return false;
    }
    let mut walk = Walk {
        anchor,
        saw_anchor: false,
        visit,
    };
    // SAFETY: the anchor stays live until enumeration returns; Walk is borrowed only by the
    // synchronous callback. Require it to see the anchor since EnumChildWindows has no useful
    // success return. A missing parent or incomplete setup must fail closed.
    unsafe {
        let parent = GetAncestor(anchor, GA_PARENT);
        if !parent.is_null() {
            EnumChildWindows(
                parent,
                Some(next::<F>),
                (&mut walk as *mut Walk<F>) as LPARAM,
            );
        }
        DestroyWindow(anchor);
    }
    walk.saw_anchor
}

unsafe extern "system" fn visit_root(hwnd: HWND, context: LPARAM) -> BOOL {
    // SAFETY: context is the caller's live sweep. `visit_window` returns before child enumeration.
    unsafe {
        visit_window(hwnd, context);
        EnumChildWindows(hwnd, Some(visit_window), context);
    }
    1
}

unsafe extern "system" fn visit_window(hwnd: HWND, context: LPARAM) -> BOOL {
    // SAFETY: the enumeration is synchronous; no other callback is borrowing this sweep.
    let sweep = unsafe { &mut *(context as *mut SubclassSweep) };
    // SAFETY: restrict subclass operations to windows owned by the calling thread.
    if unsafe { GetWindowThreadProcessId(hwnd, null_mut()) } == sweep.thread {
        if sweep.install {
            sweep.ok &= unsafe { SetWindowSubclass(hwnd, Some(guard_sent_close), 0, 0) } != 0;
        } else {
            unsafe { RemoveWindowSubclass(hwnd, Some(guard_sent_close), 0) };
        }
    }
    1
}

unsafe extern "system" fn guard_new_window(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // HCBT_CREATEWND supplies this thread's new HWND before WM_NCCREATE. If subclassing fails,
    // veto the creation rather than introducing an unguarded window.
    // SAFETY: HCBT_CREATEWND on this thread supplies a live handle owned by this thread.
    if code == HCBT_CREATEWND as i32
        && unsafe { SetWindowSubclass(wparam as HWND, Some(guard_sent_close), 0, 0) } == 0
    {
        return 1;
    }
    // SAFETY: pass through to the next hook.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

fn is_close(message: u32, wparam: WPARAM) -> bool {
    message == WM_CLOSE || (message == WM_SYSCOMMAND && wparam & 0xfff0 == SC_CLOSE as WPARAM)
}

unsafe extern "system" fn guard_sent_close(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _data: usize,
) -> LRESULT {
    // SAFETY: the reserved argument is NULL. Only Win32's cross-thread send context is consulted.
    if is_close(message, wparam) && unsafe { InSendMessageEx(null()) } != ISMEX_NOSEND {
        return 0;
    }
    // SAFETY: the callback and all subclass operations run on the HWND's own thread.
    unsafe {
        if message == WM_NCDESTROY {
            RemoveWindowSubclass(hwnd, Some(guard_sent_close), id);
        }
        DefSubclassProc(hwnd, message, wparam, lparam)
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
        // SAFETY: thread messages have no HWND and their owner query returns zero.
        if is_close(msg.message, msg.wParam)
            && unsafe { GetWindowThreadProcessId(msg.hwnd, null_mut()) == GetCurrentThreadId() }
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
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, CreateDesktopW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS,
        DESKTOP_WRITEOBJECTS, GetThreadDesktop, HDESK, SetThreadDesktop,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetActiveWindow, SetFocus};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, IsWindow, PM_REMOVE,
        PeekMessageW, PostMessageW, PostThreadMessageW, SW_SHOWMINNOACTIVE, SendMessageCallbackW,
        SendMessageW, SendNotifyMessageW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_QUIT,
        WM_SYSKEYDOWN, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_VISIBLE,
    };

    #[test]
    fn centring_on_a_work_area() {
        // A second monitor to the left, with a negative origin.
        let work = (-1920, 0, 0, 1040);
        assert_eq!(centered(work, work, (520, 400)), (-1220, 320));
    }

    #[test]
    fn centring_over_the_client_window() {
        assert_eq!(
            centered((200, 140, 1000, 740), (0, 40, 1280, 800), (520, 400)),
            (340, 240)
        );
    }

    #[test]
    fn clamping_to_the_right_and_bottom_of_the_work_area() {
        assert_eq!(
            centered((900, 540, 1380, 940), (0, 40, 1280, 760), (520, 400)),
            (760, 360)
        );
    }

    #[test]
    fn clamping_a_client_window_off_screen_left() {
        assert_eq!(
            centered((-900, 100, -200, 700), (0, 40, 1280, 760), (520, 400)),
            (0, 200)
        );
    }

    #[test]
    fn a_tall_dialog_starts_at_the_top_of_the_work_area() {
        let work = (0, 40, 1280, 760);
        assert_eq!(centered(work, work, (600, 1500)), (340, 40));
    }

    #[test]
    fn a_wide_dialog_starts_at_the_left_of_the_work_area() {
        let work = (100, 0, 900, 700);
        assert_eq!(centered(work, work, (1000, 300)), (100, 200));
    }

    #[test]
    fn an_oversized_x_axis_clamps_while_y_still_centres_on_the_client() {
        assert_eq!(
            centered((450, 120, 850, 440), (100, 40, 900, 700), (1100, 160)),
            (100, 200)
        );
    }

    #[test]
    fn odd_offsets_round_toward_the_negative_origin() {
        assert_eq!(
            centered((-1601, -901, -1000, -300), (-1920, -1080, 0, 0), (400, 300)),
            (-1501, -751)
        );
    }

    #[test]
    fn the_client_window_score_excludes_ineligible_windows() {
        let small = Candidate {
            pid: 42,
            visible: true,
            owned: false,
            minimized: false,
            tool: false,
            cloaked: false,
            bounds: (0, 0, 400, 200),
        };
        let large = Candidate {
            bounds: (-600, 0, 0, 400),
            ..small
        };
        assert!(large.score(42) > small.score(42));
        for ineligible in [
            Candidate { pid: 43, ..large },
            Candidate {
                visible: false,
                ..large
            },
            Candidate {
                owned: true,
                ..large
            },
            Candidate {
                minimized: true,
                ..large
            },
            Candidate {
                tool: true,
                ..large
            },
            Candidate {
                cloaked: true,
                ..large
            },
            Candidate {
                bounds: (0, 0, 0, 1),
                ..large
            },
        ] {
            assert_eq!(ineligible.score(42), None);
        }
    }

    #[test]
    fn the_largest_window_wins_with_the_first_window_breaking_ties() {
        let small = ("small", 10);
        let large = ("large", 20);
        let tie = ("tie", 20);
        for (windows, winner) in [
            ([small, large, tie], large),
            ([large, small, tie], large),
            ([tie, large, small], tie),
        ] {
            let largest = windows
                .into_iter()
                .fold(None, |mut largest, (window, score)| {
                    keep_largest(&mut largest, window, score);
                    largest
                });
            assert_eq!(largest, Some(winner));
        }
    }

    #[test]
    fn a_missing_client_or_ineligible_pid_anchors_to_the_monitor_work_area() {
        let nonexistent = u32::MAX;
        assert!(client_window(nonexistent).is_none());
        for pid in [None, Some(nonexistent)] {
            let placement = Placement::for_client(pid).expect("cursor or primary monitor");
            assert_eq!(placement.anchor, placement.work);
            assert_eq!(Some(placement.work), work_area(placement.monitor));
        }
    }

    #[test]
    fn selects_the_largest_eligible_window_on_a_private_desktop() {
        let result = thread::spawn(|| -> io::Result<()> {
            struct Desktop {
                private: HDESK,
                previous: HDESK,
            }
            impl Drop for Desktop {
                fn drop(&mut self) {
                    // SAFETY: all test HWNDs have been destroyed. Restore the thread's former
                    // desktop, then close the handle owned by this fixture.
                    unsafe {
                        SetThreadDesktop(self.previous);
                        CloseDesktop(self.private);
                    }
                }
            }

            // SAFETY: simple queries of the current thread and process, before making any HWNDs.
            let (pid, tid, previous) = unsafe {
                let tid = GetCurrentThreadId();
                (GetCurrentProcessId(), tid, GetThreadDesktop(tid))
            };
            if previous.is_null() {
                return Err(io::Error::last_os_error());
            }
            let name: Vec<u16> = format!("PurgeWindowSelection-{pid}-{tid}\0")
                .encode_utf16()
                .collect();
            // SAFETY: all pointers are null or valid for the duration of the call. The fixture
            // only makes windows after joining this new desktop, which is never made the input desktop.
            let private = unsafe {
                CreateDesktopW(
                    name.as_ptr(),
                    null(),
                    null(),
                    0,
                    DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS,
                    null(),
                )
            };
            if private.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _desktop = Desktop { private, previous };
            // SAFETY: valid desktop handle and no windows or hooks on this thread yet.
            if unsafe { SetThreadDesktop(private) } == 0 {
                return Err(io::Error::last_os_error());
            }

            let owner = HiddenWindow::new();
            let tool = HiddenWindow::with_size(
                WS_POPUP | WS_VISIBLE,
                WS_EX_TOOLWINDOW,
                null_mut(),
                (640, 480),
            );
            let owned = HiddenWindow::with_size(WS_POPUP | WS_VISIBLE, 0, owner.0, (640, 480));
            let minimized = HiddenWindow::with_size(
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                0,
                null_mut(),
                (640, 480),
            );
            // SAFETY: all three windows belong to this private desktop and the current thread.
            unsafe {
                ShowWindow(minimized.0, SW_SHOWMINNOACTIVE);
                assert_ne!(IsIconic(minimized.0), 0);
                for window in [&tool, &owned, &minimized] {
                    assert_ne!(IsWindowVisible(window.0), 0);
                }
            }
            assert!(client_window(pid).is_none());
            let small = HiddenWindow::with_size(WS_POPUP | WS_VISIBLE, 0, null_mut(), (200, 160));
            assert_eq!(client_window(pid).map(|(hwnd, _)| hwnd), Some(small.0));
            let large = HiddenWindow::with_size(WS_POPUP | WS_VISIBLE, 0, null_mut(), (480, 360));
            assert_eq!(client_window(pid).map(|(hwnd, _)| hwnd), Some(large.0));
            Ok(())
        })
        .join()
        .unwrap();
        if let Err(error) = result {
            eprintln!("skipping window selection fixture: cannot use a private desktop ({error})");
        }
    }

    #[test]
    fn a_window_that_is_not_there_is_neither_moved_nor_raised() {
        assert!(!set_position(0, (0, 0), (800, 600), 0));
        assert!(!raise(0));
        hide(0);
    }

    #[test]
    fn message_only_walk_continues_after_the_current_window_is_destroyed() {
        let first = HiddenWindow::create(0, HWND_MESSAGE);
        let second = HiddenWindow::create(0, HWND_MESSAGE);
        let mut destroyed = false;
        let mut saw_survivor = false;
        let complete = enum_message_windows(|hwnd| {
            if hwnd == first.0 || hwnd == second.0 {
                if destroyed {
                    saw_survivor = true;
                } else {
                    // SAFETY: this fixture window belongs to the enumerating thread.
                    destroyed = unsafe { DestroyWindow(hwnd) } != 0;
                }
            }
        });
        assert!(complete && destroyed && saw_survivor);
    }

    pub(crate) struct HiddenWindow(pub HWND);

    impl HiddenWindow {
        pub(crate) fn new() -> Self {
            Self::create(WS_OVERLAPPEDWINDOW, null_mut())
        }

        fn create(style: WINDOW_STYLE, parent: HWND) -> Self {
            Self::with_size(style, 0, parent, (100, 100))
        }

        fn with_size(
            style: WINDOW_STYLE,
            ex_style: WINDOW_EX_STYLE,
            parent: HWND,
            (w, h): (i32, i32),
        ) -> Self {
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            // SAFETY: STATIC is a predefined class, and the class name is NUL-terminated.
            let hwnd = unsafe {
                CreateWindowExW(
                    ex_style,
                    class.as_ptr(),
                    std::ptr::null(),
                    style,
                    0,
                    0,
                    w,
                    h,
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
    fn queued_closes_are_blocked_for_the_whole_thread_until_drop() {
        let target = HiddenWindow::new();
        let other = HiddenWindow::new();
        let filter = ConsentCloseGuard::install(target.0 as isize).unwrap();
        let child = HiddenWindow::create(WS_CHILD, target.0);
        let message_only = HiddenWindow::create(0, HWND_MESSAGE);
        assert_eq!(post_and_dispatch(target.0, WM_CLOSE, 0, 0), WM_NULL);
        assert_eq!(
            post_and_dispatch(target.0, WM_SYSCOMMAND, SC_CLOSE as WPARAM | 0xf, 0),
            WM_NULL
        );
        let other_command = post_and_dispatch(target.0, WM_SYSCOMMAND, 0, 0);
        assert_eq!(other_command, WM_SYSCOMMAND);
        assert!(target.is_alive());
        assert_eq!(post_and_dispatch(other.0, WM_CLOSE, 0, 0), WM_NULL);
        assert_eq!(post_and_dispatch(child.0, WM_CLOSE, 0, 0), WM_NULL);
        assert_eq!(post_and_dispatch(message_only.0, WM_CLOSE, 0, 0), WM_NULL);
        assert!(other.is_alive());

        drop(filter);
        assert_eq!(post_and_dispatch(target.0, WM_CLOSE, 0, 0), WM_CLOSE);
        assert!(!target.is_alive());
    }

    #[test]
    fn same_thread_close_and_default_system_close_still_work() {
        let target = HiddenWindow::new();
        let filter = ConsentCloseGuard::install(target.0 as isize).unwrap();
        // SAFETY: this same-thread send has no pointer parameters.
        unsafe { SendMessageW(target.0, WM_CLOSE, 0, 0) };
        assert!(!target.is_alive());
        drop(filter);

        let target = HiddenWindow::new();
        let _filter = ConsentCloseGuard::install(target.0 as isize).unwrap();
        // SAFETY: this same-thread send has no pointer parameters.
        unsafe { SendMessageW(target.0, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0) };
        assert!(!target.is_alive());
    }

    #[test]
    fn cross_thread_sends_leave_existing_and_new_windows_alive() {
        let target = HiddenWindow::new();
        let sibling = HiddenWindow::new();
        let message_only = HiddenWindow::create(0, HWND_MESSAGE);
        let _guard = ConsentCloseGuard::install(target.0 as isize).unwrap();
        let child = HiddenWindow::create(WS_CHILD, target.0);
        let windows = [target.0, sibling.0, message_only.0, child.0].map(|hwnd| hwnd as isize);
        unsafe extern "system" fn delivered(_: HWND, _: u32, _: usize, _: LRESULT) {}
        let sender = thread::spawn(move || {
            for window in windows {
                let hwnd = window as HWND;
                for (msg, param) in [(WM_CLOSE, 0), (WM_SYSCOMMAND, SC_CLOSE as WPARAM | 1)] {
                    // SAFETY: valid scalar messages to the fixture windows on the receiver thread.
                    unsafe {
                        assert_ne!(SendNotifyMessageW(hwnd, msg, param, 0), 0);
                        assert_ne!(
                            SendMessageCallbackW(hwnd, msg, param, 0, Some(delivered), 0),
                            0
                        );
                        assert_ne!(
                            SendMessageTimeoutW(hwnd, msg, param, 0, SMTO_BLOCK, 2_000, null_mut()),
                            0
                        );
                        assert_ne!(IsWindow(hwnd), 0);
                    }
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sender.is_finished() && Instant::now() < deadline {
            // SAFETY: PeekMessage dispatches pending sent messages on this test thread.
            unsafe {
                let mut msg = MSG::default();
                while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                    DispatchMessageW(&msg);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(sender.is_finished(), "cross-thread probes hung");
        sender.join().unwrap();
        assert!(
            [target, sibling, message_only, child]
                .iter()
                .all(HiddenWindow::is_alive)
        );
    }

    #[test]
    fn companion_guard_installs_and_removes_on_the_other_thread() {
        let (ready, window) = std::sync::mpsc::channel();
        let (ack, barrier) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let target = HiddenWindow::new();
            // SAFETY: no arguments.
            ready
                .send((target.0 as isize, unsafe { GetCurrentThreadId() }))
                .unwrap();
            let mut msg = MSG::default();
            // SAFETY: the pump and its hidden window belong to this thread.
            while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
                if msg.message == WM_APP {
                    ack.send(target.is_alive()).unwrap();
                } else {
                    unsafe { DispatchMessageW(&msg) };
                }
            }
        });
        let limit = Duration::from_secs(5);
        let (hwnd, tid) = window.recv_timeout(limit).unwrap();
        let hwnd = hwnd as HWND;
        let guard = WindowThreadGuard::install(hwnd).unwrap();
        // SAFETY: both close operations and the barrier carry only scalar data.
        unsafe {
            assert_ne!(
                SendMessageTimeoutW(hwnd, WM_CLOSE, 0, 0, SMTO_BLOCK, 2_000, null_mut()),
                0
            );
            assert_ne!(PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0), 0);
            assert_ne!(PostThreadMessageW(tid, WM_APP, 0, 0), 0);
        }
        let protected = barrier.recv_timeout(limit);
        drop(guard);
        // SAFETY: the live worker owns the window and pumps the messages.
        unsafe {
            assert_ne!(
                SendMessageTimeoutW(hwnd, WM_CLOSE, 0, 0, SMTO_BLOCK, 2_000, null_mut()),
                0
            );
            assert_ne!(PostThreadMessageW(tid, WM_APP, 0, 0), 0);
            PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
        assert!(protected.unwrap());
        assert!(!barrier.recv_timeout(limit).unwrap());
        worker.join().unwrap();
    }

    #[test]
    fn alt_f4_closes_from_the_keyboard_hook_and_not_from_a_post() {
        let target = HiddenWindow::new();
        let _filter = ConsentCloseGuard::install(target.0 as isize).unwrap();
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
        let _filter = ConsentCloseGuard::install(target.0 as isize).unwrap();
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
