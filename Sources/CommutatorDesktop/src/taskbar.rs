//! The pinned shortcut owns the taskbar image. The caption keeps its plain app icon.
use super::{DesktopWindow, Tray, TrayState, native_window_id, taskbar_badge};
use slint::ComponentHandle;
use std::cell::{Cell, RefCell};
use windows::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    },
    System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
    UI::{
        Shell::{
            DefSubclassProc, ITaskbarList3, RemoveWindowSubclass, SetWindowSubclass, TaskbarList,
        },
        WindowsAndMessaging::{
            CreateIcon, DestroyIcon, RegisterWindowMessageW, WM_NCDESTROY, WM_SETTINGCHANGE,
            WM_SYSCOLORCHANGE, WM_THEMECHANGED,
        },
    },
};
use windows::core::{HSTRING, w};

// The taskbar uses the Windows mode, independently of the app mode.
fn update_shell_theme(tray: &Tray) {
    let mut light = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    // SAFETY: RegGetValueW only writes a DWORD to the supplied buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("SystemUsesLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut light).cast()),
            Some(&mut bytes),
        )
    };
    if result.is_ok() && light <= 1 {
        tray.set_shell_dark(light == 0);
    }
}

// One main window per UI thread. Coalesce Explorer broadcasts without calling
// into the UI from inside its native window procedure.
thread_local! {
    static WINDOW: RefCell<Option<slint::Weak<DesktopWindow>>> = const { RefCell::new(None) };
    static REFRESH: Cell<bool> = const { Cell::new(false) };
    static RECREATED: Cell<bool> = const { Cell::new(false) };
}

unsafe extern "system" fn observe(
    hwnd: HWND,
    message: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    created: usize,
) -> LRESULT {
    let recreated = created != 0 && message as usize == created;
    if recreated {
        RECREATED.set(true);
    }
    if (recreated
        || matches!(
            message,
            WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE
        ))
        && !REFRESH.replace(true)
    {
        WINDOW.with_borrow(|target| {
            if let Some(window) = target {
                let _ = window.upgrade_in_event_loop(|w| w.invoke_desktop_changed());
            }
        });
    }
    // SAFETY: comctl32 supplied the handle, subclass id and message on the owning thread.
    unsafe {
        if message == WM_NCDESTROY {
            let _ = RemoveWindowSubclass(hwnd, Some(observe), id);
        }
        DefSubclassProc(hwnd, message, wp, lp)
    }
}

pub(super) struct Overlay {
    hwnd: isize,
    shown: Option<(TrayState, bool)>,
}

impl Overlay {
    pub(super) fn new(window: &DesktopWindow, tray: &Tray) -> Self {
        WINDOW.set(Some(window.as_weak()));
        update_shell_theme(tray);
        Self {
            hwnd: 0,
            shown: None,
        }
    }

    pub(super) fn sync(&mut self, window: &DesktopWindow, tray: &Tray) {
        if REFRESH.replace(false) {
            update_shell_theme(tray);
        }
        let handle = native_window_id(window);
        if handle == 0 {
            self.hwnd = 0;
            self.shown = None;
            return;
        }
        let hwnd = HWND(handle as _);
        if self.hwnd != handle {
            self.shown = None;
            // SAFETY: the main HWND belongs to this UI thread. No borrowed data is retained.
            unsafe {
                let message = RegisterWindowMessageW(w!("TaskbarButtonCreated"));
                if SetWindowSubclass(hwnd, Some(observe), 1, message as usize).as_bool() {
                    self.hwnd = handle;
                }
            }
        }
        if !window.window().is_visible() {
            self.shown = None;
            return;
        }
        let key = (tray.get_state(), tray.get_shell_dark());
        if !RECREATED.replace(false) && self.shown == Some(key) {
            return;
        }
        self.shown = None;
        let Some(mut pixels) = taskbar_badge(&tray.get_mark()).to_rgba8() else {
            return;
        };
        // CreateIcon takes BGRA and a word-aligned, one-bit AND mask.
        let (width, height) = (pixels.width(), pixels.height());
        let mask = vec![0u8; (width.div_ceil(16) * 2 * height) as usize];
        for pixel in pixels.make_mut_bytes().chunks_exact_mut(4) {
            pixel.swap(0, 2);
        }
        let description = HSTRING::from(format!("VPN · {}", window.get_status()));
        // SAFETY: both buffers cover the full image. Explorer copies the icon. Release
        // the COM interface before balancing our own successful COM initialization.
        unsafe {
            let Ok(icon) = CreateIcon(
                None,
                width as i32,
                height as i32,
                1,
                32,
                mask.as_ptr(),
                pixels.as_bytes().as_ptr(),
            ) else {
                return;
            };
            let initialized = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            if let Ok(list) =
                CoCreateInstance::<_, ITaskbarList3>(&TaskbarList, None, CLSCTX_INPROC_SERVER)
                && list.HrInit().is_ok()
                && list.SetOverlayIcon(hwnd, icon, &description).is_ok()
            {
                self.shown = Some(key);
            }
            if initialized.is_ok() {
                CoUninitialize();
            }
            let _ = DestroyIcon(icon);
        }
    }
}
