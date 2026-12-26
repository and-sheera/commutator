//! The pinned shortcut owns the taskbar image. The caption keeps its plain app icon.
use super::{DesktopWindow, TrayState, native_window_id, taskbar_badge};
use slint::ComponentHandle;
use std::cell::Cell;
use windows::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    },
    UI::{
        Shell::{
            DefSubclassProc, ITaskbarList3, RemoveWindowSubclass, SetWindowSubclass, TaskbarList,
        },
        WindowsAndMessaging::{CreateIcon, DestroyIcon, RegisterWindowMessageW, WM_NCDESTROY},
    },
};
use windows::core::{HSTRING, w};

// Explorer rebuilds the button after a restart or when a hidden window reappears.
// Invalidate on the UI thread, without re-entering Slint from the window procedure.
thread_local! {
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
    if message as usize == created {
        RECREATED.set(true);
    }
    // SAFETY: comctl32 supplied the handle, subclass id and message on the owning thread.
    unsafe {
        if message == WM_NCDESTROY {
            let _ = RemoveWindowSubclass(hwnd, Some(observe), id);
        }
        DefSubclassProc(hwnd, message, wp, lp)
    }
}

#[derive(Default)]
pub(super) struct Overlay {
    hwnd: isize,
    shown: Option<TrayState>,
}

impl Overlay {
    pub(super) fn sync(&mut self, window: &DesktopWindow) {
        if !window.window().is_visible() {
            self.shown = None;
            return;
        }
        let handle = native_window_id(window);
        if handle == 0 {
            return;
        }
        let hwnd = HWND(handle as _);
        if self.hwnd != handle {
            self.hwnd = handle;
            self.shown = None;
            // SAFETY: the main HWND belongs to this UI thread. No borrowed data is retained.
            unsafe {
                let message = RegisterWindowMessageW(w!("TaskbarButtonCreated"));
                if message != 0 {
                    let _ = SetWindowSubclass(hwnd, Some(observe), 1, message as usize);
                }
            }
        }
        let state = window.get_icon_state();
        if !RECREATED.replace(false) && self.shown == Some(state) {
            return;
        }
        self.shown = Some(state);
        let Some(mut pixels) = taskbar_badge(state).to_rgba8() else {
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
            {
                let _ = list.SetOverlayIcon(hwnd, icon, &description);
            }
            if initialized.is_ok() {
                CoUninitialize();
            }
            let _ = DestroyIcon(icon);
        }
    }
}
