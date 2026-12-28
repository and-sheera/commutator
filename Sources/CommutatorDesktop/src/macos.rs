use std::ffi::{CStr, CString, c_char, c_void};

use serde_json::Value;

use crate::{Backend, DesktopWindow, Ink, Reply, Tray, TrayState, quick};
use slint::{ComponentHandle, Model};
use std::cell::{Cell, RefCell};

type Render = extern "C" fn(*const c_char);

// AppKit and Slint share the main thread. Defer actions to the next update to avoid
// re-entering either framework while a menu or a SwiftUI binding is being updated.
thread_local! {
    static RENDER: Cell<Option<Render>> = const { Cell::new(None) };
    static LAST: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ACTIONS: RefCell<Vec<quick::Action>> = const { RefCell::new(Vec::new()) };
    static WINDOW: RefCell<Option<slint::Weak<DesktopWindow>>> = const { RefCell::new(None) };
}

#[cfg(target_os = "macos")]
pub(crate) fn bind(window: &DesktopWindow) {
    WINDOW.set(Some(window.as_weak()));
}

type Request = extern "C" fn(*const c_char) -> *mut c_char;

#[unsafe(no_mangle)]
pub extern "C" fn commutator_desktop_accent(rgb: u32) {
    let [_, r, g, b] = rgb.to_be_bytes();
    crate::appearance::remember(Some(slint::Color::from_rgb_u8(r, g, b)));
    if let Some(window) = WINDOW.with_borrow(|slot| slot.as_ref().and_then(slint::Weak::upgrade)) {
        crate::appearance::refresh();
        // The menu can remain open while the VPN is idle and the user changes accent.
        window.invoke_desktop_changed();
    }
}

unsafe extern "C" {
    fn free(memory: *mut c_void);
}

struct Bridge(Request);

impl Backend for Bridge {
    fn request(&self, request: Value) -> Reply {
        let result = CString::new(request.to_string()).ok().and_then(|input| {
            let output = (self.0)(input.as_ptr());
            if output.is_null() {
                return None;
            }
            // Swift owns the request only for this call and hands back strdup storage.
            unsafe {
                let reply = serde_json::from_slice(CStr::from_ptr(output).to_bytes()).ok();
                free(output.cast());
                reply
            }
        });
        result.unwrap_or_else(|| Reply::unavailable("Не удалось получить ответ от приложения."))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn commutator_desktop_run(request: Request, render: Render) -> bool {
    RENDER.set(Some(render));
    let ok = crate::run(Bridge(request), |_| Ok(())).is_ok();
    WINDOW.take();
    crate::appearance::remember(None);
    RENDER.set(None);
    LAST.take();
    ACTIONS.take();
    ok
}

/// # Safety
/// Swift passes a NUL-terminated UTF-8 string valid until the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn commutator_tray_action(input: *const c_char) {
    if input.is_null() {
        return;
    }
    let bytes = unsafe { CStr::from_ptr(input) }.to_bytes();
    if let Ok(action) = serde_json::from_slice(bytes) {
        ACTIONS.with_borrow_mut(|queue| queue.push(action));
        WINDOW.with_borrow(|target| {
            if let Some(w) = target {
                let _ = w.upgrade_in_event_loop(|window| window.invoke_desktop_changed());
            }
        });
    }
}

// Intentionally omit routing rules, service payloads and profile credentials from this ABI.
pub(crate) fn snapshot(w: &DesktopWindow, t: &Tray) -> Value {
    let ink = w.global::<Ink>();
    let accent = ink.get_accent();
    let link_color = u32::from_be_bytes([0, accent.red(), accent.green(), accent.blue()]);
    let status = if w.get_startup() {
        w.get_banner_summary()
    } else {
        t.get_status()
    };
    let state = match t.get_state() {
        TrayState::Protected => "protected",
        TrayState::Degraded => "degraded",
        TrayState::Transition => "transition",
        TrayState::Error => "error",
        TrayState::Off => "off",
    };
    let directions = t.get_directions().iter().map(|row| serde_json::json!({
        "id":row.id.as_str(), "name":row.name.as_str(), "detail":row.detail.as_str(),
        "effect": if !row.enabled {
            "Включить направление"
        } else if w.get_independent_switches() && row.dedicated_work {
            "OpenVPN остановится. Для рабочих сайтов и сетей будут действовать остальные правила."
        } else if w.get_independent_switches() && row.id == w.get_live_fallback() {
            "После выключения остальной трафик будет заблокирован."
        } else {
            "Выключить направление"
        },
        "warning":row.warning.as_str(), "enabled":row.enabled, "usable":!row.vpn.is_empty() && !row.fix_profile,
        "direct":row.vpn == "direct", "fallback":row.id == w.get_live_fallback(), "failed":row.show_log || row.fix_profile
    })).collect::<Vec<_>>();
    serde_json::json!({
        "visible":w.get_tray_visible(), "state":state, "status":status.as_str(),
        "dark":ink.get_dark(), "linkColor":link_color, "draftNotice":quick::draft_notice(w, t),
        "startup":w.get_startup(), "headline":w.get_banner_headline().as_str(),
        "summary":w.get_banner_summary().as_str(), "online":t.get_online(), "running":t.get_running(),
        "canToggle": t.get_can_toggle(), "canEdit":t.get_can_toggle_directions(),
        "directions":directions, "addVPN":t.get_add_vpn(), "error":t.get_error().as_str(),
        "update":t.get_update().as_str(), "modal":t.get_modal_open(),
        "checks":t.get_checks_supported(), "checking":t.get_checking(),
        "checkTitle":t.get_check_title().as_str(), "checkedAt":t.get_checked_at().as_str(),
        "foreign":t.get_foreign().as_str(), "domestic":t.get_domestic().as_str()
    })
}

pub(crate) fn sync(window: &DesktopWindow, tray: &Tray) {
    for action in ACTIONS.take() {
        quick::perform(window, tray, action);
    }
    let Some(render) = RENDER.get() else { return };
    let value = snapshot(window, tray).to_string();
    if LAST.with_borrow(|last| last.as_slice() == value.as_bytes()) {
        return;
    }
    if let Ok(data) = CString::new(value) {
        render(data.as_ptr());
        LAST.set(data.into_bytes());
    }
}
