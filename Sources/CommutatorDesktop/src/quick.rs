//! Both quick panels dispatch through the existing tray handlers and the live shell.
use super::{DesktopWindow, Tray};
use serde::Deserialize;
use slint::{ComponentHandle, Model, SharedString};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Action {
    Open { page: i32 },
    Power { enabled: bool },
    Direction { id: String, enabled: bool },
    Check,
    Dismiss,
    Add,
    Exit,
}

/// Only describe the draft when the main switch is visible. The panel still
/// shows the applied directions, never the contents of the editor.
pub(crate) fn draft_notice(window: &DesktopWindow, tray: &Tray) -> &'static str {
    if window.get_dirty() && tray.get_online() && (!tray.get_add_vpn() || tray.get_running()) {
        "Чтобы переключить VPN, примените или отмените изменения в «Маршрутах»."
    } else {
        ""
    }
}

/// Native events can arrive after a poll, a confirmation sheet or a second button press.
/// Re-check the current controls here rather than trusting a snapshot from the popover.
pub(crate) fn perform(window: &DesktopWindow, tray: &Tray, action: Action) {
    let online = window.get_online() && !window.get_modal_open();
    let free = online && !window.get_busy() && !window.get_dirty() && window.get_can_toggle();
    match action {
        Action::Open { page: -1 } => tray.invoke_open_window(),
        Action::Open { page: page @ 0..=4 } => tray.invoke_navigate(page),
        Action::Power { enabled }
            if free && tray.get_can_toggle() && enabled != window.get_running() =>
        {
            tray.invoke_toggle_routing(enabled)
        }
        Action::Direction { id, enabled }
            if online && !window.get_busy() && tray.get_can_toggle_directions() =>
        {
            if window.get_live_routes().iter().any(|row| {
                row.id == id && !row.vpn.is_empty() && !row.fix_profile && row.enabled != enabled
            }) {
                tray.invoke_toggle_direction(SharedString::from(id), enabled);
            }
        }
        Action::Check if online && window.get_checks_supported() && !window.get_checking() => {
            tray.invoke_check()
        }
        Action::Dismiss if window.get_error_dismissable() => tray.invoke_dismiss_error(),
        Action::Add if online && window.get_profiles().row_count() == 0 => {
            tray.invoke_add_vpn_clicked()
        }
        Action::Exit => tray.invoke_exit_app(),
        _ => {}
    }
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::*;
    use crate::TrayPanel;
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
    use std::{
        cell::Cell,
        rc::Rc,
        time::{Duration, Instant},
    };
    use winit::event::{ElementState, WindowEvent};
    use winit::keyboard::{Key, NamedKey};
    use winit::platform::windows::{CornerPreference, WindowExtWindows};

    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct MonitorInfo {
        size: u32,
        monitor: Rect,
        work: Rect,
        flags: u32,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetCursorPos(p: *mut Point) -> i32;
        fn MonitorFromPoint(p: Point, flags: u32) -> isize;
        fn GetMonitorInfoW(m: isize, info: *mut MonitorInfo) -> i32;
    }

    #[derive(Clone, Copy)]
    struct Anchor {
        point: Point,
        area: Rect,
    }

    impl Anchor {
        fn current() -> Option<Self> {
            let mut point = Point::default();
            let mut info = MonitorInfo {
                size: size_of::<MonitorInfo>() as u32,
                ..Default::default()
            };
            // SAFETY: user32 only writes to the two stack buffers with POINT and MONITORINFO layout.
            unsafe {
                if GetCursorPos(&mut point) == 0
                    || GetMonitorInfoW(MonitorFromPoint(point, 2), &mut info) == 0
                {
                    return None;
                }
            }
            Some(Self {
                point,
                area: info.work,
            })
        }

        fn place(self, panel: &TrayPanel) {
            let Self { point, area } = self;
            panel.window().with_winit_window(|native| {
                let scale = native.scale_factor();
                let px = |v: f32| (v as f64 * scale).round() as i32;
                let gap = px(10.);
                panel.set_available_height(
                    ((area.bottom - area.top - 2 * gap) as f64 / scale) as f32,
                );
                let (w, h) = (px(panel.get_panel_width()), px(panel.get_panel_height()));
                let size = winit::dpi::PhysicalSize::new(w as u32, h as u32);
                if native.inner_size() != size {
                    let _ = native.request_inner_size(size);
                }
                let x = point.x - w / 2;
                let y = if point.y - gap - h < area.top {
                    point.y + gap
                } else {
                    point.y - gap - h
                };
                let x = x.clamp(area.left + gap, (area.right - gap - w).max(area.left + gap));
                let y = y.clamp(area.top + gap, (area.bottom - gap - h).max(area.top + gap));
                native.set_outer_position(winit::dpi::PhysicalPosition::new(x, y));
            });
        }
    }

    pub(crate) struct Flyout {
        panel: TrayPanel,
    }

    impl Flyout {
        pub(crate) fn new(
            window: &DesktopWindow,
            tray: &Tray,
        ) -> Result<Self, slint::PlatformError> {
            let panel = TrayPanel::new()?;
            panel.set_windows(true);
            panel
                .global::<crate::Ink>()
                .set_orbit(window.global::<crate::Ink>().get_orbit());
            let anchor = Rc::new(Cell::new(None::<Anchor>));
            let (w, t, p) = (window.as_weak(), tray.as_weak(), panel.as_weak());
            let action = Rc::new(move |action| {
                if let (Some(w), Some(t), Some(p)) = (w.upgrade(), t.upgrade(), p.upgrade()) {
                    if matches!(action, Action::Open { .. } | Action::Add) {
                        let _ = p.hide();
                    }
                    perform(&w, &t, action);
                }
            });
            let send = action.clone();
            panel.on_power(move |enabled| send(Action::Power { enabled }));
            let send = action.clone();
            panel.on_direction(move |id, enabled| {
                send(Action::Direction {
                    id: id.to_string(),
                    enabled,
                })
            });
            let send = action.clone();
            panel.on_open(move |page| send(Action::Open { page }));
            let send = action.clone();
            panel.on_check(move || send(Action::Check));
            let send = action.clone();
            panel.on_dismiss(move || send(Action::Dismiss));
            panel.on_add(move || action(Action::Add));

            let last_dismiss = Rc::new(Cell::new(None::<Instant>));
            let recent = last_dismiss.clone();
            let (p, t, w, a) = (
                panel.as_weak(),
                tray.as_weak(),
                window.as_weak(),
                anchor.clone(),
            );
            tray.on_show_panel(move || {
                let (Some(p), Some(t), Some(w)) = (p.upgrade(), t.upgrade(), w.upgrade()) else {
                    return;
                };
                if p.window().is_visible() {
                    let _ = p.hide();
                } else if !recent
                    .get()
                    .is_some_and(|time| time.elapsed() < Duration::from_millis(180))
                {
                    // A second click on the tray may already have dismissed the panel on focus loss.
                    Self::prepare(&p, &w, &t);
                    let Some(place) = Anchor::current() else {
                        t.invoke_open_window();
                        return;
                    };
                    a.set(Some(place));
                    if p.show().is_err() {
                        t.invoke_open_window();
                        return;
                    }
                    crate::appearance::refresh();
                    place.place(&p);
                    p.window().with_winit_window(|native| {
                        native.set_skip_taskbar(true);
                        native.set_undecorated_shadow(true);
                        native.set_corner_preference(CornerPreference::Round);
                        native.focus_window();
                    });
                }
            });
            let p = panel.as_weak();
            panel.window().on_winit_window_event(move |_, event| {
                let Some(p) = p.upgrade() else {
                    return EventResult::Propagate;
                };
                match event {
                    WindowEvent::ThemeChanged(_) => {
                        let _ = slint::invoke_from_event_loop(crate::appearance::refresh);
                    }
                    WindowEvent::Focused(false) if p.window().is_visible() => {
                        last_dismiss.set(Some(Instant::now()));
                        let _ = p.hide();
                    }
                    WindowEvent::KeyboardInput { event, .. }
                        if event.state == ElementState::Pressed
                            && event.logical_key == Key::Named(NamedKey::Escape) =>
                    {
                        let _ = p.hide();
                        return EventResult::PreventDefault;
                    }
                    WindowEvent::ScaleFactorChanged { .. } => {
                        if let Some(place) = anchor.get() {
                            place.place(&p);
                        }
                    }
                    _ => {}
                }
                EventResult::Propagate
            });
            Ok(Self { panel })
        }

        pub(crate) fn prepare(p: &TrayPanel, w: &DesktopWindow, t: &Tray) {
            Self::copy(p, w, t);
            // A bottom-anchored flyout would move the power switch under the
            // pointer on every notice. Fit on open, scroll until the next open.
            p.set_opening_height(p.get_content_height());
        }

        pub(crate) fn copy(p: &TrayPanel, w: &DesktopWindow, t: &Tray) {
            p.set_online(t.get_online());
            p.set_startup(w.get_startup());
            p.set_headline(w.get_banner_headline());
            p.set_summary(w.get_banner_summary());
            p.set_state(t.get_state());
            p.set_running(t.get_running());
            p.set_can_toggle(t.get_can_toggle());
            p.set_can_edit(t.get_can_toggle_directions());
            p.set_draft_notice(draft_notice(w, t).into());
            p.set_modal_open(t.get_modal_open());
            p.set_error(t.get_error());
            p.set_update(t.get_update());
            p.set_fallback(w.get_live_fallback());
            if p.get_directions() != t.get_directions() {
                p.set_directions(t.get_directions());
            }
            p.set_add_vpn(t.get_add_vpn());
            p.set_checks_supported(t.get_checks_supported());
            p.set_checking(t.get_checking());
            p.set_checked_at(t.get_checked_at());
            p.set_check_title(t.get_check_title());
            p.set_foreign(t.get_foreign());
            p.set_domestic(t.get_domestic());
        }

        pub(crate) fn sync(&self, window: &DesktopWindow, tray: &Tray) {
            if !self.panel.window().is_visible() {
                return;
            }
            if !window.get_tray_visible() {
                let _ = self.panel.hide();
                return;
            }
            Self::copy(&self.panel, window, tray);
        }
    }
}
