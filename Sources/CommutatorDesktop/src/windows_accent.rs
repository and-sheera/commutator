//! winit only signals a theme change when light/dark mode changes. Windows
//! also lets the user change the accent independently of the theme.
use crate::appearance::{refresh, remember};
use slint::Color;
use std::{marker::PhantomData, rc::Rc};
use windows::{
    Foundation::TypedEventHandler,
    UI::ViewManagement::{UIColorType, UISettings},
    Win32::System::WinRT::{RO_INIT_SINGLETHREADED, RoInitialize, RoUninitialize},
    core::IInspectable,
};

fn apply(color: Color) {
    remember(Some(color));
    refresh();
}

fn system_accent(settings: &UISettings) -> Option<Color> {
    let c = settings.GetColorValue(UIColorType::Accent).ok()?;
    (c.A != 0).then(|| Color::from_rgb_u8(c.R, c.G, c.B))
}

// RoUninitialize must run on the same thread, after releasing UISettings.
struct Apartment(PhantomData<Rc<()>>);

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: this guard exists only after a successful RoInitialize.
        unsafe { RoUninitialize() };
    }
}

pub(super) struct Subscription {
    settings: UISettings,
    token: i64,
    _apartment: Apartment,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = self.settings.RemoveColorValuesChanged(self.token);
        remember(None);
    }
}

pub(super) fn subscribe() -> Option<Subscription> {
    // SAFETY: match winit's STA for OLE drag and drop. On failure keep Slint's palette.
    unsafe { RoInitialize(RO_INIT_SINGLETHREADED) }.ok()?;
    let apartment = Apartment(PhantomData);
    let settings = UISettings::new().ok()?;
    let handler = TypedEventHandler::<UISettings, IInspectable>::new(|sender, _| {
        // The notification may arrive on a worker thread. Only send the colour.
        if let Some(color) = sender.as_ref().and_then(system_accent) {
            let _ = slint::invoke_from_event_loop(move || apply(color));
        }
        Ok(())
    });
    let token = settings.ColorValuesChanged(&handler).ok()?;
    let subscription = Subscription {
        settings,
        token,
        _apartment: apartment,
    };
    if let Some(color) = system_accent(&subscription.settings) {
        apply(color);
    }
    Some(subscription)
}

#[test]
fn windows_accent_survives_window_creation_and_theme_changes() {
    i_slint_backend_testing::init_no_event_loop();
    let context = slint::private_unstable_api::ensure_context().unwrap();
    let dwm = Color::from_rgb_u8(12, 90, 160);
    context.set_accent_color(dwm);
    refresh();
    assert_eq!(context.accent_color(), dwm);
    for color in [
        Color::from_rgb_u8(137, 65, 195),
        Color::from_rgb_u8(97, 97, 97),
    ] {
        apply(color);
        assert_eq!(context.accent_color(), color);
        context.set_accent_color(dwm);
        refresh();
        assert_eq!(context.accent_color(), color);
    }
}
