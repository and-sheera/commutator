use slint::{Color, Image};
use std::cell::Cell;

thread_local! {
    // AppKit can supply the initial control colour before the first window exists.
    static ACCENT: Cell<Option<Color>> = const { Cell::new(None) };
}

pub(super) fn remember(color: Option<Color>) {
    ACCENT.set(color);
}

// Slint 1.19 re-reads the window manager's colour when creating windows and
// changing theme. Keep standard widgets and Ink on the same control accent.
pub(super) fn refresh() {
    if let Some(color) = ACCENT.get()
        && let Ok(context) = slint::private_unstable_api::ensure_context()
    {
        context.set_accent_color(color);
    }
}

// Slint's colorize only uses alpha. Preserve the globe's dots and arcs by
// folding luminance into that alpha once, then share the mask with the flyout.
pub(super) fn orbit_mask(source: Image) -> Image {
    let Some(mut pixels) = source.to_rgba8() else {
        return source;
    };
    for pixel in pixels.make_mut_slice() {
        let luma =
            (54 * u32::from(pixel.r) + 183 * u32::from(pixel.g) + 19 * u32::from(pixel.b)) >> 8;
        let coverage = (luma.saturating_sub(18) * 17 / 10).min(255);
        pixel.a = (coverage * u32::from(pixel.a) / 255) as u8;
    }
    Image::from_rgba8(pixels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DesktopWindow, Ink, TrayPanel, macos};
    use slint::ComponentHandle;

    fn luminance(c: Color) -> f64 {
        let linear = |v: u8| {
            let v = f64::from(v) / 255.;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(c.red()) + 0.7152 * linear(c.green()) + 0.0722 * linear(c.blue())
    }

    fn check_contrast(fg: Color, bg: Color, minimum: f64) {
        let a = luminance(fg);
        let b = luminance(bg);
        let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
        assert!(ratio >= minimum, "{fg:?} on {bg:?} has contrast {ratio:.2}");
    }

    #[test]
    fn system_accent_tracks_theme_and_preserves_signal_colors() {
        // Swift sends its first value before Slint has an event loop or a window.
        macos::commutator_desktop_accent(0x8855cc);
        i_slint_backend_testing::init_no_event_loop();
        let window = DesktopWindow::new().unwrap();
        let panel = TrayPanel::new().unwrap();
        let ink = window.global::<Ink>();
        let flyout = panel.global::<Ink>();
        refresh();
        let context = slint::private_unstable_api::ensure_context().unwrap();
        assert_eq!(context.accent_color(), Color::from_rgb_u8(0x88, 0x55, 0xcc));
        for windows in [false, true] {
            window.set_on_windows(windows);
            panel.set_windows(windows);
            for dark in [false, true] {
                ink.set_dark(dark);
                flyout.set_dark(dark);
                assert_eq!(luminance(ink.get_rail()) < 0.5, dark);
                let signals = || {
                    [
                        ink.get_success(),
                        ink.get_information(),
                        ink.get_warning(),
                        ink.get_error(),
                        ink.get_work(),
                        ink.get_direct(),
                        ink.get_personal(),
                        ink.get_download(),
                        ink.get_upload(),
                    ]
                };
                let stable = signals();
                let mut last = None;
                for rgb in [
                    0x0078d7, 0x008b81, 0x9254d6, 0xe44a8c, 0xe94242, 0xf18c26, 0x32a858, 0x777777,
                    0xffff00, 0xffffff, 0x0000ff,
                ] {
                    macos::commutator_desktop_accent(rgb);
                    refresh();
                    let accent = ink.get_accent();
                    assert_ne!(last.replace(accent), Some(accent));
                    assert_eq!(accent, flyout.get_accent());
                    assert_eq!(ink.get_action(), flyout.get_action());
                    assert_eq!(signals(), stable);
                    for level in [
                        crate::LogLevel::Info,
                        crate::LogLevel::Success,
                        crate::LogLevel::Warning,
                        crate::LogLevel::Error,
                    ] {
                        check_contrast(ink.invoke_log_color(level), ink.get_card(), 4.5);
                    }
                    assert_ne!(ink.get_upload(), ink.get_download());
                    check_contrast(accent, ink.get_rail_selection(), 4.5);
                    check_contrast(accent, ink.get_card(), 4.5);
                    check_contrast(ink.get_muted(), ink.get_canvas(), 4.5);
                    check_contrast(ink.get_on_action(), ink.get_action(), 3.);
                }
            }
        }
    }

    #[test]
    fn orbit_preserves_details_and_transparency_when_tinted() {
        i_slint_backend_testing::init_no_event_loop();
        let window = DesktopWindow::new().unwrap();
        let source = window.global::<Ink>().get_orbit();
        let mask = orbit_mask(source.clone());
        assert_eq!(mask.size(), source.size());
        let pixels = mask.to_rgba8().unwrap();
        let alpha = |x: usize, y: usize| pixels.as_slice()[x + y * pixels.width() as usize].a;
        assert_eq!(alpha(0, 0), 0);
        assert!(alpha(962, 117) > 225);
        let globe = (1200..1400).map(|x| alpha(x, 300));
        assert!(globe.clone().max().unwrap() > globe.min().unwrap() + 40);
    }
}
