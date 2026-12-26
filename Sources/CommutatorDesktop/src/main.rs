#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use commutator_desktop::Activation;
    let activation = if std::env::args_os().nth(1).as_deref() == Some("--overview".as_ref()) {
        Activation::Overview
    } else {
        Activation::Window
    };
    if let Some(instance) =
        windows::Instance::open(&std::env::current_exe()?.canonicalize()?, activation)?
    {
        // Slint 1.19.1 can panic when a native menu shortcut has no key in the current layout.
        // SAFETY: Set this process-local option before starting Slint or any worker threads.
        unsafe { std::env::set_var("SLINT_NO_MUDA", "1") };
        let bridge = windows::Bridge::new();
        commutator_desktop::run(bridge, move |notify| instance.listen(notify))?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
fn main() {}
