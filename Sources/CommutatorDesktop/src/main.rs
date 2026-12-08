#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(instance) = windows::Instance::open(&std::env::current_exe()?.canonicalize()?)? {
        let bridge = windows::Bridge::new(instance.name());
        commutator_desktop::run(bridge, move || instance.take_signal())?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
fn main() {}
