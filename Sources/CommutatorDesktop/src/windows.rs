use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::windows::{ffi::OsStrExt, process::CommandExt};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use commutator_desktop::{Backend, Reply};
use serde_json::Value;

pub struct Bridge {
    activation_event: String,
    client: Option<(Child, BufReader<ChildStdout>)>,
}

const CLIENT_DISCONNECTED: &str = "Клиент службы Коммутатора перестал отвечать.";
const CLIENT_MISSING: &str = "Рядом с CommutatorDesktop.exe отсутствует Commutator.exe. Запустите установленный Коммутатор из меню «Пуск». Для первой установки используйте установщик.";

fn start_client(executable: &Path, activation_event: &str) -> Result<Child, &'static str> {
    Command::new(executable)
        .arg("--desktop-client")
        .arg("--tray")
        .arg(std::process::id().to_string())
        .env("COMMUTATOR_DESKTOP_ACTIVATION_EVENT", activation_event)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => CLIENT_MISSING,
            _ => "Не удалось запустить клиент службы Коммутатора.",
        })
}

impl Bridge {
    pub fn new(activation_event: &str) -> Self {
        Self {
            activation_event: activation_event.to_owned(),
            client: None,
        }
    }

    fn exchange(&mut self, request: Value) -> Result<Reply, &'static str> {
        if self.client.is_none() {
            let executable = std::env::current_exe()
                .map_err(|_| "Не удалось определить путь к приложению Коммутатор.")?
                .with_file_name("Commutator.exe");
            let mut child = start_client(&executable, &self.activation_event)?;
            let output = BufReader::new(child.stdout.take().ok_or(CLIENT_DISCONNECTED)?);
            self.client = Some((child, output));
        }
        let (child, output) = self.client.as_mut().ok_or(CLIENT_DISCONNECTED)?;
        let input = child.stdin.as_mut().ok_or(CLIENT_DISCONNECTED)?;
        serde_json::to_writer(&mut *input, &request).map_err(|_| CLIENT_DISCONNECTED)?;
        input.write_all(b"\n").map_err(|_| CLIENT_DISCONNECTED)?;
        input.flush().map_err(|_| CLIENT_DISCONNECTED)?;
        let mut line = String::new();
        output
            .read_line(&mut line)
            .map_err(|_| CLIENT_DISCONNECTED)?;
        serde_json::from_str(&line).map_err(|_| CLIENT_DISCONNECTED)
    }
}

impl Backend for Bridge {
    fn request(&mut self, request: Value) -> Reply {
        self.exchange(request).unwrap_or_else(|message| {
            if let Some((mut child, _)) = self.client.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            Reply::unavailable(message)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{CLIENT_MISSING, Instance, start_client};

    #[test]
    fn missing_companion_reports_how_to_open_the_installed_app() {
        let missing = std::env::temp_dir().join(format!("Commutator-{}.exe", uuid::Uuid::new_v4()));
        assert_eq!(start_client(&missing, "").err(), Some(CLIENT_MISSING));
    }

    #[test]
    fn windows_from_different_directories_activate_independently() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let installed = directory.join("installed").join("CommutatorDesktop.exe");
        let preview = directory.join("preview").join("CommutatorDesktop.exe");
        let installed_window = Instance::open(&installed).unwrap().unwrap();
        let preview_window = Instance::open(&preview).unwrap().unwrap();

        assert!(Instance::open(&installed).unwrap().is_none());
        assert!(installed_window.take_signal());
        assert!(!preview_window.take_signal());
        assert!(!installed_window.take_signal());
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: *const (), manual: i32, initial: i32, name: *const u16) -> usize;
    fn GetLastError() -> u32;
    fn SetEvent(event: usize) -> i32;
    fn WaitForSingleObject(handle: usize, milliseconds: u32) -> u32;
    fn CloseHandle(handle: usize) -> i32;
}

pub struct Instance {
    handle: usize,
    name: String,
}

impl Instance {
    pub fn open(executable: &Path) -> std::io::Result<Option<Self>> {
        // FNV-1a keeps the canonical path's event name short and stable across Rust versions.
        let hash = executable
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
            });
        let name = format!("Local\\Commutator.Desktop.Activate.{hash:016x}");
        let wide_name: Vec<_> = name.encode_utf16().chain([0]).collect();
        // The auto-reset event both identifies the session instance and wakes its window.
        unsafe {
            let handle = CreateEventW(std::ptr::null(), 0, 0, wide_name.as_ptr());
            if handle == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let exists = GetLastError() == 183;
            let event = Self { handle, name };
            if exists {
                if SetEvent(event.handle) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                return Ok(None);
            }
            Ok(Some(event))
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn take_signal(&self) -> bool {
        unsafe { WaitForSingleObject(self.handle, 0) == 0 }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle) };
    }
}
