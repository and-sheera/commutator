use std::io::{BufReader, ErrorKind};
use std::os::windows::{ffi::OsStrExt, process::CommandExt};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

use commutator_desktop::{Backend, Link, Reply};
use serde_json::Value;

pub struct Bridge {
    activation_event: String,
    client: Mutex<Option<(Child, Link<ChildStdin>)>>,
    next_id: AtomicU64,
    events: Sender<Reply>,
    received: Mutex<Receiver<Reply>>,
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
        let (events, received) = mpsc::channel();
        Self {
            activation_event: activation_event.to_owned(),
            client: Mutex::new(None),
            next_id: AtomicU64::new(1),
            events,
            received: Mutex::new(received),
        }
    }

    fn connect(&self) -> Result<(Child, Link<ChildStdin>), &'static str> {
        let executable = std::env::current_exe()
            .map_err(|_| "Не удалось определить путь к приложению Коммутатор.")?
            .with_file_name("Commutator.exe");
        let mut child = start_client(&executable, &self.activation_event)?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(CLIENT_DISCONNECTED);
        };
        Ok((
            child,
            Link::new(input, BufReader::new(output), self.events.clone()),
        ))
    }

    fn start(&self, request: Value) -> Result<Receiver<Reply>, &'static str> {
        let mut client = self.client.lock().unwrap();
        if client.as_ref().is_some_and(|(_, link)| !link.is_open()) {
            stop(client.take());
        }
        if client.is_none() {
            *client = Some(self.connect()?);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (_, link) = client.as_mut().ok_or(CLIENT_DISCONNECTED)?;
        link.send(id, request).ok_or_else(|| {
            stop(client.take());
            CLIENT_DISCONNECTED
        })
    }
}

fn stop(client: Option<(Child, Link<ChildStdin>)>) {
    if let Some((mut child, _)) = client {
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Backend for Bridge {
    fn request(&self, request: Value) -> Reply {
        // The lock covers only the write; the reply is awaited without it.
        match self.start(request) {
            Ok(reply) => reply
                .recv()
                .unwrap_or_else(|_| Reply::unavailable(CLIENT_DISCONNECTED)),
            Err(message) => Reply::unavailable(message),
        }
    }

    fn events(&self) -> Vec<Reply> {
        self.received.lock().unwrap().try_iter().collect()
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
