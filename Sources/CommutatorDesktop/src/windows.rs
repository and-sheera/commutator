use std::io::{BufReader, ErrorKind};
use std::os::windows::{ffi::OsStrExt, process::CommandExt};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use commutator_desktop::{Activation, Backend, Link, Reply};
use serde_json::Value;

pub struct Bridge {
    client: Mutex<Option<(Child, Link<ChildStdin>)>>,
    next_id: AtomicU64,
}

const CLIENT_DISCONNECTED: &str = "Клиент службы Коммутатора перестал отвечать.";
const CLIENT_MISSING: &str = "Рядом с CommutatorDesktop.exe отсутствует Commutator.exe. Запустите установленный Коммутатор из меню «Пуск». Для первой установки используйте установщик.";

fn start_client(executable: &Path) -> Result<Child, &'static str> {
    Command::new(executable)
        .arg("--desktop-client")
        .arg("--parent")
        .arg(std::process::id().to_string())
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
    pub fn new() -> Self {
        Self {
            client: Mutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }

    fn connect(&self) -> Result<(Child, Link<ChildStdin>), &'static str> {
        let executable = std::env::current_exe()
            .map_err(|_| "Не удалось определить путь к приложению Коммутатор.")?
            .with_file_name("Commutator.exe");
        let mut child = start_client(&executable)?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(CLIENT_DISCONNECTED);
        };
        Ok((child, Link::new(input, BufReader::new(output))))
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

    fn notify(&self, banner: commutator_desktop::Notice) -> std::io::Result<()> {
        // Keep WinRT initialization independent of Slint's COM apartment and event loop.
        std::thread::Builder::new().spawn(move || {
            let _ = notice::show(&banner);
        })?;
        Ok(())
    }
}

mod notice {
    use commutator_desktop::Notice;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{
        NotificationSetting, ToastNotification, ToastNotificationManager,
    };
    use windows::Win32::Foundation::ERROR_NOT_FOUND;
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
    use windows::core::Result;

    const OVERVIEW: &str = "commutator-overview:open";

    pub(super) fn xml(banner: &Notice) -> String {
        fn text(value: &str) -> String {
            value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        }
        let action = if banner.problem {
            format!(
                r#"<actions><action content="Открыть „Обзор“" activationType="protocol" arguments="{OVERVIEW}"/></actions>"#
            )
        } else {
            String::new()
        };
        format!(
            r#"<toast activationType="protocol" launch="{OVERVIEW}"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual>{action}</toast>"#,
            text(&banner.title),
            text(&banner.body)
        )
    }

    pub(super) fn show(banner: &Notice) -> Result<()> {
        // SAFETY: this dedicated thread releases every WinRT object before uninitializing.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
        let result = post(banner);
        unsafe { RoUninitialize() };
        result
    }

    fn enabled(setting: Result<NotificationSetting>) -> Result<bool> {
        // Before the first toast, Windows can have a Start shortcut but no settings
        // entry for this sender. Let Show apply system policy in that case.
        match setting {
            Ok(value) => Ok(value == NotificationSetting::Enabled),
            Err(error) if error.code() == ERROR_NOT_FOUND.to_hresult() => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn post(banner: &Notice) -> Result<()> {
        let notifier =
            ToastNotificationManager::CreateToastNotifierWithId(&"Commutator.Desktop".into())?;
        if enabled(notifier.Setting())? {
            let document = XmlDocument::new()?;
            document.LoadXml(&xml(banner).into())?;
            notifier.Show(&ToastNotification::CreateToastNotification(&document)?)?;
        }
        Ok(())
    }

    #[test]
    fn notice_missing_sender_settings_allow_the_first_toast_but_denials_still_apply() {
        use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
        assert!(enabled(Err(ERROR_NOT_FOUND.into())).unwrap());
        assert!(enabled(Ok(NotificationSetting::Enabled)).unwrap());
        for disabled in [
            NotificationSetting::DisabledForApplication,
            NotificationSetting::DisabledForUser,
            NotificationSetting::DisabledByGroupPolicy,
            NotificationSetting::DisabledByManifest,
        ] {
            assert!(!enabled(Ok(disabled)).unwrap());
        }
        assert!(enabled(Err(ERROR_ACCESS_DENIED.into())).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::{CLIENT_MISSING, Instance, start_client};
    use commutator_desktop::{Activation, Notice};

    #[test]
    fn notice_protocol_only_opens_overview_and_escapes_text() {
        let mut banner = Notice {
            title: "<&> «тест»".into(),
            body: "</text>🤝".into(),
            problem: true,
        };
        let xml = super::notice::xml(&banner);
        assert!(xml.contains("&lt;&amp;&gt;") && xml.contains("&lt;/text&gt;🤝"));
        assert_eq!(xml.matches("activationType=\"protocol\"").count(), 2);
        assert_eq!(xml.matches("commutator-overview:open").count(), 2);
        assert!(xml.contains("Открыть „Обзор“"));
        banner.problem = false;
        assert!(!super::notice::xml(&banner).contains("<action"));
    }

    #[test]
    fn notice_reuses_the_existing_instance() {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let first = Instance::open(&path, Activation::Overview)
            .unwrap()
            .unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let listener = first
            .listen(Box::new(move |action| send.send(action).unwrap()))
            .unwrap();
        assert!(receive.try_recv().is_err());
        assert!(
            Instance::open(&path, Activation::Overview)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            receive
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap(),
            Activation::Overview
        );
        assert!(receive.try_recv().is_err());
        drop(listener);
        assert!(Instance::open(&path, Activation::Window).unwrap().is_some());
    }
    #[test]
    fn missing_companion_reports_how_to_open_the_installed_app() {
        let missing = std::env::temp_dir().join(format!("Commutator-{}.exe", uuid::Uuid::new_v4()));
        assert_eq!(start_client(&missing).err(), Some(CLIENT_MISSING));
    }

    #[test]
    fn windows_from_different_directories_activate_independently() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let installed = directory.join("installed").join("CommutatorDesktop.exe");
        let preview = directory.join("preview").join("CommutatorDesktop.exe");
        let installed_window = Instance::open(&installed, Activation::Window)
            .unwrap()
            .unwrap();
        let preview_window = Instance::open(&preview, Activation::Window)
            .unwrap()
            .unwrap();

        assert!(
            Instance::open(&installed, Activation::Window)
                .unwrap()
                .is_none()
        );
        let (send, receive) = std::sync::mpsc::channel();
        let _installed = installed_window
            .listen(Box::new(move |action| send.send(action).unwrap()))
            .unwrap();
        let (send, other) = std::sync::mpsc::channel();
        let _preview = preview_window
            .listen(Box::new(move |action| send.send(action).unwrap()))
            .unwrap();
        assert_eq!(
            receive
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap(),
            Activation::Window
        );
        assert!(other.try_recv().is_err() && receive.try_recv().is_err());
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: *const (), manual: i32, initial: i32, name: *const u16) -> usize;
    fn GetLastError() -> u32;
    fn SetEvent(event: usize) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const usize,
        all: i32,
        milliseconds: u32,
    ) -> u32;
    fn CloseHandle(handle: usize) -> i32;
}

pub struct Instance {
    window: Event,
    overview: Event,
}

struct Event(usize);

pub struct Listener {
    stop: std::sync::Arc<Event>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Wake the blocking wait before releasing the instance's named handles.
        unsafe { SetEvent(self.stop.0) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Instance {
    pub fn open(executable: &Path, activation: Activation) -> std::io::Result<Option<Self>> {
        // FNV-1a keeps the canonical path's event name short and stable across Rust versions.
        let hash = executable
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
            });
        let name = format!("Local\\Commutator.Desktop.Activate.{hash:016x}");
        // Create the target event before publishing the single-instance marker.
        let (overview, _) = Event::open(&format!("{name}.Overview"))?;
        let (window, exists) = Event::open(&name)?;
        if exists {
            let event = match activation {
                Activation::Window => window,
                Activation::Overview => overview,
            };
            if unsafe { SetEvent(event.0) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(None);
        }
        // The first window already starts on the overview.
        Ok(Some(Self { window, overview }))
    }

    pub fn listen(self, notify: Box<dyn Fn(Activation) + Send>) -> std::io::Result<Listener> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if handle == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stop = std::sync::Arc::new(Event(handle));
        let signal = stop.clone();
        let thread = std::thread::Builder::new().spawn(move || {
            let handles = [signal.0, self.overview.0, self.window.0];
            // Both the instance and the stop event must outlive the wait.
            loop {
                match unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, u32::MAX) } {
                    1 => notify(Activation::Overview),
                    2 => notify(Activation::Window),
                    _ => break,
                }
            }
            drop(self);
        })?;
        Ok(Listener {
            stop,
            thread: Some(thread),
        })
    }
}

impl Event {
    fn open(name: &str) -> std::io::Result<(Self, bool)> {
        let wide_name: Vec<_> = name.encode_utf16().chain([0]).collect();
        unsafe {
            let handle = CreateEventW(std::ptr::null(), 0, 0, wide_name.as_ptr());
            if handle == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok((Self(handle), GetLastError() == 183))
        }
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
