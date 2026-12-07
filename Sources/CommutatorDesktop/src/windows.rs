use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdout, Command, Stdio};

use commutator_desktop::{Backend, Reply};
use serde_json::Value;

#[derive(Default)]
pub struct Bridge(Option<(Child, BufReader<ChildStdout>)>);

impl Bridge {
    fn exchange(&mut self, request: Value) -> Option<Reply> {
        if self.0.is_none() {
            let executable = std::env::current_exe()
                .ok()?
                .with_file_name("Commutator.exe");
            let mut child = Command::new(executable)
                .arg("--desktop-client")
                .arg("--tray")
                .arg(std::process::id().to_string())
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let output = BufReader::new(child.stdout.take()?);
            self.0 = Some((child, output));
        }
        let (child, output) = self.0.as_mut()?;
        let input = child.stdin.as_mut()?;
        serde_json::to_writer(&mut *input, &request).ok()?;
        input.write_all(b"\n").ok()?;
        input.flush().ok()?;
        let mut line = String::new();
        output.read_line(&mut line).ok()?;
        serde_json::from_str(&line).ok()
    }
}

impl Backend for Bridge {
    fn request(&mut self, request: Value) -> Reply {
        self.exchange(request).unwrap_or_else(|| {
            if let Some((mut child, _)) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            Reply::unavailable("Не удалось запустить клиент службы Коммутатора.")
        })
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

pub struct Instance(usize);

impl Instance {
    pub fn open() -> std::io::Result<Option<Self>> {
        let name: Vec<_> = "Local\\Commutator.Desktop.Activate"
            .encode_utf16()
            .chain([0])
            .collect();
        // The auto-reset event both identifies the session instance and wakes its window.
        unsafe {
            let handle = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
            if handle == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let exists = GetLastError() == 183;
            let event = Self(handle);
            if exists {
                SetEvent(event.0);
                return Ok(None);
            }
            Ok(Some(event))
        }
    }

    pub fn take_signal(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == 0 }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
