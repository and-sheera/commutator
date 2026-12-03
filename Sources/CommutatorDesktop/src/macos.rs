use std::ffi::{CStr, CString, c_char, c_void};

use serde_json::Value;

use crate::{Backend, Reply};

type Request = extern "C" fn(*const c_char) -> *mut c_char;

unsafe extern "C" {
    fn free(memory: *mut c_void);
}

struct Bridge(Request);

impl Backend for Bridge {
    fn request(&mut self, request: Value) -> Reply {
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
pub extern "C" fn commutator_desktop_run(request: Request) -> bool {
    crate::run(Bridge(request), || false).is_ok()
}
