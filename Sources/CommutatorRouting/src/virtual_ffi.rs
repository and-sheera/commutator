//! Immutable virtual tables. Only the owning service session publishes a new handle,
//! after the encrypted snapshot is committed. A failed operation returns null.
use crate::dns::fakeip::{Table, bridge};
use std::ffi::{CString, c_char};
use std::{panic::catch_unwind, ptr, slice};

fn response(value: serde_json::Value) -> Option<CString> {
    CString::new(serde_json::json!({"ok": value}).to_string()).ok()
}

// The caller holds the previous SafeHandle (or null for restore) and supplies
// a valid input buffer and one writable pointer for the reply.
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_virtual_table(
    previous: *const Table,
    input: *const u8,
    len: u32,
    reply: *mut *mut c_char,
) -> *mut Table {
    if input.is_null() || reply.is_null() {
        return ptr::null_mut();
    }
    unsafe { *reply = ptr::null_mut() };
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(input, len as usize) };
        let (table, info) = match unsafe { previous.as_ref() } {
            Some(current) => bridge::answer(current, bytes)?,
            None => bridge::open(bytes)?,
        };
        let text = response(info)?;
        let handle = Box::into_raw(Box::new(table));
        unsafe { *reply = text.into_raw() };
        Some(handle)
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_virtual_free(table: *mut Table) {
    if !table.is_null() {
        drop(unsafe { Box::from_raw(table) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_virtual_packet(
    table: *const Table,
    input: *const u8,
    len: u32,
    now: u64,
) -> *mut c_char {
    if input.is_null() || len > 65575 {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let table = unsafe { table.as_ref() }?;
        let bytes = unsafe { slice::from_raw_parts(input, len as usize) };
        Some(response(bridge::packet(table, bytes, now)?)?.into_raw())
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}
