//! Immutable virtual tables. Only the owning service session publishes a new handle,
//! after the encrypted snapshot is committed. A failed operation returns null.
use crate::dns::fakeip::{Table, bridge};
use std::ffi::{CString, c_char};
use std::{panic::catch_unwind, ptr, slice};

// The adapter owns this buffer exclusively. For validation only, return
// the payload offset so even a zero-length datagram is distinguishable from failure.
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_virtual_udp(frame: *mut u8, len: u32, seal: u32) -> u32 {
    if frame.is_null() || !(28..=65535).contains(&len) {
        return 0;
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts_mut(frame, len as usize) };
        match seal {
            0 => crate::dns::fakeip::Packet::udp_payload(bytes)
                .map_or(0, |payload| len - payload.len() as u32),
            1 => u32::from(crate::dns::fakeip::Packet::seal_udp(bytes).is_some()),
            _ => 0,
        }
    })
    .unwrap_or(0)
}

#[cfg(feature = "fakeip")]
use crate::dns::fakeip::tcp::Stream;

#[cfg(feature = "fakeip")]
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_tcp_accept(input: *const u8, len: u32, seed: u64) -> *mut Stream {
    if input.is_null() || !(40..=65535).contains(&len) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let bytes = unsafe { slice::from_raw_parts(input, len as usize) };
        Stream::accept(bytes, seed).map(|stream| Box::into_raw(Box::new(stream)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

// SafeHandle pins the stream for the call. The adapter lock serializes all
// mutations and the caller supplies exactly len writable bytes for this operation.
#[cfg(feature = "fakeip")]
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_tcp_io(
    stream: *mut Stream,
    op: u32,
    data: *mut u8,
    len: u32,
) -> i32 {
    if stream.is_null() || len > 65535 || (data.is_null() && len != 0) {
        return -1;
    }
    catch_unwind(|| {
        let bytes = if len == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(data, len as usize) }
        };
        unsafe { &mut *stream }.exchange(op, bytes)
    })
    .ok()
    .flatten()
    .map_or(-1, |n| n as i32)
}

#[cfg(feature = "fakeip")]
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_tcp_free(stream: *mut Stream) {
    if !stream.is_null() {
        drop(unsafe { Box::from_raw(stream) });
    }
}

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

// Diagnostics resolve the alias through the same live lease as a packet.
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_virtual_alias(
    table: *const Table,
    input: *const u8,
    len: u32,
    now: u64,
) -> *mut c_char {
    if input.is_null() || !matches!(len, 4 | 16) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let table = unsafe { table.as_ref() }?;
        let bytes = unsafe { slice::from_raw_parts(input, len as usize) };
        let ip = match len {
            4 => std::net::IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
            _ => std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
        };
        let (name, real) = table.lookup(ip, now)?;
        Some(response(serde_json::json!({"name": name, "real": real}))?.into_raw())
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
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
