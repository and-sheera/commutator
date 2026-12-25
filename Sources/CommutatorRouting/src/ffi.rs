use crate::{NetworkClaims, Path, Policy, select_direction};
use std::ffi::{CStr, CString, c_char};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::slice;

#[cfg(feature = "alias-pool")]
#[path = "virtual_ffi.rs"]
mod virtual_ffi;

/// Runs one core operation. Both strings are NUL-terminated UTF-8 JSON owned by the caller; the
/// reply is owned by the core until `commutator_string_free`. Null only for a null operation.
#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_call(
    operation: *const c_char,
    input: *const c_char,
) -> *mut c_char {
    if operation.is_null() {
        return std::ptr::null_mut();
    }
    let operation = unsafe { CStr::from_ptr(operation) }
        .to_string_lossy()
        .into_owned();
    let input = if input.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(input) }
            .to_string_lossy()
            .into_owned()
    };
    // A panic must not unwind into C# or Swift.
    let reply = std::panic::catch_unwind(|| crate::call(&operation, &input))
        .unwrap_or_else(|_| r#"{"error":"Ядро Коммутатора не смогло выполнить действие."}"#.into());
    CString::new(reply).map_or(std::ptr::null_mut(), CString::into_raw)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}

// Each adapter builds a policy with exclusive access before publishing it.
// Queries borrow an immutable handle. The owner releases it after all queries finish.
#[unsafe(no_mangle)]
extern "C" fn commutator_policy_new(direction_count: i32, fallback: i32) -> *mut Policy {
    let Ok(count) = usize::try_from(direction_count) else {
        return std::ptr::null_mut();
    };
    Box::into_raw(Box::new(Policy::new(count, rank(fallback))))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_free(policy: *mut Policy) {
    if !policy.is_null() {
        drop(unsafe { Box::from_raw(policy) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_add_domain(
    policy: *mut Policy,
    direction: i32,
    domain: *const u8,
    length: u32,
) {
    let (Some(policy), Some(direction)) = (unsafe { policy.as_mut() }, rank(direction)) else {
        return;
    };
    if direction >= policy.directions.len() || domain.is_null() || length == 0 {
        return;
    }
    if let Ok(domain) =
        std::str::from_utf8(unsafe { slice::from_raw_parts(domain, length as usize) })
    {
        policy.add_domain(direction, domain.into());
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_add_network(
    policy: *mut Policy,
    direction: i32,
    family: u32,
    high: u64,
    low: u64,
    prefix: u32,
) {
    let (Some(policy), Some(direction), Some(network)) = (
        unsafe { policy.as_mut() },
        rank(direction),
        address(family, high, low),
    ) else {
        return;
    };
    if direction < policy.directions.len() && prefix <= if family == 4 { 32 } else { 128 } {
        policy.add_network(direction, network, prefix);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_match_domain(
    policy: *const Policy,
    name: *const u8,
    length: u32,
) -> i32 {
    let Some(policy) = (unsafe { policy.as_ref() }) else {
        return -1;
    };
    if name.is_null() || length == 0 {
        return -1;
    }
    let name = std::str::from_utf8(unsafe { slice::from_raw_parts(name, length as usize) });
    result_rank(name.ok().and_then(|name| policy.match_domain(name)))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_match_address(
    policy: *const Policy,
    family: u32,
    high: u64,
    low: u64,
    name_rank: i32,
) -> i32 {
    let (Some(policy), Some(address)) = (unsafe { policy.as_ref() }, address(family, high, low))
    else {
        return -1;
    };
    result_rank(policy.match_address(address, rank(name_rank)))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_policy_select(policy: *const Policy, matched: i32) -> i32 {
    result_rank(unsafe { policy.as_ref() }.and_then(|policy| policy.select(rank(matched))))
}

#[unsafe(no_mangle)]
extern "C" fn commutator_select_direction(matched: i32, fallback: i32) -> i32 {
    result_rank(select_direction(rank(matched), rank(fallback)))
}

#[unsafe(no_mangle)]
extern "C" fn commutator_network_claims_new() -> *mut NetworkClaims {
    Box::into_raw(Box::new(NetworkClaims::default()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_network_claims_free(claims: *mut NetworkClaims) {
    if !claims.is_null() {
        drop(unsafe { Box::from_raw(claims) });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn commutator_network_claim(
    claims: *mut NetworkClaims,
    family: u32,
    high: u64,
    low: u64,
    prefix: u32,
) -> u32 {
    let (Some(claims), Some(address)) = (unsafe { claims.as_mut() }, address(family, high, low))
    else {
        return 0;
    };
    u32::from(claims.claim(address, prefix))
}

#[unsafe(no_mangle)]
extern "C" fn commutator_policy_traffic(path: u32, block_when_down: u32) -> u32 {
    let path = match path {
        0 => Path::Direct,
        1 => Path::TunnelUp,
        2 => Path::TunnelDown,
        _ => Path::Unavailable,
    };
    path.traffic(block_when_down != 0) as u32
}

fn rank(value: i32) -> Option<usize> {
    usize::try_from(value).ok()
}

fn result_rank(rank: Option<usize>) -> i32 {
    rank.map_or(-1, |rank| rank as i32)
}

fn address(family: u32, high: u64, low: u64) -> Option<IpAddr> {
    match family {
        4 => Some(Ipv4Addr::from(low as u32).into()),
        6 => Some(Ipv6Addr::from((u128::from(high) << 64) | u128::from(low)).into()),
        _ => None,
    }
}
