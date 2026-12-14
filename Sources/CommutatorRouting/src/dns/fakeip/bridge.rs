//! Offline Windows adapter. Only the session owns state. A successful answer is
//! a candidate until the caller has protected and committed the returned snapshot.
use super::{Lease, Network, Packet, Protocol, Table, normalize_domain};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Deserialize)]
struct Request {
    now: u64,
    pool: String,
    occupied: Vec<String>,
    snapshot: String,
    message: String,
    query: Option<String>,
    name: Option<String>,
    real: Option<IpAddr>,
}

fn offset(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v).into(),
        IpAddr::V6(v) => v.into(),
    }
}

fn restore(request: &Request) -> Option<Table> {
    let occupied = request
        .occupied
        .iter()
        .map(|s| Network::parse(s))
        .collect::<Option<Vec<_>>>()?;
    let mut table = Table::new(Network::parse(&request.pool)?, &occupied).ok()?;
    if request.snapshot == "new" {
        return Some(table);
    }
    let bytes = STANDARD.decode(&request.snapshot).ok()?;
    let (pool, high, leases): (String, u64, BTreeMap<IpAddr, Lease>) =
        serde_json::from_slice(&bytes).ok()?;
    if pool != table.pool.to_string() || high > table.limit() {
        return None;
    }
    for (&ip, lease) in &leases {
        let n = offset(ip).checked_sub(offset(table.pool.address))?;
        if !table.pool.contains(ip)
            || n == 0
            || n > u128::from(high)
            || ip.is_ipv4() != lease.real.is_ipv4()
            || table.pool.contains(lease.real)
            || super::unsupported_target(lease.real)
            || normalize_domain(&lease.name)? != lease.name
        {
            return None;
        }
    }
    table.high_water = high;
    table.leases = leases;
    Some(table)
}

pub(crate) fn call(operation: &str, value: Value) -> Option<Value> {
    let request: Request = serde_json::from_value(value).ok()?;
    let mut table = restore(&request)?;
    let message = STANDARD.decode(&request.message).ok()?;
    if operation == "fakeip_packet" {
        let packet = Packet::read(&message)?;
        let (name, real) = table.lookup(packet.destination.ip(), request.now)?;
        return Some(json!({
            "name": name, "real": real, "port": packet.destination.port(),
            "tcp": packet.protocol == Protocol::Tcp
        }));
    }
    let query = STANDARD.decode(request.query?).ok()?;
    let name = request.name?;
    let real = request.real?;
    let answer = table
        .answer(
            &query,
            &message,
            request.now,
            |host, ip| host == name && ip == real,
            |_| true,
        )
        .ok()?;
    let snapshot =
        serde_json::to_vec(&(table.pool.to_string(), table.high_water, table.leases)).ok()?;
    Some(json!({"answer": STANDARD.encode(answer), "snapshot": STANDARD.encode(snapshot)}))
}
