//! Offline Windows adapter. Only the session owns state. A successful answer is
//! a candidate until the caller has protected and committed the returned snapshot.
use super::{Lease, Network, Packet, Protocol, Table, normalize_domain};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

// Leave room for base64, the occupied ranges and DNS envelope in the
// service's 8 MiB JSON limit. Refuse before publishing an unreadable checkpoint.
const MAX_SNAPSHOT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct Open {
    pools: Vec<String>,
    occupied: Vec<String>,
    snapshot: String,
}

#[derive(Deserialize)]
struct Batch {
    now: u64,
    answers: Vec<Answer>,
}

#[derive(Deserialize)]
struct Single {
    now: u64,
    #[serde(flatten)]
    answer: Answer,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Batch(Batch),
    Single(Single),
}

#[derive(Deserialize)]
struct Answer {
    message: String,
    query: String,
    name: String,
    real: Approved,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Approved {
    One(IpAddr),
    Set(BTreeSet<IpAddr>),
}

fn offset(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v).into(),
        IpAddr::V6(v) => v.into(),
    }
}

fn restore(request: Open) -> Option<Table> {
    let occupied = request
        .occupied
        .iter()
        .map(|s| Network::parse(s))
        .collect::<Option<Vec<_>>>()?;
    let pools = request
        .pools
        .iter()
        .map(|s| Network::parse(s))
        .collect::<Option<Vec<_>>>()?;
    if request.snapshot == "new" {
        return pools
            .into_iter()
            .find_map(|pool| Table::new(pool, &occupied).ok());
    }
    // A cached address must never acquire a different meaning after a network change.
    let bytes = STANDARD.decode(request.snapshot).ok()?;
    if bytes.len() > MAX_SNAPSHOT {
        return None;
    }
    let (pool, high, leases): (String, u64, BTreeMap<IpAddr, Lease>) =
        serde_json::from_slice(&bytes).ok()?;
    let mut table = Table::new(Network::parse(&pool)?, &occupied).ok()?;
    if !pools.contains(&table.pool) || pool != table.pool.to_string() || high > table.limit() {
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

fn prepare(table: &mut Table, request: Answer, now: u64) -> Option<Value> {
    let query = STANDARD.decode(request.query).ok()?;
    let message = STANDARD.decode(request.message).ok()?;
    let approved = match request.real {
        Approved::One(ip) => BTreeSet::from([ip]),
        Approved::Set(ips) => ips,
    };
    let input = super::checked_set(&query, &message)?;
    if input.name != request.name || input.real.iter().copied().collect::<BTreeSet<_>>() != approved
    {
        return None;
    }
    let (answer, expires) = table.stage(&query, input, now).ok()?;
    Some(json!({"answer": STANDARD.encode(answer), "expires": expires}))
}

pub(crate) fn packet(table: &Table, bytes: &[u8], now: u64) -> Option<Value> {
    let packet = Packet::read(bytes)?;
    let (name, real) = table.lookup(packet.destination.ip(), now)?;
    Some(json!({
        "name": name, "real": real, "port": packet.destination.port(),
        "tcp": packet.protocol == Protocol::Tcp, "virtual":packet.destination.ip(),
        "source":packet.source.ip(), "source_port":packet.source.port()
    }))
}

pub(crate) fn open(bytes: &[u8]) -> Option<(Table, Value)> {
    let table = restore(serde_json::from_slice(bytes).ok()?)?;
    let info = json!({"pool":table.pool.to_string()});
    Some((table, info))
}

pub(crate) fn answer(table: &Table, bytes: &[u8]) -> Option<(Table, Value)> {
    let (next, mut result) = match serde_json::from_slice(bytes).ok()? {
        Request::Single(request) => {
            let mut next = table.candidate(request.now);
            let result = prepare(&mut next, request.answer, request.now)?;
            (next, result)
        }
        Request::Batch(batch) => {
            if !(1..=16).contains(&batch.answers.len()) {
                return None;
            }
            let mut next = table.candidate(batch.now);
            let replies: Vec<_> = batch
                .answers
                .into_iter()
                .map(|request| prepare(&mut next, request, batch.now))
                .collect();
            (next, json!({"replies":replies}))
        }
    };
    let snapshot =
        serde_json::to_vec(&(next.pool.to_string(), next.high_water, &next.leases)).ok()?;
    if snapshot.len() > MAX_SNAPSHOT {
        return None;
    }
    result["snapshot"] = json!(STANDARD.encode(snapshot));
    Some((next, result))
}

// The stateless test entry point exercises the same operations without a native handle.
pub(crate) fn call(operation: &str, mut value: Value) -> Option<Value> {
    if value.get("pools").is_none() {
        let pool = value.get("pool")?.as_str()?.to_owned();
        value["pools"] = json!([pool]);
    }
    let bytes = serde_json::to_vec(&value).ok()?;
    let (table, info) = open(&bytes)?;
    match operation {
        "fakeip_open" => Some(info),
        "fakeip_packet" => packet(
            &table,
            &STANDARD.decode(value["message"].as_str()?).ok()?,
            value["now"].as_u64()?,
        ),
        "fakeip_answer" => Some(answer(&table, &bytes)?.1),
        _ => None,
    }
}
