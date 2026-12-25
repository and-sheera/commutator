//! DNS messages as both services' local resolvers read and write them. A name read here decides
//! which tunnel a site's traffic takes, so the reader is strict: a label's own dots are escaped
//! and cannot fake a suffix, compression points only backwards, a reply must answer the query
//! that was sent, and addresses come only from its answer section.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

// The shipping resolvers cannot issue virtual addresses until a packet adapter owns them.
#[cfg(feature = "alias-pool")]
pub mod fakeip;

const HEADER: usize = 12;
const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const INTERNET: u16 = 1;
/// RFC 1035's limit on a name's wire form.
const MAX_NAME: usize = 255;

const BROKEN: &str = "Некорректное DNS-сообщение.";

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Question {
    /// Lowercase, with a label's dots, backslashes and unprintable bytes as `\DDD`.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: u16,
    #[serde(skip)]
    end: usize,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Address {
    pub name: String,
    pub address: String,
    /// The shortest TTL on the way from the question to it.
    pub ttl: u32,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Alias {
    pub name: String,
    pub canonical_name: String,
    pub ttl: u32,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Reply {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: u16,
    pub rcode: u8,
    pub truncated: bool,
    /// The question's A and AAAA records and those of its aliases; none for a failed or a
    /// truncated reply, whose complete answer comes over TCP.
    pub addresses: Vec<Address>,
    pub cnames: Vec<Alias>,
}

fn broken<T>() -> Result<T, String> {
    Err(BROKEN.into())
}

fn read16(message: &[u8], at: usize) -> Result<u16, String> {
    match message.get(at..at + 2) {
        Some(bytes) => Ok(u16::from_be_bytes([bytes[0], bytes[1]])),
        None => broken(),
    }
}

fn read32(message: &[u8], at: usize) -> Result<u32, String> {
    Ok((u32::from(read16(message, at)?) << 16) | u32::from(read16(message, at + 2)?))
}

/// A name at `offset`, which moves past it.
fn read_name(message: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut cursor = *offset;
    let mut resume = None;
    let mut wire = 1;
    let mut name = String::new();
    loop {
        let Some(&length) = message.get(cursor) else {
            return broken();
        };
        cursor += 1;
        let length = usize::from(length);
        if length == 0 {
            *offset = resume.unwrap_or(cursor);
            return Ok(name);
        }
        if length & 0xC0 == 0xC0 {
            let Some(&low) = message.get(cursor) else {
                return broken();
            };
            cursor += 1;
            let pointer = ((length & 0x3F) << 8) | usize::from(low);
            // Compression only points backwards, so every hop shortens the walk; the wire
            // bound also covers a pointer into the middle of an earlier label.
            wire += 1;
            if pointer < HEADER || pointer >= cursor - 2 || wire > MAX_NAME {
                return broken();
            }
            resume.get_or_insert(cursor);
            cursor = pointer;
            continue;
        }
        wire += length + 1;
        let Some(label) = message.get(cursor..cursor + length) else {
            return broken();
        };
        if length > 63 || wire > MAX_NAME {
            return broken();
        }
        cursor += length;
        if !name.is_empty() {
            name.push('.');
        }
        for &byte in label {
            // A dot inside a label must not pass for a boundary between two.
            if byte == b'.' || byte == b'\\' || !(33..=126).contains(&byte) {
                name.push_str(&format!("\\{byte:03}"));
            } else {
                name.push(char::from(byte.to_ascii_lowercase()));
            }
        }
    }
}

/// The one question of a query or a reply, of the Internet class, as a standard query.
pub fn question(message: &[u8]) -> Result<Question, String> {
    if read16(message, 4)? != 1 || read16(message, 2)? & 0x7800 != 0 {
        return broken();
    }
    let mut offset = HEADER;
    let name = read_name(message, &mut offset)?;
    let kind = read16(message, offset)?;
    if read16(message, offset + 2)? != INTERNET {
        return broken();
    }
    Ok(Question {
        name,
        kind,
        end: offset + 4,
    })
}

/// A reply, checked against the query it answers when that is given: the same id, the same
/// question. Anything else may be a forged packet and is refused.
pub fn reply(answer: &[u8], query: Option<&[u8]>) -> Result<Reply, String> {
    let asked = question(answer)?;
    let flags = read16(answer, 2)?;
    if let Some(query) = query {
        let sent = question(query)?;
        let matches = flags & 0x8000 != 0
            && read16(query, 0)? == read16(answer, 0)?
            && sent.kind == asked.kind
            && sent.name == asked.name;
        if !matches {
            return broken();
        }
    }
    let rcode = (flags & 0x000F) as u8;
    let truncated = flags & 0x0200 != 0;
    let mut offset = asked.end;
    let mut records = Vec::new();
    let mut cnames = Vec::new();
    for _ in 0..read16(answer, 6)? {
        let owner = read_name(answer, &mut offset)?;
        let kind = read16(answer, offset)?;
        let class = read16(answer, offset + 2)?;
        let ttl = read32(answer, offset + 4)?;
        let length = usize::from(read16(answer, offset + 8)?);
        offset += 10;
        let next = offset + length;
        let Some(data) = answer.get(offset..next) else {
            return broken();
        };
        if class == INTERNET {
            match kind {
                CNAME => {
                    let mut at = offset;
                    let canonical_name = read_name(answer, &mut at)?;
                    if at != next {
                        return broken();
                    }
                    cnames.push(Alias {
                        name: owner,
                        canonical_name,
                        ttl,
                    });
                }
                A => {
                    let bytes: [u8; 4] = data.try_into().map_err(|_| BROKEN.to_owned())?;
                    records.push((owner, Ipv4Addr::from(bytes).to_string(), ttl));
                }
                AAAA => {
                    let bytes: [u8; 16] = data.try_into().map_err(|_| BROKEN.to_owned())?;
                    // Canonical text keeps one address from becoming two table entries.
                    records.push((owner, Ipv6Addr::from(bytes).to_string(), ttl));
                }
                _ => {}
            }
        }
        offset = next;
    }
    // Which names the question reaches through its aliases, and how long it may.
    let mut reach: BTreeMap<String, u32> = BTreeMap::new();
    reach.insert(asked.name.clone(), u32::MAX);
    for _ in 0..cnames.len() {
        let mut changed = false;
        for alias in &cnames {
            let Some(&parent) = reach.get(&alias.name) else {
                continue;
            };
            let ttl = parent.min(alias.ttl);
            if reach
                .get(&alias.canonical_name)
                .is_none_or(|&known| ttl > known)
            {
                reach.insert(alias.canonical_name.clone(), ttl);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let usable = rcode == 0 && !truncated;
    let addresses = records
        .into_iter()
        .filter(|_| usable)
        .filter_map(|(name, address, ttl)| {
            let chain = *reach.get(&name)?;
            Some(Address {
                name,
                address,
                ttl: chain.min(ttl),
            })
        })
        .collect();
    Ok(Reply {
        name: asked.name,
        kind: asked.kind,
        rcode,
        truncated,
        addresses,
        cnames,
    })
}

/// The same message with no record kept longer than `limit` seconds. A service forgets which
/// route an address belongs to soon after the answer; a cache holding it longer would send new
/// connections past that route. OPT keeps flags where other records keep their TTL. A message
/// that cannot be walked comes back unchanged.
pub fn cap_ttl(message: &[u8], limit: u32) -> Vec<u8> {
    let walk = || -> Result<Vec<u8>, String> {
        let mut bytes = message.to_vec();
        let mut offset = HEADER;
        for _ in 0..read16(message, 4)? {
            read_name(message, &mut offset)?;
            offset += 4;
        }
        let records = u32::from(read16(message, 6)?)
            + u32::from(read16(message, 8)?)
            + u32::from(read16(message, 10)?);
        for _ in 0..records {
            read_name(message, &mut offset)?;
            let ttl = read32(message, offset + 4)?;
            if read16(message, offset)? != OPT && ttl > limit {
                bytes[offset + 4..offset + 8].copy_from_slice(&limit.to_be_bytes());
            }
            offset += 10 + usize::from(read16(message, offset + 8)?);
            if offset > message.len() {
                return broken();
            }
        }
        Ok(bytes)
    };
    walk().unwrap_or_else(|_| message.to_vec())
}

/// SERVFAIL for a query that cannot be forwarded, so the client fails fast instead of waiting
/// out its own timeout. The id, recursion-desired and the question are echoed; nothing else.
/// A reply is never answered: two resolvers would bounce it between them.
pub fn failure(query: &[u8]) -> Vec<u8> {
    if query.len() < HEADER || query[2] & 0x80 != 0 {
        return Vec::new();
    }
    let (mut answer, flags) = match question(query) {
        Ok(asked) => (query[..asked.end].to_vec(), 0x80 | (query[2] & 0x01)),
        Err(_) => {
            let mut header = query[..HEADER].to_vec();
            header[4..6].fill(0);
            (header, 0x80 | (query[2] & 0x79))
        }
    };
    answer[2] = flags;
    answer[3] = 0x82;
    answer[6..HEADER].fill(0);
    answer
}

/// Emit only addresses reachable from the question. A cache must never learn
/// additional records or CNAME targets that have not passed the path checks.
pub(crate) fn direct(query: &[u8], upstream: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let q = question(query)?;
    if query[2] & 0x80 != 0 || !matches!(q.kind, A | AAAA) {
        return broken();
    }
    let mut out = failure(query);
    out[3] = 0x80;
    let records = if let Some(packet) = upstream {
        let reply = reply(packet, Some(query))?;
        if reply.truncated {
            return broken();
        }
        out[3] |= reply.rcode;
        reply.addresses
    } else if q.name == "localhost" || q.name.ends_with(".localhost") {
        vec![Address {
            name: q.name,
            address: if q.kind == A { "127.0.0.1" } else { "::1" }.into(),
            ttl: 60,
        }]
    } else {
        return broken();
    };
    let mut local = None;
    out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for record in records {
        let ip: std::net::IpAddr = record.address.parse().map_err(|_| BROKEN.to_owned())?;
        if local
            .replace(ip.is_loopback())
            .is_some_and(|prior| prior != ip.is_loopback())
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            return broken();
        }
        out.extend([0xc0, 0x0c]);
        out.extend(q.kind.to_be_bytes());
        out.extend(INTERNET.to_be_bytes());
        out.extend(record.ttl.min(60).to_be_bytes());
        match ip {
            std::net::IpAddr::V4(v4) if q.kind == A && !v4.is_broadcast() => {
                out.extend([0, 4]);
                out.extend(v4.octets());
            }
            std::net::IpAddr::V6(v6) if q.kind == AAAA && v6.to_ipv4_mapped().is_none() => {
                out.extend([0, 16]);
                out.extend(v6.octets());
            }
            _ => return broken(),
        }
    }
    if out.len() > u16::MAX as usize {
        return broken();
    }
    Ok(out)
}

#[test]
fn direct_answers_are_scoped_to_one_question_and_one_address_class() {
    let mut q = query("dev.localhost", 42).unwrap();
    let mut a = direct(&q, None).unwrap();
    assert_eq!(
        reply(&a, Some(&q)).unwrap().addresses[0].address,
        "127.0.0.1"
    );
    assert!(direct(&query("local.example.org", 42).unwrap(), None).is_err());
    let offset = a.len() - 16;
    a.extend_from_within(offset..);
    a[7] = 2;
    let end = a.len();
    a[end - 4..].copy_from_slice(&[192, 0, 2, 1]);
    assert!(direct(&q, Some(&a)).is_err());
    a[7] = 1;
    a[11] = 1;
    assert_eq!(direct(&q, Some(&a)).unwrap(), direct(&q, None).unwrap());
    let size = q.len();
    q[size - 3] = 28;
    let v6 = direct(&q, None).unwrap();
    assert_eq!(reply(&v6, Some(&q)).unwrap().addresses[0].address, "::1");
    assert!(direct(&q, Some(&a)).is_err());
}

/// An A query with recursion desired, as a service resolves its VPN servers' names.
pub fn query(name: &str, id: u16) -> Result<Vec<u8>, String> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err("Некорректное имя сервера VPN.".into());
    }
    for label in name.split('.') {
        let printable = label.bytes().all(|byte| (33..=126).contains(&byte));
        if label.is_empty() || label.len() > 63 || !printable {
            return Err("Некорректное имя сервера VPN.".into());
        }
        message.push(label.len() as u8);
        message.extend(label.bytes());
    }
    message.extend([0, 0, 1, 0, 1]);
    Ok(message)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolver {
    None,
    Network,
    Tunnel,
}

impl Resolver {
    pub fn for_traffic(traffic: &crate::Traffic, own_dns: bool) -> Self {
        match traffic {
            crate::Traffic::Direct => Self::Network,
            crate::Traffic::Tunnel if own_dns => Self::Tunnel,
            crate::Traffic::Tunnel | crate::Traffic::Blocked => Self::None,
        }
    }
}

/// The legacy macOS operation explicitly allows the network resolver when a live
/// tunnel has none. Windows uses route_decision and requires DNS on the chosen path.
pub fn upstream(traffic: &str, own_dns: bool) -> Result<&'static str, String> {
    let traffic = match traffic {
        "direct" => crate::Traffic::Direct,
        "tunnel" if !own_dns => return Ok("network"),
        "tunnel" => crate::Traffic::Tunnel,
        "blocked" => crate::Traffic::Blocked,
        _ => return Err("Ядро Коммутатора получило повреждённый запрос.".into()),
    };
    Ok(match Resolver::for_traffic(&traffic, own_dns) {
        Resolver::Network => "network",
        Resolver::Tunnel => "tunnel",
        Resolver::None => "none",
    })
}
