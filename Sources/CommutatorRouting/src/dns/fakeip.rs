//! Experimental virtual DNS destinations. The caller owns the protected, boot-scoped
//! snapshot and confirms paths. Never publish an answer before committing its bindings.
use super::{A, AAAA, CNAME, HEADER, INTERNET, question, read_name, read16, read32, reply};
use crate::{network::Network, rules::normalize_domain};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) mod bridge;
mod flow;
#[cfg(all(feature = "ffi", feature = "fakeip"))]
pub(crate) mod tcp;
mod udp;
pub use flow::{Destination, Flow, Packet, Protocol, Routes};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Unsupported,
    Overlap,
    Exhausted,
    Unconfirmed,
    Storage,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Lease {
    name: String,
    real: IpAddr,
    expires: u64,
}

/// Keep one table per family for the lifetime of a boot. Do not log its contents.
#[derive(Clone)]
pub struct Table {
    pool: Network,
    high_water: u64,
    leases: BTreeMap<IpAddr, Lease>,
}

impl Table {
    pub fn new(pool: Network, occupied: &[Network]) -> Result<Self, Refusal> {
        let allowed = match pool.address {
            IpAddr::V4(_) => Network::new(Ipv4Addr::new(198, 18, 0, 0).into(), 15),
            IpAddr::V6(_) => Network::new(Ipv6Addr::from(0xfd_u128 << 120).into(), 8),
        };
        let width = if pool.address.is_ipv4() { 32 } else { 128 };
        if !allowed.contains(pool.address)
            || pool.prefix < allowed.prefix
            || pool.prefix > width - 2
            || pool != Network::new(pool.address, pool.prefix)
            || occupied
                .iter()
                .any(|net| net.contains(pool.address) || pool.contains(net.address))
        {
            return Err(Refusal::Overlap);
        }
        Ok(Self {
            pool,
            high_water: 0,
            leases: BTreeMap::new(),
        })
    }

    fn limit(&self) -> u64 {
        // Never reassign expired addresses. A client can retain them past DNS expiry.
        let width = if self.pool.address.is_ipv4() { 32 } else { 128 };
        (1_u64 << (width - self.pool.prefix).min(17)) - 2
    }

    fn address_at(&self, n: u64) -> Result<IpAddr, Refusal> {
        if n > self.limit() {
            return Err(Refusal::Exhausted);
        }
        Ok(match self.pool.address {
            IpAddr::V4(base) => Ipv4Addr::from(u32::from(base) + n as u32).into(),
            IpAddr::V6(base) => Ipv6Addr::from(u128::from(base) + u128::from(n)).into(),
        })
    }

    /// The caller verifies the resolver and generation before entering, and keeps
    /// that policy stable until the answer is delivered. Time is in seconds.
    pub fn answer(
        &mut self,
        query: &[u8],
        upstream: &[u8],
        now: u64,
        mut permitted: impl FnMut(&str, IpAddr) -> bool,
        checkpoint: impl FnOnce(&Self) -> bool,
    ) -> Result<Vec<u8>, Refusal> {
        let input = checked_set(query, upstream).ok_or(Refusal::Unsupported)?;
        if !input.real.iter().all(|&ip| permitted(&input.name, ip)) {
            return Err(Refusal::Unconfirmed);
        }
        let mut next = self.candidate(now);
        let (packet, _) = next.stage(query, input, now)?;
        if !checkpoint(&next) {
            return Err(Refusal::Storage);
        }
        *self = next;
        Ok(packet)
    }

    fn candidate(&self, now: u64) -> Self {
        let mut next = self.clone();
        next.leases.retain(|_, lease| lease.expires > now);
        next
    }

    // A bad reply must not consume slots or extend leases in the rest of the batch.
    fn stage(&mut self, query: &[u8], input: Set, now: u64) -> Result<(Vec<u8>, u64), Refusal> {
        if input
            .real
            .iter()
            .any(|&ip| ip.is_ipv4() != self.pool.address.is_ipv4() || self.pool.contains(ip))
        {
            return Err(Refusal::Unconfirmed);
        }
        let expires = now
            .checked_add(u64::from(input.ttl))
            .ok_or(Refusal::Unsupported)?;
        let mut high = self.high_water;
        let mut changes = Vec::new();
        let mut packet = query[..input.question_end].to_vec();
        packet[2] = 0x80 | (query[2] & 1);
        packet[3] = 0x80;
        packet[6..8].copy_from_slice(&(input.real.len() as u16).to_be_bytes());
        packet[8..HEADER].fill(0);
        for real in input.real {
            let existing = self
                .leases
                .iter()
                .find(|(_, lease)| lease.name == input.name && lease.real == real);
            let (address, until) = if let Some((&ip, lease)) = existing {
                (ip, lease.expires.max(expires))
            } else {
                high += 1;
                (self.address_at(high)?, expires)
            };
            changes.push((
                address,
                Lease {
                    name: input.name.clone(),
                    real,
                    expires: until,
                },
            ));
            packet.extend([0xc0, 12]);
            packet.extend(&query[input.question_end - 4..input.question_end]);
            packet.extend(input.ttl.to_be_bytes());
            match address {
                IpAddr::V4(ip) => {
                    packet.extend([0, 4]);
                    packet.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    packet.extend([0, 16]);
                    packet.extend(ip.octets());
                }
            }
        }
        if query.len() > input.question_end {
            packet[11] = 1;
            packet.extend([0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        }
        // Never return a subset or an oversized UDP reply.
        if packet.len() > 512 {
            return Err(Refusal::Unsupported);
        }
        self.high_water = high;
        self.leases.extend(changes);
        Ok((packet, expires))
    }

    /// Resolves only the virtual destination. The current policy must still allow the path.
    pub fn lookup(&self, ip: IpAddr, now: u64) -> Option<(&str, IpAddr)> {
        let lease = self.leases.get(&ip)?;
        (now < lease.expires).then_some((&lease.name, lease.real))
    }
}

struct Set {
    name: String,
    question_end: usize,
    ttl: u32,
    real: Vec<IpAddr>,
}

// Accept only an empty EDNS(0) OPT with no flags. Unknown data can carry
// signatures or hints about real addresses and must never be copied.
fn plain_tail(bytes: &[u8], at: usize) -> Option<()> {
    match (read16(bytes, 10).ok()?, bytes.get(at..)?) {
        (0, []) | (1, [0, 0, 41, _, _, 0, 0, 0, 0, 0, 0]) => Some(()),
        _ => None,
    }
}

fn unsupported_target(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || matches!(ip, IpAddr::V4(v) if v.is_link_local() || v.is_broadcast())
        || matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local() || v.to_ipv4_mapped().is_some())
}

fn checked_set(query: &[u8], upstream: &[u8]) -> Option<Set> {
    let q = question(query).ok()?;
    if !matches!(q.kind, A | AAAA)
        || normalize_domain(&q.name)? != q.name
        || read16(query, 2).ok()? & !0x0100 != 0
        || read32(query, 6).ok()? != 0
        || read16(upstream, 2).ok()? & !0x8580 != 0
        || read16(upstream, 8).ok()? != 0
    {
        return None;
    }
    plain_tail(query, q.end)?;
    let count = read16(upstream, 6).ok()?;
    if !(1..=64).contains(&count) {
        return None;
    }
    let mut at = question(upstream).ok()?.end;
    for _ in 0..count {
        read_name(upstream, &mut at).ok()?;
        let kind = read16(upstream, at).ok()?;
        if (kind != q.kind && kind != CNAME) || read16(upstream, at + 2).ok()? != INTERNET {
            return None;
        }
        at += 10 + usize::from(read16(upstream, at + 8).ok()?);
    }
    plain_tail(upstream, at)?;
    let decoded = reply(upstream, Some(query)).ok()?;
    if decoded.addresses.is_empty()
        || decoded.addresses.len() + decoded.cnames.len() != usize::from(count)
    {
        return None;
    }
    // Flatten one unambiguous chain. The virtual address belongs to the original
    // question; exposing a shared alias would merge cache entries across names.
    let mut owner = q.name.as_str();
    let mut visited = BTreeSet::new();
    for _ in 0..decoded.cnames.len() {
        if !visited.insert(owner) {
            return None;
        }
        let alias = decoded.cnames.iter().find(|alias| alias.name == owner)?;
        owner = &alias.canonical_name;
    }
    if visited.contains(owner) {
        return None;
    }
    let mut ttl = 60;
    let mut real = Vec::new();
    for record in decoded.addresses {
        let ip: IpAddr = record.address.parse().ok()?;
        if record.name != owner || record.ttl == 0 || unsupported_target(ip) {
            return None;
        }
        ttl = ttl.min(record.ttl);
        if !real.contains(&ip) {
            real.push(ip);
        }
    }
    Some(Set {
        name: q.name,
        question_end: q.end,
        ttl,
        real,
    })
}
