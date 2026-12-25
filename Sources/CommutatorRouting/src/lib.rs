use std::net::IpAddr;

mod call;
// The C ABI for Swift and C#. The Slint shell links the crate directly and leaves it out, so its
// library does not export a second copy of these symbols next to the app's own.
pub mod dns;
#[cfg(feature = "ffi")]
mod ffi;
pub mod legacy;
pub mod network;
pub mod openvpn;
mod plan;
pub mod redact;
pub mod rules;
pub mod settings;
pub mod transfer;
pub mod version;
pub mod wireguard;
pub mod xray;

pub use call::call;
use network::Network;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Path {
    Direct,
    TunnelUp,
    TunnelDown,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum Traffic {
    Blocked = 0,
    Direct = 1,
    Tunnel = 2,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Normal,
    Unassigned,
    Outage,
    NoIpv6,
    UnsupportedFamily,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub traffic: Traffic,
    pub resolver: dns::Resolver,
    pub reason: Reason,
}

pub fn select_direction(matched: Option<usize>, fallback: Option<usize>) -> Option<usize> {
    matched.or(fallback)
}

#[derive(Deserialize)]
struct AddressClaim {
    rank: usize,
    // The effective profile for this family, including direct fallback or a block.
    path: Option<String>,
}

// Priority resolves overlapping rules for one name. Across different names it
// can only decide which label to display once all paths agree.
fn address_owner(claims: &[AddressClaim]) -> Option<usize> {
    let first = claims.iter().min_by_key(|claim| claim.rank)?;
    claims
        .iter()
        .all(|claim| claim.path == first.path)
        .then_some(first.rank)
}

#[derive(Deserialize)]
pub struct RouteRequest {
    pub path: Path,
    pub family: u32,
    pub block: bool,
    pub ipv6: bool,
    pub own_dns: bool,
}

impl RouteRequest {
    /// Evaluate the selected direction. Family support matters only for a live tunnel:
    /// an explicit direct exit during an outage uses the ordinary network's capabilities.
    pub fn decide(&self) -> Decision {
        let (traffic, reason) = match (self.family, self.path) {
            (4 | 6, Path::Unavailable) => (Traffic::Blocked, Reason::Unassigned),
            (4 | 6, Path::TunnelDown) => (self.path.traffic(self.block), Reason::Outage),
            (6, Path::TunnelUp) if !self.ipv6 => (Traffic::Blocked, Reason::NoIpv6),
            (4 | 6, _) => (self.path.traffic(self.block), Reason::Normal),
            _ => (Traffic::Blocked, Reason::UnsupportedFamily),
        };
        Decision {
            resolver: dns::Resolver::for_traffic(&traffic, self.own_dns),
            traffic,
            reason,
        }
    }
}

impl Path {
    pub fn traffic(&self, block_when_down: bool) -> Traffic {
        match self {
            Self::Direct => Traffic::Direct,
            Self::TunnelUp => Traffic::Tunnel,
            Self::TunnelDown if !block_when_down => Traffic::Direct,
            Self::TunnelDown | Self::Unavailable => Traffic::Blocked,
        }
    }
}

/// Claims made by routes in the order they will be applied.
#[derive(Default)]
pub struct NetworkClaims(Vec<Network>);

impl NetworkClaims {
    pub fn claim(&mut self, address: IpAddr, prefix: u32) -> bool {
        if self
            .0
            .iter()
            .any(|network| network.prefix <= prefix && network.contains(address))
        {
            return false;
        }
        self.0.push(Network { address, prefix });
        true
    }
}

#[derive(Default)]
struct Rules {
    domains: Vec<String>,
    networks: Vec<Network>,
}

/// Rules are already validated and normalized by the service that owns them.
pub struct Policy {
    directions: Vec<Rules>,
    fallback: Option<usize>,
}

impl Policy {
    pub fn new(direction_count: usize, fallback: Option<usize>) -> Self {
        Self {
            directions: (0..direction_count).map(|_| Rules::default()).collect(),
            fallback: fallback.filter(|&rank| rank < direction_count),
        }
    }

    pub fn add_domain(&mut self, rank: usize, suffix: String) {
        self.directions[rank].domains.push(suffix);
    }

    pub fn add_network(&mut self, rank: usize, address: IpAddr, prefix: u32) {
        self.directions[rank]
            .networks
            .push(Network { address, prefix });
    }

    pub fn match_domain(&self, name: &str) -> Option<usize> {
        self.directions.iter().position(|rules| {
            rules.domains.iter().any(|suffix| {
                name.len().checked_sub(suffix.len()).is_some_and(|start| {
                    (start == 0 || name.as_bytes()[start - 1] == b'.')
                        && name.as_bytes()[start..].eq_ignore_ascii_case(suffix.as_bytes())
                })
            })
        })
    }

    pub fn select(&self, matched: Option<usize>) -> Option<usize> {
        select_direction(matched, self.fallback)
    }

    pub fn match_address(&self, address: IpAddr, name_rank: Option<usize>) -> Option<usize> {
        self.directions
            .iter()
            .take(name_rank.unwrap_or(self.directions.len()))
            .position(|rules| {
                rules
                    .networks
                    .iter()
                    .any(|network| network.contains(address))
            })
            .or(name_rank)
    }
}
