use std::net::IpAddr;

mod ffi;

pub enum Path {
    Direct,
    TunnelUp,
    TunnelDown,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Traffic {
    Blocked = 0,
    Direct = 1,
    Tunnel = 2,
}

pub fn select_direction(matched: Option<usize>, fallback: Option<usize>) -> Option<usize> {
    matched.or(fallback)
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

struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    fn contains(&self, candidate: IpAddr) -> bool {
        match (self.address, candidate) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                (u32::from(network) ^ u32::from(address)).leading_zeros() >= self.prefix
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                (u128::from(network) ^ u128::from(address)).leading_zeros() >= self.prefix
            }
            _ => false,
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
