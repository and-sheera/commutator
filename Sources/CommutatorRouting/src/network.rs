use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address range of either family. Policy queries compare only the first `prefix` bits, so
/// the address need not be masked; ranges built by `new` and `parse` are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u32,
}

impl Network {
    pub fn host(address: IpAddr) -> Self {
        Self {
            address,
            prefix: bits(address),
        }
    }

    pub fn new(address: IpAddr, prefix: u32) -> Self {
        let bits = bits(address);
        let prefix = prefix.min(bits);
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (bits - prefix)
        };
        Self {
            address: from_value(address, value(address) & mask),
            prefix,
        }
    }

    /// `address/prefix`, or a bare address for that single host.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let prefix = match prefix {
            // Digits only: "+8" or " 8" is a typo, not a prefix.
            Some(prefix) if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) => {
                prefix
                    .parse()
                    .ok()
                    .filter(|&prefix| prefix <= bits(address))?
            }
            Some(_) => return None,
            None => bits(address),
        };
        Some(Self::new(address, prefix))
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        bits(self.address) == bits(candidate)
            && (self.prefix == 0
                || (value(self.address) ^ value(candidate))
                    >> bits(candidate).saturating_sub(self.prefix)
                    == 0)
    }

    /// What is left of this range once `other` is taken out, as ranges that do not overlap.
    fn excluding(self, other: Network) -> Vec<Network> {
        if other.prefix <= self.prefix && other.contains(self.address) {
            return Vec::new();
        }
        if !self.contains(other.address) {
            return vec![self];
        }
        // Each sibling along the excluded prefix covers a disjoint part of the remainder.
        let bits = bits(self.address);
        (self.prefix + 1..=other.prefix)
            .map(|prefix| {
                let sibling = value(other.address) ^ (1u128 << (bits - prefix));
                Network::new(from_value(self.address, sibling), prefix)
            })
            .collect()
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

fn bits(address: IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn value(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u32::from(address).into(),
        IpAddr::V6(address) => address.into(),
    }
}

fn from_value(family: IpAddr, value: u128) -> IpAddr {
    match family {
        IpAddr::V4(_) => Ipv4Addr::from(value as u32).into(),
        IpAddr::V6(_) => Ipv6Addr::from(value).into(),
    }
}

/// Lays out the networks of each lane, in priority order, so that no two overlap: a higher lane
/// keeps all of its range, and a lower one keeps only what no higher lane or exception claims.
/// Windows filters cannot rely on the longest prefix winning, so every range must be exact.
pub fn layout(exceptions: &[Network], lanes: &[Vec<Network>]) -> Vec<(Network, usize)> {
    let mut covered = exceptions.to_vec();
    let mut result = Vec::new();
    for (lane, networks) in lanes.iter().enumerate() {
        for &network in networks {
            let mut remaining = vec![network];
            for &previous in &covered {
                if previous.prefix <= network.prefix && previous.contains(network.address) {
                    remaining.clear();
                    break;
                }
                if network.contains(previous.address) {
                    remaining = remaining
                        .into_iter()
                        .flat_map(|part| part.excluding(previous))
                        .collect();
                }
            }
            result.extend(remaining.into_iter().map(|part| (part, lane)));
            covered.push(network);
        }
    }
    result
}
