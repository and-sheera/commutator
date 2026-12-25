//! Immutable engine rules. The adapters supply validated interface identities,
//! never ports, credentials or runtime DNS answers. The last row is catch-all.
use crate::{Network, Path, RouteRequest, Traffic, dns::Resolver};
#[cfg(feature = "mihomo-preview")]
pub mod mihomo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Deserialize)]
pub(crate) struct Lane {
    domains: Vec<String>,
    networks: Vec<String>,
    interface: Option<String>,
    direct: bool,
    dns: bool,
    ipv6: bool,
}

#[derive(Serialize, Debug, PartialEq)]
pub(crate) struct Rule {
    domains: BTreeSet<String>,
    networks4: BTreeSet<String>,
    networks6: BTreeSet<String>,
    exit4: Option<String>,
    exit6: Option<String>,
    resolver: Option<String>,
}

// Explicit direction rules precede these suffixes. The catch-all follows them.
// "local.example.org" is not a local suffix.
pub(crate) const LOCAL_DOMAINS: [&str; 5] = ["localhost", "local", "lan", "internal", "home.arpa"];

const INVALID: &str = "Некорректный план маршрутизации.";

pub(crate) fn compile(lanes: Vec<Lane>) -> Result<Vec<Rule>, String> {
    if lanes.is_empty() {
        return Err(INVALID.into());
    }
    let last = lanes.len() - 1;
    let mut result = Vec::new();
    for (rank, lane) in lanes.into_iter().enumerate() {
        // Only sort within a lane. A broader earlier rule must still win.
        let mut domains = BTreeSet::new();
        let mut networks4 = BTreeSet::new();
        let mut networks6 = BTreeSet::new();
        if rank != last {
            for domain in lane.domains {
                let name = crate::rules::normalize_domain(&domain).ok_or(INVALID)?;
                domains.insert(name);
            }
            for value in lane.networks {
                let net = Network::parse(&value).ok_or(INVALID)?;
                let set = if net.address.is_ipv4() {
                    &mut networks4
                } else {
                    &mut networks6
                };
                set.insert(format!("{}/{}", net.address, net.prefix));
            }
        }
        let device = lane.interface.filter(|id| !id.trim().is_empty());
        let path = match (device.is_some(), lane.direct) {
            (false, _) => Path::Unavailable,
            (true, true) => Path::Direct,
            (true, false) => Path::TunnelUp,
        };
        let decide = |family| {
            RouteRequest {
                path,
                family,
                block: true,
                ipv6: lane.ipv6,
                own_dns: lane.dns,
            }
            .decide()
        };
        // An unavailable DNS path cannot inherit the next lane's resolver.
        let resolver = device.filter(|_| lane.dns && decide(4).resolver != Resolver::None);
        result.push(Rule {
            domains,
            networks4,
            networks6,
            exit4: resolver.clone(),
            exit6: resolver
                .clone()
                .filter(|_| lane.ipv6 && decide(6).traffic != Traffic::Blocked),
            resolver,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lane(device: &str) -> Lane {
        Lane {
            domains: vec!["a.test".into(), "a.test".into()],
            networks: vec!["192.0.2.9/24".into(), "2001:db8::1/64".into()],
            interface: Some(device.into()),
            direct: false,
            dns: true,
            ipv6: true,
        }
    }

    #[test]
    fn priority_families_and_dns_are_bound_together() {
        let mut missing = lane("2");
        missing.dns = false;
        let mut fallback = lane("3");
        fallback.ipv6 = false;
        let rules = compile(vec![missing, lane("1"), fallback]).unwrap();
        assert_eq!(rules[0].resolver, None);
        assert_eq!(rules[0].exit4, None);
        assert_eq!(rules[1].domains.len(), 1);
        assert!(rules[1].networks4.contains("192.0.2.0/24"));
        assert!(rules[1].networks6.contains("2001:db8::/64"));
        assert_eq!(rules[1].exit6.as_deref(), Some("1"));
        assert_eq!(rules[2].resolver.as_deref(), Some("3"));
        assert!(rules[2].domains.is_empty() && rules[2].networks4.is_empty());
        assert_eq!(rules[2].exit6, None);
        assert!(compile(vec![]).is_err());
    }
}
