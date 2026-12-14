//! Demultiplex virtual destinations before handing a flow to a transport.
//! The adapter owns individual sockets and must close them when it replaces Routes.
use super::Table;
use crate::{Policy, RouteRequest, Traffic};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Packet {
    pub protocol: Protocol,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

impl Packet {
    /// Read a complete IP datagram from TUN. Do not infer ports from fragments,
    /// IPv6 extension headers or IP options. The transport validates checksums.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let (source, destination, next, segment) = match *bytes.first()? {
            0x45 if usize::from(word(bytes, 2)?) == bytes.len()
                && word(bytes, 6)? & !0x4000 == 0 =>
            {
                let addr = |at| {
                    Some(IpAddr::V4(Ipv4Addr::from(
                        <[u8; 4]>::try_from(bytes.get(at..at + 4)?).ok()?,
                    )))
                };
                (addr(12)?, addr(16)?, bytes[9], bytes.get(20..)?)
            }
            byte if byte >> 4 == 6 && usize::from(word(bytes, 4)?) + 40 == bytes.len() => {
                let addr = |at| {
                    Some(IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(bytes.get(at..at + 16)?).ok()?,
                    )))
                };
                (addr(8)?, addr(24)?, bytes[6], bytes.get(40..)?)
            }
            _ => return None,
        };
        let protocol = match next {
            6 if (20..=segment.len()).contains(&(usize::from(segment.get(12)? >> 4) * 4)) => {
                Protocol::Tcp
            }
            17 if segment.len() >= 8 && usize::from(word(segment, 4)?) == segment.len() => {
                Protocol::Udp
            }
            _ => return None,
        };
        let source = SocketAddr::new(source, word(segment, 0)?);
        let destination = SocketAddr::new(destination, word(segment, 2)?);
        (source.port() != 0 && destination.port() != 0).then_some(Self {
            protocol,
            source,
            destination,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct Destination {
    pub direction: Option<usize>,
    pub traffic: Traffic,
    pub remote: SocketAddr,
    pub interface: u32,
}

pub struct Routes {
    policy: Policy,
    // A numeric interface can be reused after a tunnel restarts.
    generation: Arc<()>,
}

pub struct Flow {
    generation: Arc<()>,
    client: Packet,
    target: Destination,
}

impl Routes {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            generation: Arc::new(()),
        }
    }

    /// The caller validates the actual adapter, socket and WFP permission, not just
    /// the interface selected by the rules. None is a denial, never a default socket.
    pub fn open(
        &self,
        table: &Table,
        client: Packet,
        now: u64,
        state: impl FnOnce(Option<usize>, IpAddr) -> Option<(RouteRequest, u32)>,
        confirmed: impl FnOnce(&Destination) -> bool,
    ) -> Option<Flow> {
        if client.source.is_ipv4() != client.destination.is_ipv4()
            || client.destination.port() == 0
            || client.source.port() == 0
        {
            return None;
        }
        let (name, real) = table.lookup(client.destination.ip(), now)?;
        let matched = self
            .policy
            .match_address(real, self.policy.match_domain(name));
        let direction = self.policy.select(matched);
        let (mut request, interface) = state(direction, real)?;
        request.family = if real.is_ipv4() { 4 } else { 6 };
        let decision = request.decide();
        if interface == 0 || decision.traffic == Traffic::Blocked {
            return None;
        }
        let target = Destination {
            direction,
            traffic: decision.traffic,
            remote: SocketAddr::new(real, client.destination.port()),
            interface,
        };
        confirmed(&target).then(|| Flow {
            generation: self.generation.clone(),
            client,
            target,
        })
    }

    /// Only the transport that owns this exact flow can keep it alive after DNS expiry.
    pub fn outbound(
        &self,
        flow: &Flow,
        packet: Packet,
        confirmed: impl FnOnce(&Destination) -> bool,
    ) -> Option<Destination> {
        (Arc::ptr_eq(&self.generation, &flow.generation)
            && packet == flow.client
            && confirmed(&flow.target))
        .then_some(flow.target)
    }

    pub fn inbound(
        &self,
        flow: &Flow,
        source: SocketAddr,
        confirmed: impl FnOnce(&Destination) -> bool,
    ) -> Option<Packet> {
        if !Arc::ptr_eq(&self.generation, &flow.generation)
            || source != flow.target.remote
            || !confirmed(&flow.target)
        {
            return None;
        }
        Some(Packet {
            protocol: flow.client.protocol,
            source: flow.client.destination,
            destination: flow.client.source,
        })
    }
}
