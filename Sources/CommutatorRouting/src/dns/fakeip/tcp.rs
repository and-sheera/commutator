//! One application-facing TCP endpoint per authorized virtual tuple. Only the
//! socket on the other side of the bridge ever sees the real destination.
use super::{Packet, Protocol};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::VecDeque;
use std::net::IpAddr;

const QUEUE: usize = 16;
const WINDOW: usize = 32768;

#[derive(Default)]
struct Link {
    input: Option<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
}

struct Input(Vec<u8>);
struct Output<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for Input {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl phy::TxToken for Output<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut frame = vec![0; len];
        let result = write(&mut frame);
        self.0.push_back(frame);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Input;
    type TxToken<'a> = Output<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }

    fn receive(&mut self, now: Instant) -> Option<(Input, Output<'_>)> {
        let frame = self.input.take()?;
        Some((Input(frame), self.transmit(now)?))
    }

    fn transmit(&mut self, _: Instant) -> Option<Output<'_>> {
        (self.output.len() < QUEUE).then_some(Output(&mut self.output))
    }
}

pub(crate) struct Stream {
    tuple: Packet,
    interface: Interface,
    link: Link,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    started: std::time::Instant,
}

impl Stream {
    pub fn accept(frame: &[u8], seed: u64) -> Option<Self> {
        let tuple = Packet::read(frame)?;
        let v4 = tuple.destination.is_ipv4();
        if tuple.protocol != Protocol::Tcp
            || tuple.destination.port() == 53
            || frame[if v4 { 33 } else { 53 }] & 0x3f != 2
        {
            return None;
        }
        let mut link = Link::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut interface = Interface::new(config, &mut link, Instant::ZERO);
        let address = tuple.destination.ip();
        interface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(address.into(), if v4 { 32 } else { 128 }))
                .unwrap();
        });
        match tuple.source.ip() {
            IpAddr::V4(ip) => {
                interface.routes_mut().add_default_ipv4_route(ip).ok()?;
            }
            IpAddr::V6(ip) => {
                interface.routes_mut().add_default_ipv6_route(ip).ok()?;
            }
        }
        let buffer = || SocketBuffer::new(vec![0; WINDOW]);
        let mut socket = Socket::new(buffer(), buffer());
        socket.set_timeout(Some(Duration::from_secs(30)));
        socket.set_ack_delay(None);
        socket.listen(tuple.destination).ok()?;
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        let mut stream = Self {
            tuple,
            interface,
            link,
            sockets,
            handle,
            started: std::time::Instant::now(),
        };
        // Let the stack validate both checksums before reserving a real port.
        stream.poll(frame, Instant::ZERO);
        (stream.socket().state() == State::SynReceived).then_some(stream)
    }

    fn socket(&mut self) -> &mut Socket<'static> {
        self.sockets.get_mut(self.handle)
    }

    fn poll(&mut self, frame: &[u8], now: Instant) {
        if Packet::read(frame) == Some(self.tuple) {
            self.link.input = Some(frame.to_vec());
        }
        self.interface.poll(now, &mut self.link, &mut self.sockets);
    }

    // One serialized caller per handle. A failed operation retires the stream.
    pub fn exchange(&mut self, op: u32, bytes: &mut [u8]) -> Option<usize> {
        match op {
            0 => {
                let elapsed = self.started.elapsed().as_millis() as i64;
                self.poll(bytes, Instant::from_millis(elapsed));
                Some(usize::from(!matches!(
                    self.socket().state(),
                    State::Closed | State::Listen
                )))
            }
            1 => {
                let Some(frame) = self.link.output.pop_front() else {
                    return Some(0);
                };
                bytes.get_mut(..frame.len())?.copy_from_slice(&frame);
                Some(frame.len())
            }
            2 => {
                let socket = self.socket();
                if socket.can_recv() {
                    socket.peek_slice(bytes).ok()
                } else {
                    Some(0)
                }
            }
            // Consume only the prefix accepted by the nonblocking upstream.
            3 => self.socket().recv_slice(bytes).ok(),
            4 => {
                let socket = self.socket();
                Some(if socket.can_send() {
                    socket.send_capacity() - socket.send_queue()
                } else {
                    0
                })
            }
            5 => self.socket().send_slice(bytes).ok(),
            6 => {
                self.socket().close();
                Some(0)
            }
            7 => {
                let socket = self.socket();
                Some(usize::from(
                    !socket.may_recv() && socket.state() != State::SynReceived,
                ))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{Ipv4Packet, TcpPacket};

    fn frame(seq: u32, ack: Option<u32>, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 40 + data.len()];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
        bytes[8..10].copy_from_slice(&[64, 6]);
        bytes[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 19, 0, 1]);
        bytes[20..24].copy_from_slice(&[0xc0, 0, 1, 187]);
        bytes[24..28].copy_from_slice(&seq.to_be_bytes());
        bytes[28..32].copy_from_slice(&ack.unwrap_or_default().to_be_bytes());
        bytes[32..35].copy_from_slice(&[0x50, if ack.is_some() { 16 } else { 2 }, 64]);
        bytes[40..].copy_from_slice(data);
        let mut ip = Ipv4Packet::new_checked(&mut bytes[..]).unwrap();
        ip.fill_checksum();
        let endpoints = (ip.src_addr().into(), ip.dst_addr().into());
        TcpPacket::new_checked(ip.payload_mut())
            .unwrap()
            .fill_checksum(&endpoints.0, &endpoints.1);
        bytes
    }

    #[test]
    fn lost_syn_ack_retries_then_expires_without_a_client() {
        let syn = frame(100, None, &[]);
        let mut stream = Stream::accept(&syn, 7).unwrap();
        let first = stream.link.output.pop_front().unwrap();
        stream.poll(&[], Instant::from_millis(5000));
        let retry = stream.link.output.pop_front().unwrap();
        assert_eq!(&first[20..34], &retry[20..34]);
        stream.poll(&[], Instant::from_millis(35000));
        assert!(matches!(
            stream.socket().state(),
            State::Closed | State::Listen
        ));
    }

    #[test]
    fn reordered_and_duplicate_bytes_drain_only_as_accepted() {
        let syn = frame(100, None, &[]);
        let mut stream = Stream::accept(&syn, 7).unwrap();
        let first = stream.link.output.pop_front().unwrap();
        let ack = Some(u32::from_be_bytes(first[24..28].try_into().unwrap()).wrapping_add(1));
        let mut scratch = [0; 16];
        stream.poll(&frame(101, ack, b""), Instant::from_millis(1));
        stream.poll(&frame(104, ack, b"def"), Instant::from_millis(2));
        assert_eq!(stream.exchange(2, &mut scratch), Some(0));
        for time in 3..=4 {
            stream.poll(&frame(101, ack, b"abc"), Instant::from_millis(time));
        }
        assert_eq!(stream.exchange(2, &mut scratch), Some(6));
        assert_eq!(&scratch[..6], b"abcdef");
        assert_eq!(stream.exchange(3, &mut scratch[..2]), Some(2));
        assert_eq!(stream.exchange(2, &mut scratch), Some(4));
        assert_eq!(&scratch[..4], b"cdef");
        assert_eq!(stream.exchange(4, &mut []), Some(WINDOW));
        assert_eq!(stream.exchange(5, &mut vec![1; WINDOW]), Some(WINDOW));
        assert_eq!(stream.exchange(4, &mut []), Some(0));
    }
}
