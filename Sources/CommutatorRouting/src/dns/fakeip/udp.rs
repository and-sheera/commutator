//! Whole UDP datagrams at the virtual adapter boundary. No checksum offload,
//! IPv4 options, fragments, IPv6 extension headers or jumbograms here.
use super::{Packet, Protocol};

// The largest accepted datagram has fewer than 33k words.
fn sum(bytes: &[u8]) -> u32 {
    let mut pairs = bytes.chunks_exact(2);
    let words: u32 = pairs
        .by_ref()
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    words + pairs.remainder().first().map_or(0, |b| u32::from(*b) << 8)
}

fn checksum(mut value: u32) -> u16 {
    while value > 0xffff {
        value = (value & 0xffff) + (value >> 16);
    }
    !(value as u16)
}

fn udp_checksum(frame: &[u8], header: usize) -> u16 {
    let addresses = if header == 20 {
        &frame[12..20]
    } else {
        &frame[8..40]
    };
    let udp = &frame[header..];
    checksum(sum(addresses) + 17 + udp.len() as u32 + sum(udp))
}

fn ip_header(frame: &[u8]) -> Option<usize> {
    let header = match frame.first()? >> 4 {
        4 => 20,
        6 => 40,
        _ => return None,
    };
    (header + 8..=65535)
        .contains(&frame.len())
        .then_some(header)
}

impl Packet {
    /// Require checksums on this private link for both families.
    pub fn udp_payload(frame: &[u8]) -> Option<&[u8]> {
        let header = ip_header(frame)?;
        if Self::read(frame)?.protocol != Protocol::Udp
            || (header == 20 && (frame[8] == 0 || checksum(sum(&frame[..20])) != 0))
            || (header == 40 && frame[7] == 0)
            || frame[header + 6..header + 8] == [0, 0]
            || udp_checksum(frame, header) != 0
        {
            return None;
        }
        Some(&frame[header + 8..])
    }

    /// The caller sets only the family nibble, addresses, ports and payload.
    /// Always construct a fresh IP header, even for an empty datagram.
    pub fn seal_udp(frame: &mut [u8]) -> Option<()> {
        let header = ip_header(frame)?;
        let len = frame.len() as u16;
        let size = (len - header as u16).to_be_bytes();
        if header == 20 {
            frame[..12].fill(0);
            frame[0] = 0x45;
            frame[2..4].copy_from_slice(&len.to_be_bytes());
            frame[6] = 0x40;
            frame[8] = 64;
            frame[9] = 17;
            let check = checksum(sum(&frame[..20]));
            frame[10..12].copy_from_slice(&check.to_be_bytes());
        } else {
            frame[..8].fill(0);
            frame[0] = 0x60;
            frame[4..6].copy_from_slice(&size);
            frame[6] = 17;
            frame[7] = 64;
        }
        frame[header + 4..header + 6].copy_from_slice(&size);
        frame[header + 6..header + 8].fill(0);
        let check = match udp_checksum(frame, header) {
            0 => u16::MAX,
            v => v,
        };
        frame[header + 6..header + 8].copy_from_slice(&check.to_be_bytes());
        Self::read(frame)?;
        Some(())
    }
}
