#![cfg(feature = "alias-pool")]

use commutator_routing::{
    Path, Policy, RouteRequest, Traffic,
    dns::{
        fakeip::{Packet, Protocol, Refusal, Routes, Table},
        query, reply,
    },
    network::Network,
};
use std::net::IpAddr;

fn pool(s: &str) -> Network {
    Network::parse(s).unwrap()
}

fn datagram(dst: IpAddr, protocol: Protocol) -> Vec<u8> {
    let mut packet = match dst {
        IpAddr::V4(v) => {
            let mut p = vec![0; 20];
            p[0] = 0x45;
            p[12..16].copy_from_slice(&[192, 0, 2, 2]);
            p[16..].copy_from_slice(&v.octets());
            p
        }
        IpAddr::V6(v) => {
            let mut p = vec![0; 40];
            p[0] = 0x60;
            p[8..24].copy_from_slice(
                &"2001:db8::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
            p[24..].copy_from_slice(&v.octets());
            p
        }
    };
    let (number, len) = match protocol {
        Protocol::Udp => (17, 12u16),
        Protocol::Tcp => (6, 20u16),
    };
    if dst.is_ipv4() {
        packet[2..4].copy_from_slice(&(len + 20).to_be_bytes());
        packet[9] = number;
    } else {
        packet[4..6].copy_from_slice(&len.to_be_bytes());
        packet[6] = number;
    }
    let mut segment = vec![0; len as usize];
    segment[..2].copy_from_slice(&50100u16.to_be_bytes());
    segment[2..4].copy_from_slice(&443u16.to_be_bytes());
    if protocol == Protocol::Tcp {
        segment[12] = 0x50;
        segment[13] = 2;
    } else {
        segment[4..6].copy_from_slice(&len.to_be_bytes());
    }
    packet.extend(segment);
    packet
}

#[test]
fn bridge_requires_the_approved_pair_and_an_intact_snapshot() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    let ask = |operation: &str, input: &Value| -> Value {
        serde_json::from_str(&commutator_routing::call(operation, &input.to_string())).unwrap()
    };
    let (query, answer) = sample("a.test", &["203.0.113.42"]);
    let mut request = json!({
        "pool":"198.18.0.0/24", "occupied":[], "now":10, "snapshot":"new",
        "name":"b.test", "real":"203.0.113.42",
        "query":STANDARD.encode(query), "message":STANDARD.encode(answer)
    });
    let denied = ask("fakeip_answer", &request);
    assert!(denied["error"].is_string() && !denied.to_string().contains(".test"));
    request["name"] = json!("a.test");
    request["real"] = json!("203.0.113.43");
    assert!(ask("fakeip_answer", &request)["error"].is_string());
    request["real"] = json!("203.0.113.42");
    let mut dns = request.clone();
    let issued = ask("fakeip_answer", &request);
    request["snapshot"] = issued["ok"]["snapshot"].clone();
    request["message"] = json!(STANDARD.encode(datagram(ip("198.18.0.1"), Protocol::Tcp)));
    assert_eq!(ask("fakeip_packet", &request)["ok"]["name"], "a.test");
    request["occupied"] = json!(["198.18.0.4/32"]);
    assert!(ask("fakeip_packet", &request)["error"].is_string());
    request["occupied"] = json!([]);
    for state in [
        json!(["198.18.0.0/24", 0, {"198.18.0.1": {"name":"a.test", "real":"203.0.113.42","expires":20}}]),
        json!(["198.18.0.0/24", 1, {"198.18.0.1": {"name":"a.test", "real":"127.0.0.1","expires":20}}]),
        json!(["198.18.0.0/24", u64::MAX, {}]),
        json!(["198.19.0.0/24", 0, {}]),
        json!(null),
    ] {
        request["snapshot"] = json!(STANDARD.encode(state.to_string()));
        assert!(ask("fakeip_packet", &request)["error"].is_string());
        dns["snapshot"] = request["snapshot"].clone();
        assert!(ask("fakeip_answer", &dns)["error"].is_string());
    }
}

#[test]
fn bridge_requires_the_complete_approved_set() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    let (query, answer) = sample("cdn.test", &["203.0.113.1", "203.0.113.2"]);
    let ask = |ips: &[&str]| -> Value {
        let request = json!({
            "pool":"198.18.0.0/24", "occupied":[], "now":10, "snapshot":"new",
            "name":"cdn.test", "real":ips, "query":STANDARD.encode(&query),
            "message":STANDARD.encode(&answer)
        });
        serde_json::from_str(&commutator_routing::call(
            "fakeip_answer",
            &request.to_string(),
        ))
        .unwrap()
    };
    assert!(ask(&["203.0.113.1"])["error"].is_string());
    assert!(ask(&["203.0.113.1", "203.0.113.2", "203.0.113.3"])["error"].is_string());
    let issued = ask(&["203.0.113.2", "203.0.113.1"]);
    assert!(issued["ok"]["answer"].is_string());
    assert!(issued["ok"]["expires"].as_u64().unwrap() > 10);
}

#[test]
fn batch_isolates_bad_answers_and_commits_only_valid_leases() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    let (query, answer) = sample("a.test", &["203.0.113.42"]);
    let good = json!({"name":"a.test", "real":["203.0.113.42"],
        "query":STANDARD.encode(query), "message":STANDARD.encode(answer)});
    let mut bad = good.clone();
    bad["real"] = json!(["203.0.113.43"]);
    let request = json!({"pool":"198.18.0.0/24", "occupied":[], "now":10, "snapshot":"new",
        "answers":[good,bad,good]});
    let result: Value = serde_json::from_str(&commutator_routing::call(
        "fakeip_answer",
        &request.to_string(),
    ))
    .unwrap();
    let replies = &result["ok"]["replies"];
    assert!(replies[0]["answer"].is_string());
    assert!(replies[1].is_null());
    assert_eq!(replies[0], replies[2]);
    assert!(replies[0].get("snapshot").is_none());
    let bytes = STANDARD
        .decode(result["ok"]["snapshot"].as_str().unwrap())
        .unwrap();
    let saved: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved[1], 1);
    assert_eq!(saved[2].as_object().unwrap().len(), 1);
}

#[test]
fn choose_a_free_pool_but_never_relocate_a_checkpoint() {
    use serde_json::{Value, json};
    let open = |request: &Value| -> Value {
        serde_json::from_str(&commutator_routing::call(
            "fakeip_open",
            &request.to_string(),
        ))
        .unwrap()
    };
    for (a, b, busy) in [
        ("198.19.0.0/16", "198.18.0.0/16", "198.19.0.1/32"),
        ("fd00:face::/112", "fd01:face::/112", "fd00::/16"),
    ] {
        let mut req = json!({"pools":[a,b],"occupied":[busy],"snapshot":"new"});
        assert_eq!(open(&req)["ok"]["pool"], b);
        req["occupied"] = json!([busy, b]);
        assert!(open(&req)["error"].is_string());
    }
    let mut req = json!({"pools":["198.19.0.0/16","198.18.0.0/16"], "occupied":[],
        "snapshot":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,
            json!(["198.18.0.0/16",2,{}]).to_string())});
    assert_eq!(open(&req)["ok"]["pool"], "198.18.0.0/16");
    req["occupied"] = json!(["198.18.0.0/30"]);
    assert!(open(&req)["error"].is_string());
}

#[test]
fn adapter_checks_the_entire_udp_datagram() {
    for (address, header, checksum) in [
        ("198.19.0.1", 20usize, 0xae4fu16),
        ("fd55::1", 40usize, 0x0b55u16),
    ] {
        let mut frame = datagram(ip(address), Protocol::Udp);
        frame.truncate(header + 8);
        frame.extend([1, 2, 3]);
        Packet::seal_udp(&mut frame).unwrap();
        assert_eq!(Packet::udp_payload(&frame), Some(&[1, 2, 3][..]));
        assert_eq!(frame[header + 6..header + 8], checksum.to_be_bytes());
        if header == 20 {
            assert_eq!(frame[10..12], [0xb2, 0xb7]);
        }
        for i in [
            0,
            header - 1,
            header,
            header + 2,
            header + 4,
            header + 6,
            header + 10,
        ] {
            let mut bad = frame.clone();
            bad[i] ^= if i == 0 { 0x10 } else { 1 };
            assert!(Packet::udp_payload(&bad).is_none());
        }
        let mut bad = frame.clone();
        bad[header + 6..header + 8].fill(0);
        assert!(Packet::udp_payload(&bad).is_none());
        assert!(Packet::udp_payload(&frame[..frame.len() - 1]).is_none());
        frame.truncate(header + 8);
        Packet::seal_udp(&mut frame).unwrap();
        assert_eq!(Packet::udp_payload(&frame), Some(&[][..]));
        frame.resize(65535, 0xff);
        Packet::seal_udp(&mut frame).unwrap();
        assert_eq!(
            Packet::udp_payload(&frame).unwrap().len(),
            65535 - header - 8
        );
        frame.push(0);
        assert!(Packet::seal_udp(&mut frame).is_none());
        assert!(Packet::udp_payload(&datagram(ip(address), Protocol::Tcp)).is_none());
    }
}

fn paths() -> Policy {
    let mut policy = Policy::new(3, Some(2));
    policy.add_domain(1, "a.test".into());
    policy
}

fn active(direction: Option<usize>, _: IpAddr) -> Option<(RouteRequest, u32)> {
    let (path, index) = match direction? {
        0 => (Path::TunnelUp, 11),
        1 => (Path::Direct, 7),
        2 => (Path::TunnelUp, 12),
        _ => return None,
    };
    Some((
        RouteRequest {
            path,
            family: 4,
            block: true,
            ipv6: true,
            own_dns: true,
        },
        index,
    ))
}

#[test]
fn dns_to_flow_keeps_equal_ports_and_shared_addresses_separate() {
    for (range, real) in [
        ("198.18.0.0/24", "203.0.113.42"),
        ("fd55::/64", "2001:db8::42"),
    ] {
        let routes = Routes::new(paths());
        let mut table = Table::new(pool(range), &[]).unwrap();
        let a = issue(&mut table, "a.test", real, 0);
        let b = issue(&mut table, "b.test", real, 0);
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let parse = |dst| Packet::read(&datagram(dst, protocol)).unwrap();
            let (pa, pb) = (parse(a), parse(b));
            let fa = routes.open(&table, pa, 1, active, |_| true).unwrap();
            let fb = routes.open(&table, pb, 1, active, |_| true).unwrap();
            let x = routes.outbound(&fa, pa, |_| true).unwrap();
            let y = routes.outbound(&fb, pb, |_| true).unwrap();
            assert_eq!(x.remote, y.remote);
            assert_eq!(x.remote.ip(), ip(real));
            assert_eq!((x.traffic, x.interface), (Traffic::Direct, 7));
            assert_eq!((y.traffic, y.interface), (Traffic::Tunnel, 12));
            assert_eq!(
                routes.inbound(&fa, x.remote, |_| true).unwrap().source,
                pa.destination
            );
            assert_eq!(
                routes.inbound(&fb, y.remote, |_| true).unwrap().source,
                pb.destination
            );
            assert!(routes.inbound(&fb, pa.source, |_| true).is_none());
            assert!(routes.outbound(&fa, pb, |_| true).is_none());
            assert!(
                routes
                    .open(&table, parse(ip(real)), 1, active, |_| true)
                    .is_none()
            );
            assert!(routes.open(&table, pb, 60, active, |_| true).is_none());
            assert!(routes.outbound(&fb, pb, |_| false).is_none());
            assert!(routes.inbound(&fb, y.remote, |_| false).is_none());
            let restarted = Routes::new(paths());
            assert!(restarted.outbound(&fb, pb, |_| true).is_none());
            assert!(restarted.inbound(&fb, y.remote, |_| true).is_none());
        }
    }
}

#[test]
fn network_precedence_uses_the_real_address_and_family() {
    let mut table = Table::new(pool("fd55::/64"), &[]).unwrap();
    let a = issue(&mut table, "a.test", "2001:db8::42", 0);
    let p = Packet::read(&datagram(a, Protocol::Udp)).unwrap();
    let mut policy = paths();
    policy.add_network(0, ip("2001:db8::"), 32);
    let routes = Routes::new(policy);
    let flow = routes
        .open(&table, p, 0, active, |target| target.direction == Some(0))
        .unwrap();
    assert_eq!(routes.outbound(&flow, p, |_| true).unwrap().interface, 11);
    assert!(routes.open(&table, p, 0, active, |_| false).is_none());
    for (path, ipv6, index) in [
        (Path::TunnelDown, true, 11),
        (Path::TunnelUp, false, 11),
        (Path::TunnelUp, true, 0),
    ] {
        let unavailable = |_, _| {
            Some((
                RouteRequest {
                    path,
                    family: 4,
                    ipv6,
                    block: true,
                    own_dns: true,
                },
                index,
            ))
        };
        assert!(
            routes
                .open(&table, p, 0, unavailable, |_| panic!())
                .is_none()
        );
    }
}

#[test]
fn malformed_datagrams_do_not_get_a_path() {
    for addr in [ip("198.18.1.1"), ip("fd55::2")] {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let bytes = datagram(addr, protocol);
            for n in 0..bytes.len() {
                assert!(Packet::read(&bytes[..n]).is_none());
            }
            let mut bad = bytes.clone();
            let start = if addr.is_ipv4() { 20 } else { 40 };
            bad[start + if protocol == Protocol::Udp { 5 } else { 12 }] = 0;
            assert!(Packet::read(&bad).is_none());
            let mut fragment = bytes;
            fragment[6] = if addr.is_ipv4() { 0x20 } else { 44 };
            assert!(Packet::read(&fragment).is_none());
        }
    }
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sample(name: &str, addresses: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let mut q = query(name, 0xabcd).unwrap();
    let kind = if ip(addresses[0]).is_ipv4() { 1 } else { 28 };
    let n = q.len();
    q[n - 3] = kind;
    let mut a = q.clone();
    a[2] = 0x81;
    a[3] = 0x80;
    a[7] = addresses.len() as u8;
    for addr in addresses {
        a.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 120, 0]);
        match ip(addr) {
            IpAddr::V4(v) => {
                a.push(4);
                a.extend(v.octets());
            }
            IpAddr::V6(v) => {
                a.push(16);
                a.extend(v.octets());
            }
        }
    }
    (q, a)
}

fn issue(table: &mut Table, name: &str, real: &str, now: u64) -> IpAddr {
    let (q, a) = sample(name, &[real]);
    let bytes = table.answer(&q, &a, now, |_, _| true, |_| true).unwrap();
    let result = reply(&bytes, Some(&q)).unwrap();
    assert_eq!(result.addresses.len(), 1);
    assert_eq!(result.addresses[0].ttl, 60);
    ip(&result.addresses[0].address)
}

#[test]
fn same_real_ip_is_distinct_for_names_and_stable_for_retries() {
    for (range, real) in [
        ("198.18.0.0/24", "203.0.113.42"),
        ("fd55::/64", "2001:db8::42"),
    ] {
        let mut table = Table::new(pool(range), &[]).unwrap();
        let a = issue(&mut table, "a.test", real, 0);
        let b = issue(&mut table, "b.test", real, 0);
        assert!(pool(range).contains(a) && pool(range).contains(b));
        assert_ne!(a, b);
        assert_eq!(a, issue(&mut table, "A.test", real, 10));
        assert_eq!(table.lookup(a, 60), Some(("a.test", ip(real))));
        assert_eq!(table.lookup(b, 60), None);
        assert_eq!(table.lookup(ip(real), 1), None);
        assert_ne!(b, issue(&mut table, "c.test", real, 61));
    }
}

#[test]
fn alias_is_scoped_to_the_question_and_shortest_ttl() {
    let mut table = Table::new(pool("198.18.1.0/24"), &[]).unwrap();
    let (q, mut a) = sample("x.test", &["203.0.113.42"]);
    let mut record = a.split_off(q.len());
    record[1] = (q.len() + 12) as u8;
    a[7] = 2;
    a.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 15, 0, 4, 1, b'y', 0xc0, 14]);
    a.extend(record);
    let response = table
        .answer(&q, &a, 10, |name, _| name == "x.test", |_| true)
        .unwrap();
    let decoded = reply(&response, Some(&q)).unwrap();
    assert!(decoded.cnames.is_empty());
    assert_eq!(decoded.addresses[0].ttl, 15);
    let addr = ip(&decoded.addresses[0].address);
    assert_eq!(table.lookup(addr, 24), Some(("x.test", ip("203.0.113.42"))));
    assert_eq!(table.lookup(addr, 25), None);
}

#[test]
fn no_partial_publication_or_reuse_on_exhaustion() {
    let mut table = Table::new(pool("198.18.0.0/30"), &[]).unwrap();
    let (q, a) = sample("x.test", &["203.0.113.42", "203.0.113.43", "203.0.113.42"]);
    let first = ip("198.18.0.1");
    assert_eq!(
        table.answer(
            &q,
            &a,
            0,
            |_, addr| addr == ip("203.0.113.42"),
            |_| panic!()
        ),
        Err(Refusal::Unconfirmed)
    );
    assert_eq!(
        table.answer(&q, &a, 0, |_, _| true, |_| false),
        Err(Refusal::Storage)
    );
    assert!(table.lookup(first, 1).is_none());
    let mut saved = None;
    let response = table
        .answer(
            &q,
            &a,
            0,
            |_, _| true,
            |state| {
                saved = Some(state.clone());
                true
            },
        )
        .unwrap();
    let decoded = reply(&response, Some(&q)).unwrap();
    assert_eq!(decoded.addresses.len(), 2);
    let mut restored = saved.unwrap();
    assert_eq!(
        restored.lookup(first, 59),
        Some(("x.test", ip("203.0.113.42")))
    );
    assert_eq!(restored.lookup(first, 60), None);
    assert_eq!(
        restored.answer(&q, &a, 60, |_, _| true, |_| panic!()),
        Err(Refusal::Exhausted)
    );
}

#[test]
fn refuse_overlapping_ranges_and_recursive_targets() {
    for (range, occupied) in [
        ("198.18.0.0/24", "198.18.0.8"),
        ("fd55::/64", "fd55::/48"),
        ("10.0.0.0/24", "192.0.2.0/24"),
    ] {
        assert!(matches!(
            Table::new(pool(range), &[pool(occupied)]),
            Err(Refusal::Overlap)
        ));
    }
    let mut table = Table::new(pool("198.18.0.0/24"), &[]).unwrap();
    for target in [
        "198.18.0.16",
        "127.0.0.1",
        "169.254.1.2",
        "::1",
        "2001:db8::42",
        "::ffff:192.0.2.1",
    ] {
        let (q, a) = sample("x.test", &[target]);
        assert!(table.answer(&q, &a, 0, |_, _| true, |_| panic!()).is_err());
    }
}

#[test]
fn rejected_renewal_never_extends_a_cached_lease() {
    let mut table = Table::new(pool("198.18.1.0/24"), &[]).unwrap();
    let address = issue(&mut table, "x.test", "203.0.113.42", 0);
    let (q, a) = sample("x.test", &["203.0.113.42", "203.0.113.43"]);
    assert_eq!(
        table.answer(&q, &a, 50, |_, _| true, |_| false),
        Err(Refusal::Storage)
    );
    assert_eq!(
        table.lookup(address, 59),
        Some(("x.test", ip("203.0.113.42")))
    );
    assert_eq!(table.lookup(address, 60), None);
    assert_eq!(table.lookup(ip("198.18.1.2"), 51), None);
}

#[test]
fn oversized_sets_are_refused_in_full() {
    let mut table = Table::new(pool("198.18.1.0/24"), &[]).unwrap();
    let addresses: Vec<_> = (1..=32).map(|i| format!("203.0.113.{i}")).collect();
    let names: Vec<_> = addresses.iter().map(String::as_str).collect();
    let (q, a) = sample("x.test", &names);
    assert_eq!(
        table.answer(&q, &a, 0, |_, _| true, |_| panic!()),
        Err(Refusal::Unsupported)
    );
    assert_eq!(issue(&mut table, "x.test", names[0], 1), ip("198.18.1.1"));
}

#[test]
fn signed_incomplete_or_unrelated_answers_never_get_virtualized() {
    let mut table = Table::new(pool("198.18.0.0/24"), &[]).unwrap();
    let (q, a) = sample("x.test", &["203.0.113.42"]);
    let reject = |table: &mut Table, q: &[u8], a: &[u8]| {
        assert_eq!(
            table.answer(q, a, 0, |_, _| true, |_| panic!()),
            Err(Refusal::Unsupported)
        )
    };
    for n in 0..a.len() {
        reject(&mut table, &q, &a[..n]);
    }
    for (index, mask) in [
        (0, 1),
        (2, 2),
        (3, 3),
        (3, 32),
        (q.len() + 3, 1 ^ 46),
        (q.len() + 1, 2),
    ] {
        let mut changed = a.clone();
        changed[index] ^= mask;
        reject(&mut table, &q, &changed);
    }
    let mut extended = q.clone();
    extended[11] = 1;
    extended.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    assert!(
        table
            .answer(&extended, &a, 0, |_, _| true, |_| true)
            .is_ok()
    );
    let flag = extended.len() - 4;
    extended[flag] = 0x80;
    reject(&mut table, &extended, &a);
    let mut checking = q.clone();
    checking[3] = 0x10;
    reject(&mut table, &checking, &a);
}
