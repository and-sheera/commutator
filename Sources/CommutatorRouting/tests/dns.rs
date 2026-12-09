//! DNS samples from Tests/VPNRouterCoreTests and Tests/VPNRouterWindowsTests.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use commutator_routing::call;
use commutator_routing::dns::{Address, Alias, cap_ttl, failure, query, question, reply, upstream};
use serde_json::{Value, json};

fn name(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in text.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend(label.bytes());
    }
    bytes.push(0);
    bytes
}

/// A reply header with the given id, flags and counts, then the question.
fn message(id: u16, flags: u16, answers: u16, extra: u16, asked: &[u8], kind: u16) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend(flags.to_be_bytes());
    bytes.extend([0, 1]);
    bytes.extend(answers.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(extra.to_be_bytes());
    bytes.extend(asked);
    bytes.extend(kind.to_be_bytes());
    bytes.extend([0, 1]);
    bytes
}

fn record(owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend(kind.to_be_bytes());
    bytes.extend([0, 1]);
    bytes.extend(ttl.to_be_bytes());
    bytes.extend((data.len() as u16).to_be_bytes());
    bytes.extend(data);
    bytes
}

const AT_QUESTION: [u8; 2] = [0xc0, 12];

#[test]
fn reads_compressed_a_aaaa_and_cname_answers() {
    // The Mac's corp.ru sample: one A record behind a pointer to the question.
    let mut packet = message(0x1234, 0x8180, 1, 0, &name("corp.ru"), 1);
    packet.extend(record(&AT_QUESTION, 1, 60, &[10, 20, 30, 40]));
    let read = reply(&packet, None).unwrap();
    assert_eq!((read.name.as_str(), read.kind), ("corp.ru", 1));
    assert_eq!(
        read.addresses,
        [Address {
            name: "corp.ru".into(),
            address: "10.20.30.40".into(),
            ttl: 60
        }]
    );

    // AAAA comes out canonical, so one address is one table entry.
    let mut packet = message(0x1234, 0x8180, 1, 0, &name("corp.ru"), 28);
    let mut v6 = [0u8; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    v6[15] = 1;
    packet.extend(record(&AT_QUESTION, 28, 60, &v6));
    assert_eq!(
        reply(&packet, None).unwrap().addresses[0].address,
        "2001:db8::1"
    );

    // www.example.com CNAME alias.example.com (TTL 30), alias A 203.0.113.8 (TTL 60).
    let mut packet = message(0x1234, 0x8180, 2, 0, &name("www.example.com"), 1);
    let alias_at = packet.len() + 12;
    packet.extend(record(
        &AT_QUESTION,
        5,
        30,
        &[5, b'a', b'l', b'i', b'a', b's', 0xc0, 16],
    ));
    packet.extend(record(&[0xc0, alias_at as u8], 1, 60, &[203, 0, 113, 8]));
    let read = reply(&packet, None).unwrap();
    assert_eq!(
        read.cnames,
        [Alias {
            name: "www.example.com".into(),
            canonical_name: "alias.example.com".into(),
            ttl: 30
        }]
    );
    assert_eq!(
        read.addresses,
        [Address {
            name: "alias.example.com".into(),
            address: "203.0.113.8".into(),
            ttl: 30
        }]
    );

    // A record for a name the question does not reach is not its answer.
    let mut packet = message(1, 0x8180, 1, 0, &name("a.test"), 1);
    packet.extend(record(&name("other.test"), 1, 60, &[192, 0, 2, 1]));
    assert!(reply(&packet, None).unwrap().addresses.is_empty());
}

#[test]
fn a_dot_inside_a_label_cannot_fake_a_suffix() {
    // One label "evil.corp" under "ru": not a name under corp.ru.
    let mut asked = vec![9];
    asked.extend(b"evil.Corp");
    asked.extend(name("ru"));
    let packet = message(1, 0x0100, 0, 0, &asked, 1);
    assert_eq!(question(&packet).unwrap().name, "evil\\046corp.ru");
    let mut odd = vec![3, b'a', 0x00, b' '];
    odd.push(0);
    let packet = message(1, 0x0100, 0, 0, &odd, 1);
    assert_eq!(question(&packet).unwrap().name, "a\\000\\032");
}

#[test]
fn refuses_pointers_that_do_not_point_back() {
    // The Mac's loop: the question's name points at itself.
    let packet = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1];
    assert!(question(&packet).is_err());
    // A forward pointer, which Swift used to follow.
    let mut packet = message(1, 0x8180, 1, 0, &name("a.test"), 1);
    let ahead = packet.len() as u8 + 2;
    packet.extend(record(&[0xc0, ahead], 1, 60, &[192, 0, 2, 1]));
    packet.extend(name("b.test"));
    assert!(reply(&packet, None).is_err());
    // Two questions are no standard query.
    let mut packet = message(1, 0x0100, 0, 0, &name("a"), 1);
    packet[5] = 2;
    packet.extend(name("a"));
    packet.extend([0, 1, 0, 1]);
    assert!(question(&packet).is_err());
}

#[test]
fn a_reply_must_answer_the_query_that_was_sent() {
    let sent = message(0x1234, 0x0100, 0, 0, &name("a.test"), 1);
    let mut answer = message(0x1234, 0x8180, 1, 0, &name("A.Test"), 1);
    answer.extend(record(&AT_QUESTION, 1, 60, &[192, 0, 2, 1]));
    assert_eq!(reply(&answer, Some(&sent)).unwrap().addresses.len(), 1);
    let mut other_id = answer.clone();
    other_id[1] = 0x35;
    assert!(reply(&other_id, Some(&sent)).is_err());
    let mut not_a_reply = answer.clone();
    not_a_reply[2] &= 0x7f;
    assert!(reply(&not_a_reply, Some(&sent)).is_err());
    let mut other_name = message(0x1234, 0x8180, 0, 0, &name("b.test"), 1);
    other_name.extend(record(&AT_QUESTION, 1, 60, &[192, 0, 2, 1]));
    assert!(reply(&other_name, Some(&sent)).is_err());
    let other_type = message(0x1234, 0x8180, 0, 0, &name("a.test"), 28);
    assert!(reply(&other_type, Some(&sent)).is_err());

    // Failed and truncated replies carry no addresses: the complete answer comes over TCP.
    let mut truncated = answer.clone();
    truncated[2] |= 0x02;
    assert!(reply(&truncated, Some(&sent)).unwrap().addresses.is_empty());
    let mut failed = answer.clone();
    failed[3] = 0x83;
    let read = reply(&failed, Some(&sent)).unwrap();
    assert_eq!((read.rcode, read.addresses.len()), (3, 0));
    // A glue record in the additional section is no answer.
    let mut glue = message(0x1234, 0x8180, 0, 1, &name("a.test"), 1);
    glue.extend(record(&AT_QUESTION, 1, 60, &[203, 0, 113, 9]));
    assert!(reply(&glue, Some(&sent)).unwrap().addresses.is_empty());
}

#[test]
fn caps_every_ttl_but_opt_flags() {
    // The Mac sample: example.com A 203.0.113.8 for an hour, then OPT.
    let mut packet = message(0x1234, 0x8180, 1, 1, &name("example.com"), 1);
    packet.extend(record(&AT_QUESTION, 1, 3600, &[203, 0, 113, 8]));
    let opt = [
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    ];
    packet.extend(opt);
    let capped = cap_ttl(&packet, 60);
    assert_eq!(reply(&capped, None).unwrap().addresses[0].ttl, 60);
    assert_eq!(capped[capped.len() - 11..], opt);
    assert_eq!(cap_ttl(&capped, 3600), capped);
    assert_eq!(cap_ttl(&[1, 2, 3], 60), [1, 2, 3]);

    // The Windows sample: 300 seconds capped, 15 kept; and authority records too now.
    let mut packet = message(1, 0x8180, 2, 0, &name("a.test"), 1);
    packet.extend(record(&AT_QUESTION, 1, 300, &[192, 0, 2, 10]));
    packet.extend(record(&AT_QUESTION, 1, 15, &[192, 0, 2, 11]));
    packet[9] = 1;
    packet.extend(record(&name("test"), 6, 86_400, &[0; 4]));
    let capped = cap_ttl(&packet, 60);
    let read = reply(&capped, None).unwrap();
    let ttls: Vec<u32> = read.addresses.iter().map(|address| address.ttl).collect();
    assert_eq!(ttls, [60, 15]);
    assert_eq!(
        capped[capped.len() - 10..capped.len() - 6],
        60u32.to_be_bytes()
    );
}

#[test]
fn servfail_answers_the_question_and_nothing_else() {
    let mut sent = message(0x1234, 0x0120, 0, 1, &name("corp.ru"), 1);
    sent.extend([
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    let answer = failure(&sent);
    assert_eq!(answer[..2], [0x12, 0x34]);
    assert_eq!((answer[2], answer[3]), (0x81, 0x82));
    assert_eq!(answer[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
    let read = reply(&answer, Some(&sent)).unwrap();
    assert_eq!((read.name.as_str(), read.rcode), ("corp.ru", 2));
    assert!(failure(&[0x12, 0x34]).is_empty());
    // A reply sent to the proxy is never answered.
    assert!(failure(&answer).is_empty());
    // A query that cannot be read still fails fast, with its header alone.
    let broken = [9, 9, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0];
    assert_eq!(failure(&broken), [9, 9, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn builds_a_query_for_a_server_name() {
    let built = query("vpn.example.", 0xabcd).unwrap();
    assert_eq!(built[..4], [0xab, 0xcd, 1, 0]);
    let asked = question(&built).unwrap();
    assert_eq!((asked.name.as_str(), asked.kind), ("vpn.example", 1));
    for bad in ["", "a..b", "a b.example", &"x".repeat(64)] {
        assert_eq!(query(bad, 1).unwrap_err(), "Некорректное имя сервера VPN.");
    }
}

#[test]
fn picks_the_resolver_by_where_traffic_goes() {
    assert_eq!(upstream("direct", false).unwrap(), "network");
    assert_eq!(upstream("tunnel", true).unwrap(), "tunnel");
    // No resolver of its own: the network's, or the route would not work at all.
    assert_eq!(upstream("tunnel", false).unwrap(), "network");
    assert_eq!(upstream("blocked", true).unwrap(), "none");
    assert!(upstream("sideways", true).is_err());
}

#[test]
fn every_service_reaches_dns_through_one_call() {
    let sent = message(7, 0x0100, 0, 0, &name("a.test"), 1);
    let mut answer = message(7, 0x8180, 1, 0, &name("a.test"), 1);
    answer.extend(record(&AT_QUESTION, 1, 600, &[192, 0, 2, 1]));
    let ask = |operation: &str, input: Value| -> Value {
        serde_json::from_str(&call(operation, &input.to_string())).unwrap()
    };
    let read = ask(
        "dns_reply",
        json!({"message": STANDARD.encode(&answer), "query": STANDARD.encode(&sent)}),
    );
    assert_eq!(
        read["ok"]["addresses"][0],
        json!({"name": "a.test", "address": "192.0.2.1", "ttl": 600})
    );
    assert_eq!(read["ok"]["type"], 1);
    let capped = ask(
        "dns_cap_ttl",
        json!({"message": STANDARD.encode(&answer), "limit": 60}),
    );
    let capped = STANDARD.decode(capped["ok"].as_str().unwrap()).unwrap();
    assert_eq!(reply(&capped, None).unwrap().addresses[0].ttl, 60);
    assert_eq!(
        ask("dns_question", json!({"message": STANDARD.encode(&sent)}))["ok"]["name"],
        "a.test"
    );
    assert!(ask("dns_reply", json!({"message": "AAAA"}))["error"].is_string());
    assert_eq!(
        ask(
            "dns_upstream",
            json!({"traffic": "tunnel", "own_dns": false})
        )["ok"],
        "network"
    );
    let built = ask("dns_query", json!({"name": "a.test", "id": 7}));
    assert_eq!(
        question(&STANDARD.decode(built["ok"].as_str().unwrap()).unwrap())
            .unwrap()
            .name,
        "a.test"
    );
}
