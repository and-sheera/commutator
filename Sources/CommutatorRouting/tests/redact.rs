//! The Mac's log sample and the Windows report's lines.

use std::collections::BTreeMap;

use commutator_routing::call;
use commutator_routing::redact::{Request, redact};
use serde_json::{Value, json};

fn one(
    line: &str,
    hosts: &[&str],
    aliases: BTreeMap<String, String>,
) -> (String, BTreeMap<String, String>) {
    let mut done = redact(Request {
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        aliases,
        lines: vec![line.to_owned()],
        keep_diagnostic_ips: false,
    });
    (done.lines.remove(0), done.aliases)
}

#[test]
fn diagnostic_fields_preserve_only_requested_ips() {
    let line = "DNS ip=203.0.113.42 ip=2001:db8::1 peer 198.51.100.8 admin@example.com";
    let request = |keep_diagnostic_ips| Request {
        lines: vec![line.to_owned()],
        keep_diagnostic_ips,
        ..Default::default()
    };
    assert!(!redact(request(false)).lines[0].contains("203.0.113.42"));
    assert_eq!(
        redact(request(true)).lines[0],
        "DNS ip=203.0.113.42 ip=2001:db8::1 peer адрес#1 <скрыто>"
    );
}

#[test]
fn hides_identities_and_keeps_what_explains_a_failure() {
    let (line, aliases) = one(
        "route 198.51.100.7 255.255.255.0 → vpn.example.org via utun5/en0, CN=Acme CA, emailAddress=admin@acme.example, ifconfig 192.168.250.30",
        &["VPN.example.org"],
        BTreeMap::new(),
    );
    assert_eq!(
        line,
        "route адрес#1 255.255.255.0 → хост#1 via utun5/en0, CN=<скрыто>, emailAddress=<скрыто>, ifconfig 192.168.250.30"
    );
    // The same address keeps the same alias, so a route and a handshake still tie together.
    let (next, aliases) = one("handshake to 198.51.100.7, then 203.0.113.9", &[], aliases);
    assert_eq!(next, "handshake to адрес#1, then адрес#2");
    assert_eq!(aliases.len(), 3);
    // Our own identifiers are not hostnames to hide.
    let (path, _) = one(
        "запуск /var/run/com.vpnrouter/openvpn.conf",
        &["vpn.example.org"],
        aliases,
    );
    assert_eq!(path, "запуск /var/run/com.vpnrouter/openvpn.conf");
}

#[test]
fn hides_mail_subjects_keys_and_public_addresses_only() {
    let key = "SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=";
    let samples: Vec<(String, String)> = vec![
        (
            "Письмо от user.name+tag@mail.example.ru пришло".into(),
            "Письмо от <скрыто> пришло".into(),
        ),
        (
            "PrivateKey = ".to_owned() + key,
            "PrivateKey = SGVs…".to_owned(),
        ),
        (
            "tls_digest_0=ab:cd, X509_0_CN=server, remote_1=vpn.example, username=keep".into(),
            "tls_digest_0=<скрыто>, X509_0_CN=<скрыто>, remote_1=<скрыто>, username=keep".into(),
        ),
        (
            "peer [2001:db8::1]:51820 via fe80::1 and ::1".into(),
            "peer [адрес#1]:51820 via fe80::1 and ::1".into(),
        ),
        (
            "dns 10.0.0.1 172.20.1.1 100.64.0.1 127.0.0.1 224.0.0.251 8.8.8.8".into(),
            "dns 10.0.0.1 172.20.1.1 100.64.0.1 127.0.0.1 224.0.0.251 адрес#1".into(),
        ),
        // Versions, times and long numbers are not addresses.
        (
            "Windows 10.0.19045.4291 · 2026-12-09T10:20:30+03:00 · 1.2.3.4567".into(),
            "Windows 10.0.19045.4291 · 2026-12-09T10:20:30+03:00 · 1.2.3.4567".into(),
        ),
        (
            "a@b, x@y.z, Подписка ok".into(),
            "a@b, x@y.z, Подписка ok".into(),
        ),
    ];
    for (line, expected) in samples {
        assert_eq!(one(&line, &[], BTreeMap::new()).0, expected, "{line}");
    }
}

#[test]
fn longer_names_go_first_and_case_does_not_matter() {
    let (line, aliases) = one(
        "a.b.example then B.EXAMPLE then b.example",
        &[
            "b.example",
            "a.b.example",
            "a.b.example",
            "10.0.0.1",
            "localhost",
        ],
        BTreeMap::new(),
    );
    assert_eq!(line, "хост#1 then хост#2 then хост#2");
    assert_eq!(
        aliases.get("a.b.example").map(String::as_str),
        Some("хост#1")
    );
}

#[test]
fn every_service_redacts_through_one_call() {
    let reply: Value = serde_json::from_str(&call(
        "redact_log",
        &json!({"hosts": ["vpn.example"], "aliases": {"198.51.100.7": "адрес#4"},
                "lines": ["vpn.example 198.51.100.7 203.0.113.1"]})
        .to_string(),
    ))
    .unwrap();
    assert_eq!(reply["ok"]["lines"], json!(["хост#1 адрес#4 адрес#2"]));
    assert_eq!(reply["ok"]["aliases"]["203.0.113.1"], "адрес#2");
}
