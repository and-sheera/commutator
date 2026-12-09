//! AmneziaWG and WireGuard samples from Tests/VPNRouterCoreTests and Tests/VPNRouterWindowsTests.

use commutator_routing::call;
use commutator_routing::wireguard::{parse, unpack_link};
use serde_json::{Value, json};

const PRIVATE: &str = "SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=";
const PUBLIC: &str = "cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=";
const SHARED: &str = "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrMTI=";

fn profile(interface: &str, peer: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.8.1.8/32\n{interface}\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = vpn.example:51820\nAllowedIPs = 0.0.0.0/0\n{peer}\n"
    )
}

fn refused(text: &str) -> String {
    parse(text).expect_err("the profile must be refused")
}

fn native() -> String {
    format!(
        "[Interface]\nAddress = 10.8.1.2/32\nDNS = 1.1.1.1, 1.0.0.1\nPrivateKey = {PRIVATE}\nJc = 4\n\n[Peer]\nPublicKey = {PUBLIC}\nPresharedKey = {SHARED}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example:51820\nPersistentKeepalive = 25"
    )
}

/// Qt's qCompress: the size as 4 bytes big-endian, then a zlib stream; base64url, no padding.
fn link(root: &Value) -> String {
    let json = root.to_string();
    let mut blob = (json.len() as u32).to_be_bytes().to_vec();
    blob.extend(miniz_oxide::deflate::compress_to_vec_zlib(
        json.as_bytes(),
        6,
    ));
    base64_url(&blob)
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;
    "vpn://".to_owned() + &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn share(container: &str, protocol: &str, last: Value) -> String {
    link(&json!({
        "containers": [{"container": container, protocol: {"last_config": last.to_string()}}],
        "defaultContainer": container,
        "dns1": "1.1.1.1",
    }))
}

/// native() in an "amnezia-awg2" container with mtu "1376", packed by Python's zlib the way Qt
/// packs it: the helper above shares the decoder's library, so only this catches a mismatch with
/// the real format.
const QT_PACKED: &str = "vpn://AAACNnicjVFhT8IwEP0rpJ9xbENUSPiAinMQyRQzcIyYbjugseuWtgyQ8N-9bUT9ZEzb5N57d5e7viOJM6EpEyAV6TUWxx-MkNBUwCejF3S3tkkT8W6N9JFwqvQ7Zq5YickxJDUIEYVk4QoNckVjWIahGCSJBKUa_YZlGjeGZditto38_WRackZ1mhiYeCwUPMkKqmEMB9Snjq8ipzuP2iMVDDc8cvaFb3cPkfPiBrO9iqykiNP9x9Or28faUYw1lxjgXXgAspzA20acxXW_2PF5nGoO81sezEcymPNdMPMP1PY739rsgb3Zz_1qFlAbKiE5Vz9O5H_eeZoB59kOEtcrtzerBc2W2Wz0ei0T5aFI8owJjWKRCwP2NM059DrWjV3KHnrClAahxwA55awAzLQ7IToRklRv69-22tdXNbXJlJ7QFGr-V8tazjOpS6nqfyKn0xIdTWBFt1zf_eV6IpRV8mevyOkLYwS2MA";

#[test]
fn reads_what_both_services_imported() {
    let imported = parse(&format!(
        "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.0.0.2/32, fd00::2/128\nDNS = 1.1.1.1\nJc = 4\n\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = VPN.Example:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
    ))
    .unwrap();
    assert_eq!(imported.protocol, "AmneziaWG");
    assert_eq!(imported.endpoint, "vpn.example:51820");
    assert_eq!(
        (imported.host.as_str(), imported.port),
        ("vpn.example", 51820)
    );
    assert_eq!(imported.addresses, ["10.0.0.2/32", "fd00::2/128"]);
    assert_eq!(imported.allowed_ips, ["0.0.0.0/0", "::/0"]);
    assert!(imported.ipv6);
    assert_eq!(imported.keepalive, 25);
    assert_eq!(
        imported.interface,
        [
            ["PrivateKey".to_owned(), PRIVATE.to_owned()],
            ["Jc".to_owned(), "4".to_owned()]
        ]
    );
    assert_eq!(imported.peer, [["PublicKey".to_owned(), PUBLIC.to_owned()]]);

    // wg-quick's own keys are dropped: the engine would refuse the whole profile over them.
    let wireguard = parse(&profile(
        "SaveConfig = true\nTable = auto\nFwMark = 51820",
        "",
    ))
    .unwrap();
    assert_eq!(wireguard.protocol, "WireGuard");
    assert_eq!(wireguard.interface.len(), 1);
    assert!(!wireguard.ipv6);
}

#[test]
fn takes_what_the_mac_took_and_windows_too() {
    // An address without a mask is a single host, as on Windows.
    let bare = parse(&profile("", "").replace("10.8.1.8/32", "10.8.1.8")).unwrap();
    assert_eq!(bare.addresses, ["10.8.1.8/32"]);
    // Trailing commas, comments after a value, blank lists and keepalive off or 0.
    let loose = parse(&profile(
        "DNS = 77.88.8.8, 8.8.8.8, # resolvers\nDNS =",
        "PersistentKeepalive = off ; not a comment # but this is",
    ));
    assert_eq!(
        loose.unwrap_err(),
        "Некорректный числовой параметр в профиле VPN."
    );
    let loose = parse(&profile(
        "DNS = 77.88.8.8, 8.8.8.8, # resolvers\nDNS =",
        "PersistentKeepalive = off # quiet",
    ))
    .unwrap();
    assert_eq!(loose.dns, ["77.88.8.8", "8.8.8.8"]);
    assert_eq!(loose.keepalive, 25);
    assert_eq!(
        parse(&profile("", "PersistentKeepalive = 0"))
            .unwrap()
            .keepalive,
        25
    );
    assert_eq!(
        parse(&profile("", "PersistentKeepalive = 15"))
            .unwrap()
            .keepalive,
        15
    );
    // AllowedIPs may span several lines.
    let split = parse(&profile("", "AllowedIPs = ::/0\nAllowedIPs = 10.0.0.1/8")).unwrap();
    assert_eq!(split.allowed_ips, ["0.0.0.0/0", "::/0", "10.0.0.0/8"]);
    assert!(split.ipv6);
    // A lowercase section name and CRLF line ends.
    assert!(
        parse(
            &profile("", "")
                .replace("[Peer]", "[peer]")
                .replace('\n', "\r\n")
        )
        .is_ok()
    );
}

#[test]
fn keeps_every_amnezia_knob_and_drops_blank_ones() {
    let profile = parse(&profile(
        "DNS = 77.88.8.8, 8.8.8.8\nJc = 4\nJmin = 10\nJmax = 50\nS1 = 122\nS2 = 85\nS3 = 46\nS4 = 8\nH1 = 1396604382-1645267900\nH2 = 1787931040-2102523397\nH3 = 2141322481-2145378919\nH4 = 2147100386-2147331421\nI1 = <r 2><b 0x858000010001000000000669636c6f7564>\nI2 =\nI3 =\nI4 =\nI5 =\nheaderprotectionkey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=\nContentPaddingAddition = 0-32\nRandomTrailers = on\nDisableCookies = off\nMTU = 1280",
        "AdvancedSecurity = on",
    ))
    .unwrap();
    let names: Vec<_> = profile
        .interface
        .iter()
        .map(|pair| pair[0].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "PrivateKey",
            "Jc",
            "Jmin",
            "Jmax",
            "S1",
            "S2",
            "S3",
            "S4",
            "H1",
            "H2",
            "H3",
            "H4",
            "I1",
            "HeaderProtectionKey",
            "ContentPaddingAddition",
            "RandomTrailers",
            "DisableCookies"
        ]
    );
    assert!(profile.interface.contains(&[
        "I1".to_owned(),
        "<r 2><b 0x858000010001000000000669636c6f7564>".to_owned()
    ]));
    // The base64 padding survives the split on "=".
    assert_eq!(profile.interface[0][1], PRIVATE);
    assert_eq!(
        profile.peer[1],
        ["AdvancedSecurity".to_owned(), "on".to_owned()]
    );
    assert_eq!(profile.mtu, Some(1280));
    assert_eq!(profile.protocol, "AmneziaWG");
}

#[test]
fn refuses_what_could_run_or_cannot_work() {
    assert_eq!(
        refused(&profile("PostUp = touch /tmp/owned", "")),
        "Скрипты в профиле AmneziaWG и WireGuard не поддерживаются."
    );
    // Unknown keys never reach the engine.
    assert_eq!(
        refused(&profile("Strange = 1", "")),
        "Профиль VPN содержит неподдерживаемый параметр [Interface]: Strange."
    );
    assert_eq!(
        refused(&profile("", "Strange = 1")),
        "Профиль VPN содержит неподдерживаемый параметр [Peer]: Strange."
    );
    // A hidden control character, even after a comment sign.
    assert_eq!(
        refused(&profile("Table = off #\0PostUp = forbidden", "")),
        "Некорректный профиль AmneziaWG или WireGuard."
    );
    let sections = "В профиле нужен один раздел [Interface] и один [Peer].";
    assert_eq!(refused(&profile("ThisLineHasNoEquals", "")), sections);
    assert_eq!(
        refused(&(profile("", "") + "[Peer]\nPublicKey = x\n")),
        sections
    );
    assert_eq!(refused(&profile("[Other]", "")), sections);
    assert_eq!(
        refused(&format!("PrivateKey = {PRIVATE}\n[Interface]")),
        sections
    );
    assert_eq!(
        refused(&profile("MTU = 68", "")),
        "Некорректный MTU в профиле VPN."
    );
    assert_eq!(
        refused(&profile("", "").replace(PRIVATE, "secret")),
        "Некорректный ключ в профиле VPN."
    );
    assert_eq!(
        refused(&profile("", "PresharedKey = c2hvcnQ=")),
        "Некорректный ключ в профиле VPN."
    );
    assert_eq!(
        refused(&profile("", "").replace("10.8.1.8/32", "127.0.0.1/8")),
        "Укажите IPv4-адрес VPN в Address."
    );
    assert_eq!(
        refused(&profile("", "").replace("10.8.1.8/32", "10.8.1.8/33")),
        "Некорректная маска сети в профиле VPN."
    );
    assert_eq!(
        refused(&profile("DNS = ::ffff:1.1.1.1", "")),
        "Некорректный IP-адрес в профиле VPN."
    );
    for endpoint in [
        "vpn.example",
        "vpn.example:0",
        ":51820",
        "bad host:1",
        "[::1]",
    ] {
        assert_eq!(
            refused(&profile("", "").replace("vpn.example:51820", endpoint)),
            "Укажите сервер и порт в Endpoint.",
            "{endpoint}"
        );
    }
    let incomplete = "Профилю VPN нужны IPv4 Address, PrivateKey и один Peer с PublicKey, Endpoint и AllowedIPs = 0.0.0.0/0.";
    // A short peer is refused for what it lacks, not for its blank I2.
    assert_eq!(
        refused(&format!(
            "[Interface]\nAddress = 10.8.1.8/32\nPrivateKey = {PRIVATE}\nI2 =\n\n[Peer]\nPublicKey = {PUBLIC}\n"
        )),
        incomplete
    );
    assert_eq!(
        refused(&profile("", "").replace("10.8.1.8/32", "fd00::2/128")),
        incomplete
    );
    assert_eq!(
        refused(&profile("", "").replace("0.0.0.0/0", "10.0.0.0/8")),
        incomplete
    );
    assert_eq!(
        refused(&"#".repeat(256 * 1024 + 1)),
        "Профиль VPN слишком большой."
    );
}

#[test]
fn unpacks_an_amnezia_link() {
    // The MTU Amnezia keeps beside the text comes along into [Interface].
    let unpacked = unpack_link(QT_PACKED).unwrap();
    assert_eq!(
        unpacked,
        native().replace("[Interface]", "[Interface]\nMTU = 1376")
    );
    let profile = parse(QT_PACKED).unwrap();
    assert_eq!(profile.source, unpacked);
    assert_eq!(profile.endpoint, "vpn.example:51820");
    assert_eq!(profile.dns, ["1.1.1.1", "1.0.0.1"]);
    assert_eq!(profile.mtu, Some(1376));
    assert_eq!(profile.peer[1][0], "PresharedKey");

    let last = json!({"config": native(), "hostName": "vpn.example", "port": 51820});
    assert_eq!(
        unpack_link(&share("amnezia-awg", "awg", last.clone())).unwrap(),
        native()
    );
    // A plain WireGuard container is taken too.
    assert_eq!(
        unpack_link(&share("amnezia-wireguard", "wireguard", last)).unwrap(),
        native()
    );
    // The template's DNS placeholders take the link's servers, and Amnezia's defaults otherwise.
    let templated = native().replace(
        "DNS = 1.1.1.1, 1.0.0.1",
        "DNS = $PRIMARY_DNS, $SECONDARY_DNS",
    );
    let filled = parse(&link(&json!({
        "containers": [{"container": "amnezia-awg", "awg": {"last_config": json!({"config": templated}).to_string()}}],
        "dns1": "172.16.0.53",
    })))
    .unwrap();
    assert_eq!(filled.dns, ["172.16.0.53", "1.0.0.1"]);
    // Through the operation both services call.
    let reply: Value = serde_json::from_str(&call(
        "parse_wireguard",
        &json!({"text": QT_PACKED}).to_string(),
    ))
    .unwrap();
    assert_eq!(reply["ok"]["protocol"], "AmneziaWG");
    assert_eq!(reply["ok"]["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
}

#[test]
fn refuses_a_link_it_cannot_unpack() {
    assert!(unpack_link("not-a-link").is_err());
    // A 4 GB size in the header fails before anything is allocated.
    assert!(
        unpack_link(&base64_url(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0x78, 0xDA, 3, 0, 0, 0, 0, 1
        ]))
        .is_err()
    );
    assert!(unpack_link("vpn://not-valid-base64!!!").is_err());
    assert!(unpack_link(&base64_url(b"garbage-garbage")).is_err());
    // A damaged checksum: the Adler-32 trailer is read.
    let mut packed = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&QT_PACKED["vpn://".len()..])
            .unwrap()
    };
    *packed.last_mut().unwrap() ^= 1;
    assert!(unpack_link(&base64_url(&packed)).is_err());
    assert!(unpack_link(&link(&json!({"hostName": "vpn.example"}))).is_err());
    assert!(
        unpack_link(&link(
            &json!({"containers": [{"container": "amnezia-openvpn"}]})
        ))
        .is_err()
    );
    assert_eq!(
        unpack_link(&share(
            "amnezia-awg",
            "awg",
            json!({"hostName": "vpn.example"})
        ))
        .unwrap_err(),
        "В ссылке vpn:// нет готового профиля AmneziaWG или WireGuard — поделитесь соединением в Amnezia («Поделиться VPN»)."
    );
}
