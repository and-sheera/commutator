//! Xray samples from Tests/VPNRouterCoreTests and Tests/VPNRouterWindowsTests.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use commutator_routing::call;
use commutator_routing::xray::{
    Known, Refresh, Server, link, match_servers, servers, subscription,
};
use serde_json::{Value, json};

const UUID: &str = "0b5c7f1e-6a3d-4c2b-9e8f-1a2b3c4d5e6f";
const PIN: &str = "BA:88:45:17:A1:F6:ED:28:0E:8A:3D:4C:1E:2B:8A:60:3C:6D:71:9E:5F:2A:7B:44:90:C3:11:5D:26:8E:F0:12";

fn outbounds(server: &Server) -> Vec<Value> {
    serde_json::from_str(&server.outbounds).expect("outbounds are JSON")
}

fn proxy(server: &Server) -> Value {
    outbounds(server).remove(0)
}

fn refused(text: &str) -> String {
    link(text).expect_err("the link must be refused")
}

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn links_become_outbounds() {
    let reality = link(&format!("vless://{UUID}@vpn.example:443?type=tcp&security=reality&pbk=PUBLICKEY&sid=ab12&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80")).unwrap();
    assert_eq!(
        (reality.name.as_str(), reality.host.as_str(), reality.port),
        ("Сервер", "vpn.example", 443)
    );
    assert_eq!(
        (reality.protocol.as_str(), reality.title.as_str()),
        ("vless", "VLESS")
    );
    let outbound = proxy(&reality);
    assert_eq!(outbound["tag"], "proxy");
    assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
    assert_eq!(outbound["streamSettings"]["network"], "raw");
    assert_eq!(
        outbound["streamSettings"]["realitySettings"]["publicKey"],
        "PUBLICKEY"
    );

    let trojan = proxy(&link("trojan://p%40ss@tr.example:443?type=ws&path=%2Fws#T").unwrap());
    assert_eq!(trojan["settings"]["password"], "p@ss");
    assert_eq!(trojan["streamSettings"]["security"], "tls");
    // Windows dials a pinned address: the Host header keeps the name the server expects.
    assert_eq!(trojan["streamSettings"]["wsSettings"]["host"], "tr.example");

    let sip002 = format!(
        "ss://{}@ss.example:8388#SS",
        STANDARD.encode("aes-256-gcm:secret")
    );
    let ss = link(&sip002).unwrap();
    assert_eq!(proxy(&ss)["settings"]["method"], "aes-256-gcm");
    assert_eq!(proxy(&ss)["streamSettings"], json!({}));
    let plain = link("ss://aes-128-gcm:test-secret@vpn.example:443").unwrap();
    assert_eq!(
        (plain.title.as_str(), plain.name.as_str()),
        ("Shadowsocks", "vpn.example:443")
    );
    let legacy = format!(
        "ss://{}#Old",
        STANDARD.encode("chacha20-ietf-poly1305:pw@old.example:8388")
    );
    assert_eq!(link(&legacy).unwrap().host, "old.example");

    let vmess = json!({"v": "2", "ps": "VM", "add": "vm.example", "port": "443", "id": UUID,
        "net": "grpc", "path": "svc", "type": "multi", "tls": "tls", "sni": "vm.example"});
    let vmess = link(&format!("vmess://{}", STANDARD.encode(vmess.to_string()))).unwrap();
    assert_eq!(vmess.name, "VM");
    let grpc = &proxy(&vmess)["streamSettings"]["grpcSettings"];
    assert_eq!(
        (grpc["serviceName"].clone(), grpc["multiMode"].clone()),
        (json!("svc"), json!(true))
    );
    // The Windows sample gives the port as a number.
    let numeric = json!({"add": "vpn.example", "port": 443, "id": UUID, "tls": "tls"});
    let numeric = link(&format!("vmess://{}", STANDARD.encode(numeric.to_string()))).unwrap();
    assert_eq!((numeric.port, numeric.title.as_str()), (443, "VMess"));

    let cleartext = link(&format!("vless://{UUID}@vpn.example:443?type=grpc")).unwrap();
    assert_eq!(
        proxy(&cleartext)["streamSettings"]["grpcSettings"]["authority"],
        "vpn.example"
    );
    let ipv6 = link(&format!("vless://{UUID}@[2001:DB8::1]:443#")).unwrap();
    assert_eq!(
        (ipv6.host.as_str(), ipv6.name.as_str()),
        ("2001:db8::1", "[2001:db8::1]:443")
    );
    assert!(reality.source.starts_with("vless://"));
}

#[test]
fn hysteria2_carries_obfuscation_port_hopping_and_its_pin() {
    let server = link(&format!("hysteria2://secret@hy.example:443/?sni=hy.example&obfs=salamander&obfs-password=pw&mport=20000-30000&insecure=1&pinSHA256={PIN}#HY")).unwrap();
    let outbound = proxy(&server);
    assert_eq!((server.protocol.as_str(), server.port), ("hysteria", 443));
    assert_eq!(outbound["settings"]["version"], 2);
    assert_eq!(
        outbound["streamSettings"]["hysteriaSettings"]["auth"],
        "secret"
    );
    let masks = outbound["streamSettings"]["finalmask"]["udp"]
        .as_array()
        .unwrap()
        .clone();
    let kinds: Vec<&str> = masks
        .iter()
        .map(|mask| mask["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["salamander", "udphop"]);
    assert_eq!(masks[1]["settings"]["remotePorts"], "20000-30000");
    assert_eq!(masks[1]["settings"]["interval"], 30);
    let tls = &outbound["streamSettings"]["tlsSettings"];
    assert_eq!(tls["pinnedPeerCertSha256"], PIN);
    assert!(tls.get("allowInsecure").is_none());

    // The Windows sample hops over its own port list; zero is no interval.
    let hopping = link("hy2://test-secret@vpn.example:443,2000-3000?mportHopInt=0").unwrap();
    let hops = &proxy(&hopping)["streamSettings"]["finalmask"]["udp"][0]["settings"];
    assert_eq!(
        (
            hopping.port,
            hops["remotePorts"].clone(),
            hops["interval"].clone()
        ),
        (443, json!("443,2000-3000"), json!(30))
    );
    let paced = link("hy2://pw@vpn.example:443?mport=2000-3000&mportHopInt=15").unwrap();
    assert_eq!(
        proxy(&paced)["streamSettings"]["finalmask"]["udp"][0]["settings"]["interval"],
        15
    );
    refused("hy2://pw@vpn.example:443,3000-2000");
    refused("hy2://pw@vpn.example:443?obfs=gecko");
}

#[test]
fn xhttp_keeps_its_framing_and_a_download_server_of_its_own() {
    let extra = json!({"xmux": {"maxConcurrency": 4, "cMaxReuseTimes": "8-16", "bad": {"x": 1}},
        "xPaddingBytes": "100-1000", "noGRPCHeader": true, "sockopt": {"interface": "en9"},
        "headers": {"X-Test": "1", "X-Bad": {"nested": true}}});
    let xhttp = link(&format!("vless://{UUID}@203.0.113.5:443?type=xhttp&security=tls&sni=cdn.example&path=%2Fup&mode=packet-up&extra={}",
        urlencode(&extra.to_string()))).unwrap();
    let transport = &proxy(&xhttp)["streamSettings"]["xhttpSettings"];
    assert_eq!(transport["path"], "/up");
    assert_eq!(transport["host"], "cdn.example");
    assert_eq!(
        transport["extra"],
        json!({"xmux": {"maxConcurrency": 4, "cMaxReuseTimes": "8-16"},
        "xPaddingBytes": "100-1000", "noGRPCHeader": true, "headers": {"X-Test": "1"}})
    );
    assert_eq!(xhttp.download_host, None);

    // The Windows sample: the download server's own TLS name, nothing it may not set.
    let download = json!({"downloadSettings": {"address": "download.example", "port": 443, "network": "xhttp",
        "security": "tls", "tlsSettings": {"serverName": "download.example", "certificates": [{"certificateFile": "ignored"}]},
        "xhttpSettings": {"path": "/down"}, "sockopt": {"interface": "en9"}}});
    let split = link(&format!(
        "vless://{UUID}@vpn.example:443?security=tls&type=xhttp&extra={}",
        urlencode(&download.to_string())
    ))
    .unwrap();
    assert_eq!(split.download_host.as_deref(), Some("download.example"));
    let settings = &proxy(&split)["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
    assert_eq!(
        settings["tlsSettings"],
        json!({"serverName": "download.example"})
    );
    assert_eq!(
        settings["xhttpSettings"],
        json!({"host": "download.example", "path": "/down", "mode": "auto"})
    );
    assert!(!split.outbounds.contains("certificate") && !split.outbounds.contains("en9"));

    // Mac took a download server that only bound root's sockets; it names no server at all.
    let bare = json!({"downloadSettings": {"sockopt": {"interface": "en9"}}});
    refused(&format!(
        "vless://{UUID}@vpn.example:443?type=xhttp&extra={}",
        urlencode(&bare.to_string())
    ));
    refused(&format!(
        "vless://{UUID}@vpn.example:443?type=xhttp&mode=stream-one&extra={}",
        urlencode(&download.to_string())
    ));
}

#[test]
fn refuses_what_xray_cannot_run_safely() {
    for (text, reason) in [
        (
            "tuic://u:p@h.example:443".to_owned(),
            "Протокол tuic не поддерживается: нужна ссылка VLESS, VMess, Trojan, Shadowsocks или Hysteria2.",
        ),
        (
            "vless://not-a-uuid@h.example:443".to_owned(),
            "Некорректный UUID в ссылке Xray.",
        ),
        (
            format!("vless://{UUID}@h.example:99999"),
            "Некорректный порт сервера Xray.",
        ),
        (
            format!("vless://{UUID}@*.example:443"),
            "Некорректный адрес сервера Xray.",
        ),
        (
            format!("vless://{UUID}@h.example:443?type=kcp"),
            "Транспорт Xray kcp не поддерживается.",
        ),
        (
            format!("vless://{UUID}@h.example:443?headerType=http"),
            "Маскировка TCP под HTTP не поддерживается.",
        ),
        (
            format!("vless://{UUID}@h.example:443?type=ws&security=reality&pbk=k"),
            "Для REALITY нужны pbk и транспорт tcp, xhttp или grpc.",
        ),
        (
            format!("ss://{}@h.example:1", STANDARD.encode("rc4-md5:x")),
            "Для Shadowsocks нужен поддерживаемый шифр и пароль.",
        ),
        (
            "ss://aes-128-gcm:x@h.example:1?plugin=obfs".to_owned(),
            "Плагины Shadowsocks не поддерживаются.",
        ),
        (
            "hy2://pw@h.example:443/?insecure=1".to_owned(),
            "Сервер просит отключить проверку сертификата. Нужна ссылка с pinSHA256.",
        ),
        (
            "trojan://pw@h.example:443?allowInsecure=1".to_owned(),
            "Сервер просит отключить проверку сертификата. Нужна ссылка с pinSHA256.",
        ),
        (
            format!(
                "vless://{UUID}@h.example:443?security=tls&ech=https%3A%2F%2Fresolver.example%2Fdns-query"
            ),
            "Для ECH нужна конфигурация Base64 в самой ссылке.",
        ),
        (
            format!(
                "vmess://{}",
                STANDARD.encode(
                    json!({"add": "h.example", "port": 443, "id": UUID, "aid": "64"}).to_string()
                )
            ),
            "Серверы VMess с alterId не поддерживаются.",
        ),
        (
            "vless://line\nvless://other".to_owned(),
            "Вставьте одну прямую ссылку Xray.",
        ),
        (
            "https://vpn.example/subscription".to_owned(),
            "Протокол https не поддерживается: нужна ссылка VLESS, VMess, Trojan, Shadowsocks или Hysteria2.",
        ),
    ] {
        assert_eq!(refused(&text), reason, "{text}");
    }
    assert!(
        link(&format!(
            "trojan://pw@h.example:443?allowInsecure=1&pinSHA256={}",
            "a".repeat(64)
        ))
        .is_ok()
    );
    let ech = STANDARD.encode("ech-config");
    assert!(
        link(&format!(
            "vless://{UUID}@h.example:443?security=tls&ech={}",
            urlencode(&ech)
        ))
        .is_ok()
    );
}

#[test]
fn subscriptions_are_links_base64_or_json() {
    let links = format!(
        "vless://{UUID}@a.example:443?security=tls#A\ntuic://skipped@b.example:1\nhy2://pw@c.example:443#C\nvless://{UUID}@a.example:443?security=tls#A\n"
    );
    let plain = subscription(
        &STANDARD.encode(&links),
        &headers(&[
            (
                "Profile-Title",
                &format!("base64:{}", STANDARD.encode("Мой VPN")),
            ),
            (
                "subscription-userinfo",
                "upload=100; download=900; total=10000; expire=1893456000",
            ),
            ("profile-update-interval", "6"),
        ]),
    )
    .unwrap();
    let names: Vec<&str> = plain
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, ["A", "C"], "the repeated server is one pick");
    assert_eq!(plain.skipped.len(), 1);
    assert!(plain.skipped[0].starts_with("Протокол tuic"));
    assert_eq!(
        (
            plain.title.as_deref(),
            plain.used,
            plain.total,
            plain.expires,
            plain.hours
        ),
        (
            Some("Мой VPN"),
            Some(1000),
            Some(10000),
            Some(1_893_456_000),
            Some(6.0)
        )
    );

    // Both services' JSON samples: the proxy and its fragmenting hop, nothing of the provider's.
    let config = json!([{"remarks": "JSON", "inbounds": [{"protocol": "socks", "port": 1080}], "api": {"tag": "api"},
        "outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{"address": "j.example", "port": 443, "users": [{"id": UUID, "encryption": "none"}]}]},
             "streamSettings": {"network": "raw", "security": "tls",
                 "tlsSettings": {"serverName": "j.example", "allowInsecure": false, "masterKeyLog": "/tmp/keys",
                     "certificates": [{"certificateFile": "/etc/x"}]},
                 "sockopt": {"dialerProxy": "frag", "interface": "en9"}}},
            {"tag": "frag", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": 10}}},
            {"tag": "direct", "protocol": "freedom"}]},
        {"remarks": "Insecure", "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "i.example", "port": 443, "password": "x"}]},
            "streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": true}}}]},
        {"remarks": "Chain", "outbounds": [
            {"protocol": "trojan", "settings": {"servers": [{"address": "c.example", "port": 443, "password": "x"}]},
             "streamSettings": {"security": "tls", "sockopt": {"dialerProxy": "hop"}}},
            {"tag": "hop", "protocol": "vless", "settings": {"address": "h.example", "port": 443, "id": UUID}}]},
        {"remarks": "Rotated", "inbounds": [{"tag": "from-provider"}], "outbounds": [
            {"protocol": "trojan", "settings": {"servers": [{"address": "second.example", "port": 443, "password": "rotated"}]},
             "streamSettings": {"security": "tls", "tlsSettings": {"masterKeyLog": "from-provider"},
                 "sockopt": {"dialerProxy": "frag", "interface": "from-provider"}}},
            {"tag": "frag", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello", "length": "100-200"}}}]}]);
    let parsed = servers(&config.to_string()).unwrap();
    let names: Vec<&str> = parsed
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, ["JSON", "Rotated"]);
    assert_eq!(
        parsed.skipped,
        [
            "Сервер просит отключить проверку сертификата. Нужна ссылка с pinSHA256.",
            "Цепочки прокси из JSON-подписок Xray не поддерживаются."
        ]
    );
    let server = &parsed.servers[0];
    assert_eq!((server.host.as_str(), server.port), ("j.example", 443));
    let hops = outbounds(server);
    assert_eq!(
        hops[0]["streamSettings"]["sockopt"],
        json!({"dialerProxy": "fragment"})
    );
    assert_eq!(
        hops[0]["settings"],
        json!({"address": "j.example", "port": 443, "id": UUID, "encryption": "none"})
    );
    assert_eq!(
        hops[1],
        json!({"tag": "fragment", "protocol": "freedom",
        "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": "10"}}})
    );
    assert_eq!(
        hops[0]["streamSettings"]["tlsSettings"],
        json!({"serverName": "j.example"})
    );
    let rotated = &parsed.servers[1].outbounds;
    assert!(rotated.contains("\"password\":\"rotated\"") && !rotated.contains("from-provider"));
    assert!(parsed.servers[1].source.starts_with('{'));

    // A config read alone, as Windows reads a kept entry again.
    let alone = servers(&parsed.servers[1].source).unwrap();
    assert_eq!(alone.servers[0].outbounds, parsed.servers[1].outbounds);

    for (body, reason) in [
        ("invalid", "Не найдено ни одной ссылки на сервер Xray."),
        (
            "[{\"outbounds\": []}]",
            "В конфиге подписки нет поддерживаемого сервера Xray.",
        ),
        ("{\"broken\"", "Некорректный JSON подписки Xray."),
        (
            "tuic://a@b.example:1",
            "Протокол tuic не поддерживается: нужна ссылка VLESS, VMess, Trojan, Shadowsocks или Hysteria2.",
        ),
    ] {
        assert_eq!(servers(body).unwrap_err(), reason, "{body}");
    }
    assert_eq!(
        servers(&"a".repeat(512 * 1024 + 1)).unwrap_err(),
        "Список серверов подписки слишком большой."
    );
}

#[test]
fn a_long_subscription_keeps_its_first_servers() {
    let body: String = (0..130)
        .map(|index| format!("trojan://pw@s{index}.example:443#S{index}\n"))
        .collect();
    let parsed = servers(&body).unwrap();
    assert_eq!(parsed.servers.len(), 128);
    assert_eq!(parsed.servers[127].name, "S127");
    assert_eq!(
        parsed.skipped,
        ["В подписке больше 128 серверов: остальные пропущены."]
    );
}

#[test]
fn headers_carry_the_providers_words_but_only_web_pages() {
    let body = format!("vless://{UUID}@a.example:443?security=tls#A");
    let fetched = subscription(
        &body,
        &headers(&[
            (
                "announce",
                &format!(
                    "base64:{}",
                    STANDARD.encode("Скидка 20%\nдо конца месяца\u{7}")
                ),
            ),
            ("support-url", " https://t.me/support "),
            ("profile-web-page-url", "javascript:alert(1)"),
            (
                "profile-title",
                &"Очень длинное название подписки провайдера".repeat(2),
            ),
            (
                "subscription-userinfo",
                "upload=-5; download=7; total=x; expire=999999999999",
            ),
            ("profile-update-interval", "0.25"),
        ]),
    )
    .unwrap();
    assert_eq!(
        fetched.announce.as_deref(),
        Some("Скидка 20%\nдо конца месяца")
    );
    assert_eq!(fetched.support_url.as_deref(), Some("https://t.me/support"));
    assert_eq!(fetched.web_page_url, None);
    assert_eq!(
        fetched.title.as_ref().map(|title| title.chars().count()),
        Some(40)
    );
    assert_eq!(
        (fetched.used, fetched.total, fetched.expires, fetched.hours),
        (Some(7), None, None, Some(1.0))
    );
    for page in [
        "https://user:pw@evil.example/",
        "file:///etc/passwd",
        "https://",
        "http://ok.example/a?b#c",
    ] {
        let fetched = subscription(&body, &headers(&[("support-url", page)])).unwrap();
        assert_eq!(
            fetched.support_url.is_some(),
            page == "http://ok.example/a?b#c",
            "{page}"
        );
    }
    let quiet = subscription(
        &body,
        &headers(&[("announce", " "), ("profile-update-interval", "inf")]),
    )
    .unwrap();
    assert_eq!((quiet.announce, quiet.hours), (None, None));
}

fn known(name: &str, fingerprint: &str, address: &str) -> Known {
    Known {
        name: name.into(),
        fingerprint: fingerprint.into(),
        identity: format!("Trojan\n{address}\n{name}"),
    }
}

#[test]
fn a_refresh_keeps_what_routes_picked() {
    // The Windows story: renamed and reordered, then rotated, then gone.
    let first = known("First", "f1", "first.example:443");
    let second = known("Second", "s1", "second.example:443");
    let renamed = match_servers(&Refresh {
        previous: vec![first, second],
        current: vec![
            known("Second-renamed", "s1", "second.example:443"),
            known("First", "f1", "first.example:443"),
        ],
        assigned: vec![0, 1],
    });
    assert_eq!(
        (renamed.matches, renamed.retained),
        (vec![Some(1), Some(0)], vec![])
    );

    let rotated = match_servers(&Refresh {
        previous: vec![
            known("Second-renamed", "s1", "second.example:443"),
            known("First", "f1", "first.example:443"),
        ],
        current: vec![
            known("Second-renamed", "s2", "second.example:443"),
            known("First", "f1", "first.example:443"),
        ],
        assigned: vec![0, 1],
    });
    assert_eq!(rotated.matches, [Some(0), Some(1)]);

    // Two credentials at one address are told apart by their outbounds, not by order.
    let twins = match_servers(&Refresh {
        previous: vec![
            known("Twin", "a", "t.example:443"),
            known("Twin", "b", "t.example:443"),
        ],
        current: vec![
            known("Twin", "b", "t.example:443"),
            known("Twin", "a", "t.example:443"),
            known("New", "n", "n.example:443"),
        ],
        assigned: vec![],
    });
    assert_eq!(twins.matches, [Some(1), Some(0), None]);

    // Ambiguous rotations match nothing rather than the wrong one; a picked server that left is kept.
    let gone = match_servers(&Refresh {
        previous: vec![
            known("Twin", "a", "t.example:443"),
            known("Twin", "b", "t.example:443"),
            known("Old", "o", "o.example:443"),
        ],
        current: vec![
            known("Twin", "c", "t.example:443"),
            known("Twin", "d", "t.example:443"),
        ],
        assigned: vec![1, 2],
    });
    assert_eq!(
        (gone.matches, gone.retained),
        (vec![None, None], vec![1, 2])
    );
}

#[test]
fn every_service_reaches_xray_through_one_call() {
    let reply: Value = serde_json::from_str(&call(
        "parse_xray_link",
        &json!({"text": "trojan://pw@t.example:443#T"}).to_string(),
    ))
    .unwrap();
    assert_eq!(reply["ok"]["title"], "Trojan");
    assert_eq!(reply["ok"]["download_host"], Value::Null);
    let reply: Value = serde_json::from_str(&call(
        "xray_subscription",
        &json!({"body": "trojan://pw@t.example:443#T", "headers": {"profile-title": "P"}})
            .to_string(),
    ))
    .unwrap();
    assert_eq!(
        (reply["ok"]["title"].clone(), reply["ok"]["hours"].clone()),
        (json!("P"), Value::Null)
    );
    let reply: Value = serde_json::from_str(&call(
        "match_xray_servers",
        &json!({"previous": [{"name": "A", "fingerprint": "x", "identity": "i"}],
                "current": [{"name": "B", "fingerprint": "x", "identity": "j"}]})
        .to_string(),
    ))
    .unwrap();
    assert_eq!(reply["ok"], json!({"matches": [0], "retained": []}));
    let reply: Value =
        serde_json::from_str(&call("parse_xray", &json!({"text": "nothing"}).to_string())).unwrap();
    assert_eq!(reply["error"], "Не найдено ни одной ссылки на сервер Xray.");
}

fn urlencode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}
