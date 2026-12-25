//! OpenVPN samples from Tests/VPNRouterCoreTests and Tests/VPNRouterWindowsTests.

use commutator_routing::call;
use commutator_routing::openvpn::{Remote, parse, pushed};
use serde_json::{Value, json};

const CLIENT: &str =
    "client\ndev tun\nproto udp\nremote vpn.example 1194\nremote-cert-tls server\n";

fn refused(text: &str) -> String {
    parse(text).expect_err("the profile must be refused")
}

fn options(text: &str) -> Vec<String> {
    parse(text)
        .unwrap()
        .options
        .iter()
        .map(|option| option.join(" "))
        .collect()
}

#[test]
fn keeps_the_options_openvpn_needs() {
    let profile = parse(
        "\u{feff}client\r\ndev tun0\r\nproto udp\r\nremote a.example 1194 udp\r\nremote-random\r\nremote b.example 443 tcp\r\nremote 2001:db8::1\r\n\
         auth-user-pass\r\nsetenv opt server-poll-timeout 15\r\nverify-x509-name 'vpn server' name # pinned\r\n\
         providers legacy default\r\ninactive 3600 1000\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----\r\n</ca>\r\n\
         <peer-fingerprint>\r\n00:01:02\r\n</peer-fingerprint>\r\n",
    )
    .unwrap();
    assert_eq!(
        profile.remotes,
        [
            Remote {
                host: "a.example".into(),
                port: Some("1194".into()),
                proto: Some("udp".into())
            },
            Remote {
                host: "b.example".into(),
                port: Some("443".into()),
                proto: Some("tcp".into())
            },
            Remote {
                host: "2001:db8::1".into(),
                port: None,
                proto: None
            },
        ]
    );
    assert!(profile.remote_random && profile.needs_login && !profile.needs_key_password);
    let names: Vec<_> = profile
        .options
        .iter()
        .map(|option| option.join(" "))
        .collect();
    assert_eq!(
        names,
        [
            "proto udp",
            "server-poll-timeout 15",
            "verify-x509-name vpn server name",
            "providers legacy default",
            "inactive 3600 1000"
        ]
    );
    assert_eq!(
        profile.options[2],
        ["verify-x509-name", "vpn server", "name"]
    );
    assert_eq!(profile.blocks.len(), 2);
    assert_eq!(profile.blocks[0].tag, "ca");
    assert_eq!(profile.blocks[0].lines[1], "MIIB");
    // An encrypted key, or askpass, needs the key's password from the service.
    let encrypted = parse(
        "client\nremote vpn.example\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n</key>\n",
    )
    .unwrap();
    assert!(encrypted.needs_key_password);
    assert!(
        parse("remote vpn.example\naskpass\n")
            .unwrap()
            .needs_key_password
    );
}

#[test]
fn takes_the_windows_compatibility_options() {
    let listed = "ping-exit 60\nsession-timeout 7200\nreneg-bytes 1048576\nreneg-pkts 1000\nhand-window 45\ntran-window 120\ntls-timeout 2\ntls-cert-profile preferred\ntun-mtu-extra 32\nrcvbuf 262144\nsndbuf 262144\nsocket-flags TCP_NODELAY\nreplay-window 128 15\nmute-replay-warnings\ntls-exit\ntopology subnet\nblock-outside-dns\n";
    let kept = options(&format!("{CLIENT}{listed}"));
    assert_eq!(kept[0], "proto udp");
    assert_eq!(kept[1], "remote-cert-tls server");
    assert_eq!(kept[2..], listed.lines().collect::<Vec<_>>());
}

#[test]
fn drops_what_the_service_owns() {
    // Mac imported these and dropped them; Windows refused them. Both drop them now.
    let dropped = "redirect-gateway def1\ndhcp-option DNS 192.0.2.1\npull-filter ignore route\nauth-retry interact\n\
         script-security 2\nlog /tmp/openvpn.log\nstatus /tmp/status\nverb 3\nmute 20\nsetenv CLIENT_CERT 0\nsetenv opt\n\
         setenv opt redirect-gateway def1\nignore-unknown-option block-outside-dns\nroute-delay 2\nmanagement 127.0.0.1 7505\n\
         up /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\ndaemon\nuser nobody\ngroup nogroup\n\
         ca [inline]\n";
    assert_eq!(
        options(&format!("{CLIENT}{dropped}")),
        ["proto udp", "remote-cert-tls server"]
    );
}

#[test]
fn refuses_code_files_and_the_unknown() {
    for option in [
        "plugin unsafe.dll",
        "up unsafe.cmd",
        "--up /trusted/script",
        "engine dynamic",
        "providers /tmp/module",
        "tls-verify check",
    ] {
        let message = refused(&format!("{CLIENT}{option}\n"));
        assert!(
            message.starts_with("Профиль OpenVPN запускает программы или модули"),
            "{option}: {message}"
        );
        let message = refused(&format!("{CLIENT}setenv opt {option}\n"));
        assert!(message.starts_with("Профиль OpenVPN запускает"), "{option}");
    }
    assert_eq!(
        refused(&format!("{CLIENT}ca external.crt\n")),
        "Профиль OpenVPN должен содержать <ca> внутри .ovpn, без внешних файлов."
    );
    assert_eq!(
        refused(&format!("{CLIENT}<ca>\nx\n</ca>\nca /etc/other.pem\n")),
        "Профиль OpenVPN должен содержать <ca> внутри .ovpn, без внешних файлов."
    );
    assert_eq!(
        refused(&format!("{CLIENT}askpass /tmp/key.txt\n")),
        "Профиль OpenVPN должен содержать <askpass> внутри .ovpn, без внешних файлов."
    );
    assert_eq!(
        refused(&format!("{CLIENT}auth-user-pass login.txt\n")),
        "Файл auth-user-pass не поддерживается: введите логин и пароль в приложении."
    );
    assert_eq!(
        refused(&format!("{CLIENT}config /tmp/other.conf\n")),
        "Вложенные файлы config в профиле OpenVPN не поддерживаются."
    );
    assert_eq!(
        refused("client\ndev tun\n<connection>\nremote vpn.example 1194\n</connection>\n"),
        "Блоки <connection> не поддерживаются: перенесите remote в основной профиль."
    );
    for tap in ["dev tap", "dev-type tap", "dev tun-x", "dev"] {
        assert_eq!(
            refused(&format!("{tap}\nremote vpn.example\n")),
            "Поддерживаются только профили OpenVPN TUN."
        );
    }
    let unknown = |line: usize, name: &str| {
        format!(
            "Строка {line}: неподдерживаемая настройка OpenVPN «{name}». Нужен автономный профиль TUN без внешних файлов, скриптов и плагинов."
        )
    };
    assert_eq!(
        refused(&format!("{CLIENT}http-proxy proxy.example 8080\n")),
        unknown(6, "http-proxy")
    );
    assert_eq!(
        refused(&format!(
            "{CLIENT}<auth-user-pass>\nu\np\n</auth-user-pass>\n"
        )),
        unknown(6, "auth-user-pass")
    );
    assert_eq!(refused(&format!("{CLIENT}<ca>\nx\n")), unknown(8, "ca"));
    assert_eq!(
        refused(&format!("{CLIENT}<ca>\n<b>\n</ca>\n")),
        unknown(7, "ca")
    );
    assert_eq!(
        refused(&format!("{CLIENT}cipher AES\\-256\n")),
        unknown(6, "cipher")
    );
    assert_eq!(
        refused(&format!("{CLIENT}cipher a#b\n")),
        unknown(6, "cipher")
    );
    assert_eq!(
        refused(&format!("{CLIENT}verify-x509-name \"сервер\"\n")),
        unknown(6, "verify-x509-name")
    );
    assert_eq!(
        refused(&format!("{CLIENT}mssfix {}\n", "1".repeat(240))),
        unknown(6, "mssfix")
    );
    assert_eq!(
        refused(&format!("{CLIENT}proto quic\n")),
        unknown(6, "proto")
    );
    assert_eq!(
        refused(&format!("{CLIENT}inactive soon\n")),
        unknown(6, "inactive")
    );
    assert_eq!(
        refused(&format!("{CLIENT}nobind now\n")),
        unknown(6, "nobind")
    );
    for remote in [
        "remote",
        "remote -bad",
        "remote vpn.example 0",
        "remote vpn.example 1194 quic",
        "remote vpn.example 1 udp x",
    ] {
        assert_eq!(
            refused(&format!("{remote}\n")),
            unknown(1, "remote"),
            "{remote}"
        );
    }
    assert_eq!(
        refused("client\ndev tun\n"),
        "В профиле OpenVPN нет сервера (remote)."
    );
    assert_eq!(
        refused(&"#".repeat(256 * 1024 + 1)),
        "Файл профиля OpenVPN превышает 256 КиБ."
    );
}

#[test]
fn reads_routes_into_the_tunnel_only() {
    let profile = parse(&format!(
        "{CLIENT}route 10.20.1.7 255.255.0.0\nroute 192.0.2.19 255.255.255.0 vpn_gateway 5\nroute 198.51.100.9\n\
         route 10.30.0.0 255.255.0.0 10.8.0.1\nroute-ipv6 2001:db8::1/48\nroute-ipv6 2001:db8:1::/64 2001:db8::1 10\n\
         route 0.0.0.0 128.0.0.0\nroute 128.0.0.0 128.0.0.0\n\
         route 198.51.100.10 255.255.255.255 net_gateway\nroute-ipv6 2001:db8:2::/64 net_gateway\nroute 10.20.0.0 255.255.0.0\n"
    ))
    .unwrap();
    // net_gateway leaves through the ordinary network: the Mac used to send it into the tunnel.
    assert_eq!(
        profile.routes,
        [
            "10.20.0.0/16",
            "192.0.2.0/24",
            "198.51.100.9/32",
            "10.30.0.0/16",
            "2001:db8::/48",
            "2001:db8:1::/64"
        ]
    );
    for route in [
        "route not-an-ip 255.255.255.0",
        "route 10.0.0.0 255.0.255.0",
        "route 198.51.100.10 255.255.255.255 vpn_gateway invalid",
        "route 10.0.0.0 255.0.0.0 2001:db8::1",
        "route-ipv6 10.0.0.0/8",
        "route-ipv6 2001:db8::/129",
    ] {
        assert!(parse(&format!("{CLIENT}{route}\n")).is_err(), "{route}");
    }
}

#[test]
fn reads_what_a_server_pushes() {
    let options = pushed(
        ">PUSH:Received control message: 'PUSH_REPLY,route 10.20.1.7 255.255.0.0,route injected 255.255.255.0,route-ipv6 2001:db8::1/48,dhcp-option DNS 10.0.0.53,dhcp-option DNS invalid,dhcp-option DOMAIN Corp.Test,dhcp-option DOMAIN-SEARCH bad..name,route 0.0.0.0 128.0.0.0,route 1.2.3.4 255.255.255.255 net_gateway,route-gateway 10.1.0.1,ifconfig 10.1.0.2 255.255.255.0,push-continuation 2'",
    );
    let options = options.unwrap();
    assert_eq!(options.routes, ["10.20.0.0/16", "2001:db8::/48"]);
    assert_eq!(options.dns, ["10.0.0.53"]);
    assert_eq!(options.domains, ["corp.test"]);
    assert!(options.continuation);
    assert_eq!(options.route_gateway.as_deref(), Some("10.1.0.1"));
    assert_eq!(
        options.ifconfig,
        Some(vec!["10.1.0.2".into(), "255.255.255.0".into()])
    );
    let last = pushed(
        "PUSH: Received control message: 'PUSH_REPLY,route 198.51.100.9,push-continuation 1'",
    );
    let last = last.unwrap();
    assert_eq!(last.routes, ["198.51.100.9/32"]);
    assert!(!last.continuation);
    assert!(
        pushed("Initialization Sequence Completed")
            .unwrap()
            .routes
            .is_empty()
    );

    let reply: Value = serde_json::from_str(&call(
        "openvpn_push",
        &json!({"text": "PUSH_REPLY,route 10.0.0.0 255.0.0.0"}).to_string(),
    ))
    .unwrap();
    assert_eq!(reply["ok"]["routes"], json!(["10.0.0.0/8"]));
    let reply: Value =
        serde_json::from_str(&call("parse_openvpn", &json!({"text": CLIENT}).to_string())).unwrap();
    assert_eq!(reply["ok"]["remotes"][0]["host"], "vpn.example");
}
#[test]
fn push_overflow_never_returns_a_truncated_policy() {
    let mut line = "PUSH_REPLY".to_owned();
    for i in 0..500 {
        line.push_str(&format!(",dhcp-option DOMAIN item{i}.test"));
    }
    let parse = |text: &str| {
        let input = serde_json::json!({"text": text});
        let reply = commutator_routing::call("openvpn_push", &input.to_string());
        serde_json::from_str::<serde_json::Value>(&reply).unwrap()
    };
    assert_eq!(parse(&line)["ok"]["domains"].as_array().unwrap().len(), 500);
    line.push_str(",dhcp-option DOMAIN extra.test");
    assert!(parse(&line)["error"].is_string());
}
