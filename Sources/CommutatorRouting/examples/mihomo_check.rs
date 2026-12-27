//! Generate synthetic material only. This never loads a user's VPN profile.
use serde_json::{Value, json};
use std::io::{self, Read};

fn main() {
    let mut pem = String::new();
    io::stdin().read_to_string(&mut pem).unwrap();
    let ovpn = format!("client\ndev tun\nremote 192.0.2.41 1194 udp\ncipher AES-256-GCM\n{pem}");
    let wg = "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.42:51820\n";
    let awg = wg.replace("[Peer]", "Jc = 4\nJmin = 25-35\nJmax = 150-180\nS1 = 150-180\nS2 = 25-35\nH1 = 150-180\nH2 = 25-35\nH3 = 103\nH4 = 104\n[Peer]");
    let lanes = [
        ("work.test", "10.55.0.1", "openvpn", ovpn.as_str()),
        ("private.work.test", "10.77.0.1", "wireguard", wg),
        (
            "vless.test",
            "10.66.0.1",
            "xray",
            "vless://11111111-2222-4333-8444-555555555555@192.0.2.43:443?security=tls&sni=front.test&type=tcp",
        ),
        ("local.test", "192.0.2.53", "direct", ""),
        (
            "secure.test",
            "10.66.0.2",
            "xray",
            "trojan://synthetic@192.0.2.44:443?sni=front.test&type=tcp&security=tls",
        ),
        ("", "10.77.0.1", "wireguard", awg.as_str()),
    ];
    let mut lanes = lanes.into_iter().map(|(domain, dns, kind, source)| {
        json!({"kind":kind,"source":source,"domains":if domain.is_empty(){vec![]}else{vec![domain]},
            "networks":if domain=="work.test"{vec!["10.55.0.0/16"]}else{vec![]}, "dns":[dns]})
    }).collect::<Vec<_>>();
    lanes.insert(
        5,
        json!({"kind":"blocked","domains":["blocked.test"],"dns":[],"networks":["10.88.0.0/16"]}),
    );
    let generation: u8 = std::env::args().nth(1).unwrap().parse().unwrap();
    lanes.insert(
        6,
        json!({"kind":"openvpn_adapter","adapter":if generation==0{"Commutator TAP"}else{"utun7"},
        "domains":["push.test"],"dns":["10.90.0.53"],"networks":["10.90.0.0/16"]}),
    );
    lanes.insert(
        7,
        json!({"kind":"local","domains":["lan","home.arpa"],"networks":[],"dns":[]}),
    );
    let request = json!({"physical":"test-uplink","device":if generation==0{"cmip-test"}else{"utun80"},
        "port":53001,"generation":if generation==2{0}else{generation},
        "independent":generation != 0,"stable_pool":generation == 2,
        "probe":"fixture.commutator.test","lanes":lanes});
    let reply: Value = serde_json::from_str(&commutator_routing::call(
        "mihomo_plan",
        &request.to_string(),
    ))
    .unwrap();
    let config = reply["ok"]["config"]
        .as_str()
        .expect("native configuration rejected");
    println!("{config}");
}
