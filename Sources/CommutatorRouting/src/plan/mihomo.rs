//! Shared allow-listed Mihomo configuration for both privileged adapters.
use super::{Lane, compile};
use crate::{wireguard, xray};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::Ipv4Addr;

const UNSUPPORTED: &str = "Параметры профиля не поддерживаются встроенным движком.";
const DNS: &str = "Нет подтверждённого DNS направления.";

// No user-supplied Mihomo options, file names, providers or controllers.
// The caller supplies normalized rules, pinned endpoints and dedicated DNS.
struct Direction {
    domains: Vec<String>,
    networks: Vec<String>,
    dns: Vec<Ipv4Addr>,
    exit: Exit,
}

enum Exit {
    Blocked,
    Direct,
    Prepared(Value),
}

fn endpoint(host: &str) -> Result<Ipv4Addr, &'static str> {
    host.parse().ok().filter(valid_endpoint).ok_or(UNSUPPORTED)
}

fn valid_endpoint(ip: &Ipv4Addr) -> bool {
    matches!(ip.octets()[0], 1..=223) && valid(ip)
}

fn valid(ip: &Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || matches!(ip.octets(), [198, 18 | 19, ..]))
}

// Mihomo 1.19 accepts ranges for headers, but only integers for sizes and
// counts. Pick a stable value so rebuilding a plan keeps the same parameters.
fn awg_number(key: &str, value: &str) -> Result<u32, &'static str> {
    let parse = |s: &str| s.trim().parse::<u32>().map_err(|_| UNSUPPORTED);
    let Some((low, high)) = value.split_once('-') else {
        return parse(value);
    };
    let (low, high) = (parse(low)?, parse(high)?);
    if low > high {
        return Err(UNSUPPORTED);
    }
    Ok(if key == "Jmax" { high } else { low })
}

fn wg(source: &str, pin: Option<Ipv4Addr>) -> Result<(Value, Vec<Ipv4Addr>), &'static str> {
    let p = wireguard::parse_with_default_keepalive(source, 0).map_err(|_| UNSUPPORTED)?;
    if !p.allowed_ips.iter().any(|net| net == "0.0.0.0/0") {
        return Err(UNSUPPORTED);
    }
    let addresses: Vec<_> = p
        .addresses
        .iter()
        .filter_map(|s| s.split_once('/')?.0.parse::<Ipv4Addr>().ok())
        .collect();
    let [address] = addresses.as_slice() else {
        return Err(UNSUPPORTED);
    };
    let servers: Vec<_> = p
        .dns
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .collect();
    let mut out = json!({"type":"wireguard","server":pin.map(Ok).unwrap_or_else(|| endpoint(&p.host))?,"port":p.port,
        "ip":address,"allowed-ips":["0.0.0.0/0"],"persistent-keepalive":p.keepalive});
    if let Some(mtu) = p.mtu {
        out["mtu"] = json!(mtu)
    }
    let mut awg = json!({});
    for [key, value] in p.interface.into_iter().chain(p.peer) {
        match key.as_str() {
            "PrivateKey" => out["private-key"] = json!(value),
            "PublicKey" => out["public-key"] = json!(value),
            "PresharedKey" => out["pre-shared-key"] = json!(value),
            "Jc" | "Jmin" | "Jmax" | "S1" | "S2" | "S3" | "S4" => {
                awg[key.to_lowercase()] = json!(awg_number(&key, &value)?)
            }
            "H1" | "H2" | "H3" | "H4" | "I1" | "I2" | "I3" | "I4" | "I5" => {
                awg[key.to_lowercase()] = json!(value)
            }
            _ => return Err(UNSUPPORTED),
        }
    }
    if awg != json!({}) {
        if let (Some(min), Some(max)) = (awg["jmin"].as_u64(), awg["jmax"].as_u64())
            && min > max
        {
            return Err(UNSUPPORTED);
        }
        out["amnezia-wg-option"] = awg;
    }
    Ok((out, servers))
}

#[cfg(feature = "mihomo-openvpn")]
fn open_proxy(lane: &mut InputLane) -> Result<Value, &'static str> {
    let p = crate::openvpn::parse(&lane.source).map_err(|_| UNSUPPORTED)?;
    if !p.static_dns.is_empty() {
        lane.dns = p.static_dns;
    }
    if lane.dns.is_empty() {
        return Err(
            "OpenVPN требует явного DNS в профиле (dhcp-option DNS) или настройках службы.",
        );
    }
    let remote = p.remotes.get(lane.selected).ok_or(UNSUPPORTED)?;
    if p.needs_key_password
        || p.remote_random
        || (p.needs_login && (lane.username.is_empty() || lane.password.is_empty()))
    {
        return Err(UNSUPPORTED);
    }
    lane.networks.extend(p.routes);
    let mut out = json!({"type":"openvpn","server":lane.pin.map(Ok).unwrap_or_else(||endpoint(&remote.host))?, "dev":"tun"});
    if p.needs_login {
        out["username"] = json!(lane.username);
        out["password"] = json!(lane.password);
    }
    let mut port = "1194";
    let mut protocol = remote.proto.as_deref();
    for opt in &p.options {
        match (opt[0].as_str(), &opt[1..]) {
            ("client" | "nobind" | "persist-key" | "persist-tun" | "auth-nocache", []) => {}
            ("proto", [v]) => {
                if remote.proto.is_none() {
                    protocol = Some(v)
                }
            }
            ("port" | "rport", [v]) => port = v,
            ("remote-cert-tls", [v]) if v == "server" => {}
            ("disable-dco" | "block-outside-dns" | "fast-io" | "explicit-exit-notify", []) => {}
            ("resolv-retry" | "explicit-exit-notify" | "connect-retry-max" | "topology", [_]) => {}
            ("ping" | "ping-restart" | "tun-mtu", [v]) => {
                let key = if opt[0] == "tun-mtu" {
                    "mtu"
                } else {
                    opt[0].as_str()
                };
                out[key] = json!(v.parse::<u16>().map_err(|_| UNSUPPORTED)?);
            }
            ("keepalive", [a, b]) => {
                out["ping"] = json!(a.parse::<u16>().map_err(|_| UNSUPPORTED)?);
                out["ping-restart"] = json!(b.parse::<u16>().map_err(|_| UNSUPPORTED)?);
            }
            ("comp-lzo", [v]) if v == "no" => out["comp-lzo"] = json!(v),
            ("cipher" | "data-ciphers-fallback" | "auth" | "key-direction", [v]) => {
                out[&opt[0]] = json!(v)
            }
            ("data-ciphers", [v]) => out["data-ciphers"] = json!(v.split(':').collect::<Vec<_>>()),
            _ => return Err(UNSUPPORTED),
        }
    }
    out["port"] = json!(
        remote
            .port
            .as_deref()
            .unwrap_or(port)
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or(UNSUPPORTED)?
    );
    out["proto"] = json!(match protocol.unwrap_or("udp") {
        "udp" | "udp4" => "udp",
        "tcp" | "tcp-client" | "tcp4-client" => "tcp",
        _ => return Err(UNSUPPORTED),
    });
    for b in p.blocks {
        if !matches!(
            b.tag.as_str(),
            "ca" | "cert" | "key" | "tls-crypt" | "tls-crypt-v2" | "tls-auth"
        ) || !out[&b.tag].is_null()
        {
            return Err(UNSUPPORTED);
        }
        out[b.tag] = json!(b.lines.join("\n") + "\n");
    }
    if !out["ca"].is_string()
        || out["cert"].is_string() != out["key"].is_string()
        || (!out["cert"].is_string() && !p.needs_login)
    {
        return Err(UNSUPPORTED);
    }
    Ok(out)
}

fn pinned_link(source: &str, pin: Option<Ipv4Addr>) -> Result<Value, &'static str> {
    let p = if source.trim_start().starts_with('{') {
        let mut list = xray::servers(source).map_err(|_| UNSUPPORTED)?;
        if list.servers.len() != 1 || !list.skipped.is_empty() {
            return Err(UNSUPPORTED);
        }
        list.servers.remove(0)
    } else {
        xray::link(source).map_err(|_| UNSUPPORTED)?
    };
    let items: Vec<Value> = serde_json::from_str(&p.outbounds).map_err(|_| UNSUPPORTED)?;
    let [item] = items.as_slice() else {
        return Err(UNSUPPORTED);
    };
    let settings = &item["settings"];
    let stream = &item["streamSettings"];
    if stream["network"] != "raw" || stream["security"] != "tls" {
        return Err(UNSUPPORTED);
    }
    let tls = &stream["tlsSettings"];
    let mut out = json!({"type":p.protocol,"server":pin.map(Ok).unwrap_or_else(||endpoint(&p.host))?,"port":p.port});
    for (field, v) in tls.as_object().ok_or(UNSUPPORTED)? {
        match field.as_str() {
            "serverName" => {
                out[if p.protocol == "trojan" {
                    "sni"
                } else {
                    "servername"
                }] = v.clone()
            }
            "fingerprint" => out["client-fingerprint"] = v.clone(),
            "alpn" => out["alpn"] = v.clone(),
            _ => return Err(UNSUPPORTED),
        }
    }
    if pin.is_some() && p.host.parse::<Ipv4Addr>().is_err() && tls["serverName"].is_null() {
        out[if p.protocol == "trojan" {
            "sni"
        } else {
            "servername"
        }] = json!(p.host);
    }
    match p.protocol.as_str() {
        "vless" if settings["encryption"] == "none" => {
            out["uuid"] = settings["id"].clone();
            out["tls"] = json!(true);
            if !settings["flow"].is_null() {
                out["flow"] = settings["flow"].clone();
            }
        }
        "trojan" => out["password"] = settings["password"].clone(),
        _ => return Err(UNSUPPORTED),
    }
    Ok(out)
}

fn candidate(
    directions: Vec<Direction>,
    physical: &str,
    dns_port: u16,
    generation: u8,
    block: u8,
    live_routes: bool,
    idle: bool,
) -> Result<(Value, Vec<Option<String>>), String> {
    if physical.trim().is_empty() || dns_port == 0 {
        return Err(UNSUPPORTED.into());
    }
    if generation >= 8 || block >= 8 {
        return Err("Нет свободного диапазона FakeIP.".into());
    }
    // Mihomo masks the supplied address. Use the largest aligned subnet
    // starting at the first unused /21, within the original /18.
    let prefix = 21 - block.trailing_zeros().min(3);
    let third = (generation % 4) * 64 + block * 8;
    let pool = format!("198.{}.{third}.1/{prefix}", 19 - generation / 4);
    let mut lanes = vec![];
    let mut proxies = vec![];
    let mut native: Vec<(Value, String)> = vec![];
    let mut resolvers = vec![];
    let mut first_vpn = None;
    for (rank, d) in directions.into_iter().enumerate() {
        // Preserve the rank of an unavailable VPN. Removing its rules would
        // silently hand protected names and subnets to the next direction.
        if matches!(d.exit, Exit::Blocked) {
            resolvers.push(vec!["rcode://refused".to_owned()]);
            lanes.push(Lane {
                domains: d.domains,
                networks: d.networks,
                interface: None,
                direct: false,
                dns: false,
                ipv6: false,
            });
            continue;
        }
        if d.dns.is_empty() || !d.dns.iter().all(valid) {
            return Err(DNS.into());
        }
        let mut name = format!("lane-{rank}");
        let direct = matches!(d.exit, Exit::Direct);
        if !direct {
            first_vpn.get_or_insert(rank);
        }
        let mut proxy = match d.exit {
            Exit::Blocked => unreachable!(),
            Exit::Direct => json!({"type":"direct"}),
            Exit::Prepared(value) => value,
        };
        // A shared VPN must only perform one handshake. In particular two
        // WireGuard clients using the same peer keys would displace one another.
        if let Some((_, previous)) = native.iter().find(|(other, _)| other == &proxy) {
            name.clone_from(previous);
        } else {
            if !direct {
                native.push((proxy.clone(), name.clone()));
            }
            proxy["name"] = json!(name);
            if proxy["interface-name"].is_null() {
                proxy["interface-name"] = json!(physical);
            }
            proxy["udp"] = json!(true);
            proxies.push(proxy);
        }
        resolvers.push(
            d.dns
                .iter()
                .map(|ip| format!("udp://{ip}:53#{name}"))
                .collect::<Vec<_>>(),
        );
        lanes.push(Lane {
            domains: d.domains,
            networks: d.networks,
            interface: Some(name),
            direct,
            dns: true,
            ipv6: false,
        });
    }
    let plan = compile(lanes)?;
    let mut policy = json!({});
    let mut rules = vec![
        "DST-PORT,53,REJECT".to_owned(),
        "IP-CIDR,198.18.0.0/15,REJECT,no-resolve".into(),
    ];
    for (rank, (lane, ns)) in plan.iter().zip(&resolvers).enumerate() {
        let target = lane.exit4.as_deref().unwrap_or("REJECT");
        if lane.exit4 != lane.resolver || !lane.networks6.is_empty() {
            return Err(UNSUPPORTED.into());
        }
        let mut add = |selector: String| {
            rules.push(format!("{selector},{target}"));
            if target != "REJECT" {
                rules.push(format!("{selector},REJECT"));
            }
        };
        if live_routes && rank == 0 {
            // Do not suppress lower-priority suffixes. They become active when
            // the next PUSH removes a covering domain from this provider.
            policy["rule-set:work-domains"] = json!(ns);
            add("RULE-SET,work-domains".into());
            add("RULE-SET,work-routes".into());
            continue;
        }
        for domain in &lane.domains {
            // The DNS trie chooses the longest suffix. Discard rules shadowed
            // by an earlier parent, so DNS and first-match routing agree.
            let mut suffix = domain.as_str();
            loop {
                if !policy[format!("+.{suffix}")].is_null() {
                    break;
                }
                if let Some((_, parent)) = suffix.split_once('.') {
                    suffix = parent;
                } else {
                    policy[format!("+.{domain}")] = json!(ns);
                    add(format!("DOMAIN-SUFFIX,{domain}"));
                    break;
                }
            }
        }
        for net in &lane.networks4 {
            add(format!("IP-CIDR,{net}"))
        }
    }
    let fallback = plan.last().ok_or(DNS)?.exit4.as_ref();
    if let Some(target) = fallback {
        rules.push(format!("MATCH,{target}"));
    }
    rules.push("MATCH,REJECT".into());
    let ns = resolvers.last().ok_or(DNS)?;
    // Mihomo requires an IP bootstrap resolver even when normal queries
    // receive a local refusal. Use a configured VPN, never the physical DNS.
    let bootstrap = if fallback.is_some() {
        ns.clone()
    } else if let Some(first) = first_vpn {
        resolvers[first].clone()
    } else if idle {
        // No VPN and no proxy hostname to resolve. A syntactically valid
        // bootstrap IP is still mandatory. Never use a physical resolver.
        vec!["udp://127.0.0.1:9#REJECT".to_owned()]
    } else {
        return Err(DNS.into());
    };
    let exits = plan.iter().map(|lane| lane.exit4.clone()).collect();
    Ok((
        json!({
            "mode":"rule","ipv6":false,"log-level":"silent","allow-lan":false,
            "geo-auto-update":false,"external-controller":"","find-process-mode":"off",
            "profile":{"store-selected":false,"store-fake-ip":false},
            "dns":{"enable":true,"ipv6":false,"listen":format!("127.0.0.1:{dns_port}"),
                "enhanced-mode":"fake-ip","fake-ip-range":pool,"fake-ip-ttl":1,
                "use-hosts":false,"use-system-hosts":false,"fake-ip-filter":[],
                "default-nameserver":bootstrap,"nameserver":ns,"nameserver-policy":policy,
                "respect-rules":false,"fallback":[]},
            "tun":{"enable":true,"stack":"gvisor","auto-route":true,"auto-detect-interface":false,
                "dns-mode":"disabled","dns-hijack":[],"route-address":["0.0.0.0/2","64.0.0.0/2","128.0.0.0/2","192.0.0.0/2"]},
            "proxies":proxies,"rules":rules
        }),
        exits,
    ))
}

// A packet contains only its destination IP. Checking for a conflict after
// Lookup is too late: the reverse mapping has already changed. Allow the
// engine to allocate a client name only at a slot of its own fixed role.
// The caller serializes the whole sequence on the private DNS listener.
#[derive(serde::Deserialize)]
pub(crate) struct Cycle {
    capacity: i32,
    next: i32,
    wrapped: bool,
    role: String,
    answer: Option<i32>,
}

pub(crate) fn cycle(step: Cycle) -> Result<Value, String> {
    let Cycle {
        capacity,
        mut next,
        mut wrapped,
        role,
        answer,
    } = step;
    let role = match role.as_str() {
        "work" => 0,
        "personal" => 1,
        "direct" => 2,
        _ => return Err(DNS.into()),
    };
    if !(3..=131067).contains(&capacity) || !(-1..capacity).contains(&next) {
        return Err(DNS.into());
    }
    let marker = next < 0 || next % 3 != role;
    if let Some(slot) = answer {
        if !(0..capacity).contains(&slot) {
            return Err(DNS.into());
        }
        if marker {
            // A fresh random name always advances the stock allocator.
            if next >= 0 && slot != next {
                return Err(DNS.into());
            }
            wrapped |= next < 0 || slot + 1 == capacity;
            next = (slot + 1) % capacity;
        } else {
            if slot % 3 != role || (!wrapped && slot > next) {
                return Err(DNS.into());
            }
            if slot == next {
                // After a wrap, a cache hit on the oldest entry looks like
                // an allocation. Re-synchronize with a rejected marker.
                next = if wrapped { -1 } else { (next + 1) % capacity };
                wrapped |= next == 0;
            }
        }
    }
    Ok(json!({"next": next, "wrapped": wrapped, "marker": next < 0 || next % 3 != role}))
}

#[test]
fn cyclic_slots_never_cross_roles_even_on_a_cache_hit_at_wrap() {
    for capacity in [11, 2043, 131067] {
        let run = |next, wrapped, role: &str, answer| {
            cycle(Cycle {
                capacity,
                next,
                wrapped,
                role: role.to_owned(),
                answer,
            })
        };
        let mut next = capacity - 2;
        let mut wrapped = false;
        let mut actual = next;
        for role in ["direct", "work", "personal", "personal", "direct", "work"]
            .into_iter()
            .cycle()
            .take(100)
        {
            let expected = match role {
                "work" => 0,
                "personal" => 1,
                _ => 2,
            };
            for count in 0..=5 {
                let marker = run(next, wrapped, role, None).unwrap()["marker"] == true;
                let slot = actual;
                if !marker {
                    assert_eq!(slot % 3, expected);
                    assert!(
                        run(next, wrapped, role, Some((slot + 1) % capacity)).is_err()
                            || (slot + 1) % capacity % 3 == expected
                    );
                }
                // Cache hit on the next entry: the real cursor does not move.
                if marker || !wrapped || role != "personal" {
                    actual = (actual + 1) % capacity;
                }
                let s = run(next, wrapped, role, Some(slot)).unwrap();
                next = s["next"].as_i64().unwrap() as i32;
                wrapped = s["wrapped"].as_bool().unwrap();
                if !marker {
                    break;
                }
                assert!(count < 5);
            }
        }
        assert!(run(1, true, "work", Some(2)).is_err());
        assert!(run(0, true, "unknown", None).is_err());
        assert!(run(0, true, "work", Some(capacity)).is_err());
    }
}

// No YAML from a subscription or the UI can cross this boundary.
#[derive(serde::Deserialize)]
pub(crate) struct Request {
    physical: String,
    device: String,
    port: u16,
    generation: u8,
    #[serde(default)]
    block: u8,
    #[serde(default)]
    stable_pool: bool,
    #[serde(default)]
    legacy_order: bool,
    #[serde(default)]
    independent: bool,
    #[serde(default)]
    live_routes: bool,
    #[serde(default)]
    idle: bool,
    probe: String,
    lanes: Vec<InputLane>,
}

#[derive(serde::Deserialize)]
struct InputLane {
    domains: Vec<String>,
    networks: Vec<String>,
    dns: Vec<Ipv4Addr>,
    kind: String,
    #[serde(default)]
    source: String,
    #[cfg(feature = "mihomo-openvpn")]
    #[serde(default)]
    selected: usize,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    pin: Option<Ipv4Addr>,
    #[serde(default)]
    adapter: String,
}

pub(crate) fn render(request: Request) -> Result<Value, String> {
    let Request {
        physical,
        device,
        port,
        generation,
        block,
        stable_pool,
        legacy_order,
        independent,
        live_routes,
        idle,
        probe,
        lanes,
    } = request;
    if device.is_empty()
        || device == physical
        || !device
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !probe.ends_with(".commutator.test")
        || crate::rules::normalize_domain(&probe).as_deref() != Some(&probe)
        || lanes.is_empty()
        || lanes.len() > 130
    {
        return Err(UNSUPPORTED.into());
    }
    // A LAN-only dialer needs the physical interface but must never grant the
    // engine unrestricted Internet access on it.
    if live_routes && (!independent || lanes.len() < 2 || lanes[0].kind != "openvpn_adapter") {
        return Err(UNSUPPORTED.into());
    }
    if idle
        && (!independent
            || !lanes.iter().any(|lane| lane.kind == "blocked")
            || lanes
                .iter()
                .any(|lane| !matches!(lane.kind.as_str(), "blocked" | "direct" | "local")))
    {
        return Err(UNSUPPORTED.into());
    }
    let direct = lanes.iter().any(|lane| lane.kind == "direct");
    let mut local = false;
    if lanes
        .last()
        .is_some_and(|lane| lane.kind == "local" || (lane.kind == "blocked" && !independent))
    {
        return Err(UNSUPPORTED.into());
    }
    let mut directions = Vec::new();
    let mut profiles = HashMap::new();
    for mut lane in lanes {
        if lane.pin.as_ref().is_some_and(|ip| !valid_endpoint(ip)) {
            return Err(UNSUPPORTED.into());
        }
        let exit = match lane.kind.as_str() {
            "openvpn_adapter" => {
                let name = &lane.adapter;
                let suffix = name
                    .strip_prefix("utun")
                    .or_else(|| name.strip_prefix("Commutator TAP "));
                let numbered = suffix.is_some_and(|s| {
                    !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit())
                });
                if name == &physical
                    || name == &device
                    || !(name == "Commutator TAP" || numbered)
                    || lane.pin.is_some()
                    || !lane.source.is_empty()
                    || !lane.username.is_empty()
                    || !lane.password.is_empty()
                    || lane.dns.is_empty()
                {
                    return Err(UNSUPPORTED.into());
                }
                // A direct dialer bound to a verified VPN is not a physical exit.
                Exit::Prepared(json!({"type":"direct", "interface-name":name}))
            }
            "blocked" if lane.pin.is_none() && lane.dns.is_empty() => Exit::Blocked,
            "local"
                if lane.pin.is_none()
                    && lane.networks.is_empty()
                    && !lane.domains.is_empty()
                    && lane
                        .domains
                        .iter()
                        .all(|d| super::LOCAL_DOMAINS.contains(&d.as_str())) =>
            {
                // Keep local names ahead of the catch-all even when the
                // physical adapter has no DNS. No LAN permit in this case.
                if lane.dns.is_empty() {
                    Exit::Blocked
                } else {
                    local = true;
                    Exit::Direct
                }
            }
            "direct" if lane.pin.is_none() => Exit::Direct,
            "wireguard" | "xray" => {
                // Share the parsed exit only within this plan. Each lane still
                // checks its own resolver against the profile's required DNS.
                let (proxy, servers) = profiles
                    .entry((lane.kind, lane.source, lane.pin))
                    .or_insert_with_key(|(kind, source, pin)| {
                        if kind == "wireguard" {
                            wg(source, *pin)
                        } else {
                            pinned_link(source, *pin).map(|proxy| (proxy, Vec::new()))
                        }
                    })
                    .clone()?;
                if lane.dns.is_empty() {
                    lane.dns = servers;
                } else if !servers.is_empty() && servers != lane.dns {
                    return Err(DNS.into());
                }
                Exit::Prepared(proxy)
            }
            #[cfg(feature = "mihomo-openvpn")]
            "openvpn" => Exit::Prepared(open_proxy(&mut lane)?),
            _ => return Err(UNSUPPORTED.into()),
        };
        directions.push(Direction {
            domains: lane.domains,
            networks: lane.networks,
            dns: lane.dns,
            exit,
        });
    }
    let resolvers: Vec<_> = directions.iter().map(|d| d.dns.clone()).collect();
    let (mut config, exits) = candidate(
        directions,
        &physical,
        port,
        generation,
        block,
        live_routes,
        idle,
    )?;
    if live_routes {
        config["rule-providers"] = json!({
            "work-routes":{"type":"file", "behavior":"ipcidr", "format":"text", "path":"./work-routes.txt"},
            "work-domains":{"type":"file", "behavior":"domain", "format":"text", "path":"./work-domains.txt"}
        });
    }
    config["tun"]["device"] = json!(device);
    config["tun"]["mtu"] = json!(1500);
    config["tun"]["strict-route"] = json!(false);
    config["dns"]["fake-ip-disable-mapping"] = json!(true);
    config["hosts"] = json!({(probe.clone()):"192.0.2.17"});
    config["dns"]["use-hosts"] = json!(true);
    config["dns"]["fake-ip-filter"] = json!([probe]);
    let mut servers = Vec::new();
    let mut checks = Vec::new();
    for proxy in config["proxies"].as_array().ok_or(UNSUPPORTED)? {
        if proxy["type"] == "direct" {
            if proxy["interface-name"] == physical {
                continue;
            }
        } else {
            let server = proxy["server"].as_str().ok_or(UNSUPPORTED)?;
            servers.push(endpoint(server)?);
        }
        checks.push(proxy["name"].as_str().ok_or(UNSUPPORTED)?.to_owned());
    }
    if independent {
        // The controller can select only this VPN or REJECT. Keep the original
        // rule order (including PUSH and MATCH), even while a lane is closed.
        let groups: Vec<_> = checks
            .iter()
            .map(|name| json!({"name":format!("guard-{name}"),"type":"select","proxies":["REJECT",name]}))
            .collect();
        config["proxy-groups"] = json!(groups);
        for rule in config["rules"].as_array_mut().ok_or(UNSUPPORTED)? {
            let (selector, target) = rule
                .as_str()
                .and_then(|s| s.rsplit_once(','))
                .ok_or(UNSUPPORTED)?;
            if checks.iter().any(|name| name == target) {
                *rule = json!(format!("{selector},guard-{target}"));
            }
        }
        // Client lookups also follow the selector. The private TXT probes
        // below must reach the bound VPN while its gate is still closed.
        let guard_dns = |list: &mut Value| -> Result<(), &'static str> {
            for server in list.as_array_mut().ok_or(UNSUPPORTED)? {
                if let Some((addr, name)) = server.as_str().and_then(|s| s.rsplit_once('#'))
                    && checks.iter().any(|lane| lane == name)
                {
                    *server = json!(format!("{addr}#guard-{name}"));
                }
            }
            Ok(())
        };
        for key in ["nameserver", "default-nameserver"] {
            guard_dns(&mut config["dns"][key])?;
        }
        for servers in config["dns"]["nameserver-policy"]
            .as_object_mut()
            .ok_or(UNSUPPORTED)?
            .values_mut()
        {
            guard_dns(servers)?;
        }
    }
    let mut probes = json!({});
    for (i, ns) in resolvers.iter().enumerate() {
        let name = format!("lane-{i}");
        if checks.contains(&name) {
            probes[format!("+.{name}.{probe}")] = json!(
                ns.iter()
                    .map(|ip| format!("udp://{ip}:53#{name}"))
                    .collect::<Vec<_>>()
            );
        }
    }
    if stable_pool {
        if !independent {
            return Err(UNSUPPORTED.into());
        }
        // Keep the legacy order for the remainder of a boot that used the
        // old allocator. A clean boot uses the entire /15. Keep this base
        // across restarts so each slot retains its role even without cache.db.
        if !legacy_order {
            let start = generation * 8 + block;
            let prefix = 21 - start.trailing_zeros().min(6);
            let second = 18 + start / 32;
            let third = start % 32 * 8;
            config["dns"]["fake-ip-range"] = json!(format!("198.{second}.{third}.1/{prefix}"));
        }
        // The resolver advances past other roles with unique local names.
        // A stale connection to a skipped slot must stop BEFORE any rule
        // that could resolve the name or select a physical/VPN exit.
        config["rules"]
            .as_array_mut()
            .ok_or(DNS)?
            .insert(0, json!("DOMAIN-SUFFIX,slot.commutator.test,REJECT"));
        config["dns"]["nameserver-policy"]["+.slot.commutator.test"] = json!(["rcode://refused"]);
        config["profile"]["store-fake-ip"] = json!(true);
    }
    let pool = config["dns"]["fake-ip-range"].clone();
    let rendered = if live_routes {
        // Mihomo evaluates a rule-set between consecutive groups of suffixes.
        // Serializing through Value here would sort "+" before "rule-set:".
        #[derive(serde::Serialize)]
        struct OrderedPolicy {
            #[serde(flatten)]
            probes: Value,
            #[serde(rename = "rule-set:work-domains")]
            work: Value,
            #[serde(flatten)]
            remaining: Value,
        }
        #[derive(serde::Serialize)]
        struct DnsConfig {
            #[serde(rename = "nameserver-policy")]
            policy: OrderedPolicy,
            #[serde(flatten)]
            rest: Value,
        }
        #[derive(serde::Serialize)]
        struct Config {
            dns: DnsConfig,
            #[serde(flatten)]
            rest: Value,
        }
        let mut dns = config
            .as_object_mut()
            .ok_or(DNS)?
            .remove("dns")
            .ok_or(DNS)?;
        let mut remaining = dns
            .as_object_mut()
            .ok_or(DNS)?
            .remove("nameserver-policy")
            .ok_or(DNS)?;
        let work = remaining
            .as_object_mut()
            .ok_or(DNS)?
            .remove("rule-set:work-domains")
            .ok_or(DNS)?;
        let policy = OrderedPolicy {
            probes,
            work,
            remaining,
        };
        serde_json::to_string(&Config {
            dns: DnsConfig { policy, rest: dns },
            rest: config,
        })
        .map_err(|_| DNS)?
    } else {
        for (key, value) in probes.as_object().ok_or(DNS)? {
            config["dns"]["nameserver-policy"][key] = value.clone();
        }
        config.to_string()
    };
    Ok(
        json!({"config":rendered,"servers":servers,"direct":direct,"local":local,"checks":checks,"exits":exits,"pool":pool}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lane(domains: &[&str], n: u8) -> Direction {
        Direction {
            domains: domains.iter().map(|s| s.to_string()).collect(),
            networks: vec![],
            dns: vec![Ipv4Addr::new(192, 0, 2, n)],
            exit: Exit::Direct,
        }
    }
    fn plan(lanes: Value) -> Result<Value, String> {
        render(
            serde_json::from_value(json!({"lanes":lanes,"physical":"Ethernet",
                "device":"cmip-test","generation":0,"port":53001,"probe":"probe.commutator.test"}))
            .unwrap(),
        )
    }

    #[test]
    fn local_dialer_is_not_an_internet_exit() {
        let local = json!({"kind":"local","domains":["lan","home.arpa"],"networks":[],"dns":["192.168.1.1"]});
        let vpn = json!({"kind":"openvpn_adapter","adapter":"Commutator TAP 1","domains":[],"networks":[],"dns":["10.1.0.53"]});
        let result = plan(json!([local, vpn])).unwrap();
        assert_eq!(result["direct"], false);
        assert_eq!(result["local"], true);
        assert_eq!(result["checks"], json!(["lane-1"]));
        assert!(plan(json!([vpn, local])).is_err());
        let mut internet = local.clone();
        internet["domains"] = json!(["example.org"]);
        assert!(plan(json!([internet, vpn])).is_err());
        internet["kind"] = json!("direct");
        assert_eq!(plan(json!([internet, local, vpn])).unwrap()["direct"], true);
    }

    #[test]
    fn no_physical_dns_blocks_only_builtin_names() {
        let local = json!({"kind":"local","domains":["lan","home.arpa"],"networks":[],"dns":[]});
        let vpn = json!({"kind":"xray","domains":[],"networks":[],"dns":["10.1.0.53"],
            "source":"trojan://synthetic@192.0.2.7:443?sni=front.test&type=tcp&security=tls"});
        let result = plan(json!([local, vpn])).unwrap();
        assert_eq!(result["direct"], false);
        assert_eq!(result["local"], false);
        assert_eq!(result["servers"], json!(["192.0.2.7"]));
        assert_eq!(result["checks"], json!(["lane-1"]));
        let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
        assert_eq!(config["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(
            config["dns"]["nameserver"],
            json!(["udp://10.1.0.53:53#lane-1"])
        );
        for suffix in ["lan", "home.arpa"] {
            assert_eq!(
                config["dns"]["nameserver-policy"][format!("+.{suffix}")],
                json!(["rcode://refused"])
            );
            assert!(
                config["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(format!("DOMAIN-SUFFIX,{suffix},REJECT")))
            );
        }
        let mut direct = local.clone();
        direct["kind"] = json!("direct");
        assert_eq!(plan(json!([direct, vpn])).unwrap_err(), DNS);
        assert_eq!(plan(json!([vpn, direct])).unwrap_err(), DNS);
    }

    #[test]
    fn suffix_priority_matches_route_order() {
        for (first, second, expected) in [
            ("work.test", "sub.work.test", None),
            (
                "sub.work.test",
                "work.test",
                Some("udp://192.0.2.2:53#lane-1"),
            ),
        ] {
            let (result, _) = candidate(
                vec![lane(&[first], 1), lane(&[second, first], 2), lane(&[], 3)],
                "fixture",
                53001,
                0,
                0,
                false,
                false,
            )
            .unwrap();
            let dns = &result["dns"];
            let policy = &dns["nameserver-policy"];
            assert_eq!(policy[format!("+.{first}")][0], "udp://192.0.2.1:53#lane-0");
            assert_eq!(policy[format!("+.{second}")][0].as_str(), expected);
            assert_eq!(dns["nameserver"][0], "udp://192.0.2.3:53#lane-2");
            assert_eq!(dns["fallback"], json!([]));
            let rules = result["rules"].as_array().unwrap();
            for pair in rules[2..].chunks(2) {
                assert_eq!(
                    pair[0].as_str().unwrap().rsplit_once(',').unwrap().0,
                    pair[1].as_str().unwrap().strip_suffix(",REJECT").unwrap()
                );
            }
        }
    }

    #[test]
    fn missing_dns_insecure_or_unknown_options_fail_closed() {
        for dns in [
            vec![],
            vec![Ipv4Addr::LOCALHOST],
            vec![Ipv4Addr::new(198, 18, 0, 20)],
        ] {
            let mut work = lane(&["work.test"], 1);
            work.dns = dns;
            assert!(
                candidate(
                    vec![work, lane(&[], 2)],
                    "fixture",
                    53001,
                    0,
                    0,
                    false,
                    false
                )
                .is_err()
            );
        }
        let unsupported = "trojan://synthetic@192.0.2.1:443?security=tls&type=ws";
        assert!(pinned_link(unsupported, None).is_err());
        assert!(endpoint("vpn.test").is_err());
    }

    const WG: &str = "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.42:51820\n";

    #[test]
    fn mihomo_awg_ranges_preserve_headers_and_use_integer_sizes() {
        let source = WG.replace(
            "[Peer]",
            "Jc = 3-5\nJmin = 25-35\nJmax = 150-180\nS1 = 150-180\nS2 = 25-35\nH1 = 150-180\nH2 = 25-35\n[Peer]",
        ) + "PersistentKeepalive = 15\nPersistentKeepalive = 25\n";
        let imported = wireguard::parse(&source).unwrap();
        assert!(
            imported
                .interface
                .iter()
                .any(|[k, v]| k == "S1" && v == "150-180")
        );
        assert!(
            !imported
                .peer
                .iter()
                .any(|[k, _]| k == "PersistentKeepalive")
        );
        let (proxy, _) = wg(&source, None).unwrap();
        assert_eq!(proxy["persistent-keepalive"], 25);
        assert_eq!(
            proxy["amnezia-wg-option"],
            json!({
                "jc":3, "jmin":25, "jmax":180, "s1":150, "s2":25, "h1":"150-180", "h2":"25-35"
            })
        );
        for bad in ["35-25", "0-", "-35", "1-2-3", "12-x", "2-4294967296"] {
            assert!(wg(&source.replace("S2 = 25-35", &format!("S2 = {bad}")), None).is_err());
        }
        assert!(wg(&source.replace("Jmin = 25-35", "Jmin = 190-200"), None).is_err());
    }

    #[test]
    fn mihomo_respects_wireguard_keepalive() {
        for source in [WG.to_owned(), WG.replace("[Peer]", "Jc = 4\n[Peer]")] {
            for (setting, expected) in [("", 0), ("off", 0), ("0", 0), ("15", 15)] {
                let mut profile = source.clone();
                if !setting.is_empty() {
                    profile.push_str(&format!("PersistentKeepalive = {setting}\n"));
                }
                let (proxy, _) = wg(&profile, None).unwrap();
                assert_eq!(proxy["persistent-keepalive"], expected, "{setting:?}");
            }
        }
    }

    #[test]
    fn shared_profiles_preserve_each_lanes_dns_and_pin() {
        let wg =
            json!({"kind":"wireguard","domains":["wg.test"],"networks":[],"dns":[],"source":WG});
        let mut other = wg.clone();
        other["dns"] = json!(["10.77.0.1"]);
        let result = plan(json!([wg, other])).unwrap();
        assert_eq!(result["checks"], json!(["lane-0"]));
        assert_eq!(result["exits"], json!(["lane-0", "lane-0"]));
        other["dns"] = json!(["10.77.0.2"]);
        assert_eq!(plan(json!([wg, other])).unwrap_err(), DNS);

        let xray = json!({"kind":"xray","domains":["work.test"],"networks":[],"dns":["10.1.0.53"],
            "source":"trojan://synthetic@vpn.test:443?sni=front.test&type=tcp&security=tls","pin":"192.0.2.7"});
        let mut other = xray.clone();
        other["dns"] = json!(["10.2.0.53"]);
        let result = plan(json!([xray, other])).unwrap();
        assert_eq!(result["checks"], json!(["lane-0"]));
        let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
        assert_eq!(config["dns"]["nameserver"][0], "udp://10.2.0.53:53#lane-0");
        other["pin"] = json!("192.0.2.8");
        let result = plan(json!([xray, other])).unwrap();
        assert_eq!(result["servers"], json!(["192.0.2.7", "192.0.2.8"]));
        assert_eq!(result["exits"], json!(["lane-0", "lane-1"]));
    }

    #[test]
    fn mihomo_plan_validates_pinned_ipv4_servers() {
        for (address, accepted) in [
            ("10.0.0.1", true),
            ("192.0.2.1", true),
            ("198.20.0.1", true),
            ("223.255.255.254", true),
            ("0.0.0.1", false),
            ("127.0.0.2", false),
            ("169.254.1.1", false),
            ("198.18.0.0", false),
            ("198.19.255.255", false),
            ("224.0.0.1", false),
            ("240.0.0.1", false),
            ("255.255.255.255", false),
            ("::ffff:192.0.2.1", false),
            ("vpn.test", false),
        ] {
            let plan = json!({"physical":"Ethernet","device":"cmip-test","port":53001,
            "generation":0,"probe":"probe.commutator.test","lanes":[{
                "kind":"xray","domains":[],"networks":[],"dns":["10.1.0.53"],"pin":address,
                "source":"trojan://synthetic@vpn.test:443?sni=front.test&type=tcp&security=tls"
            }]});
            let result: Value =
                serde_json::from_str(&crate::call("mihomo_plan", &plan.to_string())).unwrap();
            if accepted {
                assert_eq!(result["ok"]["servers"], json!([address]));
            } else {
                assert!(result["error"].is_string(), "{address}");
            }
        }
    }

    #[cfg(feature = "mihomo-openvpn")]
    #[test]
    fn unified_profile_orders_dns_and_shares_an_egress() {
        let source = "client\ndev tun\nremote gateway.test 1194 udp\nremote-cert-tls server\nauth-user-pass\ndhcp-option DNS 10.1.0.53\nroute 10.5.0.0 255.255.0.0\n<ca>\nfixture\n</ca>\n";
        let vpn = json!({"kind":"openvpn","source":source,"username":"u","password":"p","domains":["corp.test"],"networks":[],"dns":["192.0.2.53"],"pin":"192.0.2.1"});
        let mut unsupported = vpn.clone();
        unsupported["source"] = json!(format!("{source}verify-x509-name strict name\n"));
        assert!(plan(json!([unsupported])).is_err());
        let direct =
            json!({"kind":"direct","domains":["sub.corp.test"],"networks":[],"dns":["192.0.2.53"]});
        for (physical, device) in [("Ethernet", "cmip-fixture"), ("en0", "utun80")] {
            let input = json!({"lanes":[vpn,direct,vpn],"generation":2,"physical":physical,"device":device,"probe":"abc.commutator.test","port":53});
            let plan = render(serde_json::from_value(input.clone()).unwrap()).unwrap();
            let config: Value = serde_json::from_str(plan["config"].as_str().unwrap()).unwrap();
            assert_eq!(plan["checks"], json!(["lane-0"]));
            assert_eq!(config["tun"]["device"], device);
            assert_eq!(config["proxies"][0]["interface-name"], physical);
            assert_eq!(config["proxies"][0]["username"], "u");
            assert_eq!(config["dns"]["nameserver"][0], "udp://10.1.0.53:53#lane-0");
            assert!(
                config["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("IP-CIDR,10.5.0.0/16,lane-0"))
            );
            assert!(config["dns"]["nameserver-policy"]["+.sub.corp.test"].is_null());
            let mut missing = input;
            missing["lanes"][0]["dns"] = json!([]);
            missing["lanes"][0]["source"] = json!(source.replace("dhcp-option DNS 10.1.0.53", ""));
            assert!(render(serde_json::from_value(missing).unwrap()).is_err());
        }
    }

    #[test]
    fn darwin_gates_bind_utun_and_keep_direct_ahead_of_the_fallback() {
        let request = json!({
            "device":"utun80","physical":"en0","port":53,"generation":1,
            "probe":"fixture.commutator.test","independent":true,
            "lanes":[
                {"kind":"openvpn_adapter","adapter":"utun4","domains":["corp.test"],
                 "networks":["10.77.0.0/16"],"dns":["10.77.0.1"]},
                {"kind":"direct","domains":["public.test"],"networks":[],"dns":["192.0.2.53"]},
                {"kind":"local","domains":[super::super::LOCAL_DOMAINS[0]],"networks":[],"dns":["192.0.2.53"]},
                {"kind":"wireguard","domains":[],"networks":[],"dns":[],"source":WG}
            ]
        });
        let result = render(serde_json::from_value(request).unwrap()).unwrap();
        let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
        assert_eq!(
            result["exits"],
            json!(["lane-0", "lane-1", "lane-2", "lane-3"])
        );
        assert_eq!(result["checks"], json!(["lane-0", "lane-3"]));
        assert_eq!(config["proxies"][0]["interface-name"], "utun4");
        assert_eq!(config["tun"]["device"], "utun80");
        assert_eq!(config["dns"]["listen"], "127.0.0.1:53");
        assert_eq!(
            config["dns"]["nameserver-policy"]["+.corp.test"],
            json!(["udp://10.77.0.1:53#guard-lane-0"])
        );
        let rules = config["rules"].as_array().unwrap();
        assert!(rules.contains(&json!("DOMAIN-SUFFIX,public.test,lane-1")));
        assert!(rules.contains(&json!("MATCH,guard-lane-3")));
    }

    #[test]
    fn darwin_idle_requires_explicit_denial_and_preserves_the_direct_list() {
        for direct in [true, false] {
            let mut lanes = vec![json!({"kind":"blocked","domains":["corp.test"],
                "networks":["10.1.0.0/16"],"dns":[]})];
            if direct {
                lanes.push(json!({"kind":"direct","domains":["public.test"],
                    "networks":[],"dns":["192.0.2.53"]}));
            }
            lanes
                .push(json!({"kind":"local","domains":["lan"],"networks":[],"dns":["192.0.2.53"]}));
            lanes.push(json!({"kind":"blocked","domains":[],"networks":[],"dns":[]}));
            let mut request = json!({"lanes":lanes,"generation":1,"physical":"en0","device":"utun80",
                "probe":"fixture.commutator.test","port":53,"independent":true,"idle":true});
            let result = render(serde_json::from_value(request.clone()).unwrap()).unwrap();
            assert_eq!(result["checks"], json!([]));
            assert_eq!(result["direct"], direct);
            let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
            let rules = config["rules"].as_array().unwrap();
            assert!(rules.contains(&json!("DOMAIN-SUFFIX,corp.test,REJECT")));
            assert_eq!(
                rules.contains(&json!("DOMAIN-SUFFIX,public.test,lane-1")),
                direct
            );
            assert_eq!(rules.last(), Some(&json!("MATCH,REJECT")));
            assert_eq!(config["dns"]["nameserver"], json!(["rcode://refused"]));
            assert_eq!(
                config["dns"]["default-nameserver"],
                json!(["udp://127.0.0.1:9#REJECT"])
            );
            request["idle"] = json!(false);
            assert!(render(serde_json::from_value(request).unwrap()).is_err());
        }
    }

    #[test]
    fn disabled_personal_rejects_unmatched_traffic_and_dns() {
        let input = json!({"lanes":[
            {"kind":"openvpn_adapter","adapter":"Commutator TAP","domains":["corp.test"],
             "networks":[],"dns":["10.1.0.53"]},
            {"kind":"direct","domains":["public.test"],"networks":[],"dns":["192.0.2.53"]},
            {"kind":"blocked","domains":[],"networks":[],"dns":[]}],
            "generation":0,"physical":"Ethernet","device":"cmip-test",
            "probe":"probe.commutator.test","port":53001,"independent":true,"live_routes":true});
        let result = render(serde_json::from_value(input).unwrap()).unwrap();
        let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
        assert_eq!(result["checks"], json!(["lane-0"]));
        let rules = config["rules"].as_array().unwrap();
        assert!(rules.contains(&json!("RULE-SET,work-domains,guard-lane-0")));
        assert!(rules.contains(&json!("DOMAIN-SUFFIX,public.test,lane-1")));
        assert_eq!(rules.last(), Some(&json!("MATCH,REJECT")));
        assert!(!rules.contains(&json!("MATCH,lane-1")));
        assert_eq!(config["dns"]["nameserver"], json!(["rcode://refused"]));
        assert_eq!(
            config["dns"]["default-nameserver"],
            json!(["udp://10.1.0.53:53#guard-lane-0"])
        );
    }

    #[test]
    fn work_provider_retains_priority_and_reject_even_when_empty() {
        for networks in [json!([]), json!(["10.1.0.0/16"])] {
            let input = json!({"lanes":[
                {"kind":"openvpn_adapter","adapter":"Commutator TAP","domains":["corp.test"],
                 "networks":networks,"dns":["10.1.0.53"]},
                {"kind":"direct","domains":["sub.corp.test"],"networks":["10.0.0.0/8"],"dns":["192.0.2.53"]},
                {"kind":"wireguard","domains":[],"networks":[],"dns":[],"source":WG}],
                "generation":0,"physical":"Ethernet","device":"cmip-test",
                "probe":"probe.commutator.test","port":53001,"independent":true,"live_routes":true});
            let plan = render(serde_json::from_value(input).unwrap()).unwrap();
            let config: Value = serde_json::from_str(plan["config"].as_str().unwrap()).unwrap();
            assert_eq!(
                config["rule-providers"]["work-routes"]["path"],
                "./work-routes.txt"
            );
            let raw = plan["config"].as_str().unwrap();
            let start = raw.find("nameserver-policy").unwrap();
            let dns_text = &raw[start..];
            let work = dns_text.find("rule-set:work-domains").unwrap();
            assert!(dns_text.find("+.lane-0.probe.commutator.test").unwrap() < work);
            assert!(work < dns_text.find("+.sub.corp.test").unwrap());
            let policy = &config["dns"]["nameserver-policy"];
            assert_eq!(
                policy["rule-set:work-domains"],
                json!(["udp://10.1.0.53:53#guard-lane-0"])
            );
            assert!(policy["+.corp.test"].is_null());
            assert_eq!(config["rules"][2], "RULE-SET,work-domains,guard-lane-0");
            assert_eq!(config["rules"][3], "RULE-SET,work-domains,REJECT");
            assert_eq!(config["rules"][4], "RULE-SET,work-routes,guard-lane-0");
            assert_eq!(config["rules"][5], "RULE-SET,work-routes,REJECT");
            assert_eq!(config["rules"][6], "DOMAIN-SUFFIX,sub.corp.test,lane-1");
            assert_eq!(config["rules"][8], "IP-CIDR,10.0.0.0/8,lane-1");
        }
    }

    #[test]
    fn independent_vpn_gates_keep_their_rank_and_private_probe() {
        let work = json!({"kind":"openvpn_adapter","adapter":"Commutator TAP","domains":["corp.test"],
            "networks":["10.20.0.0/16"],"dns":["10.20.0.53"]});
        let direct =
            json!({"kind":"direct","domains":["public.test"],"networks":[],"dns":["192.0.2.53"]});
        let wg = json!({"kind":"wireguard","domains":[],"networks":[],"dns":[],"source":WG});
        let input = json!({"lanes":[work,direct,wg],"generation":0,"physical":"Ethernet","device":"cmip-test",
            "probe":"probe.commutator.test","port":53001,"independent":true});
        let result = render(serde_json::from_value(input).unwrap()).unwrap();
        let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
        assert_eq!(
            config["proxy-groups"],
            json!([
                {"type":"select","name":"guard-lane-0","proxies":["REJECT","lane-0"]},
                {"type":"select","name":"guard-lane-2","proxies":["REJECT","lane-2"]}
            ])
        );
        let rules = config["rules"].as_array().unwrap();
        for rule in [
            "DOMAIN-SUFFIX,corp.test,guard-lane-0",
            "IP-CIDR,10.20.0.0/16,guard-lane-0",
            "DOMAIN-SUFFIX,public.test,lane-1",
            "MATCH,guard-lane-2",
        ] {
            assert!(rules.contains(&json!(rule)));
        }
        let policy = &config["dns"]["nameserver-policy"];
        assert_eq!(
            policy["+.corp.test"],
            json!(["udp://10.20.0.53:53#guard-lane-0"])
        );
        assert_eq!(
            policy["+.lane-0.probe.commutator.test"],
            json!(["udp://10.20.0.53:53#lane-0"])
        );
        assert_eq!(
            policy["+.public.test"],
            json!(["udp://192.0.2.53:53#lane-1"])
        );
        assert!(
            config["dns"]["nameserver"][0]
                .as_str()
                .unwrap()
                .ends_with("#guard-lane-2")
        );
    }

    #[test]
    fn openvpn_push_uses_only_the_bound_interface() {
        for adapter in ["Commutator TAP", "Commutator TAP 2", "utun7"] {
            let vpn = json!({"kind":"openvpn_adapter","adapter":adapter,"domains":["corp.test"],
                "networks":["10.20.0.0/16"],"dns":["10.20.0.53"]});
            let input = json!({"lanes":[vpn,vpn],"generation":0,"physical":"en0","device":"utun80",
                "probe":"probe.commutator.test","port":53001});
            let result = render(serde_json::from_value(input.clone()).unwrap()).unwrap();
            let config: Value = serde_json::from_str(result["config"].as_str().unwrap()).unwrap();
            assert_eq!(result["direct"], false);
            assert_eq!(result["servers"], json!([]));
            assert_eq!(result["checks"], json!(["lane-0"]));
            assert_eq!(config["proxies"][0]["interface-name"], adapter);
            assert_eq!(
                config["dns"]["nameserver-policy"]["+.corp.test"],
                json!(["udp://10.20.0.53:53#lane-0"])
            );
            assert!(
                config["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("IP-CIDR,10.20.0.0/16,lane-0"))
            );
            for (field, bad) in [
                ("adapter", json!("en0")),
                ("adapter", json!("utun80")),
                ("dns", json!([])),
                ("source", json!("not allowed")),
            ] {
                let mut wrong = input.clone();
                wrong["lanes"][0][field] = bad;
                assert!(render(serde_json::from_value(wrong).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn guard_keeps_priority_for_dns_tcp_and_unsupported_udp() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/mihomo_guard.json")).unwrap();
        for case in cases["plans"].as_array().unwrap() {
            let mut lanes = Vec::new();
            for name in case["order"].as_array().unwrap() {
                let mut lane = match name.as_str().unwrap() {
                    "work" if case["workDns"] == false => json!({"kind":"blocked","dns":[]}),
                    "work" => {
                        json!({"kind":"openvpn_adapter","adapter":"Commutator TAP","dns":["10.1.0.53"]})
                    }
                    "direct" => json!({"kind":"direct","dns":["192.0.2.53"]}),
                    "other" => {
                        json!({"kind":"openvpn_adapter","adapter":"Commutator TAP 2","dns":["10.2.0.53"]})
                    }
                    _ => panic!("unknown direction"),
                };
                lane["domains"] = json!(["shared.test"]);
                lane["networks"] = json!(["10.44.0.0/16"]);
                lanes.push(lane);
            }
            let input = json!({"physical":"Ethernet","device":"cmip-test","port":53001,
                "generation":0,"probe":"probe.commutator.test","lanes":lanes});
            let plan = render(serde_json::from_value(input).unwrap());
            let Some(target) = case["target"].as_str() else {
                assert!(plan.is_err(), "{case}");
                continue;
            };
            let plan = plan.unwrap();
            let config: Value = serde_json::from_str(plan["config"].as_str().unwrap()).unwrap();
            let resolver = match (target, case["order"][0].as_str()) {
                ("REJECT", _) => "rcode://refused",
                (_, Some("direct")) => "udp://192.0.2.53:53#lane-0",
                _ => "udp://10.1.0.53:53#lane-0",
            };
            assert_eq!(
                config["dns"]["nameserver-policy"]["+.shared.test"],
                json!([resolver])
            );
            let rules = config["rules"].as_array().unwrap();
            for selector in ["DOMAIN-SUFFIX,shared.test", "IP-CIDR,10.44.0.0/16", "MATCH"] {
                let first = rules
                    .iter()
                    .position(|rule| rule.as_str().unwrap().starts_with(&format!("{selector},")))
                    .unwrap();
                let exit = if selector == "MATCH" {
                    "lane-2"
                } else {
                    target
                };
                assert_eq!(rules[first], format!("{selector},{exit}"), "{case}");
                // If Mihomo skips the exit for UDP, the same selector must reject it.
                if exit != "REJECT" {
                    assert_eq!(rules[first + 1], format!("{selector},REJECT"), "{case}");
                }
            }
        }
    }

    #[test]
    fn stable_pool_is_shared_by_darwin_and_windows() {
        for device in ["utun80", "cmip-test"] {
            let mut input = json!({"lanes":[{"domains":[],"networks":[],"dns":[],
                "kind":"wireguard","source":WG}],"device":device,"physical":"en0",
                "probe":"probe.commutator.test","port":53,"independent":true,
                "generation":0,"stable_pool":true});
            let plan = render(serde_json::from_value(input.clone()).unwrap()).unwrap();
            assert_eq!(plan["pool"], "198.18.0.1/15");
            let config: Value = serde_json::from_str(plan["config"].as_str().unwrap()).unwrap();
            assert_eq!(config["profile"]["store-fake-ip"], true);
            assert_eq!(
                config["rules"][0],
                "DOMAIN-SUFFIX,slot.commutator.test,REJECT"
            );
            assert_eq!(
                config["dns"]["nameserver-policy"]["+.slot.commutator.test"],
                json!(["rcode://refused"])
            );
            assert_eq!(
                config["rules"][2],
                "IP-CIDR,198.18.0.0/15,REJECT,no-resolve"
            );
            for start in 0u8..64 {
                input["generation"] = json!(start / 8);
                input["block"] = json!(start % 8);
                let next = render(serde_json::from_value(input.clone()).unwrap()).unwrap();
                let pool = next["pool"].as_str().unwrap();
                let (base, prefix) = pool.split_once('/').unwrap();
                let n = 1u32 << (32 - prefix.parse::<u32>().unwrap());
                let off = u32::from(base.parse::<Ipv4Addr>().unwrap())
                    - u32::from(Ipv4Addr::new(198, 18, 0, 1));
                assert_eq!(off, start as u32 * 2048);
                assert_eq!(off % n, 0);
                assert!(off + n <= 131072);
            }
            input["legacy_order"] = json!(true);
            input["generation"] = json!(7);
            assert_eq!(
                render(serde_json::from_value(input.clone()).unwrap()).unwrap()["pool"],
                "198.18.248.1/21"
            );
            input["generation"] = json!(8);
            assert!(render(serde_json::from_value(input).unwrap()).is_err());
        }
    }

    #[test]
    fn windows_can_continue_inside_the_last_legacy_pool() {
        let render_at = |block| {
            render(
                serde_json::from_value(json!({
                    "physical":"Ethernet","device":"cmip-test","port":53001,
                    "probe":"probe.commutator.test","generation":7,"block":block,
                    "lanes":[{"kind":"openvpn_adapter","adapter":"Commutator TAP 1",
                        "domains":[],"networks":[],"dns":["10.1.0.53"]}]
                }))
                .unwrap(),
            )
        };
        for (block, pool) in [
            "198.18.192.1/18",
            "198.18.200.1/21",
            "198.18.208.1/20",
            "198.18.216.1/21",
            "198.18.224.1/19",
            "198.18.232.1/21",
            "198.18.240.1/20",
            "198.18.248.1/21",
        ]
        .iter()
        .enumerate()
        {
            let plan = render_at(block).unwrap();
            assert_eq!(plan["pool"], *pool);
            let config: Value = serde_json::from_str(plan["config"].as_str().unwrap()).unwrap();
            assert_eq!(config["dns"]["fake-ip-range"], *pool);
            assert_eq!(config["profile"]["store-fake-ip"], false);
        }
        assert!(render_at(8).is_err());
    }

    #[test]
    fn disjoint_generations_never_wrap() {
        let mut pools = std::collections::BTreeSet::new();
        for index in 0..8 {
            let (c, _) =
                candidate(vec![lane(&[], 1)], "fixture", 53001, index, 0, false, false).unwrap();
            assert!(pools.insert(c["dns"]["fake-ip-range"].as_str().unwrap().to_owned()));
            assert_eq!(c["profile"]["store-fake-ip"], false);
            assert_eq!(c["rules"][1], "IP-CIDR,198.18.0.0/15,REJECT,no-resolve");
        }
        assert!(candidate(vec![lane(&[], 1)], "fixture", 53001, 8, 0, false, false).is_err());
    }
}
