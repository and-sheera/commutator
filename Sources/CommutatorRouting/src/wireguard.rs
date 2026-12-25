//! AmneziaWG and WireGuard profiles, and Amnezia's «Поделиться VPN» links. This is the trust
//! boundary for both services: only the keys listed here reach a tunnel engine, wg-quick's own
//! keys are dropped, and scripts or anything unknown refuse the import. Each service renders its
//! engine's configuration from the result and keeps the secrets to itself.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use serde::Serialize;
use serde_json::Value;

use crate::network::Network;
use crate::rules::normalize_domain;

/// The same cap as an OpenVPN profile: a real one is a few kilobytes.
pub const MAX_BYTES: usize = 256 * 1024;
/// The size a link claims for its JSON. It comes from the link itself, so it is checked first.
const MAX_INFLATED: usize = 1024 * 1024;
const LINK: &str = "vpn://";

const INVALID: &str = "Некорректный профиль AmneziaWG или WireGuard.";
const SECTIONS: &str = "В профиле нужен один раздел [Interface] и один [Peer].";
const INCOMPLETE: &str = "Профилю VPN нужны IPv4 Address, PrivateKey и один Peer с PublicKey, Endpoint и AllowedIPs = 0.0.0.0/0.";
const UNREADABLE_LINK: &str = "Не удалось прочитать ссылку vpn://.";
const PACKED_LINK: &str = "Не удалось распаковать ссылку vpn://.";

/// Interface keys an engine takes, by the lowercase form a profile may spell any way.
const INTERFACE: &[&str] = &[
    "PrivateKey",
    "ListenPort",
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
    "I2",
    "I3",
    "I4",
    "I5",
    "HeaderProtectionKey",
    "ContentPaddingAddition",
    "RekeyAfterTime",
    "RekeyTimeout",
    "RejectAfterTime",
    "KeepaliveTimeout",
    "MaxHandshakeAttempts",
    "RandomTrailers",
    "DisableCookies",
];
const PEER: &[&str] = &["PublicKey", "PresharedKey", "AdvancedSecurity"];
/// What plain WireGuard knows; any other key makes the profile AmneziaWG.
const WIREGUARD: &[&str] = &["PrivateKey", "ListenPort", "PublicKey", "PresharedKey"];
const KEYS: &[&str] = &[
    "PrivateKey",
    "PublicKey",
    "PresharedKey",
    "HeaderProtectionKey",
];

#[derive(Debug, Serialize)]
pub struct Profile {
    /// «AmneziaWG» or «WireGuard», as the window shows it.
    pub protocol: &'static str,
    /// The `.conf` text, unpacked when it came as a link: what the service stores.
    pub source: String,
    /// Engine keys in their usual spelling, in profile order. No Address, DNS or MTU: those are
    /// the service's to apply.
    pub interface: Vec<[String; 2]>,
    pub peer: Vec<[String; 2]>,
    /// Tunnel addresses with their prefix, both families.
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub allowed_ips: Vec<String>,
    /// The server as a lowercase name or an address, and the endpoint with its port.
    pub host: String,
    pub port: u16,
    pub endpoint: String,
    pub keepalive: u16,
    pub mtu: Option<u16>,
    pub ipv6: bool,
}

fn invalid(text: &str) -> String {
    text.to_owned()
}

fn canonical(list: &[&'static str], key: &str) -> Option<&'static str> {
    list.iter()
        .copied()
        .find(|name| name.eq_ignore_ascii_case(key))
}

/// Base64 of 32 bytes, as `wg genkey` writes it.
fn key(value: &str) -> Result<String, String> {
    match STANDARD.decode(value) {
        Ok(bytes) if value.len() == 44 && bytes.len() == 32 => Ok(value.to_owned()),
        _ => Err(invalid("Некорректный ключ в профиле VPN.")),
    }
}

fn number(value: &str, low: u32, high: u32, error: &str) -> Result<u32, String> {
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse::<u32>().ok())
        .flatten()
        .filter(|number| (low..=high).contains(number))
        .ok_or_else(|| invalid(error))
}

/// An address of either family, without a zone and not an IPv4-mapped one.
fn address(value: &str) -> Result<IpAddr, String> {
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
            Err(invalid("Некорректный IP-адрес в профиле VPN."))
        }
        Ok(address) => Ok(address),
        Err(_) => Err(invalid("Некорректный IP-адрес в профиле VPN.")),
    }
}

fn with_prefix(value: &str) -> Result<(IpAddr, u32), String> {
    let (text, prefix) = match value.split_once('/') {
        Some((text, prefix)) => (text, Some(prefix)),
        None => (value, None),
    };
    let address = address(text)?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => number(prefix, 0, bits, "Некорректная маска сети в профиле VPN.")?,
        None => bits,
    };
    Ok((address, prefix))
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// `host:port`, `[v6]:port`. A name is kept in its lowercase ASCII form.
fn endpoint(value: &str) -> Result<(String, u16, String), String> {
    let missing = || invalid("Укажите сервер и порт в Endpoint.");
    let (host, port) = value.rsplit_once(':').ok_or_else(missing)?;
    if host.is_empty() {
        return Err(missing());
    }
    let port = number(port, 1, 65535, "Укажите сервер и порт в Endpoint.")? as u16;
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let address = address(inner)?;
        return Ok((address.to_string(), port, format!("[{address}]:{port}")));
    }
    let host = match host.parse::<std::net::Ipv4Addr>() {
        Ok(v4) => v4.to_string(),
        Err(_) => normalize_domain(host).ok_or_else(missing)?,
    };
    Ok((host.clone(), port, format!("{host}:{port}")))
}

fn set(list: &mut Vec<[String; 2]>, key: &str, value: String) {
    match list.iter_mut().find(|pair| pair[0] == key) {
        Some(pair) => pair[1] = value,
        None => list.push([key.to_owned(), value]),
    }
}

fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            first != 0 && first != 127 && first < 224
        }
        IpAddr::V6(_) => true,
    }
}

/// A `.conf` or a `vpn://` link.
pub fn parse(text: &str) -> Result<Profile, String> {
    // Standalone tunnels need a handshake before routing admits traffic.
    parse_with_default_keepalive(text, 25)
}

pub(crate) fn parse_with_default_keepalive(text: &str, fallback: u16) -> Result<Profile, String> {
    if text.len() > MAX_BYTES {
        return Err(invalid("Профиль VPN слишком большой."));
    }
    let trimmed = text.trim();
    let source = if trimmed
        .get(..LINK.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LINK))
    {
        unpack_link(trimmed)?
    } else {
        trimmed.to_owned()
    };

    #[derive(PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }
    let mut section = Section::None;
    let mut interface = Vec::new();
    let mut peer = Vec::new();
    let (mut addresses, mut dns, mut allowed) = (Vec::new(), Vec::new(), Vec::new());
    let mut server = None;
    let (mut keepalive, mut mtu) = (None, None);
    let mut amnezia = false;

    // Line breaks as Windows reads them: \r\n, \n or a lone \r.
    for raw in source.split(['\r', '\n']) {
        if raw.chars().any(|ch| ch.is_control() && ch != '\t') {
            return Err(invalid(INVALID));
        }
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") && section == Section::None {
            section = Section::Interface;
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") && section == Section::Interface {
            section = Section::Peer;
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(invalid(SECTIONS));
        };
        // Split on the first "=": a base64 key keeps its padding.
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || section == Section::None {
            return Err(invalid(SECTIONS));
        }
        let lower = name.to_ascii_lowercase();
        if section == Section::Interface {
            match lower.as_str() {
                "address" => {
                    for item in list(value) {
                        let (address, prefix) = with_prefix(item)?;
                        if !unicast(address) {
                            return Err(invalid("Укажите IPv4-адрес VPN в Address."));
                        }
                        let text = format!("{address}/{prefix}");
                        if !addresses.contains(&text) {
                            addresses.push(text);
                        }
                    }
                }
                "dns" => {
                    for item in list(value) {
                        // Amnezia's template placeholders are filled in when a link is unpacked.
                        let text = address(item)?.to_string();
                        if !dns.contains(&text) {
                            dns.push(text);
                        }
                    }
                }
                // The engine has no say over it: the service sets the interface's MTU, and a
                // value it cannot take has to fail the import, not the tunnel's start.
                "mtu" => {
                    mtu = Some(number(value, 1280, 9000, "Некорректный MTU в профиле VPN.")? as u16)
                }
                // wg-quick's keys, not the engine's: routing tables and marks stay the service's.
                "table" | "saveconfig" | "fwmark" => {}
                "preup" | "postup" | "predown" | "postdown" => {
                    return Err(invalid(
                        "Скрипты в профиле AmneziaWG и WireGuard не поддерживаются.",
                    ));
                }
                _ => {
                    let Some(key_name) = canonical(INTERFACE, &lower) else {
                        return Err(format!(
                            "Профиль VPN содержит неподдерживаемый параметр [Interface]: {name}."
                        ));
                    };
                    // I1..I5 are routinely left blank: a blank knob sets nothing, and the engine
                    // refuses a bare "I2 =".
                    if value.is_empty() && key_name != "PrivateKey" {
                        continue;
                    }
                    let value = match key_name {
                        "PrivateKey" | "HeaderProtectionKey" => key(value)?,
                        "ListenPort" => number(
                            value,
                            0,
                            65535,
                            "Некорректный числовой параметр в профиле VPN.",
                        )?
                        .to_string(),
                        _ => value.to_owned(),
                    };
                    amnezia |= !WIREGUARD.contains(&key_name);
                    set(&mut interface, key_name, value);
                }
            }
        } else {
            match lower.as_str() {
                "endpoint" => server = Some(endpoint(value)?),
                "persistentkeepalive" => {
                    keepalive = Some(if value.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        number(
                            value,
                            0,
                            65535,
                            "Некорректный числовой параметр в профиле VPN.",
                        )? as u16
                    })
                }
                // AllowedIPs may span several lines, each adding to the list.
                "allowedips" => {
                    for item in list(value) {
                        let (address, prefix) = with_prefix(item)?;
                        let text = Network::new(address, prefix).to_string();
                        if !allowed.contains(&text) {
                            allowed.push(text);
                        }
                    }
                }
                _ => {
                    let Some(key_name) = canonical(PEER, &lower) else {
                        return Err(format!(
                            "Профиль VPN содержит неподдерживаемый параметр [Peer]: {name}."
                        ));
                    };
                    if value.is_empty() && key_name != "PublicKey" {
                        continue;
                    }
                    let value = if KEYS.contains(&key_name) {
                        key(value)?
                    } else {
                        value.to_owned()
                    };
                    amnezia |= !WIREGUARD.contains(&key_name);
                    set(&mut peer, key_name, value);
                }
            }
        }
    }

    let has = |list: &Vec<[String; 2]>, name: &str| list.iter().any(|pair| pair[0] == name);
    let Some((host, port, endpoint)) = server else {
        return Err(invalid(INCOMPLETE));
    };
    if !addresses.iter().any(|address| !address.contains(':'))
        || !has(&interface, "PrivateKey")
        || !has(&peer, "PublicKey")
        || !allowed.iter().any(|network| network == "0.0.0.0/0")
    {
        return Err(invalid(INCOMPLETE));
    }
    let ipv6 = allowed.iter().any(|network| network == "::/0");
    Ok(Profile {
        protocol: if amnezia { "AmneziaWG" } else { "WireGuard" },
        source,
        interface,
        peer,
        addresses,
        dns,
        allowed_ips: allowed,
        host,
        port,
        endpoint,
        keepalive: keepalive.filter(|&value| value != 0).unwrap_or(fallback),
        mtu,
        ipv6,
    })
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.as_object().and_then(|object| object.get(name))
}

fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    field(value, name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// Amnezia's «Поделиться VPN» link: base64url of a Qt `qCompress` blob (the size as 4 bytes
/// big-endian, then a zlib stream) holding JSON. An AmneziaWG or WireGuard container keeps the
/// same `.conf` a manual export gives in `last_config`, itself a JSON string, under `config`.
pub fn unpack_link(link: &str) -> Result<String, String> {
    let link = link.trim();
    let encoded = link
        .get(..LINK.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(LINK))
        .map(|_| &link[LINK.len()..])
        .ok_or_else(|| invalid("Ожидалась ссылка вида vpn://…"))?;
    let encoded: String = encoded
        .trim_end_matches('=')
        .chars()
        .map(|ch| match ch {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    let lenient = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    let packed = lenient
        .decode(encoded)
        .map_err(|_| invalid(UNREADABLE_LINK))?;
    if packed.len() < 11 {
        return Err(invalid(PACKED_LINK));
    }
    let size = u32::from_be_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if size == 0 || size > MAX_INFLATED {
        return Err(invalid(PACKED_LINK));
    }
    // The zlib header and the Adler-32 trailer are checked too: a damaged link fails here
    // rather than as a profile that looks almost right.
    let json = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&packed[4..], size)
        .ok()
        .filter(|json| json.len() == size)
        .ok_or_else(|| invalid(PACKED_LINK))?;
    let root: Value = serde_json::from_slice(&json).map_err(|_| invalid(UNREADABLE_LINK))?;
    let containers = field(&root, "containers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    // Keyed by protocol, not by container name: "amnezia-awg" and "amnezia-awg2" both keep
    // theirs under "awg".
    for container in containers {
        let Some(last) = field(container, "awg")
            .or_else(|| field(container, "wireguard"))
            .and_then(|protocol| text(protocol, "last_config"))
        else {
            continue;
        };
        let Ok(last) = serde_json::from_str::<Value>(last) else {
            continue;
        };
        let Some(config) = text(&last, "config") else {
            continue;
        };
        // Amnezia stores the template's placeholders and fills them from the link's dns1 and
        // dns2 only when it connects; its own defaults stand in for missing ones.
        let mut config = config.to_owned();
        for (placeholder, name, default) in [
            ("$PRIMARY_DNS", "dns1", "1.1.1.1"),
            ("$SECONDARY_DNS", "dns2", "1.0.0.1"),
        ] {
            if config.contains(placeholder) {
                let server = address(text(&root, name).unwrap_or(default))?.to_string();
                config = config.replace(placeholder, &server);
            }
        }
        // The text has no MTU line; Amnezia runs it with the MTU kept beside it.
        let mtu = match field(&last, "mtu") {
            Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
            Some(Value::Number(number)) => Some(number.to_string()),
            _ => None,
        };
        let has_mtu = config.split(['\r', '\n']).any(|line| {
            line.split_once('=')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("mtu"))
        });
        if let Some(mtu) = mtu.filter(|_| !has_mtu) {
            let mtu = number(&mtu, 1280, 9000, "Некорректный MTU в профиле VPN.")?;
            let header = config.split_inclusive('\n').scan(0, |offset, line| {
                let start = *offset;
                *offset += line.len();
                Some((start, line))
            });
            if let Some(end) = header
                .filter(|(_, line)| {
                    line.split('#')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("[Interface]")
                })
                .map(|(start, line)| start + line.trim_end_matches(['\r', '\n']).len())
                .next()
            {
                config.insert_str(end, &format!("\nMTU = {mtu}"));
            }
        }
        if config.len() > MAX_BYTES {
            return Err(invalid("Профиль VPN слишком большой."));
        }
        return Ok(config);
    }
    Err(invalid(
        "В ссылке vpn:// нет готового профиля AmneziaWG или WireGuard — поделитесь соединением в Amnezia («Поделиться VPN»).",
    ))
}
