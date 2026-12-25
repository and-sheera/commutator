//! OpenVPN profiles and the options a server pushes. This is the trust boundary for both
//! services: openvpn runs as root or LocalSystem, so only the options listed here reach it.
//! What only steers routing, DNS or logging, which the service owns, is dropped silently;
//! anything that runs code, reads a file or is unknown refuses the import. Each service renders
//! its own configuration from the result.

use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

use crate::network::Network;
use crate::rules::normalize_domain;

pub const MAX_BYTES: usize = 256 * 1024;
const MAX_LINE: usize = 240;
const MAX_FIELDS: usize = 15;
const MAX_REMOTES: usize = 64;
/// As many networks as one direction's rules may hold.
const MAX_ROUTES: usize = 500;

/// Options openvpn takes from the profile as they are.
const OPTIONS: &[&str] = &[
    "nobind",
    "disable-dco",
    "proto",
    "port",
    "rport",
    "float",
    "remote-random-hostname",
    "resolv-retry",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "explicit-exit-notify",
    "persist-key",
    "persist-tun",
    "persist-remote-ip",
    "block-outside-dns",
    "push-peer-info",
    "fast-io",
    "tun-mtu",
    "tun-mtu-extra",
    "link-mtu",
    "mssfix",
    "fragment",
    "topology",
    "rcvbuf",
    "sndbuf",
    "socket-flags",
    "replay-window",
    "mute-replay-warnings",
    "ping",
    "ping-restart",
    "ping-exit",
    "keepalive",
    "inactive",
    "session-timeout",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "auth",
    "auth-nocache",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "tls-cert-profile",
    "tls-timeout",
    "tls-exit",
    "hand-window",
    "tran-window",
    "remote-cert-tls",
    "remote-cert-ku",
    "remote-cert-eku",
    "verify-x509-name",
    "peer-fingerprint",
    "key-direction",
    "allow-compression",
    "compress",
    "comp-lzo",
    "comp-noadapt",
    "providers",
];
/// The service owns routing, DNS, logging, credentials and the process itself: a profile's say
/// in these is dropped. `client`, `pull`, `tls-client` and `dev` are the service's to write.
const DROPPED: &[&str] = &[
    "client",
    "pull",
    "tls-client",
    "redirect-gateway",
    "redirect-private",
    "route-noexec",
    "route-nopull",
    "route-delay",
    "route-method",
    "route-metric",
    "allow-recursive-routing",
    "dhcp-option",
    "dhcp-renew",
    "dhcp-release",
    "register-dns",
    "ip-win32",
    "tun-ipv6",
    "block-ipv6",
    "ifconfig-noexec",
    "pull-filter",
    "allow-pull-fqdn",
    "auth-retry",
    "verb",
    "mute",
    "log",
    "log-append",
    "syslog",
    "status",
    "status-version",
    "machine-readable-output",
    "suppress-timestamps",
    "script-security",
    "setenv",
    "setenv-safe",
    "ignore-unknown-option",
    "daemon",
    "writepid",
    "tmp-dir",
    "replay-persist",
    "cd",
    "chroot",
    "user",
    "group",
    "nice",
    "show-net-up",
    "down-pre",
    "up-delay",
    "up-restart",
];
/// These run a program or load native code as the service's own user.
const CODE: &[&str] = &[
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "plugin",
    "engine",
    "tls-verify",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "tls-export-cert",
];
/// Read from a path unless the profile carries them inline.
const FILES: &[&str] = &[
    "ca",
    "cert",
    "key",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "crl-verify",
    "secret",
    "http-proxy-user-pass",
    "auth-gen-token-secret",
    "extra-certs",
];
const BLOCKS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "crl-verify",
    "extra-certs",
    "peer-fingerprint",
];
/// Providers built into OpenSSL; any other loads a module.
const PROVIDERS: &[&str] = &["default", "legacy", "base", "fips", "null"];
/// Distribution DNS helpers some providers ship profiles with: the service sets DNS itself.
const DNS_HELPERS: &[&str] = &[
    "update-resolv-conf",
    "update-resolv-conf.sh",
    "update-systemd-resolved",
];
pub const PROTOCOLS: &[&str] = &[
    "udp",
    "udp4",
    "udp6",
    "tcp",
    "tcp4",
    "tcp6",
    "tcp-client",
    "tcp4-client",
    "tcp6-client",
];

#[derive(Debug, Serialize, PartialEq)]
pub struct Remote {
    pub host: String,
    pub port: Option<String>,
    pub proto: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Block {
    pub tag: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Profile {
    /// Each option as its name and arguments, in profile order. None needs escaping when quoted.
    pub options: Vec<Vec<String>>,
    pub blocks: Vec<Block>,
    /// In profile order, which is the order openvpn tries them in.
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    /// Networks the profile sends into the tunnel; covering the default is the service's call.
    pub routes: Vec<String>,
    #[cfg(feature = "mihomo-preview")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub static_dns: Vec<Ipv4Addr>,
    pub needs_login: bool,
    pub needs_key_password: bool,
}

fn unsupported(line: usize, name: &str) -> String {
    format!(
        "Строка {line}: неподдерживаемая настройка OpenVPN «{name}». Нужен автономный профиль TUN без внешних файлов, скриптов и плагинов."
    )
}

fn tun_only() -> String {
    "Поддерживаются только профили OpenVPN TUN.".into()
}

/// Tokens the way openvpn reads them, limited to what can be quoted back without escapes: a
/// comment sign after a space ends the line.
fn fields(line: &str) -> Option<Vec<String>> {
    let line = line.strip_prefix("--").unwrap_or(line);
    let mut result = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(['#', ';']) {
            break;
        }
        if result.len() == MAX_FIELDS {
            return None;
        }
        let quoted = rest.starts_with(['"', '\'']);
        let (token, after) = match rest.chars().next() {
            Some(quote @ ('"' | '\'')) => {
                let end = rest[1..].find(quote)? + 1;
                (&rest[1..end], &rest[end + 1..])
            }
            _ => {
                let end = rest.find([' ', '\t']).unwrap_or(rest.len());
                (&rest[..end], &rest[end..])
            }
        };
        if token.is_empty()
            || token.contains(['"', '\'', '\\', '\t'])
            // openvpn may read these as a comment even inside a bare token.
            || (!quoted && token.contains(['#', ';']))
            || !(after.is_empty() || after.starts_with([' ', '\t']))
        {
            return None;
        }
        result.push(token.to_owned());
        rest = after;
    }
    (!result.is_empty()).then_some(result)
}

fn ipv4_mask(mask: &str) -> Option<u32> {
    let value = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    let prefix = value.leading_ones();
    (value.count_ones() == prefix).then_some(prefix)
}

enum Route {
    Tunnel(Network),
    /// Covers the default, or leaves through the ordinary network: not the tunnel's to carry.
    Skip,
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

/// `route network [mask] [gateway] [metric]` or `route-ipv6 network/bits [gateway] [metric]`.
fn route(fields: &[String]) -> Option<Route> {
    let ipv6 = fields[0] == "route-ipv6";
    let (network, rest) = if ipv6 {
        let network = Network::parse(fields.get(1)?)?;
        if !network.address.is_ipv6() {
            return None;
        }
        (network, &fields[2.min(fields.len())..])
    } else {
        let address: Ipv4Addr = fields.get(1)?.parse().ok()?;
        let prefix = match fields.get(2) {
            Some(mask) => ipv4_mask(mask)?,
            None => 32,
        };
        (
            Network::new(IpAddr::V4(address), prefix),
            &fields[3.min(fields.len())..],
        )
    };
    if rest.len() > 2 || rest.get(1).is_some_and(|metric| !digits(metric)) {
        return None;
    }
    let skip = match rest.first().map(String::as_str) {
        None | Some("vpn_gateway") => false,
        Some("net_gateway") => true,
        Some(gateway) => {
            let address: IpAddr = gateway.parse().ok()?;
            if address.is_ipv6() != ipv6 {
                return None;
            }
            false
        }
    };
    Some(if skip || network.prefix <= 1 {
        Route::Skip
    } else {
        Route::Tunnel(network)
    })
}

fn host(value: &str) -> bool {
    let name = value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    name || value.parse::<std::net::Ipv6Addr>().is_ok()
}

fn port(value: &str) -> bool {
    digits(value) && value.parse::<u16>().is_ok_and(|port| port != 0)
}

pub fn parse(text: &str) -> Result<Profile, String> {
    if text.len() > MAX_BYTES {
        return Err("Файл профиля OpenVPN превышает 256 КиБ.".into());
    }
    let mut profile = Profile {
        options: Vec::new(),
        blocks: Vec::new(),
        remotes: Vec::new(),
        remote_random: false,
        routes: Vec::new(),
        #[cfg(feature = "mihomo-preview")]
        static_dns: vec![],
        needs_login: false,
        needs_key_password: false,
    };
    let mut block: Option<Block> = None;
    let mut number = 0;
    // Line breaks as Windows reads them: \r\n, \n or a lone \r.
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    for line in text.split(['\r', '\n']) {
        number += 1;
        let trimmed = line.trim_matches([' ', '\t']);
        if block.is_none() && (trimmed.is_empty() || trimmed.starts_with(['#', ';'])) {
            continue;
        }
        if line.len() > MAX_LINE
            || line
                .chars()
                .any(|ch| ch != '\t' && !(' '..='~').contains(&ch))
        {
            return Err(unsupported(
                number,
                trimmed.split_whitespace().next().unwrap_or(""),
            ));
        }
        if let Some(open) = block.as_mut() {
            if trimmed == format!("</{}>", open.tag) {
                profile.blocks.push(block.take().unwrap());
            } else if trimmed.contains(['<', '>']) {
                return Err(unsupported(number, &open.tag));
            } else {
                if open.tag == "key"
                    && (trimmed == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
                        || trimmed == "Proc-Type: 4,ENCRYPTED")
                {
                    profile.needs_key_password = true;
                }
                open.lines.push(trimmed.to_owned());
            }
            continue;
        }
        if let Some(tag) = trimmed
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        {
            // Its options would skip every check here, and its remote would never reach the
            // firewall's pass list.
            if tag.eq_ignore_ascii_case("connection") {
                return Err(
                    "Блоки <connection> не поддерживаются: перенесите remote в основной профиль."
                        .into(),
                );
            }
            if !BLOCKS.contains(&tag) {
                return Err(unsupported(number, tag));
            }
            block = Some(Block {
                tag: tag.to_owned(),
                lines: Vec::new(),
            });
            continue;
        }
        let Some(mut fields) = fields(trimmed) else {
            return Err(unsupported(
                number,
                trimmed.split_whitespace().next().unwrap_or(""),
            ));
        };
        // Options set through setenv opt pass the same checks.
        if fields[0] == "setenv" && fields.len() >= 3 && fields[1] == "opt" {
            fields.drain(..2);
            if let Some(name) = fields[0].strip_prefix("--") {
                fields[0] = name.to_owned();
            }
        }
        let name = fields[0].as_str();
        let flag = fields.len() == 1;
        match name {
            "dev" if fields.len() == 2 => {
                let unit = fields[1].strip_prefix("tun").ok_or_else(tun_only)?;
                if !unit.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(tun_only());
                }
            }
            "dev-type" if fields.len() == 2 => {
                if fields[1] != "tun" {
                    return Err(tun_only());
                }
            }
            "dev" | "dev-type" => return Err(tun_only()),
            "config" => {
                return Err("Вложенные файлы config в профиле OpenVPN не поддерживаются.".into());
            }
            "auth-user-pass" if flag => profile.needs_login = true,
            "auth-user-pass" => {
                return Err(
                    "Файл auth-user-pass не поддерживается: введите логин и пароль в приложении."
                        .into(),
                );
            }
            // The key's password comes from the service, through a file or its management link.
            "askpass" if flag => profile.needs_key_password = true,
            "remote-random" if flag => profile.remote_random = true,
            "route" | "route-ipv6" => match route(&fields) {
                Some(Route::Tunnel(network)) => {
                    let text = network.to_string();
                    if !profile.routes.contains(&text) {
                        if profile.routes.len() == MAX_ROUTES {
                            return Err(unsupported(number, name));
                        }
                        profile.routes.push(text);
                    }
                }
                Some(Route::Skip) => {}
                None => return Err(unsupported(number, name)),
            },
            "remote" => {
                if !(2..=4).contains(&fields.len())
                    || !host(&fields[1])
                    || fields.get(2).is_some_and(|value| !port(value))
                    || fields
                        .get(3)
                        .is_some_and(|value| !PROTOCOLS.contains(&value.as_str()))
                    || profile.remotes.len() == MAX_REMOTES
                {
                    return Err(unsupported(number, name));
                }
                profile.remotes.push(Remote {
                    host: fields[1].clone(),
                    port: fields.get(2).cloned(),
                    proto: fields.get(3).cloned(),
                });
            }
            "up" | "down"
                if fields.len() == 2
                    && DNS_HELPERS
                        .contains(&fields[1].rsplit(['/', '\\']).next().unwrap_or("")) => {}
            "providers"
                if !flag
                    && !fields[1..]
                        .iter()
                        .all(|provider| PROVIDERS.contains(&provider.as_str())) =>
            {
                return Err(code(name));
            }
            _ if CODE.contains(&name) => return Err(code(name)),
            // Inline is the only form: a path is a file openvpn would read with the service's rights.
            _ if FILES.contains(&name) || name == "askpass" => {
                if fields.len() == 2 && fields[1] == "[inline]" {
                    continue;
                }
                return Err(format!(
                    "Профиль OpenVPN должен содержать <{name}> внутри .ovpn, без внешних файлов."
                ));
            }
            #[cfg(feature = "mihomo-preview")]
            "dhcp-option" if fields.len() == 3 && fields[1].eq_ignore_ascii_case("DNS") => {
                if let Ok(ip) = fields[2].parse::<Ipv4Addr>() {
                    profile.static_dns.push(ip);
                }
            }
            _ if DROPPED.contains(&name) || name.starts_with("management") => {}
            _ if OPTIONS.contains(&name) => {
                if !option_arguments(&fields) {
                    return Err(unsupported(number, name));
                }
                let rendered: usize = fields.iter().map(|field| field.len() + 3).sum();
                if rendered > MAX_LINE {
                    return Err(unsupported(number, name));
                }
                profile.options.push(fields);
            }
            _ => return Err(unsupported(number, name)),
        }
    }
    if let Some(open) = block {
        return Err(unsupported(number, &open.tag));
    }
    if profile.remotes.is_empty() {
        return Err("В профиле OpenVPN нет сервера (remote).".into());
    }
    Ok(profile)
}

fn code(name: &str) -> String {
    format!(
        "Профиль OpenVPN запускает программы или модули («{name}»): такие профили не поддерживаются."
    )
}

/// The few options whose arguments the services rely on.
fn option_arguments(fields: &[String]) -> bool {
    match fields[0].as_str() {
        "proto" => fields.len() == 2 && PROTOCOLS.contains(&fields[1].as_str()),
        "inactive" => (2..=3).contains(&fields.len()) && fields[1..].iter().all(|f| digits(f)),
        "persist-key"
        | "persist-tun"
        | "block-outside-dns"
        | "nobind"
        | "float"
        | "mute-replay-warnings"
        | "auth-nocache"
        | "tls-exit"
        | "disable-dco"
        | "fast-io"
        | "remote-random-hostname"
        | "push-peer-info"
        | "comp-noadapt"
        | "persist-remote-ip" => fields.len() == 1,
        _ => true,
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Pushed {
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub domains: Vec<String>,
    /// `push-continuation 2`: more of this reply follows in the next message.
    pub continuation: bool,
    pub route_gateway: Option<String>,
    pub ifconfig: Option<Vec<String>>,
}

/// The options in a `PUSH_REPLY` log or management line. What cannot be read is skipped: the
/// server is past the trust boundary, and its routes only ever go into its own tunnel.
pub fn pushed(line: &str) -> Result<Pushed, String> {
    let mut result = Pushed::default();
    let Some((_, body)) = line.split_once("PUSH_REPLY,") else {
        return Ok(result);
    };
    let body = body.trim_end().strip_suffix('\'').unwrap_or(body);
    for option in body.split(',') {
        let fields: Vec<String> = option.split_whitespace().map(str::to_owned).collect();
        let Some(name) = fields.first().map(String::as_str) else {
            continue;
        };
        match name {
            "route" | "route-ipv6" => {
                if let Some(Route::Tunnel(network)) = route(&fields) {
                    let text = network.to_string();
                    if !result.routes.contains(&text) {
                        result.routes.push(text);
                    }
                }
            }
            "dhcp-option" if fields.len() == 3 => match fields[1].to_ascii_uppercase().as_str() {
                "DNS" | "DNS6" => {
                    if let Ok(address) = fields[2].parse::<IpAddr>() {
                        let address = address.to_string();
                        if !result.dns.contains(&address) {
                            result.dns.push(address);
                        }
                    }
                }
                "DOMAIN" | "DOMAIN-SEARCH" => {
                    if let Some(domain) = normalize_domain(&fields[2]) {
                        if !result.domains.contains(&domain) {
                            result.domains.push(domain);
                        }
                    }
                }
                _ => {}
            },
            "push-continuation" if fields.len() == 2 => result.continuation = fields[1] == "2",
            "route-gateway" if fields.len() == 2 => result.route_gateway = Some(fields[1].clone()),
            "ifconfig" if fields.len() == 3 => result.ifconfig = Some(fields[1..].to_vec()),
            _ => {}
        }
        if result
            .routes
            .len()
            .max(result.domains.len())
            .max(result.dns.len())
            > MAX_ROUTES
        {
            return Err("Слишком много правил сервера OpenVPN".into());
        }
    }
    Ok(result)
}
