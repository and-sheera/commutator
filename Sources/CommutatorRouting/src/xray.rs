//! Xray share links, full Xray configs from subscriptions and the subscriptions themselves, for
//! both services. Xray runs as root on the Mac and as SYSTEM on Windows, so what a server may set
//! is listed here: tuning that only shapes the proxy's own traffic passes, keys that are not
//! listed are dropped, and what would read files, bind sockets elsewhere or dial through another
//! hop refuses the entry with the reason. Engines, secrets and the network stay with the services.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::rules::normalize_domain;

const MAX_LINK: usize = 256 * 1024;
/// A subscription's whole body, and one entry of it.
pub const MAX_BODY: usize = 512 * 1024;
const MAX_ENTRY: usize = 8192;
const MAX_SERVERS: usize = 128;
const NAME: usize = 80;
/// Where the provider's title is shown, as on the Mac.
const TITLE: usize = 40;
const ANNOUNCE: usize = 500;
/// 9999-12-31: a later expiry is a placeholder, not a date.
const LAST_EXPIRY: i64 = 253_402_300_799;

const SHADOWSOCKS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// XHTTP framing a link may tune. A second dialer, socket options and TLS files may not come in.
const XHTTP_TUNING: &[&str] = &[
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionIDPlacement",
    "sessionIDKey",
    "sessionIDTable",
    "sessionIDLength",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
];

const PROTOCOLS: &str = "VLESS, VMess, Trojan, Shadowsocks или Hysteria2";

/// One server the Xray exit can run, as both services keep it.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Server {
    pub name: String,
    /// Xray's own name: vless, vmess, trojan, shadowsocks or hysteria.
    pub protocol: String,
    /// The name people know it by: VLESS, VMess, Trojan, Shadowsocks or Hysteria2.
    pub title: String,
    pub host: String,
    pub port: u16,
    /// A JSON array: the proxy outbound tagged "proxy", then a fragmenting freedom hop if any.
    pub outbounds: String,
    /// Where a split XHTTP downloads from, which Windows pins as it pins the server.
    pub download_host: Option<String>,
    /// The link or the config it came from, which Windows keeps and reads again.
    pub source: String,
}

#[derive(Serialize, Debug)]
pub struct Servers {
    pub servers: Vec<Server>,
    /// Why the entries we cannot run were left out; names protocols, never secrets.
    pub skipped: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Subscription {
    pub servers: Vec<Server>,
    pub skipped: Vec<String>,
    pub title: Option<String>,
    pub announce: Option<String>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub used: Option<i64>,
    pub total: Option<i64>,
    /// Unix seconds.
    pub expires: Option<i64>,
    /// From `profile-update-interval`, between an hour and a year.
    pub hours: Option<f64>,
}

/// A server before and after a refresh, as a service tells them apart.
#[derive(Deserialize, Debug)]
pub struct Known {
    pub name: String,
    /// Equal only for the same outbounds.
    pub fingerprint: String,
    /// Protocol, address and name: what stays when a provider rotates the credentials.
    pub identity: String,
}

#[derive(Deserialize, Debug)]
pub struct Refresh {
    pub previous: Vec<Known>,
    pub current: Vec<Known>,
    /// Indices into `previous` that a route has picked.
    #[serde(default)]
    pub assigned: Vec<usize>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Matched {
    /// For each current server, the previous one it is.
    pub matches: Vec<Option<usize>>,
    /// Picked servers the list no longer has, kept with their last config.
    pub retained: Vec<usize>,
}

fn invalid(text: &str) -> String {
    text.to_owned()
}

// MARK: - Input

/// One share link, as a profile is imported.
pub fn link(text: &str) -> Result<Server, String> {
    let text = text.trim();
    if text.len() > MAX_LINK || text.chars().any(char::is_control) {
        return Err(invalid("Вставьте одну прямую ссылку Xray."));
    }
    server_from_link(text)
}

/// Share links one per line, plain or base64, or a JSON array of full Xray configs. An entry we
/// cannot run costs that entry, not the list.
pub fn servers(text: &str) -> Result<Servers, String> {
    if text.len() > MAX_BODY {
        return Err(invalid("Список серверов подписки слишком большой."));
    }
    let mut body = trimmed(text).to_owned();
    if !body.contains("://") && !is_json(&body) {
        let compact: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
        body = decode_base64(&compact)
            .map(|decoded| trimmed(&decoded).to_owned())
            .unwrap_or_default();
    }
    let json = is_json(&body);
    let mut entries: Vec<Result<Server, String>> = Vec::new();
    if json {
        let root: Value =
            serde_json::from_str(&body).map_err(|_| invalid("Некорректный JSON подписки Xray."))?;
        let configs = match root {
            Value::Array(items) => items,
            object @ Value::Object(_) => vec![object],
            _ => Vec::new(),
        };
        for config in configs.iter().filter(|config| config.is_object()) {
            let source = config.to_string();
            entries.push(if source.len() > MAX_ENTRY {
                Err(invalid("Запись подписки Xray длиннее 8 КиБ."))
            } else {
                server_from_config(config, source)
            });
        }
    } else {
        for line in body
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("://"))
        {
            entries.push(if line.len() > MAX_ENTRY {
                Err(invalid("Запись подписки Xray длиннее 8 КиБ."))
            } else {
                server_from_link(line)
            });
        }
    }
    let mut servers: Vec<Server> = Vec::new();
    let mut skipped = Vec::new();
    for entry in entries {
        match entry {
            Ok(server) => {
                // A provider may list the same server twice; the copy would be a second pick.
                if servers
                    .iter()
                    .any(|seen| seen.name == server.name && seen.outbounds == server.outbounds)
                {
                    continue;
                }
                if servers.len() == MAX_SERVERS {
                    skipped.push(invalid(
                        "В подписке больше 128 серверов: остальные пропущены.",
                    ));
                    break;
                }
                servers.push(server);
            }
            Err(reason) => skipped.push(reason),
        }
    }
    if servers.is_empty() {
        return Err(skipped.into_iter().next().unwrap_or_else(|| {
            invalid(if json {
                "В JSON-подписке нет поддерживаемых серверов Xray."
            } else {
                "Не найдено ни одной ссылки на сервер Xray."
            })
        }));
    }
    Ok(Servers { servers, skipped })
}

/// A subscription's body with what its headers say: `profile-title`, `subscription-userinfo`,
/// `profile-update-interval`, `announce`, `support-url` and `profile-web-page-url`, as Happ reads
/// them. Header names are matched without case.
pub fn subscription(
    body: &str,
    headers: &BTreeMap<String, String>,
) -> Result<Subscription, String> {
    let parsed = servers(body)?;
    let headers: HashMap<String, &str> = headers
        .iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.as_str()))
        .collect();
    let header = |name: &str| headers.get(name).copied();
    let mut traffic: HashMap<String, i64> = HashMap::new();
    for part in header("subscription-userinfo").unwrap_or("").split(';') {
        let pair: Vec<&str> = part.split('=').collect();
        if let [key, value] = pair[..]
            && let Ok(number) = value.trim().parse::<i64>()
            && number >= 0
        {
            traffic.insert(key.trim().to_ascii_lowercase(), number);
        }
    }
    let used = match (traffic.get("upload"), traffic.get("download")) {
        (None, None) => None,
        (up, down) => Some(up.unwrap_or(&0).saturating_add(*down.unwrap_or(&0))),
    };
    let hours = header("profile-update-interval")
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|hours| hours.is_finite() && *hours > 0.0)
        .map(|hours| hours.clamp(1.0, 24.0 * 365.0));
    Ok(Subscription {
        servers: parsed.servers,
        skipped: parsed.skipped,
        title: header("profile-title").and_then(|value| header_text(value, TITLE, false)),
        announce: header("announce").and_then(|value| header_text(value, ANNOUNCE, true)),
        support_url: header("support-url").and_then(web_page),
        web_page_url: header("profile-web-page-url").and_then(web_page),
        used,
        total: traffic.get("total").copied(),
        expires: traffic
            .get("expire")
            .copied()
            .filter(|at| (1..=LAST_EXPIRY).contains(at)),
        hours,
    })
}

/// Which servers of a refreshed list are the ones routes picked before. The exact outbounds
/// with the same name first, to tell apart several credentials at one address; then whatever is
/// unique by outbounds, so a rename keeps the pick; then unique by protocol, address and name, so
/// rotated credentials keep it too. A picked server that is gone is kept with its last config:
/// its tunnel is never replaced behind the user's back.
pub fn match_servers(refresh: &Refresh) -> Matched {
    let (previous, current) = (&refresh.previous, &refresh.current);
    let mut matches: Vec<Option<usize>> = vec![None; current.len()];
    let mut taken = vec![false; previous.len()];
    for (index, server) in current.iter().enumerate() {
        if let Some(old) = (0..previous.len()).find(|&old| {
            !taken[old]
                && previous[old].fingerprint == server.fingerprint
                && previous[old].name == server.name
        }) {
            matches[index] = Some(old);
            taken[old] = true;
        }
    }
    for key in [
        (|known: &Known| known.fingerprint.clone()) as fn(&Known) -> String,
        |known: &Known| known.identity.clone(),
    ] {
        let mut fresh: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, server) in current.iter().enumerate() {
            if matches[index].is_none() {
                fresh.entry(key(server)).or_default().push(index);
            }
        }
        let mut stale: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, server) in previous.iter().enumerate() {
            if !taken[index] {
                stale.entry(key(server)).or_default().push(index);
            }
        }
        for (value, indices) in fresh {
            if let (&[index], Some(&[old])) = (&indices[..], stale.get(&value).map(Vec::as_slice)) {
                matches[index] = Some(old);
                taken[old] = true;
            }
        }
    }
    let retained = (0..previous.len())
        .filter(|&old| !taken[old] && refresh.assigned.contains(&old))
        .collect();
    Matched { matches, retained }
}

// MARK: - Share links

fn server_from_link(text: &str) -> Result<Server, String> {
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(invalid("Это не ссылка на сервер Xray."));
    };
    let scheme = scheme.to_ascii_lowercase();
    let mut server = match scheme.as_str() {
        "vless" | "trojan" => vless_or_trojan(text, &scheme),
        "vmess" => vmess(rest),
        "ss" => shadowsocks(rest),
        "hysteria2" | "hy2" => hysteria(text),
        other => Err(unsupported(other)),
    }?;
    server.source = text.to_owned();
    Ok(server)
}

fn unsupported(scheme: &str) -> String {
    // A scheme is named only when it looks like one: a broken line may carry a secret.
    let plain = !scheme.is_empty()
        && scheme.len() <= 16
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.');
    if plain {
        format!("Протокол {scheme} не поддерживается: нужна ссылка {PROTOCOLS}.")
    } else {
        format!("Нужна ссылка {PROTOCOLS}.")
    }
}

fn vless_or_trojan(text: &str, scheme: &str) -> Result<Server, String> {
    let link = Link::parse(text)?;
    let host = host(&link.host)?;
    let port = port(&link.port)?;
    let mut settings = json!({"address": host, "port": port});
    if scheme == "vless" {
        settings["id"] = json!(uuid(&link.user)?);
        settings["encryption"] = json!(link.value("encryption").unwrap_or("none"));
        if let Some(flow) = link.value("flow") {
            settings["flow"] = json!(flow);
        }
    } else {
        if link.user.is_empty() {
            return Err(invalid("В ссылке Trojan нет пароля."));
        }
        settings["password"] = json!(link.user);
    }
    let security = if scheme == "trojan" { "tls" } else { "none" };
    let stream = stream(&link.query, &host, security)?;
    server(scheme, &link.name, host, port, settings, stream, None)
}

/// v2rayN's form: base64 of a JSON object with its own field names.
fn vmess(body: &str) -> Result<Server, String> {
    let fields: Value = decode_base64(body)
        .and_then(|text| serde_json::from_str(&text).ok())
        .filter(Value::is_object)
        .ok_or_else(|| invalid("Некорректная ссылка VMess."))?;
    let field = |key: &str| scalar(&fields, key);
    let host = host(&field("add").unwrap_or_default())?;
    let port = port(&field("port").unwrap_or_default())?;
    if field("aid").is_some_and(|aid| aid != "0") {
        return Err(invalid("Серверы VMess с alterId не поддерживаются."));
    }
    let network = field("net").unwrap_or_else(|| "tcp".into());
    let mut query = HashMap::new();
    query.insert("type".to_owned(), network.clone());
    let tls = field("tls").as_deref() == Some("tls");
    query.insert("security".into(), if tls { "tls" } else { "none" }.into());
    for key in ["host", "path", "sni", "alpn", "fp"] {
        if let Some(value) = field(key) {
            query.insert(key.into(), value);
        }
    }
    // gRPC keeps its service name in "path" and its mode in "type".
    let (path_key, type_key) = if network == "grpc" {
        ("serviceName", "mode")
    } else {
        ("path", "headerType")
    };
    if let Some(value) = field("path") {
        query.insert(path_key.into(), value);
    }
    if let Some(value) = field("type") {
        query.insert(type_key.into(), value);
    }
    let settings = json!({
        "address": host, "port": port, "id": uuid(&field("id").unwrap_or_default())?,
        "security": field("scy").unwrap_or_else(|| "auto".into()),
    });
    let stream = stream(&query, &host, "none")?;
    let name = field("ps").unwrap_or_default();
    server("vmess", &name, host, port, settings, stream, None)
}

/// SIP002 (`ss://base64(method:password)@host:port`), plain `method:password@`, and the legacy
/// form that base64-encodes the whole `method:password@host:port`.
fn shadowsocks(rest: &str) -> Result<Server, String> {
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let (mut body, suffix) = (rest[..end].to_owned(), &rest[end..]);
    if !body.contains('@') {
        body = decode_base64(&body).unwrap_or_default();
    }
    let link = Link::parse(&format!("ss://{body}{suffix}"))?;
    if link.query.contains_key("plugin") {
        return Err(invalid("Плагины Shadowsocks не поддерживаются."));
    }
    let credential = if link.user.contains(':') {
        link.user.clone()
    } else {
        decode_base64(&link.user).unwrap_or_default()
    };
    let Some((method, password)) = credential
        .split_once(':')
        .filter(|(method, _)| !method.is_empty())
    else {
        return Err(invalid("Некорректная ссылка Shadowsocks."));
    };
    let method = method.to_ascii_lowercase();
    if !SHADOWSOCKS.contains(&method.as_str()) || password.is_empty() {
        return Err(invalid(
            "Для Shadowsocks нужен поддерживаемый шифр и пароль.",
        ));
    }
    let host = host(&link.host)?;
    let port = port(&link.port)?;
    let settings = json!({"address": host, "port": port, "method": method, "password": password});
    server("ss", &link.name, host, port, settings, Map::new(), None)
}

fn hysteria(text: &str) -> Result<Server, String> {
    let link = Link::parse(text)?;
    let host = host(&link.host)?;
    // "443,20000-30000": the first port dials, and the lot is what udphop hops over.
    let port = port_list(&link.port)?;
    if link.user.is_empty() {
        return Err(invalid("В ссылке Hysteria2 нет пароля."));
    }
    let mut masks = Vec::new();
    match link.value("obfs") {
        None => {}
        Some("salamander") => {
            let Some(password) = link.value("obfs-password") else {
                return Err(invalid("Для salamander нужен obfs-password."));
            };
            masks.push(json!({"type": "salamander", "settings": {"password": password}}));
        }
        Some(_) => return Err(invalid("Эта обфускация Hysteria2 не поддерживается.")),
    }
    let hopping = link.port.contains([',', '-']);
    if let Some(hops) = link
        .value("mport")
        .or(hopping.then_some(link.port.as_str()))
    {
        port_list(hops)?;
        // Zero would hop without pause; Hysteria2's own default is thirty seconds.
        let interval = link
            .value("mportHopInt")
            .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|&value| value > 0)
            .unwrap_or(30);
        masks.push(json!({"type": "udphop", "settings": {
            "mode": "intervalRemote", "remotePorts": hops, "interval": interval,
        }}));
    }
    let mut stream = Map::new();
    stream.insert("network".into(), json!("hysteria"));
    stream.insert("security".into(), json!("tls"));
    stream.insert("tlsSettings".into(), tls(&link.query, &host)?);
    stream.insert(
        "hysteriaSettings".into(),
        json!({"version": 2, "auth": link.user}),
    );
    if !masks.is_empty() {
        stream.insert("finalmask".into(), json!({"udp": masks}));
    }
    let settings = json!({"version": 2, "address": host, "port": port});
    server("hysteria2", &link.name, host, port, settings, stream, None)
}

/// The transport and security of a VLESS, Trojan or VMess link, by the share-link standard's
/// names. Anything not read here never reaches Xray.
fn stream(
    query: &HashMap<String, String>,
    host: &str,
    default_security: &str,
) -> Result<Map<String, Value>, String> {
    let value = |key: &str| value(query, key);
    let mut network = value("type").unwrap_or("tcp").to_ascii_lowercase();
    let security = value("security")
        .unwrap_or(default_security)
        .to_ascii_lowercase();
    let mut stream = Map::new();
    match network.as_str() {
        "tcp" | "raw" => {
            if value("headerType").is_some_and(|header| header != "none") {
                return Err(invalid("Маскировка TCP под HTTP не поддерживается."));
            }
            network = "raw".into();
        }
        "grpc" => {
            let mut grpc = Map::new();
            grpc.insert(
                "serviceName".into(),
                json!(value("serviceName").unwrap_or("")),
            );
            if value("mode") == Some("multi") {
                grpc.insert("multiMode".into(), json!(true));
            }
            // Windows dials a pinned address: without TLS the authority must still name the host.
            let authority = value("authority").map(str::to_owned).or_else(|| {
                (security == "none" && host.parse::<IpAddr>().is_err()).then(|| host.to_owned())
            });
            if let Some(authority) = authority {
                grpc.insert("authority".into(), json!(authority));
            }
            stream.insert("grpcSettings".into(), Value::Object(grpc));
        }
        "ws" | "httpupgrade" | "xhttp" | "splithttp" => {
            if network == "splithttp" {
                network = "xhttp".into();
            }
            let mut transport = Map::new();
            transport.insert("path".into(), json!(value("path").unwrap_or("/")));
            // A pinned dial address must not replace the Host the server expects.
            let virtual_host = match security.as_str() {
                "tls" => tls_name(query, host),
                "reality" => value("sni").unwrap_or(host),
                _ => host,
            };
            transport.insert("host".into(), json!(value("host").unwrap_or(virtual_host)));
            if network == "xhttp" {
                if let Some(mode) = value("mode") {
                    transport.insert("mode".into(), json!(mode));
                }
                if let Some(extra) = value("extra") {
                    let fields: Value =
                        serde_json::from_str(extra)
                            .ok()
                            .filter(Value::is_object)
                            .ok_or_else(|| invalid("Некорректный параметр extra у XHTTP."))?;
                    let mut tuning = xhttp_tuning(&fields);
                    if let Some(download) = fields.get("downloadSettings") {
                        if value("mode") == Some("stream-one") {
                            return Err(invalid(
                                "В режиме stream-one XHTTP использует один сервер.",
                            ));
                        }
                        tuning.insert("downloadSettings".into(), xhttp_download(download)?);
                    }
                    transport.insert("extra".into(), Value::Object(tuning));
                }
            }
            stream.insert(format!("{network}Settings"), Value::Object(transport));
        }
        other => {
            let named = other.len() <= 16 && other.bytes().all(|b| b.is_ascii_alphanumeric());
            return Err(if named {
                format!("Транспорт Xray {other} не поддерживается.")
            } else {
                invalid("Транспорт Xray не поддерживается.")
            });
        }
    }
    stream.insert("network".into(), json!(network));
    match security.as_str() {
        "none" => {}
        "tls" => {
            stream.insert("security".into(), json!("tls"));
            stream.insert("tlsSettings".into(), tls(query, host)?);
        }
        "reality" => {
            let key = value("pbk").or(value("password"));
            let Some(key) = key.filter(|_| ["raw", "xhttp", "grpc"].contains(&network.as_str()))
            else {
                return Err(invalid(
                    "Для REALITY нужны pbk и транспорт tcp, xhttp или grpc.",
                ));
            };
            let mut reality = Map::new();
            reality.insert("serverName".into(), json!(value("sni").unwrap_or(host)));
            reality.insert("fingerprint".into(), json!(value("fp").unwrap_or("chrome")));
            reality.insert("publicKey".into(), json!(key));
            reality.insert("shortId".into(), json!(value("sid").unwrap_or("")));
            reality.insert("spiderX".into(), json!(value("spx").unwrap_or("")));
            if let Some(verify) = value("pqv") {
                reality.insert("mldsa65Verify".into(), json!(verify));
            }
            stream.insert("security".into(), json!("reality"));
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
        _ => return Err(invalid("Защита Xray не поддерживается.")),
    }
    Ok(stream)
}

fn xhttp_tuning(extra: &Value) -> Map<String, Value> {
    let mut clean = Map::new();
    for key in XHTTP_TUNING {
        if let Some(value) = extra.get(*key).filter(|value| {
            value.is_string() || value.is_i64() || value.is_u64() || value.is_boolean()
        }) {
            clean.insert((*key).into(), value.clone());
        }
    }
    for key in ["headers", "xmux"] {
        if let Some(Value::Object(map)) = extra.get(key) {
            let kept: Map<String, Value> = map
                .iter()
                .filter(|(_, value)| {
                    value.is_string() || (key == "xmux" && (value.is_i64() || value.is_u64()))
                })
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            clean.insert(key.into(), Value::Object(kept));
        }
    }
    clean
}

/// The second server a split XHTTP downloads from: an address, its port, XHTTP framing and its
/// own TLS or REALITY, nothing else.
fn xhttp_download(fields: &Value) -> Result<Value, String> {
    let network = scalar(fields, "network").unwrap_or_else(|| "xhttp".into());
    if !fields.is_object() || !["xhttp", "splithttp"].contains(&network.as_str()) {
        return Err(invalid(
            "Для загрузки XHTTP укажите адрес, порт и настройки XHTTP.",
        ));
    }
    let host = host(&scalar(fields, "address").unwrap_or_default())?;
    let port = port(&scalar(fields, "port").unwrap_or_default())?;
    let security = scalar(fields, "security").unwrap_or_else(|| "none".into());
    let empty = Value::Object(Map::new());
    let transport = fields
        .get("xhttpSettings")
        .or(fields.get("splithttpSettings"))
        .filter(|value| value.is_object())
        .unwrap_or(&empty);
    let mut tuning = xhttp_tuning(transport.get("extra").unwrap_or(transport));
    let mut connection = Map::new();
    connection.insert("address".into(), json!(host));
    connection.insert("port".into(), json!(port));
    connection.insert("network".into(), json!("xhttp"));
    connection.insert("security".into(), json!(security));
    let mut server_name = host.clone();
    match security.as_str() {
        "tls" => {
            let source = fields.get("tlsSettings").unwrap_or(&empty);
            let mut tls = copy_text(
                source,
                &[
                    "fingerprint",
                    "verifyPeerCertByName",
                    "pinnedPeerCertSha256",
                ],
            );
            server_name = scalar(source, "serverName").unwrap_or(host);
            tls.insert("serverName".into(), json!(server_name));
            if let Some(Value::Array(alpn)) = source.get("alpn")
                && alpn.iter().all(Value::is_string)
            {
                tls.insert("alpn".into(), Value::Array(alpn.clone()));
            }
            if let Some(ech) = scalar(source, "echConfigList") {
                tls.insert("echConfigList".into(), json!(ech_config(&ech)?));
            }
            verify_certificate(&tls, scalar(source, "allowInsecure").as_deref())?;
            connection.insert("tlsSettings".into(), Value::Object(tls));
        }
        "reality" => {
            let source = fields
                .get("realitySettings")
                .filter(|value| value.is_object());
            let Some(source) = source.filter(|source| {
                scalar(source, "password")
                    .or(scalar(source, "publicKey"))
                    .is_some()
            }) else {
                return Err(invalid(
                    "Для REALITY укажите открытый ключ сервера загрузки XHTTP.",
                ));
            };
            let mut reality = copy_text(
                source,
                &[
                    "fingerprint",
                    "password",
                    "publicKey",
                    "shortId",
                    "spiderX",
                    "mldsa65Verify",
                ],
            );
            server_name = scalar(source, "serverName").unwrap_or(host);
            reality.insert("serverName".into(), json!(server_name));
            connection.insert("realitySettings".into(), Value::Object(reality));
        }
        "none" => {}
        _ => {
            return Err(invalid("Защита сервера загрузки XHTTP не поддерживается."));
        }
    }
    tuning.insert(
        "host".into(),
        json!(scalar(transport, "host").unwrap_or(server_name)),
    );
    tuning.insert(
        "path".into(),
        json!(scalar(transport, "path").unwrap_or_else(|| "/".into())),
    );
    tuning.insert(
        "mode".into(),
        json!(scalar(transport, "mode").unwrap_or_else(|| "auto".into())),
    );
    connection.insert("xhttpSettings".into(), Value::Object(tuning));
    Ok(Value::Object(connection))
}

/// Xray v26 no longer turns certificate checks off: a server that asked for that has to name
/// its certificate instead, or it is refused here with the reason.
fn tls(query: &HashMap<String, String>, host: &str) -> Result<Value, String> {
    let value = |key: &str| value(query, key);
    let mut tls = Map::new();
    tls.insert("serverName".into(), json!(tls_name(query, host)));
    if let Some(fingerprint) = value("fp") {
        tls.insert("fingerprint".into(), json!(fingerprint));
    }
    if let Some(names) = value("vcn") {
        tls.insert("verifyPeerCertByName".into(), json!(names));
    }
    if let Some(ech) = value("ech") {
        tls.insert("echConfigList".into(), json!(ech_config(ech)?));
    }
    if let Some(pin) = value("pcs").or(value("pinSHA256")) {
        tls.insert("pinnedPeerCertSha256".into(), json!(pin));
    }
    if let Some(alpn) = value("alpn") {
        let list: Vec<&str> = alpn.split(',').filter(|item| !item.is_empty()).collect();
        tls.insert("alpn".into(), json!(list));
    }
    verify_certificate(&tls, value("allowInsecure").or(value("insecure")))?;
    Ok(Value::Object(tls))
}

fn tls_name<'a>(query: &'a HashMap<String, String>, host: &'a str) -> &'a str {
    value(query, "sni").or(value(query, "peer")).unwrap_or(host)
}

/// A URI would have the engine look ECH up outside the service's DNS and routes.
fn ech_config(text: &str) -> Result<String, String> {
    STANDARD
        .decode(text)
        .ok()
        .filter(|data| !data.is_empty())
        .map(|data| STANDARD.encode(data))
        .ok_or_else(|| invalid("Для ECH нужна конфигурация Base64 в самой ссылке."))
}

fn verify_certificate(tls: &Map<String, Value>, insecure: Option<&str>) -> Result<(), String> {
    let asked = insecure.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if asked
        && !tls.contains_key("pinnedPeerCertSha256")
        && !tls.contains_key("verifyPeerCertByName")
    {
        return Err(invalid(
            "Сервер просит отключить проверку сертификата. Нужна ссылка с pinSHA256.",
        ));
    }
    Ok(())
}

// MARK: - Full configs

/// A full Xray config, as Happ subscriptions ship them. Its proxy outbound is read like a link,
/// and a fragmenting freedom hop may come along; inbounds, routing, DNS, API and logging are ours.
fn server_from_config(config: &Value, source: String) -> Result<Server, String> {
    let outbounds: Vec<&Value> = config
        .get("outbounds")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter(|item| item.is_object()).collect())
        .unwrap_or_default();
    let kind = |outbound: &Value| -> Option<&'static str> {
        match scalar(outbound, "protocol")?.as_str() {
            "vless" => Some("vless"),
            "vmess" => Some("vmess"),
            "trojan" => Some("trojan"),
            "shadowsocks" => Some("ss"),
            "hysteria" => Some("hysteria2"),
            _ => None,
        }
    };
    let proxies: Vec<&Value> = outbounds
        .iter()
        .copied()
        .filter(|o| kind(o).is_some())
        .collect();
    let Some(proxy) = proxies
        .iter()
        .find(|outbound| scalar(outbound, "tag").as_deref() == Some("proxy"))
        .or(proxies.first())
        .copied()
    else {
        return Err(invalid(
            "В конфиге подписки нет поддерживаемого сервера Xray.",
        ));
    };
    let scheme = kind(proxy).unwrap_or_default();
    let empty = Value::Object(Map::new());
    let settings = proxy
        .get("settings")
        .filter(|v| v.is_object())
        .unwrap_or(&empty);
    let list = if matches!(scheme, "vmess" | "vless") {
        "vnext"
    } else {
        "servers"
    };
    let target = single(settings, list)?;
    let user = single(target, "users")?;
    let host = host(&scalar(target, "address").unwrap_or_default())?;
    let port = port(&scalar(target, "port").unwrap_or_default())?;
    let label = scalar(config, "remarks").unwrap_or_default();
    let input = proxy
        .get("streamSettings")
        .filter(|v| v.is_object())
        .unwrap_or(&empty);
    if proxy.get("proxySettings").is_some() || input.get("finalmask").is_some() {
        return Err(invalid(
            "Цепочки и маски транспорта в JSON-подписках Xray не поддерживаются.",
        ));
    }
    let dialer = input
        .get("sockopt")
        .and_then(|options| scalar(options, "dialerProxy"));
    let fragment = dialer.map(|tag| fragment(&outbounds, &tag)).transpose()?;

    if scheme == "hysteria2" {
        let hysteria = input.get("hysteriaSettings").unwrap_or(&empty);
        let auth = scalar(hysteria, "auth");
        let valid = fragment.is_none()
            && scalar(hysteria, "version").as_deref() == Some("2")
            && scalar(input, "network").as_deref() == Some("hysteria")
            && scalar(input, "security").as_deref() == Some("tls");
        let Some(auth) = auth.filter(|_| valid) else {
            return Err(invalid("В подписке нужен сервер Hysteria2 с TLS."));
        };
        let mut stream = Map::new();
        stream.insert("network".into(), json!("hysteria"));
        stream.insert("security".into(), json!("tls"));
        stream.insert("tlsSettings".into(), tls(&config_tls(input), &host)?);
        stream.insert(
            "hysteriaSettings".into(),
            json!({"version": 2, "auth": auth}),
        );
        let settings = json!({"version": 2, "address": host, "port": port});
        return server(scheme, &label, host, port, settings, stream, None)
            .map(|server| Server { source, ..server });
    }

    let mut client = json!({"address": host, "port": port});
    match scheme {
        "vless" | "vmess" => {
            client["id"] = json!(uuid(&scalar(user, "id").unwrap_or_default())?);
            if scheme == "vless" {
                client["encryption"] =
                    json!(scalar(user, "encryption").unwrap_or_else(|| "none".into()));
                if let Some(flow) = scalar(user, "flow") {
                    client["flow"] = json!(flow);
                }
            } else {
                if scalar(user, "alterId").is_some_and(|aid| aid != "0") {
                    return Err(invalid("Серверы VMess с alterId не поддерживаются."));
                }
                client["security"] =
                    json!(scalar(user, "security").unwrap_or_else(|| "auto".into()));
            }
        }
        _ => {
            let Some(password) = scalar(target, "password") else {
                return Err(invalid("В конфиге подписки Xray нет пароля."));
            };
            client["password"] = json!(password);
            if scheme == "ss" {
                let method = scalar(target, "method")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !SHADOWSOCKS.contains(&method.as_str()) {
                    return Err(invalid("Для Shadowsocks нужен поддерживаемый шифр."));
                }
                client["method"] = json!(method);
            }
        }
    }
    let stream = if scheme == "ss" {
        Map::new()
    } else {
        stream(&config_stream(input), &host, "none")?
    };
    server(scheme, &label, host, port, client, stream, fragment)
        .map(|server| Server { source, ..server })
}

/// Only packet fragmentation can come along: no other endpoint and no dialer of the provider's.
fn fragment(outbounds: &[&Value], tag: &str) -> Result<Map<String, Value>, String> {
    let hops: Vec<&&Value> = outbounds
        .iter()
        .filter(|outbound| scalar(outbound, "tag").as_deref() == Some(tag))
        .collect();
    let [hop] = hops[..] else {
        return Err(invalid(
            "Цепочки прокси из JSON-подписок Xray не поддерживаются.",
        ));
    };
    if scalar(hop, "protocol").as_deref() != Some("freedom") {
        return Err(invalid(
            "Цепочки прокси из JSON-подписок Xray не поддерживаются.",
        ));
    }
    let settings = hop.get("settings");
    let input = settings.and_then(|settings| settings.get("fragment"));
    let stream = hop.get("streamSettings");
    let dialer = stream
        .and_then(|stream| stream.get("sockopt"))
        .and_then(|options| options.get("dialerProxy"))
        .is_some();
    let other_stream = stream
        .and_then(Value::as_object)
        .is_some_and(|stream| stream.keys().any(|key| key != "sockopt"));
    let bent = settings.is_some_and(|settings| {
        settings.get("redirect").is_some() || settings.get("noises").is_some()
    });
    match input {
        Some(input)
            if input.is_object()
                && !bent
                && hop.get("proxySettings").is_none()
                && !dialer
                && !other_stream =>
        {
            Ok(copy_text(
                input,
                &["packets", "length", "interval", "maxSplit"],
            ))
        }
        _ => Err(invalid(
            "Выход freedom из JSON-подписки Xray должен только фрагментировать пакеты.",
        )),
    }
}

/// The config's transport, put into a link's terms so one reader checks both.
fn config_stream(input: &Value) -> HashMap<String, String> {
    let network = scalar(input, "network").unwrap_or_else(|| "tcp".into());
    let security = scalar(input, "security").unwrap_or_else(|| "none".into());
    let mut query = if security == "tls" {
        config_tls(input)
    } else {
        HashMap::new()
    };
    query.insert("type".into(), network.clone());
    query.insert("security".into(), security.clone());
    let mut put = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            query.insert(key.into(), value);
        }
    };
    let empty = Value::Object(Map::new());
    if security == "reality" {
        let reality = input.get("realitySettings").unwrap_or(&empty);
        put("sni", scalar(reality, "serverName"));
        put("fp", scalar(reality, "fingerprint"));
        put(
            "pbk",
            scalar(reality, "publicKey").or(scalar(reality, "password")),
        );
        put("sid", scalar(reality, "shortId"));
        put("spx", scalar(reality, "spiderX"));
        put("pqv", scalar(reality, "mldsa65Verify"));
    }
    let transport = input.get(&format!("{network}Settings")).unwrap_or(&empty);
    match network.as_str() {
        "tcp" | "raw" => {
            let transport = input
                .get("rawSettings")
                .or(input.get("tcpSettings"))
                .unwrap_or(transport);
            put(
                "headerType",
                scalar(transport.get("header").unwrap_or(transport), "type"),
            );
        }
        "grpc" => {
            put("serviceName", scalar(transport, "serviceName"));
            put("authority", scalar(transport, "authority"));
            if transport.get("multiMode") == Some(&Value::Bool(true)) {
                put("mode", Some("multi".into()));
            }
        }
        "ws" | "httpupgrade" | "xhttp" | "splithttp" => {
            put("path", scalar(transport, "path"));
            let headers = transport.get("headers").unwrap_or(&empty);
            put(
                "host",
                scalar(transport, "host")
                    .or(scalar(headers, "Host"))
                    .or(scalar(headers, "host")),
            );
            put("mode", scalar(transport, "mode"));
            if matches!(network.as_str(), "xhttp" | "splithttp")
                && let Some(extra) = transport.get("extra").filter(|extra| extra.is_object())
            {
                put("extra", Some(extra.to_string()));
            }
        }
        _ => {}
    }
    query
}

fn config_tls(input: &Value) -> HashMap<String, String> {
    let empty = Value::Object(Map::new());
    let tls = input.get("tlsSettings").unwrap_or(&empty);
    let mut query = HashMap::new();
    for (key, name) in [
        ("sni", "serverName"),
        ("fp", "fingerprint"),
        ("vcn", "verifyPeerCertByName"),
        ("pcs", "pinnedPeerCertSha256"),
        ("ech", "echConfigList"),
        ("allowInsecure", "allowInsecure"),
    ] {
        if let Some(value) = scalar(tls, name) {
            query.insert(key.to_owned(), value);
        }
    }
    if let Some(Value::Array(alpn)) = tls.get("alpn") {
        let list: Vec<&str> = alpn.iter().filter_map(Value::as_str).collect();
        query.insert("alpn".into(), list.join(","));
    }
    query
}

/// `vnext` or `servers` with its one entry, or the flat form that has none.
fn single<'a>(source: &'a Value, key: &str) -> Result<&'a Value, String> {
    let Some(entries) = source.get(key) else {
        return Ok(source);
    };
    match entries.as_array().map(Vec::as_slice) {
        Some([entry]) if entry.is_object() => Ok(entry),
        _ => Err(invalid(
            "Одна запись JSON-подписки должна описывать один сервер Xray.",
        )),
    }
}

// MARK: - Pieces

fn server(
    scheme: &str,
    name: &str,
    host: String,
    port: u16,
    settings: Value,
    stream: Map<String, Value>,
    fragment: Option<Map<String, Value>>,
) -> Result<Server, String> {
    let (protocol, title) = match scheme {
        "vless" => ("vless", "VLESS"),
        "vmess" => ("vmess", "VMess"),
        "trojan" => ("trojan", "Trojan"),
        "ss" => ("shadowsocks", "Shadowsocks"),
        _ => ("hysteria", "Hysteria2"),
    };
    let download_host = stream
        .get("xhttpSettings")
        .and_then(|transport| transport.get("extra"))
        .and_then(|extra| extra.get("downloadSettings"))
        .and_then(|download| download.get("address"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut stream = stream;
    let mut outbounds = Vec::new();
    if fragment.is_some() {
        stream.insert("sockopt".into(), json!({"dialerProxy": "fragment"}));
    }
    outbounds.push(json!({
        "tag": "proxy", "protocol": protocol, "settings": settings, "streamSettings": stream,
    }));
    if let Some(fragment) = fragment {
        outbounds.push(json!({
            "tag": "fragment", "protocol": "freedom", "settings": {"fragment": fragment},
        }));
    }
    let endpoint = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let label: String = name.chars().filter(|ch| !ch.is_control()).collect();
    let label: String = label.trim().chars().take(NAME).collect();
    Ok(Server {
        name: if label.trim().is_empty() {
            endpoint
        } else {
            label.trim().to_owned()
        },
        protocol: protocol.into(),
        title: title.into(),
        host,
        port,
        outbounds: Value::Array(outbounds).to_string(),
        download_host,
        source: String::new(),
    })
}

/// `scheme://user@host:port/path?query#name`, split by hand: a URL parser rejects the port lists
/// Hysteria2 links carry ("443,20000-30000").
struct Link {
    user: String,
    host: String,
    port: String,
    query: HashMap<String, String>,
    name: String,
}

impl Link {
    fn parse(text: &str) -> Result<Self, String> {
        let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
        let (rest, name) = match rest.split_once('#') {
            Some((rest, name)) => (rest, percent_decoded(name)),
            None => (rest, String::new()),
        };
        let mut query = HashMap::new();
        let rest = match rest.split_once('?') {
            Some((rest, pairs)) => {
                for pair in pairs.split('&') {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    if !key.is_empty() && !query.contains_key(key) {
                        query.insert(key.to_owned(), percent_decoded(value));
                    }
                }
                rest
            }
            None => rest,
        };
        let Some(at) = rest.rfind('@') else {
            return Err(invalid("В ссылке Xray нет учётных данных."));
        };
        let user = percent_decoded(&rest[..at]);
        let address = rest[at + 1..].split('/').next().unwrap_or_default();
        let (host, port) = if let Some(inner) = address.strip_prefix('[') {
            let Some((host, after)) = inner.split_once(']') else {
                return Err(invalid("В ссылке Xray нет порта сервера."));
            };
            let Some(port) = after.strip_prefix(':') else {
                return Err(invalid("В ссылке Xray нет порта сервера."));
            };
            (host, port)
        } else {
            match address.rfind(':') {
                Some(colon) if colon > 0 => (&address[..colon], &address[colon + 1..]),
                _ => return Err(invalid("В ссылке Xray нет порта сервера.")),
            }
        };
        Ok(Self {
            user,
            host: host.to_owned(),
            port: port.to_owned(),
            query,
            name,
        })
    }

    fn value(&self, key: &str) -> Option<&str> {
        value(&self.query, key)
    }
}

fn value<'a>(query: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    query
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

/// A string, a whole number or a flag of a JSON object as text; empty is nothing.
fn scalar(source: &Value, key: &str) -> Option<String> {
    let text = match source.get(key)? {
        Value::String(text) => text.clone(),
        Value::Number(number) if number.is_i64() || number.is_u64() => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

fn copy_text(source: &Value, names: &[&str]) -> Map<String, Value> {
    names
        .iter()
        .filter_map(|name| scalar(source, name).map(|value| ((*name).to_owned(), json!(value))))
        .collect()
}

fn host(raw: &str) -> Result<String, String> {
    // Scoped IPv6 ("fe80::1%en0") does not parse here, and should not: it names a local link.
    if let Ok(address) = raw.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    if raw.contains('*') {
        return Err(invalid("Некорректный адрес сервера Xray."));
    }
    normalize_domain(raw).ok_or_else(|| invalid("Некорректный адрес сервера Xray."))
}

fn port(raw: &str) -> Result<u16, String> {
    let valid = !raw.is_empty() && raw.len() <= 5 && raw.bytes().all(|b| b.is_ascii_digit());
    valid
        .then(|| raw.parse::<u32>().ok())
        .flatten()
        .filter(|port| (1..=65_535).contains(port))
        .map(|port| port as u16)
        .ok_or_else(|| invalid("Некорректный порт сервера Xray."))
}

fn port_list(text: &str) -> Result<u16, String> {
    let mut first = None;
    for entry in text.split(',') {
        let bounds: Vec<&str> = entry.split('-').collect();
        let start = port(bounds[0])?;
        let ordered = match bounds[..] {
            [_] => true,
            [_, end] => port(end)? >= start,
            _ => false,
        };
        if !ordered {
            return Err(invalid("Некорректный список портов Hysteria2."));
        }
        first.get_or_insert(start);
    }
    first.ok_or_else(|| invalid("Некорректный список портов Hysteria2."))
}

fn uuid(text: &str) -> Result<String, String> {
    let groups: Vec<&str> = text.split('-').collect();
    let sizes = [8, 4, 4, 4, 12];
    let valid = groups.len() == 5
        && groups.iter().zip(sizes).all(|(group, size)| {
            group.len() == size && group.bytes().all(|b| b.is_ascii_hexdigit())
        });
    valid
        .then(|| text.to_owned())
        .ok_or_else(|| invalid("Некорректный UUID в ссылке Xray."))
}

fn percent_decoded(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (hex(index + 1), hex(index + 2))
        {
            out.push((high * 16 + low) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

fn trimmed(text: &str) -> &str {
    text.trim().trim_start_matches('\u{feff}').trim()
}

fn is_json(body: &str) -> bool {
    body.starts_with('[') || body.starts_with('{')
}

/// Standard or URL-safe, with or without padding: subscriptions use all four.
fn decode_base64(text: &str) -> Option<String> {
    let value: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '=')
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let lenient = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    String::from_utf8(lenient.decode(value).ok()?).ok()
}

/// "base64:0J/RgNC+…" or plain text, without control characters, cut to what fits.
fn header_text(raw: &str, limit: usize, lines: bool) -> Option<String> {
    let text = match raw.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("base64:") => decode_base64(&raw[7..])?,
        _ => raw.to_owned(),
    };
    let clean: String = text
        .chars()
        .filter(|ch| !ch.is_control() || (lines && *ch == '\n'))
        .collect();
    let cut: String = clean.trim().chars().take(limit).collect();
    let cut = cut.trim();
    (!cut.is_empty()).then(|| cut.to_owned())
}

/// Only a web page: a link a provider sends must not open anything else or carry a login.
fn web_page(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.len() > 512
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let lowered = value.to_ascii_lowercase();
    let rest = lowered
        .strip_prefix("https://")
        .or(lowered.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or_default()
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    (!host.is_empty() && !authority.contains('@')).then(|| value.to_owned())
}
