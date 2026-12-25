//! Makes log lines safe to hand to whoever helps with a problem, on both systems.
//!
//! A log has to name what it talks about: a handshake that never completes is explainable only
//! if the same server stays recognisable across the route, the firewall and the engine's own
//! lines. So identities are not dropped but given stable aliases: one address is always the
//! same «адрес#2». The caller keeps the alias table between lines and passes it back.
//!
//! Names are replaced only where they were registered (VPN servers, a subscription's host).
//! Guessing hostnames by their shape would rename the app's own identifiers, "com.vpnrouter",
//! "openvpn.conf", for nothing. The names the user's machine resolves never reach a log.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

const HIDDEN: &str = "<скрыто>";

#[derive(Deserialize, Debug, Default)]
pub struct Request {
    /// Registered server names.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Value → alias, as the last call left it.
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    pub lines: Vec<String>,
    /// Temporary Windows diagnostics: retain only the explicit ip= fields.
    #[serde(default)]
    pub keep_diagnostic_ips: bool,
}

#[derive(Serialize, Debug)]
pub struct Redacted {
    pub lines: Vec<String>,
    pub aliases: BTreeMap<String, String>,
}

pub fn redact(request: Request) -> Redacted {
    let mut hosts: Vec<String> = request
        .hosts
        .iter()
        .map(|host| host.trim().to_lowercase())
        .filter(|host| host.contains('.') && host.parse::<IpAddr>().is_err())
        .collect();
    hosts.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()).then(a.cmp(b)));
    hosts.dedup();
    let mut aliases = request.aliases;
    let lines = request
        .lines
        .iter()
        .map(|line| redact_line(line, &hosts, &mut aliases, request.keep_diagnostic_ips))
        .collect();
    Redacted { lines, aliases }
}

fn redact_line(
    line: &str,
    hosts: &[String],
    aliases: &mut BTreeMap<String, String>,
    keep_ips: bool,
) -> String {
    let mut text: Vec<char> = line.chars().collect();
    text = splice(&text, emails(&text), |_| Some(HIDDEN.into()));
    text = splice(&text, fields(&text), |_| Some(HIDDEN.into()));
    // Longest first: a.b.example must not be half-replaced by b.example.
    for host in hosts {
        let needle: Vec<char> = host.chars().collect();
        let found = occurrences(&text, &needle);
        if !found.is_empty() {
            let alias = alias(aliases, host, "хост");
            text = splice(&text, found, |_| Some(alias.clone()));
        }
    }
    let filtered = |text: &[char], mut spans: Vec<(usize, usize)>| {
        if keep_ips {
            spans.retain(|&(start, _)| !text[..start].ends_with(&[' ', 'i', 'p', '=']));
        }
        spans
    };
    text = splice(&text, filtered(&text, ipv6(&text)), |token| {
        let address: Ipv6Addr = token.parse().ok()?;
        (!kept(IpAddr::V6(address))).then(|| alias(aliases, &address.to_string(), "адрес"))
    });
    text = splice(&text, filtered(&text, ipv4(&text)), |token| {
        let address: Ipv4Addr = token.parse().ok()?;
        (!kept(IpAddr::V4(address))).then(|| alias(aliases, &address.to_string(), "адрес"))
    });
    text = splice(&text, keys(&text), |token| {
        Some(token.chars().take(4).collect::<String>() + "…")
    });
    text.into_iter().collect()
}

fn alias(aliases: &mut BTreeMap<String, String>, value: &str, kind: &str) -> String {
    if let Some(existing) = aliases.get(value) {
        return existing.clone();
    }
    let prefix = format!("{kind}#");
    let next = aliases
        .values()
        .filter(|alias| alias.starts_with(&prefix))
        .count()
        + 1;
    let alias = format!("{prefix}{next}");
    aliases.insert(value.to_owned(), alias.clone());
    alias
}

/// Addresses that identify nobody and carry the diagnosis: the local network, the tunnels'
/// own ends, loopback, and the netmasks OpenVPN prints next to every pushed route.
fn kept(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let value = u32::from(address);
            let [a, b, ..] = address.octets();
            // A contiguous run of ones: "255.255.255.0" is a mask, "255.8.29.117" is a host.
            let mask = value == 0 || (!value).wrapping_add(1) & !value == 0;
            mask || matches!(
                (a, b),
                (0 | 10 | 127, _)
                    | (169, 254)
                    | (192, 168)
                    | (172, 16..=31)
                    | (100, 64..=127)
                    | (224..=255, _)
            )
        }
        IpAddr::V6(address) => {
            let bytes = address.octets();
            address.is_unspecified()
                || address.is_loopback()
                || bytes[0] == 0xff
                || bytes[0] & 0xfe == 0xfc
                || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
        }
    }
}

/// Rewrites each span; a transform returning nothing leaves that span as it was.
fn splice(
    text: &[char],
    spans: Vec<(usize, usize)>,
    mut transform: impl FnMut(&str) -> Option<String>,
) -> Vec<char> {
    let mut result = Vec::with_capacity(text.len());
    let mut at = 0;
    for (start, end) in spans {
        let token: String = text[start..end].iter().collect();
        result.extend_from_slice(&text[at..start]);
        match transform(&token) {
            Some(replacement) => result.extend(replacement.chars()),
            None => result.extend_from_slice(&text[start..end]),
        }
        at = end;
    }
    result.extend_from_slice(&text[at..]);
    result
}

fn word(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn boundary_before(text: &[char], at: usize) -> bool {
    at == 0 || !word(text[at - 1])
}

fn run(text: &[char], from: usize, allowed: impl Fn(char) -> bool) -> usize {
    let mut end = from;
    while end < text.len() && allowed(text[end]) {
        end += 1;
    }
    end
}

/// `local@domain.tld`, the domain ending in two or more letters.
fn emails(text: &[char]) -> Vec<(usize, usize)> {
    let local = |ch: char| ch.is_ascii_alphanumeric() || "._%+-".contains(ch);
    let domain = |ch: char| ch.is_ascii_alphanumeric() || ".-".contains(ch);
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for at in 0..text.len() {
        if text[at] != '@' || spans.last().is_some_and(|&(_, end)| at < end) {
            continue;
        }
        let mut start = at;
        while start > spans.last().map_or(0, |&(_, end)| end) && local(text[start - 1]) {
            start -= 1;
        }
        let limit = run(text, at + 1, domain);
        // The longest part of the domain run that ends in ".letters".
        let end = (at + 1..=limit).rev().find(|&end| {
            let tld = text[at + 1..end]
                .iter()
                .rev()
                .take_while(|ch| ch.is_ascii_alphabetic())
                .count();
            tld >= 2 && end - tld >= at + 3 && text[end - tld - 1] == '.'
        });
        if let Some(end) = end.filter(|_| start < at) {
            spans.push((start, end));
        }
    }
    spans
}

/// The values of certificate subjects and of the identities OpenVPN echoes through its
/// management channel: whose certificate it is, and which servers a profile names.
fn fields(text: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if !word(text[at]) || !boundary_before(text, at) {
            at += 1;
            continue;
        }
        let end = run(text, at, word);
        let key: String = text[at..end].iter().collect::<String>().to_lowercase();
        if end < text.len() && text[end] == '=' && subject_key(&key) {
            let value_end = run(text, end + 1, |ch| ch != ',' && ch != '\n');
            spans.push((end + 1, value_end));
            at = value_end;
        } else {
            at = end;
        }
    }
    spans
}

fn subject_key(key: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if [
        "emailaddress",
        "common_name",
        "cn",
        "ou",
        "o",
        "st",
        "l",
        "name",
    ]
    .contains(&key)
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("tls_id_") {
        return digits(rest);
    }
    if let Some(rest) = key.strip_prefix("remote_") {
        return digits(rest);
    }
    if key.starts_with("tls_digest") {
        return true;
    }
    if let Some(rest) = key.strip_prefix("x509_")
        && let Some((number, field)) = rest.split_once('_')
    {
        return digits(number)
            && !field.is_empty()
            && field.bytes().all(|b| b.is_ascii_alphabetic());
    }
    false
}

/// Every place `needle` occurs, ignoring ASCII case.
fn occurrences(text: &[char], needle: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut at = 0;
    while !needle.is_empty() && at + needle.len() <= text.len() {
        let same = text[at..at + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase());
        if same {
            spans.push((at, at + needle.len()));
            at += needle.len();
        } else {
            at += 1;
        }
    }
    spans
}

/// Runs of hex digits and two to seven colons, standing apart from other letters, digits and
/// colons; the caller keeps only the ones that parse.
fn ipv6(text: &[char]) -> Vec<(usize, usize)> {
    let piece = |ch: char| ch.is_ascii_hexdigit() || ch == ':';
    let apart = |ch: char| ch.is_ascii_alphanumeric() || ch == ':';
    let mut spans = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if !piece(text[at]) || (at > 0 && apart(text[at - 1])) {
            at += 1;
            continue;
        }
        let end = run(text, at, piece);
        let token: String = text[at..end].iter().collect();
        let colons = token.matches(':').count();
        let groups = token.split(':').all(|group| group.len() <= 4);
        if (2..=7).contains(&colons) && groups && (end == text.len() || !apart(text[end])) {
            spans.push((at, end));
        }
        at = end;
    }
    spans
}

/// Four groups of one to three digits joined by dots, standing as a word of their own.
fn ipv4(text: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut at = 0;
    'scan: while at < text.len() {
        if !text[at].is_ascii_digit() || !boundary_before(text, at) {
            at += 1;
            continue;
        }
        let mut end = at;
        for group in 0..4 {
            let digits = run(text, end, |ch| ch.is_ascii_digit());
            if digits == end || digits - end > 3 {
                at = digits.max(at + 1);
                continue 'scan;
            }
            end = digits;
            if group < 3 {
                if end + 1 < text.len() && text[end] == '.' && text[end + 1].is_ascii_digit() {
                    end += 1;
                } else {
                    at = end.max(at + 1);
                    continue 'scan;
                }
            }
        }
        if end == text.len() || !word(text[end]) {
            spans.push((at, end));
        }
        at = end;
    }
    spans
}

/// A WireGuard or TLS key: base64 long enough that nothing else looks like it.
fn keys(text: &[char]) -> Vec<(usize, usize)> {
    let piece = |ch: char| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/';
    let mut spans = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if !piece(text[at]) {
            at += 1;
            continue;
        }
        let end = run(text, at, piece);
        if end - at >= 42 && boundary_before(text, at) {
            let padded = run(text, end, |ch| ch == '=').min(end + 2);
            spans.push((at, padded));
            at = padded;
        } else {
            at = end;
        }
    }
    spans
}
