use std::net::IpAddr;

use serde::Serialize;

use crate::network::Network;

/// All directions together; each rule is a DNS suffix or a route the service keeps up to date.
pub const RULE_LIMIT: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Domain,
    Ip,
    Cidr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub kind: Kind,
    /// As the user wrote it, a link already reduced to its site.
    pub value: String,
    /// What policy uses: the ASCII form of a domain, or `address/prefix` of a network.
    pub normalized: String,
    /// 4 or 6 for addresses and networks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<u8>,
}

/// Line breaks a pasted text may use, besides the usual ones.
pub const NEWLINES: [char; 7] = [
    '\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}',
];

/// A link copied from the browser stands for its site:
/// `https://cloudflare.com/cdn-cgi/trace` → `cloudflare.com`.
pub fn site(value: &str) -> &str {
    let Some((scheme, rest)) = value.split_once("://") else {
        return value;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    if scheme.is_empty() || host.is_empty() || host.contains(char::is_whitespace) {
        return value;
    }
    host
}

/// The lowercase ASCII form of a site name, or nothing if it is not one. `*.` and dots at the
/// ends are dropped: `.ru` stands for everything under ru.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_lowercase();
    let value = lowered
        .strip_prefix("*.")
        .unwrap_or(&lowered)
        .trim_matches('.');
    if value.is_empty() || value.chars().count() > 253 || value.contains('/') {
        return None;
    }
    let ascii = idna::domain_to_ascii(value).ok()?;
    let valid_labels = ascii.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    });
    let valid_bytes = ascii
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    // Digits and dots alone are a mistyped address, not a site.
    let numeric = ascii.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    (ascii.len() <= 253 && valid_labels && valid_bytes && !numeric).then_some(ascii)
}

/// One line of a direction's list. Empty lines are no rule.
pub fn parse_line(raw: &str) -> Result<Option<Rule>, String> {
    let value = site(raw.trim()).trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.contains('/') {
        if let Some(network) = Network::parse(value) {
            // A /0 or a /1 half is the default route spelled as a range: it would take over the
            // system's own route and collide with the VPN engines that split it the same way.
            if network.prefix <= 1 {
                return Err(format!(
                    "Сеть {value} охватывает весь интернет: вместо неё отметьте у направления «Для остального трафика»"
                ));
            }
            return Ok(Some(Rule {
                kind: Kind::Cidr,
                value: value.into(),
                normalized: network.to_string(),
                family: Some(family(network.address)),
            }));
        }
    } else if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(Some(Rule {
            kind: Kind::Ip,
            value: value.into(),
            normalized: Network::parse(value).unwrap().to_string(),
            family: Some(family(address)),
        }));
    }
    normalize_domain(value)
        .map(|domain| {
            Some(Rule {
                kind: Kind::Domain,
                value: value.into(),
                normalized: domain,
                family: None,
            })
        })
        .ok_or_else(|| {
            format!(
                "Не понимаю строку «{value}»: нужен сайт (site.org), IP-адрес (192.168.1.10) или диапазон (10.0.0.0/8)"
            )
        })
}

#[derive(Serialize)]
pub struct SiteRule {
    pub host: String,
    pub kind: Kind,
    /// The matching line, so a saved disabled rule can be enabled in place.
    pub existing: Option<usize>,
}

/// A checked host is a single address or full site name, never a link or a range.
pub fn site_rule(host: &str, text: &str) -> Result<SiteRule, String> {
    let host = host.trim();
    let (host, kind, normalized) = if let Ok(ip) = host.parse::<IpAddr>() {
        (
            ip.to_string(),
            Kind::Ip,
            Network::parse(host).unwrap().to_string(),
        )
    } else {
        let domain = normalize_domain(host)
            .filter(|name| name.contains('.'))
            .ok_or("Укажите полное имя сайта или IP-адрес.")?;
        (domain.clone(), Kind::Domain, domain)
    };
    // Other lines in the editor may still be incomplete.
    let existing = text.split(NEWLINES).position(
        |line| matches!(parse_line(line), Ok(Some(rule)) if rule.normalized == normalized),
    );
    Ok(SiteRule {
        host,
        kind,
        existing,
    })
}

/// A direction's list, one rule a line; the first line that is not a rule is the error.
pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    text.split(NEWLINES)
        .filter_map(|line| parse_line(line).transpose())
        .collect()
}

/// The list as it is kept: one rule a line, links reduced to their sites, spelling kept.
pub fn canonical(rules: &[Rule]) -> String {
    rules
        .iter()
        .map(|rule| rule.value.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn family(address: IpAddr) -> u8 {
    if address.is_ipv4() { 4 } else { 6 }
}
