//! One entry point for every platform: an operation name and JSON in, JSON out. Each reply is
//! `{"ok": …}` or `{"error": "text for the user"}`.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::network::{Network, layout};
use crate::settings::Settings;
use crate::{legacy, openvpn, rules, settings, transfer, version, wireguard, xray};

#[derive(Deserialize)]
struct Text {
    text: String,
}

#[derive(Deserialize)]
struct Import {
    settings: Settings,
    text: String,
}

#[derive(Deserialize)]
struct Layout {
    #[serde(default)]
    exceptions: Vec<String>,
    lanes: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct Fetched {
    body: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Versions {
    candidate: String,
    installed: String,
}

const MALFORMED: &str = "Ядро Коммутатора получило повреждённый запрос.";

fn input<T: for<'a> Deserialize<'a>>(value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|_| MALFORMED.into())
}

fn networks(values: &[String]) -> Result<Vec<Network>, String> {
    values
        .iter()
        .map(|value| Network::parse(value).ok_or_else(|| MALFORMED.to_owned()))
        .collect()
}

fn dispatch(operation: &str, value: Value) -> Result<Value, String> {
    Ok(match operation {
        "defaults" => json!(settings::defaults()),
        "parse_rules" => json!(rules::parse(&input::<Text>(value)?.text)?),
        "normalize_domain" => json!(rules::normalize_domain(&input::<Text>(value)?.text)),
        "apply_draft" => json!(settings::apply(&input(value)?)?),
        "export_routes" => json!(transfer::export(&input(value)?)?),
        "import_routes" => {
            let request: Import = input(value)?;
            json!(transfer::import(&request.settings, &request.text)?)
        }
        "layout_networks" => {
            let request: Layout = input(value)?;
            let lanes = request
                .lanes
                .iter()
                .map(|lane| networks(lane))
                .collect::<Result<Vec<_>, _>>()?;
            let laid: Vec<_> = layout(&networks(&request.exceptions)?, &lanes)
                .into_iter()
                .map(|(network, lane)| json!({"network": network.to_string(), "lane": lane}))
                .collect();
            json!(laid)
        }
        "version_newer" => {
            let request: Versions = input(value)?;
            json!(version::is_newer(&request.candidate, &request.installed))
        }
        "read_macos_settings" => json!(legacy::read(&value)?),
        "parse_openvpn" => json!(openvpn::parse(&input::<Text>(value)?.text)?),
        "openvpn_push" => json!(openvpn::pushed(&input::<Text>(value)?.text)),
        "parse_wireguard" => json!(wireguard::parse(&input::<Text>(value)?.text)?),
        "unpack_vpn_link" => json!(wireguard::unpack_link(&input::<Text>(value)?.text)?),
        "parse_xray_link" => json!(xray::link(&input::<Text>(value)?.text)?),
        "parse_xray" => json!(xray::servers(&input::<Text>(value)?.text)?),
        "xray_subscription" => {
            let fetched: Fetched = input(value)?;
            json!(xray::subscription(&fetched.body, &fetched.headers)?)
        }
        "match_xray_servers" => json!(xray::match_servers(&input(value)?)),
        _ => return Err(MALFORMED.into()),
    })
}

pub fn call(operation: &str, input: &str) -> String {
    let value = if input.trim().is_empty() {
        Ok(Value::Null)
    } else {
        serde_json::from_str(input).map_err(|_| MALFORMED.to_owned())
    };
    let reply = match value.and_then(|value| dispatch(operation, value)) {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "error": error }),
    };
    reply.to_string()
}
