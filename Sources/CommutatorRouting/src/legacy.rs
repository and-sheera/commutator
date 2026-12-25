//! Settings the macOS service saved in `state.json`, including those from before directions.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::settings::{Direction, Exit, Settings, legacy, zones};

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn flag(values: &Value, key: &str, default: bool) -> bool {
    values[key].as_bool().unwrap_or(default)
}

/// Swift writes UUIDs in upper case; the core keeps them in lower case like Windows does.
fn id(value: &Value) -> Option<String> {
    value.as_str().map(str::to_lowercase)
}

/// Swift encodes `.direct` as `{"direct":{}}` and `.vpn(id)` as `{"vpn":{"_0":"…"}}`.
fn exit(path: &Value) -> Result<Exit, String> {
    if path.get("direct").is_some() {
        Ok(Exit::Direct)
    } else if path.get("unset").is_some() {
        Ok(Exit::Unset)
    } else {
        id(&path["vpn"]["_0"])
            .map(Exit::Vpn)
            .ok_or_else(|| "Не удалось прочитать VPN направления".into())
    }
}

#[derive(Serialize)]
struct SavedRule {
    value: String,
    enabled: bool,
}

/// Only the Mac saves individual switches. The ordinary text is safe to
/// classify on its own, while Swift can restore the full list in order.
#[derive(Serialize)]
pub struct MacSettings {
    #[serde(flatten)]
    pub settings: Settings,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    saved_rules: BTreeMap<String, Vec<SavedRule>>,
}

fn saved_list(rules: &Value, keep: impl Fn(&Value) -> bool) -> Vec<SavedRule> {
    rules
        .as_array()
        .into_iter()
        .flatten()
        .filter(|rule| keep(rule))
        .filter_map(|rule| {
            Some(SavedRule {
                value: text(&rule["value"])?,
                enabled: flag(rule, "enabled", true),
            })
        })
        .collect()
}

pub fn read(saved: &Value) -> Result<MacSettings, String> {
    let mut saved_rules = BTreeMap::new();
    let mut active_rules = |id: &str, list: Vec<SavedRule>| {
        let active: Vec<_> = list
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| rule.value.as_str())
            .collect();
        let text = active.join("\n");
        if active.len() != list.len() {
            saved_rules.insert(id.to_owned(), list);
        }
        text
    };
    let mut settings = Settings {
        launch_at_login: flag(saved, "launchAtLogin", false),
        watch_traffic: flag(saved, "watchTraffic", false),
        subscription_user_agent: text(&saved["subscriptionUserAgent"]),
        ..Settings::default()
    };
    if let Some(directions) = saved["directions"].as_array() {
        for direction in directions {
            let id = id(&direction["id"]).ok_or("Не удалось прочитать направление")?;
            let rules = active_rules(&id, saved_list(&direction["rules"], |_| true));
            settings.directions.push(Direction {
                id,
                name: text(&direction["name"]).unwrap_or_default(),
                exit: exit(&direction["path"])?,
                enabled: flag(direction, "enabled", true),
                block_when_down: flag(direction, "blockWhenDown", true),
                rules,
                server: Some(direction["server"].clone()).filter(|server| !server.is_null()),
            });
        }
        settings.fallback = id(&saved["defaultDirection"]);
        return Ok(MacSettings {
            settings,
            saved_rules,
        });
    }

    // The work list, the direct list and whatever carried the rest become three directions, in
    // the order that keeps the old precedence: work first.
    let rules = &saved["rules"];
    let list = |target: &str| saved_list(rules, |rule| rule["target"] == target);
    let direct = zones(
        flag(saved, "directRU", true),
        flag(saved, "directSU", true),
        flag(saved, "directRF", true),
    )
    .lines()
    .map(|zone| SavedRule {
        value: zone.into(),
        enabled: true,
    })
    .chain(list("direct"))
    .collect();
    let personal = if saved["exitEngine"] == "xray" {
        legacy::XRAY
    } else {
        legacy::AMNEZIAWG
    };
    settings.directions = vec![
        Direction {
            id: legacy::WORK.into(),
            name: "Работа".into(),
            exit: Exit::Vpn(legacy::OPENVPN.into()),
            enabled: flag(saved, "useOpenVPN", true),
            block_when_down: true,
            rules: active_rules(legacy::WORK, list("corporate")),
            server: None,
        },
        Direction {
            id: legacy::DIRECT.into(),
            name: "Напрямую".into(),
            exit: Exit::Direct,
            enabled: true,
            block_when_down: true,
            rules: active_rules(legacy::DIRECT, direct),
            server: None,
        },
        Direction {
            id: legacy::PERSONAL.into(),
            name: "Личный".into(),
            exit: Exit::Vpn(personal.into()),
            enabled: flag(saved, "useAmneziaWG", true),
            block_when_down: flag(saved, "killSwitch", true),
            rules: String::new(),
            server: None,
        },
    ];
    settings.fallback = Some(legacy::PERSONAL.into());
    Ok(MacSettings {
        settings,
        saved_rules,
    })
}
