//! Settings the macOS service saved in `state.json`, including those from before directions.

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

fn rule_values(rules: &Value, keep: impl Fn(&Value) -> bool) -> Vec<String> {
    rules
        .as_array()
        .into_iter()
        .flatten()
        .filter(|rule| keep(rule))
        .filter_map(|rule| text(&rule["value"]))
        .collect()
}

pub fn read(saved: &Value) -> Result<Settings, String> {
    let mut settings = Settings {
        launch_at_login: flag(saved, "launchAtLogin", false),
        watch_traffic: flag(saved, "watchTraffic", false),
        subscription_user_agent: text(&saved["subscriptionUserAgent"]),
        ..Settings::default()
    };
    if let Some(directions) = saved["directions"].as_array() {
        for direction in directions {
            settings.directions.push(Direction {
                id: id(&direction["id"]).ok_or("Не удалось прочитать направление")?,
                name: text(&direction["name"]).unwrap_or_default(),
                exit: exit(&direction["path"])?,
                enabled: flag(direction, "enabled", true),
                block_when_down: flag(direction, "blockWhenDown", true),
                rules: rule_values(&direction["rules"], |_| true).join("\n"),
                server: Some(direction["server"].clone()).filter(|server| !server.is_null()),
            });
        }
        settings.fallback = id(&saved["defaultDirection"]);
        return Ok(settings);
    }

    // The work list, the direct list and whatever carried the rest become three directions, in
    // the order that keeps the old precedence: work first.
    let rules = &saved["rules"];
    let list = |target: &str| rule_values(rules, |rule| rule["target"] == target);
    let direct: Vec<String> = [zones(
        flag(saved, "directRU", true),
        flag(saved, "directSU", true),
        flag(saved, "directRF", true),
    )]
    .into_iter()
    .filter(|zones| !zones.is_empty())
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
            rules: list("corporate").join("\n"),
            server: None,
        },
        Direction {
            id: legacy::DIRECT.into(),
            name: "Напрямую".into(),
            exit: Exit::Direct,
            enabled: true,
            block_when_down: true,
            rules: direct.join("\n"),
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
    Ok(settings)
}
