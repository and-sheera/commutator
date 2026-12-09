use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rules::{self, RULE_LIMIT};

pub const MAX_DIRECTIONS: usize = 128;
const MAX_NAME: usize = 128;

/// Fixed ids for what settings from before directions become, and for a new install, so every
/// copy of the app and its service arrives at the same directions.
pub mod legacy {
    pub const OPENVPN: &str = "c0de0000-0000-4000-8000-000000000001";
    pub const AMNEZIAWG: &str = "c0de0000-0000-4000-8000-000000000002";
    pub const XRAY: &str = "c0de0000-0000-4000-8000-000000000003";
    pub const WORK: &str = "c0de0000-0000-4000-8000-000000000011";
    pub const DIRECT: &str = "c0de0000-0000-4000-8000-000000000012";
    pub const PERSONAL: &str = "c0de0000-0000-4000-8000-000000000013";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    /// No VPN: straight out through the network.
    Direct,
    /// Imported, or left by a deleted VPN. Never runs as direct: that would send work sites out
    /// to the internet.
    Unset,
    Vpn(String),
}

/// A named list of sites and the VPN they go through. Directions are ordered: when two claim the
/// same site, the one higher on the list wins.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Direction {
    pub id: String,
    pub name: String,
    pub exit: Exit,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The kill switch: while its VPN is down, blocked, or straight out until it is back.
    #[serde(default = "yes")]
    pub block_when_down: bool,
    /// One rule a line, as the user wrote them.
    #[serde(default)]
    pub rules: String,
    /// A subscription's server, kept as the platform stores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub directions: Vec<Direction>,
    /// Takes what no rule claims. None, or a direction that is off, sends it straight out.
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub launch_at_login: bool,
    /// Traffic is recorded only when asked: watching it costs CPU for as long as it runs.
    #[serde(default)]
    pub watch_traffic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_user_agent: Option<String>,
}

fn yes() -> bool {
    true
}

impl Direction {
    fn new(id: &str, name: &str, exit: Exit, enabled: bool, rules: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            exit,
            enabled,
            block_when_down: true,
            rules: rules.into(),
            server: None,
        }
    }

    /// A direction added by an import: off and without a VPN until one is picked for it.
    pub fn imported(name: &str, rules: String) -> Self {
        Self {
            rules,
            ..Self::new(&new_id(), name, Exit::Unset, false, "")
        }
    }
}

/// A new install: the same three directions settings from before directions become, so a
/// newcomer starts where most end up. Work and personal wait, off, for a VPN: a direction that is
/// on yet cannot run would block switching routing on. Personal takes the rest; .ru and its
/// neighbours go direct.
pub fn defaults() -> Settings {
    Settings {
        directions: vec![
            Direction::new(legacy::WORK, "Работа", Exit::Unset, false, ""),
            Direction::new(legacy::PERSONAL, "Личный", Exit::Unset, false, ""),
            Direction::new(
                legacy::DIRECT,
                "Напрямую",
                Exit::Direct,
                true,
                &zones(true, true, true),
            ),
        ],
        fallback: Some(legacy::PERSONAL.into()),
        ..Settings::default()
    }
}

/// The zone switches of old, as the lines they now are.
pub fn zones(ru: bool, su: bool, rf: bool) -> String {
    [(ru, ".ru"), (su, ".su"), (rf, ".рф")]
        .into_iter()
        .filter_map(|(on, zone)| on.then_some(zone))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The settings a draft applies as, or the first problem in it; nothing is applied then.
pub fn apply(draft: &Settings) -> Result<Settings, String> {
    if draft.directions.len() > MAX_DIRECTIONS {
        return Err(format!("Разрешено не более {MAX_DIRECTIONS} направлений"));
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut total = 0;
    let mut applied = draft.clone();
    for direction in &mut applied.directions {
        if direction.id.is_empty() || !ids.insert(direction.id.clone()) {
            return Err("Обновите окно Коммутатора: направления повторяются".into());
        }
        let name = check_name(&direction.name)?;
        // An export tells directions apart by name alone, case aside, as does the import.
        if !names.insert(name.to_lowercase()) {
            return Err(format!(
                "Названия направлений должны различаться: «{name}» повторяется"
            ));
        }
        direction.name = name;
        // The rest's direction takes no rules: they would only reorder what it gets anyway. Its
        // list is kept aside, unchecked, for when it stops taking the rest.
        if Some(&direction.id) == draft.fallback.as_ref() {
            continue;
        }
        let parsed = rules::parse(&direction.rules)
            .map_err(|error| format!("«{}»: {error}", direction.name))?;
        total += parsed.len();
        direction.rules = rules::canonical(&parsed);
    }
    if total > RULE_LIMIT {
        return Err(format!("Разрешено не более {RULE_LIMIT} правил"));
    }
    applied.fallback = draft.fallback.clone().filter(|id| ids.contains(id));
    Ok(applied)
}

/// A name fit to show and to head a section of an export: one line, at most 128 characters.
pub fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("У направления должно быть название".into());
    }
    if name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(format!(
            "Название направления должно быть одной строкой не длиннее {MAX_NAME} символов"
        ));
    }
    Ok(name.into())
}

/// A random version 4 UUID. The standard library's hasher keys are random per process, which
/// is enough for ids that only need to differ.
pub fn new_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let mut halves = [0u64; 2];
    for (index, half) in halves.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u128(nanos);
        hasher.write_usize(index);
        *half = hasher.finish();
    }
    let mut bytes = ((u128::from(halves[0]) << 64) | u128::from(halves[1])).to_be_bytes();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
