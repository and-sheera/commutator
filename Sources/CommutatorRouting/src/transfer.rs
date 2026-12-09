//! Directions on the clipboard: names and rules only. Which VPN a direction uses means nothing on
//! another computer.

use crate::rules::{self, NEWLINES, RULE_LIMIT};
use crate::settings::{self, Direction, MAX_DIRECTIONS, Settings};

pub const HEADER: &str = "# Коммутатор: маршруты. Импорт — в разделе «Маршруты».";
const NOT_AN_EXPORT: &str = "В буфере обмена нет маршрутов Коммутатора. Сначала скопируйте их кнопкой «Скопировать маршруты».";

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(NEWLINES)
        .map(str::trim)
        .filter(|line| !line.is_empty())
}

fn section(line: &str) -> Option<&str> {
    line.strip_prefix('[')
        .and_then(|line| line.strip_suffix(']'))
        .filter(|name| !name.is_empty())
}

fn duplicate(name: &str) -> String {
    format!("Названия направлений должны различаться: «{name}» повторяется")
}

pub fn export(draft: &Settings) -> Result<String, String> {
    let mut output = vec![HEADER.to_owned()];
    let mut names = std::collections::HashSet::new();
    for direction in &draft.directions {
        let name = settings::check_name(&direction.name)?;
        if !names.insert(name.to_lowercase()) {
            return Err(duplicate(&name));
        }
        output.push(format!("[{name}]"));
        for line in lines(&direction.rules) {
            // The import would read it as a comment or a new direction.
            if line.starts_with('#') || section(line).is_some() {
                return Err(format!(
                    "«{name}»: исправьте строку «{line}» перед копированием."
                ));
            }
            output.push(line.into());
        }
    }
    Ok(output.join("\n") + "\n")
}

/// The draft with an export's lists put in, by direction name. A direction this computer lacks
/// is added off and without a VPN, until one is picked for it. Anything that is not an export,
/// or a list with a line that is not a rule, changes nothing.
pub fn import(draft: &Settings, text: &str) -> Result<Settings, String> {
    let mut sections: Vec<(String, Vec<&str>)> = Vec::new();
    for line in lines(text) {
        if line.starts_with('#') {
            continue;
        }
        if let Some(name) = section(line) {
            sections.push((settings::check_name(name)?, Vec::new()));
        } else {
            let Some((_, rules)) = sections.last_mut() else {
                return Err(NOT_AN_EXPORT.into());
            };
            rules.push(line);
        }
    }
    if sections.is_empty() {
        return Err(NOT_AN_EXPORT.into());
    }
    // Exports from before directions held only these two lists. A direction a user named so
    // keeps its own name.
    let legacy = |name: &str| match name.to_lowercase().as_str() {
        "openvpn" => Some("Работа"),
        "direct" => Some("Напрямую"),
        _ => None,
    };
    let named = |name: &str| {
        let name = name.to_lowercase();
        draft
            .directions
            .iter()
            .any(|direction| direction.name.trim().to_lowercase() == name)
    };
    if sections
        .iter()
        .all(|(name, _)| legacy(name).is_some() && !named(name))
    {
        for (name, _) in &mut sections {
            *name = legacy(name).unwrap().into();
        }
    }

    let mut result = draft.clone();
    let mut last = String::new();
    for (name, lines) in sections {
        let body = lines.join("\n");
        rules::parse(&body).map_err(|error| format!("«{name}»: {error}"))?;
        let lowered = name.to_lowercase();
        let mut matching = result
            .directions
            .iter()
            .enumerate()
            .filter(|(_, direction)| direction.name.trim().to_lowercase() == lowered)
            .map(|(index, _)| index);
        match (matching.next(), matching.next()) {
            (Some(_), Some(_)) => return Err(duplicate(&name)),
            (Some(index), None) => result.directions[index].rules = body,
            _ if result.directions.len() == MAX_DIRECTIONS => {
                return Err(format!("Разрешено не более {MAX_DIRECTIONS} направлений"));
            }
            _ => result.directions.push(Direction::imported(&name, body)),
        }
        last = name;
    }

    // Unrelated edits may still need fixing before applying, so only lists that parse count.
    let total: usize = result
        .directions
        .iter()
        .filter(|direction| Some(&direction.id) != result.fallback.as_ref())
        .filter_map(|direction| rules::parse(&direction.rules).ok())
        .map(|rules| rules.len())
        .sum();
    if total > RULE_LIMIT {
        return Err(format!("«{last}»: Разрешено не более {RULE_LIMIT} правил"));
    }
    Ok(result)
}
