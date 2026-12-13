//! The service keeps state changes and DNS diagnostics in separate queues.
//! Keep the input order for support even when the timeline reads differently.
use super::{
    DesktopWindow, LogData, LogDirection, LogEvent, LogLevel, Phase, Snapshot, model,
    notice::Outcome, view::TunnelPhase,
};
use std::collections::HashMap;

#[derive(Default, PartialEq)]
pub struct Status {
    heading: &'static str,
    level: LogLevel,
    rows: Vec<LogDirection>,
    names: HashMap<u32, String>,
    utc: HashMap<String, String>,
}

impl Status {
    pub fn from_snapshot(state: &Snapshot, log: &LogData) -> Self {
        use LogLevel::*;
        let (heading, level) = match state.phase {
            Phase::Protected => ("Маршрутизация подключена", Success),
            Phase::Degraded => ("Маршрутизация работает частично", Error),
            Phase::Starting => ("Маршрутизация включается", Info),
            Phase::Stopping => ("Маршрутизация выключается", Info),
            Phase::Cleanup => ("Требуется восстановление сети", Error),
            Phase::Error => ("Ошибка маршрутизации", Error),
            Phase::Off => ("Маршрутизация выключена", Info),
        };
        let mut names = HashMap::new();
        let mut rows = vec![];
        for route in &state.routes {
            let direct = route.vpn == "direct";
            let vpn = if direct {
                "—"
            } else {
                let profile = state
                    .choices
                    .iter()
                    .find(|p| p.id == route.vpn && !p.parent.is_empty())
                    .map_or(&route.vpn, |p| &p.parent);
                match state
                    .profiles
                    .iter()
                    .find(|p| &p.id == profile)
                    .map(|p| p.kind.as_str())
                {
                    Some("openvpn") => "OpenVPN",
                    Some("amneziawg") => "AmneziaWG",
                    Some("xray") => "Xray",
                    _ => "—",
                }
            };
            let index = log
                .interfaces
                .get(&route.id)
                .filter(|&&i| i != 0 && log.interfaces.values().filter(|&&v| v == i).count() == 1);
            if let Some(&i) = index {
                names.insert(i, route.name.clone());
            }
            let (detail, tone) = match &route.tunnel {
                _ if !route.enabled => ("Выключено", Info),
                _ if !state.running => ("Неактивно", Info),
                Some(t) if t.outcome == Outcome::DnsUnavailable => ("DNS недоступен", Error),
                Some(t) if t.outcome == Outcome::Blocked => ("Трафик заблокирован", Error),
                Some(t) if t.outcome == Outcome::Direct => ("Напрямую при обрыве", Warning),
                Some(t)
                    if t.pending_routes
                        && state.phase == Phase::Degraded
                        && index.is_some_and(|&i| unresolved(&log.lines, i)) =>
                {
                    ("DNS недоступен", Error)
                }
                Some(t) if t.pending_routes => ("Проверка маршрутов", Warning),
                Some(t) if t.phase == TunnelPhase::Error => ("Ошибка", Error),
                Some(t) if t.phase != TunnelPhase::Connected => (t.phase.title(), Info),
                _ if direct => ("Без VPN", Info),
                Some(_) => ("Подключён", Success),
                None => ("Нет данных", Info),
            };
            rows.push(LogDirection {
                name: route.name.as_str().into(),
                vpn: vpn.into(),
                detail: detail.into(),
                level: tone,
            });
        }
        Self {
            heading,
            level,
            rows,
            names,
            utc: log.utc.clone(),
        }
    }

    pub fn show(&self, window: &DesktopWindow) {
        window.set_log_heading(self.heading.into());
        window.set_log_level(self.level);
        window.set_log_directions(model(self.rows.clone()));
    }
}

// A route lookup can fail during startup. Only a pending tunnel and an outstanding
// failed DNS request on its own interface confirm the failure together.
fn unresolved(lines: &[String], index: u32) -> bool {
    lines
        .iter()
        .map(|line| Entry::parse(0, line))
        .filter(|e| {
            matches!(e.stage, "NoResolvers" | "ResolverRouteRecovered")
                && e.field("interface=").parse() == Ok(index)
        })
        .max_by_key(|e| e.stamp)
        .is_some_and(|e| e.stage == "NoResolvers")
}

const GATEWAY: &str = "Нет шлюза IPv6 в обычной сети";

struct Entry<'a> {
    index: usize,
    stamp: &'a str,
    body: &'a str,
    stage: &'a str,
}

impl<'a> Entry<'a> {
    fn parse(index: usize, line: &'a str) -> Self {
        let (stamp, body) = line.split_once(" UTC ").unwrap_or(("", line));
        Self {
            index,
            stamp,
            body,
            stage: body.split_whitespace().next().unwrap_or_default(),
        }
    }

    fn field(&self, key: &str) -> &'a str {
        self.body
            .split_whitespace()
            .find_map(|s| s.strip_prefix(key))
            .unwrap_or_default()
    }

    fn time(&self) -> &'a str {
        self.stamp.split_whitespace().last().unwrap_or_default()
    }

    fn date(&self) -> &'a str {
        self.stamp.split_once(' ').map_or("", |(date, _)| date)
    }
}

struct Group<'a> {
    first: &'a Entry<'a>,
    ids: Vec<usize>,
    title: String,
    level: LogLevel,
    count: u64,
}

impl Group<'_> {
    fn render(&mut self, lines: &[String]) -> LogEvent {
        self.ids.sort_unstable();
        let raw = self
            .ids
            .iter()
            .map(|&i| lines[i].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let time = self.first.time().split('.').next().unwrap_or_default();
        let title = if self.count > 1 {
            format!("{} ×{}", self.title, self.count)
        } else {
            self.title.clone()
        };
        LogEvent {
            time: time.into(),
            title: title.into(),
            raw: raw.into(),
            level: self.level,
            stamp: self.first.stamp.into(),
        }
    }
}

impl LogLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Событие",
            Self::Success => "Успех",
            Self::Warning => "Внимание",
            Self::Error => "Ошибка",
        }
    }
}

pub fn selection(
    lines: &[String],
    status: &Status,
    query: &str,
    limit: usize,
) -> (Vec<String>, Vec<LogEvent>) {
    let needle = query.trim().to_lowercase();
    let lines = if needle.is_empty() {
        &lines[lines.len().saturating_sub(limit)..]
    } else {
        lines
    };
    let names = &status.names;
    use LogLevel::*;
    let mut entries: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            if let Some((date, body)) = line.split_at_checked(19)
                && let Some(stamp) = status.utc.get(date)
            {
                let body = body.trim_start();
                return Entry {
                    index: i,
                    stamp,
                    body,
                    stage: body.split_whitespace().next().unwrap_or_default(),
                };
            }
            Entry::parse(i, line)
        })
        .collect();
    // Older Windows state records have only the time. Never invent a date for the report.
    let date = entries
        .iter()
        .map(Entry::date)
        .find(|d| !d.is_empty())
        .unwrap_or("");
    if entries.iter().all(|e| !e.time().is_empty()) {
        entries.sort_by_key(|e| (if e.date().is_empty() { date } else { e.date() }, e.time()));
    }
    let mut groups: Vec<Group> = vec![];
    let mut retries: HashMap<&str, usize> = HashMap::new();
    let mut skipped: HashMap<&str, usize> = HashMap::new();
    for e in &entries {
        let interface = e.field("interface=");
        let code = e.field("code=");
        let count = e.field("count=").parse::<u64>().unwrap_or(1);
        let source = || {
            interface
                .parse::<u32>()
                .ok()
                .and_then(|i| names.get(&i))
                .map_or_else(
                    || format!("Интерфейс {interface}"),
                    |name| format!("«{name}»"),
                )
        };
        let mut ids = vec![e.index];
        let (level, title) = match e.stage {
            "NoIPv6Gateway" | "Маршрутизация:"
                if e.stage == "NoIPv6Gateway"
                    || e.body.starts_with("Маршрутизация: подключена")
                        && e.body.contains(" · нет шлюза IPv6 в обычной сети") =>
            {
                if let Some(g) = groups.last_mut()
                    && g.title == GATEWAY
                    && g.first.stage != e.stage
                    && g.first.time().split('.').next() == e.time().split('.').next()
                    && (g.first.date().is_empty()
                        || e.date().is_empty()
                        || g.first.date() == e.date())
                {
                    g.ids.push(e.index);
                    continue;
                }
                (Warning, GATEWAY.to_string())
            }
            "Маршрутизация:" => match e.body.split(" · ").next().unwrap_or_default() {
                "Маршрутизация: включается" => {
                    retries.clear();
                    skipped.clear();
                    (Info, "Подключение началось".into())
                }
                "Маршрутизация: подключена" => {
                    (Success, "Маршрутизация подключена".into())
                }
                "Маршрутизация: работает частично" => {
                    (Warning, "Маршрутизация работает частично".into())
                }
                "Маршрутизация: подключения недоступны"
                | "Маршрутизация: завершилась с ошибкой"
                | "Маршрутизация: требуется восстановление сетевых настроек" => {
                    (Error, e.body.into())
                }
                _ => (Info, e.body.into()),
            },
            "RouteNotSelected" | "ResolverRouteNotSelected" if !interface.is_empty() => {
                if let Some(&index) = retries.get(interface) {
                    let group = &mut groups[index];
                    if group.first.field("code=") == code
                        && group.first.field("family=") == e.field("family=")
                        && group.first.date() == e.date()
                        && group.first.field("selectedInterface=") == e.field("selectedInterface=")
                        && group.first.field("selectedPrefix=") == e.field("selectedPrefix=")
                        && (group.first.stage != e.stage
                            || group.first.field("minimumPrefix=") == e.field("minimumPrefix="))
                    {
                        group.ids.push(e.index);
                        if group.first.stage == e.stage {
                            group.count = group.count.saturating_add(count);
                        }
                        if e.stage == "ResolverRouteNotSelected" {
                            group.title =
                                format!("{} · путь к DNS не подтверждён ({code})", source());
                        }
                        continue;
                    }
                }
                retries.insert(interface, groups.len());
                let path = if e.stage == "RouteNotSelected" {
                    "маршрут"
                } else {
                    "путь к DNS"
                };
                (
                    Warning,
                    format!("{} · {path} не подтверждён ({code})", source()),
                )
            }
            "ResolverRouteSnapshot" => {
                if let Some(&index) = retries.get(interface)
                    && groups[index].first.field("code=") == e.field("lookupCode=")
                {
                    groups[index].ids.push(e.index);
                    continue;
                }
                (Info, format!("{} · снимок маршрутов DNS", source()))
            }
            "NoResolvers" => {
                let retry = retries.remove(interface);
                let name = interface.parse::<u32>().ok().and_then(|i| names.get(&i));
                let failed = name.is_some_and(|name| {
                    status
                        .rows
                        .iter()
                        .any(|r| r.name == name.as_str() && r.detail == "DNS недоступен")
                });
                // Tie the state transition to this path only when the direction and
                // the second agree. Unrelated partial failures stay visible.
                if let (Some(name), Some(retry)) = (name, retry)
                    && let Some(partial) = groups.iter_mut().rev().find(|g| {
                        g.first.body.starts_with("Маршрутизация: работает частично")
                            && g.first.time().split('.').next() == e.time().split('.').next()
                            && g.first.body.contains(&format!("«{name}»"))
                            && g.first.body.matches("не все маршруты подтверждены").count() == 1
                    })
                {
                    let mut state = std::mem::take(&mut partial.ids);
                    if failed {
                        ids.append(&mut state);
                    } else {
                        groups[retry].ids.append(&mut state);
                    }
                }
                skipped.insert(interface, groups.len());
                if failed {
                    (Error, format!("{} · DNS недоступен", source()))
                } else {
                    (Warning, format!("{} · запрос DNS не отправлен", source()))
                }
            }
            "ResolverRouteRecovered" => {
                retries.remove(interface);
                if let Some(index) = skipped.remove(interface) {
                    ids.append(&mut groups[index].ids);
                }
                (Success, format!("{} · путь к DNS восстановлен", source()))
            }
            "Busy" | "UpstreamChanged" | "NoUpstream" => {
                (Warning, format!("Запрос DNS отложен · {}", e.stage))
            }
            "ResolverIo"
            | "InvalidReply"
            | "Socket"
            | "AnswerRejected"
            | "Windows"
            | "AddressConflict"
            | "RouteConflict"
            | "AddRoute"
            | "AnswerRouteNotSelected"
            | "AnswerBlocked"
            | "ResolverMismatch"
            | "IPv6GatewayLookupFailed"
            | "TunnelAddressUnavailable" => (Error, format!("{} · {} ({code})", source(), e.stage)),
            _ if e.stage.starts_with("[mgmt:")
                && e.body.contains(">STATE:")
                && e.body.contains(",CONNECTED,SUCCESS") =>
            {
                (Success, format!("{} VPN подключён", e.stage))
            }
            _ if e.stage == "ERROR"
                || e.stage == "Ошибка:"
                || e.body.contains(" ERROR:")
                || e.body.contains(" AUTH_FAILED") =>
            {
                (Error, e.body.into())
            }
            _ if e.body.contains(" WARNING:") => (Warning, e.body.into()),
            _ => (Info, e.body.into()),
        };
        groups.push(Group {
            first: e,
            ids,
            title,
            level,
            count,
        });
    }
    // The limit counts original lines even for a search by the human-readable title.
    let mut keep = vec![false; lines.len()];
    for group in &groups {
        let matches = needle.is_empty()
            || group.title.to_lowercase().contains(&needle)
            || group.level.label().to_lowercase().contains(&needle)
            || group.first.stamp.contains(&needle);
        for &id in &group.ids {
            keep[id] = matches || lines[id].to_lowercase().contains(&needle);
        }
    }
    let mut left = limit;
    for found in keep.iter_mut().rev() {
        if *found && left > 0 {
            left -= 1;
        } else {
            *found = false;
        }
    }
    let events = groups
        .iter_mut()
        .filter_map(|g| {
            g.ids.retain(|&i| keep[i]);
            (!g.ids.is_empty()).then(|| g.render(lines))
        })
        .collect();
    let shown = lines
        .iter()
        .zip(keep)
        .filter(|(_, show)| *show)
        .map(|(line, _)| line.clone())
        .collect();
    (shown, events)
}
