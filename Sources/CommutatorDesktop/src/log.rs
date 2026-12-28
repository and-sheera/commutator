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
    sources: HashMap<u32, Source>,
    lanes: HashMap<String, String>,
    utc: HashMap<String, String>,
    offset: i64,
    pub(super) startup_dns: String,
}

#[derive(PartialEq)]
struct Source {
    name: String,
    dns_unavailable: bool,
}

impl Status {
    // Older services only recorded the enabled directions in successive summaries.
    // Infer a switch only for a single, known name between two active states.
    fn legacy_switch(&self, before: &str, after: &str) -> Option<String> {
        let active = |s: &str| {
            s.starts_with("Маршрутизация: подключена")
                || s.starts_with("Маршрутизация: работает частично")
        };
        if !active(before) || !active(after) {
            return None;
        }
        let mut changes = self.rows.iter().filter_map(|row| {
            let marker = format!(" · «{}»", row.name);
            let enabled = after.contains(&marker);
            (before.contains(&marker) != enabled).then(|| {
                format!(
                    "Направление «{}» {}",
                    row.name,
                    if enabled {
                        "включено"
                    } else {
                        "выключено"
                    }
                )
            })
        });
        let first = changes.next()?;
        changes.next().is_none().then_some(first)
    }

    pub fn from_snapshot(state: &Snapshot, log: &mut LogData) -> Self {
        use LogLevel::*;
        let recovering = state.recovering_after_sleep();
        let (heading, level) = match state.phase {
            Phase::Protected if state.idle_headline().is_some() => ("Нет активных VPN", Info),
            _ if state.opening_direction() => (super::OPENING_DIRECTION, Info),
            _ if recovering => (super::WAKE_RECOVERY, Info),
            Phase::Protected => ("Маршрутизация подключена", Success),
            Phase::Degraded if state.protection_mode() == super::ProtectionMode::Minimal => {
                ("VPN без защиты", Warning)
            }
            Phase::Degraded => ("Маршрутизация работает частично", Error),
            Phase::Blocked | Phase::Unconfirmed => (state.phase.title(), Error),
            Phase::Starting => ("Маршрутизация включается", Info),
            Phase::Stopping => ("Маршрутизация выключается", Info),
            Phase::Cleanup
                if log
                    .summary
                    .lines()
                    .any(|line| line.starts_with("Маршрутизация: ожидание сети")) =>
            {
                ("Ожидание сети · трафик заблокирован", Warning)
            }
            Phase::Cleanup
                if log.summary.lines().any(|line| {
                    line.starts_with("Маршрутизация: ожидание перезапуска")
                        || line.starts_with("Маршрутизация: сон")
                }) =>
            {
                ("Трафик заблокирован", Warning)
            }
            Phase::Cleanup
                if log
                    .summary
                    .lines()
                    .any(|line| line.starts_with("Маршрутизация: завершилась с ошибкой")) =>
            {
                ("Ошибка маршрутизации", Error)
            }
            Phase::Cleanup => ("Требуется восстановление сети", Error),
            Phase::Error => ("Ошибка маршрутизации", Error),
            Phase::Off => ("Маршрутизация выключена", Info),
        };
        let mut sources = HashMap::new();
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
            let dns_unavailable = route.enabled
                && state.running
                && route.tunnel.as_ref().is_some_and(|t| {
                    t.outcome == Outcome::DnsUnavailable
                        || (t.pending_routes && log.dns_unavailable.contains(&route.id))
                });
            if let Some(&i) = index {
                sources.insert(
                    i,
                    Source {
                        name: route.name.clone(),
                        dns_unavailable,
                    },
                );
            }
            let (detail, tone) = match &route.tunnel {
                _ if !route.enabled => ("Выключено", Info),
                _ if state.phase == Phase::Unconfirmed => (state.phase.title(), Error),
                _ if !state.running => ("Неактивно", Info),
                _ if dns_unavailable => ("DNS недоступен", Error),
                _ if recovering && state.phase == Phase::Blocked => ("Трафик заблокирован", Info),
                Some(t) if recovering && t.outcome == Outcome::Blocked => {
                    ("Трафик заблокирован", Info)
                }
                _ if state.phase == Phase::Blocked => (state.phase.title(), Error),
                Some(t) if t.outcome == Outcome::Blocked => ("Трафик заблокирован", Error),
                Some(t) if t.outcome == Outcome::OtherRules => {
                    ("Действуют остальные правила", Warning)
                }
                Some(t) if t.outcome == Outcome::Direct => ("Напрямую при обрыве", Warning),
                Some(t) if t.pending_routes => ("Проверка маршрутов", Warning),
                Some(t) if t.phase == TunnelPhase::Error => ("Ошибка", Error),
                Some(t) if t.phase != TunnelPhase::Connected => (t.phase.title(), Info),
                _ if direct => ("Без VPN", Info),
                Some(_) => ("Подключён", Success),
                None => ("Нет данных", Info),
            };
            rows.push(LogDirection {
                direct,
                fallback: route.id == state.fallback,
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
            sources,
            lanes: state
                .routes
                .iter()
                .map(|r| (r.id.clone(), r.name.clone()))
                .collect(),
            utc: std::mem::take(&mut log.utc),
            offset: state.utc_offset,
            startup_dns: std::mem::take(&mut log.startup_dns),
        }
    }

    pub fn show(&self, window: &DesktopWindow) {
        window.set_log_heading(self.heading.into());
        window.set_log_level(self.level);
        window.set_log_directions(model(self.rows.clone()));
    }
}

const GATEWAY: &str = "Нет шлюза IPv6 в обычной сети";
const STARTUP_DNS: &str = "DNS до готовности · SERVFAIL=";

struct Entry<'a> {
    index: usize,
    stamp: &'a str,
    body: &'a str,
    stage: &'a str,
    change: Option<String>,
    new_gateway_warning: bool,
}

impl<'a> Entry<'a> {
    fn parse(index: usize, line: &'a str, status: &'a Status) -> Self {
        let (stamp, body) = line
            .split_at_checked(19)
            // macOS mixes local log lines with UTC dial summaries. A local
            // timestamp can have the same first 19 characters as a UTC one.
            .filter(|(_, body)| body.starts_with(' ') && !body.starts_with(" UTC "))
            .and_then(|(date, body)| {
                status
                    .utc
                    .get(date)
                    .map(|utc| (utc.as_str(), body.trim_start()))
            })
            .or_else(|| line.split_once(" UTC "))
            .unwrap_or(("", line));
        Self {
            index,
            stamp,
            body,
            stage: body.split_whitespace().next().unwrap_or_default(),
            change: None,
            new_gateway_warning: false,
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

    fn local_dns<'s>(&self, status: &'s Status) -> Option<&'s str> {
        (self.body.starts_with(STARTUP_DNS) && !status.startup_dns.is_empty())
            .then_some(status.startup_dns.as_str())
    }

    fn dial_details(&self) -> Option<String> {
        if self.stage != "Сеанс" {
            return None;
        }
        let (_, rest) = self.body.split_once(" · Подключения Mihomo · ")?;
        let cause = dial_reason(rest).strip_prefix("DNS · ")?;
        let mut lines = Vec::new();
        if cause == "нет IP-адреса" {
            lines.push("Mihomo не уточнил причину. Для этого подключения нет подходящего адреса. По одной записи нельзя судить о доступности DNS всего направления.".into());
        } else if matches!(cause, "NXDOMAIN" | "NODATA") {
            lines.push("Сервер DNS ответил. Это сообщение относится к запрошенному имени.".into());
        }
        // Older services have only TCP/UDP totals. They say nothing about
        // the number of different names or repeated attempts.
        if let (Ok(domains), Ok(repeats), Ok(unattributed)) = (
            self.field("доменов=").parse(),
            self.field("повторов=").parse(),
            self.field("неучтено=").parse(),
        ) {
            lines.push(dns_counts(domains, repeats, unattributed));
            let breakdown = dns_breakdown(self.field("по-доменам="), domains, repeats);
            if !breakdown.is_empty() {
                lines.push(breakdown);
            }
            lines.push("Повтор — ещё одна неудачная попытка подключения к тому же домену в этом направлении по той же причине.".into());
            if unattributed > 0 {
                lines.push("Без учёта — попытки, для которых не удалось определить домен или достигнут лимит учёта доменов.".into());
            }
        }
        (!lines.is_empty()).then(|| lines.join("\n"))
    }

    fn date(&self) -> &'a str {
        self.stamp.split_once(' ').map_or("", |(date, _)| date)
    }
}

// A service timestamp may have only a clock. Keep it undated in that case.
// The original UTC stamp remains the event identity and the report timestamp.
fn local_stamp(stamp: &str, offset: i64) -> (String, String) {
    let (date, time) = stamp.split_once(' ').unwrap_or(("", stamp));
    let time = time.split('.').next().unwrap_or_default();
    let mut fields = time.split(':').map(str::parse::<i64>);
    let (Some(Ok(h @ 0..=23)), Some(Ok(m @ 0..=59)), Some(Ok(s @ 0..=59)), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return (date.into(), time.into());
    };
    let seconds = h * 3600 + m * 60 + s + offset;
    let t = seconds.rem_euclid(86400);
    let local = format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60);
    if date.is_empty() || (0..86400).contains(&seconds) {
        return (date.into(), local);
    }
    let mut parts = date.split('-').map(str::parse::<i64>);
    let (Some(Ok(y @ 1..=9999)), Some(Ok(m @ 1..=12)), Some(Ok(d @ 1..=31)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return (date.into(), local);
    };
    // Inverse of view::civil, with March as the first month of the year.
    let y = y - i64::from(m <= 2);
    let m = (m + 9) % 12;
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 719469;
    let (year, month, day) = super::view::civil(days + seconds.div_euclid(86400));
    (format!("{year:04}-{month:02}-{day:02}"), local)
}

struct Group<'a> {
    first: &'a Entry<'a>,
    ids: Vec<usize>,
    title: String,
    level: LogLevel,
    count: u64,
}

fn dial_reason(rest: &str) -> &str {
    let Some((_, reason)) = rest.split_once(" · ") else {
        return "";
    };
    reason
        .split_once(" · предупреждений ")
        .map_or(reason, |(reason, _)| reason)
}

pub(super) fn dns_counts(domains: u64, repeats: u64, unattributed: u64) -> String {
    let mut text = format!("Уникальных доменов {domains} · Повторов {repeats}");
    if unattributed > 0 {
        text.push_str(&format!(" · Без учёта {unattributed}"));
    }
    text
}

// Numbers are local to a single reason and lane. Older services provide totals only.
pub(super) fn dns_breakdown(value: &str, domains: u64, repeats: u64) -> String {
    let mut groups = Vec::new();
    let mut remaining = repeats;
    for pair in value.split(',').take(8) {
        let Some((id, hits)) = pair.split_once(':') else {
            continue;
        };
        let (Ok(id), Ok(hits)) = (id.parse::<u64>(), hits.parse::<u64>()) else {
            continue;
        };
        if id == 0
            || id > domains
            || hits < 2
            || hits - 1 > remaining
            || groups.iter().any(|&(n, _)| n == id)
        {
            continue;
        }
        remaining -= hits - 1;
        groups.push((id, hits));
    }
    if groups.is_empty() {
        return String::new();
    }
    let mut text = groups
        .iter()
        .map(|(id, hits)| format!("№{id} ×{hits}"))
        .collect::<Vec<_>>()
        .join(" · ");
    if remaining > 0 {
        text.push_str(&format!(" · Остальных повторов {remaining}"));
    }
    format!("Попытки по доменам с повторами · {text}")
}

pub(super) fn dial_level(reason: &str) -> LogLevel {
    // An empty IP list alone cannot distinguish NXDOMAIN, NODATA or a filter.
    match reason {
        "DNS · NXDOMAIN" | "DNS · NODATA" => LogLevel::Info,
        _ => LogLevel::Warning,
    }
}

fn dns_withdrawal(message: &str) -> bool {
    let Some((_, reason)) = message
        .strip_prefix("направление заблокировано · lane-")
        .and_then(|rest| rest.split_once(" · "))
    else {
        return false;
    };
    matches!(
        reason,
        "SERVFAIL"
            | "тайм-аут"
            | "нет связи с локальным DNS Mihomo"
            | "ответ не соответствует запросу"
            | "неполный или неверный ответ"
    ) || reason.starts_with("RCODE=")
}

pub(super) fn dns_summary(reason: &str) -> &'static str {
    match reason {
        "DNS · нет IP-адреса" => "Не удалось получить IP-адрес для подключения",
        "DNS · NXDOMAIN" | "DNS · имя не найдено" => "DNS не нашёл запрошенное имя",
        "DNS · NODATA" => "В ответе DNS нет записи нужного типа",
        "DNS · тайм-аут" => "DNS не ответил вовремя при подключении",
        "DNS · доступ запрещён" => "При подключении нет доступа к DNS",
        "DNS · соединение отклонено" => "Соединение с сервером DNS отклонено",
        "DNS · запрос отклонён (REFUSED)" | "DNS · запрос отклонён" => {
            "Сервер DNS отклонил запрос при подключении"
        }
        "DNS · ошибка сервера (SERVFAIL)" | "DNS · ошибка сервера" => {
            "Ошибка сервера DNS при подключении"
        }
        _ => "Не удалось подключиться из-за сбоя DNS",
    }
}

// Lane numbers belong to a particular engine plan and can change between
// sessions. A historical lane-2 cannot be identified from today's route order.
fn session_summary(message: &str) -> &str {
    let message = message.strip_prefix("Mihomo · ").unwrap_or(message);
    if dns_withdrawal(message) {
        return "DNS недоступен, направление заблокировано";
    }
    let (action, rest) = message.split_once(" · ").unwrap_or((message, ""));
    match action {
        "Ручной запуск" => "Ручной запуск VPN",
        "Автозапуск" => "Автоматический запуск VPN",
        "раздельная защита направлений" => {
            "Каждое направление защищено отдельно"
        }
        "направление открыто" => "Трафик через VPN разрешён",
        "направление заблокировано" => "Трафик направления заблокирован",
        "маршруты восстановлены" => {
            "Маршруты восстановлены, проверяем подключения"
        }
        "ожидание маршрутов под блокировкой WFP" => {
            "Трафик заблокирован до восстановления маршрутов"
        }
        "доступ восстановлен без перезапуска" => {
            "Доступ восстановлен без перезапуска VPN"
        }
        "достигнут предел" => "Закончились виртуальные IP-адреса",
        "смена правил" => "Повторный запуск с новыми правилами",
        "Ошибка запуска" => "Не удалось запустить Mihomo",
        "Повтор запуска VPN" => "Повторная попытка подключения VPN",
        "Запуск" if rest.starts_with("все направления готовы") => {
            "Все направления готовы"
        }
        "Запуск" if rest.starts_with("ожидание системного DNS") => {
            "Ожидание системного DNS"
        }
        "Запуск" if rest.starts_with("подготовка правил") => {
            "Подготовка правил маршрутизации"
        }
        "Запуск" => "Подготовка подключения VPN",
        "Сквозная проверка DNS" | "Проверка DNS" if rest.contains("нет подтверждения") => {
            "Не удалось подтвердить работу DNS"
        }
        "Сквозная проверка DNS" | "Проверка DNS"
            if rest.contains("подтвердили ответ") || rest.contains("есть ответ") =>
        {
            "DNS отвечает"
        }
        "Проверка DNS" if rest.contains("нет ответа") => {
            "DNS не ответил на проверку"
        }
        "Подключения Mihomo" => match dial_reason(rest) {
            r if r.starts_with("DNS ·") => dns_summary(r),
            r if r.starts_with("Нет ответа") => "Сервер не ответил при подключении",
            r if r.starts_with("Доступ запрещён") => "Доступ к серверу запрещён",
            r if r.starts_with("Соединение отклонено") => {
                "Сервер отклонил подключение"
            }
            _ => "Не удалось установить соединение",
        },
        _ if rest.starts_with("FakeIP · начало=") => {
            "Подготовлены виртуальные адреса сайтов"
        }
        _ if message.contains("сеть изменилась") => "Сеть изменилась",
        _ if message.contains(" · нет сети") => "Нет подключения к сети",
        "OpenVPN" if rest.starts_with("направление заблокировано") => {
            "Трафик через OpenVPN заблокирован"
        }
        "OpenVPN" if rest.starts_with("восстановление соединения после сна") => {
            "OpenVPN восстанавливает связь после сна"
        }
        "OpenVPN" if rest.starts_with("процесс завершился") => {
            "OpenVPN завершил работу"
        }
        "OpenVPN" if rest.starts_with("маршрут сервера") => {
            "Проверка пути к серверу OpenVPN"
        }
        _ if message.contains("трафик заблокирован") => {
            "Трафик заблокирован до восстановления связи"
        }
        _ if rest.contains("ошибка чтения рукопожатия") => {
            "Не удалось проверить связь с сервером VPN"
        }
        _ if rest.contains("чтение рукопожатия восстановлено") => {
            "Проверка связи с сервером VPN снова доступна"
        }
        "OpenVPN" if rest.starts_with("новый PUSH без обязательного DNS") => {
            "Сервер OpenVPN не передал нужный DNS"
        }
        "OpenVPN" if rest.starts_with("новый PUSH") => {
            "Сервер OpenVPN прислал новые настройки"
        }
        "OpenVPN" if rest.starts_with("PUSH=") => "Получены настройки DNS от OpenVPN",
        "OpenVPN" => "Проверка подключения OpenVPN",
        _ if action.starts_with("пробы DNS №") => "Проверка доступности DNS",
        _ if rest.contains("ответ DNS подтверждён, туннель сохранён") => {
            "DNS снова отвечает, VPN продолжает работать"
        }
        _ if action.contains('=') || action.starts_with("lane-") => "Сведения о подключении",
        _ => action,
    }
}

fn router_summary(message: &str) -> &str {
    match message {
        "OpenVPN · направление закрыто" => return "Направление OpenVPN закрыто",
        "OpenVPN · направление открыто" => return "Направление OpenVPN открыто",
        "Mihomo · сбой DNS, направление закрыто" => {
            return "DNS недоступен, направление заблокировано";
        }
        "Mihomo · DNS направления восстановлен" => {
            return "DNS направления восстановлен";
        }
        "OpenVPN · ожидание обязательного DNS под защитой PF" => {
            return "Ожидание обязательного DNS OpenVPN";
        }
        _ => {}
    }
    let action = message.split(" · ").next().unwrap_or_default();
    match action.split(':').next().unwrap_or_default() {
        "Сеть" => "Определены настройки сети",
        "Изменилась сеть" => "Сеть изменилась",
        "Состояние" => "Проверено состояние VPN",
        "Интерфейсы туннелей" => "Обновлены сетевые интерфейсы VPN",
        "Резолверы перенастроены" => "Настройки DNS обновлены",
        "PF применён" => "Включена фильтрация трафика",
        "Маршрутизация включена" => "Маршрутизация включена",
        "Ошибка применения политики" => {
            "Не удалось применить правила маршрутизации"
        }
        _ if action.starts_with("DNS-прокси слушает ") => {
            "Локальный сервер DNS запущен"
        }
        _ if action.contains(" OpenVPN state:") => "Состояние OpenVPN изменилось",
        _ if action.ends_with(": connected") => "VPN подключён",
        _ if action.ends_with(": disconnected") => "VPN отключён",
        _ if action.ends_with(": connecting") => "Подключение VPN",
        _ if action.ends_with(": reconnecting") => "Повторное подключение VPN",
        _ if action.ends_with(": error") => "Ошибка подключения VPN",
        _ => action,
    }
}

impl Group<'_> {
    // The report keeps the level. In the list, distinguish routine events by
    // topic without obscuring a warning, error or successful recovery.
    fn label(&self) -> &'static str {
        if self.level != LogLevel::Info {
            return self.level.label();
        }
        let body = self.first.body;
        match self.first.stage {
            "Сон" => "Сон",
            "Переход" | "Выход"
                if body.starts_with("Переход в сон") || body.starts_with("Выход из сна") =>
            {
                "Сон"
            }
            "Изменение" | "Windows" if body.contains("Windows") => "Сеть",
            "Направление" => "Маршруты",
            "Маршрутизация:" => "VPN",
            "Сеанс" if body.contains("раздельная защита") => "Защита",
            "Сеанс"
                if body.contains("направление открыто")
                    || body.contains("направление заблокировано") =>
            {
                "Доступ"
            }
            "Сеанс"
                if body.contains("Ручной запуск")
                    || body.contains("Автозапуск")
                    || body.contains(" · Запуск · ") =>
            {
                "Запуск"
            }
            _ if body.contains("DNS") || body.contains("FakeIP") => "DNS",
            "Сеанс" | "[supervisor]" => "VPN",
            stage
                if stage.starts_with("[mgmt:")
                    || stage.starts_with("[openvpn:")
                    || stage.starts_with("[xray:")
                    || stage.starts_with("[amneziawg:") =>
            {
                "VPN"
            }
            _ => self.level.label(),
        }
    }

    // Keep the report's technical title and its search terms independent of
    // the one-line description read in the event list.
    fn summary(&self) -> String {
        let body = self.first.body;
        let text = match self.first.stage {
            "Сеанс" if let Some((_, message)) = body.split_once(" · ") => {
                session_summary(message)
            }
            "DNS" if body.starts_with(STARTUP_DNS) => {
                "Часть запросов DNS отклонена во время запуска"
            }
            "Маршрутизация:" => match body.split(" · ").next().unwrap_or_default() {
                "Маршрутизация: подключена" if self.level == LogLevel::Success => {
                    "Подключение установлено"
                }
                "Маршрутизация: сон" => "Компьютер в режиме сна",
                "Маршрутизация: выключена" => "VPN выключен",
                "Маршрутизация: выключается" => "Отключение VPN",
                "Маршрутизация: подключения недоступны" => {
                    "Все подключения недоступны"
                }
                "Маршрутизация: завершилась с ошибкой" => {
                    "Ошибка маршрутизации"
                }
                "Маршрутизация: требуется восстановление сетевых настроек" => {
                    "Нужно восстановить настройки сети"
                }
                "Маршрутизация: ожидание сети" => "Ожидание сети",
                "Маршрутизация: ожидание перезапуска" => {
                    "Ожидание повторного запуска VPN"
                }
                _ => &self.title,
            },
            "Windows" if body == "Windows · изменение состояния сети" => {
                "Состояние сети изменилось"
            }
            "Изменение" if body.starts_with("Изменение адресов Windows · ") => {
                if body.ends_with(" · нет сети") {
                    "Нет подключения к сети"
                } else if body.ends_with(" · сеть изменилась") {
                    "Сеть изменилась"
                } else {
                    "Сетевые адреса изменились"
                }
            }
            "Переход" if body.starts_with("Переход в сон · ") => {
                "Компьютер переходит в режим сна"
            }
            "Выход" if body.starts_with("Выход из сна · ") => {
                "Компьютер вышел из режима сна"
            }
            "Сон" if body.contains("трафик заблокирован") => {
                "На время сна трафик заблокирован"
            }
            "FakeIpStats" if self.level == LogLevel::Error => "Ошибка сетевого адаптера",
            "FakeIpStats" if self.level == LogLevel::Warning => {
                "Есть сбои при работе с виртуальными адресами"
            }
            "FakeIpStats" => "Статистика виртуальных адресов",
            "DnsStats" | "DnsLane" => "Статистика запросов DNS",
            "TcpPaths" if self.level == LogLevel::Warning => {
                "Пути соединений расходятся с правилами"
            }
            "TcpPaths" => "Проверены пути соединений",
            "AnswerBlocked" if !self.first.field("conflicts=").is_empty() => {
                "Ответ DNS заблокирован из-за конфликта маршрутов"
            }
            "AnswerBlocked" | "Busy" => [" · ip=", " · интерфейсы ", " · ожидание "]
                .iter()
                .fold(self.title.as_str(), |text, field| {
                    text.split_once(field).map_or(text, |(head, _)| head)
                }),
            _ if let Some((head, code)) = self
                .title
                .strip_suffix(')')
                .and_then(|s| s.rsplit_once(" ("))
                && !code.is_empty()
                && code == self.first.field("code=") =>
            {
                head
            }
            _ if body.contains("AUTH_FAILED") => "Сервер VPN отклонил данные для входа",
            stage if stage.starts_with("[mgmt:") => match self.level {
                LogLevel::Success => "VPN подключён",
                LogLevel::Error => "Ошибка подключения VPN",
                _ if body.contains(",RECONNECTING,") => "Повторное подключение VPN",
                _ if body.contains(",EXITING,") => "Отключение VPN",
                _ => "Состояние подключения VPN изменилось",
            },
            "[router]" => router_summary(body.trim_start_matches("[router] ")),
            "[supervisor]" if body.contains("] запуск ") => "Запуск VPN",
            "[supervisor]" if body.contains("] остановка ") => "Остановка VPN",
            "[supervisor]" => "Процесс VPN завершился",
            stage
                if ["[openvpn:", "[amneziawg:", "[xray:"]
                    .iter()
                    .any(|prefix| stage.starts_with(prefix)) =>
            {
                match self.level {
                    LogLevel::Error => "Ошибка подключения VPN",
                    LogLevel::Warning => "Предупреждение при подключении VPN",
                    _ if body.contains("Initialization Sequence Completed") => {
                        "OpenVPN готов к работе"
                    }
                    _ if body.contains("рукопожатие снова свежее") => {
                        "Связь с сервером VPN восстановлена"
                    }
                    _ if stage.starts_with("[openvpn:") => "Сообщение OpenVPN",
                    _ if stage.starts_with("[amneziawg:") => "Сообщение AmneziaWG",
                    _ => "Сообщение Xray",
                }
            }
            _ if self.title == body
                && let Some((action, _)) = body.split_once(" · ") =>
            {
                action
            }
            _ => &self.title,
        };
        if self.first.stage == "Сеанс"
            && self.first.body.contains(" · Подключения Mihomo · ")
            && let Ok(repeats) = self.first.field("повторов=").parse::<u64>()
            && repeats > 0
        {
            format!("{text} · Повторов {repeats}")
        } else if self.count > 1 {
            format!("{text} ×{}", self.count)
        } else {
            text.to_owned()
        }
    }

    fn render(&mut self, lines: &[String], status: &Status) -> LogEvent {
        self.ids.sort_unstable();
        // The expanded row alone can show names. Reports use the public title
        // and original numbered lines, including when filtered by a local name.
        let mut raw = match self.first.local_dns(status) {
            Some(details) => format!("Имена видны только здесь · время UTC\n{details}"),
            None => self
                .ids
                .iter()
                .map(|&i| lines[i].as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        };
        // Keep the first source line as the identity of the expanded event.
        if let Some(details) = self.first.dial_details() {
            raw.push('\n');
            raw.push_str(&details);
        }
        let (date, time) = local_stamp(self.first.stamp, status.offset);
        let title = if self.count > 1 {
            format!("{} ×{}", self.title, self.count)
        } else {
            self.title.clone()
        };
        LogEvent {
            time: time.into(),
            local_date: date.into(),
            summary: self.summary().into(),
            title: title.into(),
            raw: raw.into(),
            level: self.level,
            label: self.label().into(),
            stamp: self.first.stamp.into(),
        }
    }
}

// Dial snapshots update both the UTC timestamp and the cumulative counts.
// The first attempt, session, lane and reason stay stable for the group.
pub(super) fn same_event(old: &LogEvent, event: &LogEvent) -> bool {
    let first = old.raw.lines().next().unwrap_or_default();
    let next = event.raw.lines().next().unwrap_or_default();
    if old.stamp == event.stamp && first == next {
        return true;
    }
    fn dial_key(line: &str) -> Option<(&str, &str)> {
        let (_, body) = line.split_once(" UTC Сеанс ")?;
        let (prefix, totals) = body.split_once(" · предупреждений ")?;
        let stamp = totals.split_once(" · первое=")?.1.split(" · ").next()?;
        (prefix.contains(" · Подключения Mihomo · ") && !stamp.is_empty())
            .then_some((prefix, stamp))
    }
    dial_key(first).is_some_and(|key| dial_key(next) == Some(key))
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
    filter: super::EventFilter,
) -> (Vec<String>, Vec<LogEvent>) {
    let needle = query.trim().to_lowercase();
    // macOS appends an unordered snapshot of UTC dial groups to its ordered
    // local log. Keep the entire snapshot until we can apply the time limit.
    let lines = if needle.is_empty() && !status.utc.is_empty() {
        let summaries = lines
            .iter()
            .rev()
            .take_while(|line| line.contains(" · Подключения Mihomo · "))
            .count();
        &lines[(lines.len() - summaries).saturating_sub(limit)..]
    } else {
        lines
    };
    let mut entries: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| Entry::parse(i, line, status))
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
    // Interpret transitions before filtering so a search or a limit cannot
    // drop the preceding state needed to understand an old service's record.
    let mut previous = "";
    let gateway = " · нет шлюза IPv6 в обычной сети";
    for entry in &mut entries {
        if entry.stage == "Направление"
            && let Some((change, _)) = entry.body.split_once(" · Маршрутизация: ")
        {
            entry.change = Some(change.to_owned());
            previous = &entry.body[change.len() + " · ".len()..];
        } else if entry.stage == "Маршрутизация:" {
            entry.change = status.legacy_switch(previous, entry.body);
            entry.new_gateway_warning = entry.body.starts_with("Маршрутизация: подключена")
                && entry.body.contains(gateway)
                && !previous.contains(gateway);
            previous = entry.body;
        }
    }
    let mut keep = vec![needle.is_empty(); lines.len()];
    if !needle.is_empty() {
        for group in group_entries(&entries, status) {
            let matches = (group.title.to_lowercase().contains(&needle)
                || group.summary().to_lowercase().contains(&needle)
                || group.label().to_lowercase().contains(&needle)
                || group
                    .first
                    .local_dns(status)
                    .is_some_and(|s| s.to_lowercase().contains(&needle))
                || group
                    .first
                    .dial_details()
                    .is_some_and(|s| s.to_lowercase().contains(&needle))
                || group.level.label().to_lowercase().contains(&needle)
                || group.first.stamp.contains(&needle)
                || (needle.contains([':', '-']) && {
                    let (date, time) = local_stamp(group.first.stamp, status.offset);
                    format!("{date} {time}").contains(&needle)
                }))
                && !group
                    .ids
                    .iter()
                    .any(|&i| lines[i].to_lowercase().contains(&needle));
            for id in group.ids {
                keep[id] = matches || lines[id].to_lowercase().contains(&needle);
            }
        }
    }
    let mut left = limit;
    for entry in entries.iter().rev() {
        let found = &mut keep[entry.index];
        if *found && left > 0 {
            left -= 1;
        } else {
            *found = false;
        }
    }
    // Remake the timeline from the selected records only. In particular a hidden
    // recovery must never turn a matching failure into a success.
    entries.retain(|e| keep[e.index]);
    // Apply severity to the final, grouped events. Keep exactly their source
    // indices for the full report, never the locally expanded DNS details.
    let groups = group_entries(&entries, status);
    if filter != super::EventFilter::All {
        keep.fill(false);
    }
    let events = groups
        .into_iter()
        .filter(|g| !g.ids.is_empty())
        .filter(|g| {
            if filter == super::EventFilter::All {
                return true;
            }
            let failed = matches!(g.level, LogLevel::Warning | LogLevel::Error);
            if failed != (filter == super::EventFilter::Failures) {
                return false;
            }
            for &id in &g.ids {
                keep[id] = true;
            }
            true
        })
        .map(|mut g| g.render(lines, status))
        .collect();
    let shown = lines
        .iter()
        .zip(keep)
        .filter(|(_, show)| *show)
        .map(|(line, _)| line.clone())
        .collect();
    (shown, events)
}

fn group_entries<'a>(entries: &'a [Entry<'a>], status: &Status) -> Vec<Group<'a>> {
    use LogLevel::*;
    let mut groups: Vec<Group> = vec![];
    // Fold timings only when this session actually reached readiness. Failed
    // starts and filtered excerpts keep their last visible stage.
    let mut timings: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut retries: HashMap<&str, usize> = HashMap::new();
    let mut skipped: HashMap<&str, usize> = HashMap::new();
    let mut transport_errors: HashMap<&str, Vec<usize>> = HashMap::new();
    for e in entries {
        let interface = e.field("interface=");
        let code = e.field("code=");
        let count = e.field("count=").parse::<u64>().unwrap_or(1);
        let owner = interface
            .parse::<u32>()
            .ok()
            .and_then(|i| status.sources.get(&i));
        let source = || {
            owner.map_or_else(
                || format!("Интерфейс {interface}"),
                |s| format!("«{}»", s.name),
            )
        };
        let mut ids = vec![e.index];
        let session = e.body.split_once(" · ").map(|(name, _)| name);
        if e.stage == "Сеанс"
            && e.body.contains(" · Запуск · ")
            && !e.body.contains("Ошибка")
            && !e.body.contains("Exception")
            && let Some(key) = session
        {
            if e.body.contains(" · все направления готовы · ") {
                for index in timings.remove(key).unwrap_or_default() {
                    ids.append(&mut groups[index].ids);
                }
            } else if e.field("этап=").parse::<u64>().is_ok()
                || e.field("запуск=").parse::<u64>().is_ok()
                || e.body.contains(" · готов · ожидание=")
            {
                timings.entry(key).or_default().push(groups.len());
            }
        }
        let (level, title) = match e.stage {
            "DNS" if e.body.starts_with(STARTUP_DNS) => {
                (Info, e.body.lines().next().unwrap_or_default().into())
            }
            _ if let Some(change) = &e.change => (Info, change.clone()),
            _ if e.stage == "NoIPv6Gateway" || e.new_gateway_warning => {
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
                    transport_errors.clear();
                    (Info, "Подключение началось".into())
                }
                "Маршрутизация: подключена" => {
                    (Success, "Маршрутизация подключена".into())
                }
                "Маршрутизация: работает частично" => {
                    (Warning, "Маршрутизация работает частично".into())
                }
                "Маршрутизация: подключение направления" => {
                    (Info, super::OPENING_DIRECTION.into())
                }
                "Маршрутизация: все направления выключены" => {
                    (Info, "Все направления выключены".into())
                }
                "Маршрутизация: восстановление соединения" => {
                    (Info, super::WAKE_RECOVERY.into())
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
                        && group.first.field("ip=") == e.field("ip=")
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
                let name = owner.map(|s| &s.name);
                let failed = owner.is_some_and(|s| s.dns_unavailable);
                // Tie the state transition to this path only when the direction and
                // the second agree. Unrelated partial failures stay visible.
                if let (Some(name), Some(retry)) = (name, retry)
                    && status
                        .rows
                        .iter()
                        .filter(|r| r.name == name.as_str())
                        .count()
                        == 1
                    && let Some(partial) = groups.iter_mut().rev().find(|g| {
                        g.first.body.starts_with("Маршрутизация: работает частично")
                            && g.first.time().split('.').next() == e.time().split('.').next()
                            && (g.first.date().is_empty() || g.first.date() == e.date())
                            && g.first.body.split(" · ").any(|part| {
                                part.starts_with(&format!("«{name}»"))
                                    && part.ends_with("не все маршруты подтверждены")
                            })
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
            "DnsAlternative" => (
                Success,
                format!("{} · другой DNS вернул доступный адрес", source()),
            ),
            "FakeIpAnswer" => (
                Success,
                format!(
                    "{} · общий {} · выдан виртуальный адрес FakeIP",
                    source(),
                    e.field("family=")
                ),
            ),
            "FakeIpStats" => {
                let (level, state) = match e.field("state=") {
                    "ready" => (Info, "работает"),
                    "failed" => (Error, "ошибка адаптера"),
                    _ => (Info, "отключён"),
                };
                let mut title = format!(
                    "FakeIP · {state} · выдано ответов {} · отказов {} · TCP {} · UDP {}",
                    e.field("issued="),
                    e.field("refused="),
                    e.field("tcp="),
                    e.field("udp=")
                );
                #[cfg(windows)]
                if e.field("engine=") == "mihomo-1.19.35" {
                    let engine = "Mihomo 1.19.35";
                    if e.field("nativeDns=") == "1" {
                        title = format!(
                            "FakeIP · {state} · {engine} · {} · выдано ответов {} · отказов {} · замечено TCP {} · UDP не измеряется",
                            if e.field("unifiedTun=") == "1" && e.field("ipv4Only=") == "1" {
                                "единый TUN IPv4"
                            } else {
                                "встроенный DNS"
                            },
                            e.field("issued="),
                            e.field("refused="),
                            e.field("tcp=")
                        );
                    } else {
                        title.push_str(" · ");
                        title.push_str(engine);
                    }
                }
                let mut pressure = false;
                for (key, label) in [
                    ("tcpLimited=", "SYN сверх лимита TCP"),
                    ("udpLimited=", "пакетов сверх лимита UDP"),
                    ("udpRingDrops=", "потеряно UDP при заполнении буфера"),
                    ("connectFailed=", "неудачных подключений"),
                ] {
                    if let Ok(n @ 1..) = e.field(key).parse::<u64>() {
                        pressure = true;
                        #[cfg(windows)]
                        let label = if key == "connectFailed=" && e.field("nativeDns=") == "1" {
                            "отказов проверки пути"
                        } else {
                            label
                        };
                        title.push_str(&format!(" · {label} {n}"));
                    }
                }
                (
                    if pressure && state == "работает" {
                        Warning
                    } else {
                        level
                    },
                    title,
                )
            }
            "TcpPaths" => {
                let mismatch = ["newMismatch=", "initialMismatch=", "dnsMismatch="]
                    .iter()
                    .any(|key| e.field(key).parse::<u64>().is_ok_and(|n| n > 0));
                (
                    if mismatch { Warning } else { Info },
                    format!(
                        "{} · другой DNS объяснён правилом сети {} · без объяснения {} · нет привязки {} · несколько имён {} · FakeIP {} · расхождения TCP при старте {} и позже {} · расхождения DNS {}",
                        source(),
                        e.field("otherNetwork="),
                        e.field("otherUnexplained="),
                        e.field("missing="),
                        e.field("ambiguous="),
                        e.field("fakeIp="),
                        e.field("initialMismatch="),
                        e.field("newMismatch="),
                        e.field("dnsMismatch=")
                    ),
                )
            }
            "AnswerBlocked" if !e.field("conflicts=").is_empty() => {
                let mut title = format!(
                    "{} · ответ DNS заблокирован · разные маршруты · конфликтов {} из {}, доступно {}",
                    source(),
                    e.field("conflicts="),
                    e.field("addresses="),
                    e.field("usable=")
                );
                if !e.field("ip=").is_empty() {
                    title.push_str(&format!(" · ip={}", e.field("ip=")));
                }
                if !e.field("paths=").is_empty() {
                    title.push_str(&format!(" · интерфейсы {}", e.field("paths=")));
                }
                (Error, title)
            }
            "Busy" => {
                let reason = match e.field("queue=") {
                    "full" => "очередь запросов DNS заполнена",
                    "timeout" => "истекло время ожидания в очереди DNS",
                    "clients" => "слишком много одновременных запросов DNS",
                    _ => "локальная очередь DNS перегружена",
                };
                let mut title = format!("{} · {reason}", source());
                if !e.field("waitMs=").is_empty() {
                    title.push_str(&format!(
                        " · ожидание {} мс, занято {}, в очереди {}",
                        e.field("waitMs="),
                        e.field("active="),
                        e.field("queued=")
                    ));
                }
                (Warning, title)
            }
            "TcpStats" | "Сеанс" if e.stage == "TcpStats" || e.body.contains(" · TcpStats ") =>
            {
                // The same adapter index may now belong to another tunnel.
                let path = match e.body.split_once(" · TcpStats ") {
                    Some((session, _)) => format!("{session} · интерфейс {interface}"),
                    None => source(),
                };
                (
                    Info,
                    format!(
                        "{path} · TCP · соединений {}, уникальных IP {}, DNS через другой интерфейс {}, DNS неизвестен {}",
                        e.field("connections="),
                        e.field("unique="),
                        e.field("dnsOther="),
                        e.field("dnsUnknown=")
                    ),
                )
            }
            "DnsLane" => {
                let name = status
                    .lanes
                    .get(e.field("lane="))
                    .map_or_else(source, |name| format!("«{name}»"));
                (
                    Info,
                    format!(
                        "{name} · DNS · входящих {}, FakeIP выдано {}, отказов {}, восстановлений {}, ожидание до {} мс, запросов движка {}, обменов {}",
                        e.field("received="),
                        e.field("fakeIssued="),
                        e.field("fakeRefused="),
                        e.field("fakeRecovered="),
                        e.field("fakeMaxWaitMs="),
                        e.field("engineQueries="),
                        e.field("queries=")
                    ),
                )
            }
            "DnsStats" => {
                let volume = if e.field("received=").is_empty() {
                    format!("запросов {}", e.field("queries="))
                } else {
                    format!(
                        "входящих {}, по правилам {}, обменов {}, неудачных {}",
                        e.field("received="),
                        e.field("rule="),
                        e.field("queries="),
                        e.field("failed=")
                    )
                };
                let mut title = format!(
                    "{} · DNS · {volume}, среднее время {} мс, повторов {}, тайм-аутов {}, отказов очереди {}",
                    source(),
                    e.field("averageMs="),
                    e.field("retries="),
                    e.field("timeouts="),
                    e.field("busy=")
                );
                if !e.field("engineQueries=").is_empty() {
                    title.push_str(&format!(
                        " · FakeIP выдано {}, без данных {}, отказов {} (последний {}), восстановлений {}, ожиданий {} до {} мс, запросов движка {}",
                        e.field("fakeIssued="),
                        e.field("fakeNoData="),
                        e.field("fakeRefused="),
                        e.field("fakeFailure="),
                        e.field("fakeRecovered="),
                        e.field("fakeWaits="),
                        e.field("fakeMaxWaitMs="),
                        e.field("engineQueries=")
                    ));
                }
                match e.field("lastFailure=") {
                    "" | "-" => {}
                    "no-reply" => title.push_str(", последний сбой без ответа"),
                    "2" => title.push_str(", последний сбой SERVFAIL"),
                    "5" => title.push_str(", последний сбой REFUSED"),
                    code => title.push_str(&format!(", последний сбой RCODE {code}")),
                }
                if !e.field("joined=").is_empty() {
                    title.push_str(&format!(
                        ", объединено {}, проверок {}",
                        e.field("joined="),
                        e.field("probes=")
                    ));
                }
                if !e.field("peakQueued=").is_empty()
                    && ["busy=", "waits=", "peakQueued="]
                        .iter()
                        .any(|key| e.field(key).parse::<u64>().unwrap_or(0) > 0)
                {
                    title.push_str(&format!(
                        " · занято {} (пик {}), в очереди {} (пик {}), ожиданий {}, среднее {} мс, максимум {} мс",
                        e.field("active="),
                        e.field("peakActive="),
                        e.field("queued="),
                        e.field("peakQueued="),
                        e.field("waits="),
                        e.field("averageWaitMs="),
                        e.field("maxWaitMs=")
                    ));
                }
                (Info, title)
            }
            "DnsRecovered" => {
                if let Some(errors) = transport_errors.remove(interface) {
                    for index in errors {
                        groups[index].level = Warning;
                    }
                }
                (Success, format!("{} · связь с DNS восстановлена", source()))
            }
            "Socket" | "ResolverIo" => {
                transport_errors
                    .entry(interface)
                    .or_default()
                    .push(groups.len());
                let reason = match code {
                    "10060" => "DNS не ответил вовремя",
                    "10004" => "запрос DNS прерван",
                    _ => "сбой связи с DNS",
                };
                let mut title = format!("{} · {reason}", source());
                if !code.is_empty() && code != "0" {
                    title.push_str(&format!(" ({code})"));
                }
                (Error, title)
            }
            "AnswerRejected"
                if !e.stamp.is_empty()
                    && let Some(previous) = groups.last_mut()
                    && matches!(
                        previous.first.stage,
                        "AnswerBlocked" | "AddressConflict" | "UpstreamChanged"
                    )
                    && previous.first.stamp == e.stamp
                    && previous.first.field("interface=") == interface
                    && previous.first.index + 1 == e.index
                    && previous.count == 1
                    && count == 1 =>
            {
                // Older services logged both the routing decision and the same rejection at the socket.
                previous.ids.push(e.index);
                continue;
            }
            "AnswerBlocked" => {
                let reason = match e.field("reason=") {
                    "conflict" => "одному адресу нужны разные маршруты",
                    "pending" => "маршрут не подтверждён",
                    "reserved" => "адрес зарезервирован для DNS",
                    "expired" => "привязка адреса устарела",
                    "policy" => "путь закрыт правилами",
                    _ => "",
                };
                let mut title = format!("{} · ответ DNS заблокирован", source());
                if !reason.is_empty() {
                    title.push_str(" · ");
                    title.push_str(reason);
                }
                if !e.field("ip=").is_empty() {
                    title.push_str(&format!(" · ip={}", e.field("ip=")));
                }
                if !e.field("paths=").is_empty() {
                    title.push_str(&format!(" · интерфейсы {}", e.field("paths=")));
                }
                (Error, title)
            }
            "UpstreamChanged" => (
                Warning,
                format!("{} · путь DNS изменился во время запроса", source()),
            ),
            "NoUpstream" => (Warning, "Нет пути к серверу DNS".into()),
            "Windows" if e.body == "Windows · изменение состояния сети" => {
                (Info, e.body.into())
            }
            stage if let Some(reason) = diagnostic_failure(stage) => {
                let mut title = if interface.is_empty() || interface == "0" {
                    reason.to_owned()
                } else {
                    format!("{} · {reason}", source())
                };
                if !code.is_empty() && code != "0" {
                    title.push_str(&format!(" ({code})"));
                }
                (Error, title)
            }
            _ if e.stage.starts_with("[mgmt:")
                && e.body.contains(">STATE:")
                && e.body.contains(",CONNECTED,SUCCESS") =>
            {
                (Success, format!("{} VPN подключён", e.stage))
            }
            "Сеанс"
                if e.body
                    .contains(" · Сквозная проверка DNS · нет подтверждения") =>
            {
                (Warning, e.body.into())
            }
            "Сеанс"
                if e.body
                    .contains(" · Сквозная проверка DNS · Windows и Mihomo подтвердили ответ")
                    || e.body.contains(" · Запуск · все направления готовы · ")
                    || e.body
                        .contains(" · ответ DNS подтверждён, туннель сохранён") =>
            {
                (Success, e.body.into())
            }
            "Сеанс" if let Some((_, rest)) = e.body.split_once(" · Подключения Mihomo · ") => {
                (dial_level(dial_reason(rest)), e.body.into())
            }
            "Сеанс"
                if e.body
                    .split_once(" · Mihomo · ")
                    .is_some_and(|(_, msg)| dns_withdrawal(msg)) =>
            {
                (Error, e.body.into())
            }
            "Сеанс"
                if e.body
                    .contains(" · OpenVPN · новый PUSH без обязательного DNS · ") =>
            {
                (Warning, e.body.into())
            }
            "[router]"
                if matches!(
                    e.body,
                    "[router] Mihomo · сбой DNS, направление закрыто"
                        | "[router] OpenVPN · направление закрыто"
                ) =>
            {
                (Error, e.body.into())
            }
            "[router]"
                if matches!(
                    e.body,
                    "[router] Mihomo · DNS направления восстановлен"
                        | "[router] OpenVPN · направление открыто"
                ) =>
            {
                (Success, e.body.into())
            }
            "[router]"
                if e.body == "[router] OpenVPN · ожидание обязательного DNS под защитой PF" =>
            {
                (Warning, e.body.into())
            }
            "Сеанс" if e.body.contains(" · ошибка чтения рукопожатия · ") => {
                (Warning, e.body.into())
            }
            "Сеанс" if e.body.contains(" · чтение рукопожатия восстановлено · ") => {
                (Success, e.body.into())
            }
            "Сеанс"
                if e.body.contains(" · Проверка DNS · ")
                    && !e.body.contains(" · есть ответ · ") =>
            {
                (Warning, e.body.into())
            }
            _ if e.stage == "Ошибка"
                || e.body.contains(" · Ошибка ")
                || e.stage == "ERROR"
                || e.body.starts_with("[router] Ошибка ")
                || e.body.starts_with("[router] Ошибка:")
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
    groups
}

fn diagnostic_failure(stage: &str) -> Option<&'static str> {
    Some(match stage {
        "InvalidReply" => "Некорректный ответ DNS",
        "AnswerRejected" => "Ответ DNS заблокирован",
        "Windows" => "Ошибка Windows",
        "AddressConflict" | "RouteConflict" => "Конфликт маршрутов",
        "AddRoute" => "Не удалось добавить маршрут",
        "AnswerRouteNotSelected" => "Не подтверждён маршрут для ответа DNS",
        "ResolverMismatch" => "Интерфейс DNS не совпал с ожидаемым",
        "EngineLeaseMissing" => "Для запроса движка нет действующей привязки FakeIP",
        "EngineQueryRejected" => "Внутренний запрос DNS движка отклонён",
        "IPv6GatewayLookupFailed" => "Не удалось проверить шлюз IPv6",
        "TunnelAddressUnavailable" => "Адрес туннеля недоступен",
        _ => return None,
    })
}
