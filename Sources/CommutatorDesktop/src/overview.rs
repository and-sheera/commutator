//! Overview actions always start from the last applied snapshot.
use super::*;
use commutator_routing::{network::Network, rules};

pub(super) fn status(state: &Snapshot, row: &Row, clock: Clock) -> (String, String) {
    use ProfileState::*;
    let phase = profile_state(state.phase, state.running, row);
    let mut help = String::new();
    let text = if !row.enabled && !row.broken {
        "Выключено"
    } else if state.phase == Phase::Blocked {
        "Заблокировано"
    } else if state.phase == Phase::Unconfirmed {
        "Нет данных"
    } else if row.broken {
        "Выбрать VPN"
    } else if row.vpn == "direct" {
        "Без VPN"
    } else if !state.running {
        "Включится с VPN"
    } else {
        match phase {
            Connected => {
                if let Some(start) = row
                    .tunnel
                    .and_then(|t| t.since)
                    .filter(|s| *s > 0 && *s <= clock.now)
                {
                    let minutes = (clock.now - start) / 60;
                    let elapsed = match minutes {
                        0 => "менее минуты".into(),
                        1..60 => format!("{minutes} мин"),
                        60..1440 => format!("{} ч {} мин", minutes / 60, minutes % 60),
                        _ => format!(
                            "{} д {} ч {} мин",
                            minutes / 1440,
                            minutes / 60 % 24,
                            minutes % 60
                        ),
                    };
                    help = format!(
                        "Подключено с {}\nПродолжительность подключения — {elapsed}.",
                        clock.time(start)
                    );
                }
                "Подключено"
            }
            Blocked => "Заблокировано",
            Failed | Dns => "Ошибка",
            Checking | Connecting => "Подключение",
            Reconnecting => "Восстановление",
            Direct => "Без VPN",
            _ if state.phase == Phase::Starting => "Подключение",
            _ => "Нет данных",
        }
    };
    (text.into(), help)
}

// The overview and both quick panels present the same applied snapshot.
pub(super) fn headline(state: &Snapshot, rows: &[Row]) -> String {
    if let Some(title) = state.idle_headline() {
        return title.into();
    }
    if state.opening_direction() {
        return OPENING_DIRECTION.into();
    }
    if state.recovering_after_sleep() {
        return WAKE_RECOVERY.into();
    }
    match state.phase {
        Phase::Off => "VPN выключен".into(),
        Phase::Starting => "Включаем VPN".into(),
        Phase::Stopping => "Выключаем VPN".into(),
        Phase::Protected | Phase::Degraded
            if state.protection_mode() == ProtectionMode::Minimal =>
        {
            "Без защиты".into()
        }
        Phase::Degraded => "VPN работает частично".into(),
        Phase::Protected => {
            let count = rows
                .iter()
                .filter(|r| {
                    r.enabled
                        && r.vpn != "direct"
                        && profile_state(state.phase, state.running, r) == ProfileState::Connected
                })
                .map(|r| r.vpn)
                .collect::<HashSet<_>>()
                .len();
            match count {
                2 => "Оба VPN подключены".into(),
                1 => "Подключён один VPN".into(),
                0 => "VPN включён".into(),
                n => format!("Подключено VPN: {n}"),
            }
        }
        phase => phase.title().into(),
    }
}

pub(super) fn degraded_summary(state: &Snapshot, rows: &[Row], original: String) -> String {
    let opening = rows
        .iter()
        .filter(|r| r.enabled && r.tunnel.is_some_and(Tunnel::opening_direction))
        .map(|r| format!("«{}»", r.name))
        .collect::<Vec<_>>()
        .join(", ");
    if state.opening_direction() {
        let mut text = if state.routes.iter().any(|r| {
            r.enabled
                && state.dedicated_work(r)
                && r.tunnel.as_ref().is_some_and(Tunnel::opening_direction)
        }) {
            format!(
                "Подключение — {opening}. Пока «Работа» подключается, действуют остальные правила."
            )
        } else {
            format!("До подключения VPN трафик через {opening} закрыт.")
        };
        if state.fallback_blocked {
            text.push_str(" Остальной трафик заблокирован.");
        }
        return text;
    }
    let blocked = rows
        .iter()
        .filter(|r| profile_state(state.phase, state.running, r) == ProfileState::Blocked)
        .map(|r| format!("«{}»", r.name))
        .collect::<Vec<_>>();
    if rows.iter().any(|r| {
        r.enabled
            && r.tunnel
                .is_some_and(|t| t.outcome == notice::Outcome::OtherRules)
    }) {
        let mut text = "«Работа» недоступна. Действуют остальные правила.".to_owned();
        if !blocked.is_empty() {
            text.push_str(&format!(
                " Трафик через {} заблокирован.",
                blocked.join(", ")
            ));
        } else if state.fallback_blocked {
            text.push_str(" Остальной трафик заблокирован.");
        }
        return text;
    }
    if blocked.is_empty() {
        // Windows can lose Internet reachability while the fallback still has its grant.
        #[cfg(windows)]
        if state.protection_mode() == ProtectionMode::MihomoIndependent
            && !state.recovering_after_sleep()
            && let Some(personal) = rows.iter().find(|r| {
                r.fallback
                    && r.vpn != "direct"
                    && profile_state(state.phase, state.running, r) == ProfileState::Reconnecting
            })
        {
            let mut text = format!("Связь через «{}» не подтверждена.", personal.name);
            if !opening.is_empty() {
                text.push_str(&format!(" Подключение — {opening}."));
            }
            return text;
        }
        return original;
    }
    let names = blocked.join(", ");
    if !opening.is_empty() {
        return format!("Подключение — {opening}. Трафик через {names} заблокирован.");
    }
    let what = if blocked.len() == 1 {
        "направления"
    } else {
        "направлений"
    };
    let mut remaining = rows
        .iter()
        .filter(|r| {
            r.enabled && profile_state(state.phase, state.running, r) != ProfileState::Blocked
        })
        .peekable();
    let other = if remaining.peek().is_some()
        && remaining.all(|r| {
            r.vpn == "direct"
                || profile_state(state.phase, state.running, r) == ProfileState::Connected
        }) {
        " Остальные направления работают."
    } else {
        ""
    };
    format!("Трафик {what} {names} заблокирован.{other}")
}

fn exact(host: &str, text: &str) -> bool {
    rules::site_rule(host, text).is_ok_and(|r| r.existing.is_some())
}
fn covers(host: &str, text: &str) -> bool {
    rules::parse(text)
        .unwrap_or_default()
        .into_iter()
        .any(|rule| match host.parse() {
            Ok(ip) => Network::parse(&rule.normalized).is_some_and(|net| net.contains(ip)),
            Err(_) => {
                rule.kind == rules::Kind::Domain && host.ends_with(&format!(".{}", rule.normalized))
            }
        })
}
fn remove_exact(host: &str, text: &str) -> SharedString {
    text.split_inclusive(rules::NEWLINES)
        .filter(|l| !exact(host, l.trim()))
        .collect::<String>()
        .into()
}
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Change {
    host: String,
    target: String,
    from: Option<String>,
    warning: String,
    name: String,
}
impl Change {
    pub(super) fn confirm(self, w: &DesktopWindow, shell: &Shell) -> Next {
        if w.get_site_rule_host() != self.host
            || !w.get_online()
            || w.get_needs_migration()
            || w.get_migrated_draft()
        {
            return Next::Nothing;
        }
        let mut rows: Vec<_> = w.get_live_routes().iter().collect();
        if Change::plan(
            &w.get_rule_directions().iter().collect::<Vec<_>>(),
            &self.host,
            &self.target,
        )
        .as_ref()
            != Some(&self)
        {
            w.set_site_feedback("Маршруты изменились. Проверьте сайт ещё раз.".into());
            return Next::Nothing;
        }
        if let Some(from) = &self.from {
            for r in &mut rows {
                if r.id == *from {
                    r.rules = remove_exact(&self.host, &r.rules);
                }
                if r.id == self.target && !exact(&self.host, &r.rules) {
                    r.rules = format!("{}\n{}", r.rules.trim_end(), self.host)
                        .trim_start_matches('\n')
                        .into();
                }
            }
            shell.after_save.set(Some(AfterSave::Site(self)));
            shell.keep_draft.set(w.get_dirty());
            Next::Send(draft_request(
                "save_routes",
                rows.into_iter(),
                &w.get_live_fallback(),
            ))
        } else {
            Next::Send(json!({"op":"add_site_rule","id":self.target,"text":self.host}))
        }
    }

    fn plan(rows: &[Route], host: &str, target: &str) -> Option<Self> {
        let index = rows.iter().position(|r| r.id == target)?;
        let dest = &rows[index];
        let mut notes = Vec::new();
        let mut from = None;
        for (i, r) in rows.iter().enumerate() {
            if i == index {
                continue;
            }
            if exact(host, &r.rules) {
                from = Some(r.id.to_string());
                notes.push(format!(
                    "Перенести {host} из «{}» в «{}»?",
                    r.name, dest.name
                ));
            }
            if i < index && r.enabled && covers(host, &r.rules) {
                notes.push(format!(
                    "Более общее правило в «{}» имеет приоритет. Путь сайта не изменится.",
                    r.name
                ));
            }
        }
        if !dest.enabled {
            notes.push(format!(
                "Направление «{}» выключено. Правило заработает после включения.",
                dest.name
            ));
        }
        Some(Self {
            host: host.into(),
            target: target.into(),
            from,
            warning: notes.join("\n"),
            name: dest.name.to_string(),
        })
    }
    pub(super) fn saved(self, w: &DesktopWindow, draft: &VecModel<Route>) {
        if let Some(from) = self.from
            && let Some(i) = draft.iter().position(|r| r.id == from)
            && let Some(mut r) = draft.row_data(i)
        {
            r.rules = remove_exact(&self.host, &r.rules);
            draft.set_row_data(i, r);
        }
        SiteRule {
            id: self.target,
            host: self.host.clone(),
        }
        .merge_into(draft);
        w.set_site_feedback(format!("{} перенесён в «{}».", self.host, self.name).into());
    }
}

pub(super) fn add(shell: &Shell, w: &DesktopWindow, target: &str) -> Next {
    let host = w.get_site_rule_host();
    if host.is_empty() || w.get_needs_migration() || w.get_migrated_draft() {
        return Next::Nothing;
    }
    let rows: Vec<_> = w.get_rule_directions().iter().collect();
    let Some(change) = Change::plan(&rows, &host, target) else {
        return Next::Nothing;
    };
    if exact(&host, &rows.iter().find(|r| r.id == target).unwrap().rules) && change.from.is_none() {
        w.set_site_feedback(format!("{host} уже в направлении «{}».", change.name).into());
        return Next::Nothing;
    }
    if !change.warning.is_empty() {
        let dialog = ask(
            "Изменить правило сайта?",
            &change.warning,
            if change.from.is_some() {
                &["Перенести", "Отмена"]
            } else {
                &["Добавить", "Отмена"]
            },
            false,
        );
        return shell.put(Question::Site(change), dialog);
    }
    change.confirm(w, shell)
}
