//! Only direction names and confirmed outcomes may leave the window.
use super::{Phase, Shell, Snapshot, Tray, view::TunnelPhase};
use serde::Deserialize;

#[derive(Debug, PartialEq)]
pub struct Notice {
    pub title: String,
    pub body: String,
    pub problem: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Blocked,
    OtherRules,
    Direct,
    DnsUnavailable,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(PartialEq)]
struct Outage {
    id: String,
    name: String,
    outcome: Outcome,
}

impl Outage {
    fn description(&self) -> String {
        let mut chars = self.name.chars().filter(|c| {
            !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        });
        let mut name: String = chars.by_ref().take(24).collect();
        if chars.next().is_some() {
            name.push('…');
        }
        match self.outcome {
            Outcome::Blocked => format!("🔒 «{name}» — трафик заблокирован"),
            Outcome::OtherRules => format!("«{name}» — VPN недоступен"),
            Outcome::Direct => format!("⚠ «{name}» — выход без VPN разрешён"),
            Outcome::DnsUnavailable => format!("«{name}» — DNS недоступен"),
            Outcome::Unknown => format!("«{name}» — путь не подтверждён"),
        }
    }
}

#[derive(Default, PartialEq)]
pub(super) struct Status {
    phase: Option<Phase>,
    minimal: bool,
    recovering: bool,
    outages: Vec<Outage>,
}

impl From<&Snapshot> for Status {
    fn from(state: &Snapshot) -> Self {
        let mut outages = Vec::new();
        if matches!(state.phase, Phase::Degraded | Phase::Blocked) {
            for route in &state.routes {
                if route.enabled
                    && let Some(tunnel) = &route.tunnel
                    && tunnel.phase != TunnelPhase::Connected
                    && !(state.phase == Phase::Degraded
                        && state.protection_mode() == super::ProtectionMode::MihomoIndependent
                        && tunnel.opening_direction())
                {
                    outages.push(Outage {
                        id: route.id.clone(),
                        name: route.name.clone(),
                        outcome: tunnel.outcome,
                    });
                }
            }
        }
        Self {
            // Like common startup, preserve the last confirmed state for the next banner.
            phase: Some(if state.opening_direction() {
                Phase::Starting
            } else {
                state.phase
            }),
            recovering: state.recovering_after_sleep(),
            minimal: state.protection_mode() == super::ProtectionMode::Minimal,
            outages,
        }
    }
}

impl Status {
    fn details(&self) -> String {
        self.outages
            .iter()
            .map(Outage::description)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn tip(&self) -> String {
        // Leave room for "Коммутатор: Работает частично · " in the 127-unit shell tip.
        if self.outages.len() <= 2 {
            let lines = self.details();
            if lines.encode_utf16().count() <= 94 {
                return lines;
            }
        }
        self.totals()
    }

    fn totals(&self) -> String {
        let mut lines = Vec::new();
        for (outcome, label) in [
            (Outcome::Blocked, "🔒 Заблокировано"),
            (Outcome::OtherRules, "Действуют остальные правила"),
            (Outcome::Direct, "⚠ Разрешено без VPN"),
            (Outcome::DnsUnavailable, "DNS недоступен"),
            (Outcome::Unknown, "Путь не подтверждён"),
        ] {
            let count = self.outages.iter().filter(|o| o.outcome == outcome).count();
            if count > 0 {
                lines.push(format!("{label} — {count}"));
            }
        }
        lines.join("\n")
    }

    fn combined(&self, old: &Self) -> String {
        if self.outages.len() <= 3 {
            return self.details();
        }
        // Put changed directions first even when their outcomes swap and the counts stay equal.
        let mut rows: Vec<_> = self.outages.iter().collect();
        rows.sort_by_key(|row| (old.outages.contains(row), row.outcome != Outcome::Direct));
        format!(
            "{}\n{}\nВсего по направлениям — {}",
            rows[0].description(),
            rows[1].description(),
            self.totals().replace('\n', ", ")
        )
    }

    fn notice(&self, old: &Self) -> Option<Notice> {
        let (title, body) = match self.phase {
            None => (
                "Служба недоступна".into(),
                "Не удалось проверить состояние VPN.".into(),
            ),
            Some(Phase::Starting | Phase::Stopping) => return None,
            Some(Phase::Protected) => (
                if matches!(
                    old.phase,
                    Some(
                        Phase::Degraded
                            | Phase::Blocked
                            | Phase::Unconfirmed
                            | Phase::Error
                            | Phase::Cleanup
                    )
                ) {
                    "VPN восстановлен"
                } else {
                    "VPN подключён"
                }
                .into(),
                "Трафик распределяется по правилам направлений.".into(),
            ),
            Some(Phase::Off) => (
                "VPN выключен".into(),
                "Маршрутизация через VPN остановлена.".into(),
            ),
            Some(Phase::Blocked | Phase::Degraded) if self.recovering => (
                super::WAKE_RECOVERY.into(),
                if self.phase == Some(Phase::Blocked) {
                    "Трафик заблокирован до восстановления связи."
                } else {
                    "Трафик недоступных VPN заблокирован. Остальные направления работают."
                }
                .into(),
            ),
            Some(Phase::Blocked) => (
                Phase::Blocked.title().into(),
                if self
                    .outages
                    .iter()
                    .any(|o| o.outcome == Outcome::DnsUnavailable)
                {
                    "DNS недоступен. Доступ закрыт для всех направлений."
                } else {
                    "Доступ закрыт для всех направлений до восстановления связи."
                }
                .into(),
            ),
            Some(Phase::Degraded) if self.minimal && self.outages.is_empty() => (
                "VPN без защиты".into(),
                "При обрыве VPN возможен прямой выход в сеть.".into(),
            ),
            Some(Phase::Degraded) => match self.outages.as_slice() {
                [] => (
                    "VPN работает частично".into(),
                    "Проверьте направления на «Обзоре».".into(),
                ),
                [one] => (
                    one.description(),
                    match one.outcome {
                        Outcome::Blocked => {
                            "VPN недоступен. Доступ закрыт до восстановления связи."
                        }
                        Outcome::Direct => "VPN недоступен. Сайты могут открываться напрямую.",
                        Outcome::OtherRules => {
                            "Действуют остальные правила. Возможен выход без рабочего VPN."
                        }
                        Outcome::DnsUnavailable => "Не удалось проверить DNS этого направления.",
                        Outcome::Unknown => "Проверьте состояние направления на «Обзоре».",
                    }
                    .into(),
                ),
                _ => ("VPN работает частично".into(), self.combined(old)),
            },
            Some(Phase::Unconfirmed) => (
                Phase::Unconfirmed.title().into(),
                "Неизвестно, заблокирован ли трафик вне VPN. Откройте «Обзор».".into(),
            ),
            Some(Phase::Error) => (
                "Ошибка VPN".into(),
                "Проверьте состояние на «Обзоре».".into(),
            ),
            Some(Phase::Cleanup) => (
                "Нужно восстановление сети".into(),
                "Проверьте состояние на «Обзоре».".into(),
            ),
        };
        Some(Notice {
            title,
            body,
            problem: !self.recovering && !matches!(self.phase, Some(Phase::Off | Phase::Protected)),
        })
    }
}

impl Shell {
    pub(super) fn deliver_notice<E>(&self, send: impl FnOnce(Notice) -> Result<(), E>) {
        // A disabled or failed banner must never turn into a dialog or a retry.
        if let Some(notice) = self.notice.take() {
            let _ = send(notice);
        }
    }

    pub(super) fn observe_status(&self, tray: &Tray, snapshot: Option<&Snapshot>) {
        let status = snapshot.map(Status::from).unwrap_or_default();
        tray.set_consequence(status.tip().into());
        let mut last = self.last_status.borrow_mut();
        // A failed startup poll is not a routing snapshot.
        if last.is_none() && status.phase.is_none() {
            return;
        }
        if let Some(old) = last.as_ref() {
            if old == &status {
                return;
            }
            // Removing a failed direction ends its alert, not its outage.
            // Remember the new baseline so a subsequent failure still fires.
            if snapshot.is_some_and(|s| {
                s.idle_headline().is_some()
                    || (s.phase == Phase::Protected
                        && !old.outages.is_empty()
                        && old
                            .outages
                            .iter()
                            .all(|o| s.routes.iter().any(|r| r.id == o.id && !r.enabled)))
            }) {
                self.notice.take();
                *last = Some(status);
                return;
            }
            // A reconnect may pass through Starting before the service confirms recovery.
            let Some(banner) = status.notice(old) else {
                self.notice.take();
                return;
            };
            self.notice.replace(Some(banner));
        }
        *last = Some(status);
    }
}
