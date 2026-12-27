use super::*;
use std::collections::{BTreeSet, VecDeque};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct State {
    sample: Option<Sample>,
    listening: bool,
    problems: Vec<Failure>,
    dns_issues: Vec<DnsIssue>,
    other_issues: Vec<SessionIssue>,
}

// Never keep domains or application data in the session summary.
#[derive(Deserialize, PartialEq)]
struct SessionIssue {
    lane: String,
    reason: String,
    count: i32,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Sample {
    generation: String,
    stamp: i64,
    valid: bool,
    down: f64,
    up: f64,
    active: i32,
    unknown: i32,
    lanes: Vec<Lane>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Lane {
    name: String,
    down: f64,
    up: f64,
    active: i32,
    seen: i32,
    failed: i32,
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(default)]
struct Failure {
    lane: String,
    reason: String,
    host: String,
    time: String,
    count: i32,
}

// Unlike the recent failures, a DNS group spans all observed ports and
// transports for the same lane and reason, even when recording is off.
#[derive(Deserialize, PartialEq)]
struct DnsIssue {
    lane: String,
    reason: String,
    count: i32,
    domains: u64,
    repeats: u64,
    unattributed: u64,
    #[serde(default)]
    by_domain: String,
}

#[derive(Default)]
pub(super) struct History {
    samples: VecDeque<Sample>,
    problems: Vec<Failure>,
    dns_issues: Vec<DnsIssue>,
    other_issues: Vec<SessionIssue>,
    listening: bool,
}

fn speed(n: f64) -> String {
    let kbits = n / 125.;
    if kbits > 0. && kbits < 1. {
        return "<1 Кбит/с".into();
    }
    let (value, units) = if kbits >= 1_000_000. {
        (kbits / 1_000_000., "Гбит/с")
    } else if kbits >= 1000. {
        (kbits / 1000., "Мбит/с")
    } else {
        (kbits, "Кбит/с")
    };
    let value = if value >= 100. {
        value.round()
    } else {
        (value * 10.).round() / 10.
    };
    format!("{value} {units}").replace('.', ",")
}

// Use round ticks in bits/s. The samples from the service are in bytes/s.
fn chart_scale(peak: f64) -> f64 {
    let kbits = (peak / 125.).max(2.);
    let unit = 10_f64.powf(kbits.log10().floor());
    let step = if kbits <= unit {
        1.
    } else if kbits <= 2. * unit {
        2.
    } else if kbits <= 5. * unit {
        5.
    } else {
        10.
    };
    step * unit * 125.
}

fn rates(s: &Sample, lane: &str) -> Option<(f64, f64)> {
    if !s.valid {
        return None;
    }
    if lane.is_empty() {
        return Some((s.down, s.up));
    }
    let item = s.lanes.iter().find(|l| l.name == lane)?;
    Some((item.down, item.up))
}

// Only an unambiguous match against applied directions can supply a role.
pub(super) fn lane_kinds(w: &DesktopWindow) -> HashMap<String, LaneKind> {
    let fallback = w.get_live_fallback();
    let mut kinds = HashMap::new();
    for route in w.get_live_routes().iter() {
        let kind = if route.vpn == "direct" {
            LaneKind::Direct
        } else if route.id == fallback {
            LaneKind::Personal
        } else {
            LaneKind::Work
        };
        kinds
            .entry(route.name.to_string())
            .and_modify(|k| *k = LaneKind::Other)
            .or_insert(kind);
    }
    kinds
}

impl History {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.samples.len()
    }
    fn push(&mut self, s: Sample) -> bool {
        if let Some(old) = self.samples.back() {
            if old.generation != s.generation || old.stamp > s.stamp {
                self.samples.clear();
            } else if old.stamp == s.stamp {
                return false;
            }
        }
        while self.samples.len() >= 1801
            || self
                .samples
                .front()
                .is_some_and(|p| s.stamp - p.stamp > 3600000)
        {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
        true
    }

    // Recorded failure groups can contain hostnames. A frozen graph must not
    // keep them after the service has cleared the recording.
    pub(super) fn clear_recording(&mut self, w: &DesktopWindow) {
        self.problems.clear();
        w.set_problems(ModelRc::default());
        w.set_show_problems(false);
        w.set_problem_lane("".into());
    }

    pub(super) fn clear(&mut self, w: &DesktopWindow) {
        if self.samples.is_empty() {
            return;
        }
        *self = Self::default();
        w.set_monitor_ready(false);
        w.set_sample_time("".into());
        w.set_monitor_fresh(false);
        w.set_chart_lane("".into());
        self.clear_recording(w);
        w.set_session_issues(ModelRc::default());
        w.set_lanes(ModelRc::default());
        w.set_speeds(ModelRc::default());
    }

    pub(super) fn receive(&mut self, w: &DesktopWindow, mut state: State, colors_changed: bool) {
        // After a pause the service can return an empty snapshot until its next tick.
        let Some(s) = state.sample else {
            w.set_monitor_fresh(false);
            return;
        };
        if self
            .samples
            .back()
            .is_some_and(|last| last.generation != s.generation)
        {
            w.set_chart_lane("".into());
            w.set_show_problems(false);
            w.set_problem_lane("".into());
        }
        let fresh = self.push(s);
        if fresh {
            w.set_monitor_fresh(true);
        }
        // On macOS anonymous non-DNS counts arrive in problems. Take the
        // snapshot here so clearing recorded names can't erase the reasons.
        if state.other_issues.is_empty() {
            state.other_issues.extend(
                state
                    .problems
                    .iter()
                    .filter(|p| {
                        p.host.is_empty() && !p.reason.is_empty() && !p.reason.starts_with("DNS · ")
                    })
                    .map(|p| SessionIssue {
                        lane: p.lane.clone(),
                        reason: p.reason.clone(),
                        count: p.count,
                    }),
            );
        }
        let failures_changed = self.problems != state.problems
            || self.dns_issues != state.dns_issues
            || self.other_issues != state.other_issues
            || self.listening != state.listening;
        self.problems = state.problems;
        self.dns_issues = state.dns_issues;
        self.other_issues = state.other_issues;
        self.listening = state.listening;

        if w.get_monitor_open() {
            if fresh || !w.get_monitor_ready() {
                self.show(w);
            } else if failures_changed || colors_changed {
                self.show_counts(w);
            }
        }
    }

    pub(super) fn show_time(&self, w: &DesktopWindow) {
        let Some(s) = self.samples.back() else { return };
        let t = (s.stamp.div_euclid(1000) + i64::from(w.get_utc_offset())).rem_euclid(86400);
        w.set_sample_time(format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60).into());
    }

    pub(super) fn show(&self, w: &DesktopWindow) {
        let Some(s) = self.samples.back() else { return };
        self.show_time(w);
        w.set_monitor_ready(true);
        let selected = w.get_chart_lane();
        let lane = selected.as_str();
        let window_ms = match w.get_chart_period() {
            1 => 300000,
            2 => 3600000,
            _ => 60000,
        };
        let bins = if window_ms == 60000 { 30 } else { 90 };
        let mut points = vec![None; bins];
        for p in self.samples.iter().rev() {
            let age = s.stamp - p.stamp;
            if age >= window_ms {
                break;
            }
            let index = bins - 1 - (age * bins as i64 / window_ms) as usize;
            if let Some((down, up)) = rates(p, lane) {
                let (d, u, n) = points[index].get_or_insert((0., 0., 0.));
                *d += down;
                *u += up;
                *n += 1.;
            }
        }
        let peak = points
            .iter()
            .flatten()
            .map(|(d, u, n)| f64::max(*d, *u) / n)
            .fold(0., f64::max);
        let max = chart_scale(peak);
        // Keep the entire axis in the unit shown at the top, even below 1 Mbit/s.
        let divisor = if max >= 125_000_000. {
            125_000_000.
        } else if max >= 125_000. {
            125_000.
        } else {
            125.
        };
        update_rows(
            w.get_scale_ticks(),
            (0..5).rev().map(|n| {
                if n == 4 {
                    speed(max).into()
                } else {
                    (max / divisor * f64::from(n) / 4.)
                        .to_string()
                        .replace('.', ",")
                        .into()
                }
            }),
            |rows| w.set_scale_ticks(rows),
        );
        update_rows(
            w.get_speeds(),
            points.into_iter().enumerate().map(|(i, rate)| {
                let age = (bins - 1 - i) * window_ms as usize / bins / 1000;
                let (down, up, label) = match rate {
                    Some((d, u, n)) => (
                        d / n / max,
                        u / n / max,
                        format!("↓ {}   ↑ {}", speed(d / n), speed(u / n)),
                    ),
                    None => (0., 0., "нет замера".to_string()),
                };
                SpeedPoint {
                    measured: rate.is_some(),
                    down: down as f32,
                    up: up as f32,
                    label: format!("−{}:{:02}   {label}", age / 60, age % 60).into(),
                }
            }),
            |rows| w.set_speeds(rows),
        );
        let (down, up) = rates(s, lane)
            .map(|(d, u)| (speed(d), speed(u)))
            .unwrap_or_else(|| ("—".into(), "—".into()));
        let reading = |text: &str| {
            let (value, unit) = text.split_once(' ').unwrap_or((text, ""));
            Reading {
                value: value.into(),
                unit: unit.into(),
            }
        };
        w.set_download(reading(&down));
        w.set_upload(reading(&up));
        let active = if lane.is_empty() {
            Some(s.active)
        } else {
            s.lanes.iter().find(|l| l.name == lane).map(|l| l.active)
        };
        let unknown = if lane.is_empty() { s.unknown } else { 0 };
        w.set_active_count(active.map_or_else(|| "—".into(), |n| n.to_string().into()));
        w.set_unknown_count(unknown);
        let mut summary = active.map_or_else(
            || "Нет данных по направлению".into(),
            |n| format!("Активных соединений: {n}"),
        );
        if unknown > 0 {
            summary.push_str(&format!("  ·  без данных о выходе: {unknown}"));
        }
        w.set_monitor_summary(summary.into());
        self.show_counts(w);
    }

    fn show_counts(&self, w: &DesktopWindow) {
        let Some(s) = self.samples.back() else { return };
        let kinds = lane_kinds(w);
        let kind = |name: &str| kinds.get(name).copied().unwrap_or(LaneKind::Other);
        w.set_chart_kind(kind(w.get_chart_lane().as_str()));
        // A dial may post between graph ticks. Counts and grouped reasons overlap,
        // and a bounded list can be shorter than the full session counter.
        let failed = |lane: &Lane| {
            if s.lanes.iter().filter(|l| l.name == lane.name).count() != 1 {
                return lane.failed;
            }
            let grouped = self
                .dns_issues
                .iter()
                .filter(|p| p.lane == lane.name)
                .map(|p| p.count)
                .chain(
                    self.other_issues
                        .iter()
                        .filter(|p| p.lane == lane.name)
                        .map(|p| p.count),
                )
                .fold(0_i32, i32::saturating_add);
            lane.failed.max(grouped)
        };
        w.set_failed_count(
            s.lanes
                .iter()
                .fold(0_i32, |n, l| n.saturating_add(failed(l))),
        );
        update_rows(
            w.get_lanes(),
            s.lanes.iter().map(|l| {
                let count = failed(l);
                LaneRow {
                    name: l.name.as_str().into(),
                    kind: kind(&l.name),
                    level: if count > 0
                        && self
                            .dns_issues
                            .iter()
                            .filter(|p| {
                                p.lane == l.name && log::dial_level(&p.reason) == LogLevel::Info
                            })
                            .fold(0_i32, |n, p| n.saturating_add(p.count))
                            == count
                    {
                        LogLevel::Info
                    } else {
                        LogLevel::Warning
                    },
                    activity: format!("{} / {}", l.active, l.seen).into(),
                    down: if s.valid {
                        speed(l.down).into()
                    } else {
                        "—".into()
                    },
                    up: if s.valid {
                        speed(l.up).into()
                    } else {
                        "—".into()
                    },
                    failed: if self.listening || count > 0 {
                        count.to_string().into()
                    } else {
                        "—".into()
                    },
                }
            }),
            |rows| w.set_lanes(rows),
        );
        let problems = self
            .problems
            .iter()
            .map(|p| ProblemRow {
                lane: p.lane.as_str().into(),
                kind: kind(&p.lane),
                level: log::dial_level(&p.reason),
                host: p.host.as_str().into(),
                title: match p.reason.as_str() {
                    "DNS · нет IP-адреса" => log::dns_summary(&p.reason),
                    "DNS · NXDOMAIN" => "DNS · имя не найдено (NXDOMAIN)",
                    "DNS · NODATA" => "DNS · нет записи нужного типа (NODATA)",
                    reason => reason,
                }
                .into(),
                time: p.time.as_str().into(),
                count: p.count,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        // The filtered list in Slint depends on the identity of this model.
        if !w.get_problems().iter().eq(problems.iter().cloned()) {
            w.set_problems(model(problems));
        }
        let mut totals: Vec<_> = self
            .dns_issues
            .iter()
            .map(|p| ProblemRow {
                lane: p.lane.as_str().into(),
                kind: kind(&p.lane),
                level: log::dial_level(&p.reason),
                title: p.reason.as_str().into(),
                explanation: log::dns_summary(&p.reason).into(),
                totals: log::dns_counts(p.domains, p.repeats, p.unattributed).into(),
                domains: log::dns_breakdown(&p.by_domain, p.domains, p.repeats).into(),
                count: p.count,
                ..Default::default()
            })
            .collect();
        totals.extend(self.other_issues.iter().map(|p| ProblemRow {
            lane: p.lane.as_str().into(),
            kind: kind(&p.lane),
            title: p.reason.as_str().into(),
            count: p.count,
            level: LogLevel::Warning,
            ..Default::default()
        }));
        // Missing history or a service without the new fields.
        for lane in &s.lanes {
            let missing = totals
                .iter()
                .filter(|p| p.lane == lane.name)
                .fold(lane.failed, |n, p| n.saturating_sub(p.count));
            if missing > 0 {
                totals.push(ProblemRow {
                    lane: lane.name.as_str().into(),
                    kind: kind(&lane.name),
                    title: "Прочие сбои подключения".into(),
                    explanation: "Служба сохранила число попыток без подробностей.".into(),
                    count: missing,
                    level: LogLevel::Warning,
                    ..Default::default()
                });
            }
        }
        if !w.get_session_issues().iter().eq(totals.iter().cloned()) {
            w.set_session_issues(model(totals));
        }
        w.set_problem_hint(
            if self.listening {
                "Одинаковые сбои объединены. Время последней попытки"
            } else {
                "Данные о новых сбоях пока недоступны."
            }
            .into(),
        );
    }
}

// Keep the chart segments and lane delegates alive between samples.
fn update_rows<T: Clone + PartialEq + 'static>(
    current: ModelRc<T>,
    rows: impl ExactSizeIterator<Item = T>,
    replace: impl FnOnce(ModelRc<T>),
) {
    if current.row_count() != rows.len() {
        replace(model(rows));
        return;
    }
    for (i, row) in rows.enumerate() {
        if current.row_data(i).as_ref() != Some(&row) {
            current.set_row_data(i, row);
        }
    }
}

pub(super) fn main_event(event: &LogEvent) -> bool {
    if matches!(event.level, LogLevel::Warning | LogLevel::Error) {
        return true;
    }
    let t = event.title.as_str();
    ![
        "NCSI ·",
        "WFP ·",
        "без смены сети",
        "Системный DNS ·",
        "Проверка сайта ·",
        "TAP готов",
        "ожидание TAP",
        "Остановка Tunnel",
        "Процесс остановлен",
        "запуск TUN",
        "TUN и DNS каждого",
        "проверка после сна",
        "DNS · входящих",
        "TCP ·",
        "шлюзов IPv4=",
    ]
    .iter()
    .any(|needle| t.contains(needle))
        || t.contains("сеть изменилась")
        || t.ends_with(" · нет сети")
        || t.contains("Автозапуск")
        || t.contains("Ручной запуск")
}

pub(super) fn filter(w: &DesktopWindow, entries: &[view::TrafficEntry]) -> Vec<usize> {
    let mut names: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    let mode = w.get_traffic_mode();
    let mut exits = BTreeSet::new();
    let mut apps = BTreeSet::new();
    for e in entries {
        exits.insert(e.via_label());
        apps.insert(e.app.as_str());
        if mode == 1
            && !e.name.is_empty()
            && !e.reverse_name()
            && e.address.parse::<std::net::IpAddr>().is_ok()
        {
            names.entry(&e.address).or_default().insert(&e.name);
        }
    }
    let lane = w.get_exit_filter();
    let app = w.get_app_filter();
    if !lane.is_empty() {
        exits.insert(&lane);
    }
    if !app.is_empty() {
        apps.insert(&app);
    }
    let options = |title: &str, items: BTreeSet<&str>| {
        std::iter::once(SharedString::from(title))
            .chain(items.into_iter().map(SharedString::from))
            .collect::<Vec<_>>()
    };
    let vias = options("Все направления", exits);
    let list = options("Все приложения", apps);
    if !w.get_exit_options().iter().eq(vias.iter().cloned()) {
        w.set_exit_options(model(vias));
    }
    if !w.get_app_options().iter().eq(list.iter().cloned()) {
        w.set_app_options(model(list));
    }
    let proto = w.get_proto_filter();
    view::traffic_rows(
        entries,
        w.get_traffic_query().as_str(),
        w.get_traffic_sort_column(),
        w.get_traffic_sort_ascending(),
    )
    .into_iter()
    .filter(|&i| {
        let e = &entries[i];
        (lane.is_empty() || e.via_label() == lane.as_str())
            && (app.is_empty() || e.app == app.as_str())
            && (proto == 0
                || e.proto
                    .eq_ignore_ascii_case(if proto == 1 { "tcp" } else { "udp" }))
            && match mode {
                1 => names
                    .get(e.address.as_str())
                    .is_some_and(|v| v.len() > 1 && v.contains(e.name.as_str())),
                2 => !w.get_engine_monitor() || e.mismatch,
                3 => true,
                _ => !(e.system || e.component || e.own_check),
            }
    })
    .collect()
}

pub(super) fn path(e: &view::TrafficEntry) -> String {
    if e.name_source != "mihomo" {
        return format!(
            "{} → {} · {} · интерфейс {}",
            e.app,
            e.host(),
            e.detail(),
            e.via
        );
    }
    let label = |s: &str| {
        if s.is_empty() {
            "—".to_string()
        } else {
            s.to_string()
        }
    };
    format!(
        "{} → {} · {}    FakeIP {}    IP {}\n{} · по правилам {} → выход Mihomo {}{}",
        e.app,
        label(e.host()),
        e.detail(),
        label(&e.fake),
        label(&e.address),
        e.rule,
        label(&e.planned),
        e.via,
        if e.mismatch {
            " · расхождение"
        } else {
            ""
        }
    )
}
