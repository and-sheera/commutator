use super::*;
use std::collections::{BTreeSet, VecDeque};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct State {
    sample: Option<Sample>,
    listening: bool,
    problems: Vec<Failure>,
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct Failure {
    lane: String,
    reason: String,
    host: String,
    time: String,
    count: i32,
}

#[derive(Default)]
pub(super) struct History {
    samples: VecDeque<Sample>,
    problems: Vec<Failure>,
    listening: bool,
}

fn speed(n: f64) -> String {
    if n >= 125000. {
        format!("{:.1} Мбит/с", n / 125000.)
    } else {
        format!("{:.0} Кбит/с", n / 125.)
    }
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

impl History {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.samples.len()
    }
    fn push(&mut self, s: Sample) {
        if let Some(old) = self.samples.back() {
            if old.generation != s.generation || old.stamp > s.stamp {
                self.samples.clear();
            } else if old.stamp == s.stamp {
                return;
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
    }

    pub(super) fn receive(&mut self, w: &DesktopWindow, state: Option<State>) {
        let state = state.unwrap_or_default();
        let Some(s) = state.sample else {
            *self = Self::default();
            w.set_chart_paused(false);
            w.set_monitor_ready(false);
            w.set_chart_lane("".into());
            w.set_problems(model(Vec::<ProblemRow>::new()));
            w.set_lanes(model(Vec::<LaneRow>::new()));
            w.set_speeds(model(Vec::<SpeedPoint>::new()));
            return;
        };
        if self
            .samples
            .back()
            .is_some_and(|last| last.generation != s.generation)
        {
            w.set_chart_paused(false);
            w.set_chart_lane("".into());
        }
        self.push(s);
        self.problems = state.problems;
        self.listening = state.listening;

        if !w.get_chart_paused() {
            self.show(w);
        }
    }

    pub(super) fn show(&self, w: &DesktopWindow) {
        let Some(s) = self.samples.back() else { return };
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
        for p in &self.samples {
            let age = s.stamp - p.stamp;
            if age >= window_ms {
                continue;
            }
            let index = bins - 1 - (age * bins as i64 / window_ms) as usize;
            if let Some((down, up)) = rates(p, lane) {
                let (d, u, n) = points[index].get_or_insert((0., 0., 0.));
                *d += down;
                *u += up;
                *n += 1.;
            }
        }
        let max = points
            .iter()
            .flatten()
            .map(|(d, u, n)| f64::max(*d, *u) / n)
            .fold(1., f64::max);
        w.set_speeds(model(points.into_iter().enumerate().map(|(i, rate)| {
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
        })));
        let (down, up) = rates(s, lane)
            .map(|(d, u)| (speed(d), speed(u)))
            .unwrap_or_else(|| ("—".into(), "—".into()));
        w.set_rate_down(down.into());
        w.set_rate_up(up.into());
        w.set_monitor_summary(
            format!(
                "Активно {}  ·  выход не определён у {}",
                s.active, s.unknown
            )
            .into(),
        );
        w.set_lanes(model(s.lanes.iter().map(|l| LaneRow {
            name: l.name.as_str().into(),
            activity: format!("{} / {}", l.active, l.seen).into(),
            speed: if s.valid {
                format!("↓ {}   ↑ {}", speed(l.down), speed(l.up)).into()
            } else {
                "—".into()
            },
            failed: if self.listening || l.failed > 0 {
                l.failed.to_string().into()
            } else {
                "—".into()
            },
        })));
        w.set_problems(model(self.problems.iter().map(|p| ProblemRow {
            lane: p.lane.as_str().into(),
            host: p.host.as_str().into(),
            title: p.reason.as_str().into(),
            time: p.time.as_str().into(),
            count: p.count,
        })));
        w.set_problem_hint(
            if self.listening {
                "Сбои Mihomo с учётом повторов · последний сбой по местному времени"
            } else {
                "Поток ошибок пока не подтверждён"
            }
            .into(),
        );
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
        || t.contains("Ручной запуск")
}

pub(super) fn filter<'a>(
    w: &DesktopWindow,
    entries: &'a [view::TrafficEntry],
) -> Vec<&'a view::TrafficEntry> {
    let mut names: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    let mut exits = BTreeSet::new();
    let mut apps = BTreeSet::new();
    for e in entries {
        exits.insert(e.via_label());
        apps.insert(e.app.as_str());
        if !e.name.is_empty() && !e.reverse_name() && e.address.parse::<std::net::IpAddr>().is_ok()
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
    let vias = options("Все выходы", exits);
    let list = options("Все приложения", apps);
    if !w.get_exit_options().iter().eq(vias.iter().cloned()) {
        w.set_exit_options(model(vias));
    }
    if !w.get_app_options().iter().eq(list.iter().cloned()) {
        w.set_app_options(model(list));
    }
    let mode = w.get_traffic_mode();
    let proto = w.get_proto_filter();
    view::traffic_rows(
        entries,
        w.get_traffic_query().as_str(),
        w.get_traffic_sort_column(),
        w.get_traffic_sort_ascending(),
    )
    .into_iter()
    .filter(|e| {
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
