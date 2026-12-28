use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use commutator_routing::settings::{self, Direction, Exit, Settings};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use slint::winit_030::WinitWindowAccessor;
#[cfg(windows)]
use slint::winit_030::winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use slint::{ComponentHandle, Model, ModelExt, ModelRc, SharedString, Timer, TimerMode, VecModel};

slint::include_modules!();

mod appearance;
mod help;
mod idle;
mod link;
mod log;
#[cfg(any(target_os = "macos", test))]
mod macos;
mod monitor;
mod notice;
mod overview;
mod quick;
mod routes;
#[cfg(windows)]
mod taskbar;
mod view;
#[cfg(windows)]
mod windows_accent;
pub use notice::Notice;

pub use link::Link;
use view::{Clock, Errors, Phase, Quota, Row, SiteCheck, Tunnel};

// Replies come from separately built clients; a missing field takes its default instead of
// failing the whole reply, which the window would otherwise treat as a lost connection.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct RouteData {
    id: String,
    name: String,
    vpn: String,
    enabled: bool,
    block: bool,
    rules: String,
    // State the service reports; the draft sent back carries only what the user edits.
    /// Present while routing runs this direction's VPN.
    #[serde(skip_serializing)]
    tunnel: Option<Tunnel>,
    #[serde(skip_serializing)]
    quota: Option<Quota>,
}

impl From<RouteData> for Route {
    /// A draft row: what the user edits, without the overview's state.
    fn from(row: RouteData) -> Self {
        Self {
            id: row.id.into(),
            name: row.name.into(),
            vpn: row.vpn.into(),
            enabled: row.enabled,
            block: row.block,
            rules: row.rules.into(),
            ..Self::default()
        }
    }
}

impl From<Route> for RouteData {
    fn from(row: Route) -> Self {
        Self {
            id: row.id.into(),
            name: row.name.into(),
            vpn: row.vpn.into(),
            enabled: row.enabled,
            block: row.block,
            rules: row.rules.into(),
            ..Self::default()
        }
    }
}

impl From<&Route> for Direction {
    fn from(row: &Route) -> Self {
        Self {
            id: row.id.to_string(),
            name: row.name.to_string(),
            exit: match row.vpn.as_str() {
                "" => Exit::Unset,
                "direct" => Exit::Direct,
                id => Exit::Vpn(id.into()),
            },
            enabled: row.enabled,
            block_when_down: row.block,
            rules: row.rules.to_string(),
            server: None,
        }
    }
}

/// Why «Применить» would fail, worked out by the same core the service applies the draft with.
fn rules_error(routes: &ModelRc<Route>, fallback: &str) -> String {
    // Tracked, so the window's binding recomputes as the draft is edited.
    routes.model_tracker().track_row_count_changes();
    let directions = (0..routes.row_count())
        .filter_map(|row| routes.row_data_tracked(row))
        .map(|row| Direction::from(&row))
        .collect();
    let draft = Settings {
        directions,
        fallback: (!fallback.is_empty()).then(|| fallback.into()),
        ..Settings::default()
    };
    settings::apply(&draft).err().unwrap_or_default()
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct ProfileData {
    id: String,
    name: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    editable: bool,
    #[serde(default)]
    subscription: bool,
    #[serde(default)]
    parent: String,
    #[serde(default)]
    default_target: String,
    /// A subscription server the provider no longer offers.
    #[serde(default)]
    unavailable: bool,
    /// What an OpenVPN server sent on its last connection; absent before the first one.
    server_rules: Option<ServerRulesData>,
    /// The networks the OpenVPN profile routes by itself.
    profile_networks: Vec<String>,
    /// openvpn, amneziawg or xray; a subscription is xray too.
    #[serde(deserialize_with = "null_or_default")]
    kind: String,
    /// OpenVPN's servers in the profile's order, titled, and the one tried first.
    #[serde(deserialize_with = "null_or_default")]
    remotes: Vec<String>,
    remote: i32,
    needs_login: bool,
    /// Windows: a key protected by a password of its own.
    needs_key_password: bool,
    /// The Mac gives the stored login back; Windows says only whether one is stored.
    username: String,
    has_username: bool,
    has_password: bool,
    has_key_password: bool,
    /// Where the VPN's own «Ping» row pings: its first server, or the subscription server.
    ping: Option<PingTarget>,
    /// Xray's servers: one for a link, the list of a subscription.
    #[serde(deserialize_with = "null_or_default")]
    servers: Vec<ServerData>,
    /// A subscription refreshing, or the VPN busy with an action of the client's own.
    busy: bool,
    #[serde(deserialize_with = "null_or_default")]
    error: String,
    /// The provider's announcement; its first line may carry the subscription's status.
    #[serde(deserialize_with = "null_or_default")]
    announce: String,
    #[serde(flatten)]
    quota: Quota,
    #[serde(deserialize_with = "null_or_default")]
    support_url: String,
    #[serde(deserialize_with = "null_or_default")]
    web_url: String,
    updated_at: Option<i64>,
}

// Windows serializes unset choice fields as null; other clients can omit them.
fn null_or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// What a ping goes to: ICMP to a host, or a TCP connect to a server's port.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
struct PingTarget {
    key: String,
    host: String,
    port: i64,
    udp: bool,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct ServerData {
    name: String,
    protocol: String,
    ping: Option<PingTarget>,
}

/// Pings the client keeps: each answer by its target's key, those still running, and the list
/// checked as a whole.
#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Pings {
    #[serde(skip)]
    disabled: HashSet<String>,
    pings: HashMap<String, Option<i64>>,
    ping_paths: HashMap<String, String>,
    pinging: HashSet<String>,
    ping_batch: Option<PingBatch>,
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct PingBatch {
    id: String,
    done: i64,
    total: i64,
}

impl Pings {
    fn disable_active_servers(
        &mut self,
        routes: &[RouteData],
        profiles: &[ProfileData],
        choices: &[ProfileData],
    ) {
        // A saved switch or an unsaved route edit does not tell us which VPN is running.
        let active: HashSet<_> = routes
            .iter()
            .filter(|r| {
                r.tunnel
                    .as_ref()
                    .is_some_and(|t| t.phase != view::TunnelPhase::Disconnected)
            })
            .map(|r| r.vpn.as_str())
            .collect();
        self.disabled = profiles
            .iter()
            .chain(choices)
            .filter(|p| p.kind != "xray" && p.parent.is_empty() && active.contains(p.id.as_str()))
            .filter_map(|p| p.ping.as_ref().map(|target| target.key.clone()))
            .collect();
    }

    fn view(&self, target: Option<&PingTarget>) -> PingView {
        let Some(target) = target.filter(|target| !target.key.is_empty()) else {
            return PingView::default();
        };
        let disabled = self.disabled.contains(&target.key);
        // A request can finish after a connection change. A tunnel probe never measures the server.
        let answer = self
            .pings
            .get(&target.key)
            .filter(|_| !disabled && !self.ping_paths.contains_key(&target.key));
        PingView {
            shown: true,
            disabled,
            text: answer
                .map_or_else(|| "—".into(), |ms| view::ping_text(*ms))
                .into(),
            good: answer.is_some_and(|ms| view::ping_good(*ms)),
            checking: !disabled && self.pinging.contains(&target.key),
        }
    }
}

#[derive(Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct ServerRulesData {
    networks: Vec<String>,
    domains: Vec<String>,
    dns: Vec<String>,
    /// When it was received, in seconds since 1970.
    received_at: Option<i64>,
}

/// What a direction runs, as its row names it: the VPN and, for a subscription, the server.
/// `choices` gives each VPN and server as (id, name, parent).
fn vpn_title<'a>(
    choices: impl Iterator<Item = (&'a str, &'a str, &'a str)> + Clone,
    id: &str,
) -> String {
    match id {
        "direct" => "Без VPN".into(),
        "" => "VPN не выбран".into(),
        id => match choices.clone().find(|vpn| vpn.0 == id) {
            None => "VPN удалён".into(),
            Some((_, name, "")) => name.into(),
            Some((_, name, parent)) => match choices.clone().find(|vpn| vpn.0 == parent) {
                Some((_, parent, _)) => format!("{parent} · {name}"),
                None => name.into(),
            },
        },
    }
}

impl ProfileData {
    fn title(choices: &[ProfileData], id: &str) -> String {
        vpn_title(
            choices
                .iter()
                .map(|vpn| (vpn.id.as_str(), vpn.name.as_str(), vpn.parent.as_str())),
            id,
        )
    }

    /// A direction that is on yet cannot run: no VPN picked, or its VPN gone.
    fn broken(choices: &[ProfileData], id: &str) -> bool {
        match id {
            "direct" => false,
            "" => true,
            id => choices
                .iter()
                .find(|vpn| vpn.id == id)
                .is_none_or(|vpn| vpn.unavailable),
        }
    }
}

impl ProfileData {
    fn as_vpn(&self, clock: Clock) -> Vpn {
        let pushed = self.server_rules.as_ref();
        let server_rules = ServerRules {
            pushed: pushed.is_some(),
            networks: pushed
                .map(|rules| rules.networks.join("\n"))
                .unwrap_or_default()
                .into(),
            domains: pushed
                .map(|rules| rules.domains.join("\n"))
                .unwrap_or_default()
                .into(),
            dns: pushed
                .map(|rules| rules.dns.join("\n"))
                .unwrap_or_default()
                .into(),
            profile_networks: self.profile_networks.join("\n").into(),
            received: pushed
                .and_then(|rules| rules.received_at)
                .map(|at| clock.time(at))
                .unwrap_or_default()
                .into(),
        };
        Vpn {
            server_rules,
            id: self.id.as_str().into(),
            name: if self.unavailable {
                format!("{} · Недоступен", self.name).into()
            } else {
                self.name.as_str().into()
            },
            detail: self.detail.as_str().into(),
            editable: self.editable,
            subscription: self.subscription,
            kind: self.kind.as_str().into(),
            parent: self.parent.as_str().into(),
            default_target: self.default_target.as_str().into(),
            ..Vpn::default()
        }
    }
}

/// The direct exit is fixed. Other directions offer stored profiles and an import action.
fn vpn_options(top: &ModelRc<Vpn>, current: &str, choices: &ModelRc<Vpn>) -> Vec<Vpn> {
    let mut options = Vec::new();
    options.extend(top.iter().map(|vpn| Vpn {
        name: if vpn.detail.is_empty() {
            vpn.name.clone()
        } else {
            format!("{} · {}", vpn.name, vpn.detail).into()
        },
        ..vpn
    }));
    if current.is_empty() || (current != "direct" && !choices.iter().any(|vpn| vpn.id == current)) {
        options.push(Vpn {
            id: current.into(),
            name: "Не выбран".into(),
            ..Vpn::default()
        });
    }
    options.push(Vpn {
        id: "@import".into(),
        name: "Добавить VPN…".into(),
        ..Default::default()
    });
    options
}

/// The fields the user edits, to tell an edited draft from the applied one.
fn same_routes(a: impl Iterator<Item = Route>, b: impl Iterator<Item = Route>) -> bool {
    let key = |row: Route| (row.id, row.name, row.vpn, row.enabled, row.block, row.rules);
    a.map(key).eq(b.map(key))
}

#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProtectionMode {
    PerRoute,
    Mihomo,
    MihomoIndependent,
    Minimal,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Protection {
    recovering_after_sleep: bool,
    mode: ProtectionMode,
    result: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Snapshot {
    fixed_routes: bool,
    independent_switches: bool,
    phase: Phase,
    protection: Option<Protection>,
    /// The service's own words: the error in Phase::Error, the step in its Windows-only phases.
    message: String,
    /// Routing is switched on, whether or not it runs yet.
    running: bool,
    can_toggle: bool,
    /// The service's clock and time zone, for the connection times it reports.
    now: Option<i64>,
    utc_offset: i64,
    routes: Vec<RouteData>,
    fallback: String,
    /// The implicit direct exit has no row for Windows to put its warning on.
    fallback_warning: String,
    /// Confirmed by the service for the current publication.
    fallback_blocked: bool,
    profiles: Vec<ProfileData>,
    choices: Vec<ProfileData>,
    #[serde(flatten)]
    pings: Pings,
    #[serde(default)]
    login_supported: bool,
    #[serde(default)]
    launch_at_login: bool,
    /// The installed version, for «Версия».
    #[serde(default)]
    version: String,
    /// Set where the platform lets the icon be hidden.
    tray_visible: Option<bool>,
    #[serde(default)]
    subscription_agent_supported: bool,
    #[serde(default)]
    subscription_agent: String,
    /// What an empty User-Agent means.
    #[serde(default)]
    default_user_agent: String,
    /// An update the platform follows on its own, as the Mac's AppModel does.
    update: Option<UpdateStatus>,
    #[serde(default)]
    uninstall_supported: bool,
    /// What the system component needs, as the Mac's «Системный компонент» alert says it, and
    /// what fixes it: "install", "settings" or nothing.
    #[serde(default)]
    component_message: String,
    #[serde(default)]
    component_fix: String,
    #[serde(default)]
    checks_supported: bool,
    #[serde(default)]
    checked_at: String,
    #[serde(default)]
    auto_checks: bool,
    #[serde(default)]
    foreign_check: ConnectionCheckData,
    #[serde(default)]
    domestic_check: ConnectionCheckData,
    /// The last «Проверить сайт», where the client keeps it in its state.
    site: Option<SiteCheck>,
    site_rule_host: Option<String>,
    #[serde(default)]
    traffic_supported: bool,
    engine_monitor: bool,
    monitor: Option<monitor::State>,
    #[serde(default)]
    watching_traffic: bool,
    #[serde(default)]
    traffic: Vec<view::TrafficEntry>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ConnectionCheckData {
    status: String,
    fallback: bool,
    address: String,
    location: String,
    provider: String,
    route: String,
    duration: String,
}

// Both clients send the country code before the optional city. The order in
// countries.txt matches the 16 columns of 64px icons in countries.png.
fn flag_index(location: &str) -> i32 {
    let code = location.split(',').next().unwrap_or_default().trim();
    if code.len() != 2 || !code.bytes().all(|c| c.is_ascii_uppercase()) {
        return -1;
    }
    include_str!("../ui/icons/countries.txt")
        .split_ascii_whitespace()
        .position(|country| country == code)
        .map_or(-1, |index| index as i32)
}

impl From<ConnectionCheckData> for ConnectionCheck {
    /// The clients say how a check went in a word; the window words a missing answer as the
    /// SwiftUI window does.
    fn from(check: ConnectionCheckData) -> Self {
        let route = view::check_route(&check.route);
        let (status, answer) = match check.status.as_str() {
            "Проверено" => (CheckStatus::Answered, ""),
            "Проверка…" => (CheckStatus::Checking, "проверка…"),
            "Нет ответа" => (CheckStatus::Timeout, "не пришёл за 8 секунд"),
            "Адрес не получен" => {
                (CheckStatus::Invalid, "Сервис не сообщил внешний IP")
            }
            "Локальный адрес" => (
                CheckStatus::Invalid,
                "Сервис вернул локальный адрес вместо внешнего IP",
            ),
            _ => (CheckStatus::Idle, "ещё не проверялось"),
        };
        Self {
            status,
            fallback: check.fallback,
            route_warning: (route.starts_with("интерфейс ") && route.contains(", по правилам — "))
                || route.starts_with("через чужой туннель")
                || route == "через неизвестный интерфейс",
            answer: answer.into(),
            address: check.address.into(),
            flag_index: flag_index(&check.location),
            location: check.location.into(),
            provider: check.provider.into(),
            route: route.into(),
            route_help: if route.starts_with("По правилам — ") {
                "Windows видит общий адаптер VPN. Какой выход использовало соединение, определить нельзя.".into()
            } else if route == check.route {
                "".into()
            } else {
                check.route.into()
            },
            duration: check.duration.into(),
        }
    }
}

#[derive(Deserialize)]
struct Draft {
    routes: Vec<RouteData>,
}

/// A VPN the client has just stored; the window decides which direction gets it.
#[derive(Clone, Deserialize)]
struct Imported {
    id: String,
    kind: String,
}

#[derive(Deserialize)]
struct SiteRule {
    id: String,
    host: String,
}

impl SiteRule {
    fn merge_into(&self, draft: &impl Model<Data = Route>) {
        let Some((index, mut row)) = draft.iter().enumerate().find(|(_, row)| row.id == self.id)
        else {
            return;
        };
        let Ok(rule) = commutator_routing::rules::site_rule(&self.host, &row.rules) else {
            return;
        };
        if rule.existing.is_none() {
            let separator = if row.rules.is_empty() || row.rules.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            row.rules = format!("{}{separator}{}", row.rules, rule.host).into();
            draft.set_row_data(index, row);
        }
    }
}

#[derive(Default, Deserialize)]
pub struct Reply {
    #[serde(default)]
    seq: u64,
    report: Option<String>,
    state: Option<Snapshot>,
    error: Option<String>,
    log: Option<LogData>,
    site: Option<SiteCheck>,
    site_rule_host: Option<String>,
    site_rule: Option<SiteRule>,
    draft: Option<Draft>,
    imported: Option<Imported>,
    /// «Заменить профиль…» saved the new profile.
    #[serde(default)]
    replaced: bool,
    update: Option<UpdateStatus>,
    release_notes: Option<ReleaseNotes>,
    confirm_update: Option<String>,
    #[serde(default)]
    quit: bool,
    #[serde(default)]
    unavailable: bool,
}

/// The log page's data: the lines over the log, and every log line the client keeps.
#[derive(Deserialize, Default)]
struct LogData {
    summary: String,
    #[serde(default)]
    system: String,
    #[serde(default)]
    interfaces: HashMap<String, u32>,
    #[serde(default)]
    dns_unavailable: HashSet<String>,
    #[serde(default)]
    startup_dns: String,
    #[serde(default)]
    utc: HashMap<String, String>,
    #[serde(default)]
    lines: Vec<String>,
}

/// «Последние N» on the log page, as LogView offers them.
const LOG_SIZES: [usize; 5] = [20, 50, 100, 200, usize::MAX];

#[derive(Deserialize)]
struct ReleaseNotes {
    version: String,
    text: String,
}

/// An update as UpdateControl knows it. Without a phase the Windows client says only what can be
/// done next.
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct UpdateStatus {
    message: String,
    can_download: bool,
    can_install: bool,
    /// "", available, downloading, ready or installing.
    phase: String,
    version: String,
    /// «Что нового» has something to show.
    notes: bool,
}

impl UpdateStatus {
    fn phase(&self) -> &str {
        match self.phase.as_str() {
            "" if self.can_install => "ready",
            "" if self.can_download => "available",
            phase => phase,
        }
    }
}

fn show_update(window: &DesktopWindow, update: &UpdateStatus) {
    window.set_update_message(update.message.as_str().into());
    window.set_update_phase(update.phase().into());
    window.set_update_version(update.version.as_str().into());
    window.set_update_notes(update.notes);
}

impl Reply {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            error: Some(message.into()),
            unavailable: true,
            ..Self::default()
        }
    }

    /// The action failed, but the connection to the service is still usable.
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            error: Some(message.into()),
            ..Self::default()
        }
    }
}

/// Commands and polls call the backend from separate threads, so a slow command never holds up
/// the state shown in the window.
pub trait Backend: Send + Sync + 'static {
    fn request(&self, request: Value) -> Reply;

    /// macOS leaves delivery to the app's own model.
    fn notify(&self, _notice: Notice) -> std::io::Result<()> {
        Ok(())
    }
}

// The poll lane has at most one outstanding request. Commands use the epoch at dispatch.
const POLL: u64 = 0;

// A stalled initial read must leave the command worker free for «Повторить».
// Only reads may time out here. Never abandon a change or an open file dialog.
fn snapshot_reply(
    backend: Arc<impl Backend>,
    request: Value,
    stalled: &mut Option<mpsc::Receiver<Reply>>,
    timeout: Duration,
) -> Reply {
    let expired = || Reply::unavailable("Время ожидания ответа службы истекло.");
    let start = std::time::Instant::now();
    // Both clients serialize snapshots. Drain a late result without applying it or
    // piling up more readers behind a blocked client on each retry.
    if let Some(previous) = stalled {
        if matches!(
            previous.recv_timeout(timeout),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return expired();
        }
        *stalled = None;
    }
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(backend.request(request));
    });
    match rx.recv_timeout(timeout.saturating_sub(start.elapsed())) {
        Ok(reply) => reply,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            *stalled = Some(rx);
            expired()
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Reply::unavailable("Не удалось получить ответ службы.")
        }
    }
}

fn worker(
    backend: Arc<impl Backend>,
    replies: Sender<(u64, Reply)>,
    window: slint::Weak<DesktopWindow>,
) -> Sender<(u64, Value)> {
    let (tx, rx) = mpsc::channel::<(u64, Value)>();
    std::thread::spawn(move || {
        let mut stalled = None;
        for (number, request) in rx {
            let reply = if request["op"] == "snapshot" {
                snapshot_reply(
                    backend.clone(),
                    request,
                    &mut stalled,
                    Duration::from_secs(10),
                )
            } else {
                backend.request(request)
            };
            if replies.send((number, reply)).is_err()
                || window
                    .upgrade_in_event_loop(|w| w.invoke_process_replies())
                    .is_err()
            {
                break;
            }
        }
    });
    tx
}

fn model<T: Clone + 'static>(items: impl IntoIterator<Item = T>) -> ModelRc<T> {
    Rc::new(VecModel::from_iter(items)).into()
}

// Tunnel counters and status text change independently. Preserve the delegates for
// neighbouring directions, but publish configuration changes as a single new list.
fn update_route_status(current: &impl Model<Data = Route>, rows: &[Route]) -> bool {
    if current.row_count() != rows.len() || !same_routes(current.iter(), rows.iter().cloned()) {
        return false;
    }
    for (index, row) in rows.iter().enumerate() {
        if current.row_data(index).as_ref() != Some(row) {
            current.set_row_data(index, row.clone());
        }
    }
    true
}

fn restore_draft(window: &DesktopWindow, routes: &VecModel<Route>, fallback: SharedString) {
    let id = routes
        .row_data(window.get_selected() as usize)
        .map(|row| row.id);
    let rows = window.get_live_routes().iter().collect::<Vec<_>>();
    if !update_route_status(routes, &rows) {
        routes.set_vec(rows);
    }
    window.set_selected(
        id.and_then(|id| routes.iter().position(|row| row.id == id))
            .map_or(if routes.row_count() == 0 { -1 } else { 0 }, |i| i as i32),
    );
    window.set_fallback(fallback);
    window.set_dirty(false);
}

const WAKE_RECOVERY: &str = "Восстановление соединения";
const OPENING_DIRECTION: &str = "Подключение VPN";

impl Snapshot {
    // The global switch can stay on while every VPN is disabled. Preserve the
    // confirmed protection result and the switch itself, including REJECT.
    fn idle_headline(&self) -> Option<&'static str> {
        if !self.running
            || self.phase != Phase::Protected
            || self.protection_mode() != ProtectionMode::MihomoIndependent
            || self.routes.is_empty()
        {
            return None;
        }
        let mut direct = false;
        for route in self.routes.iter().filter(|r| r.enabled) {
            if route.vpn != "direct" {
                return None;
            }
            direct = true;
        }
        Some(if direct {
            "Работает только прямой выход"
        } else {
            "Все направления выключены"
        })
    }

    fn dedicated_work(&self, data: &RouteData) -> bool {
        self.fixed_routes
            && data.id.eq_ignore_ascii_case(settings::legacy::WORK)
            && data.id != self.fallback
            && self
                .choices
                .iter()
                .any(|p| p.id == data.vpn && p.kind == "openvpn")
            && !self
                .routes
                .iter()
                .any(|r| r.enabled && r.id != data.id && r.vpn == data.vpn)
    }

    fn opening_direction(&self) -> bool {
        if !self.running
            || self.phase != Phase::Degraded
            || self.protection_mode() != ProtectionMode::MihomoIndependent
        {
            return false;
        }
        let mut opening = false;
        for route in self.routes.iter().filter(|r| r.enabled) {
            match route.tunnel.as_ref() {
                Some(t) if t.opening_direction() => opening = true,
                Some(t) if t.phase == view::TunnelPhase::Connected => {}
                _ => return false,
            }
        }
        opening
    }

    fn recovering_after_sleep(&self) -> bool {
        self.running
            && matches!(self.phase, Phase::Blocked | Phase::Degraded)
            && self.protection.as_ref().is_some_and(|p| {
                p.mode == ProtectionMode::MihomoIndependent && p.recovering_after_sleep
            })
    }

    fn protection_mode(&self) -> ProtectionMode {
        self.protection
            .as_ref()
            .map_or(ProtectionMode::PerRoute, |p| p.mode)
    }

    // Keep the command lifecycle separate. Only the displayed snapshot is
    // reconciled here. A saved switch cannot confirm a live firewall rule.
    fn reconcile_protection(&mut self) {
        let Some(protection) = &self.protection else {
            return;
        };
        if protection.mode == ProtectionMode::Minimal {
            if self.phase == Phase::Protected {
                self.phase = Phase::Degraded;
            }
            return;
        }
        if protection.mode == ProtectionMode::PerRoute {
            return;
        }
        let mode = match protection.mode {
            ProtectionMode::MihomoIndependent => ProtectionMode::Mihomo,
            mode => mode,
        };
        self.phase = match (mode, protection.result.as_str(), self.phase) {
            (ProtectionMode::Mihomo, "off", Phase::Off)
            | (ProtectionMode::Unknown, _, Phase::Off)
                if !self.running =>
            {
                Phase::Off
            }
            (ProtectionMode::Mihomo, "off", Phase::Error) if !self.running => Phase::Error,
            (ProtectionMode::Mihomo, "active", Phase::Protected) if self.running => {
                Phase::Protected
            }
            (ProtectionMode::Mihomo, "partial", Phase::Degraded) if self.running => Phase::Degraded,
            (ProtectionMode::Mihomo, "waiting", Phase::Starting) => Phase::Starting,
            (ProtectionMode::Mihomo, "stopping", Phase::Stopping) => Phase::Stopping,
            (ProtectionMode::Mihomo, "blocked", _) => Phase::Blocked,
            _ => Phase::Unconfirmed,
        };
        if self.phase == Phase::Unconfirmed {
            if protection.mode == ProtectionMode::Unknown {
                self.message =
                    "Служба не сообщает режим защиты. Обновите службу Коммутатора.".into();
            } else if protection.result != "unconfirmed" || self.message.is_empty() {
                self.message = "Не удалось подтвердить состояние сетевых фильтров.".into();
            }
        }
    }
}

// A configured profile can serve several directions, including individual subscription servers.
// Keep a missing observation distinct from an explicitly disconnected tunnel.
fn profile_state(phase: Phase, running: bool, row: &Row<'_>) -> ProfileState {
    use notice::Outcome;
    use view::TunnelPhase;

    if !running || !row.enabled {
        return ProfileState::Off;
    }
    if phase == Phase::Blocked {
        return ProfileState::Blocked;
    }
    if phase == Phase::Unconfirmed || row.broken {
        return ProfileState::Unknown;
    }
    let Some(tunnel) = row.tunnel else {
        return ProfileState::Unknown;
    };
    match tunnel.outcome {
        Outcome::Blocked => return ProfileState::Blocked,
        Outcome::OtherRules => return ProfileState::Reconnecting,
        Outcome::Direct => return ProfileState::Direct,
        Outcome::DnsUnavailable => return ProfileState::Dns,
        Outcome::Unknown => {}
    }
    match tunnel.phase {
        TunnelPhase::Disconnected => ProfileState::Off,
        TunnelPhase::Connecting => ProfileState::Connecting,
        TunnelPhase::Reconnecting => ProfileState::Reconnecting,
        TunnelPhase::Error => ProfileState::Failed,
        TunnelPhase::Connected if tunnel.pending_routes => ProfileState::Checking,
        TunnelPhase::Connected if tunnel.traffic.is_some() => ProfileState::Unknown,
        TunnelPhase::Connected if matches!(phase, Phase::Protected | Phase::Degraded) => {
            ProfileState::Connected
        }
        TunnelPhase::Connected => ProfileState::Unknown,
    }
}

/// The overview's rows, headline and traffic summary, from the service's data.
fn present(state: &Snapshot, clock: Clock) -> (Vec<Route>, String, String) {
    let rows = state
        .routes
        .iter()
        .map(|row| Row {
            name: &row.name,
            vpn: &row.vpn,
            enabled: row.enabled,
            block: row.block,
            broken: ProfileData::broken(&state.choices, &row.vpn),
            fallback: row.id == state.fallback,
            tunnel: row.tunnel.as_ref().filter(|t| {
                state.phase != Phase::Unconfirmed
                    && !(matches!(state.phase, Phase::Blocked | Phase::Starting)
                        && matches!(
                            state.protection_mode(),
                            ProtectionMode::Mihomo | ProtectionMode::MihomoIndependent
                        )
                        && t.phase == view::TunnelPhase::Connected)
            }),
        })
        .collect::<Vec<_>>();
    let routes = state
        .routes
        .iter()
        .zip(&rows)
        .map(|(data, row)| {
            let profile = ProfileData::title(&state.choices, &data.vpn);
            let mut profile_line = profile.clone();
            if let Some(choice) = state.choices.iter().find(|item| item.id == data.vpn)
                && choice.parent.is_empty()
                && !choice.detail.is_empty()
                && !profile.ends_with(&choice.detail)
            {
                profile_line.push_str(" · ");
                profile_line.push_str(&choice.detail);
            }
            if row.fallback {
                profile_line.push_str(" · остальной трафик");
            }
            let (connected, connection_help) = overview::status(state, row, clock);
            Route {
                profile_state: profile_state(state.phase, state.running, row),
                dedicated_work: state.dedicated_work(data),
                profile_line: profile_line.into(),
                connected: connected.into(),
                connection_help: connection_help.into(),
                extra: if row.enabled && state.running && state.phase != Phase::Unconfirmed {
                    row.tunnel
                        .filter(|t| {
                            !(t.phase == view::TunnelPhase::Connecting
                                && t.traffic.as_deref()
                                    == Some("подключение · трафик заблокирован"))
                        })
                        .and_then(|t| {
                            t.traffic.clone().or_else(|| {
                                if t.phase == view::TunnelPhase::Error {
                                    t.message.clone()
                                } else {
                                    None
                                }
                            })
                        })
                        .unwrap_or_default()
                        .into()
                } else {
                    SharedString::default()
                },
                detail: row.subtitle(&profile, state.running, clock).into(),
                dot: row.dot(state.running).into(),
                fix_profile: row.broken,
                show_log: row.shows_log(),
                warning: data
                    .quota
                    .as_ref()
                    .filter(|_| data.enabled)
                    .and_then(|quota| quota.warning(clock))
                    .unwrap_or_default()
                    .into(),
                ..Route::from(data.clone())
            }
        })
        .collect();
    let mut summary = match (state.protection_mode(), state.phase) {
        (ProtectionMode::MihomoIndependent, Phase::Protected) if state.fallback_blocked => {
            "Остальной трафик заблокирован.".into()
        }
        (ProtectionMode::Minimal, _) => format!(
            "Тест без защиты от утечек. Возможен прямой выход в интернет. {}",
            state.message
        ),
        (ProtectionMode::Mihomo | ProtectionMode::MihomoIndependent, Phase::Starting) => {
            "Пока идёт проверка VPN, доступ закрыт для всех направлений.".into()
        }
        (ProtectionMode::MihomoIndependent, Phase::Degraded) => {
            "Трафик недоступных VPN заблокирован. Остальные направления работают.".into()
        }
        (ProtectionMode::Mihomo, Phase::Degraded) => {
            "Часть направлений заблокирована. Их трафик не идёт в обход VPN.".into()
        }
        (ProtectionMode::Mihomo, Phase::Protected) => format!(
            "Общая защита включена. {}",
            view::summary(state.phase, state.running, &rows, &state.message)
        ),
        _ => view::summary(state.phase, state.running, &rows, &state.message),
    };
    if state.phase == Phase::Degraded
        && !matches!(
            state.protection_mode(),
            ProtectionMode::Mihomo | ProtectionMode::Minimal
        )
    {
        summary = overview::degraded_summary(state, &rows, summary);
    }
    if !state.fallback_blocked
        && !state.fallback_warning.is_empty()
        && matches!(state.phase, Phase::Protected | Phase::Degraded)
        && !rows.iter().any(|row| row.enabled && row.fallback)
    {
        summary.push_str(if summary.ends_with('.') { " " } else { " · " });
        summary.push_str(&state.fallback_warning);
    }
    (routes, overview::headline(state, &rows), summary)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs() as i64)
}

/// What the window keeps between replies: the draft being edited, what it was based on, and the
/// errors the user has seen.
struct Shell {
    draft: Rc<VecModel<Route>>,
    saved_fallback: RefCell<SharedString>,
    review: RefCell<Option<routes::Review>>,
    /// The settings switch writes tray-visible itself, so the icon's actual state is kept here.
    tray_shown: Cell<bool>,
    errors: RefCell<Errors>,
    last_status: RefCell<Option<notice::Status>>,
    /// A notice for the system to show, taken by the event loop.
    notice: RefCell<Option<Notice>>,
    exit_progress: Cell<ExitProgress>,
    /// The question put to the user, waiting for the answer.
    question: RefCell<Option<Question>>,
    /// What «Применить» from a question leads to once the routes are applied.
    after_save: Cell<Option<AfterSave>>,
    /// A direction was deleted while other edits wait: they stay after it is applied.
    keep_draft: Cell<bool>,
    /// The saved VPNs and every choice of a direction, as the client last sent them.
    vpns: RefCell<Vec<ProfileData>>,
    server_rows_dirty: Cell<bool>,
    choice_data: RefCell<Vec<ProfileData>>,
    pings: RefCell<Pings>,
    clock: Cell<Clock>,
    /// Errors shown in each VPN's section.
    vpn_errors: RefCell<HashMap<String, String>>,
    /// Every log line the client sent, and those the page shows and «Скопировать» copies.
    log_lines: RefCell<Vec<String>>,
    log_status: RefCell<log::Status>,
    log_filter: RefCell<Option<(SharedString, usize, EventFilter)>>,
    log_shown: RefCell<Option<Vec<String>>>,
    /// The connections the client recorded, newest first.
    traffic: RefCell<Rc<Vec<view::TrafficEntry>>>,
    traffic_indices: RefCell<ModelRc<usize>>,
    monitor: RefCell<monitor::History>,
    /// An error is shown until the user closes the dialog.
    alerting: Cell<bool>,
    /// The system component's message asked about last: asked once per message, as on the Mac.
    component_asked: RefCell<Option<String>>,
}

/// What to do when the user answers a confirmation.
#[derive(Clone, Debug, PartialEq)]
enum Question {
    ReleaseNotes,
    Site(overview::Change),
    Uninstall,
    Install {
        version: String,
        confirmation: String,
    },
    Quit,
    QuitShell,
    Edits(AfterEdits),
    /// «Удалить VPN…».
    DeleteVpn(String),
    /// The VPN a direction ran before a new one was added for it, now used nowhere.
    Retire(String),
    /// «Системный компонент», with a button that fixes it or without one.
    Component(bool),
}

#[derive(Clone, Copy, Default)]
enum ExitProgress {
    #[default]
    Idle,
    AwaitingReply,
    Stopping,
}

#[derive(Clone, Debug, PartialEq)]
enum AfterEdits {
    Page(i32),
    Exit,
    Install(String),
}

#[derive(Clone, Debug, PartialEq)]
enum AfterSave {
    Edits(AfterEdits),
    Site(overview::Change),
    /// Offer to delete the VPN the direction ran before.
    Retire(String),
    /// The VPN is out of every direction: now it can go.
    DeleteVpn(String),
}

#[derive(Clone, Debug, PartialEq)]
struct Dialog {
    kind: DialogKind,
    title: String,
    text: String,
    buttons: &'static [&'static str],
    destructive: bool,
}

fn ask(title: &str, text: &str, buttons: &'static [&str], destructive: bool) -> Dialog {
    Dialog {
        kind: DialogKind::Message,
        title: title.into(),
        text: text.into(),
        buttons,
        destructive,
    }
}

/// Edits about to be left behind are applied or dropped, as a document asks on close.
fn ask_about_edits() -> Dialog {
    ask(
        "Применить изменения маршрутов?",
        "Пока они не применены, трафик идёт по-старому. Если не применить, правки пропадут.",
        &["Применить", "Не применять", "Отмена"],
        false,
    )
}

/// The draft as the service takes it: only what the user edits.
fn draft_request(operation: &str, routes: impl Iterator<Item = Route>, fallback: &str) -> Value {
    // Parse the clipboard against an empty draft so only supplied sections reach the preview.
    let routes = routes
        .filter(|row| match operation {
            "paste_routes" => false,
            "copy_routes" => row.id != fallback,
            _ => true,
        })
        .map(RouteData::from)
        .collect::<Vec<_>>();
    let fallback = if operation == "save_routes" {
        fallback
    } else {
        ""
    };
    json!({"op": operation, "routes": routes, "fallback": fallback})
}

/// What a reply asks of the window beyond showing it.
#[derive(Debug, PartialEq)]
enum Next {
    Nothing,
    Send(Value),
    Dialog(Dialog),
    Quit,
}

fn follow(next: Next, window: &DesktopWindow, commands: &Commands) {
    match next {
        Next::Nothing => {}
        Next::Send(request) => dispatch(window, commands, request),
        Next::Dialog(dialog) => {
            if !window.window().is_visible() {
                show_window(window);
            }
            window.set_dialog_kind(dialog.kind);
            window.set_dialog_title(dialog.title.into());
            window.set_dialog_text(dialog.text.into());
            window.set_dialog_buttons(model(dialog.buttons.iter().map(|&label| label.into())));
            window.set_dialog_destructive(dialog.destructive);
            window.invoke_show_dialog();
        }
        Next::Quit => {
            let _ = slint::quit_event_loop();
        }
    }
}

/// How sites see you, as the SwiftUI menu puts it in a word: the country, or that nobody answered.
/// «Проверить сайт»'s answer under the field.
fn show_site(window: &DesktopWindow, site: &SiteCheck) {
    let full = site.line();
    // The address is a separate copy action. Keep the complete response for diagnostics.
    let prefix = format!("{} → {}", site.host, site.address);
    let caption = if site.connected {
        full.strip_prefix(&format!("{prefix} · ")).unwrap_or(&full)
    } else {
        full.strip_prefix(&prefix)
            .map(|s| s.trim_start_matches([':', ' ', '·']))
            .unwrap_or(&full)
    };
    let direction = site.preliminary_direction();
    window.set_site_preliminary(direction.is_some());
    window.set_site_caption(match direction {
        Some(name) => format!("По правилам — {name}").into(),
        None => caption.into(),
    });
    window.set_site_line(full.into());
    window.set_site_feedback("".into());
    window.set_site_address(site.address.clone().into());
    window.set_site_ok(site.confirmed());
    window.set_site_connected(site.connected);
    window.set_site_note(site.note().into());
}

fn cell_help(value: &str, explanation: &str) -> SharedString {
    if explanation.is_empty() {
        value.into()
    } else {
        format!("{value}\n{explanation}").into()
    }
}

impl TrafficRow {
    fn from_entry(
        entry: &view::TrafficEntry,
        colors: &HashMap<String, i32>,
        kinds: &HashMap<String, LaneKind>,
    ) -> Self {
        let destination = entry.destination();
        Self {
            id: entry.id.as_str().into(),
            time: entry.time.as_str().into(),
            app: entry.app.as_str().into(),
            app_help: entry.owner_help().into(),
            destination_help: cell_help(&destination, entry.name_help()),
            destination: destination.into(),
            reverse: entry.reverse_name(),
            detail: entry.detail().into(),
            via: entry.via_label().into(),
            kind: kinds
                .get(entry.via_label())
                .copied()
                .unwrap_or(LaneKind::Other),
            marker: match entry.via_kind() {
                _ if entry.mismatch
                    || matches!(entry.via.as_str(), "Не подтверждён" | "Общий выход") =>
                {
                    -2
                }
                view::ViaKind::Vpn => colors[&entry.via],
                view::ViaKind::Direct => -1,
                view::ViaKind::Foreign => -2,
            },
            via_help: cell_help(&entry.via, entry.via_help()),
            host: entry.host().into(),
        }
    }
}

fn seen_as(check: &ConnectionCheck, checking: bool) -> SharedString {
    if checking {
        return "…".into();
    }
    match check.status {
        CheckStatus::Answered if !check.location.is_empty() => check.location.clone(),
        CheckStatus::Answered if !check.address.is_empty() => check.address.clone(),
        CheckStatus::Answered => "ответили".into(),
        CheckStatus::Timeout => "нет ответа".into(),
        _ => "—".into(),
    }
}

impl Shell {
    fn new(window: &DesktopWindow, tray_shown: bool) -> Rc<Self> {
        let shell = Rc::new(Self {
            draft: Rc::default(),
            saved_fallback: RefCell::default(),
            review: RefCell::default(),
            tray_shown: Cell::new(tray_shown),
            errors: RefCell::default(),
            last_status: RefCell::default(),
            notice: RefCell::default(),
            exit_progress: Cell::default(),
            question: RefCell::default(),
            after_save: Cell::default(),
            keep_draft: Cell::default(),
            vpns: RefCell::default(),
            server_rows_dirty: Cell::new(true),
            choice_data: RefCell::default(),
            pings: RefCell::default(),
            clock: Cell::default(),
            vpn_errors: RefCell::default(),
            log_lines: RefCell::default(),
            log_status: RefCell::default(),
            log_filter: RefCell::default(),
            log_shown: RefCell::default(),
            traffic: RefCell::default(),
            traffic_indices: RefCell::default(),
            monitor: RefCell::default(),
            alerting: Cell::default(),
            component_asked: RefCell::default(),
        });
        window.set_routes(shell.draft.clone().into());
        shell.bind_review(window);
        window.on_route_edited(|row, live| {
            live.model_tracker().track_row_count_changes();
            let saved = (0..live.row_count())
                .filter_map(|i| live.row_data_tracked(i))
                .find(|x| x.id == row.id);
            !same_routes(std::iter::once(row), saved.into_iter())
        });
        window.set_on_windows(cfg!(windows));
        help::bind(window);
        window.set_tray_supported(true);
        window.on_style_log(|plain, error| {
            slint::StyledText::from_markdown(&view::log_markup(&plain, error))
                .unwrap_or_else(|_| slint::StyledText::from_plain_text(&plain))
        });
        window.on_trimmed(|text| text.trim().into());
        window.on_check_rules(|routes, fallback| rules_error(&routes, &fallback).into());
        shell
    }

    fn show_error(&self, window: &DesktopWindow) {
        let errors = self.errors.borrow();
        window.set_error(errors.visible().cloned().unwrap_or_default().into());
        window.set_error_dismissable(true);
    }

    fn dismiss_error(&self, window: &DesktopWindow) {
        self.errors.borrow_mut().dismiss();
        self.show_error(window);
    }

    /// A failed action gets an «Ошибка» dialog. A lost service stays over the page.
    fn alert_error(&self, window: &DesktopWindow) -> Next {
        if self.alerting.get()
            || self.question.borrow().is_some()
            || !window.get_error_dismissable()
        {
            return Next::Nothing;
        }
        let Some(error) = self.errors.borrow().visible().cloned() else {
            return Next::Nothing;
        };
        self.alert("Ошибка", &error)
    }

    fn alert(&self, title: &str, text: &str) -> Next {
        self.alerting.set(true);
        Next::Dialog(ask(title, text, &["OK"], false))
    }

    fn dialog_chosen(&self, window: &DesktopWindow, choice: i32) -> Next {
        window.invoke_close_dialog();
        if self.alerting.replace(false) {
            self.errors.borrow_mut().dismiss();
            if window.get_error_dismissable() {
                self.show_error(window);
            }
            return Next::Nothing;
        }
        self.answer(window, choice)
    }

    /// «Системный компонент», as MainWindow asks it: once per message, with the fix if there is
    /// one, else only «OK».
    fn ask_component(&self, message: &str, fix: &str) -> Next {
        if message.is_empty()
            || self.component_asked.borrow().as_deref() == Some(message)
            || self.question.borrow().is_some()
            || self.alerting.get()
        {
            return Next::Nothing;
        }
        self.component_asked.replace(Some(message.into()));
        let buttons: &[_] = match fix {
            "install" => &["Установить…", "Позже"],
            "settings" => &["Открыть настройки", "Позже"],
            _ => &["OK"],
        };
        self.put(
            Question::Component(buttons.len() == 2),
            ask("Системный компонент", message, buttons, false),
        )
    }

    fn put(&self, question: Question, dialog: Dialog) -> Next {
        if self.question.borrow().is_some() || self.alerting.get() {
            return Next::Nothing;
        }
        self.question.replace(Some(question));
        Next::Dialog(dialog)
    }

    /// «Выйти», from the tray. Edits are applied or dropped first, and quitting takes VPN down
    /// too, so it is confirmed while VPN is on, as the SwiftUI app does.
    fn request_exit(&self, window: &DesktopWindow) -> Next {
        if window.get_busy() || window.get_modal_open() {
            show_window(window);
            return Next::Nothing;
        }
        if window.get_dirty() {
            show_window(window);
        }
        self.resolve_edits(window, AfterEdits::Exit)
    }

    fn resolve_edits(&self, window: &DesktopWindow, action: AfterEdits) -> Next {
        if window.get_dirty() {
            // A second question could replace the action waiting for the save reply.
            if window.get_busy() {
                return Next::Nothing;
            }
            window.set_page(1);
            return self.put(Question::Edits(action), ask_about_edits());
        }
        match action {
            AfterEdits::Page(page) => {
                window.set_page(page);
                Next::Nothing
            }
            AfterEdits::Exit => self.continue_exit(window),
            AfterEdits::Install(version) => Self::install_update(window, version, None),
        }
    }

    // Both saving routes and waiting for consent can outlive the selected release.
    fn install_update(
        window: &DesktopWindow,
        version: String,
        confirmation: Option<String>,
    ) -> Next {
        if window.get_update_phase() != "ready" || window.get_update_version() != version {
            return Next::Nothing;
        }
        let mut request = json!({"op":"update_install","version":version});
        if let Some(token) = confirmation {
            request["confirmation"] = token.into();
        }
        Next::Send(request)
    }

    fn offer_shell_exit(&self) -> Next {
        self.put(
            Question::QuitShell,
            ask(
                "Выйти из приложения?",
                "Служба не отвечает. Состояние VPN и защиты неизвестно. Закроется только приложение. Если команда отключения уже отправлена, служба может выполнить её позже.",
                &["Выйти из приложения", "Отмена"],
                true,
            ),
        )
    }

    fn continue_exit(&self, window: &DesktopWindow) -> Next {
        if window.get_on_windows() && !window.get_online() {
            show_window(window);
            return self.offer_shell_exit();
        }
        if !window.get_running() {
            return Next::Quit;
        }
        show_window(window);
        self.put(
            Question::Quit,
            ask(
                "Выйти из Коммутатора?",
                "VPN тоже выключится: весь трафик пойдёт напрямую, без туннелей.",
                &["Выключить VPN и выйти", "Отмена"],
                true,
            ),
        )
    }

    fn request_update(&self, window: &DesktopWindow) -> Next {
        if window.get_busy() || window.get_modal_open() || window.get_checking_update() {
            return Next::Nothing;
        }
        self.resolve_edits(
            window,
            AfterEdits::Install(window.get_update_version().to_string()),
        )
    }

    fn request_uninstall(&self, window: &DesktopWindow) -> Next {
        if !window.get_uninstall_supported() || window.get_busy() || window.get_modal_open() {
            return Next::Nothing;
        }
        let detail = if window.get_on_windows() {
            "Мастер удалит приложение и системную службу. Вы потеряете профили VPN, сохранённые пароли, настройки и правила маршрутизации на этом компьютере."
        } else {
            "Сеть вернётся в состояние до установки. Удалятся приложение, системный компонент, профили VPN, сохранённые пароли, настройки и правила маршрутизации."
        };
        let mut dialog = ask("Удалить Коммутатор?", detail, &["Удалить", "Отмена"], true);
        dialog.kind = DialogKind::Uninstall;
        self.put(Question::Uninstall, dialog)
    }

    fn finish_exit(&self, window: &DesktopWindow, reply: &Reply) -> Next {
        let state = reply.state.as_ref();
        let answered = !reply.unavailable && reply.error.is_none();
        if answered && state.is_some_and(|state| state.phase == Phase::Stopping) {
            // Windows reports the start of cleanup before the VPN and its routes are gone.
            self.exit_progress.set(ExitProgress::Stopping);
            return Next::Nothing;
        }
        self.exit_progress.set(ExitProgress::Idle);
        window.set_exit_pending(false);
        if window.get_on_windows() && reply.unavailable {
            return self.offer_shell_exit();
        }
        if answered && state.is_some_and(|state| !state.running) {
            return Next::Quit;
        }
        let detail = reply
            .error
            .as_deref()
            .or_else(|| {
                state.and_then(|state| {
                    (state.phase == Phase::Cleanup && !state.message.is_empty())
                        .then_some(state.message.as_str())
                })
            })
            .unwrap_or("Системный компонент не ответил");
        self.alert("VPN не выключился", detail)
    }

    /// Another page, from the sidebar or a link. Leaving «Маршруты» with edits asks first.
    fn open_page(&self, window: &DesktopWindow, page: i32) -> Next {
        if window.get_modal_open() {
            return Next::Nothing;
        }
        if page == help::PAGE {
            window.invoke_show_help(SharedString::default());
            return Next::Nothing;
        }
        let editing_routes = window.get_page() == 1
            || (window.get_page() == help::PAGE && window.get_help_source() == 1);
        if editing_routes && page != 1 {
            return self.resolve_edits(window, AfterEdits::Page(page));
        }
        window.set_page(page);
        Next::Nothing
    }

    /// A direction's switch, as AppModel.setDirection: one without a VPN waits for one, and edits
    /// waiting for «Применить» stay, with this switch in them too.
    fn toggle_direction(&self, window: &DesktopWindow, id: &str, enabled: bool) -> Next {
        let live = window.get_live_routes();
        let Some((index, mut row)) = live.iter().enumerate().find(|(_, row)| row.id == id) else {
            return Next::Nothing;
        };
        if enabled && row.fix_profile {
            // The switch has moved already: it goes back until there is a VPN to run.
            row.enabled = false;
            live.set_row_data(index, row.clone());
            self.errors.borrow_mut().failed(format!(
                "Сначала выберите VPN для «{}» на странице «Маршруты»",
                row.name
            ));
            self.show_error(window);
            return self.alert_error(window);
        }
        Next::Send(json!({"op": "set_direction", "id": id, "enabled": enabled}))
    }

    /// The VPN a direction's choice belongs to: a subscription for one of its servers.
    fn connection_of(&self, vpn: &str) -> String {
        self.choice_data
            .borrow()
            .iter()
            .find(|choice| choice.id == vpn && !choice.parent.is_empty())
            .map_or_else(|| vpn.to_owned(), |choice| choice.parent.clone())
    }

    fn profile_routes(&self, window: &DesktopWindow, id: &str) -> Vec<Route> {
        window
            .get_live_routes()
            .iter()
            .filter(|row| !row.vpn.is_empty() && self.connection_of(&row.vpn) == id)
            .collect()
    }

    fn users_of(&self, window: &DesktopWindow, id: &str) -> Vec<SharedString> {
        self.profile_routes(window, id)
            .into_iter()
            .map(|row| row.name)
            .collect()
    }

    fn begin_vpn_action(&self, window: &DesktopWindow, id: &str, pending: &[PendingCommand]) {
        self.vpn_errors.borrow_mut().remove(id);
        self.show_vpns(window, pending);
    }

    fn reconcile_vpns(&self, pending: &mut Vec<PendingCommand>) {
        let profiles = self.vpns.borrow();
        let exists = |id: &String| profiles.iter().any(|profile| profile.id == *id);
        self.vpn_errors.borrow_mut().retain(|id, _| exists(id));
        pending.retain_mut(|sent| {
            // A refresh sent before this snapshot can still answer for its own profile,
            // but its copy of the other profiles may include a VPN that was just deleted.
            sent.profile_only = sent.operation == "refresh_subscription";
            sent.vpn.as_ref().is_none_or(exists)
        });
    }

    /// The «VPN» page from what the client sent, the pings it keeps and the errors of actions.
    fn show_vpns(&self, window: &DesktopWindow, pending: &[PendingCommand]) {
        let clock = self.clock.get();
        let pings = self.pings.borrow();
        let errors = self.vpn_errors.borrow();
        let batch = pings.ping_batch.as_ref();
        let profiles = window.get_profiles();
        let rebuild_servers = self.server_rows_dirty.replace(false);
        let vpns = self
            .vpns
            .borrow()
            .iter()
            .enumerate()
            .map(|(index, data)| {
                let routes = self.profile_routes(window, &data.id);
                let names = routes
                    .iter()
                    .map(|row| row.name.as_str())
                    .collect::<Vec<_>>();
                let profile_state = routes
                    .iter()
                    .filter(|row| row.enabled)
                    .map(|row| row.profile_state)
                    .reduce(|a, b| if a == b { a } else { ProfileState::Mixed })
                    .unwrap_or(ProfileState::Off);
                let subscription = view::Subscription::new(&data.quota, &data.announce, clock);
                let busy = data.busy
                    || pending
                        .iter()
                        .any(|sent| sent.vpn.as_ref() == Some(&data.id));
                // Subscription counters, busy states and expiry labels can change on each
                // poll. Only the server list and ping results affect these nested rows.
                let servers = if !rebuild_servers
                    && let Some(old) = profiles.row_data(index)
                    && old.id == data.id.as_str()
                {
                    old.servers
                } else {
                    model(data.servers.iter().map(|server| {
                        ServerLine {
                            name: server.name.as_str().into(),
                            value: format!(
                                "{} · {}",
                                server.protocol,
                                pings.view(server.ping.as_ref()).text
                            )
                            .trim_start_matches(" · ")
                            .into(),
                        }
                    }))
                };
                Vpn {
                    users: view::users(&names).into(),
                    route_name: match routes.as_slice() {
                        [only] => only.name.clone(),
                        _ => SharedString::default(),
                    },
                    profile_state,
                    route_id: routes.first().map(|row| row.id.clone()).unwrap_or_default(),
                    fallback: routes
                        .iter()
                        .any(|row| row.id == window.get_live_fallback()),
                    remotes: model(data.remotes.iter().map(SharedString::from)),
                    remote: data.remote,
                    needs_login: data.needs_login,
                    needs_key_password: data.needs_key_password,
                    username: data.username.clone().into(),
                    has_username: data.has_username || !data.username.is_empty(),
                    has_password: data.has_password,
                    has_key_password: data.has_key_password,
                    ping: pings.view(data.ping.as_ref()),
                    servers_title: if data.servers.len() == 1 {
                        "Сервер".into()
                    } else {
                        format!("Серверы: {}", data.servers.len()).into()
                    },
                    checked: batch
                        .filter(|batch| batch.id == data.id)
                        .map(|batch| format!("Проверено {} из {}", batch.done, batch.total))
                        .unwrap_or_default()
                        .into(),
                    servers,
                    sub_status: subscription.status.into(),
                    sub_expiry: subscription.expiry.into(),
                    sub_expiry_soon: subscription.expiry_soon,
                    sub_traffic: subscription.traffic.into(),
                    announce: subscription.details.into(),
                    warning: data.quota.warning(clock).unwrap_or_default().into(),
                    support_url: data.support_url.clone().into(),
                    web_url: data.web_url.clone().into(),
                    updated: data
                        .updated_at
                        .map(|at| format!("Обновлена {}", clock.time(at)))
                        .unwrap_or_default()
                        .into(),
                    busy,
                    // The service keeps the previous download error until the new one finishes.
                    error: errors
                        .get(&data.id)
                        .map(String::as_str)
                        .unwrap_or(if data.subscription && busy {
                            ""
                        } else {
                            &data.error
                        })
                        .into(),
                    ..data.as_vpn(clock)
                }
            })
            .collect::<Vec<_>>();
        // A new model destroys the focused editor. Reuse rows only for the same
        // profile IDs, so a different VPN never inherits a typed password.
        if profiles.row_count() != vpns.len()
            || profiles
                .iter()
                .zip(&vpns)
                .any(|(old, new)| old.id != new.id)
        {
            window.set_profiles(model(vpns));
        } else {
            for (index, (old, mut new)) in profiles.iter().zip(vpns).enumerate() {
                // Slint compares nested models by identity, even for empty lists.
                if old.remotes.iter().eq(new.remotes.iter()) {
                    new.remotes = old.remotes.clone();
                }
                if old.servers != new.servers && old.servers.iter().eq(new.servers.iter()) {
                    new.servers = old.servers.clone();
                }
                if old != new {
                    profiles.set_row_data(index, new);
                }
            }
        }
        window.set_pinging_batch(batch.is_some());
    }

    /// Where a VPN or a server of a subscription is pinged. A client may give it with the saved
    /// VPN or with the choice of a direction, so both are looked at.
    fn ping_target(&self, id: &str) -> Option<PingTarget> {
        let choices = self.choice_data.borrow();
        let vpns = self.vpns.borrow();
        choices
            .iter()
            .chain(vpns.iter())
            .filter(|vpn| vpn.id == id)
            .find_map(|vpn| vpn.ping.clone())
    }

    #[cfg(test)]
    fn ping_of(&self, id: &str) -> PingView {
        self.pings.borrow().view(self.ping_target(id).as_ref())
    }

    /// «Проверить» of one ping row.
    fn ping(&self, id: &str) -> Next {
        match self.ping_target(id) {
            Some(target) if !self.pings.borrow().disabled.contains(&target.key) => {
                Next::Send(json!({"op": "ping", "id": id, "targets": [target], "batch": ""}))
            }
            _ => Next::Nothing,
        }
    }

    /// «Проверить ping» of a VPN's servers, a few at a time in the client.
    fn ping_servers(&self, id: &str) -> Next {
        let vpns = self.vpns.borrow();
        let Some(vpn) = vpns.iter().find(|vpn| vpn.id == id) else {
            return Next::Nothing;
        };
        let targets = vpn
            .servers
            .iter()
            .filter_map(|server| server.ping.clone())
            .collect::<Vec<_>>();
        if targets.is_empty() || self.pings.borrow().ping_batch.is_some() {
            return Next::Nothing;
        }
        Next::Send(json!({"op": "ping", "targets": targets, "batch": id}))
    }

    /// «Удалить VPN…»: what stops working is said first, as AppModel.deleteConnection does.
    fn request_delete_vpn(&self, window: &DesktopWindow, id: &str) -> Next {
        let Some(name) = self
            .vpns
            .borrow()
            .iter()
            .find(|vpn| vpn.id == id)
            .map(|vpn| vpn.name.clone())
        else {
            return Next::Nothing;
        };
        let users = self.users_of(window, id);
        let names = users.iter().map(SharedString::as_str).collect::<Vec<_>>();
        let using = if names.is_empty() {
            String::new()
        } else {
            format!(
                "Через него идут: {}. Они выключатся, пока вы не выберете им другой VPN. ",
                view::users(&names)
            )
        };
        self.put(
            Question::DeleteVpn(id.into()),
            ask(
                &format!("Удалить VPN «{name}»?"),
                &format!("{using}Вернуть профиль можно, только добавив заново."),
                &["Удалить", "Отмена"],
                true,
            ),
        )
    }

    /// The directions that ran the VPN wait, off, for another one; then it is deleted.
    fn take_out_and_delete(&self, window: &DesktopWindow, id: &str) -> Next {
        if self.users_of(window, id).is_empty() {
            return self.delete_vpn(id);
        }
        self.after_save.set(Some(AfterSave::DeleteVpn(id.into())));
        let owner = id.to_owned();
        self.apply_now(window, |row| {
            if row.vpn.is_empty() || self.connection_of(&row.vpn) != owner {
                return false;
            }
            row.vpn = "".into();
            row.enabled = false;
            true
        })
    }

    fn delete_vpn(&self, id: &str) -> Next {
        Next::Send(json!({"op": "delete_profile", "id": id}))
    }

    /// Saved directions changed and applied at once, as AppModel.applySettings: edits waiting for
    /// «Применить» stay, with the same change made in them.
    fn apply_now(&self, window: &DesktopWindow, change: impl Fn(&mut Route) -> bool) -> Next {
        let mut saved = window.get_live_routes().iter().collect::<Vec<_>>();
        for row in &mut saved {
            change(row);
        }
        if window.get_dirty() {
            let draft = &*self.draft;
            for index in 0..draft.row_count() {
                if let Some(mut row) = draft.row_data(index)
                    && change(&mut row)
                {
                    draft.set_row_data(index, row);
                }
            }
            self.keep_draft.set(true);
        }
        let fallback = self.saved_fallback.borrow().clone();
        Next::Send(draft_request("save_routes", saved.into_iter(), &fallback))
    }

    /// A VPN the client has stored: its login asked for next, then a direction for it.
    fn imported(&self, window: &DesktopWindow, imported: &Imported) -> Next {
        let slot = if window.get_sheet() == Sheet::Add {
            window.get_sheet_direction().to_string()
        } else {
            String::new()
        };
        let data = self
            .vpns
            .borrow()
            .iter()
            .find(|vpn| vpn.id == imported.id)
            .cloned();
        let login = data.as_ref().filter(|vpn| {
            (vpn.needs_login && !vpn.has_password)
                || (vpn.needs_key_password && !vpn.has_key_password)
        });
        if let Some(vpn) = login {
            window.set_login_id(vpn.id.clone().into());
            window.set_login_profile(vpn.name.clone().into());
            window.set_login_needs_login(vpn.needs_login && !vpn.has_password);
            window.set_login_has_username(vpn.has_username || !vpn.username.is_empty());
            window.set_login_needs_key(vpn.needs_key_password && !vpn.has_key_password);
            window.set_sheet_error("".into());
            window.set_sheet(Sheet::Login);
        } else if window.get_sheet() == Sheet::Add {
            window.set_sheet(Sheet::Closed);
        }
        self.adopt(window, imported, data.as_ref(), &slot)
    }

    /// Assign only to the requested or designated free slot. Never add a direction.
    fn adopt(
        &self,
        window: &DesktopWindow,
        imported: &Imported,
        data: Option<&ProfileData>,
        slot: &str,
    ) -> Next {
        // A subscription is run through one of its servers, known once it has been read.
        let target = match data {
            Some(vpn) if vpn.subscription => vpn.default_target.clone(),
            _ => imported.id.clone(),
        };
        if window.get_needs_migration() || target.is_empty() {
            return Next::Nothing;
        }
        let live = window.get_live_routes().iter().collect::<Vec<_>>();
        if !slot.is_empty() {
            let set = |row: &mut Route| {
                row.vpn = target.as_str().into();
                row.enabled = true;
            };
            let Some(old) = live
                .iter()
                .find(|row| row.id == slot && !window.get_migrated_draft())
                .map(|row| row.vpn.clone())
            else {
                // A direction not applied yet: the VPN waits in the draft with it.
                let draft = &*self.draft;
                if let Some(index) = draft.iter().position(|row| row.id == slot)
                    && let Some(mut row) = draft.row_data(index)
                {
                    set(&mut row);
                    draft.set_row_data(index, row);
                    window.set_dirty(true);
                }
                return Next::Nothing;
            };
            let old = self.connection_of(&old);
            if !old.is_empty() && old != "direct" && old != imported.id {
                self.after_save.set(Some(AfterSave::Retire(old)));
            }
            return self.apply_now(window, |row| {
                if row.id != slot {
                    return false;
                }
                set(row);
                true
            });
        }
        if window.get_migrated_draft() {
            return Next::Nothing;
        }
        let fallback = self.saved_fallback.borrow().clone();
        let openvpn = imported.kind == "openvpn";
        let waiting = live.iter().find(|row| {
            row.vpn.is_empty()
                && (row.id != fallback) == openvpn
                && !self
                    .draft
                    .iter()
                    .any(|d| d.id == row.id && !d.vpn.is_empty())
        });
        if let Some(waiting) = waiting {
            return self.apply_now(window, |row| {
                // The saved slot can still be empty after the user chose a VPN in the draft.
                if row.id != waiting.id || !row.vpn.is_empty() {
                    return false;
                }
                row.vpn = target.as_str().into();
                // A switch changed in the draft takes precedence over automatic activation.
                if row.enabled == waiting.enabled {
                    row.enabled = true;
                }
                true
            });
        }
        Next::Nothing
    }

    /// AppModel.retire: the VPN a direction ran before goes only when asked, as its profile and
    /// login cannot be brought back.
    fn retire(&self, window: &DesktopWindow, old: &str) -> Next {
        let Some(name) = self
            .vpns
            .borrow()
            .iter()
            .find(|vpn| vpn.id == old)
            .map(|vpn| vpn.name.clone())
        else {
            return Next::Nothing;
        };
        if !self.users_of(window, old).is_empty() {
            return Next::Nothing;
        }
        self.put(
            Question::Retire(old.into()),
            ask(
                &format!("Удалить прежний VPN «{name}»?"),
                "Он больше нигде не используется. Профиль и сохранённый пароль вернуть нельзя, \
                 только добавив VPN заново. Если оставить, его можно удалить на странице «VPN».",
                &["Удалить", "Оставить"],
                true,
            ),
        )
    }

    /// A file dropped on the window: into the sheet when it is open, else onto the «VPN» page.
    fn drop_file(&self, window: &DesktopWindow, path: &str) -> Next {
        if window.get_dialog_open() {
            return Next::Nothing;
        }
        let direction = match window.get_sheet() {
            Sheet::Replace => {
                window.set_sheet_error("".into());
                return Next::Send(
                    json!({"op":"replace_path", "id":window.get_replace_id().as_str(), "text":path}),
                );
            }
            Sheet::Add => {
                window.set_sheet_error("".into());
                window.get_sheet_direction()
            }
            Sheet::Closed if window.get_page() == 2 => {
                window.set_drop_error("".into());
                SharedString::default()
            }
            _ => return Next::Nothing,
        };
        Next::Send(json!({"op": "import_path", "text": path, "direction": direction.as_str()}))
    }

    /// The search, «Последние N» and new lines, applied to the log on the page. As LogText on the
    /// Mac, new lines wait while text is selected: replaced under it, the selection would go.
    fn show_log(&self, window: &DesktopWindow) {
        if window.get_log_selected() {
            return;
        }
        let limit = LOG_SIZES
            .get(window.get_log_size() as usize)
            .copied()
            .unwrap_or(LOG_SIZES[0]);
        let filter = (window.get_log_query(), limit, window.get_event_filter());
        if self.log_filter.borrow().as_ref() == Some(&filter) {
            return;
        }
        let (shown, events) = log::selection(
            &self.log_lines.borrow(),
            &self.log_status.borrow(),
            filter.0.as_str(),
            limit,
            filter.2,
        );
        self.log_filter.replace(Some(filter));
        if self.log_shown.borrow().as_ref() == Some(&shown)
            && window.get_log_events().iter().eq(events.iter().cloned())
        {
            return;
        }
        let mut dates = events
            .iter()
            .map(|e| e.local_date.as_str())
            .filter(|date| !date.is_empty());
        let first = dates.next().unwrap_or_default();
        let last = dates.next_back().unwrap_or(first);
        window.set_log_date(if first == last {
            first.into()
        } else {
            format!("{first} — {last}").into()
        });
        let main: Vec<_> = events
            .iter()
            .filter(|e| monitor::main_event(e))
            .cloned()
            .collect();
        let previous = window.get_main_events();
        if !previous.iter().eq(main.iter().cloned()) {
            // A poll can drop old rows at the front or extend a group of repeats.
            // Keep the first source record, never the position of its old row.
            let opened = usize::try_from(window.get_log_opened())
                .ok()
                .and_then(|index| previous.row_data(index))
                .and_then(|old| main.iter().position(|event| log::same_event(&old, event)));
            window.set_log_opened(opened.map_or(-1, |index| index as i32));
            window.set_main_events(model(main));
        }
        window.set_log_events(model(events));
        window.set_log_count(shown.len() as i32);
        *self.log_shown.borrow_mut() = Some(shown);
    }

    /// The table «Трафик» with its search and sorting applied, as TrafficView on the Mac.
    fn show_traffic(&self, window: &DesktopWindow) {
        let entries = self.traffic.borrow().clone();
        // Use the applied order, independent of filtering, arrival order and table sorting.
        let mut colors = HashMap::new();
        for route in window
            .get_live_routes()
            .iter()
            .filter(|r| !r.vpn.is_empty())
        {
            let next = colors.len() as i32;
            colors.entry(route.name.to_string()).or_insert(next);
        }
        // A recorded connection may outlive its direction.
        for entry in entries.iter().rev() {
            if entry.via_kind() == view::ViaKind::Vpn && !colors.contains_key(&entry.via) {
                colors.insert(entry.via.clone(), colors.len() as i32);
            }
        }
        let indices = model(monitor::filter(window, &entries));
        self.traffic_indices.replace(indices.clone());
        self.show_connection(window);
        let kinds = monitor::lane_kinds(window);
        window.set_traffic_count(entries.len() as i32);
        // Let ListView request formatted cells and tooltips only for the rows it needs.
        // Each model owns its snapshot so an old index can never address a newer poll.
        window.set_traffic_rows(ModelRc::new(
            indices.map(move |i| TrafficRow::from_entry(&entries[i], &colors, &kinds)),
        ));
    }

    fn show_connection(&self, window: &DesktopWindow) {
        let selected = window.get_traffic_selected();
        let entries = self.traffic.borrow();
        let detail = if selected.is_empty() {
            None
        } else {
            self.traffic_indices
                .borrow()
                .iter()
                .map(|i| &entries[i])
                .find(|e| e.id == selected.as_str())
        };
        window.set_connection_detail(detail.map(monitor::path).unwrap_or_default().into());
        window.set_connection_mismatch(detail.is_some_and(|e| e.mismatch));
    }

    fn report(&self, window: &DesktopWindow, preview: bool) -> Next {
        if window.get_sheet() == Sheet::Report {
            return Next::Send(json!({"op":"copy_log","text":window.get_report_text().as_str()}));
        }
        let mut lines = Vec::new();
        for event in window.get_log_events().iter() {
            if lines.is_empty() {
                lines.push("События · UTC".to_owned());
            }
            let level = event.level.label();
            lines.push(
                format!("{} [{level}] {}", event.stamp, event.title)
                    .trim_start()
                    .to_owned(),
            );
        }
        if (preview || window.get_report_full()) && !lines.is_empty() {
            lines.push(String::new());
            lines.push("Исходные записи".to_owned());
            lines.extend(self.log_shown.borrow().iter().flatten().cloned());
        }
        let op = if preview { "preview_log" } else { "copy_log" };
        Next::Send(json!({"op":op, "text":window.get_log_summary().as_str(), "lines":lines}))
    }

    /// The user's answer to the question put last.
    fn answer(&self, window: &DesktopWindow, choice: i32) -> Next {
        let Some(question) = self.question.take() else {
            return Next::Nothing;
        };
        match (question, choice) {
            (Question::Site(change), 0) => change.confirm(window, self),
            (Question::Uninstall, 0) if window.get_uninstall_supported() => {
                Next::Send(json!({"op":"manage","task":"uninstall","confirmed":true}))
            }
            (
                Question::Install {
                    version,
                    confirmation,
                },
                0,
            ) => Self::install_update(window, version, Some(confirmation)),
            (Question::QuitShell, 0) => Next::Quit,
            (Question::Quit, 0) => {
                self.exit_progress.set(ExitProgress::AwaitingReply);
                window.set_exit_pending(true);
                Next::Send(json!({"op": "set_routing", "enabled": false}))
            }
            (Question::Edits(action), 0) => {
                self.after_save.set(Some(AfterSave::Edits(action)));
                Next::Send(draft_request(
                    "save_routes",
                    window.get_routes().iter(),
                    &window.get_fallback(),
                ))
            }
            (Question::Edits(action), 1) => {
                self.restore_draft(window);
                self.resolve_edits(window, action)
            }
            (Question::DeleteVpn(id), 0) => self.take_out_and_delete(window, &id),
            (Question::Retire(id), 0) => self.delete_vpn(&id),
            (Question::Component(true), 0) => {
                Next::Send(json!({"op": "manage", "task": "component"}))
            }
            _ => Next::Nothing,
        }
    }

    // The command worker can disconnect before it has a chance to send an
    // unavailable reply. In either case retire the last confirmed shield.
    fn show_offline(&self, window: &DesktopWindow, error: Option<String>) {
        window.set_online(false);
        window.set_system_current(false);
        self.monitor.borrow_mut().clear(window);
        window.set_routing_transition(false);
        window.set_status("Служба недоступна".into());
        window.set_headline(window.get_status());
        window
            .set_summary("Состояние защиты неизвестно до восстановления связи со службой.".into());
        window.set_icon_state(TrayState::Error);
        window.set_error(
            error
                .filter(|message| !message.is_empty())
                .unwrap_or_else(|| "Нет связи со службой Коммутатора.".into())
                .into(),
        );
        window.set_error_dismissable(false);
    }

    /// The tray menu, from what the window shows.
    fn sync_tray(&self, window: &DesktopWindow, tray: &Tray) {
        macro_rules! sync {
            ($get:ident, $set:ident, $value:expr) => {{
                let value = $value;
                if tray.$get() != value {
                    tray.$set(value);
                }
            }};
        }
        let online = window.get_online();
        let free = online && !window.get_busy() && !window.get_dirty() && !window.get_modal_open();
        sync!(get_modal_open, set_modal_open, window.get_modal_open());
        sync!(get_state, set_state, window.get_icon_state());
        sync!(get_status, set_status, window.get_status());
        sync!(get_running, set_running, online && window.get_running());
        // The tray preference belongs to the desktop user, even without a service snapshot.
        let visible = window.get_tray_visible();
        if window.get_tray_supported()
            && self.tray_shown.replace(visible) != visible
            && !cfg!(target_os = "macos")
        {
            let _ = if visible { tray.show() } else { tray.hide() };
        }
        sync!(
            get_can_toggle,
            set_can_toggle,
            free && window.get_can_toggle()
        );
        sync!(
            get_error,
            set_error,
            if window.get_error_dismissable() {
                window.get_error()
            } else {
                SharedString::default()
            }
        );
        sync!(get_update, set_update, window.get_update_title());
        sync!(get_directions, set_directions, window.get_live_routes());
        sync!(
            get_can_toggle_directions,
            set_can_toggle_directions,
            online
                && !window.get_busy()
                && !window.get_modal_open()
                && !window.get_migrated_draft()
                && window.get_can_toggle()
        );
        sync!(
            get_add_vpn,
            set_add_vpn,
            online && !window.get_modal_open() && window.get_profiles().row_count() == 0
        );
        sync!(
            get_checks_supported,
            set_checks_supported,
            window.get_checks_supported() && window.get_checks_allowed()
        );
        let checking = window.get_checking();
        sync!(get_online, set_online, online);
        if !tray.get_checked_before()
            && (!window.get_checked_at().is_empty()
                || [window.get_foreign_check(), window.get_domestic_check()]
                    .iter()
                    .any(|check| {
                        !matches!(check.status, CheckStatus::Idle | CheckStatus::Checking)
                    }))
        {
            tray.set_checked_before(true);
        }
        sync!(get_checking, set_checking, checking);
        sync!(get_checked_at, set_checked_at, window.get_checked_at());
        sync!(
            get_foreign,
            set_foreign,
            seen_as(&window.get_foreign_check(), checking)
        );
        sync!(
            get_domestic,
            set_domestic,
            seen_as(&window.get_domestic_check(), checking)
        );
    }

    fn restore_draft(&self, window: &DesktopWindow) {
        if window.get_migrated_draft() {
            window.set_migrated_draft(false);
            window.set_needs_migration(true);
        }
        restore_draft(window, &self.draft, self.saved_fallback.borrow().clone());
    }

    fn apply(
        &self,
        window: &DesktopWindow,
        tray: &Tray,
        sent: PendingCommand,
        mut reply: Reply,
    ) -> Next {
        let operation = sent.operation.as_str();
        if operation == "snapshot" && reply.state.is_none() && reply.error.is_some() {
            reply.unavailable = true;
        }
        let acted_on = sent.vpn;
        if sent.profile_only
            && let Some(state) = reply.state.take()
            && let Some(id) = &acted_on
            && let Some(updated) = state.profiles.into_iter().find(|vpn| vpn.id == *id)
            && let Some(profile) = self.vpns.borrow_mut().iter_mut().find(|vpn| vpn.id == *id)
        {
            *profile = updated;
            self.server_rows_dirty.set(true);
        }
        let exit = match (self.exit_progress.get(), operation) {
            (ExitProgress::AwaitingReply, "set_routing") | (ExitProgress::Stopping, "poll") => {
                Some(self.finish_exit(window, &reply))
            }
            _ => None,
        };
        let draft = &*self.draft;
        let failure = reply.error.clone();
        if operation == "set_direction"
            && window.get_dirty()
            && failure.is_none()
            && !reply.unavailable
            && let Some(state) = reply.state.as_ref()
            && let Some(saved) = state.routes.iter().find(|r| r.id == sent.direction)
            && let Some(i) = draft.iter().position(|r| r.id == sent.direction)
            && let Some(mut row) = draft.row_data(i)
        {
            row.enabled = saved.enabled;
            draft.set_row_data(i, row);
        }
        let quit = reply.quit;
        let imported = reply.imported.clone();
        let keep_draft = operation == "save_routes" && self.keep_draft.replace(false);
        let mut component = None;
        // A log-only reply can replace the lines without refreshing the route
        // table. Never carry the previous operator's names into that reply.
        if reply.state.is_none()
            && let Some(log) = &reply.log
            && self.log_status.borrow().startup_dns != log.startup_dns
        {
            self.log_filter.take();
            self.log_status
                .borrow_mut()
                .startup_dns
                .clone_from(&log.startup_dns);
        }
        if let Some(mut state) = reply.state {
            state.reconcile_protection();
            routes::prepare(&mut state, window);
            window.set_minimal_vpn(state.protection_mode() == ProtectionMode::Minimal);
            let independent = state.protection_mode() == ProtectionMode::MihomoIndependent;
            window.set_independent_protection(independent);
            window.set_independent_switches(state.independent_switches);
            window.set_shared_protection(
                independent || state.protection_mode() == ProtectionMode::Mihomo,
            );
            window.set_protection_unknown(state.protection_mode() == ProtectionMode::Unknown);
            if let Some(log) = &mut reply.log {
                let status = log::Status::from_snapshot(&state, log);
                if *self.log_status.borrow() != status {
                    self.log_filter.take();
                    status.show(window);
                    *self.log_status.borrow_mut() = status;
                }
            }
            let clock = Clock {
                now: state.now.unwrap_or_else(unix_now),
                offset: state.utc_offset,
            };
            if i64::from(window.get_utc_offset()) != clock.offset {
                window.set_utc_offset(clock.offset as i32);
                self.monitor.borrow().show_time(window);
                let minutes = clock.offset.unsigned_abs() / 60;
                let sign = if clock.offset < 0 { "−" } else { "+" };
                let zone = match minutes % 60 {
                    _ if minutes == 0 => "UTC".to_owned(),
                    0 => format!("UTC{sign}{}", minutes / 60),
                    m => format!("UTC{sign}{}:{m:02}", minutes / 60),
                };
                window.set_time_zone(zone.into());
            }
            let (routes, headline, summary) = present(&state, clock);
            self.observe_status(tray, Some(&state));
            self.errors.borrow_mut().routing(
                (matches!(state.phase, Phase::Error | Phase::Unconfirmed)
                    && !state.message.is_empty())
                .then(|| state.message.clone()),
            );
            window.set_online(true);
            if !reply.unavailable {
                window.set_has_snapshot(true);
            }
            let recovering = state.recovering_after_sleep();
            let opening = state.opening_direction();
            let idle = state.idle_headline().is_some();
            let title = if idle {
                "Нет активных VPN"
            } else if opening {
                "Подключается"
            } else if recovering {
                WAKE_RECOVERY
            } else if state.protection_mode() == ProtectionMode::Minimal
                && state.phase == Phase::Degraded
            {
                "Без защиты"
            } else {
                state.phase.title()
            };
            window.set_status(title.into());
            window.set_headline(headline.into());
            window.set_summary(summary.into());
            window.set_running(state.running);
            window.set_can_toggle(state.can_toggle);
            window.set_auto_checks(state.auto_checks);
            window.set_checks_allowed(matches!(
                state.phase,
                Phase::Off | Phase::Protected | Phase::Degraded
            ));
            window.set_login_supported(state.login_supported);
            window.set_launch_at_login(state.launch_at_login);
            window.set_routing_transition(matches!(state.phase, Phase::Starting | Phase::Stopping));
            window.set_version(state.version.into());
            window.set_uninstall_supported(state.uninstall_supported);
            window.set_tray_supported(state.tray_visible.is_some());
            window.set_subscription_agent_supported(state.subscription_agent_supported);
            window.set_subscription_agent(state.subscription_agent.into());
            window.set_default_agent(state.default_user_agent.into());
            if let Some(update) = &state.update {
                show_update(window, update);
            }
            component = Some((state.component_message, state.component_fix));
            window.set_checks_supported(state.checks_supported);
            window.set_checked_at(state.checked_at.into());
            window.set_foreign_check(state.foreign_check.into());
            window.set_domestic_check(state.domestic_check.into());
            if operation == "check_site" && sent.input_revision == window.get_site_revision() {
                if let Some(site) = &state.site {
                    show_site(window, site);
                }
                if let Some(host) = state.site_rule_host {
                    window.set_site_rule_host(host.into());
                }
            }
            window.set_traffic_supported(state.traffic_supported);
            window.set_engine_monitor(state.engine_monitor);
            if state.engine_monitor
                && ((window.get_watching_traffic() && !state.watching_traffic)
                    || (operation == "clear_traffic" && failure.is_none()))
            {
                self.monitor.borrow_mut().clear_recording(window);
                window.set_traffic_query("".into());
                window.set_app_filter("".into());
                window.set_traffic_selected("".into());
            }
            window.set_watching_traffic(state.watching_traffic);
            window.set_icon_state(match state.phase {
                _ if idle => TrayState::Off,
                _ if recovering || opening => TrayState::Transition,
                Phase::Off => TrayState::Off,
                Phase::Starting | Phase::Stopping => TrayState::Transition,
                Phase::Protected => TrayState::Protected,
                Phase::Degraded => TrayState::Degraded,
                Phase::Blocked | Phase::Unconfirmed | Phase::Error | Phase::Cleanup => {
                    TrayState::Error
                }
            });
            tray.set_status(window.get_status());
            if let Some(visible) = state.tray_visible {
                window.set_tray_visible(visible);
            }
            let colors_changed = (!state.traffic.is_empty() || state.engine_monitor)
                && (window.get_live_fallback() != state.fallback
                    || !window
                        .get_live_routes()
                        .iter()
                        .map(|r| (r.id, r.name, r.vpn))
                        .eq(routes
                            .iter()
                            .map(|r| (r.id.clone(), r.name.clone(), r.vpn.clone()))));
            if !update_route_status(&window.get_live_routes(), &routes) {
                window.set_live_routes(model(routes));
            }
            window.set_live_fallback(state.fallback.clone().into());
            // A late sample, a compact tray reply or an unrelated command must not
            // replace the last graph after the user stops monitoring.
            if !state.engine_monitor || !state.running {
                self.monitor.borrow_mut().clear(window);
            } else if window.get_monitor_active() && diagnostics_visible(window) {
                if let Some(sample) = state.monitor.take() {
                    self.monitor
                        .borrow_mut()
                        .receive(window, sample, colors_changed);
                } else if matches!(operation, "poll" | "snapshot") {
                    window.set_monitor_fresh(false);
                }
            }
            if **self.traffic.borrow() != state.traffic
                || (colors_changed && !state.traffic.is_empty())
            {
                *self.traffic.borrow_mut() = Rc::new(state.traffic);
                self.show_traffic(window);
            }
            let rule_directions = window
                .get_live_routes()
                .iter()
                .filter(|row| row.id != state.fallback)
                .collect::<Vec<_>>();
            if !update_route_status(&window.get_rule_directions(), &rule_directions) {
                window.set_rule_directions(model(rule_directions));
            }
            self.saved_fallback.replace(state.fallback.into());
            if (operation == "save_routes" && reply.error.is_none() && !keep_draft)
                || (!window.get_dirty()
                    && (!draft.iter().eq(window.get_live_routes().iter())
                        || window.get_fallback() != *self.saved_fallback.borrow()))
            {
                if operation == "save_routes" && reply.error.is_none() {
                    window.set_migrated_draft(false);
                }
                self.restore_draft(window);
            }

            let previous_clock = self.clock.replace(clock);
            let mut pings = state.pings;
            if window.get_on_windows() && state.running {
                pings.disable_active_servers(&state.routes, &state.profiles, &state.choices);
            }
            if *self.vpns.borrow() != state.profiles {
                self.vpns.replace(state.profiles);
                self.server_rows_dirty.set(true);
            }
            if *self.pings.borrow() != pings {
                self.pings.replace(pings);
                self.server_rows_dirty.set(true);
            }
            // A subscription can contain hundreds of servers. Their labels only
            // depend on the catalog and the local date of the OpenVPN PUSH.
            let day = |c: Clock| (c.now + c.offset).div_euclid(86_400);
            if previous_clock.offset != clock.offset
                || day(previous_clock) != day(clock)
                || *self.choice_data.borrow() != state.choices
            {
                self.choice_data.replace(state.choices);
                let choices = self
                    .choice_data
                    .borrow()
                    .iter()
                    .map(|vpn| vpn.as_vpn(clock))
                    .collect::<Vec<_>>();
                if !window.get_choices().iter().eq(choices.iter().cloned()) {
                    window.set_vpn_choices(model(
                        choices.iter().filter(|vpn| vpn.parent.is_empty()).cloned(),
                    ));
                    window.set_choices(model(choices));
                }
            }
        }
        if let Some(incoming) = reply.draft
            && !window.get_needs_migration()
        {
            self.review(
                window,
                Some(incoming.routes.into_iter().map(Route::from).collect()),
            );
        }
        // A failed import or action on a VPN is said where it was asked for: in the sheet, under
        // the dropped files or in the VPN's own section.
        let importing = matches!(operation, "import_file" | "import_path" | "import_link");
        // The profile editor says its own error and closes once the new profile is saved.
        if matches!(
            operation,
            "replace_profile" | "replace_file" | "replace_path"
        ) && !reply.unavailable
            && window.get_sheet() == Sheet::Replace
        {
            match &reply.error {
                Some(error) => window.set_sheet_error(error.as_str().into()),
                None if reply.replaced => window.set_sheet(Sheet::Closed),
                None => {}
            }
        }
        let mut reply_error = reply.error.clone();
        let copied = operation == "copy_log" && !reply.unavailable && reply.error.is_none();
        if operation.starts_with("replace_") && window.get_sheet() == Sheet::Replace {
            reply_error = None;
        }
        if !reply.unavailable && (importing || acted_on.is_some()) {
            let sheet = window.get_sheet();
            let login = sheet == Sheet::Login
                && operation == "save_credentials"
                && acted_on.as_deref() == Some(window.get_login_id().as_str());
            match reply_error.take() {
                Some(error) if importing && sheet == Sheet::Add => {
                    window.set_sheet_error(error.into())
                }
                Some(error) if importing => window.set_drop_error(error.into()),
                Some(error) if login => window.set_sheet_error(error.into()),
                Some(error) => {
                    if let Some(id) = &acted_on {
                        self.vpn_errors.borrow_mut().insert(id.clone(), error);
                    }
                }
                None => {
                    if let Some(id) = &acted_on {
                        self.vpn_errors.borrow_mut().remove(id);
                    }
                    if login {
                        window.set_sheet(Sheet::Closed);
                    }
                }
            }
        }
        if reply.unavailable {
            self.observe_status(tray, None);
            self.show_offline(window, reply.error);
            tray.set_status(window.get_status());
        } else if window.get_online() {
            // Polls run unasked, so they never clear an error the user has yet to read.
            if operation != "poll" {
                match reply_error {
                    Some(error) => self.errors.borrow_mut().failed(error),
                    None => self.errors.borrow_mut().succeeded(),
                }
            }
            self.show_error(window);
        }
        // A successful reconnect alone doesn't refresh the OS and component details.
        // Keep the last actual summary available while a new one is missing.
        if operation == "snapshot" && window.get_sheet() == Sheet::System && reply.log.is_none() {
            window.set_system_current(false);
        }
        if let Some(log) = reply.log {
            // The Windows client and the shell are separate programs: both versions are named.
            let summary = match log.summary.split_once('\n') {
                Some((head, rest)) => format!(
                    "{head}, оболочка Slint {}\n{rest}",
                    env!("CARGO_PKG_VERSION")
                ),
                None => format!(
                    "{}, оболочка Slint {}",
                    log.summary,
                    env!("CARGO_PKG_VERSION")
                ),
            };
            let current = !reply.unavailable && !log.system.trim().is_empty();
            window.set_system_current(current);
            if current {
                window.set_log_system(
                    format!(
                        "{}\n{}",
                        summary.lines().next().unwrap_or_default(),
                        log.system
                    )
                    .into(),
                );
            }
            window.set_log_summary(summary.into());
            window.set_log_received(true);
            window.set_log_has_lines(!log.lines.is_empty());
            if *self.log_lines.borrow() != log.lines {
                self.log_filter.take();
                *self.log_lines.borrow_mut() = log.lines;
            }
            self.show_log(window);
        }
        if let Some(report) = reply.report
            && operation == "preview_log"
            && !reply.unavailable
            && failure.is_none()
            && window.get_page() == 4
            && !window.get_show_traffic()
            && !window.get_modal_open()
        {
            let short = report
                .split_once("\n\nИсходные записи\n")
                .map_or(report.as_str(), |(text, _)| text);
            window.set_short_report(short.into());
            window.set_complete_report(report.into());
            window.set_log_copied(false);
            window.set_sheet(Sheet::Report);
        }
        if copied {
            window.set_log_copied(true);
        }
        if operation == "check_site" && sent.input_revision == window.get_site_revision() {
            if let Some(site) = &reply.site {
                show_site(window, site);
            }
            if let Some(host) = reply.site_rule_host {
                window.set_site_rule_host(host.into());
            }
        }
        if let Some(rule) = reply.site_rule {
            rule.merge_into(&window.get_live_routes());
            rule.merge_into(draft);
            if sent.input_revision == window.get_site_revision()
                && let Some(row) = window.get_live_routes().iter().find(|r| r.id == rule.id)
            {
                window
                    .set_site_feedback(format!("{} добавлен в «{}».", rule.host, row.name).into());
            }
        }
        if operation == "copy_routes" && failure.is_none() {
            window.set_routes_copied(true);
        }
        if let Some(update) = reply.update {
            show_update(window, &update);
        }
        if quit {
            return Next::Quit;
        }
        if let Some(next) = exit {
            return next;
        }
        let next = match operation {
            "update_install"
                if let Some(confirmation) = reply.confirm_update
                    && failure.is_none()
                    && !reply.unavailable
                    && window.get_update_phase() == "ready" =>
            {
                let mut dialog = ask(
                    "Выключить VPN и обновить?",
                    "После перезапуска Коммутатор снова включит VPN.",
                    &["Выключить VPN и обновить", "Отмена"],
                    true,
                );
                dialog.kind = DialogKind::Update;
                self.put(
                    Question::Install {
                        version: window.get_update_version().to_string(),
                        confirmation,
                    },
                    dialog,
                )
            }
            "release_notes" if failure.is_none() => {
                if let Some(notes) = reply.release_notes {
                    let mut dialog = ask(
                        &format!("Что нового в версии {}", notes.version),
                        if notes.text.trim().is_empty() {
                            "Описания нет."
                        } else {
                            &notes.text
                        },
                        &["Закрыть"],
                        false,
                    );
                    dialog.kind = DialogKind::Notes;
                    self.put(Question::ReleaseNotes, dialog)
                } else {
                    Next::Nothing
                }
            }
            "save_routes" => match self.after_save.take() {
                Some(AfterSave::Site(change)) if failure.is_none() && !reply.unavailable => {
                    change.saved(window, draft);
                    Next::Nothing
                }
                Some(AfterSave::Edits(action)) if failure.is_none() && !reply.unavailable => {
                    self.resolve_edits(window, action)
                }
                Some(AfterSave::Retire(old)) if failure.is_none() => self.retire(window, &old),
                Some(AfterSave::DeleteVpn(id)) if failure.is_none() => self.delete_vpn(&id),
                _ => Next::Nothing,
            },
            "import_file" | "import_path" | "import_link" if failure.is_none() => match imported {
                Some(imported) => self.imported(window, &imported),
                None => Next::Nothing,
            },
            _ => Next::Nothing,
        };
        if !matches!(next, Next::Nothing) {
            return next;
        }
        match component {
            Some((message, fix)) if !message.is_empty() => match self.ask_component(&message, &fix)
            {
                Next::Nothing => self.alert_error(window),
                asked => asked,
            },
            _ => self.alert_error(window),
        }
    }
}

// Reuse the window's paths and palette. A thin contrasting rim separates the
// shield from the artwork, even on a taskbar with a different theme.
fn status_mark(mark: &StatusMark) -> String {
    let rgb = |c: slint::Color| format!("#{:02x}{:02x}{:02x}", c.red(), c.green(), c.blue());
    format!(
        r#"<path d="{shield}" fill="{tone}" stroke="{ink}" stroke-width="1.2" stroke-linejoin="round"/>
           <path d="{glyph}" fill="none" stroke="{ink}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>"#,
        shield = mark.shield,
        glyph = mark.glyph,
        tone = rgb(mark.tone),
        ink = rgb(mark.ink),
    )
}

// The tray has as little as 16px for the whole shield. Explorer separately
// draws this same mark over the pinned application's own, unchanged icon.
fn taskbar_badge(mark: &StatusMark) -> slint::Image {
    let mark = status_mark(mark);
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 16 16">{mark}</svg>"#
    );
    slint::Image::load_from_svg_data(svg.as_bytes()).expect("embedded taskbar badge")
}

fn tray_icon(mark: StatusMark) -> slint::Image {
    taskbar_badge(&mark)
}

/// Connects the tray menu. Its commands go out at once, like the window's.
fn bind_tray(window: &DesktopWindow, tray: &Tray, shell: &Rc<Shell>, tx: &Commands) {
    let weak = window.as_weak();
    tray.on_tray_icon(tray_icon);
    tray.set_macos(cfg!(target_os = "macos"));
    let icon = tray.as_weak();
    window.on_bring_forward(move || {
        if let Some(tray) = icon.upgrade() {
            tray.invoke_open_window();
        }
    });
    let icon = tray.as_weak();
    window.on_quit_requested(move || {
        if let Some(tray) = icon.upgrade() {
            tray.invoke_exit_app();
        }
    });
    let target = window.as_weak();
    tray.on_navigate(move |page| {
        if let Some(window) = target.upgrade() {
            show_window(&window);
            window.invoke_open_page(page);
        }
    });
    tray.on_open_window(move || {
        if let Some(window) = weak.upgrade() {
            show_window(&window);
        }
    });
    let (weak, commands) = (window.as_weak(), tx.clone());
    tray.on_toggle_routing(move |enabled| {
        if let Some(window) = weak.upgrade().filter(|window| !window.get_modal_open()) {
            dispatch(
                &window,
                &commands,
                json!({"op": "set_routing", "enabled": enabled}),
            );
        }
    });
    let (weak, toggling, commands) = (window.as_weak(), shell.clone(), tx.clone());
    tray.on_toggle_direction(move |id, enabled| {
        if let Some(window) = weak.upgrade().filter(|window| !window.get_modal_open()) {
            follow(
                toggling.toggle_direction(&window, &id, enabled),
                &window,
                &commands,
            );
        }
    });
    let (weak, errors) = (window.as_weak(), shell.clone());
    tray.on_dismiss_error(move || {
        if let Some(window) = weak.upgrade() {
            if window.get_dialog_open() {
                if errors.alerting.get() {
                    window.invoke_dialog_chosen(0);
                }
            } else if !window.get_modal_open() {
                errors.dismiss_error(&window);
            }
        }
    });
    let (weak, opening, commands) = (window.as_weak(), shell.clone(), tx.clone());
    tray.on_open_update(move || {
        if let Some(window) = weak.upgrade() {
            show_window(&window);
            follow(opening.open_page(&window, 3), &window, &commands);
        }
    });
    let weak = window.as_weak();
    tray.on_add_vpn_clicked(move || {
        if let Some(window) = weak.upgrade() {
            if !window.get_modal_open() {
                window.invoke_show_adding_vpn();
            }
            show_window(&window);
        }
    });
    let (weak, commands) = (window.as_weak(), tx.clone());
    tray.on_check(move || {
        if let Some(window) = weak.upgrade().filter(|window| !window.get_modal_open()) {
            dispatch(&window, &commands, json!({"op": "check_connection"}));
        }
    });
    let (weak, exiting, commands) = (window.as_weak(), shell.clone(), tx.clone());
    tray.on_exit_app(move || {
        if let Some(window) = weak.upgrade() {
            follow(exiting.request_exit(&window), &window, &commands);
        }
    });
}

/// What an operation holds up while it runs. Checks and reading the log change nothing, so they
/// leave the other controls usable, and each disables only its own buttons.
fn lane(request: &Value) -> Option<&'static str> {
    match request["op"].as_str()? {
        // Reading a tab must not dim the VPN switch. Startup and retry still block.
        "snapshot"
            if request["view_log"] == true
                || request["view_traffic"] == true
                || request["view_monitor"] == true =>
        {
            Some("diagnostics")
        }
        "check_connection" => Some("checking"),
        "set_traffic" | "clear_traffic" => Some("traffic"),
        // A ping returns at once; the answers come with later polls.
        "ping" => Some("pinging"),
        "open_url" => Some("opening"),
        "check_site" => Some("checking-site"),
        "copy_log" | "preview_log" => Some("copying-log"),
        "update_check" | "update_download" => Some("checking-update"),
        _ => None,
    }
}

#[derive(Default)]
struct PendingCommand {
    number: u64,
    operation: String,
    lane: Option<&'static str>,
    vpn: Option<String>,
    direction: String,
    input_revision: i32,
    profile_only: bool,
}

impl PendingCommand {
    fn changes_package(&self) -> bool {
        matches!(
            self.operation.as_str(),
            "update_download" | "update_install"
        )
    }
}

/// Commands run one at a time on their own worker. A command sent while another runs waits in
/// that queue instead of being dropped.
#[derive(Clone)]
struct Commands {
    tx: Sender<(u64, Value)>,
    shell: Rc<Shell>,
    in_flight: Rc<RefCell<Vec<PendingCommand>>>,
    /// Advances whenever a command starts or ends.
    epoch: Rc<Cell<u64>>,
    poll_epoch: Rc<Cell<u64>>,
    snapshot_seq: Rc<Cell<u64>>,
}

impl Commands {
    fn new(tx: Sender<(u64, Value)>, shell: Rc<Shell>) -> Self {
        Self {
            tx,
            shell,
            in_flight: Rc::default(),
            epoch: Rc::default(),
            poll_epoch: Rc::default(),
            snapshot_seq: Rc::default(),
        }
    }

    fn send(&self, window: &DesktopWindow, mut request: Value) {
        let operation = request["op"].as_str().unwrap_or("").to_owned();
        if (operation == "clear_traffic" && !window.get_can_clear_traffic())
            || (operation == "set_traffic" && window.get_traffic_busy())
        {
            return;
        }
        if operation == "update_check" && !window.get_can_check_update() {
            return;
        }
        if operation == "check_connection"
            && (!window.get_online() || !window.get_checks_allowed() || window.get_checking())
        {
            return;
        }
        if operation == "refresh_subscription"
            && (!window.get_online()
                || !window.get_profiles().iter().any(|profile| {
                    profile.subscription
                        && !profile.busy
                        && Some(profile.id.as_str()) == request["id"].as_str()
                }))
        {
            return;
        }
        let vpn = match operation.as_str() {
            "refresh_subscription" | "save_credentials" | "prefer_remote" | "delete_profile" => {
                request["id"].as_str().map(str::to_owned)
            }
            _ => None,
        };
        let number = self.epoch.get() + 1;
        let direction = if operation == "set_direction" {
            request["id"].as_str().unwrap_or_default().to_owned()
        } else {
            String::new()
        };
        request["owner"] = json!(native_window_id(window));
        let lane = lane(&request);
        if self.tx.send((number, request)).is_ok() {
            match operation.as_str() {
                "update_download" => window.set_update_phase("downloading".into()),
                "update_install" => window.set_update_phase("installing".into()),
                _ => {}
            }
            let mut pending = self.in_flight.borrow_mut();
            pending.push(PendingCommand {
                number,
                operation,
                lane,
                vpn,
                direction,
                input_revision: window.get_site_revision(),
                profile_only: false,
            });
            self.epoch.set(number);
            if let Some(id) = pending.last().and_then(|sent| sent.vpn.as_deref()) {
                self.shell.begin_vpn_action(window, id, &pending);
            }
            drop(pending);
            self.show(window);
        } else {
            self.epoch.set(number);
            self.in_flight.borrow_mut().clear();
            self.shell.show_vpns(window, &[]);
            self.show(window);
            self.shell.show_offline(
                window,
                Some("Не удалось связаться с клиентом службы.".into()),
            );
            window.invoke_desktop_changed();
        }
    }

    fn receive(&self, window: &DesktopWindow, tray: &Tray, number: u64, reply: Reply) -> Next {
        if number == POLL {
            if reply.unchanged_poll() {
                return Next::Nothing;
            }
            return self.apply(
                window,
                tray,
                PendingCommand {
                    operation: "poll".into(),
                    ..Default::default()
                },
                reply,
            );
        }
        let mut in_flight = self.in_flight.borrow_mut();
        let Some(index) = in_flight.iter().position(|sent| sent.number == number) else {
            return Next::Nothing;
        };
        let sent = in_flight.remove(index);
        drop(in_flight);
        self.epoch.set(self.epoch.get() + 1);
        self.apply(window, tray, sent, reply)
    }

    fn apply(
        &self,
        window: &DesktopWindow,
        tray: &Tray,
        sent: PendingCommand,
        mut reply: Reply,
    ) -> Next {
        let snapshot = reply.state.is_some() && !sent.profile_only;
        if snapshot {
            self.snapshot_seq.set(reply.seq);
        }
        // A concurrent poll can still describe the package before the download or installation.
        if self
            .in_flight
            .borrow()
            .iter()
            .any(PendingCommand::changes_package)
        {
            if let Some(state) = reply.state.as_mut() {
                state.update = None;
            }
        } else if sent.changes_package()
            && reply.update.is_none()
            && reply
                .state
                .as_ref()
                .is_none_or(|state| state.update.is_none())
            && !reply.quit
        {
            // Without a confirmed package state, offer a fresh check.
            window.set_update_phase("".into());
        }
        if reply.unavailable {
            self.in_flight
                .borrow_mut()
                .retain(|sent| sent.vpn.is_none());
        }
        let next = self.shell.apply(window, tray, sent, reply);
        if snapshot {
            self.shell.reconcile_vpns(&mut self.in_flight.borrow_mut());
        }
        self.shell.show_vpns(window, &self.in_flight.borrow());
        self.show(window);
        next
    }

    fn show(&self, window: &DesktopWindow) {
        let in_flight = self.in_flight.borrow();
        let running = |name| in_flight.iter().any(|sent| sent.lane == name);
        window.set_command_busy(running(None));
        window.set_traffic_busy(running(Some("traffic")));
        window.set_requesting_snapshot(in_flight.iter().any(|sent| sent.operation == "snapshot"));
        window.set_requesting_check(running(Some("checking")));
        window.set_checking_site(running(Some("checking-site")));
        window.set_copying_log(running(Some("copying-log")));
        window.set_checking_update(running(Some("checking-update")));
        window.set_switching(in_flight.iter().any(|sent| sent.operation == "set_routing"));
        window.set_busy_direction(
            in_flight
                .iter()
                .find(|s| s.operation == "set_direction")
                .map(|s| s.direction.as_str())
                .unwrap_or_default()
                .into(),
        );
        window.set_saving_routes(in_flight.iter().any(|sent| sent.operation == "save_routes"));
    }

    fn poll_request(&self, window: &DesktopWindow) -> Value {
        if window.get_engine_monitor()
            && (window.get_in_background() || !window.window().is_visible())
            && window.get_online()
            && !window.get_busy()
            && !window.get_checking()
            && self.snapshot_seq.get() != 0
        {
            // The Windows client may omit an unchanged snapshot only if we applied it.
            return json!({"op":"poll", "tray_since":self.snapshot_seq.get()});
        }
        diagnostic_request(window, "poll")
    }

    fn poll_sent(&self) {
        self.poll_epoch.set(self.epoch.get());
    }

    /// A poll that overlapped a command may describe the state from before it, and showing it
    /// would briefly undo what the command's own reply already shows.
    fn poll_is_current(&self) -> bool {
        self.poll_epoch.get() == self.epoch.get()
    }
}
fn dispatch(window: &DesktopWindow, commands: &Commands, request: Value) {
    if !window.get_dialog_open() {
        commands.send(window, request);
    }
}

fn bind_site_rule(window: &DesktopWindow, tx: Commands) {
    let weak = window.as_weak();
    window.on_add_site_rule(move |id| {
        if let Some(window) = weak.upgrade() {
            follow(overview::add(&tx.shell, &window, &id), &window, &tx);
        }
    });
}

#[cfg(windows)]
fn native_window_id(window: &DesktopWindow) -> isize {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    window
        .window()
        .with_winit_window(|native| {
            if let Ok(handle) = native.window_handle()
                && let RawWindowHandle::Win32(handle) = handle.as_raw()
            {
                return handle.hwnd.get();
            }
            0
        })
        .unwrap_or(0)
}

#[cfg(not(windows))]
fn native_window_id(_: &DesktopWindow) -> isize {
    0
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Activation {
    Window,
    Overview,
}

fn activate(window: &DesktopWindow, activation: Activation) {
    if activation == Activation::Overview {
        window.set_page(0);
    }
    show_window(window);
}

fn show_window(window: &DesktopWindow) {
    if window.show().is_ok() {
        window.set_in_background(false);
        window.window().with_winit_window(|native| {
            native.set_minimized(false);
            native.focus_window();
        });
    }
}

/// Connects the window's controls to the draft and to the commands they send.
fn bind(window: &DesktopWindow, shell: &Rc<Shell>, tx: &Commands) {
    {
        let (weak, shell, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_dialog_chosen(move |choice| {
            if let Some(window) = weak.upgrade()
                && window.get_dialog_open()
            {
                follow(shell.dialog_chosen(&window, choice), &window, &commands);
            }
        });
    }
    let draft = shell.draft.clone();
    window.on_vpn_title(|choices, id| {
        let choices = choices.iter().collect::<Vec<_>>();
        vpn_title(
            choices
                .iter()
                .map(|vpn| (vpn.id.as_str(), vpn.name.as_str(), vpn.parent.as_str())),
            &id,
        )
        .into()
    });
    window.on_vpn_options_for(|top, current, choices| model(vpn_options(&top, &current, &choices)));
    window.on_choice_labels(|choices| {
        model(choices.iter().map(|vpn| -> SharedString {
            if vpn.detail.is_empty() {
                vpn.name
            } else {
                format!("{} · {}", vpn.name, vpn.detail).into()
            }
        }))
    });
    window.on_clean_rules(|old, new| view::clean_rules(&old, &new).into());
    window.on_rules_note(|rules, count| view::rules_note(&rules, count.max(0) as usize).into());
    window.on_choice_index(|choices, id| {
        choices
            .iter()
            .position(|vpn| vpn.id == id)
            .map_or(-1, |i| i as i32)
    });
    window.on_servers_for(|choices, parent| {
        model(
            choices
                .iter()
                .filter(|vpn| !parent.is_empty() && vpn.parent == parent),
        )
    });
    window.on_choice_names(|choices| model(choices.iter().map(|vpn| vpn.name)));

    macro_rules! action {
        ($handler:ident, || $request:expr) => { action!($handler, | | $request) };
        ($handler:ident, |$($parameter:ident),*| $request:expr) => {{
            let weak = window.as_weak();
            let tx = tx.clone();
            window.$handler(move |$($parameter),*| {
                if let Some(window) = weak.upgrade() {
                    dispatch(&window, &tx, $request);
                }
            });
        }};
    }
    action!(on_refresh, || json!({"op":"snapshot"}));
    action!(
        on_toggle_routing,
        |enabled| json!({"op":"set_routing","enabled":enabled})
    );
    action!(
        on_import_file,
        |direction| json!({"op":"import_file","direction":direction.as_str()})
    );
    action!(on_import_link, |source, direction| json!({
        "op":"import_link", "source":source.trim(), "direction":direction.as_str()
    }));
    action!(
        on_open_url,
        |url| json!({"op":"open_url","text":url.as_str()})
    );
    action!(
        on_replace_profile,
        |id, text| json!({"op":"replace_profile","id":id.as_str(),"text":text.as_str()})
    );
    action!(
        on_replace_file,
        |id| json!({"op":"replace_file","id":id.as_str()})
    );
    action!(
        on_set_auto_checks,
        |enabled| json!({"op":"set_auto_checks","enabled":enabled})
    );
    action!(
        on_set_login,
        |enabled| json!({"op":"set_login","enabled":enabled})
    );
    action!(
        on_set_tray,
        |enabled| json!({"op":"set_tray","enabled":enabled})
    );
    action!(
        on_set_subscription_agent,
        |text| json!({"op":"set_subscription_agent","text":text.trim()})
    );
    action!(
        on_set_traffic,
        |enabled| json!({"op":"set_traffic","enabled":enabled})
    );
    {
        let (weak, shell, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_manage(move |task| {
            if task == "uninstall"
                && let Some(window) = weak.upgrade()
            {
                follow(shell.request_uninstall(&window), &window, &commands);
            }
        });
    }
    action!(on_update_check, || json!({"op":"update_check"}));
    action!(on_update_download, || json!({"op":"update_download"}));
    {
        let (weak, updating, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_update_install(move || {
            if let Some(window) = weak.upgrade() {
                follow(updating.request_update(&window), &window, &commands);
            }
        });
    }
    action!(on_release_notes, || json!({"op":"release_notes"}));
    // The monitor's report menu needs a current log only when opened.
    {
        let weak = window.as_weak();
        let tx = tx.clone();
        window.on_load_report(move || {
            if let Some(window) = weak.upgrade() {
                let mut request = diagnostic_request(&window, "snapshot");
                request["view_log"] = true.into();
                dispatch(&window, &tx, request);
            }
        });
    }
    {
        let weak = window.as_weak();
        let tx = tx.clone();
        window.on_load_log(move || {
            if let Some(window) = weak.upgrade() {
                dispatch(&window, &tx, diagnostic_request(&window, "snapshot"));
            }
        });
    }
    {
        let (weak, sorting) = (window.as_weak(), shell.clone());
        window.on_traffic_changed(move || {
            if let Some(window) = weak.upgrade() {
                sorting.show_traffic(&window);
            }
        });
    }
    {
        let (weak, shell) = (window.as_weak(), shell.clone());
        window.on_traffic_selection_changed(move || {
            if let Some(window) = weak.upgrade() {
                shell.show_connection(&window);
            }
        });
    }
    {
        let (weak, shell) = (window.as_weak(), shell.clone());
        window.on_monitor_changed(move || {
            if let Some(window) = weak.upgrade() {
                shell.monitor.borrow().show(&window);
            }
        });
    }
    window.on_matching_problems(|problems, lane| {
        if lane.is_empty() {
            problems
        } else {
            model(problems.iter().filter(|p| p.lane == lane))
        }
    });
    action!(on_clear_traffic, || json!({"op":"clear_traffic"}));
    action!(
        on_copy_text,
        |text| json!({"op":"copy_text","text":text.as_str()})
    );
    action!(
        on_add_traffic_rule,
        |id, host| json!({"op":"add_site_rule","id":id.as_str(),"text":host.as_str()})
    );
    {
        let (weak, filtering) = (window.as_weak(), shell.clone());
        window.on_log_filter_changed(move || {
            if let Some(window) = weak.upgrade() {
                filtering.show_log(&window);
            }
        });
    }
    {
        let (weak, copying, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_copy_log(move |preview| {
            if let Some(window) = weak.upgrade() {
                follow(copying.report(&window, preview), &window, &commands);
            }
        });
    }
    action!(on_check_connection, || json!({"op":"check_connection"}));
    action!(
        on_check_site,
        |site| json!({"op":"check_site","text":site.as_str()})
    );
    bind_site_rule(window, tx.clone());
    {
        let weak = window.as_weak();
        let draft = draft.clone();
        window.on_open_route(move |id| {
            if let Some(window) = weak.upgrade() {
                window.set_page(1);
                if let Some(index) = draft.iter().position(|row| row.id == id) {
                    window.set_selected(index as i32);
                }
            }
        });
    }

    let send_draft = |operation: &'static str| {
        let weak = window.as_weak();
        let tx = tx.clone();
        move || {
            if let Some(window) = weak.upgrade() {
                let request = draft_request(
                    operation,
                    window.get_routes().iter(),
                    &window.get_fallback(),
                );
                dispatch(&window, &tx, request);
            }
        }
    };
    window.on_save_routes(send_draft("save_routes"));
    window.on_copy_routes(send_draft("copy_routes"));
    window.on_paste_routes(send_draft("paste_routes"));
    {
        let weak = window.as_weak();
        let shell = shell.clone();
        window.on_discard_routes(move || {
            if let Some(window) = weak.upgrade() {
                shell.restore_draft(&window);
            }
        });
    }
    {
        let (weak, toggling, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_toggle_direction(move |id, enabled| {
            if let Some(window) = weak.upgrade() {
                follow(
                    toggling.toggle_direction(&window, &id, enabled),
                    &window,
                    &commands,
                );
            }
        });
    }
    {
        let (weak, acting, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_remove_vpn(move |id| {
            if let Some(window) = weak.upgrade() {
                follow(acting.request_delete_vpn(&window, &id), &window, &commands);
            }
        });
    }
    action!(
        on_refresh_vpn,
        |id| json!({"op":"refresh_subscription","id":id.as_str()})
    );
    action!(on_save_credentials, |id, username, password, key| json!({
        "op":"save_credentials", "id":id.as_str(), "username":username.trim(),
        "password":password.as_str(), "key_password":key.as_str()
    }));
    action!(
        on_prefer_remote,
        |id, index| json!({"op":"prefer_remote","id":id.as_str(),"index":index})
    );
    {
        let (weak, pinging, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_ping_vpn(move |id| {
            if let Some(window) = weak.upgrade() {
                follow(pinging.ping(&id), &window, &commands);
            }
        });
    }
    {
        let (weak, pinging, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_ping_servers(move |id| {
            if let Some(window) = weak.upgrade() {
                follow(pinging.ping_servers(&id), &window, &commands);
            }
        });
    }
    {
        let (weak, dropping, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_drop_file(move |path| {
            if let Some(window) = weak.upgrade() {
                follow(dropping.drop_file(&window, &path), &window, &commands);
            }
        });
    }
    {
        let (weak, opening, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_open_page(move |page| {
            if let Some(window) = weak.upgrade() {
                follow(opening.open_page(&window, page), &window, &commands);
            }
        });
    }
}

/// The rules are written in the system's monospaced font, as in the SwiftUI editor.
const MONO_FONT: &str = if cfg!(windows) { "Consolas" } else { "Menlo" };

// Slint matches editing shortcuts by Latin text. On a Russian layout the key
// in the V position produces «м». Keep Latin layouts' own bindings intact.
#[cfg(windows)]
fn editing_shortcut(
    modifiers: ModifiersState,
    key: PhysicalKey,
    text: &str,
) -> Option<&'static str> {
    if modifiers != ModifiersState::CONTROL || text.is_ascii() {
        return None;
    }
    match key {
        PhysicalKey::Code(KeyCode::KeyA) => Some("a"),
        PhysicalKey::Code(KeyCode::KeyC) => Some("c"),
        PhysicalKey::Code(KeyCode::KeyV) => Some("v"),
        PhysicalKey::Code(KeyCode::KeyX) => Some("x"),
        PhysicalKey::Code(KeyCode::KeyY) => Some("y"),
        PhysicalKey::Code(KeyCode::KeyZ) => Some("z"),
        _ => None,
    }
}

pub fn run<T>(
    backend: impl Backend,
    listen: impl FnOnce(Box<dyn Fn(Activation) + Send>) -> std::io::Result<T>,
) -> Result<(), slint::PlatformError> {
    let window = DesktopWindow::new()?;
    let ink = window.global::<Ink>();
    ink.set_orbit(appearance::orbit_mask(ink.get_orbit()));
    if cfg!(windows) {
        window.set_log_size((LOG_SIZES.len() - 1) as i32);
        window.set_report_full(true);
    }
    window.set_mono_font(MONO_FONT.into());
    // «Как читать» names the system's own services the table shows under their names.
    window.set_traffic_services(
        if cfg!(windows) {
            "Службы Windows видны под своим именем: svchost — общий процесс служб, System — ядро."
        } else {
            "Службы macOS видны под своим именем: apsd — уведомления Apple, mDNSResponder — DNS."
        }
        .into(),
    );
    {
        use slint::winit_030::EventResult;
        use slint::winit_030::winit::event::WindowEvent as Winit;
        let weak = window.as_weak();
        #[cfg(windows)]
        let mut modifiers = ModifiersState::empty();
        window.window().on_winit_window_event(move |_, event| {
            if let Some(window) = weak.upgrade() {
                match event {
                    Winit::Focused(true) => {
                        appearance::refresh();
                        window.set_in_background(false);
                    }
                    Winit::ThemeChanged(_) => {
                        let _ = slint::invoke_from_event_loop(appearance::refresh);
                    }
                    #[cfg(target_os = "macos")]
                    Winit::Occluded(hidden) => window.set_in_background(*hidden),
                    Winit::Resized(_) => {
                        if let Some(minimized) = window
                            .window()
                            .with_winit_window(|native| native.is_minimized())
                            .flatten()
                        {
                            window.set_in_background(minimized);
                        }
                    }
                    #[cfg(windows)]
                    Winit::ModifiersChanged(keys) => modifiers = keys.state(),
                    #[cfg(windows)]
                    Winit::Focused(false) => modifiers = ModifiersState::empty(),
                    #[cfg(windows)]
                    Winit::KeyboardInput {
                        event,
                        is_synthetic: false,
                        ..
                    } => {
                        use slint::platform::WindowEvent;
                        if let Some(text) = event
                            .logical_key
                            .to_text()
                            .and_then(|text| editing_shortcut(modifiers, event.physical_key, text))
                        {
                            let text = text.into();
                            window.window().dispatch_event(if event.state.is_pressed() {
                                WindowEvent::KeyPressed { text }
                            } else {
                                WindowEvent::KeyReleased { text }
                            });
                            return EventResult::PreventDefault;
                        }
                    }
                    Winit::HoveredFile(_) => window.set_drop_targeted(true),
                    Winit::HoveredFileCancelled => window.set_drop_targeted(false),
                    Winit::DroppedFile(path) => {
                        window.set_drop_targeted(false);
                        window.invoke_drop_file(path.to_string_lossy().as_ref().into());
                    }
                    _ => {}
                }
            }
            EventResult::Propagate
        });
    }
    let tray = Tray::new()?;
    let shell = Shell::new(&window, true);
    // The GUI never waits for the service or for an open file dialog, and polls never wait
    // behind a command.
    let backend = Arc::new(backend);
    let (reply_tx, reply_rx) = mpsc::channel();
    let tx = Commands::new(
        worker(backend.clone(), reply_tx.clone(), window.as_weak()),
        shell.clone(),
    );
    let poll_lane = worker(backend.clone(), reply_tx, window.as_weak());
    let target = window.as_weak();
    let _listener = listen(Box::new(move |activation| {
        let _ = target.upgrade_in_event_loop(move |w| activate(&w, activation));
    }))
    .map_err(|error| slint::PlatformError::OtherError(Box::new(error)))?;
    let target = window.as_weak();
    window.window().on_close_requested(move || {
        if let Some(w) = target.upgrade() {
            w.set_in_background(true);
        }
        slint::CloseRequestResponse::HideWindow
    });

    bind(&window, &shell, &tx);
    bind_tray(&window, &tray, &shell, &tx);
    #[cfg(windows)]
    let flyout = quick::windows::Flyout::new(&window, &tray)?;
    #[cfg(windows)]
    let mut taskbar = taskbar::Overlay::new(&window, &tray);

    let weak = window.as_weak();
    let weak_tray = tray.as_weak();
    let action_tx = tx.clone();
    let polls = idle::bind(&window, poll_lane, tx.clone());
    window.on_process_replies(move || {
        if let (Some(window), Some(tray)) = (weak.upgrade(), weak_tray.upgrade()) {
            let mut changed = false;
            while let Ok((number, reply)) = reply_rx.try_recv() {
                if number == POLL {
                    window.set_polling(false);
                    if !action_tx.poll_is_current() {
                        continue;
                    }
                }
                changed |= number != POLL || !reply.unchanged_poll();
                let next = action_tx.receive(&window, &tray, number, reply);
                follow(next, &window, &action_tx);
            }
            polls.after_reply(&window);
            if changed {
                action_tx
                    .shell
                    .deliver_notice(|notice| backend.notify(notice));
                window.invoke_desktop_changed();
            }
        }
    });
    let weak = window.as_weak();
    let weak_tray = tray.as_weak();
    window.on_sync_desktop(move || {
        if let (Some(window), Some(tray)) = (weak.upgrade(), weak_tray.upgrade()) {
            shell.sync_tray(&window, &tray);
            #[cfg(windows)]
            flyout.sync(&window, &tray);
            #[cfg(windows)]
            taskbar.sync(&window, &tray);
            #[cfg(target_os = "macos")]
            macos::sync(&window, &tray);
        }
    });
    #[cfg(target_os = "macos")]
    macos::bind(&window);
    window.show()?;
    #[cfg(windows)]
    window.invoke_sync_desktop();
    #[cfg(not(target_os = "macos"))]
    tray.show()?;
    #[cfg(windows)]
    let _accent = windows_accent::subscribe();
    appearance::refresh();
    let _ = slint::invoke_from_event_loop(appearance::refresh);
    dispatch(&window, &tx, json!({"op":"snapshot"}));
    window.invoke_desktop_changed();
    // On Mac, AppKit owns the only visible tray item. Closing a window still leaves it alive.
    slint::run_event_loop_until_quit()
}

fn diagnostics_visible(window: &DesktopWindow) -> bool {
    window.get_page() == 4
        && !window.get_in_background()
        && (!window.get_engine_monitor() || window.window().is_visible())
}

fn diagnostic_request(window: &DesktopWindow, operation: &str) -> Value {
    let diagnostics = diagnostics_visible(window);
    let journal = !window.get_show_traffic() && !window.get_monitor_open();
    json!({
        "op": operation,
        "view_log": diagnostics && (journal || window.get_sheet() == Sheet::System),
        "view_traffic": diagnostics && window.get_show_traffic(),
        "view_monitor": diagnostics && window.get_monitor_active(),
    })
}

#[cfg(test)]
mod tests {
    mod performance;

    use super::*;
    use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
    use slint::platform::{Key, WindowEvent};

    /// Each test runs on its own thread, and Slint keeps one platform per thread.
    fn init() {
        thread_local!(static READY: Cell<bool> = const { Cell::new(false) });
        if !READY.replace(true) {
            i_slint_backend_testing::init_no_event_loop();
        }
    }

    /// Text elements carry their text as a label, so tests also match the widget role.
    fn element(window: &DesktopWindow, label: &str, role: AccessibleRole) -> ElementHandle {
        ElementQuery::from_root(window)
            .match_descendants()
            .match_accessible_label(label)
            .match_accessible_role(role)
            .find_first()
            .unwrap_or_else(|| panic!("no {role:?} labelled {label}"))
    }

    /// The event loop runs change handlers between events; tests have no loop, so they do it here.
    fn settle() {
        slint::platform::update_timers_and_animations();
    }

    fn exists(window: &DesktopWindow, label: &str, role: AccessibleRole) -> bool {
        ElementQuery::from_root(window)
            .match_descendants()
            .match_accessible_label(label)
            .match_accessible_role(role)
            .find_first()
            .is_some()
    }

    fn switch(window: &DesktopWindow, label: &str) -> ElementHandle {
        element(window, label, AccessibleRole::Switch)
    }

    fn field(window: &DesktopWindow, label: &str) -> ElementHandle {
        element(window, label, AccessibleRole::TextInput)
    }

    fn route(id: &str, name: &str, enabled: bool, rules: &str) -> Value {
        json!({"id":id,"name":name,"vpn":"profile","enabled":enabled,"block":true,"rules":rules})
    }

    fn state(running: bool, routes: Value) -> Value {
        json!({
            "phase": if running { "protected" } else { "off" },
            "running": running, "can_toggle": true, "routes": routes, "fallback": "",
            "profiles": [{"id":"profile","name":"Профиль"}],
            "choices": [{"id":"profile","name":"Профиль"}],
        })
    }

    fn button(window: &DesktopWindow, label: &str) -> ElementHandle {
        element(window, label, AccessibleRole::Button)
    }

    /// The page behind the modal may have its own login fields.
    fn in_sheet(window: &DesktopWindow, label: &str, role: AccessibleRole) -> ElementHandle {
        ElementQuery::from_root(window)
            .match_descendants()
            .match_accessible_role(AccessibleRole::Groupbox)
            .match_descendants()
            .match_accessible_label(label)
            .match_accessible_role(role)
            .find_first()
            .unwrap_or_else(|| panic!("no {role:?} labelled {label} in the sheet"))
    }

    /// The window with its controls bound as in `run`, the service replaced by a channel.
    struct Harness {
        window: DesktopWindow,
        tray: Tray,
        shell: Rc<Shell>,
        commands: Commands,
        sent: mpsc::Receiver<(u64, Value)>,
    }

    impl Harness {
        fn new(initial: Value) -> Self {
            init();
            let window = DesktopWindow::new().unwrap();
            let shell = Shell::new(&window, false);
            let (sender, sent) = mpsc::channel();
            let commands = Commands::new(sender, shell.clone());
            let tray = Tray::new().unwrap();
            bind(&window, &shell, &commands);
            bind_tray(&window, &tray, &shell, &commands);
            let harness = Self {
                window,
                tray,
                shell,
                commands,
                sent,
            };
            harness.reply("poll", json!({"state": initial}));
            harness
        }

        /// The service's answer to an operation, shown as the event loop would show it. What the
        /// window does next is returned instead of done, so tests can see it.
        fn reply(&self, operation: &str, reply: Value) -> Next {
            let number = self
                .commands
                .in_flight
                .borrow()
                .iter()
                .find(|sent| sent.operation == operation)
                .map(|sent| sent.number);
            if let Some(number) = number {
                return self.reply_to(number, reply);
            }
            // Some tests supply a follow-up reply without dispatching the returned Next::Send.
            let reply: Reply = serde_json::from_value(reply).unwrap();
            let sent = PendingCommand {
                operation: operation.into(),
                ..Default::default()
            };
            let next = self.commands.apply(&self.window, &self.tray, sent, reply);
            self.present(next)
        }

        fn reply_to(&self, number: u64, reply: Value) -> Next {
            let reply = serde_json::from_value(reply).unwrap();
            let next = self
                .commands
                .receive(&self.window, &self.tray, number, reply);
            self.present(next)
        }

        fn present(&self, next: Next) -> Next {
            if let Next::Dialog(dialog) = &next {
                follow(Next::Dialog(dialog.clone()), &self.window, &self.commands);
            }
            self.shell.sync_tray(&self.window, &self.tray);
            settle();
            next
        }

        /// The user's answer to the question the window asked.
        fn answer(&self, choice: i32) -> Next {
            self.shell.dialog_chosen(&self.window, choice)
        }

        fn assert_dialog(&self, dialog: Dialog) {
            settle();
            assert!(self.window.get_dialog_open());
            assert_eq!(self.window.get_dialog_title(), dialog.title);
            assert_eq!(self.window.get_dialog_text(), dialog.text);
            assert_eq!(self.window.get_dialog_destructive(), dialog.destructive);
            let buttons: Vec<_> = self.window.get_dialog_buttons().iter().collect();
            assert_eq!(buttons, dialog.buttons);
            assert!(self.sent.try_recv().is_err(), "the dialog stays in Slint");
        }

        fn open_routes(&self, selected: i32) {
            self.window.set_page(1);
            self.window.set_selected(selected);
            settle();
        }

        fn resize(&self, size: slint::LogicalSize) {
            self.window.window().set_size(size);
            settle();
        }

        fn profile_action(&self, name: &str, key: Key) {
            button(&self.window, &format!("Действия с профилем «{name}»"))
                .invoke_accessible_default_action();
            settle();
            self.press_key(key);
            self.press_key(Key::Return);
        }

        fn clear_traffic_from_menu(&self) {
            assert!(self.window.get_can_clear_traffic());
            assert!(!exists(
                &self.window,
                "Очистить всё",
                AccessibleRole::Button
            ));
            button(&self.window, "Действия диагностики").invoke_accessible_default_action();
            settle();
            self.press_key(Key::DownArrow);
            self.press_key(Key::Return);
        }

        fn press_key(&self, key: Key) {
            let window = self.window.window();
            window.dispatch_event(WindowEvent::KeyPressed { text: key.into() });
            window.dispatch_event(WindowEvent::KeyReleased { text: key.into() });
            settle();
        }

        fn scroll_down(&self, over: ElementHandle, distance: f32) {
            self.window
                .window()
                .dispatch_event(WindowEvent::PointerScrolled {
                    position: over.absolute_position(),
                    delta_x: 0.,
                    delta_y: -distance,
                });
            settle();
        }

        fn sync(&self) {
            settle();
            self.shell.sync_tray(&self.window, &self.tray);
        }

        /// The request sent last, without the window it came from.
        fn next_request(&self) -> Value {
            self.numbered_request().1
        }

        fn numbered_request(&self) -> (u64, Value) {
            settle();
            let (number, mut request) = self.sent.try_recv().expect("a request was sent");
            if let Some(fields) = request.as_object_mut() {
                fields.remove("owner");
            }
            (number, request)
        }

        fn draft(&self) -> Vec<Route> {
            self.shell.draft.iter().collect()
        }

        fn overview(&self, index: usize) -> Route {
            self.window.get_live_routes().row_data(index).unwrap()
        }
    }

    #[test]
    fn routing_switch_follows_the_service_after_a_refused_toggle() {
        let harness = Harness::new(state(false, json!([])));
        let toggle = switch(&harness.window, "Маршрутизация VPN");

        toggle.invoke_accessible_default_action();

        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["enabled"]),
            (&json!("set_routing"), &json!(true))
        );
        assert!(harness.window.get_busy());
        harness.reply(
            "set_routing",
            json!({"state": state(false, json!([])), "error": "Отказ"}),
        );
        assert_eq!(
            toggle.accessible_checked(),
            Some(false),
            "a refused toggle stays visible"
        );
        assert!(!harness.window.get_busy());

        harness.reply("poll", json!({"state": state(true, json!([]))}));
        assert_eq!(
            toggle.accessible_checked(),
            Some(true),
            "later service state is shown"
        );
    }

    #[test]
    fn routing_turns_on_and_off_and_says_what_it_means() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        assert_eq!(window.get_status(), "Выключен");
        assert_eq!(window.get_summary(), "Трафик идёт напрямую, без VPN.");

        switch(window, "Маршрутизация VPN").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["enabled"], true);
        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        harness.reply("set_routing", json!({ "state": starting }));
        assert_eq!(window.get_status(), "Подключается");
        assert_eq!(window.get_headline(), "Включаем VPN");
        assert_eq!(window.get_summary(), "Ожидаем подтверждения подключения.");
        harness.reply("poll", json!({"state": state(true, json!([]))}));
        assert_eq!(window.get_status(), "Работает");
        assert_eq!(window.get_summary(), "Остальной трафик идёт напрямую.");

        switch(window, "Маршрутизация VPN").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["enabled"], false);
        harness.reply("set_routing", json!({"state": state(false, json!([]))}));
        assert_eq!(window.get_status(), "Выключен");
        assert!(!window.get_running());
    }

    #[test]
    fn implicit_direct_ipv6_warning_follows_the_snapshot() {
        let routes = json!([route("rest", "Личный", false, "")]);
        let mut snapshot = state(true, routes);
        snapshot["fallback"] = json!("rest");
        snapshot["fallback_warning"] = json!("нет шлюза IPv6 в обычной сети");
        let harness = Harness::new(snapshot.clone());
        assert_eq!(
            harness.window.get_summary(),
            "Остальной трафик идёт напрямую. нет шлюза IPv6 в обычной сети"
        );
        snapshot["routes"][0]["enabled"] = json!(true);
        harness.reply("poll", json!({"state": snapshot}));
        assert!(!harness.window.get_summary().contains("IPv6"));
    }

    #[test]
    fn direction_switch_follows_the_service_after_a_refused_toggle() {
        let routes = json!([route("work", "Работа", false, "")]);
        let harness = Harness::new(state(true, routes.clone()));
        let toggle = switch(&harness.window, "Работа");

        toggle.invoke_accessible_default_action();

        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["id"], &request["enabled"]),
            (&json!("set_direction"), &json!("work"), &json!(true))
        );
        harness.reply(
            "set_direction",
            json!({"state": state(true, routes), "error": "Отказ"}),
        );
        assert_eq!(
            switch(&harness.window, "Работа").accessible_checked(),
            Some(false),
            "a refused toggle stays visible"
        );

        harness.reply(
            "poll",
            json!({"state": state(true, json!([route("work", "Работа", true, "")]))}),
        );
        assert_eq!(
            switch(&harness.window, "Работа").accessible_checked(),
            Some(true)
        );
    }

    #[test]
    fn launch_switch_follows_the_service_after_a_refused_toggle() {
        let mut settings = state(false, json!([]));
        settings["login_supported"] = json!(true);
        let harness = Harness::new(settings.clone());
        harness.window.set_page(3);
        let toggle = switch(&harness.window, "Открывать при входе в Windows");

        toggle.invoke_accessible_default_action();

        assert_eq!(harness.next_request()["op"], "set_login");
        harness.reply(
            "set_login",
            json!({"state": settings.clone(), "error": "Отказ"}),
        );
        assert_eq!(toggle.accessible_checked(), Some(false));

        settings["launch_at_login"] = json!(true);
        harness.reply("poll", json!({ "state": settings }));
        assert_eq!(toggle.accessible_checked(), Some(true));
    }

    #[test]
    fn a_refused_command_shows_an_error_until_closed_or_a_later_success() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        let alert = ask("Ошибка", "Отказ", &["OK"], false);
        assert_eq!(
            harness.reply(
                "set_routing",
                json!({"state": state(false, json!([])), "error": "Отказ"}),
            ),
            Next::Dialog(alert.clone()),
        );
        assert_eq!(window.get_error(), "Отказ");
        assert!(window.get_error_dismissable());
        harness.assert_dialog(alert.clone());
        assert!(exists(window, "Отказ", AccessibleRole::Text));

        assert_eq!(
            harness.reply("poll", json!({"state": state(false, json!([]))})),
            Next::Nothing,
            "one alert at a time"
        );
        assert_eq!(window.get_error(), "Отказ", "a poll keeps the user's error");

        button(window, "OK").invoke_accessible_default_action();
        assert!(!window.get_dialog_open());
        assert_eq!(window.get_error(), "", "«OK» closes it");
        assert!(!exists(window, "Отказ", AccessibleRole::Text));

        assert_eq!(
            harness.reply(
                "set_routing",
                json!({"state": state(false, json!([])), "error": "Отказ"}),
            ),
            Next::Dialog(alert),
            "the same failure again shows again"
        );
        assert_eq!(window.get_error(), "Отказ");
        harness.reply("set_routing", json!({"state": state(true, json!([]))}));
        assert_eq!(window.get_error(), "", "a success clears it");
    }

    #[test]
    fn snapshot_timeout_does_not_wait_for_a_stalled_client() {
        struct Stalled(Sender<()>, std::sync::Mutex<mpsc::Receiver<()>>);
        impl Backend for Stalled {
            fn request(&self, _: Value) -> Reply {
                self.0.send(()).unwrap();
                if self.1.lock().unwrap().recv().is_ok() {
                    return Reply::failed("Запоздалый ответ");
                }
                Reply::default()
            }
        }
        let (release, stalled) = mpsc::channel();
        let (tx, started) = mpsc::channel();
        let client = Arc::new(Stalled(tx, std::sync::Mutex::new(stalled)));
        let mut pending = None;
        let mut read = |timeout| {
            snapshot_reply(
                client.clone(),
                json!({"op":"snapshot"}),
                &mut pending,
                timeout,
            )
        };
        let reply = read(Duration::from_millis(10));
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(read(Duration::from_millis(10)).unavailable);
        assert!(started.try_recv().is_err());
        release.send(()).unwrap();
        drop(release);
        assert!(reply.unavailable);
        assert!(reply.error.unwrap().contains("истекло"));
        let fresh = read(Duration::from_secs(2));
        assert!(!fresh.unavailable && fresh.error.is_none());
        started.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn first_snapshot_keeps_overview_sections_in_place_without_active_controls() {
        for (windows, width, height, expand) in [
            (true, 740., 520., false),
            (true, 740., 520., true),
            (true, 929., 650., true),
            (true, 930., 650., true),
            (true, 1050., 650., false),
            (false, 740., 520., false),
            (false, 1050., 650., false),
        ] {
            let h = Harness::new(Value::Null);
            let w = &h.window;
            w.set_on_windows(windows);
            h.resize(slint::LogicalSize::new(width, height));
            if expand {
                button(w, "Развернуть разделы").invoke_accessible_default_action();
                settle();
            }
            let positions = || {
                ["Направления", "Проверка подключения"].map(|label| {
                    let heading = element(w, label, AccessibleRole::Text);
                    assert_inside_window(w, heading.clone());
                    heading.absolute_position()
                })
            };
            let initial = positions();
            assert!(initial[1].y > initial[0].y + 140.);
            assert!(exists(w, "Запуск Коммутатора", AccessibleRole::Text));
            assert!(!exists(w, "Маршрутизация VPN", AccessibleRole::Switch));
            assert!(!exists(w, "Проверить", AccessibleRole::Button));
            assert!(!exists(w, "Настроить маршруты", AccessibleRole::Button));
            assert!(h.sent.try_recv().is_err());
            let mut snapshot = fixed_snapshot();
            snapshot["checks_supported"] = json!(true);
            h.reply("poll", json!({"state":snapshot}));
            assert_eq!(positions(), initial, "{windows} {width} {expand}");
            assert!(!exists(w, "Запуск Коммутатора", AccessibleRole::Text));
            assert!(exists(w, "VPN выключен", AccessibleRole::Text));
            assert!(exists(w, "Маршрутизация VPN", AccessibleRole::Switch));
            h.reply("poll", json!({"unavailable":true,"error":"Нет связи."}));
            assert!(!exists(w, "Запуск Коммутатора", AccessibleRole::Text));
            assert!(exists(
                w,
                "Показаны последние данные. Защита не подтверждена.",
                AccessibleRole::Text
            ));
            assert!(!switch(w, "Работа").accessible_enabled().unwrap());
        }
    }

    #[test]
    fn first_snapshot_waits_then_offers_retry_and_labels_stale_data() {
        let harness = Harness::new(Value::Null);
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        assert!(exists(
            window,
            "Подключение",
            AccessibleRole::ProgressIndicator
        ));
        assert!(!exists(window, "Повторить", AccessibleRole::Button));
        window.invoke_refresh();
        assert_eq!(harness.next_request()["op"], "snapshot");
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(3100));
        settle();
        assert!(exists(
            window,
            "Служба отвечает дольше обычного",
            AccessibleRole::Text
        ));
        assert!(harness.sent.try_recv().is_err());
        harness.reply("snapshot", json!({"error":"Время ожидания истекло."}));
        assert!(!exists(window, "Запуск Коммутатора", AccessibleRole::Text));
        assert!(exists(
            window,
            "Время ожидания истекло.",
            AccessibleRole::Text
        ));
        button(window, "Повторить").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "snapshot");
        settle();
        assert!(exists(
            window,
            "Подключаемся к службе…",
            AccessibleRole::Text
        ));
        assert!(!exists(window, "Повторить", AccessibleRole::Button));
        harness.reply("snapshot", json!({"state":general_state()}));
        assert!(!exists(
            window,
            "Подключение",
            AccessibleRole::ProgressIndicator
        ));
        window.set_page(3);
        settle();
        field(window, "User-Agent").set_accessible_value("Example/1");
        harness.reply("poll", json!({"unavailable":true,"error":"Нет связи."}));
        assert!(exists(
            window,
            "Нет связи. Показаны последние данные. Защита не подтверждена.",
            AccessibleRole::Text
        ));
        assert_eq!(
            field(window, "User-Agent").accessible_enabled(),
            Some(false)
        );
        assert_eq!(
            button(window, "Применить").accessible_enabled(),
            Some(false)
        );
        assert_eq!(
            switch(window, "Показывать в области уведомлений").accessible_enabled(),
            Some(true)
        );
        switch(window, "Показывать в области уведомлений").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_tray","enabled":false})
        );
        harness.reply("set_tray", json!({"unavailable":true,"error":"Нет связи."}));
        assert!(!window.get_tray_visible());
        button(window, "Повторить").invoke_accessible_default_action();
        harness.next_request();
        harness.reply("snapshot", json!({"state":general_state()}));
        assert_eq!(
            field(window, "User-Agent").accessible_value().as_deref(),
            Some("Example/1")
        );
        assert_eq!(button(window, "Применить").accessible_enabled(), Some(true));
        button(window, "Применить").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "set_subscription_agent");
        assert_eq!(
            field(window, "User-Agent").accessible_enabled(),
            Some(false)
        );
    }

    #[test]
    fn tray_is_local_even_when_the_first_snapshot_fails() {
        let harness = Harness::new(Value::Null);
        let window = &harness.window;
        harness.reply("snapshot", json!({"unavailable":true,"error":"Нет связи."}));
        window.set_page(3);
        settle();
        let label = if cfg!(windows) {
            "Показывать в области уведомлений"
        } else {
            "Показывать в строке меню"
        };
        switch(window, label).invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_tray","enabled":false})
        );
    }

    #[test]
    fn an_unavailable_service_shows_why_and_recovers() {
        let harness = Harness::new(state(true, json!([route("work", "Работа", true, "")])));
        let window = &harness.window;

        harness.reply(
            "poll",
            json!({"unavailable": true, "error": "Служба Коммутатора не отвечает."}),
        );
        assert!(!window.get_online());
        assert_eq!(window.get_status(), "Служба недоступна");
        assert_eq!(window.get_error(), "Служба Коммутатора не отвечает.");
        assert!(!window.get_error_dismissable(), "not the user's to close");
        assert!(!switch(window, "Работа").accessible_enabled().unwrap());

        harness.reply(
            "poll",
            json!({"state": state(true, json!([route("work", "Работа", true, "")]))}),
        );
        assert!(window.get_online());
        assert_eq!(window.get_status(), "Работает");
        assert_eq!(window.get_error(), "");
        assert!(switch(window, "Работа").accessible_enabled().unwrap());
    }

    #[test]
    fn minimal_vpn_never_shows_a_protected_tray_icon() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["protection"] = json!({"mode":"minimal", "result":"off"});
        let harness = Harness::new(state(false, json!([])));
        harness.tray.set_macos(false);
        for phase in ["protected", "degraded"] {
            snapshot["phase"] = json!(phase);
            harness.reply(
                "poll",
                json!({"state":snapshot, "log":{"summary":"","lines":[]}}),
            );
            assert!(harness.window.get_minimal_vpn());
            assert_eq!(harness.window.get_log_heading(), "VPN без защиты");
            if phase == "protected" {
                assert_eq!(harness.shell.notice.take().unwrap().title, "VPN без защиты");
            }
            assert_eq!(harness.window.get_status(), "Без защиты");
            assert_eq!(harness.window.get_headline(), "Без защиты");
            assert!(harness.window.get_summary().contains("прямой выход"));
            assert_eq!(harness.tray.get_state(), TrayState::Degraded);
        }
    }

    #[test]
    fn mihomo_independent_disabled_personal_reports_the_confirmed_block() {
        let mut s = fixed_snapshot();
        s["running"] = json!(true);
        s["phase"] = json!("protected");
        s["routes"][2]["enabled"] = json!(false);
        s["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        s["fallback_blocked"] = json!(true);
        let h = Harness::new(s.clone());
        assert_eq!(h.window.get_summary(), "Остальной трафик заблокирован.");
        s["fallback_blocked"] = json!(false);
        s["routes"][2]["enabled"] = json!(true);
        h.reply("poll", json!({"state":s}));
        assert_eq!(
            h.window.get_summary(),
            "Остальной трафик идёт через «Личный»."
        );
    }

    #[test]
    fn mihomo_independent_protection_keeps_other_routes_available() {
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, "work.test"),
                route("home", "Личный", true, ""),
                {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true}
            ]),
        );
        snapshot["protection"] = json!({"mode":"mihomo_independent","result":"partial"});
        snapshot["phase"] = json!("degraded");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
        snapshot["routes"][1]["tunnel"] = json!({"phase":"connected"});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        assert!(window.get_independent_protection());
        assert_eq!(harness.tray.get_state(), TrayState::Degraded);
        assert!(window.get_summary().contains("Остальные направления"));
        assert_ne!(harness.overview(0).dot, "connected");
        assert_eq!(harness.overview(1).dot, "connected");
        snapshot["protection"]["result"] = json!("blocked");
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert_ne!(harness.overview(1).dot, "connected");
    }

    #[test]
    fn mihomo_protection_status_and_tray_icon_follow_the_same_snapshot() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["routes"][0]["block"] = json!(false);
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.set_on_windows(true);
        for (phase, result, title, icon) in [
            ("starting", "waiting", "Подключается", TrayState::Transition),
            ("protected", "active", "Работает", TrayState::Protected),
            (
                "degraded",
                "partial",
                "Работает частично",
                TrayState::Degraded,
            ),
            (
                "blocked",
                "blocked",
                "Трафик заблокирован",
                TrayState::Error,
            ),
            (
                "cleanup",
                "blocked",
                "Трафик заблокирован",
                TrayState::Error,
            ),
            (
                "error",
                "unconfirmed",
                "Защита не подтверждена",
                TrayState::Error,
            ),
            (
                "protected",
                "unknown",
                "Защита не подтверждена",
                TrayState::Error,
            ),
            (
                "protected",
                "blocked",
                "Трафик заблокирован",
                TrayState::Error,
            ),
            ("stopping", "stopping", "Выключается", TrayState::Transition),
        ] {
            snapshot["phase"] = json!(phase);
            snapshot["protection"] = json!({"mode":"mihomo", "result":result});
            snapshot["routes"][0]["tunnel"] = if result == "partial" {
                json!({"phase":"reconnecting", "outcome":"blocked"})
            } else {
                json!({"phase":"connected"})
            };
            harness.reply(
                "poll",
                json!({"state":snapshot, "log":{"summary":"","lines":[]}}),
            );
            assert_eq!(window.get_status(), title, "{phase} / {result}");
            assert_eq!(window.get_icon_state(), icon);
            assert_eq!(harness.tray.get_state(), icon);
            assert!(harness.tray.get_tip().contains(title));
            // Dock and menu must receive different labels for the two transition phases.
            assert_eq!(macos::snapshot(window, &harness.tray)["status"], title);
            match result {
                "partial" => {
                    assert!(!window.get_summary().contains("напрямую"));
                    assert!(window.get_summary().contains("заблокирована"));
                    assert!(!harness.draft()[0].block);
                }
                "active" => assert_eq!(
                    window.get_summary(),
                    "Общая защита включена. Остальной трафик идёт напрямую."
                ),
                "waiting" => assert!(window.get_summary().contains("доступ закрыт")),
                "blocked" | "unconfirmed" | "unknown" => {
                    assert_eq!(window.get_log_heading(), title);
                    assert_ne!(harness.overview(0).dot, "connected");
                    if result == "unconfirmed" {
                        assert_eq!(harness.shell.notice.take().unwrap().title, title);
                    }
                }
                _ => {}
            }
        }
    }

    #[test]
    fn mihomo_protection_keeps_draft_and_legacy_switch_across_polls() {
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, "example.test"),
                {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true}
            ]),
        );
        snapshot["routes"][0]["block"] = json!(false);
        snapshot["protection"] = json!({"mode":"mihomo","result":"off"});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_on_windows(true);
        let label = "Блокировать, если VPN отключился";
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            window.set_update_phase("ready".into());
            window.set_update_version("1.2.3".into());
            for index in [1, 0] {
                harness.open_routes(index);
                assert!(exists(
                    window,
                    "Общая защита от обрыва",
                    AccessibleRole::Text
                ));
                assert!(!exists(window, label, AccessibleRole::Switch));
                assert_route_actions_inside_window(window);
                assert_inside_window(window, button(window, "Обновление 1.2.3 скачано"));
            }
        }
        field(window, "Правила").set_accessible_value("draft.test");
        settle();
        assert!(window.get_dirty());
        harness.reply("poll", json!({"unavailable":true}));
        assert_eq!(window.get_status(), "Служба недоступна");
        assert!(window.get_summary().contains("неизвестно"));
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert!(!exists(window, label, AccessibleRole::Switch));
        snapshot["protection"] = json!({"mode":"unknown","result":"unknown"});
        snapshot["running"] = json!(true);
        snapshot["phase"] = json!("protected");
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(window.get_status(), "Защита не подтверждена");
        harness.assert_dialog(ask(
            "Ошибка",
            "Служба не сообщает режим защиты. Обновите службу Коммутатора.",
            &["OK"],
            false,
        ));
        window.invoke_dialog_chosen(0);
        assert!(exists(
            window,
            "Режим защиты неизвестен",
            AccessibleRole::Text
        ));
        assert!(!exists(window, label, AccessibleRole::Switch));
        for protection in [json!({"mode":"per_route","result":""}), Value::Null] {
            snapshot["protection"] = protection;
            harness.reply("poll", json!({"state":snapshot}));
            assert!(!exists(window, label, AccessibleRole::Switch));
        }
        snapshot["protection"] = json!({"mode":"mihomo","result":"active"});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.draft()[0].rules, "draft.test");
        assert!(window.get_dirty());
        assert_eq!(window.get_rules_error(), "");
        let apply = button(window, "Применить");
        assert_eq!(apply.accessible_enabled(), Some(true));
        assert!(!window.get_dialog_open(), "{}", window.get_error());
        apply.mock_single_click(slint::platform::PointerEventButton::Left);
        let request = harness.next_request();
        assert_eq!(request["op"], "save_routes");
        assert_eq!(request["routes"][0]["block"], false);
        assert_eq!(request["routes"][0]["rules"], "draft.test");
    }

    #[test]
    fn mihomo_dns_and_overview_follow_the_service_mode() {
        let mut snapshot = general_state();
        snapshot["protection"] = json!({"mode":"mihomo","result":"off"});
        snapshot["checks_supported"] = json!(true);
        snapshot["routes"] = json!([route("work", "Работа", true, "example.test")]);
        snapshot["foreign_check"] = json!({
            "status":"Проверено", "address":"203.0.113.24", "route":"через «Работа» (cmwg-test)", "duration":"48 мс"
        });
        snapshot["domestic_check"] = json!({
            "status":"Проверено", "address":"198.51.100.17", "route":"напрямую (Wi-Fi 2)", "duration":"12 мс"
        });
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_on_windows(true);
        for width in [929., 930.] {
            harness.resize(slint::LogicalSize::new(width, 650.));
            let top = |text| {
                element(window, text, AccessibleRole::Text)
                    .absolute_position()
                    .y
            };
            assert_eq!(top("Зарубежные сайты"), top("Российские сайты"));
        }
        window.invoke_show_help("routing".into());
        settle();
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            let rules = window.get_help_results().row_data(2).unwrap();
            assert!(rules.note.contains("Mihomo") && rules.note.contains("общим IP"));
            assert!(rules.note.contains("запрос не уходит напрямую"));
            assert!(exists(window, &rules.note, AccessibleRole::Text));
        }
    }

    #[test]
    fn windows_shows_the_applied_traffic_state_even_if_the_switch_differs() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["phase"] = json!("starting");
        snapshot["routes"][0]["tunnel"] = json!({
            "phase":"connecting", "traffic":"подключение · трафик заблокирован"
        });
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        assert!(window.get_summary().contains("трафик заблокирован"));
        assert!(harness.overview(0).detail.contains("трафик заблокирован"));
        assert!(harness.overview(0).extra.is_empty());
        snapshot["phase"] = json!("degraded");
        for (phase, reason) in [
            ("reconnecting", "VPN недоступен · трафик заблокирован"),
            ("reconnecting", "VPN недоступен · разрешён прямой выход"),
            ("error", "DNS недоступен"),
            ("connecting", "маршрут не подтверждён · трафик заблокирован"),
        ] {
            snapshot["routes"][0]["tunnel"] = json!({"phase":phase,"traffic":reason});
            harness.reply("poll", json!({"state":snapshot}));
            assert_eq!(window.get_summary(), format!("«Работа»: {reason}"));
            assert_eq!(harness.overview(0).detail, format!("Профиль · {reason}"));
            assert_eq!(harness.overview(0).extra, reason);
        }
        snapshot["phase"] = json!("protected");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"connected"});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.overview(0).detail, "Профиль · подключён");
        snapshot["phase"] = json!("off");
        snapshot["running"] = json!(false);
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(window.get_summary(), "Трафик идёт напрямую, без VPN.");
        assert!(!harness.overview(0).detail.contains("подключён"));
    }

    #[test]
    fn partial_work_a_drop_and_recovery_read_like_the_mac() {
        // 9 December 2026, 14:00 at UTC+3.
        let now = 1_796_814_000;
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Личный", true, ""),
                {"id":"rest","name":"Остальное","vpn":"profile","enabled":true,"block":false,"rules":""}
            ]),
        );
        snapshot["now"] = json!(now);
        snapshot["utc_offset"] = json!(3 * 3600);
        snapshot["fallback"] = json!("rest");
        snapshot["phase"] = json!("degraded");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"connected","since": now - 3600});
        snapshot["routes"][1]["tunnel"] = json!({"phase":"reconnecting"});
        snapshot["routes"][2]["tunnel"] = json!({"phase":"error","message":"Сервер не отвечает"});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;

        assert_eq!(window.get_status(), "Работает частично");
        assert_eq!(
            window.get_summary(),
            "«Личный»: заблокировано, «Остальное»: напрямую — пока VPN не подключится"
        );
        assert_eq!(harness.overview(0).detail, "Профиль · подключён с 13:00");
        assert_eq!(
            [0, 1, 2].map(|index| harness.overview(index).dot.to_string()),
            ["connected", "reconnecting", "error"],
            "each live tunnel has its phase's dot"
        );
        assert_eq!(harness.overview(1).detail, "Профиль · переподключение");
        assert!(!harness.overview(1).show_log);
        let failed = harness.overview(2);
        assert_eq!(
            failed.detail,
            "Профиль · Сервер не отвечает · остальной трафик"
        );
        assert!(failed.show_log);
        assert!(
            window.get_error().is_empty(),
            "a tunnel's failure stays in its row"
        );

        snapshot["phase"] = json!("protected");
        for index in 0..3 {
            snapshot["routes"][index]["tunnel"] = json!({"phase":"connected","since": now - 60});
        }
        harness.reply("poll", json!({ "state": snapshot.clone() }));
        assert_eq!(window.get_status(), "Работает");
        assert_eq!(window.get_headline(), "Подключён один VPN");
        assert_eq!(
            window.get_summary(),
            "Остальной трафик идёт через «Остальное»."
        );
        assert_eq!(harness.overview(1).detail, "Профиль · подключён с 13:59");

        snapshot["phase"] = json!("error");
        snapshot["message"] = json!("Не удалось настроить DNS");
        harness.reply("poll", json!({ "state": snapshot }));
        assert_eq!(window.get_status(), "Ошибка");
        assert_eq!(window.get_summary(), "Не удалось применить правила");
        assert_eq!(window.get_error(), "Не удалось настроить DNS");
    }

    #[test]
    fn a_direction_without_its_vpn_offers_to_pick_one() {
        let mut snapshot = state(
            true,
            json!([
                {"id":"work","name":"Работа","vpn":"","enabled":true,"block":true,"rules":""},
                {"id":"gone","name":"Старый","vpn":"deleted","enabled":true,"block":true,"rules":""},
                {"id":"ru","name":"Напрямую","vpn":"direct","enabled":true,"block":true,"rules":""},
                {"id":"off","name":"Выкл","vpn":"profile","enabled":false,"block":true,"rules":""}
            ]),
        );
        snapshot["routes"][3]["quota"] = json!({"expires_at": 1});
        let harness = Harness::new(snapshot);
        assert_eq!(harness.overview(0).detail, "VPN не выбран");
        assert!(harness.overview(0).fix_profile);
        assert_eq!(harness.overview(1).detail, "VPN удалён");
        assert!(harness.overview(1).fix_profile);
        assert_eq!(harness.overview(2).detail, "Без VPN");
        assert!(!harness.overview(2).fix_profile);
        assert_eq!(harness.overview(3).detail, "Профиль");
        assert_eq!(
            harness.overview(3).warning,
            "",
            "a direction that is off warns of nothing"
        );
    }

    /// The state after a VPN was stored: the routes as they were, the new VPN among the saved.
    fn with_vpn(routes: Value, vpn: Value) -> Value {
        let mut snapshot = state(false, routes);
        snapshot["profiles"] =
            json!([{"id":"profile","name":"Профиль","editable":true}, vpn.clone()]);
        snapshot["choices"] = json!([{"id":"profile","name":"Профиль"}, vpn]);
        snapshot
    }

    #[test]
    fn a_vpn_added_for_a_direction_goes_to_it_at_once_and_the_old_one_may_go() {
        let only_work = json!([{"id":"work","name":"Работа","vpn":"profile","enabled":true,"block":true,"rules":"w.example"}]);
        let harness = Harness::new(state(false, only_work.clone()));
        let window = &harness.window;
        harness.open_routes(0);

        let current = window
            .get_routes()
            .row_data(window.get_selected() as usize)
            .unwrap();
        let options = window.invoke_vpn_options_for(
            window.get_vpn_choices(),
            current.vpn,
            window.get_choices(),
        );
        window.invoke_pick_vpn(options.row_count() as i32 - 1);
        settle();
        assert_eq!(window.get_page(), 1, "the sheet opens over the routes");
        assert!(exists(window, "Новый VPN", AccessibleRole::Text));
        field(window, "Ссылка").set_accessible_value(" vpn://abc ");
        settle();
        button(window, "Добавить").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(
            request,
            json!({"op":"import_link","source":"vpn://abc","direction":"work"})
        );

        let new = json!({"id":"new","name":"Дом","kind":"amneziawg","detail":"AmneziaWG","editable":true});
        let next = harness.reply(
            "import_link",
            json!({"state": with_vpn(only_work.clone(), new.clone()), "imported": {"id":"new","kind":"amneziawg"}}),
        );
        assert_eq!(window.get_sheet(), Sheet::Closed, "nothing more to ask");
        let Next::Send(save) = next else {
            panic!("the direction must be applied at once")
        };
        assert_eq!(save["op"], "save_routes");
        assert_eq!(
            (
                &save["routes"][0]["vpn"],
                &save["routes"][0]["enabled"],
                &save["routes"][0]["rules"]
            ),
            (&json!("new"), &json!(true), &json!("w.example"))
        );
        assert!(!window.get_dirty(), "nothing waits for «Применить»");

        let saved = json!([{"id":"work","name":"Работа","vpn":"new","enabled":true,"block":true,"rules":"w.example"}]);
        let Next::Dialog(question) =
            harness.reply("save_routes", json!({"state": with_vpn(saved, new)}))
        else {
            panic!("the old VPN, now used nowhere, is offered for deletion");
        };
        assert_eq!(question.title, "Удалить прежний VPN «Профиль»?");
        assert_eq!(question.buttons, ["Удалить", "Оставить"]);
        assert!(question.destructive);
        assert_eq!(
            harness.answer(0),
            Next::Send(json!({"op":"delete_profile","id":"profile"}))
        );
    }

    #[test]
    fn a_direction_waiting_for_its_vpn_keeps_other_edits_when_one_is_added() {
        let routes = json!([
            {"id":"work","name":"Работа","vpn":"","enabled":false,"block":true,"rules":""},
            route("home", "Личный", true, "")
        ]);
        let harness = Harness::new(state(false, routes.clone()));
        let window = &harness.window;
        harness.open_routes(1);
        // An edit waiting for «Применить»: the name of «Личный».
        let mut draft = harness.shell.draft.row_data(1).unwrap();
        draft.name = "Дом".into();
        harness.shell.draft.set_row_data(1, draft);
        window.set_dirty(true);
        while harness.sent.try_recv().is_ok() {}

        window.set_selected(0);
        settle();
        let current = window
            .get_routes()
            .row_data(window.get_selected() as usize)
            .unwrap();
        let options = window.invoke_vpn_options_for(
            window.get_vpn_choices(),
            current.vpn,
            window.get_choices(),
        );
        window.invoke_pick_vpn(options.row_count() as i32 - 1);
        settle();
        button(window, "Выбрать файл…").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"import_file","direction":"work"})
        );
        let new =
            json!({"id":"new","name":"Офис","kind":"openvpn","detail":"OpenVPN","editable":true});
        let Next::Send(save) = harness.reply(
            "import_file",
            json!({"state": with_vpn(routes, new), "imported": {"id":"new","kind":"openvpn"}}),
        ) else {
            panic!("the direction must be applied at once");
        };
        assert_eq!(save["routes"][0]["vpn"], "new");
        assert_eq!(
            save["routes"][1]["name"], "Личный",
            "only the saved routes are applied"
        );
        let draft = harness.draft();
        assert_eq!((draft[0].vpn.as_str(), draft[0].enabled), ("new", true));
        assert_eq!(draft[1].name, "Дом", "the waiting edit stays");
        assert!(window.get_dirty());
    }

    fn import_openvpn(harness: &Harness, mut snapshot: Value) -> Next {
        let window = &harness.window;
        harness.tray.invoke_add_vpn_clicked();
        settle();
        button(window, "Выбрать файл…").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"import_file","direction":""})
        );
        let office = json!({"id":"office","name":"Офис","kind":"openvpn"});
        for list in ["profiles", "choices"] {
            snapshot[list].as_array_mut().unwrap().push(office.clone());
        }
        harness.reply(
            "import_file",
            json!({"state":snapshot,"imported":{"id":"office","kind":"openvpn"}}),
        )
    }

    #[test]
    fn openvpn_import_keeps_an_occupied_work_slot_and_does_not_create_a_fourth_direction() {
        let mut snapshot = state(
            false,
            json!([route("work","Работа",true,""),{"id":"direct","name":"Напрямую","vpn":"direct","enabled":true},route("home","Личный",true,"")]),
        );
        snapshot["fallback"] = json!("home");
        let harness = Harness::new(snapshot.clone());
        assert_eq!(import_openvpn(&harness, snapshot), Next::Nothing);
        assert_eq!(harness.draft().len(), 3);
        assert_eq!(harness.draft()[0].vpn, "profile");
        assert!(!harness.window.get_dirty());
    }

    #[test]
    fn openvpn_import_respects_a_draft_choice() {
        let mut snapshot = state(
            false,
            json!([
                {"id":"home","name":"Личный","vpn":"","enabled":false,"block":true,"rules":""},
                {"id":"work","name":"Офис","vpn":"","enabled":false,"block":true,"rules":"work.example"}
            ]),
        );
        snapshot["fallback"] = json!("home");
        let harness = Harness::new(snapshot.clone());
        harness.open_routes(1);
        harness.window.invoke_pick_vpn(0);
        settle();
        assert_eq!(harness.draft()[1].vpn, "profile");

        assert_eq!(import_openvpn(&harness, snapshot), Next::Nothing);
        assert_eq!(harness.draft()[1].vpn, "profile");
        assert!(harness.window.get_dirty());
    }

    #[test]
    fn openvpn_import_keeps_a_pending_switch_off_when_saving_fails() {
        let snapshot = state(
            false,
            json!([
                {"id":"work","name":"Работа","vpn":"","enabled":true,"block":true,"rules":""}
            ]),
        );
        let harness = Harness::new(snapshot.clone());
        harness.open_routes(0);
        element(
            &harness.window,
            "Включить направление",
            AccessibleRole::Checkbox,
        )
        .invoke_accessible_default_action();
        settle();
        assert!(!harness.draft()[0].enabled);

        let Next::Send(save) = import_openvpn(&harness, snapshot) else {
            panic!("expected saved assignment")
        };
        assert_eq!(save["routes"][0]["enabled"], true);
        assert_eq!(save["routes"][0]["vpn"], "office");
        harness.reply("save_routes", json!({"error":"Отказ"}));
        assert!(harness.overview(0).enabled);
        assert!(!harness.draft()[0].enabled);
        assert!(harness.window.get_dirty());
    }

    #[test]
    fn openvpn_login_enter_requires_every_requested_field_and_a_connection() {
        for (login, key, title) in [
            (false, true, "Пароль ключа"),
            (true, false, "Логин и пароль"),
            (true, true, "Данные OpenVPN"),
        ] {
            let snapshot = state(false, json!([]));
            let harness = Harness::new(snapshot.clone());
            let window = &harness.window;
            harness.resize(MIN_WINDOW);
            window.set_login_id("profile".into());
            window.set_login_profile("Офис".into());
            window.set_login_needs_login(login);
            window.set_login_needs_key(key);
            window.set_sheet(Sheet::Login);
            settle();
            let heading = format!("{title} · «Офис»");
            in_sheet(window, &heading, AccessibleRole::Text);
            assert!(exists(window, &heading, AccessibleRole::Groupbox));
            let input = |label| in_sheet(window, label, AccessibleRole::TextInput);
            let save = || in_sheet(window, "Сохранить", AccessibleRole::Button);
            for (name, needed) in [("Логин", login), ("Пароль", login), ("Пароль ключа", key)]
            {
                assert_eq!(exists(window, name, AccessibleRole::TextInput), needed);
                if needed {
                    let field = input(name);
                    let right = |row: ElementHandle| row.absolute_position().x + row.size().width;
                    assert!((right(field) - right(save())).abs() <= 1., "{name}");
                }
            }
            if login {
                input("Пароль").set_accessible_value("pass");
                input("Пароль").mock_single_click(slint::platform::PointerEventButton::Left);
                harness.press_key(Key::Return);
                assert!(harness.sent.try_recv().is_err());
                input("Логин").set_accessible_value("operator");
                if key {
                    harness.press_key(Key::Return);
                    assert_eq!(save().accessible_enabled(), Some(false));
                    assert!(harness.sent.try_recv().is_err());
                }
            }
            if key {
                input("Пароль ключа").set_accessible_value("key");
            }
            settle();
            if login {
                in_sheet(window, "Логин", AccessibleRole::Text);
                in_sheet(window, "Пароль", AccessibleRole::Text);
            }
            if key {
                in_sheet(window, "Пароль ключа", AccessibleRole::Text);
            }
            assert_eq!(save().accessible_enabled(), Some(true));
            harness.reply("poll", json!({"unavailable":true,"error":"Нет связи"}));
            assert_eq!(save().accessible_enabled(), Some(false));
            harness.press_key(Key::Return);
            assert!(harness.sent.try_recv().is_err());
            harness.reply("poll", json!({"state":snapshot}));
            input(if key {
                "Пароль ключа"
            } else {
                "Пароль"
            })
            .mock_single_click(slint::platform::PointerEventButton::Left);
            harness.press_key(Key::Return);
            assert_eq!(
                harness.next_request(),
                json!({
                    "op":"save_credentials","id":"profile",
                    "username":if login {"operator"} else {""},
                    "password":if login {"pass"} else {""},
                    "key_password":if key {"key"} else {""}
                })
            );
            assert_eq!(save().accessible_enabled(), Some(false));
            harness.press_key(Key::Return);
            assert!(harness.sent.try_recv().is_err());
        }
    }

    #[test]
    fn sheet_keyboard_enters_the_first_required_field_and_advances_on_return() {
        for (login, saved) in [(true, false), (true, true), (false, false)] {
            let h = Harness::new(state(false, json!([])));
            let w = &h.window;
            h.resize(MIN_WINDOW);
            let type_key = |key: &str| {
                w.window()
                    .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
                w.window()
                    .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
                settle();
            };
            w.invoke_show_adding_vpn();
            settle();
            type_key("a");
            assert_eq!(field(w, "Ссылка").accessible_value().as_deref(), Some("a"));

            // Import can replace the add form without closing the outer popup.
            w.set_login_id("office".into());
            w.set_login_profile("Офис".into());
            w.set_login_needs_login(login);
            w.set_login_has_username(saved);
            w.set_login_needs_key(true);
            w.set_sheet(Sheet::Login);
            settle();
            if login {
                if !saved {
                    h.press_key(Key::Tab);
                    w.window().dispatch_event(WindowEvent::KeyPressed {
                        text: Key::Shift.into(),
                    });
                    h.press_key(Key::Tab);
                    w.window().dispatch_event(WindowEvent::KeyReleased {
                        text: Key::Shift.into(),
                    });
                    type_key("u");
                    h.press_key(Key::Return);
                }
                type_key("p");
                h.press_key(Key::Return);
            }
            assert!(h.sent.try_recv().is_err());
            type_key("k");
            h.press_key(Key::Return);
            assert_eq!(
                h.next_request(),
                json!({"op":"save_credentials","id":"office",
                    "username":if login && !saved {"u"} else {""},
                    "password":if login {"p"} else {""},"key_password":"k"})
            );
        }
    }

    #[test]
    fn an_openvpn_that_asks_for_a_login_fills_the_free_work_slot() {
        let routes = json!([{"id":"work","name":"Работа","vpn":"","enabled":false,"block":true},route("home","Личный",true,"")]);
        let harness = Harness::new(state(false, routes.clone()));
        let window = &harness.window;
        harness.tray.invoke_add_vpn_clicked();
        settle();
        assert_eq!((window.get_page(), window.get_sheet()), (2, Sheet::Add));
        button(window, "Выбрать файл…").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"import_file","direction":""})
        );
        assert!(exists(
            window,
            "Добавление",
            AccessibleRole::ProgressIndicator
        ));

        let new = json!({"id":"office","name":"Офис","kind":"openvpn","detail":"OpenVPN",
            "editable":true,"needs_login":true});
        let Next::Send(save) = harness.reply(
            "import_file",
            json!({"state": with_vpn(routes, new), "imported": {"id":"office","kind":"openvpn"}}),
        ) else {
            panic!("a work VPN gets a direction of its own");
        };
        let first = &save["routes"][0];
        assert_eq!(
            (&first["name"], &first["vpn"], &first["enabled"]),
            (&json!("Работа"), &json!("office"), &json!(true))
        );
        assert_eq!(save["routes"][1]["id"], "home");

        assert_eq!(window.get_sheet(), Sheet::Login);
        assert!(!exists(
            window,
            "Добавление",
            AccessibleRole::ProgressIndicator
        ));
        in_sheet(window, "Логин и пароль · «Офис»", AccessibleRole::Text);
        in_sheet(window, "Логин", AccessibleRole::TextInput).set_accessible_value(" user ");
        in_sheet(window, "Пароль", AccessibleRole::TextInput).set_accessible_value("secret");
        settle();
        in_sheet(window, "Сохранить", AccessibleRole::Button).invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"save_credentials","id":"office","username":"user","password":"secret","key_password":""})
        );
        assert!(exists(
            window,
            "Сохранение",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply("save_credentials", json!({"error": "Служба не ответила"}));
        assert!(!exists(
            window,
            "Сохранение",
            AccessibleRole::ProgressIndicator
        ));
        assert_eq!(
            window.get_sheet(),
            Sheet::Login,
            "a failed login stays to be fixed"
        );
        assert_eq!(window.get_sheet_error(), "Служба не ответила");
        assert_eq!(
            window.get_error(),
            "",
            "said in the sheet, not over the page"
        );
        in_sheet(window, "Сохранить", AccessibleRole::Button).invoke_accessible_default_action();
        harness.next_request();
        harness.reply("save_credentials", json!({}));
        assert_eq!(window.get_sheet(), Sheet::Closed);
    }

    #[test]
    fn a_refused_link_stays_in_the_sheet_with_the_reason() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.set_page(2);
        settle();
        window.invoke_show_adding_vpn();
        settle();
        field(window, "Ссылка").set_accessible_value("happ://crypt/x");
        settle();
        button(window, "Добавить").invoke_accessible_default_action();
        harness.next_request();
        harness.reply("import_link", json!({"error": "Ссылка не подходит"}));
        assert_eq!(window.get_sheet(), Sheet::Add);
        assert!(exists(window, "Ссылка не подходит", AccessibleRole::Text));
        assert_eq!(window.get_error(), "");
        button(window, "Отмена").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_sheet(), Sheet::Closed);
    }

    #[test]
    fn a_file_dropped_on_the_vpn_page_is_added_and_a_refused_one_said_there() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.invoke_drop_file("C:\\profile.ovpn".into());
        settle();
        assert!(
            harness.sent.try_recv().is_err(),
            "only «VPN» and the sheet take files"
        );
        window.set_page(2);
        settle();
        window.invoke_drop_file("C:\\profile.txt".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"import_path","text":"C:\\profile.txt","direction":""})
        );
        harness.reply(
            "import_path",
            json!({"error": "Подходят файлы .ovpn и .conf"}),
        );
        assert!(exists(
            window,
            "Подходят файлы .ovpn и .conf",
            AccessibleRole::Text
        ));
        assert_eq!(window.get_error(), "");
    }

    #[test]
    fn deleting_a_vpn_says_what_stops_and_takes_it_out_of_its_directions_first() {
        let routes = json!([
            {"id":"work","name":"Работа","vpn":"profile","enabled":true,"block":true,"rules":""},
            {"id":"home","name":"Личный","vpn":"direct","enabled":true,"block":true,"rules":""}
        ]);
        let mut snapshot = state(false, routes);
        snapshot["profiles"] = json!([{"id":"profile","name":"Профиль","editable":true}]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_page(2);
        settle();
        assert!(exists(window, "Работа", AccessibleRole::Text));
        assert_inside_window(window, button(window, "К маршрутам"));
        harness.profile_action("Профиль", Key::UpArrow);
        harness.assert_dialog(ask(
            "Удалить VPN «Профиль»?",
            "Через него идут: «Работа». Они выключатся, пока вы не выберете им другой VPN. Вернуть профиль можно, только добавив заново.",
            &["Удалить", "Отмена"],
            true,
        ));
        let Next::Send(save) = harness.answer(0) else {
            panic!("its directions go first")
        };
        assert_eq!(save["op"], "save_routes");
        assert_eq!(
            (&save["routes"][0]["vpn"], &save["routes"][0]["enabled"]),
            (&json!(""), &json!(false))
        );
        assert_eq!(save["routes"][1]["vpn"], "direct");
        let delete = harness.reply("save_routes", json!({}));
        follow(delete, window, &harness.commands);
        assert_eq!(
            harness.next_request(),
            json!({"op":"delete_profile","id":"profile"})
        );
        harness.reply(
            "delete_profile",
            json!({"error": "Сохранённый профиль VPN отсутствует."}),
        );
        assert!(exists(
            window,
            "Сохранённый профиль VPN отсутствует.",
            AccessibleRole::Text
        ));
        assert_eq!(window.get_error(), "", "said in the VPN's own section");
    }

    #[test]
    fn deleting_an_unused_vpn_asks_only_that() {
        let mut snapshot = state(false, json!([]));
        snapshot["profiles"] = json!([{"id":"profile","name":"Профиль","editable":true}]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_page(2);
        settle();
        assert!(exists(window, "не используется", AccessibleRole::Text));
        harness.profile_action("Профиль", Key::UpArrow);
        harness.assert_dialog(ask(
            "Удалить VPN «Профиль»?",
            "Вернуть профиль можно, только добавив заново.",
            &["Удалить", "Отмена"],
            true,
        ));
        assert_eq!(
            harness.answer(0),
            Next::Send(json!({"op":"delete_profile","id":"profile"}))
        );
    }

    fn subscriptions() -> Value {
        json!({"profiles":[
            {"id":"a","name":"А","kind":"xray","subscription":true},
            {"id":"b","name":"Б","kind":"xray","subscription":true}
        ]})
    }

    impl Harness {
        fn refresh_subscription(&self, id: &str) -> u64 {
            self.window.invoke_refresh_vpn(id.into());
            let (number, request) = self.numbered_request();
            assert_eq!(request, json!({"op":"refresh_subscription","id":id}));
            number
        }

        fn profile(&self, id: &str) -> Vpn {
            self.window
                .get_profiles()
                .iter()
                .find(|vpn| vpn.id == id)
                .unwrap()
        }
    }

    #[test]
    fn subscription_server_rows_follow_pings_and_profile_replacements() {
        let mut snapshot = state(true, json!([]));
        snapshot["profiles"][0]["servers"] = json!([{"name":"First","protocol":"VLESS","ping":{"key":"s:443","host":"s","port":443}}]);
        let h = Harness::new(snapshot.clone());
        let servers = || h.window.get_profiles().row_data(0).unwrap().servers;
        let first = servers();
        h.reply("poll", json!({"state":snapshot}));
        assert!(servers() == first);
        snapshot["pings"] = json!({"s:443": 17});
        h.reply("poll", json!({"state":snapshot}));
        assert_eq!(servers().row_data(0).unwrap().value, "VLESS · 17 мс");
        snapshot["profiles"][0]["servers"][0]["name"] = json!("Second");
        h.reply("poll", json!({"state":snapshot}));
        assert_eq!(servers().row_data(0).unwrap().name, "Second");
        snapshot["profiles"][0]["servers"] = json!([]);
        h.reply("poll", json!({"state":snapshot}));
        assert_eq!(servers().row_count(), 0);
    }

    #[test]
    fn subscription_refresh_keeps_the_error_on_the_failed_profile() {
        for success_first in [false, true] {
            let harness = Harness::new(subscriptions());
            harness.window.set_page(2);
            let a = harness.refresh_subscription("a");
            let b = harness.refresh_subscription("b");
            assert!(harness.profile("a").busy && harness.profile("b").busy);
            assert_eq!(
                button(&harness.window, "Подписка").accessible_enabled(),
                Some(true)
            );
            let success = || harness.reply_to(b, json!({"state":subscriptions()}));
            if success_first {
                success();
                assert!(harness.profile("a").busy);
                assert!(!harness.profile("b").busy);
            }
            harness.reply_to(a, json!({"error":"Отказ А"}));
            assert_eq!(harness.profile("a").error, "Отказ А");
            assert!(!harness.profile("a").busy);
            assert_eq!(harness.profile("b").busy, !success_first);
            if !success_first {
                success();
            }
            assert_eq!(harness.profile("a").error, "Отказ А");
            assert_eq!(harness.profile("b").error, "");
            assert!(!harness.profile("b").busy);
            assert_eq!(harness.window.get_error(), "");
            assert!(exists(&harness.window, "Отказ А", AccessibleRole::Text));
        }
    }

    #[test]
    fn subscription_refresh_retries_only_the_selected_profile() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let b = harness.refresh_subscription("b");
        harness.reply_to(a, json!({"error":"Отказ А"}));
        harness.reply_to(b, json!({"error":"Отказ Б"}));
        let retry = harness.refresh_subscription("a");
        assert_eq!(harness.profile("a").error, "");
        assert_eq!(harness.profile("b").error, "Отказ Б");
        assert!(!harness.profile("b").busy);
        harness.window.invoke_refresh_vpn("a".into());
        assert!(harness.sent.try_recv().is_err(), "already refreshing");
        harness.reply_to(a, json!({"error":"Старый ответ"}));
        assert!(harness.profile("a").busy);
        harness.reply_to(retry, json!({"state":subscriptions()}));
        assert!(!harness.profile("a").busy);
        assert_eq!(harness.profile("a").error, "");
        assert_eq!(harness.profile("b").error, "Отказ Б");
    }

    #[test]
    fn subscription_refresh_waits_for_the_service_to_finish_only_that_profile() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let mut downloading = subscriptions();
        downloading["profiles"][0]["busy"] = json!(true);
        harness.reply_to(a, json!({"state":downloading}));
        assert!(harness.profile("a").busy);
        harness.window.invoke_refresh_vpn("a".into());
        assert!(harness.sent.try_recv().is_err());
        let b = harness.refresh_subscription("b");
        let mut failed = subscriptions();
        failed["profiles"][0]["error"] = json!("Отказ А");
        harness.reply("poll", json!({"state":failed}));
        assert!(harness.profile("b").busy);
        let retry = harness.refresh_subscription("a");
        assert_eq!(harness.profile("a").error, "");
        harness.reply_to(b, json!({"state":failed}));
        assert_eq!(harness.profile("a").error, "");
        assert!(harness.profile("a").busy);
        harness.reply_to(retry, json!({"state":subscriptions()}));
        assert!(!harness.profile("a").busy);
    }

    #[test]
    fn subscription_refresh_cannot_restore_a_removed_profile() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let b = harness.refresh_subscription("b");
        let mut remaining = subscriptions();
        remaining["profiles"].as_array_mut().unwrap().remove(0);
        harness.reply("poll", json!({"state":remaining}));
        harness.reply_to(a, json!({"state":subscriptions(),"error":"Старый ответ"}));
        assert_eq!(harness.window.get_profiles().row_count(), 1);
        assert!(harness.profile("b").busy);
        assert_eq!(harness.profile("b").error, "");
        harness.reply_to(b, json!({"error":"Отказ Б"}));
        assert!(!harness.window.get_busy());
        harness.reply("poll", json!({"state":subscriptions()}));
        assert_eq!(harness.profile("a").error, "");
        assert_eq!(harness.profile("b").error, "Отказ Б");
        harness.reply("poll", json!({"state":{"profiles":[]}}));
        harness.reply("poll", json!({"state":subscriptions()}));
        assert_eq!(harness.profile("b").error, "");
    }

    #[test]
    fn subscription_refresh_preserves_a_deletion_in_another_profiles_snapshot() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let b = harness.refresh_subscription("b");
        let mut remaining = subscriptions();
        remaining["profiles"].as_array_mut().unwrap().remove(0);
        harness.reply("poll", json!({"state":remaining}));
        let mut earlier = subscriptions();
        earlier["profiles"][1]["busy"] = json!(true);
        harness.reply_to(b, json!({"state":earlier}));
        assert_eq!(harness.window.get_profiles().row_count(), 1);
        assert!(harness.profile("b").busy);
        harness.reply_to(a, json!({"error":"Старый ответ"}));
        assert_eq!(harness.window.get_error(), "");
        harness.reply("poll", json!({"state":remaining}));
        assert!(!harness.profile("b").busy);
    }

    #[test]
    fn subscription_refresh_ignores_replies_from_before_a_disconnect() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let b = harness.refresh_subscription("b");
        harness.reply_to(a, json!({"unavailable":true,"error":"Нет связи"}));
        assert!(!harness.window.get_online());
        assert!(!harness.window.get_busy());
        assert!(!harness.profile("a").busy && !harness.profile("b").busy);
        harness.reply("poll", json!({"state":subscriptions()}));
        let retry = harness.refresh_subscription("b");
        harness.reply_to(b, json!({"state":{"profiles":[]},"error":"Старый ответ"}));
        assert!(harness.profile("b").busy);
        assert_eq!(harness.profile("b").error, "");
        assert_eq!(harness.window.get_error(), "");
        harness.reply_to(retry, json!({"error":"Отказ Б"}));
        assert_eq!(harness.profile("b").error, "Отказ Б");
        assert!(!harness.profile("b").busy);
    }

    #[test]
    fn subscription_refresh_does_not_answer_another_profiles_login() {
        let harness = Harness::new(subscriptions());
        let a = harness.refresh_subscription("a");
        let b = harness.refresh_subscription("b");
        let mut snapshot = subscriptions();
        snapshot["profiles"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"office","name":"Офис","kind":"openvpn","needs_login":true}));
        harness.reply(
            "import_file",
            json!({
                "state":snapshot, "imported":{"id":"office","kind":"openvpn"}
            }),
        );
        assert_eq!(harness.window.get_sheet(), Sheet::Login);
        harness.reply_to(a, json!({"error":"Отказ А"}));
        assert_eq!(harness.window.get_sheet_error(), "");
        assert_eq!(harness.profile("a").error, "Отказ А");
        harness.reply_to(b, json!({"state":snapshot}));
        assert_eq!(harness.window.get_sheet(), Sheet::Login);
    }

    #[test]
    fn vpn_shortcut_fits_its_caption_without_moving_the_profile_menu() {
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            let h = Harness::new(state(true, json!([route("work", "Работа", true, "")])));
            let w = &h.window;
            w.set_page(2);
            h.resize(size);
            let menu = || button(w, "Действия с профилем «Профиль»").absolute_position();
            let column = menu();
            let width = |name| {
                let snapshot = state(true, json!([route("work", name, true, "")]));
                h.reply("poll", json!({"state":snapshot}));
                let link = button(w, "К маршрутам");
                assert_inside_window(w, link.clone());
                assert_eq!(menu(), column);
                link.size().width
            };
            let short = width("Дом");
            let work = width("Работа");
            let long = width("Длинное название направления");
            assert!(short < work && work < long, "{short}, {work}, {long}");
        }
    }

    #[test]
    fn vpn_cards_follow_tunnels_and_open_the_assigned_direction() {
        let mut snapshot = state(
            true,
            json!([
                {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true},
                {"id":"work","name":"Работа","vpn":"server","enabled":true,
                 "tunnel":{"phase":"connected"}},
                {"id":"other","name":"Личный","vpn":"profile","enabled":false}
            ]),
        );
        snapshot["choices"] = json!([
            {"id":"profile","name":"Подписка","subscription":true},
            {"id":"server","name":"Сервер","parent":"profile"}
        ]);
        snapshot["fallback"] = json!("other");
        let harness = Harness::new(snapshot.clone());
        let w = &harness.window;
        let card = || w.get_profiles().row_data(0).unwrap();
        w.set_page(2);
        harness.resize(MIN_WINDOW);
        assert_eq!(card().profile_state, ProfileState::Connected);
        assert!(card().fallback);
        assert!(card().route_name.is_empty());
        assert!(exists(w, "«Работа», «Личный»", AccessibleRole::Text));
        assert_inside_window(w, button(w, "К маршрутам"));
        button(w, "К маршрутам").invoke_accessible_default_action();
        settle();
        assert_eq!((w.get_page(), w.get_selected()), (1, 1));
        assert_inside_window(w, field(w, "Правила"));
        assert!(!w.get_dirty());
        w.set_page(2);
        snapshot["routes"][2]["enabled"] = json!(true);
        snapshot["routes"][2]["tunnel"] = json!({"phase":"connected","outcome":"blocked"});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(card().profile_state, ProfileState::Mixed);
        snapshot["routes"][1]["enabled"] = json!(false);
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(card().profile_state, ProfileState::Blocked);
        snapshot["routes"][2]["tunnel"] = json!({"phase":"connected","pending_routes":true});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(card().profile_state, ProfileState::Checking);
        snapshot["routes"][1]["vpn"] = json!("");
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(card().route_name, "Личный");
        let shortcut = button(w, "К маршрутам");
        assert_eq!(
            shortcut.accessible_description().as_deref(),
            Some("«Личный»")
        );
        let column = shortcut.absolute_position().x;
        harness.reply("poll", json!({"unavailable":true}));
        assert!(!exists(w, "Подключено", AccessibleRole::Text));
        assert_eq!(button(w, "К маршрутам").absolute_position().x, column);
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn the_vpn_page_shows_each_connection_as_the_mac_does() {
        // 9 December 2026, 14:00 at UTC+3.
        let now = 1_796_814_000;
        let mut snapshot = state(
            false,
            json!([{"id":"work","name":"Работа","vpn":"office","enabled":true,"block":true,"rules":""}]),
        );
        snapshot["now"] = json!(now);
        snapshot["utc_offset"] = json!(10_800);
        snapshot["profiles"] = json!([
            {"id":"office","name":"Офис","detail":"OpenVPN","kind":"openvpn","editable":true,
             "remotes":["a.example:1194 · UDP","b.example:443 · TCP"],"remote":1,"needs_login":true,
             "has_username":true,"needs_key_password":true,"ping":{"key":"b.example","host":"b.example"}},
            {"id":"sub","name":"Провайдер","detail":"Xray","kind":"xray","subscription":true,"editable":true,
             "announce":"Подписка: active\nНовости","expires_at": now + 2 * 86_400,
             "used": 1_070_000_000_u64, "total": 10_740_000_000_u64, "support_url":"https://support.example",
             "servers":[
                {"name":"Германия","protocol":"Hysteria2","ping":{"key":"h:1","host":"h","port":1,"udp":true}},
                {"name":"Нидерланды","protocol":"VLESS","ping":{"key":"n:443","host":"n","port":443}}]}
        ]);
        snapshot["choices"] = json!([{"id":"office","name":"Офис"}]);
        snapshot["pings"] = json!({"h:1": 42, "b.example": null});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window
            .window()
            .set_size(slint::LogicalSize::new(1050.0, 2000.0));
        window.set_page(2);
        settle();
        for text in [
            "Работа",
            "не используется",
            "нет ответа",
            "Активна",
            "до 11 дек. 2026 г.",
            "1,07 ГБ из 10,74 ГБ",
            "Новости",
            "Серверы: 2",
            "Германия",
            "Hysteria2 · 42 мс",
            "VLESS · —",
            "Если выбранный сервер не ответит, OpenVPN попробует остальные по порядку из профиля.",
        ] {
            assert!(exists(window, text, AccessibleRole::Text), "{text}");
        }
        assert!(exists(
            window,
            "Сначала подключаться к",
            AccessibleRole::Combobox
        ));
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            let left = element(window, "Сначала подключаться к", AccessibleRole::Combobox)
                .absolute_position()
                .x;
            for name in ["Логин", "Пароль", "Пароль ключа"] {
                assert_eq!(field(window, name).absolute_position().x, left);
            }
            assert_inside_window(window, button(window, "Сохранить пароль ключа"));
        }
        harness.resize(slint::LogicalSize::new(1050., 2000.));

        button(window, "Проверить ping серверов «Провайдер»").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["batch"]),
            (&json!("ping"), &json!("sub"))
        );
        assert_eq!(request["targets"].as_array().unwrap().len(), 2);
        snapshot["ping_batch"] = json!({"id":"sub","done":1,"total":2});
        snapshot["pinging"] = json!(["n:443"]);
        harness.reply("poll", json!({"state": snapshot}));
        assert!(exists(window, "Проверено 1 из 2", AccessibleRole::Text));

        harness.profile_action("Офис", Key::DownArrow);
        assert_eq!(
            harness.next_request(),
            json!({"op":"ping","id":"office","targets":[{"key":"b.example","host":"b.example","port":0,"udp":false}],"batch":""})
        );

        window.invoke_prefer_remote("office".into(), 0);
        assert_eq!(
            harness.next_request(),
            json!({"op":"prefer_remote","id":"office","index":0})
        );
        assert!(exists(
            window,
            "Выполняется",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply("prefer_remote", json!({"error": "Профиль не найден"}));
        assert!(exists(window, "Профиль не найден", AccessibleRole::Text));
        assert!(!exists(
            window,
            "Выполняется",
            AccessibleRole::ProgressIndicator
        ));
    }

    fn with_profiles_to_replace() -> Value {
        let mut snapshot = state(false, json!([]));
        snapshot["profiles"] = json!([
            {"id":"office","name":"Офис","detail":"OpenVPN","kind":"openvpn","editable":true},
            {"id":"link","name":"Ссылка","detail":"VLESS","kind":"xray","editable":true}
        ]);
        snapshot
    }

    fn traffic_entry(id: &str, stamp: f64, app: &str, address: &str, via: &str) -> Value {
        json!({"id": id, "time": format!("12:00:{:02}", stamp as i64), "stamp": stamp, "app": app,
               "process": app, "address": address, "port": "443", "proto": "tcp", "via": via})
    }

    fn traffic_state(watching: bool, running: bool, entries: Value) -> Value {
        let mut snapshot = state(running, json!([route("work", "Работа", true, "")]));
        snapshot["traffic_supported"] = json!(true);
        snapshot["watching_traffic"] = json!(watching);
        snapshot["traffic"] = entries;
        snapshot
    }

    fn traffic_column(
        window: &DesktopWindow,
        field: fn(&TrafficRow) -> SharedString,
    ) -> Vec<String> {
        window
            .get_traffic_rows()
            .iter()
            .map(|row| field(&row).to_string())
            .collect()
    }

    #[test]
    fn diagnostic_tabs_keep_the_sidebar_switch_stable_while_loading() {
        for running in [true, false] {
            let mut snapshot = traffic_state(true, running, json!([]));
            snapshot["engine_monitor"] = json!(true);
            let h = Harness::new(snapshot.clone());
            let w = &h.window;
            w.show().unwrap();
            w.set_on_windows(true);
            h.resize(if running { MIN_WINDOW } else { DEFAULT_WINDOW });
            let vpn = || switch(w, "Маршрутизация VPN");
            let initial = vpn();
            let pos = initial.absolute_position();
            let check = || {
                let control = vpn();
                assert_eq!(initial.accessible_checked(), Some(running));
                assert_eq!(control.absolute_position(), pos);
                assert_eq!(control.accessible_checked(), Some(running));
                assert_eq!(control.accessible_enabled(), Some(true));
            };
            for label in ["VPN", "Общие", "Диагностика"] {
                element(w, label, AccessibleRole::ListItem).invoke_accessible_default_action();
                settle();
                check();
            }
            for label in ["Монитор", "Трафик", "Журнал"] {
                element(w, label, AccessibleRole::Tab)
                    .mock_single_click(slint::platform::PointerEventButton::Left);
                if label == "Монитор" {
                    assert!(h.sent.try_recv().is_err());
                    check();
                    continue;
                }
                let (number, request) = h.numbered_request();
                assert_eq!(request["op"], "snapshot");
                assert_eq!(request["view_traffic"], label == "Трафик");
                assert!(w.get_online() && !w.get_busy());
                check();
                h.reply_to(number, json!({"state":snapshot}));
                check();
            }
            w.invoke_load_log();
            let (read, _) = h.numbered_request();
            vpn().invoke_accessible_default_action();
            assert_eq!(h.next_request()["op"], "set_routing");
            h.reply_to(read, json!({"state":snapshot}));
            assert!(w.get_busy());
            assert_eq!(vpn().accessible_enabled(), Some(false));
        }
    }

    #[test]
    fn traffic_recording_and_clearing_leave_the_vpn_switch_enabled() {
        for running in [false, true] {
            let entry = traffic_entry("1", 1., "Mail", "192.0.2.1", "Работа");
            let h = Harness::new(traffic_state(false, running, json!([])));
            let w = &h.window;
            w.set_page(4);
            w.set_show_traffic(true);
            settle();
            let vpn = || switch(w, "Маршрутизация VPN");
            let pos = vpn().absolute_position();
            let record = || switch(w, "Записывать соединения");
            let pending = || {
                settle();
                assert!(w.get_traffic_busy() && !w.get_busy());
                assert!(!w.get_can_clear_traffic());
                assert_eq!(record().accessible_enabled(), Some(false));
                assert_eq!(vpn().absolute_position(), pos);
                assert_eq!(vpn().accessible_checked(), Some(running));
                assert_eq!(vpn().accessible_enabled(), Some(true));
            };
            record().invoke_accessible_default_action();
            assert_eq!(h.next_request(), json!({"op":"set_traffic","enabled":true}));
            pending();
            h.reply(
                "set_traffic",
                json!({"state":traffic_state(true, running, json!([entry]))}),
            );
            assert_eq!(record().accessible_checked(), Some(true));
            assert!(
                record()
                    .accessible_description()
                    .unwrap()
                    .contains("При выключении записи список очистится")
            );
            assert!(
                exists(
                    w,
                    "При выключении записи список очистится",
                    AccessibleRole::Text
                ) || exists(
                    w,
                    "Соединений · 1 из 1   ·   При выключении записи список очистится",
                    AccessibleRole::Text
                )
            );
            h.clear_traffic_from_menu();
            assert_eq!(h.next_request(), json!({"op":"clear_traffic"}));
            pending();
            h.reply(
                "clear_traffic",
                json!({"state":traffic_state(true, running, json!([]))}),
            );
            assert!(!w.get_can_clear_traffic() && !w.get_traffic_busy());
            record().invoke_accessible_default_action();
            assert_eq!(
                h.next_request(),
                json!({"op":"set_traffic","enabled":false})
            );
            pending();
            h.reply(
                "set_traffic",
                json!({"state":traffic_state(false, running, json!([]))}),
            );
            assert_eq!(record().accessible_checked(), Some(false));
        }
    }

    #[test]
    fn diagnostic_tabs_keep_search_and_switch_with_arrow_keys() {
        let mut snapshot = traffic_state(true, true, json!([]));
        snapshot["engine_monitor"] = json!(true);
        let h = Harness::new(snapshot);
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        h.resize(MIN_WINDOW);
        let tab = |label| element(w, label, AccessibleRole::Tab);
        tab("Журнал").mock_single_click(slint::platform::PointerEventButton::Left);
        settle();
        assert!(!w.get_monitor_open() && !w.get_show_traffic());
        w.set_log_query("DNS".into());
        h.press_key(Key::LeftArrow);
        assert!(w.get_show_traffic());
        h.press_key(Key::LeftArrow);
        assert!(w.get_monitor_open());
        h.press_key(Key::LeftArrow);
        assert!(!w.get_monitor_open() && !w.get_show_traffic());
        assert_eq!(w.get_log_query(), "DNS");
        assert_inside_window(w, button(w, "Действия диагностики"));
        assert_inside_window(w, field(w, "Поиск по журналу"));
    }

    #[test]
    fn diagnostic_monitor_runs_only_on_request_and_keeps_the_last_graph() {
        for windows in [true, false] {
            let mut snapshot = traffic_state(false, true, json!([]));
            snapshot["utc_offset"] = json!(19800);
            snapshot["engine_monitor"] = json!(true);
            snapshot["monitor"] = json!({
                "sample":{"generation":"first","stamp":1000,"valid":true,"down":125000}
            });
            let h = Harness::new(snapshot.clone());
            let w = &h.window;
            w.set_on_windows(windows);
            w.show().unwrap();
            w.set_page(4);
            h.resize(MIN_WINDOW);
            let request = || diagnostic_request(w, "poll");
            let toggle = || switch(w, "Мониторинг").invoke_accessible_default_action();
            let tab = |label: &str| element(w, label, AccessibleRole::Tab);
            assert!(tab("Журнал").absolute_position().x < tab("Монитор").absolute_position().x);
            assert!(tab("Монитор").absolute_position().x < tab("Трафик").absolute_position().x);
            for name in ["Журнал", "Монитор", "Трафик"] {
                let cell = tab(name);
                let label = element(w, name, AccessibleRole::Text);
                assert_eq!(cell.size(), tab("Журнал").size());
                assert!(
                    (cell.absolute_position().x + cell.size().width / 2.
                        - label.absolute_position().x
                        - label.size().width / 2.)
                        .abs()
                        < 1.
                );
            }
            assert_eq!(request()["view_log"], true);
            assert_eq!(request()["view_monitor"], false);
            tab("Монитор").invoke_accessible_default_action();
            settle();
            assert!(h.sent.try_recv().is_err());
            assert_inside_window(w, switch(w, "Мониторинг"));
            assert!(exists(w, "Мониторинг выключен", AccessibleRole::Text));
            assert_eq!(request()["view_log"], false);
            assert_eq!(request()["view_monitor"], false);
            h.reply("poll", json!({"state":snapshot}));
            assert!(!w.get_monitor_ready());
            toggle();
            let (number, start) = h.numbered_request();
            assert_eq!(start["view_monitor"], true);
            assert_eq!(start["view_log"], false);
            assert_eq!(start["view_traffic"], false);
            assert!(!w.get_busy());
            h.reply_to(number, json!({"state":snapshot}));
            assert!(w.get_monitor_ready() && w.get_monitor_fresh());
            assert_eq!(w.get_rate_down(), "1 Мбит/с");
            let monitor_tab = tab("Монитор").absolute_position();
            assert_eq!(w.get_sample_time(), "05:30:01");
            assert_eq!(w.get_time_zone(), "UTC+5:30");
            for (traffic, log) in [(true, false), (false, true)] {
                w.set_show_monitor(false);
                w.set_show_traffic(traffic);
                settle();
                assert_eq!(request()["view_monitor"], true);
                assert_eq!(request()["view_log"], log);
                assert_eq!(request()["view_traffic"], traffic);
                assert_eq!(tab("Монитор").absolute_position(), monitor_tab);
                assert!(
                    tab("Монитор")
                        .accessible_description()
                        .unwrap()
                        .contains("Замеры идут")
                );
            }
            w.set_show_monitor(true);
            w.set_page(0);
            settle();
            assert_eq!(request()["view_monitor"], false);
            w.set_page(4);
            w.set_in_background(true);
            settle();
            assert_eq!(request()["view_monitor"], false);
            snapshot["monitor"]["sample"]["stamp"] = json!(3000);
            snapshot["monitor"]["sample"]["down"] = json!(0);
            h.reply("poll", json!({"state":snapshot}));
            assert_eq!(h.shell.monitor.borrow().len(), 1);
            w.set_in_background(false);
            settle();
            assert_eq!(request()["view_monitor"], true);
            h.reply("poll", json!({"state":snapshot}));
            assert_eq!(w.get_rate_down(), "0 Кбит/с");
            toggle();
            settle();
            assert_eq!(request()["view_monitor"], false);
            assert!(!w.get_monitor_fresh());
            snapshot["monitor"]["sample"]["stamp"] = json!(5000);
            snapshot["utc_offset"] = json!(10800);
            snapshot["monitor"]["sample"]["down"] = json!(125000);
            snapshot["watching_traffic"] = json!(true);
            h.reply("poll", json!({"state":snapshot}));
            assert_eq!(w.get_rate_down(), "0 Кбит/с");
            assert!(w.get_watching_traffic() && !w.get_monitoring());
            assert_eq!(
                tab("Монитор").accessible_description().as_deref(),
                Some("Последний замер в 03:00:03")
            );
            assert_eq!(
                tab("Трафик").accessible_description().as_deref(),
                Some("Идёт запись соединений")
            );
            assert_eq!(h.shell.monitor.borrow().len(), 2);
            w.set_show_traffic(true);
            assert_eq!(request()["view_traffic"], true);
            assert_eq!(request()["view_monitor"], false);
            w.set_show_traffic(false);
            toggle();
            let (number, _) = h.numbered_request();
            snapshot["watching_traffic"] = json!(false);
            h.reply_to(number, json!({"state":snapshot}));
            assert!(w.get_monitoring() && !w.get_watching_traffic());
            assert_eq!(w.get_rate_down(), "1 Мбит/с");
        }
    }

    #[test]
    fn diagnostic_monitor_waits_without_claiming_live_measurements() {
        let mut snapshot = traffic_state(false, false, json!([]));
        snapshot["engine_monitor"] = json!(true);
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        settle();
        assert!(exists(w, "VPN выключен", AccessibleRole::Text));
        assert!(!w.get_monitor_active());
        assert_eq!(
            switch(w, "Мониторинг").accessible_description().as_deref(),
            Some("Ожидание VPN")
        );
        snapshot["running"] = json!(true);
        h.reply("poll", json!({"state":snapshot}));
        assert!(exists(w, "Ждём первый замер", AccessibleRole::Text));
        assert_eq!(
            switch(w, "Мониторинг").accessible_description().as_deref(),
            Some("Ждём первый замер")
        );
        w.set_online(false);
        settle();
        assert_eq!(
            switch(w, "Мониторинг").accessible_description().as_deref(),
            Some("Нет связи со службой")
        );
    }

    #[test]
    fn diagnostic_monitor_keeps_four_lanes_and_shows_the_selected_counts() {
        let mut state = traffic_state(true, true, json!([]));
        state["routes"] = json!([
            route("work", "Работа", true, ""),
            {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true},
            route("personal", "Личный", true, "")
        ]);
        state["fallback"] = json!("personal");
        state["engine_monitor"] = json!(true);
        state["monitor"] = json!({"sample":{
            "generation":"one", "stamp":1000, "valid":true, "down":870000, "up":1500, "active":61,
            "lanes":[
                {"name":"Работа","active":4,"seen":46,"down":62500,"up":1},
                {"name":"Напрямую","seen":19},
                {"name":"Локальные имена"},
                {"name":"Личный","active":57,"seen":961,"failed":12}
            ]
        }});
        let h = Harness::new(state.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.reply(
            "poll",
            json!({"state":state,"log":{"summary":LOG_SUMMARY,"lines":[]}}),
        );
        assert_eq!(
            w.get_lanes()
                .iter()
                .map(|lane| lane.kind)
                .collect::<Vec<_>>(),
            [
                LaneKind::Work,
                LaneKind::Direct,
                LaneKind::Other,
                LaneKind::Personal
            ]
        );
        assert_eq!(w.get_monitor_summary(), "Активных соединений: 61");
        assert_eq!(
            w.get_scale_ticks().iter().collect::<Vec<_>>(),
            ["10 Мбит/с", "7,5", "5", "2,5", "0"]
        );
        assert_eq!(w.get_rate_down(), "7 Мбит/с");
        assert_eq!(w.get_lanes().row_data(0).unwrap().up, "<1 Кбит/с");
        assert_eq!(w.get_lanes().row_data(3).unwrap().failed, "12");
        w.set_on_windows(true);
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            h.resize(size);
            if size == MIN_WINDOW {
                button(w, "Развернуть разделы").invoke_accessible_default_action();
                settle();
            }
            for name in ["Работа", "Напрямую", "Локальные имена", "Личный"]
            {
                assert_inside_window(w, button(w, &format!("Трафик · {name}")));
            }
            let y = button(w, "Трафик · Личный").absolute_position().y;
            button(w, "Показать скорость · Работа").invoke_accessible_default_action();
            settle();
            assert_eq!(w.get_monitor_summary(), "Активных соединений: 4");
            assert_eq!(w.get_scale_ticks().row_data(0).unwrap(), "500 Кбит/с");
            assert_eq!(button(w, "Трафик · Личный").absolute_position().y, y);
            button(w, "Все направления").invoke_accessible_default_action();
            settle();
        }
        state["monitor"]["sample"]["stamp"] = json!(3000);
        state["monitor"]["sample"]["valid"] = json!(false);
        state["monitor"]["sample"]["unknown"] = json!(2);
        h.reply("poll", json!({"state":state}));
        assert!(w.get_monitor_summary().contains("без данных о выходе: 2"));
        assert_eq!(w.get_lanes().row_data(0).unwrap().down, "—");
        assert!(!w.get_speeds().row_data(29).unwrap().measured);
    }

    #[test]
    fn diagnostic_monitor_opens_retained_failures_in_traffic_while_paused() {
        let mut entry = traffic_entry("first", 1., "Browser", "192.0.2.1", "Личный");
        entry["name"] = json!("images.example");
        let mut snapshot = traffic_state(true, true, json!([entry]));
        snapshot["routes"] = json!([
            route("work", "Работа", true, ""),
            route("personal", "Личный", true, "")
        ]);
        snapshot["fallback"] = json!("personal");
        snapshot["engine_monitor"] = json!(true);
        snapshot["monitor"] = json!({
            "sample": {"generation":"first","stamp":1000,"valid":true,"active":4,
                "lanes":[{"name":"Работа","failed":2},{"name":"Личный","active":4,"failed":10}]},
            "listening":true,
            "problems":[{"lane":"Работа","host":"mail.example","count":2},
                        {"lane":"Личный","host":"images.example","count":3}]
        });
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.resize(MIN_WINDOW);
        h.reply("poll", json!({"state":snapshot}));
        assert_eq!(w.get_failed_count(), 12);
        assert_eq!(w.get_active_count(), "4");
        assert_eq!(
            w.get_problems().row_data(1).unwrap().kind,
            LaneKind::Personal
        );
        switch(w, "Мониторинг").invoke_accessible_default_action();
        snapshot["monitor"]["sample"]["stamp"] = json!(3000);
        snapshot["monitor"]["problems"] = json!([]);
        h.reply("poll", json!({"state":snapshot}));
        button(w, "Сбои · Личный").invoke_accessible_default_action();
        settle();
        assert!(w.get_show_problems() && !w.get_monitoring());
        assert!(!exists(
            w,
            "Трафик · Работа · mail.example",
            AccessibleRole::Button
        ));
        button(w, "Все направления").invoke_accessible_default_action();
        settle();
        assert_inside_window(w, button(w, "Трафик · Работа · mail.example"));
        button(w, "Трафик · Личный · images.example").invoke_accessible_default_action();
        settle();
        assert!(w.get_show_traffic() && !w.get_show_problems());
        assert_eq!(w.get_exit_filter(), "Личный");
        assert_eq!(w.get_traffic_query(), "images.example");
        assert_eq!(w.get_traffic_rows().row_count(), 1);
        assert_eq!(
            w.get_traffic_rows().row_data(0).unwrap().kind,
            LaneKind::Personal
        );
        button(w, "Сбросить фильтры трафика").invoke_accessible_default_action();
        settle();
        assert!(w.get_exit_filter().is_empty() && w.get_traffic_query().is_empty());
        snapshot["monitor"] = Value::Null;
        snapshot["traffic"] = json!([]);
        h.reply("clear_traffic", json!({"state":snapshot}));
        assert!(w.get_monitor_ready() && !w.get_monitoring());
        assert_eq!(w.get_problems().row_count(), 0);
        w.set_show_traffic(false);
        settle();
        assert_eq!(w.get_problems().row_count(), 0);
        assert_eq!(w.get_failed_count(), 12);
    }

    #[test]
    fn diagnostic_monitor_separates_path_problems_and_technical_details() {
        let mut a = traffic_entry("a", 9., "Browser", "192.0.2.1", "Работа");
        a["name"] = json!("one.test");
        a["name_source"] = json!("mihomo");
        a["planned"] = json!("Личный");
        a["fake"] = json!("198.18.1.1");
        a["mismatch"] = json!(true);
        let mut b = a.clone();
        b["id"] = json!("b");
        b["name"] = json!("two.test");
        b["via"] = json!("Личный");
        b["proto"] = json!("udp");
        b["mismatch"] = json!(false);
        let mut state = traffic_state(true, true, json!([a, b]));
        state["engine_monitor"] = json!(true);
        state["monitor"] = json!({
            "sample":{"generation":"first","stamp":1000,"valid":true,"down":125000,"active":2,
                "lanes":[{"name":"Работа","active":1,"seen":3,"failed":1,"down":62500}]},
            "listening":true,"problems":[{"lane":"Работа","reason":"DNS · запрос отклонён (REFUSED)","count":13}]
        });
        let h = Harness::new(state.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.reply("poll", json!({"state":state}));
        assert!(w.get_monitor_open() && w.get_monitor_ready());
        assert_eq!(diagnostic_request(w, "poll")["view_log"], false);
        assert_eq!(diagnostic_request(w, "poll")["view_monitor"], true);
        w.hide().unwrap();
        assert_eq!(
            diagnostic_request(w, "poll"),
            json!({"op":"poll", "view_log":false, "view_traffic":false, "view_monitor":false})
        );
        w.show().unwrap();
        assert_eq!(w.get_rate_down(), "1 Мбит/с");
        assert_eq!(w.get_speeds().row_count(), 30);
        assert!(!w.get_speeds().row_data(28).unwrap().measured);
        let latest = w.get_speeds().row_data(29).unwrap();
        assert!(latest.measured);
        assert_eq!((latest.down, latest.up), (1., 0.));
        assert_eq!(w.get_problems().row_count(), 1);
        let problem = w.get_problems().row_data(0).unwrap();
        assert_eq!(problem.title, "DNS · запрос отклонён (REFUSED)");
        assert_eq!(problem.count, 13);
        w.set_chart_lane("Работа".into());
        w.set_chart_period(1);
        w.invoke_monitor_changed();
        assert_eq!(w.get_rate_down(), "500 Кбит/с");
        assert_eq!(w.get_speeds().row_count(), 90);
        w.set_monitoring(false);
        state["monitor"]["sample"]["stamp"] = json!(3000);
        state["monitor"]["sample"]["lanes"][0]["down"] = json!(0);
        h.reply("poll", json!({"state":state}));
        assert_eq!(w.get_rate_down(), "500 Кбит/с");
        for (x, y) in [(740., 520.), (1050., 650.)] {
            h.resize(slint::LogicalSize::new(x, y));
            assert_inside_window(w, switch(w, "Мониторинг"));
            w.set_show_problems(true);
            settle();
            assert_inside_window(w, button(w, "К журналу"));
            w.set_show_problems(false);
            settle();
        }
        w.set_monitoring(true);
        state["monitor"]["sample"]["generation"] = json!("second");
        h.reply("poll", json!({"state":state}));
        assert!(w.get_monitor_fresh());
        assert_eq!(h.shell.monitor.borrow().len(), 1);
        w.set_show_traffic(true);
        w.set_traffic_mode(1);
        w.invoke_traffic_changed();
        assert_eq!(w.get_traffic_rows().row_count(), 2);
        w.set_proto_filter(2);
        w.invoke_traffic_changed();
        assert_eq!(w.get_traffic_rows().row_data(0).unwrap().via, "Личный");
        w.set_proto_filter(0);
        w.set_traffic_mode(2);
        w.set_exit_filter("Работа".into());
        w.set_traffic_selected("a".into());
        w.invoke_traffic_changed();
        assert_eq!(w.get_traffic_rows().row_count(), 1);
        assert!(w.get_connection_detail().contains("198.18.1.1"));
        assert!(w.get_connection_mismatch());
        let noise = LogEvent {
            title: "Сеанс 1 · WFP · drop".into(),
            ..Default::default()
        };
        assert!(!monitor::main_event(&noise));
        assert!(monitor::main_event(&LogEvent {
            level: LogLevel::Error,
            ..noise
        }));
        h.reply("poll", json!({"unavailable":true}));
        assert!(!w.get_monitor_ready());
    }

    #[test]
    fn diagnostic_monitor_separates_dns_domains_and_repeats_by_lane() {
        let mut state = traffic_state(false, true, json!([]));
        state["engine_monitor"] = json!(true);
        state["monitor"] = json!({
            "sample":{"generation":"first","stamp":1000,"valid":true,
                "lanes":[{"name":"Работа","failed":7},{"name":"Личный","failed":2}]},
            "listening":true,
            "problems":[{"lane":"Работа","reason":"DNS · нет IP-адреса","count":7}],
            "dns_issues":[
                {"lane":"Работа","reason":"DNS · нет IP-адреса","count":7,"domains":2,"repeats":4,"unattributed":1,"by_domain":"2:4,1:2"},
                {"lane":"Личный","reason":"DNS · NODATA","count":2,"domains":1,"repeats":1,"unattributed":0}
            ]
        });
        let h = Harness::new(state.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.reply("poll", json!({"state":state}));
        let groups = w.get_session_issues();
        assert_eq!(groups.row_count(), 2);
        assert_eq!(groups.row_data(0).unwrap().level, LogLevel::Warning);
        assert_eq!(groups.row_data(1).unwrap().level, LogLevel::Info);
        assert_eq!(w.get_failed_count(), 9);
        assert_eq!(
            w.get_problems().row_data(0).unwrap().title,
            "Не удалось получить IP-адрес для подключения"
        );
        h.reply("poll", json!({"state":state}));
        assert!(groups == w.get_session_issues());
        for (windows, width, height) in [(true, 740., 520.), (false, 1050., 650.)] {
            w.set_on_windows(windows);
            h.resize(slint::LogicalSize::new(width, height));
            button(w, "Сбои · Работа").invoke_accessible_default_action();
            settle();
            assert_inside_window(
                w,
                element(
                    w,
                    "Попытки по доменам с повторами · №2 ×4 · №1 ×2",
                    AccessibleRole::Text,
                ),
            );
            let totals = "Уникальных доменов 2 · Повторов 4 · Без учёта 1";
            assert_inside_window(w, element(w, totals, AccessibleRole::Text));
            assert!(!exists(w, "Личный · DNS · NODATA", AccessibleRole::Text));
            button(w, "Все направления").invoke_accessible_default_action();
            settle();
            assert!(exists(w, "Личный · DNS · NODATA", AccessibleRole::Text));
            assert!(exists(
                w,
                "Уникальных доменов 1 · Повторов 1",
                AccessibleRole::Text
            ));
            button(w, "Недавние сбои").invoke_accessible_default_action();
            settle();
            button(w, "К графику").invoke_accessible_default_action();
            settle();
        }
        // A new warning can arrive between two chart samples.
        state["monitor"]["dns_issues"][0]["count"] = json!(8);
        state["monitor"]["dns_issues"][0]["repeats"] = json!(5);
        h.reply("poll", json!({"state":state}));
        assert_eq!(w.get_failed_count(), 10);
        assert_eq!(w.get_lanes().row_data(0).unwrap().failed, "8");
        assert!(
            w.get_session_issues()
                .row_data(0)
                .unwrap()
                .totals
                .contains("Повторов 5")
        );
        state["monitor"]["sample"]["generation"] = json!("next");
        state["monitor"]
            .as_object_mut()
            .unwrap()
            .remove("dns_issues");
        h.reply("poll", json!({"state":state}));
        assert!(
            w.get_session_issues()
                .iter()
                .all(|p| p.domains.is_empty() && p.totals.is_empty())
        );
    }

    #[test]
    fn diagnostic_monitor_counts_survive_cleared_traffic_without_names() {
        let mut state = traffic_state(false, true, json!([]));
        state["engine_monitor"] = json!(true);
        state["monitor"] = json!({
            "sample":{"generation":"first","stamp":1000,"valid":true,
                "lanes":[{"name":"Напрямую","failed":11},{"name":"Личный","failed":16}]},
            "listening":false,"problems":[],
            "dns_issues":[
                {"lane":"Напрямую","reason":"DNS · нет IP-адреса","count":10,"domains":1,"repeats":9,"unattributed":0,"by_domain":"1:10"},
                {"lane":"Личный","reason":"DNS · NXDOMAIN","count":16,"domains":3,"repeats":13,"unattributed":0}
            ],
            "other_issues":[{"lane":"Напрямую","reason":"Нет ответа","count":1}]
        });
        let h = Harness::new(state.clone());
        let w = &h.window;
        w.show().unwrap();
        h.resize(MIN_WINDOW);
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.reply("poll", json!({"state":state}));
        w.set_monitoring(false);
        h.reply("clear_traffic", json!({"state":state}));
        assert_eq!(w.get_failed_count(), 27);
        assert_eq!(w.get_session_issues().row_count(), 3);
        assert_eq!(w.get_lanes().row_data(0).unwrap().level, LogLevel::Warning);
        assert_eq!(w.get_lanes().row_data(1).unwrap().level, LogLevel::Info);
        button(w, "Сбои · Напрямую").invoke_accessible_default_action();
        settle();
        assert_inside_window(w, element(w, "Напрямую · Нет ответа", AccessibleRole::Text));
        assert!(exists(
            w,
            "Попытки по доменам с повторами · №1 ×10",
            AccessibleRole::Text
        ));
        assert!(!exists(w, "Личный · DNS · NXDOMAIN", AccessibleRole::Text));
        assert!(!exists(w, "Недавние сбои", AccessibleRole::Button));
        assert!(!exists(
            w,
            "Нет недавних записей о сбоях",
            AccessibleRole::Text
        ));
        button(w, "К графику").invoke_accessible_default_action();
        settle();
        button(w, "Сбои · Личный").invoke_accessible_default_action();
        settle();
        assert!(exists(w, "Личный · DNS · NXDOMAIN", AccessibleRole::Text));
        assert!(!w.get_watching_traffic());
        // The Mac sends its anonymous non-DNS totals in problems. They must
        // survive a redraw of the frozen graph after traffic is cleared.
        state["monitor"]["problems"] = state["monitor"]["other_issues"].take();
        state["monitor"]
            .as_object_mut()
            .unwrap()
            .remove("other_issues");
        w.set_monitoring(true);
        h.reply("poll", json!({"state":state}));
        w.set_monitoring(false);
        h.reply("clear_traffic", json!({"state":state}));
        w.invoke_monitor_changed();
        assert!(
            w.get_session_issues()
                .iter()
                .any(|p| p.title == "Нет ответа" && p.count == 1)
        );
        assert_eq!(w.get_problems().row_count(), 0);
    }

    #[test]
    fn diagnostic_monitor_reuses_unchanged_models() {
        let mut state = traffic_state(true, true, json!([]));
        state["engine_monitor"] = json!(true);
        state["monitor"] = json!({
            "sample":{"generation":"first","stamp":1000,"valid":true,"down":125000,
                "lanes":[{"name":"Работа","active":1}]},
            "listening":true,"problems":[{"lane":"Работа","reason":"DNS","count":1}]
        });
        let h = Harness::new(state.clone());
        let w = &h.window;
        w.show().unwrap();
        w.set_page(4);
        w.set_show_monitor(true);
        w.set_monitoring(true);
        h.reply("poll", json!({"state":state}));
        let speeds = w.get_speeds();
        let ticks = w.get_scale_ticks();
        let lanes = w.get_lanes();
        let problems = w.get_problems();
        assert_eq!(speeds.row_count(), 30);
        h.reply("poll", json!({"state":state}));
        assert!(speeds == w.get_speeds());
        assert!(ticks == w.get_scale_ticks());
        assert!(lanes == w.get_lanes());
        assert!(problems == w.get_problems());
        state["monitor"]["problems"][0]["count"] = json!(2);
        h.reply("poll", json!({"state":state}));
        assert_eq!(w.get_problems().row_data(0).unwrap().count, 2);
        assert!(speeds == w.get_speeds());
        w.set_show_traffic(true);
        settle();
        state["monitor"]["sample"]["stamp"] = json!(3000);
        state["monitor"]["sample"]["down"] = json!(0);
        h.reply("poll", json!({"state":state}));
        assert_eq!(h.shell.monitor.borrow().len(), 2);
        assert!(!speeds.row_data(28).unwrap().measured);
        w.set_show_traffic(false);
        settle();
        assert!(speeds == w.get_speeds());
        assert!(speeds.row_data(28).unwrap().measured);
        assert_eq!(w.get_rate_down(), "0 Кбит/с");
        state["monitor"] = Value::Null;
        h.reply("poll", json!({"state":state}));
        assert!(speeds == w.get_speeds() && !w.get_monitor_fresh());
        state["monitor"] = json!({"sample":null});
        h.reply("poll", json!({"state":state}));
        assert!(speeds == w.get_speeds());
        state["running"] = json!(false);
        h.reply("poll", json!({"state":state}));
        let empty = w.get_speeds();
        assert_eq!(empty.row_count(), 0);
        h.reply("poll", json!({"state":state}));
        assert!(empty == w.get_speeds());
    }

    #[test]
    fn traffic_selection_keeps_the_table_and_updates_details() {
        let entry = traffic_entry("a", 1., "Mail", "192.0.2.1", "Работа");
        let h = Harness::new(traffic_state(true, true, json!([entry])));
        let w = &h.window;
        w.set_page(4);
        w.set_show_traffic(true);
        settle();
        let rows = w.get_traffic_rows();
        w.set_traffic_selected("a".into());
        settle();
        assert!(w.get_connection_detail().contains("192.0.2.1"));
        assert!(rows == w.get_traffic_rows());
        w.set_traffic_query("absent".into());
        w.invoke_traffic_changed();
        assert!(w.get_connection_detail().is_empty());
        assert_eq!(w.get_traffic_rows().row_count(), 0);
    }

    #[test]
    fn the_traffic_table_searches_sorts_and_reads_like_the_mac() {
        let mut entries = vec![
            traffic_entry("1", 3.0, "Safari", "17.253.144.10", "Работа"),
            traffic_entry("2", 2.0, "Chrome", "142.250.1.1", "Напрямую (Ethernet)"),
            traffic_entry(
                "3",
                1.0,
                "Telegram",
                "149.154.167.50",
                "Чужой туннель (OpenVPN TAP)",
            ),
        ];
        entries[0]["name"] = json!("apple.com");
        entries[0]["name_source"] = json!("dns");
        entries[1]["name"] = json!("lhr25s.1e100.net");
        entries[1]["name_source"] = json!("reverse");
        entries[1]["early"] = json!("before_tunnel");
        let harness = Harness::new(traffic_state(true, true, json!(entries)));
        let window = &harness.window;
        window.set_page(4);
        window.set_show_traffic(true);
        settle();
        assert!(exists(
            window,
            "Записывать соединения",
            AccessibleRole::Switch
        ));
        assert_eq!(
            traffic_column(window, |row| row.destination.clone()),
            ["apple.com", "lhr25s.1e100.net", "149.154.167.50"],
            "newest first, as they came"
        );
        let rows: Vec<TrafficRow> = window.get_traffic_rows().iter().collect();
        assert_eq!(
            (rows[0].marker, rows[1].marker, rows[2].marker),
            (0, -1, -2)
        );
        assert!(rows[1].reverse && !rows[0].reverse);
        assert_eq!(rows[1].via, "Напрямую");
        assert!(rows[1].via_help.contains("Открыто до VPN"));
        assert!(!exists(window, "· до VPN", AccessibleRole::Text));
        assert_eq!(rows[1].detail, "TCP 443");
        assert_eq!(
            rows[2].destination_help,
            "149.154.167.50\nИмя неизвестно: DNS-запрос прошёл мимо Коммутатора"
        );
        assert_eq!(rows[2].host, "149.154.167.50");

        field(window, "Сайт, адрес или приложение").set_accessible_value("missing");
        settle();
        assert!(exists(window, "Совпадений нет", AccessibleRole::Text));
        assert!(
            window.get_can_clear_traffic(),
            "clearing applies to unfiltered traffic"
        );
        field(window, "Сайт, адрес или приложение").set_accessible_value("CHROME");
        settle();
        assert_eq!(traffic_column(window, |row| row.app.clone()), ["Chrome"]);
        field(window, "Сайт, адрес или приложение").set_accessible_value("чужой");
        settle();
        assert_eq!(traffic_column(window, |row| row.app.clone()), ["Telegram"]);
        field(window, "Сайт, адрес или приложение").set_accessible_value("");
        settle();

        element(window, "Приложение", AccessibleRole::Button).invoke_accessible_default_action();
        settle();
        assert_eq!(
            traffic_column(window, |row| row.app.clone()),
            ["Chrome", "Safari", "Telegram"]
        );
        element(window, "Приложение", AccessibleRole::Button).invoke_accessible_default_action();
        settle();
        assert_eq!(
            traffic_column(window, |row| row.app.clone()),
            ["Telegram", "Safari", "Chrome"]
        );
        element(window, "Время", AccessibleRole::Button).invoke_accessible_default_action();
        settle();
        assert_eq!(
            traffic_column(window, |row| row.app.clone()),
            ["Telegram", "Chrome", "Safari"]
        );

        // New connections keep the search and the order.
        let mut more = entries.clone();
        more.insert(0, traffic_entry("4", 4.0, "Mail", "10.0.0.1", "Работа"));
        harness.reply(
            "poll",
            json!({"state": traffic_state(true, true, json!(more))}),
        );
        assert_eq!(
            traffic_column(window, |row| row.app.clone())
                .last()
                .unwrap(),
            "Mail"
        );
    }

    #[test]
    fn traffic_aligns_ports_and_keeps_direction_colors_when_filtered() {
        let mut entries = vec![
            traffic_entry("1", 3., "Mail", "mail.example.org", "Личный"),
            traffic_entry("2", 2., "Browser", "192.0.2.1", "Работа (офис)"),
            traffic_entry("3", 1., "Music", "192.0.2.2", "Напрямую (Wi-Fi 2)"),
        ];
        entries[0]["port"] = json!("993");
        entries[2]["port"] = json!("5228");
        entries[2]["early"] = json!("before_recording");
        let mut snapshot = traffic_state(true, true, json!(entries));
        snapshot["routes"] = json!([
            route("work", "Работа (офис)", true, ""),
            route("personal", "Личный", true, "")
        ]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_page(4);
        window.set_show_traffic(true);
        let rows: Vec<_> = window.get_traffic_rows().iter().collect();
        assert_eq!((rows[0].marker, rows[1].marker, rows[2].marker), (1, 0, -1));
        assert_eq!(rows[1].via, "Работа (офис)");
        assert_eq!(rows[2].via, "Напрямую");
        assert!(rows[2].via_help.contains("Wi-Fi 2"));
        assert!(rows[2].via_help.contains("до начала записи"));
        for size in [
            MIN_WINDOW,
            slint::LogicalSize::new(929., 650.),
            slint::LogicalSize::new(930., 650.),
            DEFAULT_WINDOW,
        ] {
            harness.resize(size);
            let text = |s| element(window, s, AccessibleRole::Text);
            assert!(!exists(window, "· до записи", AccessibleRole::Text));
            assert!(!exists(window, "· было открыто", AccessibleRole::Text));
            let port = text("TCP 993").absolute_position();
            let address = text("mail.example.org").absolute_position();
            assert_eq!(port.x, text("TCP 443").absolute_position().x);
            assert_eq!(address.x, button(window, "Куда").absolute_position().x);
            if size.width < 930. {
                assert!(port.y > address.y);
            } else {
                assert_eq!(port.y, address.y);
                assert!(port.x > address.x);
                assert_eq!(port.x, button(window, "Порт").absolute_position().x);
                if size != DEFAULT_WINDOW {
                    continue;
                }
                button(window, "Порт").invoke_accessible_default_action();
                settle();
                assert_eq!(
                    traffic_column(window, |r| r.detail.clone()),
                    ["TCP 443", "TCP 993", "TCP 5228"]
                );
            }
        }
        harness.resize(MIN_WINDOW);
        assert_eq!(window.get_traffic_sort_column(), 4);
        assert_inside_window(window, button(window, "Порт"));
        button(window, "Порт").invoke_accessible_default_action();
        settle();
        assert_eq!(
            traffic_column(window, |r| r.detail.clone()),
            ["TCP 5228", "TCP 993", "TCP 443"]
        );
        button(window, "Через").invoke_accessible_default_action();
        field(window, "Сайт, адрес или приложение").set_accessible_value("Mail");
        settle();
        assert_eq!(window.get_traffic_rows().row_data(0).unwrap().marker, 1);
        field(window, "Сайт, адрес или приложение").set_accessible_value("Wi-Fi");
        settle();
        assert_eq!(traffic_column(window, |r| r.via.clone()), ["Напрямую"]);
    }

    #[test]
    fn traffic_keeps_ipv6_addresses_intact_alongside_ipv4() {
        let entries = json!([
            traffic_entry("6", 2.0, "Mail", "2001:db8::9", "Работа"),
            traffic_entry("4", 1.0, "Safari", "192.0.2.8", "Напрямую (Ethernet)")
        ]);
        let harness = Harness::new(traffic_state(true, true, entries));
        let window = &harness.window;
        window.set_page(4);
        window.set_show_traffic(true);
        settle();

        element(window, "Куда", AccessibleRole::Button).invoke_accessible_default_action();
        settle();
        assert_eq!(
            traffic_column(window, |row| row.destination.clone()),
            ["192.0.2.8", "2001:db8::9"]
        );
        for (query, address) in [("DB8::9", "2001:db8::9"), ("192.0.", "192.0.2.8")] {
            field(window, "Сайт, адрес или приложение").set_accessible_value(query);
            settle();
            let rows = window.get_traffic_rows();
            assert_eq!(rows.row_count(), 1);
            window.invoke_copy_text(rows.row_data(0).unwrap().host);
            assert_eq!(
                harness.next_request(),
                json!({"op":"copy_text","text":address})
            );
        }
        harness.clear_traffic_from_menu();
        assert_eq!(harness.next_request(), json!({"op":"clear_traffic"}));
        harness.reply(
            "clear_traffic",
            json!({"state": traffic_state(true, true, json!([]))}),
        );
        assert_eq!(window.get_traffic_count(), 0);
        assert_eq!(window.get_traffic_rows().row_count(), 0);
    }

    #[test]
    fn a_connection_goes_into_a_direction_or_the_clipboard_and_the_draft_stays() {
        let entries = json!([traffic_entry(
            "1",
            1.0,
            "Safari",
            "17.253.144.10",
            "Напрямую (Ethernet)"
        )]);
        let mut snapshot = traffic_state(true, true, entries);
        snapshot["routes"] = json!([
            route("work", "Работа", true, "corp.example"),
            route("home", "Дом", true, "")
        ]);
        snapshot["fallback"] = json!("home");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_page(4);
        window.set_show_traffic(true);
        settle();
        // An edit waiting in the routes editor.
        let mut edited = harness.draft()[1].clone();
        edited.name = "Дом и дача".into();
        harness.shell.draft.set_row_data(1, edited);
        window.set_dirty(true);

        window.invoke_add_traffic_rule("work".into(), "apple.com".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"add_site_rule","id":"work","text":"apple.com"})
        );
        harness.reply(
            "add_site_rule",
            json!({"site_rule": {"id": "work", "host": "apple.com"}}),
        );
        let draft = harness.draft();
        assert_eq!(draft[0].rules, "corp.example\napple.com");
        assert_eq!(draft[1].name, "Дом и дача", "the waiting edit stays");

        window.invoke_copy_text("17.253.144.10".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"copy_text","text":"17.253.144.10"})
        );
        harness.clear_traffic_from_menu();
        assert_eq!(harness.next_request(), json!({"op":"clear_traffic"}));
    }

    fn general_state() -> Value {
        let mut settings = state(false, json!([]));
        settings["login_supported"] = json!(true);
        settings["tray_visible"] = json!(true);
        settings["subscription_agent_supported"] = json!(true);
        settings["subscription_agent"] = json!("");
        settings["default_user_agent"] = json!("VPNRouter/1.2");
        settings["version"] = json!("1.2.3");
        settings["uninstall_supported"] = json!(true);
        settings
    }

    #[test]
    fn general_settings_read_and_bind_like_the_mac() {
        let harness = Harness::new(general_state());
        let window = &harness.window;
        // Tall enough for both folds open: rows outside the page's view are not in the tree.
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 2400.0));
        window.set_page(3);
        settle();
        for gone in [
            "Запуск и значок приложения",
            "Окно можно закрыть и открыть из системного значка.",
        ] {
            assert!(!exists(window, gone, AccessibleRole::Text), "{gone}");
        }
        assert!(!exists(
            window,
            "Системный компонент…",
            AccessibleRole::Button
        ));
        assert!(exists(window, "Версия 1.2.3", AccessibleRole::Text));
        assert!(!exists(
            window,
            "Без этого после перезагрузки Windows VPN выключен, пока вы не откроете приложение",
            AccessibleRole::Text
        ));

        switch(window, "Открывать при входе в Windows").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_login","enabled":true})
        );
        harness.reply("set_login", json!({"state": general_state()}));
        switch(window, "Показывать в области уведомлений").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_tray","enabled":false})
        );
        harness.reply("set_tray", json!({"state": general_state()}));

        // One User-Agent for every subscription, applied with the button or Enter.
        assert!(exists(
            window,
            "После применения обновятся все подписки.",
            AccessibleRole::Text
        ));
        assert_eq!(
            field(window, "User-Agent")
                .accessible_description()
                .unwrap(),
            "Если поле пустое, используется VPNRouter/1.2."
        );
        let apply = button(window, "Применить");
        assert_eq!(apply.accessible_enabled(), Some(false));
        field(window, "User-Agent").set_accessible_value("  ");
        settle();
        assert_eq!(
            apply.accessible_enabled(),
            Some(false),
            "blank is the default already"
        );
        field(window, "User-Agent").set_accessible_value(" Happ/1.0 ");
        settle();
        apply.invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_subscription_agent","text":"Happ/1.0"})
        );
        let mut agent = general_state();
        agent["subscription_agent"] = json!("Happ/1.0");
        harness.reply("set_subscription_agent", json!({ "state": agent }));
        field(window, "User-Agent").set_accessible_value("Happ/2.0");
        settle();
        field(window, "User-Agent").mock_single_click(slint::platform::PointerEventButton::Left);
        window.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Return.into(),
        });
        window.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::Return.into(),
        });
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_subscription_agent","text":"Happ/2.0"})
        );
        harness.reply("set_subscription_agent", json!({ "state": agent }));

        // The explanations belong to Help, with the current service mode preserved.
        assert!(!exists(
            window,
            "Как работают правила",
            AccessibleRole::Button
        ));
        window.invoke_show_help("routing".into());
        settle();
        let rules = window.get_help_results().row_data(2).unwrap();
        assert!(rules.note.contains("через его туннель"));
        assert!(exists(window, &rules.note, AccessibleRole::Text));
        assert!(
            rules
                .lines
                .iter()
                .any(|line| line.contains("Данные OpenVPN")
                    && exists(window, &line, AccessibleRole::Text))
        );
        button(window, "Вернуться в «Общие»").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_page(), 3);

        button(window, "Удалить Коммутатор…").invoke_accessible_default_action();
        settle();
        assert!(harness.sent.try_recv().is_err());
        in_sheet(window, "Удалить", AccessibleRole::Button).invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"manage","task":"uninstall","confirmed":true})
        );
        assert!(!exists(
            window,
            "Вместе с приложением удалятся профили, настройки и системный компонент. Сеть вернётся в состояние до установки.",
            AccessibleRole::Text
        ));
        harness.reply("manage", json!({"state": state(false, json!([]))}));
        assert!(
            !exists(window, "Удалить Коммутатор…", AccessibleRole::Button),
            "only where the platform removes itself"
        );
        assert!(!exists(
            window,
            "Показывать в области уведомлений",
            AccessibleRole::Switch
        ));
    }

    #[test]
    fn release_notes_scroll_in_the_small_window_with_close_always_visible() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        window.invoke_release_notes();
        assert_eq!(harness.next_request(), json!({"op":"release_notes"}));
        let text = "Исправлен импорт.\n".repeat(300) + "Конец";
        harness.reply(
            "release_notes",
            json!({"release_notes":{"version":"2.1.0","text":text}}),
        );
        assert!(window.get_dialog_open());
        assert_eq!(window.get_dialog_title(), "Что нового в версии 2.1.0");
        let body = in_sheet(window, &text, AccessibleRole::Text);
        let top = body.absolute_position().y;
        let close = in_sheet(window, "Закрыть", AccessibleRole::Button);
        let footer = close.absolute_position();
        assert_inside_window(window, close);
        window
            .window()
            .dispatch_event(WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(370., 260.),
                delta_x: 0.,
                delta_y: -300.,
            });
        settle();
        assert!(
            body.absolute_position().y < top,
            "body {:?} {:?} top {top} footer {footer:?}",
            body.absolute_position(),
            body.size()
        );
        let close = in_sheet(window, "Закрыть", AccessibleRole::Button);
        assert_eq!(close.absolute_position(), footer);
        close.invoke_accessible_default_action();
        assert!(!window.get_dialog_open());
        window.invoke_release_notes();
        harness.reply(
            "release_notes",
            json!({"release_notes":{"version":"2.1.1","text":""}}),
        );
        assert!(exists(window, "Описания нет.", AccessibleRole::Text));
    }

    #[test]
    fn uninstall_and_update_install_cancel_by_default_and_return_focus() {
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            for uninstall in [true, false] {
                for key in [Key::Return, Key::Escape] {
                    let mut settings = general_state();
                    settings["update"] = json!({"can_install":true,"version":"2.0"});
                    let harness = Harness::new(settings);
                    let window = &harness.window;
                    harness.resize(size);
                    element(window, "Общие", AccessibleRole::ListItem)
                        .mock_single_click(slint::platform::PointerEventButton::Left);
                    settle();
                    let (title, action) = if uninstall {
                        window.invoke_manage("uninstall".into());
                        ("Удалить Коммутатор?", "Удалить")
                    } else {
                        window.invoke_update_install();
                        assert_eq!(harness.next_request()["op"], "update_install");
                        harness.reply(
                            "update_install",
                            json!({
                                "update":{"can_install":true,"version":"2.0"},
                                "confirm_update":"token"
                            }),
                        );
                        ("Выключить VPN и обновить?", "Выключить VPN и обновить")
                    };
                    settle();
                    assert!(window.get_dialog_open(), "{title}");
                    assert_eq!(window.get_dialog_title(), title);
                    let card = element(window, title, AccessibleRole::Groupbox);
                    let center = card.absolute_position().y + card.size().height / 2.;
                    assert!(
                        (center - size.height / 2.).abs() <= 1.,
                        "center {center} at {size:?}"
                    );
                    let warning = if uninstall {
                        for item in [
                            "профили VPN",
                            "сохранённые пароли",
                            "настройки",
                            "правила маршрутизации",
                        ] {
                            assert!(window.get_dialog_text().contains(item));
                        }
                        "VPN отключится. Отменить удаление после запуска нельзя."
                    } else {
                        "Пока идёт обновление, трафик пойдёт без VPN. Обычно это занимает до минуты."
                    };
                    assert_inside_window(window, in_sheet(window, warning, AccessibleRole::Text));
                    for label in [action, "Отмена"] {
                        assert_inside_window(
                            window,
                            in_sheet(window, label, AccessibleRole::Button),
                        );
                    }
                    harness.press_key(key);
                    assert!(!window.get_dialog_open());
                    assert!(harness.sent.try_recv().is_err());
                    // General is pinned at the bottom of the Windows rail.
                    harness.press_key(if window.get_on_windows() {
                        Key::UpArrow
                    } else {
                        Key::DownArrow
                    });
                    let neighbor = if window.get_on_windows() {
                        help::PAGE
                    } else {
                        4
                    };
                    assert_eq!(window.get_page(), neighbor, "focus returns to navigation");
                }
            }
        }
    }

    #[test]
    fn update_install_uses_the_clients_confirmation_once_for_the_same_package() {
        let mut settings = general_state();
        settings["update"] = json!({"can_install":true,"version":"2.0"});
        let harness = Harness::new(settings.clone());
        let window = &harness.window;
        for changed in [false, true] {
            window.invoke_update_install();
            assert_eq!(
                harness.next_request(),
                json!({"op":"update_install","version":"2.0"})
            );
            harness.reply(
                "update_install",
                json!({"update":settings["update"],"confirm_update":"token"}),
            );
            if changed {
                settings["update"]["version"] = json!("2.1");
                harness.reply("poll", json!({"state":settings}));
            }
            in_sheet(window, "Выключить VPN и обновить", AccessibleRole::Button)
                .invoke_accessible_default_action();
            if !changed {
                assert_eq!(
                    harness.next_request(),
                    json!({"op":"update_install","version":"2.0","confirmation":"token"})
                );
                assert_eq!(
                    harness.reply(
                        "update_install",
                        json!({"quit":false,"update":settings["update"]})
                    ),
                    Next::Nothing
                );
            }
            assert!(harness.sent.try_recv().is_err());
        }
    }

    fn update_with_edits() -> Harness {
        let mut settings = state(true, json!([route("work", "Работа", true, "work.example")]));
        settings["update"] = json!({"can_install":true,"version":"2.0"});
        let harness = Harness::new(settings);
        harness.open_routes(0);
        field(&harness.window, "Правила").set_accessible_value("edited.example");
        settle();
        harness
    }

    #[test]
    fn update_install_cancel_keeps_the_draft_and_the_download() {
        let harness = update_with_edits();
        let window = &harness.window;
        window.invoke_update_install();
        harness.assert_dialog(ask_about_edits());
        window.invoke_dialog_chosen(2);
        assert!(!window.get_dialog_open());
        assert!(window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "edited.example");
        assert_eq!(window.get_update_phase(), "ready");
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn update_install_waits_for_the_save_reply_and_runs_once() {
        let harness = update_with_edits();
        let window = &harness.window;
        window.invoke_update_install();
        window.invoke_dialog_chosen(0);
        let (number, save) = harness.numbered_request();
        assert_eq!(save["op"], "save_routes");
        assert_eq!(save["routes"][0]["rules"], "edited.example");
        window.invoke_update_install();
        element(window, "Обзор", AccessibleRole::ListItem).invoke_accessible_default_action();
        assert!(harness.sent.try_recv().is_err());
        assert!(!window.get_dialog_open());
        assert_eq!(window.get_update_phase(), "ready");

        let saved = state(
            true,
            json!([route("work", "Работа", true, "edited.example")]),
        );
        let next = harness.reply_to(number, json!({"state":saved}));
        assert!(!window.get_dirty());
        assert_eq!(
            next,
            Next::Send(json!({"op":"update_install","version":"2.0"}))
        );
        follow(next, window, &harness.commands);
        assert_eq!(
            harness.next_request(),
            json!({"op":"update_install","version":"2.0"})
        );
        assert_eq!(window.get_update_phase(), "installing");
        window.invoke_update_install();
        assert!(harness.sent.try_recv().is_err());
        assert_eq!(
            harness.reply("update_install", json!({"quit":true})),
            Next::Quit
        );
    }

    #[test]
    fn update_install_stops_on_save_error_even_if_the_user_applies_later() {
        let harness = update_with_edits();
        let window = &harness.window;
        window.invoke_update_install();
        window.invoke_dialog_chosen(0);
        assert_eq!(harness.next_request()["op"], "save_routes");
        harness.reply("save_routes", json!({"error":"Отказ"}));
        harness.assert_dialog(ask("Ошибка", "Отказ", &["OK"], false));
        window.invoke_dialog_chosen(0);
        assert!(window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "edited.example");
        assert_eq!(window.get_update_phase(), "ready");

        window.invoke_save_routes();
        assert_eq!(harness.next_request()["op"], "save_routes");
        let saved = state(
            true,
            json!([route("work", "Работа", true, "edited.example")]),
        );
        assert_eq!(
            harness.reply("save_routes", json!({"state":saved})),
            Next::Nothing
        );
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn update_install_discards_only_on_request_and_allows_retry_after_denied_elevation() {
        let harness = update_with_edits();
        let window = &harness.window;
        window.invoke_update_install();
        window.invoke_dialog_chosen(1);
        assert_eq!(
            harness.next_request(),
            json!({"op":"update_install","version":"2.0"})
        );
        assert!(!window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "work.example");
        assert_eq!(
            harness.reply(
                "update_install",
                json!({
                    "quit": false,
                    "update": {"message":"Установка отменена.", "can_install":true, "version":"2.0"}
                })
            ),
            Next::Nothing
        );
        assert!(window.get_running());
        assert_eq!(window.get_update_phase(), "ready");
        assert!(harness.sent.try_recv().is_err());
        window.invoke_update_install();
        assert_eq!(
            harness.next_request(),
            json!({"op":"update_install","version":"2.0"})
        );
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn an_update_shows_in_the_title_bar_like_update_control() {
        let mut settings = general_state();
        settings["update"] = json!({"phase": "available", "version": "2.0", "notes": true});
        let harness = Harness::new(settings.clone());
        let window = &harness.window;
        window.set_page(3);
        settle();
        assert!(exists(
            window,
            "Доступна версия 2.0",
            AccessibleRole::Button
        ));
        assert!(
            exists(window, "Доступна версия 2.0", AccessibleRole::Text),
            "in «Обновления» too"
        );
        assert_eq!(harness.tray.get_update(), "Доступна версия 2.0");

        window.invoke_update_download();
        assert_eq!(harness.next_request(), json!({"op":"update_download"}));
        assert!(exists(window, "Скачивается 2.0…", AccessibleRole::Text));
        assert_eq!(
            button(window, "Проверить сейчас").accessible_enabled(),
            Some(false)
        );
        assert!(exists(
            window,
            "Скачивается 2.0…",
            AccessibleRole::ProgressIndicator
        ));

        settings["update"] = json!({"phase": "ready", "version": "2.0", "notes": true});
        harness.reply("update_download", json!({ "state": settings }));
        let ready = button(window, "Обновление 2.0 скачано");
        assert!(exists(
            window,
            "Обновление 2.0 скачано",
            AccessibleRole::Text
        ));
        assert_eq!(
            ready.accessible_description().as_deref(),
            Some("VPN выключится на время обновления, Коммутатор перезапустится")
        );
        window.invoke_release_notes();
        assert_eq!(harness.next_request(), json!({"op":"release_notes"}));
        harness.reply("release_notes", json!({}));
        window.invoke_update_install();
        assert_eq!(
            harness.next_request(),
            json!({"op":"update_install","version":"2.0"})
        );
        assert!(exists(
            window,
            "Устанавливается 2.0…",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply("poll", json!({"state":settings}));
        assert_eq!(window.get_update_title(), "Устанавливается 2.0…");
        assert_eq!(
            button(window, "Проверить сейчас").accessible_enabled(),
            Some(false)
        );
        window.invoke_update_check();
        assert!(harness.sent.try_recv().is_err());

        // The Windows client says what can be done next instead of a phase.
        harness.reply(
            "update_install",
            json!({"update": {"message": "Установка отменена.", "can_download": false, "can_install": true, "version": "2.0"}}),
        );
        assert!(exists(
            window,
            "Обновление 2.0 скачано",
            AccessibleRole::Button
        ));

        button(window, "Проверить сейчас").invoke_accessible_default_action();
        assert_eq!(harness.next_request(), json!({"op":"update_check"}));
        assert!(exists(
            window,
            "Проверка обновлений",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply(
            "update_check",
            json!({"update": {"message": "Установлена последняя версия", "can_download": false, "can_install": false}}),
        );
        assert!(exists(
            window,
            "Установлена последняя версия",
            AccessibleRole::Text
        ));
        assert!(!exists(
            window,
            "Обновление 2.0 скачано",
            AccessibleRole::Button
        ));
        assert_eq!(harness.tray.get_update(), "");
    }

    #[test]
    fn overview_switch_turns_off_vpn_when_cleanup_is_required() {
        let mut cleanup = state(true, json!([]));
        cleanup["phase"] = json!("cleanup");
        let harness = Harness::new(cleanup);
        let window = &harness.window;
        assert_eq!(window.get_status(), "Нужно восстановление");
        let vpn = switch(window, "Маршрутизация VPN");
        assert_eq!(vpn.accessible_enabled(), Some(true));
        vpn.invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_routing","enabled":false})
        );
        harness.reply("set_routing", json!({"state": state(false, json!([]))}));
        assert!(!window.get_running());
    }

    #[test]
    fn sidebar_transition_keeps_the_mark_aligned_without_moving_the_switch() {
        let mut starting = state(true, json!([]));
        let harness = Harness::new(starting.clone());
        harness.resize(DEFAULT_WINDOW);
        let window = &harness.window;
        let vpn = switch(window, "Маршрутизация VPN");
        let initial = vpn.absolute_position();
        starting["phase"] = json!("starting");
        harness.reply("poll", json!({"state": starting}));
        assert_eq!(window.get_icon_state(), TrayState::Transition);
        let mark = element(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator,
        );
        assert_eq!(vpn.absolute_position(), initial);
        assert_inside_window(
            window,
            element(window, "Подключается", AccessibleRole::Text),
        );
        assert!(mark.absolute_position().x < vpn.absolute_position().x);
        assert_inside_window(window, vpn.clone());
        let center = |item: &ElementHandle| item.absolute_position().y + item.size().height / 2.0;
        assert_eq!(mark.size(), slint::LogicalSize::new(16., 16.));
        assert!(
            (center(&mark) - center(&vpn)).abs() <= 1.,
            "mark center {}, switch center {}",
            center(&mark),
            center(&vpn)
        );
    }

    #[test]
    fn sidebar_manual_choice_survives_the_automatic_breakpoint() {
        let harness = Harness::new(fixed_snapshot());
        let window = &harness.window;
        window.set_on_windows(true);
        let rail = element(window, "Разделы", AccessibleRole::List);
        harness.resize(MIN_WINDOW);
        let compact = rail.size().width;
        harness.resize(DEFAULT_WINDOW);
        let full = rail.size().width;
        assert!(compact < full);
        harness.resize(MIN_WINDOW);
        button(window, "Развернуть разделы").invoke_accessible_default_action();
        settle();
        assert_eq!(rail.size().width, full);
        harness.resize(DEFAULT_WINDOW);
        assert_eq!(rail.size().width, full);
        button(window, "Свернуть разделы").invoke_accessible_default_action();
        settle();
        assert_eq!(rail.size().width, compact);
        harness.resize(MIN_WINDOW);
        assert_eq!(rail.size().width, compact);
    }

    #[test]
    fn mac_pending_power_and_recording_follow_confirmed_snapshots() {
        let h = Harness::new(fixed_snapshot());
        let w = &h.window;
        w.set_on_windows(false);
        for (running, phase, result) in [
            (true, "starting", "waiting"),
            (false, "stopping", "stopping"),
        ] {
            let mut s = fixed_snapshot();
            s["running"] = json!(running);
            s["can_toggle"] = json!(false);
            s["phase"] = json!(phase);
            s["protection"] = json!({"mode":"mihomo_independent","result":result});
            h.reply("poll", json!({"state":s}));
            assert_eq!(w.get_icon_state(), TrayState::Transition);
            assert_eq!(macos::snapshot(w, &h.tray)["state"], "transition");
        }

        let mut row = traffic_entry("flow", 1., "Browser", "192.0.2.1", "Личный");
        row["name_source"] = json!("mihomo");
        row["planned"] = json!("Работа");
        row["rule"] = json!("Сеть");
        row["mismatch"] = json!(true);
        let mut s = traffic_state(true, true, json!([row]));
        s["engine_monitor"] = json!(true);
        w.set_page(4);
        w.set_show_traffic(true);
        h.reply("poll", json!({"state":s}));
        w.set_traffic_mode(2);
        w.set_traffic_selected("flow".into());
        w.invoke_traffic_changed();
        assert_eq!(w.get_traffic_rows().row_count(), 1);
        assert!(w.get_connection_mismatch());
        assert!(w.get_connection_detail().contains("Работа"));
        s["watching_traffic"] = json!(false);
        s["traffic"] = json!([]);
        h.reply("set_traffic", json!({"state":s}));
        assert_eq!(w.get_traffic_rows().row_count(), 0);
        assert!(!w.get_connection_mismatch());
        assert!(!w.get_connection_detail().contains("192.0.2.1"));
    }

    #[test]
    fn mac_manual_switches_share_the_overview_and_menu_status() {
        let mut s = fixed_snapshot();
        s["running"] = json!(true);
        s["independent_switches"] = json!(true);
        s["phase"] = json!("degraded");
        s["protection"] = json!({"mode":"mihomo_independent","result":"partial"});
        s["choices"][0]["kind"] = json!("openvpn");
        s["routes"][0]["id"] = json!(settings::legacy::WORK.to_uppercase());
        s["routes"][0]["tunnel"] = json!({"phase":"connecting","opening":true});
        s["routes"][1]["tunnel"] = json!({"phase":"connected","since":0});
        s["routes"][2]["enabled"] = json!(false);
        s["fallback_blocked"] = json!(true);
        let h = Harness::new(s.clone());
        let w = &h.window;
        w.set_on_windows(false);
        h.reply("poll", json!({"state":s}));
        assert!(w.get_independent_switches() && h.overview(0).dedicated_work);
        assert_eq!(
            macos::snapshot(w, &h.tray)["directions"][0]["effect"],
            "OpenVPN остановится. Для рабочих сайтов и сетей будут действовать остальные правила."
        );
        assert_eq!(h.overview(0).connected, "Подключение");
        assert!(w.get_summary().contains("остальные правила"));
        assert_eq!(macos::snapshot(w, &h.tray)["state"], "transition");
        assert_eq!(w.get_headline(), OPENING_DIRECTION);
        s["routes"][2]["enabled"] = json!(true);
        s["routes"][2]["tunnel"] = json!({"phase":"error","outcome":"blocked"});
        s["fallback_blocked"] = json!(false);
        h.reply("poll", json!({"state":s}));
        assert!(w.get_summary().contains("«Личный»"));
        assert!(w.get_summary().contains("«Работа»"));
        assert_eq!(macos::snapshot(w, &h.tray)["state"], "degraded");
        s["phase"] = json!("protected");
        s["protection"]["result"] = json!("active");
        s["fallback_blocked"] = json!(true);
        for i in [0, 2, 1] {
            s["routes"][i]["enabled"] = json!(false);
            s["routes"][i]["tunnel"] = Value::Null;
        }
        h.reply("poll", json!({"state":s}));
        assert_eq!(w.get_headline(), "Все направления выключены");
        assert!(w.get_running());
        assert_eq!(macos::snapshot(w, &h.tray)["state"], "off");
        assert_eq!(w.get_summary(), "Остальной трафик заблокирован.");
    }

    #[test]
    fn mac_wake_recovery_keeps_the_restarting_direction_blocked() {
        let mut ready = fixed_snapshot();
        ready["running"] = json!(true);
        ready["independent_switches"] = json!(true);
        ready["phase"] = json!("protected");
        ready["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        ready["choices"][0]["kind"] = json!("openvpn");
        for route in ready["routes"].as_array_mut().unwrap() {
            route["tunnel"] = json!({"phase":"connected"});
        }
        let h = Harness::new(ready.clone());
        let w = &h.window;
        w.set_on_windows(false);
        h.reply("poll", json!({"state":ready}));
        assert_eq!(h.overview(0).connected, "Подключено");
        assert_eq!(macos::snapshot(w, &h.tray)["state"], "protected");

        let mut closed = ready.clone();
        closed["phase"] = json!("degraded");
        closed["protection"]["result"] = json!("partial");
        closed["routes"][0]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
        for recovering in [false, true, false] {
            closed["protection"]["recovering_after_sleep"] = json!(recovering);
            h.reply("poll", json!({"state":closed}));
            assert_eq!(w.get_headline() == WAKE_RECOVERY, recovering);
            assert_eq!(h.overview(0).connected, "Заблокировано");
            assert_eq!(h.overview(2).connected, "Подключено");
            let menu = macos::snapshot(w, &h.tray);
            assert_eq!(menu["state"] == "transition", recovering);
        }
        h.reply("poll", json!({"state":ready}));
        assert_eq!(h.overview(0).connected, "Подключено");
        assert_eq!(macos::snapshot(w, &h.tray)["state"], "protected");
    }

    #[cfg(windows)]
    #[test]
    fn overview_personal_recovery_keeps_tray_and_notice_distinct_from_a_block() {
        let mut ready = fixed_snapshot();
        ready["running"] = json!(true);
        ready["phase"] = json!("protected");
        ready["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        ready["routes"][2]["vpn"] = json!("home");
        ready["choices"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"home","name":"Дом"}));
        for route in ready["routes"].as_array_mut().unwrap() {
            route["tunnel"] = json!({"phase":"connected"});
        }
        let h = Harness::new(ready.clone());
        h.tray.set_macos(false);
        let mut down = ready.clone();
        down["phase"] = json!("degraded");
        down["protection"]["result"] = json!("partial");
        down["routes"][2]["tunnel"] =
            json!({"phase":"reconnecting","traffic":"Восстановление соединения"});
        h.reply("poll", json!({"state":down}));
        assert_eq!(h.overview(2).connected, "Восстановление");
        assert_eq!(h.overview(0).connected, "Подключено");
        assert_eq!(
            h.window.get_summary(),
            "Связь через «Личный» не подтверждена."
        );
        assert_eq!(h.window.get_icon_state(), TrayState::Degraded);
        let notice = h.shell.notice.take().unwrap();
        assert_eq!(notice.title, "«Личный» — путь не подтверждён");
        assert!(notice.problem && h.tray.get_tip().contains(&notice.title));
        h.reply("poll", json!({"state":down}));
        assert_eq!(h.shell.notice.take(), None);

        down["routes"][0]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
        h.reply("poll", json!({"state":down}));
        assert_eq!(
            h.window.get_summary(),
            "Трафик направления «Работа» заблокирован."
        );
        assert_eq!(h.overview(2).connected, "Восстановление");
        let details = h.shell.notice.take().unwrap().body;
        assert!(details.contains("«Работа» — трафик заблокирован"));
        assert!(details.contains("«Личный» — путь не подтверждён"));

        h.reply("poll", json!({"state":ready}));
        assert_eq!(h.overview(2).connected, "Подключено");
        assert_eq!(h.window.get_icon_state(), TrayState::Protected);
        assert_eq!(h.shell.notice.take().unwrap().title, "VPN восстановлен");
    }

    #[test]
    fn overview_work_uses_remaining_rules_during_outage() {
        let mut s = fixed_snapshot();
        s["running"] = json!(true);
        s["phase"] = json!("protected");
        s["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        for route in s["routes"].as_array_mut().unwrap() {
            route["tunnel"] = json!({"phase":"connected"});
        }
        let h = Harness::new(s.clone());
        s["phase"] = json!("degraded");
        s["protection"]["result"] = json!("partial");
        s["routes"][0]["tunnel"] = json!({"phase":"reconnecting","outcome":"other_rules"});
        h.reply("poll", json!({"state":s}));
        assert_eq!(h.overview(0).connected, "Восстановление");
        assert_eq!(
            h.window.get_summary(),
            "«Работа» недоступна. Действуют остальные правила."
        );
        assert!(
            h.shell
                .notice
                .take()
                .unwrap()
                .body
                .contains("остальные правила")
        );
        s["routes"][2]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
        h.reply("poll", json!({"state":s}));
        assert!(
            h.window
                .get_summary()
                .contains("через «Личный» заблокирован")
        );
    }

    #[test]
    fn overview_manual_switch_keeps_neighbours_and_notices_truthful() {
        let mut snapshot = fixed_snapshot();
        snapshot["running"] = json!(true);
        snapshot["phase"] = json!("protected");
        snapshot["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        for route in snapshot["routes"].as_array_mut().unwrap() {
            route["tunnel"] = json!({"phase":"connected"});
        }
        for (index, other) in [(0, 2), (2, 0)] {
            let mut off = snapshot.clone();
            off["routes"][index]["enabled"] = json!(false);
            off["routes"][index]["tunnel"] = Value::Null;
            off["fallback_blocked"] = json!(index == 2);
            let h = Harness::new(off);
            let w = &h.window;
            let mut pending = snapshot.clone();
            pending["phase"] = json!("degraded");
            pending["protection"]["result"] = json!("partial");
            pending["routes"][index]["tunnel"] = json!({"phase":"connecting","opening":true});
            h.reply("poll", json!({"state":pending}));
            assert_eq!(w.get_headline(), OPENING_DIRECTION);
            assert!(w.get_summary().contains(h.overview(index).name.as_str()));
            assert_eq!(w.get_icon_state(), TrayState::Transition);
            assert_eq!(h.overview(index).connected, "Подключение");
            assert_eq!(h.overview(other).connected, "Подключено");
            assert_eq!(h.overview(1).connected, "Без VPN");
            assert_eq!(h.shell.notice.take(), None);
            h.reply("poll", json!({"state":snapshot}));
            assert_eq!(h.shell.notice.take(), None);
            assert_eq!(w.get_icon_state(), TrayState::Protected);

            w.set_page(4);
            let line = "00:38:52 UTC Маршрутизация: подключение направления · раздельная защита направлений";
            h.reply(
                "poll",
                json!({"state":pending,"log":{"summary":LOG_SUMMARY,"lines":[line]}}),
            );
            assert_eq!(w.get_log_heading(), OPENING_DIRECTION);
            assert_eq!(
                w.get_log_events().row_data(0).unwrap().level,
                LogLevel::Info
            );
            let mut failed = pending.clone();
            failed["routes"][index]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
            h.reply("poll", json!({"state":failed}));
            assert_eq!(h.overview(index).connected, "Заблокировано");
            let notice = h.shell.notice.take().unwrap();
            assert!(notice.problem && notice.title.contains(h.overview(index).name.as_str()));
            h.reply("poll", json!({"state":snapshot}));
            h.shell.notice.take();

            pending["routes"][other]["tunnel"] =
                json!({"phase":"reconnecting","outcome":"blocked"});
            h.reply("poll", json!({"state":pending}));
            assert_eq!(w.get_icon_state(), TrayState::Degraded);
            assert!(!w.get_summary().contains("Остальные направления работают"));
            assert!(w.get_summary().contains(h.overview(index).name.as_str()));
            assert!(w.get_summary().contains(h.overview(other).name.as_str()));
            let notice = h.shell.notice.take().unwrap();
            assert!(notice.problem && notice.title.contains(h.overview(other).name.as_str()));
            assert!(!notice.title.contains(h.overview(index).name.as_str()));
        }
    }

    #[test]
    fn overview_idle_and_single_opening_keep_the_switch_and_geometry() {
        let mut idle = fixed_snapshot();
        idle["checks_supported"] = json!(true);
        idle["running"] = json!(true);
        idle["phase"] = json!("protected");
        idle["protection"] = json!({"mode":"mihomo_independent","result":"active"});
        idle["fallback_blocked"] = json!(true);
        for r in idle["routes"].as_array_mut().unwrap() {
            r["enabled"] = json!(false);
        }
        for width in [740., 929., 930., 1050.] {
            let h = Harness::new(idle.clone());
            let w = &h.window;
            w.set_on_windows(true);
            h.resize(slint::LogicalSize::new(
                width,
                if width == 740. { 520. } else { 650. },
            ));
            let geometry = || {
                (
                    switch(w, "Работа").absolute_position(),
                    button(w, "Проверить").absolute_position(),
                )
            };
            let before = geometry();
            assert!(w.get_running());
            assert_eq!(w.get_headline(), "Все направления выключены");
            assert_eq!(w.get_icon_state(), TrayState::Off);
            assert_eq!(w.get_summary(), "Остальной трафик заблокирован.");
            for index in [0, 2] {
                let mut opening = idle.clone();
                opening["phase"] = json!("degraded");
                opening["protection"]["result"] = json!("partial");
                opening["fallback_blocked"] = json!(index != 2);
                opening["routes"][index]["enabled"] = json!(true);
                opening["routes"][index]["tunnel"] = json!({"phase":"connecting","opening":true});
                h.reply("poll", json!({"state":opening}));
                assert_eq!(w.get_headline(), OPENING_DIRECTION);
                assert_eq!(h.overview(index).connected, "Подключение");
                assert_eq!(h.shell.notice.take(), None);
                assert_eq!(geometry(), before, "opening {index} at {width}");
                h.reply("poll", json!({"state":idle}));
            }
            let mut direct = idle.clone();
            direct["routes"][1]["enabled"] = json!(true);
            direct["routes"][1]["tunnel"] = json!({"phase":"connected"});
            h.reply("poll", json!({"state":direct}));
            assert_eq!(w.get_headline(), "Работает только прямой выход");
            assert_eq!(w.get_summary(), "Остальной трафик заблокирован.");
            assert_eq!(geometry(), before);
            assert_eq!(h.shell.notice.take(), None);
        }
    }

    #[test]
    fn notice_manual_disable_is_not_recovery_and_next_failure_is_reported() {
        for index in [0, 2] {
            let mut ready = fixed_snapshot();
            ready["running"] = json!(true);
            ready["phase"] = json!("protected");
            ready["protection"] = json!({"mode":"mihomo_independent","result":"active"});
            for row in ready["routes"].as_array_mut().unwrap() {
                row["tunnel"] = json!({"phase":"connected"});
            }
            let mut down = ready.clone();
            down["phase"] = json!("degraded");
            down["protection"]["result"] = json!("partial");
            down["routes"][index]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
            let h = Harness::new(down.clone());
            let mut disabled = ready.clone();
            disabled["routes"][index]["enabled"] = json!(false);
            disabled["routes"][index]["tunnel"] = Value::Null;
            disabled["fallback_blocked"] = json!(index == 2);
            h.reply("poll", json!({"state":disabled}));
            assert_eq!(h.shell.notice.take(), None);
            h.reply("poll", json!({"state":down}));
            assert!(h.shell.notice.take().unwrap().problem);
            h.reply("poll", json!({"state":ready}));
            assert_eq!(h.shell.notice.take().unwrap().title, "VPN восстановлен");
        }
    }

    #[test]
    fn overview_work_switch_explains_the_dedicated_openvpn_only() {
        let mut s = fixed_snapshot();
        s["choices"][0]["kind"] = json!("openvpn");
        s["routes"][2]["enabled"] = json!(false);
        let h = Harness::new(s.clone());
        let w = &h.window;
        w.set_on_windows(true);
        let description = || switch(w, "Работа").accessible_description().unwrap();
        assert!(description().contains("OpenVPN остановится"));
        assert!(description().contains("остальные правила"));
        s["routes"][2]["enabled"] = json!(true);
        h.reply("poll", json!({"state":s}));
        assert!(!description().contains("OpenVPN"));
        s["choices"][0]["kind"] = json!("amneziawg");
        s["routes"][2]["enabled"] = json!(false);
        h.reply("poll", json!({"state":s}));
        assert!(!description().contains("OpenVPN"));
    }

    #[test]
    fn overview_rows_keep_height_for_traffic_errors_and_quota() {
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        snapshot["running"] = json!(true);
        snapshot["phase"] = json!("protected");
        snapshot["choices"][0]["name"] = json!("Длинное название профиля ".repeat(6));
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.set_on_windows(true);
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            h.resize(size);
            let geometry = || {
                (
                    switch(w, "Работа").absolute_position(),
                    switch(w, "Напрямую").absolute_position(),
                    switch(w, "Личный").absolute_position(),
                    button(w, "Проверить").absolute_position(),
                )
            };
            let before = geometry();
            let mut starting = snapshot.clone();
            starting["phase"] = json!("starting");
            for row in starting["routes"].as_array_mut().unwrap() {
                row["tunnel"] = json!({"phase":"connecting","traffic":"применение настроек · путь не подтверждён"});
            }
            h.reply("poll", json!({"state":starting}));
            assert_eq!(geometry(), before);
            assert_eq!(w.get_summary().matches("путь не подтверждён").count(), 1);
            starting["protection"] = json!({"mode":"mihomo_independent","result":"waiting"});
            h.reply("poll", json!({"state":starting}));
            assert_eq!(geometry(), before);
            assert!(w.get_summary().contains("для всех направлений"));
            assert!(exists(w, "Обычное подключение", AccessibleRole::Text));
            assert!(!exists(
                w,
                "применение настроек · путь не подтверждён",
                AccessibleRole::Text
            ));
            for tunnel in [
                json!({"phase":"connecting","traffic":"применение настроек · путь не подтверждён"}),
                json!({"phase":"connecting","pending_routes":true,"traffic":"неподтверждённые маршруты заблокированы"}),
                json!({"phase":"reconnecting","outcome":"blocked","traffic":"VPN недоступен · трафик заблокирован"}),
                json!({"phase":"reconnecting","outcome":"direct","traffic":"VPN недоступен · разрешён прямой выход"}),
                json!({"phase":"error","outcome":"dns_unavailable","traffic":"DNS недоступен"}),
                json!({"phase":"error","message":"Ошибка подключения ".repeat(8)}),
                json!({"phase":"connected","traffic":"Нет шлюза IPv6"}),
                json!({"phase":"connected"}),
            ] {
                snapshot["routes"][0]["tunnel"] = tunnel.clone();
                snapshot["routes"][2]["quota"] = json!({"expires_at":1});
                h.reply("poll", json!({"state":snapshot}));
                assert_eq!(geometry(), before, "{size:?} {tunnel}");
                assert!(exists(w, "Подписка закончилась", AccessibleRole::Text));
                snapshot["routes"][2]["quota"] = Value::Null;
                h.reply("poll", json!({"state":snapshot}));
                assert_eq!(geometry(), before, "{size:?} {tunnel}");
            }
        }
    }

    #[test]
    fn sidebar_status_and_overview_follow_the_snapshot_without_layout_jumps() {
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        for windows in [true, false] {
            window.set_on_windows(windows);
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                harness.resize(size);
                let rail = element(window, "Разделы", AccessibleRole::List);
                let right = rail.absolute_position().x + rail.size().width;
                let vpn = switch(window, "Маршрутизация VPN");
                let geometry = || {
                    (
                        vpn.absolute_position(),
                        switch(window, "Работа").absolute_position(),
                        button(window, "Проверить").absolute_position(),
                    )
                };
                let initial = geometry();
                for (phase, label) in [
                    ("starting", "Подключается"),
                    ("protected", "Включён"),
                    ("degraded", "Работает частично"),
                    ("blocked", "Трафик заблокирован"),
                    ("unconfirmed", "Защита не подтверждена"),
                    ("stopping", "Выключается"),
                    ("off", "Выключен"),
                ] {
                    snapshot["phase"] = json!(phase);
                    snapshot["running"] = json!(phase != "off");
                    harness.reply("poll", json!({"state":snapshot}));
                    let mark = element(
                        window,
                        &format!("Состояние VPN: {label}"),
                        AccessibleRole::Image,
                    );
                    assert_inside_window(window, mark.clone());
                    assert!(mark.absolute_position().x + mark.size().width <= right);
                    assert!(vpn.absolute_position().x + vpn.size().width <= right);
                    assert_eq!(geometry(), initial, "{windows} {size:?} {phase}");
                    if matches!(phase, "blocked" | "degraded") {
                        assert_inside_window(window, button(window, "Открыть диагностику"));
                    }
                }
            }
        }
        harness.reply("poll", json!({"unavailable":true, "error":"Нет связи."}));
        assert!(exists(
            window,
            "Состояние VPN: Нет связи со службой",
            AccessibleRole::Image
        ));
        assert!(!exists(window, "Маршрутизация VPN", AccessibleRole::Switch));
    }

    #[test]
    fn sidebar_switch_uses_applied_routes_and_keeps_the_draft() {
        let routes = json!([route("work", "Работа", true, "work.example")]);
        let harness = Harness::new(state(true, routes.clone()));
        let window = &harness.window;
        let vpn = switch(window, "Маршрутизация VPN");
        assert_eq!(
            vpn.accessible_description().as_deref(),
            Some("Выключить VPN")
        );
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        assert!(window.get_dirty());
        assert_eq!(window.get_page(), 1);
        assert_eq!(
            vpn.accessible_description().as_deref(),
            Some("Выключить VPN")
        );
        assert_eq!(
            vpn.accessible_enabled(),
            Some(true),
            "routing runs what was applied"
        );
        vpn.invoke_accessible_default_action();
        assert_eq!(
            vpn.accessible_checked(),
            Some(true),
            "wait for the snapshot"
        );
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_routing","enabled":false})
        );
        assert!(exists(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply("set_routing", json!({"state": state(false, routes)}));
        assert!(!exists(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));
        assert_eq!(
            vpn.accessible_description().as_deref(),
            Some("Включить VPN")
        );
        assert!(window.get_dirty(), "the edits wait");
        assert_eq!(window.get_page(), 1);
        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "edited.example"
        );

        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        harness.reply("poll", json!({ "state": starting }));
        assert!(exists(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));

        harness.open_routes(0);
        window.invoke_show_help("rule".into());
        settle();
        assert_eq!(window.get_help_topic(), "rule");
        assert!(exists(
            window,
            "Как добавить сайт или сеть",
            AccessibleRole::Button
        ));
        let back = button(window, "Вернуться в «Маршруты»");
        assert_inside_window(window, back.clone());
        back.invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_page(), 1);
        assert!(!window.get_modal_open());
    }

    #[test]
    fn the_system_component_asks_once_with_its_fix() {
        let mut settings = state(false, json!([]));
        settings["component_message"] = json!("Разрешите системный компонент в настройках");
        settings["component_fix"] = json!("settings");
        let harness = Harness::new(state(false, json!([])));
        let asked = harness.reply("poll", json!({ "state": settings.clone() }));
        assert_eq!(
            asked,
            Next::Dialog(ask(
                "Системный компонент",
                "Разрешите системный компонент в настройках",
                &["Открыть настройки", "Позже"],
                false
            ))
        );
        assert_eq!(
            harness.answer(0),
            Next::Send(json!({"op": "manage", "task": "component"}))
        );
        assert_eq!(
            harness.reply("poll", json!({ "state": settings.clone() })),
            Next::Nothing,
            "asked once per message"
        );
        settings["component_message"] = json!("Обновление ждёт перезагрузки");
        settings["component_fix"] = json!("");
        assert_eq!(
            harness.reply("poll", json!({ "state": settings })),
            Next::Dialog(ask(
                "Системный компонент",
                "Обновление ждёт перезагрузки",
                &["OK"],
                false
            ))
        );
        assert_eq!(harness.answer(0), Next::Nothing, "nothing to fix");
    }

    #[test]
    fn mac_traffic_can_be_cleared_locally_without_the_service() {
        let harness = Harness::new(traffic_state(
            true,
            true,
            json!([traffic_entry("1", 1., "Mail", "192.0.2.1", "Работа")]),
        ));
        let window = &harness.window;
        window.set_on_windows(false);
        window.set_page(4);
        window.set_show_traffic(true);
        harness.reply("poll", json!({"unavailable":true}));
        harness.clear_traffic_from_menu();
        assert_eq!(harness.next_request(), json!({"op":"clear_traffic"}));
    }

    #[test]
    fn the_traffic_page_says_why_it_is_empty() {
        let harness = Harness::new(traffic_state(false, false, json!([])));
        let window = &harness.window;
        window.set_page(4);
        settle();
        element(window, "Трафик", AccessibleRole::Tab).invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"snapshot","view_log":false,"view_traffic":true,"view_monitor":false}),
            "the service sends connections only while they are shown"
        );
        harness.reply(
            "snapshot",
            json!({"state": traffic_state(false, false, json!([]))}),
        );
        assert!(exists(
            window,
            "Запись соединений выключена",
            AccessibleRole::Text
        ));
        assert!(!exists(window, "Включить", AccessibleRole::Button));
        switch(window, "Записывать соединения").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_traffic","enabled":true})
        );
        harness.reply(
            "set_traffic",
            json!({"state": traffic_state(true, false, json!([]))}),
        );
        assert!(exists(
            window,
            "Маршрутизация выключена",
            AccessibleRole::Text
        ));
        harness.reply(
            "poll",
            json!({"state": traffic_state(true, true, json!([]))}),
        );
        assert!(exists(window, "Соединений пока нет", AccessibleRole::Text));
        assert!(!window.get_can_clear_traffic());
    }

    fn log_shown(harness: &Harness) -> String {
        harness
            .shell
            .log_shown
            .borrow()
            .as_ref()
            .unwrap()
            .join("\n")
    }

    const LOG_SUMMARY: &str =
        "Коммутатор 1.0, служба 1.0 · Маршрутизация: выключена\nВключённых направлений нет";

    fn with_log(harness: &Harness, lines: &[String]) {
        harness.reply(
            "poll",
            json!({"log": {"summary": LOG_SUMMARY, "lines": lines}}),
        );
    }

    #[test]
    fn log_tab_connected_with_ipv6_warning() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let ready = "Маршрутизация: подключена · «Работа» (OpenVPN): подключён · «Личный» (AmneziaWG): подключён · «Напрямую»: без VPN";
        with_log(
            &harness,
            &[
                "10:32:22 UTC Маршрутизация: включается".into(),
                format!("10:32:32 UTC {ready}"),
                format!("10:32:34 UTC {ready} · нет шлюза IPv6 в обычной сети"),
                "2026-12-13 10:32:34.611 UTC NoIPv6Gateway interface=9 code=0".into(),
            ],
        );
        assert!(exists(window, "Успех", AccessibleRole::Text));
        assert_eq!(
            window
                .get_log_events()
                .iter()
                .filter(|e| e.level == LogLevel::Warning)
                .count(),
            1
        );
        assert!(!exists(window, "Ошибка", AccessibleRole::Text));
    }

    #[test]
    fn log_tab_dns_busy_reports_local_queue() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        with_log(
            &harness,
            &[
                "22:01:51 UTC Busy interface=55 code=0 socketInterface=none count=97".into(),
                "22:05:01 UTC Busy interface=55 code=0 socketInterface=none queue=full".into(),
                "22:05:02 UTC Busy interface=55 code=0 socketInterface=none queue=timeout".into(),
                "22:05:03 UTC Busy interface=55 code=0 socketInterface=none queue=clients".into(),
            ],
        );
        let events = window.get_log_events();
        assert_eq!(events.row_count(), 4);
        for reason in [
            "локальная очередь DNS перегружена ×97",
            "очередь запросов DNS заполнена",
            "истекло время ожидания в очереди DNS",
            "слишком много одновременных запросов DNS",
        ] {
            assert!(
                events.iter().any(|e| e.level == LogLevel::Warning
                    && e.title == format!("Интерфейс 55 · {reason}"))
            );
        }
    }

    #[test]
    fn log_tab_dns_lane_on_shared_adapter() {
        let routes = json!([
            route("one", "Работа", true, ""),
            route("two", "Дом", true, "")
        ]);
        let snapshot = state(true, routes);
        let harness = Harness::new(snapshot.clone());
        harness.window.set_page(4);
        let line = "10:00:00 UTC DnsLane interface=7 lane=two received=4 fakeIssued=3 fakeRefused=1 fakeRecovered=1 fakeMaxWaitMs=2 engineQueries=2 queries=2";
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":[line]}}),
        );
        let rows = harness.window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].title,
            "«Дом» · DNS · входящих 4, FakeIP выдано 3, отказов 1, восстановлений 1, ожидание до 2 мс, запросов движка 2, обменов 2"
        );
    }

    #[test]
    fn log_tab_engine_channel_and_resolver_failures() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        with_log(
            &harness,
            &[
                "10:00:00 UTC EngineLeaseMissing interface=30 code=0".into(),
                "10:00:01 UTC EngineQueryRejected interface=30 code=0".into(),
                "10:00:02 UTC ResolverMismatch interface=30 code=0".into(),
                "10:00:03 UTC Сеанс 1 · Ошибка адаптера Mihomo · обмен FakeIP · TimeoutException"
                    .into(),
            ],
        );
        let rows = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(rows.len(), 4);
        assert!(rows[0].title.contains("привязки FakeIP"));
        assert!(rows[1].title.contains("Внутренний запрос DNS"));
        assert!(rows[2].title.contains("Интерфейс DNS не совпал"));
        assert_eq!(rows[3].level, LogLevel::Error);
    }

    #[test]
    fn log_tab_shows_readable_events_and_keeps_details_searchable() {
        let h = Harness::new(state(true, json!([])));
        let w = &h.window;
        w.set_page(4);
        let lines = [
            "14:49:46 UTC Сеанс 1 · Ручной запуск · защита=True · шлюзов IPv4=1 if=9 ip=192.0.2.1",
            "14:49:48 UTC Сеанс 1 · Mihomo 1.19.35 · FakeIP · начало=33/64 · занято блоков=32",
            "14:49:49 UTC DNS до готовности · SERVFAIL=2 · групп=2",
            "14:49:49 UTC Сеанс 1 · Mihomo · раздельная защита направлений · без прямого резерва",
            "14:49:49 UTC Сеанс 1 · Mihomo · направление открыто · lane-2",
        ]
        .map(String::from);
        with_log(&h, &lines);
        assert_eq!(w.get_main_events().row_count(), lines.len());
        for label in ["Запуск", "DNS", "Защита", "Доступ"] {
            assert!(exists(w, label, AccessibleRole::Text));
        }
        for (i, title) in [
            "Ручной запуск VPN",
            "Подготовлены виртуальные адреса сайтов",
            "Часть запросов DNS отклонена во время запуска",
            "Каждое направление защищено отдельно",
            "Трафик через VPN разрешён",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(button(w, title).accessible_expanded(), Some(false));
            assert_eq!(
                w.get_main_events().row_data(i).unwrap().raw,
                lines[i].as_str()
            );
        }
        assert!(!exists(w, "Исходные записи", AccessibleRole::Text));
        button(w, "Ручной запуск VPN").invoke_accessible_default_action();
        settle();
        assert_eq!(
            element(w, "Исходные записи", AccessibleRole::Text)
                .accessible_value()
                .unwrap(),
            lines[0].as_str()
        );
        for term in ["виртуальные адреса", "FakeIP"] {
            field(w, "Поиск по журналу").set_accessible_value(term);
            settle();
            assert_eq!(log_shown(&h), lines[1]);
            assert!(!exists(w, "Исходные записи", AccessibleRole::Text));
        }
    }

    #[test]
    fn log_tab_severity_keeps_the_filtered_report_in_source_order() {
        let h = Harness::new(state(true, json!([])));
        let w = &h.window;
        w.set_page(4);
        let ready = "14:00:00 UTC Маршрутизация: подключена";
        let warning = "14:00:05 UTC Сеанс 1 · Подключения Mihomo · lane-3 · DNS · нет IP-адреса · предупреждений TCP=12 UDP=1";
        let start = "13:59:58 UTC Маршрутизация: включается";
        with_log(&h, &[ready.into(), warning.into(), start.into()]);
        w.set_log_filter(1);
        w.invoke_log_filter_changed();
        assert_eq!(log_shown(&h), warning);
        assert_eq!(w.get_main_events().row_count(), 1);
        w.set_log_filter(2);
        w.invoke_log_filter_changed();
        assert_eq!(log_shown(&h), format!("{ready}\n{start}"));
        button(w, "Просмотреть отчёт").invoke_accessible_default_action();
        let request = h.next_request();
        assert_eq!(request["op"], "preview_log");
        let lines = request["lines"].as_array().unwrap();
        assert_eq!(&lines[lines.len() - 2..], &[json!(ready), json!(start)]);
        assert!(!request.to_string().contains("lane-3"));
    }

    #[test]
    fn log_tab_mihomo_dial_warnings_are_distinct_from_client_dns() {
        let h = Harness::new(state(true, json!([])));
        let w = &h.window;
        w.set_page(4);
        let dial = "2026-12-22 16:44:21.000 UTC Сеанс 1 · Подключения Mihomo · lane-3 · DNS · нет IP-адреса · предупреждений TCP=12 UDP=1 · первое=2026-12-22 16:44:15.000 UTC";
        let summary = "2026-12-22 16:47:09.724 UTC Сеанс 1 · Mihomo · сводка с запуска · DNS · входящих=482 отклонено=0 сбоев=0";
        with_log(&h, &[dial.into(), summary.into()]);
        assert_eq!(w.get_main_events().row_count(), 1);
        let warning = w.get_main_events().row_data(0).unwrap();
        assert_eq!(warning.level, LogLevel::Warning);
        assert_eq!(
            warning.summary,
            "Не удалось получить IP-адрес для подключения"
        );
        assert!(warning.raw.contains("lane-3 · DNS · нет IP-адреса"));
        assert!(warning.raw.contains("Mihomo не уточнил причину"));
        assert!(!warning.raw.contains("Уникальных доменов"));
        let rows = w.get_log_events();
        assert_eq!(rows.row_count(), 2);
        assert!(
            rows.iter()
                .any(|row| row.level == LogLevel::Info && row.title.contains("входящих=482"))
        );
        assert!(log_shown(&h).contains(dial));
        w.invoke_copy_log(false);
        assert!(h.next_request().to_string().contains("TCP=12 UDP=1"));
    }

    #[test]
    fn log_tab_mihomo_dial_counts_and_explicit_utc_among_mac_local_lines() {
        let mut snapshot = state(true, json!([]));
        snapshot["utc_offset"] = json!(10800);
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.set_page(4);
        let local = "2026-12-22 23:44:21 [router] Сеть · время UTC в сообщении";
        let dial = "2026-12-22 23:44:21.000 UTC Сеанс 1 · Подключения Mihomo · lane-3 · DNS · нет IP-адреса · предупреждений TCP=12 UDP=1 · первое=2026-12-22 23:44:15.000 UTC · доменов=2 · повторов=10 · неучтено=1";
        h.reply(
            "poll",
            json!({"state":snapshot, "log":{"summary":LOG_SUMMARY, "lines":[local, dial],
            "utc":{"2026-12-22 23:44:21":"2026-12-22 20:44:21"}}}),
        );
        let rows = w.get_main_events();
        assert_eq!(rows.row_count(), 2);
        assert_eq!(rows.row_data(0).unwrap().time, "23:44:21");
        let older = dial.replace("2026-12-22", "2026-12-21");
        for (input, newest) in [
            (vec![local.to_owned(), older.clone()], local),
            (vec![local.to_owned(), dial.to_owned(), older], dial),
        ] {
            let (shown, _) = log::selection(
                &input,
                &h.shell.log_status.borrow(),
                "",
                1,
                EventFilter::All,
            );
            assert_eq!(shown, [newest]);
        }
        let warning = rows.row_data(1).unwrap();
        assert_eq!(warning.time, "02:44:21");
        assert_eq!(warning.local_date, "2026-12-23");
        assert_eq!(warning.raw.lines().next(), Some(dial));
        button(w, warning.summary.as_str()).invoke_accessible_default_action();
        settle();
        let details = element(w, "Исходные записи", AccessibleRole::Text)
            .accessible_value()
            .unwrap();
        assert!(details.contains("Уникальных доменов 2 · Повторов 10 · Без учёта 1"));
        assert!(details.contains("к тому же домену"));
        assert!(details.contains("лимит"));
        for term in [
            "02:44:21",
            "уникальных доменов 2",
            "повторов=10",
            "без учёта 1",
        ] {
            field(w, "Поиск по журналу").set_accessible_value(term);
            settle();
            assert_eq!(log_shown(&h), dial, "{term}");
        }
        w.invoke_copy_log(true);
        let report = h.next_request();
        let title = report["lines"][1].as_str().unwrap();
        assert!(title.starts_with("2026-12-22 23:44:21.000 [Внимание]"));
        assert!(title.ends_with("доменов=2 · повторов=10 · неучтено=1"));
        assert_eq!(report["lines"][4], dial);
        assert!(!report.to_string().contains("Уникальных доменов"));
    }

    #[test]
    fn log_tab_mihomo_dial_levels_repeats_and_recovery() {
        let row = "2026-12-22 16:44:21.000 UTC Сеанс 1 · Подключения Mihomo · lane-3 · DNS · NXDOMAIN · предупреждений TCP=4 UDP=2 · первое=2026-12-22 16:44:15.000 UTC · доменов=2 · повторов=4 · неучтено=0 · по-доменам=1:4,2:2";
        let lines = [
            row.to_string(),
            row.replace("NXDOMAIN", "NODATA"),
            row.replace("NXDOMAIN", "нет IP-адреса"),
            row.replace("NXDOMAIN", "ошибка сервера (SERVFAIL)"),
            row.replace("NXDOMAIN", "тайм-аут"),
            "2026-12-22 16:44:22 UTC Сеанс 1 · Mihomo · направление заблокировано · lane-3 · SERVFAIL".into(),
            "2026-12-22 16:44:23 UTC [router] Mihomo · сбой DNS, направление закрыто".into(),
            "2026-12-22 16:44:24 UTC [router] Mihomo · DNS направления восстановлен".into(),
        ];
        let status = log::Status::default();
        let (_, events) = log::selection(&lines, &status, "", 20, EventFilter::All);
        use LogLevel::*;
        assert_eq!(
            events.iter().map(|e| e.level).collect::<Vec<_>>(),
            [Info, Info, Warning, Warning, Warning, Error, Error, Success]
        );
        assert_eq!(events[5].summary, events[6].summary);
        assert!(events[0].summary.contains("Повторов 4"));
        assert!(events[0].raw.contains("№1 ×4 · №2 ×2"));
        let (shown, _) = log::selection(&lines, &status, "", 20, EventFilter::Failures);
        assert_eq!(shown, lines[2..7]);
        let (shown, _) = log::selection(&lines, &status, "№2 ×2", 20, EventFilter::Normal);
        assert_eq!(shown, lines[..2]);
        let next = row
            .replace("16:44:21", "16:44:28")
            .replace("UDP=2", "UDP=3")
            .replace("повторов=4", "повторов=5")
            .replace("2:2", "2:3");
        let (_, changed) = log::selection(&[next], &status, "", 20, EventFilter::All);
        assert!(log::same_event(&events[0], &changed[0]));
        assert!(!log::same_event(&events[1], &changed[0]));
        assert!(log::dns_breakdown("0:3,2:1,20:30,wrong", 2, 3).is_empty());
        assert!(log::dns_breakdown("1:2,1:2", 2, 3).ends_with("Остальных повторов 2"));
    }

    #[test]
    fn log_tab_mihomo_dial_names_only_explicit_dns_causes() {
        for (reason, summary) in [
            ("DNS · NXDOMAIN", "DNS не нашёл запрошенное имя"),
            ("DNS · NODATA", "В ответе DNS нет записи нужного типа"),
            (
                "DNS · ошибка сервера (SERVFAIL)",
                "Ошибка сервера DNS при подключении",
            ),
            (
                "DNS · запрос отклонён (REFUSED)",
                "Сервер DNS отклонил запрос при подключении",
            ),
            (
                "DNS · соединение отклонено",
                "Соединение с сервером DNS отклонено",
            ),
            ("Соединение отклонено", "Сервер отклонил подключение"),
        ] {
            let mut line = format!(
                "14:00:05 UTC Сеанс 1 · Подключения Mihomo · lane-2 · {reason} · предупреждений TCP=1 UDP=0"
            );
            let dns = reason.starts_with("DNS · ");
            if dns {
                line.push_str(" · доменов=1 · повторов=0 · неучтено=0");
            }
            let (_, rows) =
                log::selection(&[line], &log::Status::default(), "", 10, EventFilter::All);
            assert_eq!(rows[0].summary, summary);
            assert_eq!(
                rows[0].raw.contains("Уникальных доменов 1 · Повторов 0"),
                dns
            );
            assert!(!rows[0].raw.contains("Без учёта"));
            assert!(!rows[0].raw.contains("Mihomo не уточнил причину"));
        }
    }

    #[test]
    fn log_tab_startup_dns_names_are_local_only() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let safe = "2026-12-22 06:27:39.110 UTC DNS до готовности · SERVFAIL=2 · групп=1\n06:27:39.110–06:27:40.220 · №1 · A/UDP ×2";
        let private = "06:27:39.110–06:27:40.220 · №1 secret.test · A/UDP ×2";
        let snapshot = state(true, json!([]));
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":"Коммутатор 1, служба 1",
                "lines":[safe], "startup_dns":private}}),
        );
        field(window, "Поиск по журналу").set_accessible_value("secret.test");
        settle();
        let entry = window.get_main_events().row_data(0).unwrap();
        assert_eq!(entry.level, LogLevel::Info);
        assert!(entry.raw.contains(private));
        assert!(!entry.title.contains("secret.test"));
        assert_eq!(log_shown(&harness), safe);
        for preview in [false, true] {
            window.set_report_full(preview);
            window.invoke_copy_log(preview);
            let request = harness.next_request();
            assert!(!request.to_string().contains("secret.test"));
            assert!(request.to_string().contains("SERVFAIL=2"));
            if preview {
                assert!(request.to_string().contains("A/UDP ×2"));
            } else {
                harness.reply("copy_log", json!({}));
            }
        }
        with_log(&harness, &[safe.into()]);
        assert_eq!(window.get_main_events().row_count(), 0);
    }

    #[test]
    fn log_tab_windows_network_changes_are_not_errors() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let notice = "Windows · изменение состояния сети";
        let times = ["03.921", "05.924", "09.359", "09.690", "09.922"];
        let mut lines = times
            .map(|s| format!("2026-12-22 00:32:{s} UTC {notice}"))
            .to_vec();
        let failure = "2026-12-22 00:32:10.000 UTC Windows interface=30 code=5";
        lines.push(failure.into());
        with_log(&harness, &lines);

        let rows = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(rows.len(), lines.len());
        for row in &rows[..times.len()] {
            assert_eq!(row.level, LogLevel::Info);
            assert_eq!(row.title, notice);
        }
        field(window, "Поиск по журналу").set_accessible_value("Ошибка");
        settle();
        assert_eq!(log_shown(&harness), failure);
        let error = window.get_log_events().row_data(0).unwrap();
        assert_eq!(error.level, LogLevel::Error);
        assert_eq!(error.title, "Интерфейс 30 · Ошибка Windows (5)");

        field(window, "Поиск по журналу").set_accessible_value("Событие");
        settle();
        window.set_report_full(true);
        window.invoke_copy_log(false);
        let mut expected = vec!["События · UTC".to_owned()];
        expected.extend(times.map(|s| format!("2026-12-22 00:32:{s} [Событие] {notice}")));
        expected.extend([String::new(), "Исходные записи".to_owned()]);
        expected.extend_from_slice(&lines[..times.len()]);
        assert_eq!(harness.next_request()["lines"], json!(expected));
    }

    #[test]
    fn log_tab_startup_details_and_dns_failures() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        with_log(
            &harness,
            &[
                "10:00:00 UTC Сеанс 1 · Запуск · подготовка TAP · этап=19 мс".into(),
                "10:00:01 UTC Сеанс 2 · Запуск · подготовка FakeIP · этап=97 мс".into(),
                "10:00:02 UTC Сеанс 2 · Запуск · все направления готовы · от начала включения=301 мс".into(),
                "10:00:03 UTC Сеанс 2 · Сквозная проверка DNS · нет подтверждения от Windows или Mihomo".into(),
                "10:00:04 UTC DnsStats interface=71 queries=45 averageMs=83 retries=0 timeouts=0 busy=0 lastFailure=2 peakQueued=0 waits=0 engineQueries=8 fakeIssued=75 fakeRefused=3 fakeNoData=4 fakeWaits=6 fakeMaxWaitMs=80 fakeFailure=queue fakeRecovered=2".into(),
            ],
        );
        let rows = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(rows.len(), 4);
        assert!(rows[0].title.contains("подготовка TAP"));
        assert_eq!(rows[1].level, LogLevel::Success);
        assert!(rows[1].raw.contains("этап=97"));
        assert_eq!(rows[2].level, LogLevel::Warning);
        assert!(rows[3].title.contains("SERVFAIL"));
        assert!(rows[3].title.contains("FakeIP выдано 75"));
        assert!(rows[3].title.contains("запросов движка 8"));
        assert!(!rows[3].title.contains("пик"));
    }

    #[test]
    fn log_tab_handshake_read_and_queue_pressure() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        with_log(
            &harness,
            &[
                "10:00:01 UTC Сеанс 1 · AmneziaWG · интерфейс 71 · ошибка чтения рукопожатия · этап=exit код=7 · повтор проверки".into(),
                "10:00:02 UTC Сеанс 1 · AmneziaWG · интерфейс 71 · чтение рукопожатия восстановлено · ошибок подряд=1".into(),
                "10:00:03 UTC Busy interface=71 queue=timeout active=16 queued=4 waitMs=2001".into(),
                "10:00:04 UTC DnsStats interface=71 queries=45 averageMs=83 retries=0 timeouts=0 busy=1 active=0 peakActive=16 queued=0 peakQueued=15 waits=20 averageWaitMs=65 maxWaitMs=2001".into(),
            ],
        );
        let rows = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(rows[0].level, LogLevel::Warning);
        assert_eq!(rows[1].level, LogLevel::Success);
        assert!(
            rows[2]
                .title
                .contains("ожидание 2001 мс, занято 16, в очереди 4")
        );
        assert!(
            rows[3]
                .title
                .contains("занято 0 (пик 16), в очереди 0 (пик 15)")
        );
        assert!(
            rows[3]
                .title
                .contains("ожиданий 20, среднее 65 мс, максимум 2001 мс")
        );
    }

    #[test]
    fn log_tab_tcp_counts_are_observations_not_route_errors() {
        let snapshot = state(
            true,
            json!([{"id":"work","name":"Работа","vpn":"work","enabled":true}]),
        );
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_page(4);
        let lines = [
            "22:01:05 UTC TcpStats interface=3 connections=9 unique=5 dnsOther=4 dnsUnknown=2",
            "22:01:05 UTC TcpStats interface=71 connections=8 unique=7+ dnsOther=0 dnsUnknown=8",
            "22:01:06 UTC Сеанс 1 · TcpStats interface=3 connections=1 unique=1 dnsOther=0 dnsUnknown=0",
        ];
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,
                "interfaces":{"work":3},"lines":lines}}),
        );
        let events = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(events.len(), 3);
        assert!(events[2].title.starts_with("Сеанс 1 · интерфейс 3 · TCP"));
        assert_eq!(events[0].level, LogLevel::Info);
        assert!(
            events[0]
                .title
                .contains("«Работа» · TCP · соединений 9, уникальных IP 5")
        );
        assert!(
            events[0]
                .title
                .contains("DNS через другой интерфейс 4, DNS неизвестен 2")
        );
        assert!(
            events[1]
                .title
                .contains("Интерфейс 71 · TCP · соединений 8, уникальных IP 7+")
        );
        assert_eq!(events[1].raw, lines[1]);
    }

    #[test]
    fn log_tab_dns_timeouts_statistics_and_legacy_pair() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let lines = [
            "22:01:00 UTC Socket interface=55 code=10060",
            "22:01:01 UTC Socket interface=9 code=10060",
            "22:01:02 UTC DnsRecovered interface=55 code=0",
            "22:01:03.123 UTC AnswerBlocked interface=9 code=0",
            "22:01:03.123 UTC AnswerRejected interface=9 code=0 transport=Udp",
            "22:01:04 UTC AnswerBlocked interface=55 code=0 reason=conflict family=IPv4 ip=203.0.113.42 paths=9,55",
            "22:01:05 UTC DnsStats interface=55 queries=23 averageMs=87 retries=3 timeouts=2 busy=12 joined=8 probes=2 received=43 rule=15 failed=1",
        ].map(String::from);
        with_log(&harness, &lines);
        let events = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(events.len(), 6);
        assert_eq!(events[0].level, LogLevel::Warning);
        assert_eq!(events[1].level, LogLevel::Error);
        assert_eq!(events[2].level, LogLevel::Success);
        assert!(events[2].title.contains("связь с DNS восстановлена"));
        assert_eq!(events[3].raw, lines[3..5].join("\n"));
        assert!(events[4].title.contains("разные маршруты"));
        assert!(events[4].title.contains("ip=203.0.113.42"));
        assert!(events[4].title.contains("9,55"));
        assert!(events[5].title.contains("объединено 8"));
        assert!(
            events[5]
                .title
                .contains("входящих 43, по правилам 15, обменов 23")
        );
        assert!(events[5].title.contains("87 мс, повторов 3"));
        field(window, "Поиск по журналу").set_accessible_value("10060");
        settle();
        assert!(
            window
                .get_log_events()
                .iter()
                .all(|e| e.level == LogLevel::Error)
        );
    }

    #[cfg(windows)]
    #[test]
    fn log_tab_unified_tun_requires_both_flags() {
        let harness = Harness::new(state(true, json!([])));
        harness.window.set_page(4);
        let lines = [
            "22:01:01 UTC FakeIpStats generation=1 state=ready issued=3 refused=0 tcp=2 engine=mihomo-1.19.35 nativeDns=1 unifiedTun=1",
            "22:01:02 UTC FakeIpStats generation=2 state=failed issued=4 refused=1 tcp=2 engine=mihomo-1.19.35 nativeDns=1 ipv4Only=1",
            "22:01:03 UTC FakeIpStats generation=3 state=ready issued=6 refused=0 tcp=3 engine=mihomo-1.19.35 nativeDns=1 unifiedTun=1 ipv4Only=1",
        ].map(String::from);
        with_log(&harness, &lines);
        let events = harness.window.get_log_events().iter().collect::<Vec<_>>();
        assert!(events[0].title.contains("встроенный DNS"));
        assert!(events[1].title.contains("встроенный DNS"));
        assert!(events[2].title.contains("Mihomo 1.19.35 · единый TUN IPv4"));
        assert_eq!(events[1].level, LogLevel::Error);
    }

    #[test]
    fn log_tab_fakeip_and_tcp_paths() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let lines = [
            "22:01:00 UTC TcpStats interface=3 connections=234 unique=10 dnsOther=204 dnsUnknown=30",
            "22:01:01 UTC FakeIpStats generation=2 state=ready issued=15 refused=0 tcp=3 udp=2 tcpLimited=2 udpLimited=0 udpRingDrops=7",
            "22:01:02 UTC TcpPaths interface=3 generation=2 otherNetwork=4 otherUnexplained=0 missing=4 ambiguous=0 fakeIp=0 initialMismatch=0 newMismatch=1 dnsMismatch=0",
            "22:01:03 UTC FakeIpStats generation=3 state=failed issued=0 refused=0 tcp=0 udp=0",
            "22:01:04 UTC FakeIpAnswer interface=3 code=0 reason=conflict family=IPv4 addresses=1 conflicts=1 usable=0",
            "22:01:05 UTC AnswerBlocked interface=3 code=0 reason=conflict family=IPv6 addresses=1 conflicts=1 usable=0",
        ].map(String::from);
        with_log(&harness, &lines);
        let events = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(events.len(), 6);
        assert_eq!(events[4].level, LogLevel::Success);
        assert!(events[4].title.contains("общий IPv4"));
        assert_eq!(events[5].level, LogLevel::Error);
        assert!(events[0].title.contains("DNS неизвестен 30"));
        assert!(events[1].title.contains("выдано ответов 15"));
        assert_eq!(events[1].level, LogLevel::Warning);
        assert!(events[1].title.contains("SYN сверх лимита TCP 2"));
        assert!(events[1].title.contains("при заполнении буфера 7"));
        assert!(!events[1].title.contains("сверх лимита UDP"));
        assert_eq!(events[2].level, LogLevel::Warning);
        assert!(events[2].title.contains("правилом сети 4"));
        assert_eq!(events[3].level, LogLevel::Error);
    }

    #[test]
    fn log_tab_shared_ip_alternative() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let lines = [
            "22:01:00 UTC AnswerBlocked interface=55 code=0 reason=conflict family=IPv4 addresses=3 conflicts=1 usable=2",
            "22:01:01 UTC DnsAlternative interface=55 code=0",
        ].map(String::from);
        with_log(&harness, &lines);
        let events = window.get_log_events().iter().collect::<Vec<_>>();
        assert_eq!(events.len(), 2);
        assert!(events[0].title.contains("конфликтов 1 из 3, доступно 2"));
        assert_eq!(events[1].level, LogLevel::Success);
        assert!(
            events[1]
                .title
                .contains("другой DNS вернул доступный адрес")
        );
    }

    #[test]
    fn log_tab_dns_retries_and_recovery() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        with_log(&harness, &dns_history(true));
        field(window, "Поиск по журналу").set_accessible_value("1232");
        settle();
        let retry = button(window, "Интерфейс 55 · путь к DNS не подтверждён ×2");
        retry.invoke_accessible_default_action();
        settle();
        let raw = element(window, "Исходные записи", AccessibleRole::Text)
            .accessible_value()
            .unwrap();
        assert!(raw.contains("ResolverRouteSnapshot"));
        assert!(raw.contains("10:15:05.535") && raw.contains("10:15:07.085"));
        harness.press_key(Key::Return);
        assert!(!exists(window, "Исходные записи", AccessibleRole::Text));
        field(window, "Поиск по журналу").set_accessible_value("");
        settle();
        assert!(exists(
            window,
            "Интерфейс 55 · путь к DNS восстановлен",
            AccessibleRole::Button
        ));
        assert!(!exists(window, "Ошибка", AccessibleRole::Text));
        field(window, "Поиск по журналу").set_accessible_value("NoResolvers");
        settle();
        assert!(exists(
            window,
            "Интерфейс 55 · запрос DNS не отправлен",
            AccessibleRole::Button
        ));
        assert!(!exists(window, "Успех", AccessibleRole::Text));
    }

    fn dns_history(recovered: bool) -> Vec<String> {
        let mut lines = vec![
            "10:14:56 UTC Маршрутизация: включается".to_owned(),
            "10:15:07 UTC Маршрутизация: работает частично · «Личный» (AmneziaWG): не все маршруты подтверждены".to_owned(),
        ];
        if recovered {
            lines.push("10:15:07 UTC Маршрутизация: подключена".to_owned());
            lines.push(
                "10:15:09 UTC Маршрутизация: подключена · нет шлюза IPv6 в обычной сети".to_owned(),
            );
        }
        for (time, stage) in [
            ("05.535", "RouteNotSelected"),
            ("05.589", "ResolverRouteNotSelected"),
            ("07.035", "RouteNotSelected"),
            ("07.085", "ResolverRouteNotSelected"),
        ] {
            lines.push(format!(
                "2026-12-13 10:15:{time} UTC {stage} interface=55 code=1232 family=IPv4"
            ));
        }
        lines.push(
            "2026-12-13 10:15:07.560 UTC NoResolvers interface=55 code=0 socketInterface=none"
                .into(),
        );
        if recovered {
            lines.push("2026-12-13 10:15:09.067 UTC NoIPv6Gateway interface=9 code=0".into());
        }
        lines.push("2026-12-13 10:15:05.613 UTC ResolverRouteSnapshot interface=55 requestedPrefix=32 lookupCode=1232 exactRouteCode=0".into());
        if recovered {
            lines.push(
                "2026-12-13 10:15:07.815 UTC ResolverRouteRecovered interface=55 selectedPrefix=32"
                    .into(),
            );
        }
        lines
    }

    #[test]
    fn log_tab_keeps_independent_failures_and_retries_apart() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let lines = [
            "2026-12-13 12:00:00.001 UTC ResolverRouteNotSelected interface=55 code=1232 family=IPv4 count=4 last=2026-12-13 12:00:00.009 UTC",
            "2026-12-13 12:00:00.012 UTC ResolverRouteNotSelected interface=7 code=1232 family=IPv4",
            "2026-12-13 12:00:00.015 UTC ResolverRouteNotSelected interface=55 code=5 family=IPv4",
            "2026-12-13 12:00:00.019 UTC ResolverRouteRecovered interface=55 selectedPrefix=32",
            "2026-12-13 12:00:00.021 UTC ResolverRouteNotSelected interface=55 code=5 family=IPv4",
            "2026-12-13 12:00:00.023 UTC UnknownStage",
        ].map(String::from);
        with_log(&harness, &lines);
        assert_eq!(window.get_log_events().row_count(), 6);
        assert!(exists(
            window,
            "Интерфейс 55 · путь к DNS не подтверждён ×4",
            AccessibleRole::Button
        ));
        field(window, "Поиск по журналу").set_accessible_value("восстановлен");
        settle();
        assert_eq!(log_shown(&harness), lines[3]);
    }

    #[test]
    fn log_tab_notice_mihomo_wake_recovery() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let line =
            "00:38:52 UTC Маршрутизация: восстановление соединения · раздельная защита направлений";
        let mut snapshot = state(
            true,
            json!([{"id":"work","name":"Работа","vpn":"profile","enabled":true,
            "tunnel":{"phase":"connecting","outcome":"blocked"}}]),
        );
        for (phase, result) in [("blocked", "blocked"), ("degraded", "partial")] {
            snapshot["phase"] = json!(phase);
            snapshot["protection"] =
                json!({"mode":"mihomo_independent","result":result,"recovering_after_sleep":true});
            harness.reply(
                "poll",
                json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":[line]}}),
            );
            assert_eq!(window.get_status(), WAKE_RECOVERY);
            assert_eq!(window.get_headline(), WAKE_RECOVERY);
            assert_eq!(window.get_log_heading(), WAKE_RECOVERY);
            assert_eq!(window.get_icon_state(), TrayState::Transition);
            let event = window.get_log_events().row_data(0).unwrap();
            assert_eq!(event.level, LogLevel::Info);
            assert_eq!(event.title, WAKE_RECOVERY);
            assert_eq!(event.raw, line);
            let notice = harness.shell.notice.take().unwrap();
            assert_eq!(notice.title, WAKE_RECOVERY);
            assert!(!notice.problem);
        }
        snapshot["protection"]["result"] = json!("unconfirmed");
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":[
            "00:39:10 UTC Маршрутизация: подключения недоступны · DNS недоступен"]}}),
        );
        assert_eq!(window.get_icon_state(), TrayState::Error);
        assert_eq!(
            window.get_log_events().row_data(0).unwrap().level,
            LogLevel::Error
        );
        assert!(harness.shell.notice.take().unwrap().problem);
    }

    #[test]
    fn log_tab_notice_mihomo_dns_timeout_blocks_all_directions() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let mut down = state(
            true,
            json!([
                {"id":"work","name":"Работа","vpn":"work","enabled":true,"tunnel":{"phase":"error","outcome":"dns_unavailable","traffic":"DNS недоступен"}},
                {"id":"personal","name":"Личный","vpn":"wg","enabled":true,"tunnel":{"phase":"error","outcome":"dns_unavailable","traffic":"DNS недоступен"}},
                {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true,"tunnel":{"phase":"connecting","traffic":"подключение · трафик заблокирован"}}
            ]),
        );
        down["phase"] = json!("blocked");
        let summary = "Коммутатор 1.1.1, служба 1.1.1\nМаршрутизация: подключения недоступны · «Работа» (OpenVPN): DNS недоступен · «Личный» (AmneziaWG): DNS недоступен · «Напрямую»: без VPN · подключение · трафик заблокирован";
        harness.reply(
            "poll",
            json!({"state":down,"log":{"summary":summary,"lines":[]}}),
        );
        assert_eq!(window.get_status(), "Трафик заблокирован");
        assert_eq!(window.get_log_heading(), "Трафик заблокирован");
        assert_eq!(window.get_icon_state(), TrayState::Error);
        assert_eq!(
            window.get_log_directions().row_data(2).unwrap().detail,
            "Трафик заблокирован"
        );
        assert_eq!(
            window.get_log_directions().row_data(0).unwrap().detail,
            "DNS недоступен"
        );
        let notice = harness.shell.notice.take().unwrap();
        assert_eq!(notice.title, "Трафик заблокирован");
        assert!(notice.body.contains("DNS недоступен"));
        harness.reply("poll", json!({"state":state(true, json!([]))}));
        assert_eq!(
            harness.shell.notice.take().unwrap().title,
            "VPN восстановлен"
        );
    }

    #[test]
    fn log_tab_dns_failure_only_marks_the_affected_direction() {
        let mut snapshot = state(
            true,
            json!([
                {"id":"work","name":"Работа","vpn":"work","enabled":true,"tunnel":{"phase":"connected"}},
                {"id":"personal","name":"Личный","vpn":"wg","enabled":true,"tunnel":{"phase":"connecting","pending_routes":true,"traffic":"неподтверждённые маршруты заблокированы"}},
                {"id":"direct","name":"Напрямую","vpn":"direct","enabled":true,"tunnel":{"phase":"connected"}}
            ]),
        );
        snapshot["phase"] = json!("degraded");
        snapshot["profiles"] = json!([{"id":"work","kind":"openvpn","name":"private.example"},{"id":"wg","kind":"amneziawg"}]);
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_page(4);
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,
            "interfaces":{"work":3,"personal":55,"direct":9},"dns_unavailable":["personal"],"lines":dns_history(false)}}),
        );
        assert_eq!(window.get_log_heading(), "Маршрутизация работает частично");
        let rows: Vec<_> = window
            .get_log_directions()
            .iter()
            .map(|d| (d.name.to_string(), d.detail.to_string()))
            .collect();
        assert_eq!(
            rows,
            [
                ("Работа".into(), "Подключён".into()),
                ("Личный".into(), "DNS недоступен".into()),
                ("Напрямую".into(), "Без VPN".into())
            ]
        );
        assert!(exists(
            window,
            "«Личный» · DNS недоступен",
            AccessibleRole::Button
        ));
        assert!(!exists(window, "private.example", AccessibleRole::Text));
        assert_eq!(window.get_log_events().row_count(), 3);
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,
            "interfaces":{"work":3,"personal":55,"direct":9},"lines":dns_history(false)}}),
        );
        assert_eq!(
            window.get_log_directions().row_data(1).unwrap().detail,
            "Проверка маршрутов"
        );
        assert!(!exists(window, "DNS недоступен", AccessibleRole::Text));
        snapshot["phase"] = json!("protected");
        snapshot["routes"][1]["tunnel"] = json!({"phase":"connected"});
        harness.resize(MIN_WINDOW);
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,
            "interfaces":{"work":3,"personal":55,"direct":9},"lines":dns_history(true)}}),
        );
        assert_eq!(window.get_log_events().row_count(), 5);
        assert_inside_window(window, button(window, "Подключение началось"));
        assert_inside_window(window, button(window, "Нет шлюза IPv6 в обычной сети"));
        harness.reply("poll", json!({"unavailable":true}));
        assert!(exists(window, "Последние данные", AccessibleRole::Text));
    }

    #[test]
    fn log_tab_distinguishes_loading_empty_and_filtered_and_copies_summary() {
        let harness = Harness::new(traffic_state(true, true, json!([])));
        let window = &harness.window;
        window.set_show_traffic(true);
        window.set_page(4);
        settle();
        element(window, "Журнал", AccessibleRole::Tab).invoke_accessible_default_action();
        assert_eq!(harness.next_request()["view_log"], true);
        assert!(exists(window, "Загрузка журнала…", AccessibleRole::Text));
        harness.reply(
            "snapshot",
            json!({"log":{"summary":LOG_SUMMARY,"lines":[]}}),
        );
        assert!(exists(window, "Записей пока нет", AccessibleRole::Text));
        field(window, "Поиск по журналу").set_accessible_value("нет");
        settle();
        assert!(exists(window, "Записей пока нет", AccessibleRole::Text));
        with_log(&harness, &["Событие".to_owned()]);
        assert!(exists(window, "Совпадений нет", AccessibleRole::Text));
        window.invoke_copy_log(false);
        assert_eq!(
            harness.next_request(),
            json!({"op":"copy_log","lines":[],"text":window.get_log_summary().as_str()})
        );
        assert!(!exists(window, "Загрузка журнала…", AccessibleRole::Text));
        harness.reply("copy_log", json!({}));
        element(window, "Трафик", AccessibleRole::Tab).invoke_accessible_default_action();
        assert_eq!(harness.next_request()["view_traffic"], true);
        element(window, "Журнал", AccessibleRole::Tab).invoke_accessible_default_action();
        assert_eq!(harness.next_request()["view_log"], true);
        assert_eq!(window.get_log_query(), "нет");
    }

    #[test]
    fn the_log_filters_as_typed_and_shows_the_last_lines_asked_for() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.set_page(4);
        settle();
        let lines: Vec<String> = (1..=30).map(|n| format!("{n:02} Событие")).collect();
        with_log(&harness, &lines);
        let shown = log_shown(&harness);
        assert_eq!(shown.lines().count(), 20, "«Последние 20» at first");
        assert!(shown.starts_with("11 Событие") && shown.ends_with("30 Событие"));
        assert!(
            window
                .get_log_summary()
                .starts_with("Коммутатор 1.0, служба 1.0")
        );
        #[cfg(windows)]
        assert!(
            window.get_log_summary().contains(", оболочка Slint ")
                && window
                    .get_log_summary()
                    .ends_with("\nВключённых направлений нет"),
            "the shell names its own version on the first line"
        );

        // Filtered as typed, case ignored, over every line kept.
        field(window, "Поиск по журналу").set_accessible_value("0 СОБЫТИЕ");
        settle();
        assert_eq!(log_shown(&harness).lines().count(), 3);
        assert!(log_shown(&harness).starts_with("10 Событие"));
        field(window, "Поиск по журналу").set_accessible_value("");
        window.set_log_size(1);
        window.invoke_log_filter_changed();
        assert_eq!(log_shown(&harness).lines().count(), 30, "«Последние 50»");
        assert!(!exists(
            window,
            "Прокручивать к новым",
            AccessibleRole::Checkbox
        ));
        assert!(!exists(
            window,
            "Загрузить диагностику",
            AccessibleRole::Button
        ));

        // New lines wait while text is selected, so the selection stays.
        window.set_log_selected(true);
        with_log(&harness, &["31 Событие".to_string()]);
        assert!(log_shown(&harness).starts_with("01 Событие"));
        window.set_log_selected(false);
        window.invoke_log_filter_changed();
        assert_eq!(log_shown(&harness), "31 Событие");
    }

    #[test]
    fn log_tab_legacy_switch_while_ipv6_warning_remains() {
        let snapshot = state(
            true,
            json!([
                route("office", "Работа", true, ""),
                route("home", "Личный", true, "")
            ]),
        );
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_page(4);
        let warning = " · «Напрямую»: без VPN · нет шлюза IPv6 в обычной сети";
        let both = "Маршрутизация: подключена · «Работа» (OpenVPN): подключён · «Личный» (AmneziaWG): подключён";
        let lines = [
            format!("10:32:34 UTC {both}{warning}"),
            format!(
                "11:10:03 UTC Маршрутизация: подключена · «Личный» (AmneziaWG): подключён{warning}"
            ),
            format!(
                "11:15:10 UTC Маршрутизация: работает частично · «Работа» (OpenVPN): подключается · «Личный» (AmneziaWG): подключён{warning}"
            ),
            format!("11:15:11 UTC {both}{warning}"),
        ];
        harness.reply(
            "poll",
            json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":lines}}),
        );
        assert!(exists(
            window,
            "Направление «Работа» выключено",
            AccessibleRole::Button
        ));
        assert!(exists(
            window,
            "Направление «Работа» включено",
            AccessibleRole::Button
        ));
        assert_eq!(
            window
                .get_log_events()
                .iter()
                .filter(|e| e.level == LogLevel::Warning)
                .count(),
            1
        );
        assert!(exists(window, "Успех", AccessibleRole::Text));
    }

    #[test]
    fn log_tab_reports_disabling_work_while_personal_is_connected() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let personal = "Маршрутизация: подключена · «Личный» (OpenVPN): подключён";
        with_log(
            &harness,
            &[
                format!("2026-12-13 12:00:00.002 UTC {personal} · «Работа» (OpenVPN): подключён"),
                format!("2026-12-13 12:00:05.001 UTC Направление «Работа» выключено · {personal}"),
            ],
        );
        assert!(exists(
            window,
            "Направление «Работа» выключено",
            AccessibleRole::Button
        ));
        field(window, "Поиск по журналу").set_accessible_value("Работа");
        settle();
        window.invoke_copy_log(false);
        assert!(
            harness.next_request()["lines"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()
                .as_str()
                .unwrap()
                .ends_with("[Событие] Направление «Работа» выключено")
        );
    }

    #[test]
    fn log_tab_full_day_includes_earlier_sessions() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.set_page(4);
        window.set_log_size((LOG_SIZES.len() - 1) as i32);
        window.set_report_full(true);
        let lines: Vec<_> = (0..300)
            .map(|i| format!("05:00:00.{i:03} UTC Сеанс {i} · Проверка DNS · нет ответа"))
            .collect();
        with_log(&harness, &lines);
        assert_eq!(window.get_log_events().row_count(), 300);
        assert_eq!(
            window.get_log_events().row_data(0).unwrap().level,
            LogLevel::Warning
        );
    }

    #[test]
    fn log_tab_newest_state_survives_older_dns_rows() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let mut lines = vec!["2026-12-13 12:01:00.001 UTC Маршрутизация: выключена".to_owned()];
        lines.extend(
            (0..20)
                .map(|i| format!("2026-12-13 12:00:{i:02}.000 UTC Socket interface=55 code={i}")),
        );
        with_log(&harness, &lines);
        assert_eq!(log_shown(&harness).lines().count(), 20);
        assert!(log_shown(&harness).starts_with(&lines[0]));
        assert!(!log_shown(&harness).contains(&lines[1]));
    }

    #[test]
    fn log_tab_keeps_expanded_record_when_poll_shifts_the_list() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        window.set_page(4);
        let mut lines: Vec<_> = (1..=20).map(|i| format!("Строка {i}")).collect();
        with_log(&harness, &lines);
        button(window, "Строка 17").invoke_accessible_default_action();
        settle();
        lines.remove(0);
        lines.push("Строка 21".into());
        with_log(&harness, &lines);
        assert_eq!(
            button(window, "Строка 17").accessible_expanded(),
            Some(true)
        );
        assert_eq!(
            button(window, "Строка 18").accessible_expanded(),
            Some(false)
        );
        assert_inside_window(
            window,
            element(window, "Исходные записи", AccessibleRole::Text),
        );
        with_log(&harness, &["Другая запись".into()]);
        assert!(!exists(window, "Исходные записи", AccessibleRole::Text));
    }

    #[test]
    fn log_tab_returns_from_another_page_and_reveals_the_last_record() {
        let harness = Harness::new(state(true, json!([])));
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        window.set_page(4);
        let lines: Vec<_> = (1..=25).map(|i| format!("Строка {i}")).collect();
        with_log(&harness, &lines);
        button(window, "Строка 25").invoke_accessible_default_action();
        settle();
        assert_inside_window(
            window,
            element(window, "Исходные записи", AccessibleRole::Text),
        );
        window.set_log_selected(true);
        window.invoke_open_page(3);
        settle();
        window.invoke_open_page(4);
        with_log(&harness, &["Свежая запись".into()]);
        assert_eq!(log_shown(&harness), "Свежая запись");
    }

    #[test]
    fn log_tab_layout_and_scroll_in_both_themes() {
        let name = "Очень длинное название рабочего направления с большим количеством правил";
        let routes = (1..=24)
            .map(|i| route(&i.to_string(), &format!("{name} {i}"), true, ""))
            .collect();
        let snapshot = state(true, Value::Array(routes));
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_page(4);
        for dark in [false, true] {
            window.global::<Ink>().set_dark(dark);
            assert_ne!(
                window.global::<Ink>().get_error(),
                window.global::<Ink>().get_warning()
            );
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                harness.resize(size);
                let lines: Vec<_> = (1..=40).map(|n| format!("Строка {n}")).collect();
                harness.reply(
                    "poll",
                    json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":lines}}),
                );
                assert_inside_window(window, button(window, "Действия диагностики"));
                assert!(!exists(window, "Направления", AccessibleRole::Text));
                assert!(!exists(window, &format!("{name} 1"), AccessibleRole::Text));
                let latest = button(window, "Строка 40");
                assert_inside_window(window, latest.clone());
                let events = element(window, "Журнал", AccessibleRole::Text);
                let visible_rows = events.size().height / latest.size().height;
                assert!(visible_rows >= 8. && (visible_rows - visible_rows.round()).abs() < 0.01);
                let before = button(window, "Строка 40").absolute_position().y;
                harness.scroll_down(button(window, "Строка 40"), -2000.);
                assert_inside_window(window, button(window, "Строка 21"));
                assert!(before > button(window, "Строка 21").absolute_position().y);
                let updated: Vec<_> = (1..=41).map(|n| format!("Строка {n}")).collect();
                harness.reply(
                    "poll",
                    json!({"state":snapshot,"log":{"summary":LOG_SUMMARY,"lines":updated}}),
                );
                assert_inside_window(window, button(window, "Строка 22"));
                harness.scroll_down(button(window, "Строка 22"), 2000.);
                settle();
                assert_inside_window(window, button(window, "Строка 41"));
                window.set_sheet(Sheet::System);
                settle();
                assert_inside_window(window, in_sheet(window, "Закрыть", AccessibleRole::Button));
                harness.press_key(Key::Escape);
            }
        }
    }

    #[test]
    fn log_tab_local_midnight_keeps_utc_in_report_and_search() {
        let mut snapshot = state(true, json!([]));
        snapshot["utc_offset"] = json!(-12600);
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.set_page(4);
        let lines = [
            "2024-03-01 03:29:59.042 UTC Windows interface=30 code=5",
            "2024-03-01 03:30:05.000 UTC Маршрутизация: включается",
        ];
        h.reply(
            "poll",
            json!({"state":snapshot, "log":{"summary":LOG_SUMMARY,"lines":lines}}),
        );
        assert_eq!(w.get_log_date(), "2024-02-29 — 2024-03-01");
        assert_eq!(w.get_time_zone(), "UTC−3:30");
        assert_eq!(w.get_log_events().row_data(0).unwrap().time, "23:59:59");
        for query in ["23:59:59", "2024-02-29", "2024-02-29 23:59", "03:29:59.042"] {
            field(w, "Поиск по журналу").set_accessible_value(query);
            settle();
            assert_eq!(w.get_log_count(), 1, "{query}");
        }
        w.invoke_copy_log(true);
        let report = h.next_request();
        assert!(
            report["lines"][1]
                .as_str()
                .unwrap()
                .starts_with("2024-03-01 03:29:59.042 ")
        );
        assert_eq!(report["lines"][4], lines[0]);
    }

    #[test]
    fn log_tab_mac_time_and_original_order() {
        let mut state = state(true, json!([]));
        state["utc_offset"] = json!(10800);
        let harness = Harness::new(state.clone());
        let window = &harness.window;
        window.set_page(4);
        let original = "2026-12-13 01:15:07 [mgmt:1] >STATE:1797124507,CONNECTED,SUCCESS";
        harness.reply(
            "poll",
            json!({"state":state,"log":{"summary":"Коммутатор 1, компонент 1","system":"macOS 14",
            "utc":{"2026-12-13 01:15:07":"2026-12-12 22:15:07"},"lines":[original]}}),
        );
        assert!(exists(window, "01:15:07", AccessibleRole::Text));
        assert!(exists(window, "VPN подключён", AccessibleRole::Button));
        assert!(exists(window, "UTC+3 · 2026-12-13", AccessibleRole::Text));
        assert_eq!(
            window.get_log_events().row_data(0).unwrap().stamp,
            "2026-12-12 22:15:07"
        );
        assert!(exists(window, "Успех", AccessibleRole::Text));
        assert_eq!(log_shown(&harness), original);
        harness.reply(
            "poll",
            json!({"state":state,"log":{"summary":"Коммутатор 1, компонент 1",
            "utc":{"2026-12-13 01:15:07":"2026-12-12 22:15:07"},
            "lines":["2026-12-13 01:15:07 [router] Ошибка применения политики: отказ"]}}),
        );
        assert!(exists(
            window,
            "Не удалось применить правила маршрутизации",
            AccessibleRole::Button
        ));
        assert!(exists(window, "Ошибка", AccessibleRole::Text));
    }

    #[test]
    fn log_tab_report_copies_the_preview_with_or_without_a_filter() {
        for query in ["", "1232"] {
            let harness = Harness::new(state(true, json!([])));
            let window = &harness.window;
            window.set_page(4);
            let lines = dns_history(true);
            with_log(&harness, &lines);
            field(window, "Поиск по журналу").set_accessible_value(query);
            settle();
            window.invoke_copy_log(true);
            let request = harness.next_request();
            assert_eq!(request["op"], "preview_log");
            let content = request["lines"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            let raw = lines
                .iter()
                .filter(|s| s.contains(query))
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            assert!(content.ends_with(&format!("Исходные записи\n{raw}")));
            let report = format!(
                "{}\nWindows 11\nПроверка DNS: Работа\n\n{content}",
                request["text"].as_str().unwrap()
            );
            harness.reply("preview_log", json!({"report":report}));
            with_log(&harness, &["другая запись".into()]);
            for full in [false, true] {
                if full {
                    in_sheet(window, "Все исходные записи", AccessibleRole::Checkbox)
                        .invoke_accessible_default_action();
                    settle();
                }
                let preview = in_sheet(window, "Отчёт", AccessibleRole::Text)
                    .accessible_value()
                    .unwrap();
                assert!(preview.contains("[Внимание]") && preview.contains("Проверка DNS: Работа"));
                assert_eq!(preview.contains("ResolverRouteSnapshot"), full);
                assert_eq!(preview.contains("шлюза IPv6"), query.is_empty());
                if full {
                    assert_eq!(preview, report.as_str());
                }
                in_sheet(window, "Скопировать", AccessibleRole::Button)
                    .invoke_accessible_default_action();
                assert_eq!(
                    harness.next_request(),
                    json!({"op":"copy_log","text":preview.as_str()})
                );
                harness.reply("copy_log", json!({}));
                i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(1600));
                settle();
            }
        }
    }

    #[test]
    fn the_log_copies_the_shown_lines_and_says_so_for_a_moment() {
        let harness = Harness::new(state(false, json!([])));
        let window = &harness.window;
        window.set_page(4);
        settle();
        window.invoke_load_log();
        assert_eq!(
            harness.next_request(),
            json!({"op":"snapshot","view_log":true,"view_traffic":false,"view_monitor":false}),
            "the log loads as soon as it is opened"
        );
        let lines: Vec<String> = ["первое", "Ошибка: второе", "третье"]
            .map(String::from)
            .to_vec();
        with_log(&harness, &lines);
        field(window, "Поиск по журналу").set_accessible_value("е");
        settle();
        window.invoke_copy_log(false);
        assert_eq!(
            harness.next_request(),
            json!({"op":"copy_log","text":window.get_log_summary().as_str(),
                "lines":["События · UTC","[Событие] первое","[Ошибка] Ошибка: второе","[Событие] третье"]})
        );
        harness.reply("copy_log", json!({}));
        assert!(exists(window, "Скопировано", AccessibleRole::Text));
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(1600));
        settle();
        assert!(!exists(window, "Скопировано", AccessibleRole::Text));
        assert!(!exists(window, "Скопировать", AccessibleRole::Button));
        assert_inside_window(window, button(window, "Действия диагностики"));
    }

    #[test]
    fn profile_sheet_keeps_actions_visible_and_escape_returns_to_navigation() {
        let harness = Harness::new(with_profiles_to_replace());
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        element(window, "VPN", AccessibleRole::ListItem)
            .mock_single_click(slint::platform::PointerEventButton::Left);
        settle();
        harness.profile_action("Офис", Key::DownArrow);
        window.set_sheet_error("Проверьте содержимое файла. ".repeat(100).into());
        settle();
        assert_inside_window(window, button(window, "Сохранить и применить"));
        let height = field(window, "Текст профиля").size().height;
        harness.resize(DEFAULT_WINDOW);
        assert!(field(window, "Текст профиля").size().height > height);
        element(window, "Обзор", AccessibleRole::ListItem)
            .mock_single_click(slint::platform::PointerEventButton::Left);
        assert_eq!(window.get_page(), 2);
        harness.press_key(Key::Escape);
        assert_eq!(window.get_sheet(), Sheet::Closed);
        harness.press_key(Key::DownArrow);
        assert_eq!(
            window.get_page(),
            if window.get_on_windows() { 4 } else { 3 }
        );
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn a_profile_is_replaced_by_a_new_text_and_the_sheet_closes_once_saved() {
        let harness = Harness::new(with_profiles_to_replace());
        let window = &harness.window;
        window.set_page(2);
        settle();
        // Xray has no replacement entry. The first action asks for deletion.
        harness.profile_action("Ссылка", Key::DownArrow);
        assert!(window.get_dialog_open());
        assert_eq!(window.get_dialog_title(), "Удалить VPN «Ссылка»?");
        harness.press_key(Key::Escape);
        assert!(!window.get_dialog_open());
        assert!(harness.sent.try_recv().is_err());
        harness.profile_action("Офис", Key::DownArrow);
        settle();
        assert_eq!(window.get_sheet(), Sheet::Replace);
        assert!(exists(window, "Профиль OpenVPN", AccessibleRole::Text));
        button(window, "Сохранить и применить").invoke_accessible_default_action();
        assert!(harness.sent.try_recv().is_err(), "nothing to save yet");

        field(window, "Текст профиля").set_accessible_value("client\ndev tun\n");
        settle();
        button(window, "Сохранить и применить").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"replace_profile","id":"office","text":"client\ndev tun\n"})
        );
        assert!(exists(
            window,
            "Сохранение",
            AccessibleRole::ProgressIndicator
        ));
        harness.reply(
            "replace_profile",
            json!({"error": "Вставьте профиль OpenVPN: файл .ovpn."}),
        );
        assert!(!exists(
            window,
            "Сохранение",
            AccessibleRole::ProgressIndicator
        ));
        assert_eq!(
            window.get_sheet(),
            Sheet::Replace,
            "a refused profile stays to be fixed"
        );
        assert!(exists(
            window,
            "Вставьте профиль OpenVPN: файл .ovpn.",
            AccessibleRole::Text
        ));
        assert_eq!(
            window.get_error(),
            "",
            "said in the sheet, not over the page"
        );

        button(window, "Сохранить и применить").invoke_accessible_default_action();
        harness.next_request();
        harness.reply("replace_profile", json!({"replaced": true}));
        assert_eq!(window.get_sheet(), Sheet::Closed);
    }

    #[test]
    fn a_replacing_profile_may_come_from_a_picked_or_dropped_file() {
        let harness = Harness::new(with_profiles_to_replace());
        let window = &harness.window;
        window.set_page(2);
        settle();
        harness.profile_action("Офис", Key::DownArrow);
        settle();
        button(window, "Выбрать файл…").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"replace_file","id":"office"})
        );
        harness.reply("replace_file", json!({}));
        assert_eq!(
            window.get_sheet(),
            Sheet::Replace,
            "a closed picker keeps the sheet"
        );

        window.invoke_drop_file("C:\\office.ovpn".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"replace_path","id":"office","text":"C:\\office.ovpn"})
        );
        harness.reply("replace_path", json!({"replaced": true}));
        assert_eq!(window.get_sheet(), Sheet::Closed);
    }

    #[test]
    fn only_the_vpn_page_pings_the_profile() {
        let mut snapshot = state(false, json!([route("work", "Работа", true, "")]));
        snapshot["choices"] =
            json!([{"id":"profile","name":"Профиль","ping":{"key":"p","host":"p.example"}}]);
        snapshot["profiles"] = snapshot["choices"].clone();
        snapshot["pings"] = json!({"p": 12});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.open_routes(0);
        assert!(!exists(window, "Проверить ping", AccessibleRole::Button));
        window.set_page(2);
        settle();
        assert!(exists(window, "12 мс", AccessibleRole::Text));
        harness.profile_action("Профиль", Key::DownArrow);
        let request = harness.next_request();
        assert_eq!(request["targets"][0]["host"], "p.example");
        assert_eq!(
            request["id"], "profile",
            "the client must identify the selected VPN"
        );
        snapshot["pinging"] = json!(["p"]);
        harness.reply("ping", json!({"state": snapshot.clone()}));
        assert!(exists(
            window,
            "Проверка ping",
            AccessibleRole::ProgressIndicator
        ));
        snapshot["pinging"] = json!([]);
        snapshot["pings"] = json!({"p": 24});
        harness.reply("poll", json!({"state": snapshot.clone()}));
        assert!(exists(window, "24 мс", AccessibleRole::Text));
        assert!(!exists(
            window,
            "Проверка ping",
            AccessibleRole::ProgressIndicator
        ));
        for path in ["tunnel", "unavailable"] {
            snapshot["ping_paths"] = json!({"p": path});
            harness.reply("poll", json!({"state": snapshot}));
            assert_eq!(harness.shell.ping_of("profile").text, "—");
        }
    }

    #[test]
    fn compact_vpn_card_keeps_the_status_beside_an_unassigned_profile() {
        let mut snapshot = state(false, json!([]));
        snapshot["profiles"] = json!([{
            "id":"home","name":"Второй профиль с длинным названием",
            "kind":"amneziawg","detail":"AmneziaWG","editable":true
        }]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_on_windows(false);
        window.set_page(2);
        harness.resize(MIN_WINDOW);
        let engine = element(window, "AmneziaWG", AccessibleRole::Text);
        let usage = element(window, "не используется", AccessibleRole::Text);
        assert!(usage.absolute_position().y >= engine.absolute_position().y + engine.size().height);
        assert_inside_window(window, usage);
        assert_inside_window(window, element(window, "Отключено", AccessibleRole::Text));
        assert_inside_window(window, button(window, "К маршрутам"));
    }

    #[test]
    fn vpn_header_adds_another_profile_without_a_menu() {
        for windows in [false, true] {
            let h = Harness::new(general_state());
            let w = &h.window;
            w.set_on_windows(windows);
            w.set_page(2);
            w.set_update_phase("ready".into());
            w.set_update_version("1.2.3".into());
            h.resize(MIN_WINDOW);
            let add = button(w, "Добавить VPN…");
            let update = button(w, "Обновление 1.2.3 скачано");
            assert_inside_window(w, add.clone());
            assert_inside_window(w, update.clone());
            assert!(add.absolute_position().x + add.size().width <= update.absolute_position().x);
            add.invoke_accessible_default_action();
            settle();
            assert_eq!(w.get_sheet(), Sheet::Add);
        }
    }

    // Accessibility actions skip pointer dispatch and cannot detect a focus
    // scope that swallows the first press inside a disclosure.
    fn left_click_at(w: &DesktopWindow, x: f32, y: f32) {
        cursor_at(w, x, y);
        let position = slint::LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        settle();
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        settle();
    }

    #[test]
    fn openvpn_disclosure_responds_to_the_first_click() {
        for windows in [true, false] {
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                let mut snapshot = state(true, json!([]));
                snapshot["profiles"] = json!([{"id":"office","name":"Офис","kind":"openvpn",
                    "detail":"OpenVPN","needs_key_password":true,"has_key_password":true,"editable":true}]);
                let h = Harness::new(snapshot.clone());
                let w = &h.window;
                w.set_on_windows(windows);
                w.set_page(2);
                h.resize(size);
                let expanded = || exists(w, "Пароль ключа", AccessibleRole::TextInput);
                let click = |arrow: bool| {
                    let header = button(w, "Данные OpenVPN");
                    let p = header.absolute_position();
                    let s = header.size();
                    let x = if arrow { 12. } else { s.width * 0.6 };
                    left_click_at(w, p.x + x, p.y + s.height * 0.5);
                };
                assert!(!expanded());
                click(false);
                assert!(expanded(), "first click on the title, windows={windows}");
                h.reply("poll", json!({"state":snapshot}));
                assert!(expanded());
                click(true);
                assert!(!expanded(), "first click on the arrow");
                h.press_key(Key::Return);
                assert!(expanded(), "keyboard focus after the click");
            }
        }
    }

    #[test]
    fn compact_vpn_cards_keep_actions_and_saved_key_accessible() {
        let mut snapshot = state(false, json!([]));
        snapshot["profiles"] = json!([
            {"id":"wg","name":"Рабочий","kind":"amneziawg","detail":"WireGuard","editable":true,"ping":{"key":"w","host":"test.example"}},
            {"id":"office","name":"Офис","kind":"openvpn","detail":"OpenVPN","needs_key_password":true,"has_key_password":true,"editable":true,"ping":{"key":"o","host":"test.example"}}
        ]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window.set_page(2);
        let mut disclosure_width = None;
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            let disclosure = button(window, "Данные OpenVPN");
            let width = disclosure.size().width;
            assert!(width > 0. && width < size.width * 0.5);
            assert_eq!(width, *disclosure_width.get_or_insert(width));
            assert_eq!(
                cursor_over(window, disclosure),
                i_slint_core::cursor::MouseCursorInner::BuiltIn(
                    i_slint_core::items::BuiltInMouseCursor::Pointer
                )
            );
            assert!(!exists(window, "Профили VPN", AccessibleRole::Text));
            assert!(!exists(window, "Пароль ключа", AccessibleRole::TextInput));
            assert_inside_window(window, button(window, "Действия с профилем «Офис»"));
            assert_inside_window(window, button(window, "Действия с профилем «Рабочий»"));
            for engine in ["WireGuard", "OpenVPN"] {
                assert_inside_window(window, element(window, engine, AccessibleRole::Image));
            }
        }
        harness.resize(MIN_WINDOW);
        harness.profile_action("Офис", Key::UpArrow);
        assert_eq!(window.get_dialog_title(), "Удалить VPN «Офис»?");
        harness.press_key(Key::Escape);
        assert!(harness.sent.try_recv().is_err());
        button(window, "Данные OpenVPN").invoke_accessible_default_action();
        settle();
        assert_inside_window(window, field(window, "Пароль ключа"));
    }

    #[test]
    fn windows_ping_follows_active_tunnels_on_profiles() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["profiles"] = json!([{"id":"profile", "name":"Офис", "kind":"openvpn",
            "ping":{"key":"p","host":"test.example"}}]);
        snapshot["pings"] = json!({"p": 42});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_on_windows(true);
        window.set_page(2);
        settle();
        let enabled = || !window.get_profiles().row_data(0).unwrap().ping.disabled;
        assert!(enabled());
        assert!(exists(window, "42 мс", AccessibleRole::Text));
        for phase in ["connecting", "connected", "reconnecting"] {
            snapshot["routes"][0]["tunnel"] = json!({"phase":phase});
            harness.reply("poll", json!({"state":snapshot}));
            assert!(!enabled());
            assert!(!exists(window, "42 мс", AccessibleRole::Text));
            harness.profile_action("Офис", Key::DownArrow);
            assert!(harness.sent.try_recv().is_err());
            harness.press_key(Key::Escape);
            window.invoke_ping_vpn("profile".into());
            assert!(harness.sent.try_recv().is_err());
        }
        harness.open_routes(0);
        assert!(!exists(window, "Проверить ping", AccessibleRole::Button));
        window.set_page(2);
        settle();
        assert!(!enabled());
        snapshot["routes"][0]["tunnel"] = Value::Null;
        harness.reply("poll", json!({"state":snapshot}));
        assert!(enabled());
        harness.profile_action("Офис", Key::DownArrow);
        assert_eq!(harness.next_request()["id"], "profile");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"connected"});
        harness.reply("ping", json!({"state":snapshot}));
        assert!(!enabled());
        window.set_on_windows(false);
        harness.reply("poll", json!({"state":snapshot}));
        assert!(enabled(), "macOS can ping through the tunnel");
    }

    #[test]
    fn windows_ping_leaves_other_profiles_and_xray_available() {
        let mut snapshot = state(
            true,
            json!([
                {"id":"home","name":"Личный","vpn":"wg","enabled":true,"tunnel":{"phase":"connected"}},
                {"id":"proxy","name":"Прокси","vpn":"link","enabled":true,"tunnel":{"phase":"connected"}}
            ]),
        );
        snapshot["profiles"] = json!([
            {"id":"wg","kind":"amneziawg","ping":{"key":"wg|host","host":"host"}},
            {"id":"office","kind":"openvpn","ping":{"key":"office|host","host":"host"}},
            {"id":"link","kind":"xray","ping":{"key":"host:443","host":"host","port":443}}
        ]);
        let harness = Harness::new(snapshot.clone());
        harness.window.set_on_windows(true);
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.shell.ping("wg"), Next::Nothing);
        for id in ["office", "link"] {
            assert!(!harness.shell.ping_of(id).disabled);
            assert!(matches!(harness.shell.ping(id), Next::Send(_)));
        }
    }

    #[test]
    fn saving_rules_sends_the_text_and_a_refusal_keeps_the_edit() {
        let routes = json!([route("work", "Работа", true, "work.example")]);
        let harness = Harness::new(state(false, routes.clone()));
        let window = &harness.window;
        window.set_page(1);
        window.set_selected(0);
        settle();

        field(window, "Правила").set_accessible_value("work.example\nnew.example");
        settle();
        assert!(window.get_dirty());
        assert_eq!(window.get_rules_error(), "");
        button(window, "Применить").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(request["routes"][0]["rules"], "work.example\nnew.example");

        harness.reply(
            "save_routes",
            json!({"state": state(false, routes), "error": "Отказ"}),
        );
        assert!(window.get_dirty(), "the edit waits for another try");
        assert_eq!(harness.draft()[0].rules, "work.example\nnew.example");
        assert_eq!(window.get_error(), "Отказ");
        button(window, "OK").invoke_accessible_default_action();

        button(window, "Применить").invoke_accessible_default_action();
        harness.next_request();
        harness.reply(
            "save_routes",
            json!({"state": state(false, json!([route("work", "Работа", true, "work.example\nnew.example")]))}),
        );
        assert!(!window.get_dirty());
        assert_eq!(window.get_error(), "");
    }

    #[test]
    fn a_rules_error_is_named_and_blocks_applying() {
        let harness = Harness::new(state(
            false,
            json!([route("work", "Работа", true, "work.example")]),
        ));
        let window = &harness.window;
        window.set_page(1);
        window.set_selected(0);
        settle();

        field(window, "Правила").set_accessible_value("это не сайт");
        settle();
        let error = window.get_rules_error();
        assert!(error.starts_with("«Работа»: "), "{error}");
        element(window, "Ошибка в правилах", AccessibleRole::Text);
        assert!(!button(window, "Применить").accessible_enabled().unwrap());

        field(window, "Правила").set_accessible_value("site.example");
        settle();
        assert_eq!(window.get_rules_error(), "");
        assert!(button(window, "Применить").accessible_enabled().unwrap());
    }

    #[test]
    fn a_check_holds_up_only_its_own_button() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let window = &harness.window;

        button(window, "Проверить").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "check_connection");
        settle();
        assert!(window.get_checking());
        assert!(exists(
            window,
            "Проверка подключения",
            AccessibleRole::ProgressIndicator
        ));
        assert!(!window.get_busy());
        assert!(!button(window, "Проверить").accessible_enabled().unwrap());
        assert!(switch(window, "Работа").accessible_enabled().unwrap());
        harness.reply("check_connection", json!({}));
        assert!(!window.get_checking());
        assert!(!exists(
            window,
            "Проверка подключения",
            AccessibleRole::ProgressIndicator
        ));
    }

    #[test]
    fn tray_icon_follows_the_confirmed_phase_even_during_switching() {
        let harness = Harness::new(state(false, json!([])));
        harness.window.set_on_windows(true);
        let caption = harness.window.get_app_icon();
        let initial = Tray::new().unwrap();
        initial.on_tray_icon(tray_icon);
        assert_eq!(initial.get_state(), TrayState::Transition);
        assert!(initial.get_tip().contains("Подключение к службе"));
        for (phase, expected) in [
            ("off", TrayState::Off),
            ("starting", TrayState::Transition),
            ("protected", TrayState::Protected),
            ("degraded", TrayState::Degraded),
            ("stopping", TrayState::Transition),
            ("cleanup", TrayState::Error),
            ("error", TrayState::Error),
        ] {
            for running in [true, false] {
                let mut snapshot = state(running, json!([]));
                snapshot["phase"] = json!(phase);
                harness.reply("poll", json!({"state": snapshot}));
                assert_eq!(harness.tray.get_state(), expected, "{phase}, {running}");
                assert!(
                    harness
                        .tray
                        .get_tip()
                        .contains(harness.window.get_status().as_str())
                );
                assert_eq!(harness.window.get_icon_state(), expected);
                assert_eq!(harness.window.get_app_icon(), caption);
            }
        }
        harness.reply("poll", json!({"state": state(true, json!([]))}));
        harness.reply("poll", json!({"unavailable": true}));
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert_eq!(harness.window.get_icon_state(), TrayState::Error);
    }

    #[test]
    fn tray_icon_clears_protection_if_the_command_worker_disappears() {
        let mut snapshot = state(true, json!([]));
        snapshot["phase"] = json!("protected");
        let harness = Harness::new(snapshot);
        assert_eq!(harness.tray.get_state(), TrayState::Protected);
        let updates = Rc::new(Cell::new(0));
        let count = updates.clone();
        harness
            .window
            .on_desktop_changed(move || count.set(count.get() + 1));
        harness.commands.poll_sent();
        drop(harness.sent);
        harness
            .commands
            .send(&harness.window, json!({"op":"snapshot"}));
        assert!(updates.get() > 0);
        assert!(!harness.commands.poll_is_current());
        harness.shell.sync_tray(&harness.window, &harness.tray);
        assert_eq!(harness.window.get_icon_state(), TrayState::Error);
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert!(harness.tray.get_tip().contains("Служба недоступна"));
    }

    #[test]
    fn tray_icon_and_taskbar_follow_explorer_theme_without_a_new_snapshot() {
        let harness = Harness::new(state(false, json!([])));
        let tray = &harness.tray;
        let ink = harness.window.global::<Ink>();
        ink.set_windows(true);
        for (phase, light, dark) in [
            ("off", 0x585f69, 0xb3b9c3),
            ("starting", 0x346ca2, 0x86c1fc),
            ("protected", 0x0a7751, 0x63dbae),
            ("degraded", 0x995000, 0xffbd6d),
            ("error", 0xbf313c, 0xff8c90),
        ] {
            let mut snapshot = state(true, json!([]));
            snapshot["phase"] = json!(phase);
            harness.reply("poll", json!({"state": snapshot}));
            for night in [false, true, false] {
                ink.set_dark(!night);
                tray.set_shell_dark(night);
                let mark = tray.get_mark();
                let tone = if night { dark } else { light };
                let glyph = if night { 0x292c31 } else { 0xffffff };
                let icon = tray.get_status_icon().to_rgba8().unwrap();
                let badge = taskbar_badge(&mark).to_rgba8().unwrap();
                for image in [&icon, &badge] {
                    assert_eq!((image.width(), image.height()), (48, 48));
                    let count = |rgb| {
                        image
                            .as_bytes()
                            .chunks_exact(4)
                            .filter(|p| {
                                u32::from_be_bytes([0, p[0], p[1], p[2]]) == rgb && p[3] == 255
                            })
                            .count()
                    };
                    assert!(count(tone) > 250, "{phase} dark={night}");
                    assert!(count(glyph) > 40, "{phase} dark={night}");
                }
                // No second layer of logo artwork behind the small tray glyph.
                assert!(icon.as_bytes() == badge.as_bytes());
                assert_eq!(badge.as_bytes()[3], 0);
            }
        }
    }

    #[test]
    fn the_tray_menu_follows_routing_like_the_menu_bar() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let tray = &harness.tray;
        assert_eq!(tray.get_status(), "Выключен");
        assert_eq!(tray.get_state(), TrayState::Off);
        assert!(!tray.get_running());
        assert!(tray.get_can_toggle());
        assert_eq!(tray.get_error(), "");
        assert_eq!(tray.get_update(), "");
        assert!(!tray.get_add_vpn());
        let row = tray.get_directions().row_data(0).unwrap();
        assert_eq!(
            (row.name.as_str(), row.detail.as_str()),
            ("Работа", "Профиль · включится с VPN")
        );
        assert!(tray.get_can_toggle_directions());

        let mut partial = state(true, json!([route("work", "Работа", true, "")]));
        partial["phase"] = json!("degraded");
        partial["routes"][0]["tunnel"] = json!({"phase": "reconnecting"});
        harness.reply("poll", json!({ "state": partial }));
        assert_eq!(tray.get_status(), "Работает частично");
        assert_eq!(tray.get_state(), TrayState::Degraded);
        assert!(tray.get_running());
        assert_eq!(
            tray.get_directions().row_data(0).unwrap().detail,
            "Профиль · переподключение"
        );

        let mut failed = state(true, json!([route("work", "Работа", true, "")]));
        failed["phase"] = json!("error");
        failed["message"] = json!("Не удалось настроить DNS");
        harness.reply("poll", json!({ "state": failed }));
        assert_eq!(tray.get_state(), TrayState::Error);
        assert_eq!(tray.get_error(), "Не удалось настроить DNS");
        tray.invoke_dismiss_error();
        harness.sync();
        assert_eq!(tray.get_error(), "", "«Скрыть» hides it in the window too");
        assert_eq!(harness.window.get_error(), "");

        harness.reply(
            "update_check",
            json!({"update": {"message": "Доступна версия 2.0.", "can_download": true, "can_install": false, "version": "2.0"}}),
        );
        assert_eq!(tray.get_update(), "Доступна версия 2.0");
        tray.invoke_open_update();
        assert_eq!(harness.window.get_page(), 3);

        harness.reply(
            "poll",
            json!({"unavailable": true, "error": "Служба Коммутатора не отвечает."}),
        );
        assert_eq!(tray.get_status(), "Служба недоступна");
        assert!(
            !tray.get_can_toggle(),
            "nothing to switch without the service"
        );
        assert_eq!(tray.get_error(), "", "the status line already says why");
    }

    #[test]
    fn without_a_vpn_the_tray_offers_to_add_one() {
        let mut empty = state(false, json!([]));
        empty["profiles"] = json!([]);
        empty["choices"] = json!([]);
        let harness = Harness::new(empty);
        assert!(harness.tray.get_add_vpn());
        harness.tray.invoke_add_vpn_clicked();
        settle();
        assert_eq!(harness.window.get_page(), 2);
        assert!(exists(&harness.window, "Новый VPN", AccessibleRole::Text));
        assert!(exists(
            &harness.window,
            "VPN не добавлены",
            AccessibleRole::Text
        ));
    }

    #[test]
    fn tray_commands_wait_until_the_modal_closes() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let tray = &harness.tray;
        harness.window.invoke_show_adding_vpn();
        harness.sync();
        assert!(!tray.get_can_toggle());
        assert!(!tray.get_can_toggle_directions());
        tray.invoke_check();
        tray.invoke_toggle_routing(false);
        tray.invoke_toggle_direction("work".into(), false);
        assert!(harness.sent.try_recv().is_err());
        harness.press_key(Key::Escape);
        harness.sync();
        tray.invoke_check();
        assert_eq!(harness.next_request()["op"], "check_connection");
    }

    #[test]
    fn how_sites_see_you_is_put_in_a_word() {
        let mut snapshot = state(true, json!([]));
        snapshot["checks_supported"] = json!(true);
        snapshot["checked_at"] = json!("14:05");
        snapshot["foreign_check"] =
            json!({"status": "Проверено", "location": "NL, Amsterdam", "address": "203.0.113.5"});
        snapshot["domestic_check"] = json!({"status": "Нет ответа"});
        let harness = Harness::new(snapshot);
        let tray = &harness.tray;
        assert!(tray.get_checks_supported());
        assert_eq!(tray.get_checked_at(), "14:05");
        assert_eq!(tray.get_foreign(), "NL, Amsterdam");
        assert_eq!(tray.get_domestic(), "нет ответа");

        tray.invoke_check();
        assert_eq!(harness.next_request()["op"], "check_connection");
        harness.sync();
        assert!(tray.get_checking());
        assert_eq!(tray.get_foreign(), "…");
    }

    #[test]
    fn quick_panel_macos_links_use_the_contrast_adjusted_ink_accent() {
        let harness = Harness::new(fixed_snapshot());
        let window = &harness.window;
        window.set_on_windows(false);
        let ink = window.global::<Ink>();
        for dark in [false, true] {
            ink.set_dark(dark);
            for rgb in [0xffff00, 0x777777] {
                macos::commutator_desktop_accent(rgb);
                appearance::refresh();
                let menu = macos::snapshot(window, &harness.tray);
                let accent = ink.get_accent();
                let expected = u32::from_be_bytes([0, accent.red(), accent.green(), accent.blue()]);
                assert_eq!(menu["dark"], dark);
                assert_eq!(menu["linkColor"], expected);
                assert_ne!(expected, rgb);
            }
        }
    }

    #[test]
    fn quick_panel_startup_tracks_the_first_snapshot_only() {
        let h = Harness::new(Value::Null);
        let w = &h.window;
        let menu = || {
            h.sync();
            macos::snapshot(w, &h.tray)
        };
        w.invoke_refresh();
        assert_eq!(h.next_request()["op"], "snapshot");
        let initial = menu();
        assert_eq!(initial["startup"], true);
        assert_eq!(initial["headline"], "Запуск Коммутатора");
        assert_eq!(initial["summary"], "Подключаемся к службе…");
        assert_eq!(initial["status"], initial["summary"]);
        assert_eq!(initial["online"], false);
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(3100));
        assert_eq!(menu()["summary"], "Служба отвечает дольше обычного");
        assert_eq!(menu()["status"], menu()["summary"]);
        assert!(h.sent.try_recv().is_err());
        h.reply("snapshot", json!({"error":"Нет связи."}));
        assert_eq!(menu()["startup"], false);
        assert_eq!(menu()["headline"], w.get_headline().as_str());
        assert_ne!(menu()["headline"], initial["headline"]);
        w.invoke_refresh();
        assert_eq!(h.next_request()["op"], "snapshot");
        assert_eq!(menu()["summary"], initial["summary"]);
        let mut snapshot = fixed_snapshot();
        snapshot["phase"] = json!("starting");
        h.reply("snapshot", json!({"state":snapshot}));
        assert_eq!(menu()["startup"], false);
        assert_eq!(menu()["online"], true);
        h.reply("poll", json!({"unavailable":true,"error":"Нет связи."}));
        assert_eq!(menu()["startup"], false);
        assert_eq!(menu()["online"], false);
    }

    #[cfg(windows)]
    #[test]
    fn quick_panel_reserves_space_without_showing_unconfirmed_controls() {
        let h = Harness::new(Value::Null);
        let panel = TrayPanel::new().unwrap();
        panel.set_windows(true);
        let sync = || {
            h.sync();
            quick::windows::Flyout::copy(&panel, &h.window, &h.tray);
            panel.window().set_size(slint::LogicalSize::new(
                panel.get_panel_width(),
                panel.get_panel_height(),
            ));
            settle();
        };
        let has_role = |role| {
            ElementQuery::from_root(&panel)
                .match_descendants()
                .match_accessible_role(role)
                .find_first()
                .is_some()
        };
        sync();
        let height = panel.get_panel_height();
        assert!(has_role(AccessibleRole::ProgressIndicator));
        assert!(!has_role(AccessibleRole::Switch));
        assert_eq!(panel.get_summary(), "Подключаемся к службе…");
        assert!(h.sent.try_recv().is_err());
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        h.reply("snapshot", json!({"state":snapshot}));
        sync();
        assert_eq!(panel.get_panel_height(), height);
        assert!(!has_role(AccessibleRole::ProgressIndicator));
        assert!(has_role(AccessibleRole::Switch));
    }

    #[cfg(windows)]
    #[test]
    fn quick_panel_keeps_the_switch_and_directions_still_when_the_summary_wraps() {
        let mut snapshot = fixed_snapshot();
        let harness = Harness::new(snapshot.clone());
        let (w, t) = (&harness.window, &harness.tray);
        let panel = TrayPanel::new().unwrap();
        panel.set_windows(true);
        quick::windows::Flyout::prepare(&panel, w, t);
        panel.window().set_size(slint::LogicalSize::new(
            panel.get_panel_width(),
            panel.get_panel_height(),
        ));
        settle();
        let positions = || {
            ["Маршрутизация VPN", "Работа"].map(|label| {
                ElementQuery::from_root(&panel)
                    .match_descendants()
                    .match_accessible_label(label)
                    .match_accessible_role(AccessibleRole::Switch)
                    .find_first()
                    .unwrap()
                    .absolute_position()
            })
        };
        let initial = positions();
        assert!(initial[0].y < initial[1].y);
        let height = panel.get_panel_height();
        for (error, update) in [
            ("", "Доступно обновление"),
            ("Нет связи со службой", ""),
            ("", ""),
        ] {
            t.set_error(error.into());
            t.set_update(update.into());
            quick::windows::Flyout::copy(&panel, w, t);
            settle();
            assert_eq!(panel.get_panel_height(), height);
            let current = positions();
            assert_eq!(current[0], initial[0]);
            assert_eq!(current[1].y, initial[1].y);
        }
        t.set_update("Доступно обновление".into());
        quick::windows::Flyout::prepare(&panel, w, t);
        assert!(panel.get_panel_height() > height);
        t.set_update("".into());
        quick::windows::Flyout::prepare(&panel, w, t);
        assert_eq!(panel.get_panel_height(), height);
        for phase in [
            "starting",
            "protected",
            "degraded",
            "blocked",
            "unconfirmed",
            "off",
        ] {
            snapshot["phase"] = json!(phase);
            snapshot["running"] = json!(phase != "off");
            snapshot["routes"][0]["tunnel"] = if phase == "degraded" {
                json!({"phase":"reconnecting", "outcome":"blocked"})
            } else {
                json!({"phase":"connected"})
            };
            harness.reply("poll", json!({"state":snapshot}));
            quick::windows::Flyout::copy(&panel, w, t);
            settle();
            let mac = macos::snapshot(w, t);
            assert_eq!(mac["headline"], panel.get_headline().as_str());
            assert_eq!(mac["summary"], panel.get_summary().as_str());
            assert_eq!(positions(), initial, "{phase}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn flyout_switches_wait_for_confirmation_and_track_subsequent_snapshots() {
        let routes = json!([route("work", "Работа", true, "")]);
        let harness = Harness::new(state(true, routes.clone()));
        let (w, t) = (&harness.window, &harness.tray);
        let panel = TrayPanel::new().unwrap();
        panel.set_windows(true);
        let sync = || {
            quick::windows::Flyout::copy(&panel, w, t);
            settle();
        };
        sync();
        let clicked = Rc::new(Cell::new(None));
        let result = clicked.clone();
        panel.on_power(move |value| result.set(Some(value)));
        let requested = Rc::new(Cell::new(None));
        let result = requested.clone();
        panel.on_direction(move |id, value| {
            assert_eq!(id, "work");
            result.set(Some(value));
        });
        let toggle = |label: &str| {
            ElementQuery::from_root(&panel)
                .match_descendants()
                .match_accessible_label(label)
                .match_accessible_role(AccessibleRole::Switch)
                .find_first()
        };
        for name in ["Маршрутизация VPN", "Работа"] {
            let item = toggle(name).unwrap();
            assert_eq!(item.accessible_checked(), Some(true));
            item.invoke_accessible_default_action();
            settle();
            assert_eq!(item.accessible_checked(), Some(true));
        }
        assert_eq!(clicked.get(), Some(false));
        assert_eq!(requested.get(), Some(false));
        assert!(harness.overview(0).enabled);
        harness.reply(
            "poll",
            json!({"state":state(false,json!([route("work","Работа",false,"")]))}),
        );
        sync();
        assert_eq!(
            toggle("Маршрутизация VPN").unwrap().accessible_checked(),
            Some(false)
        );
        assert_eq!(toggle("Работа").unwrap().accessible_checked(), Some(false));
        harness.reply("poll", json!({"state":state(true,routes)}));
        sync();
        assert_eq!(toggle("Работа").unwrap().accessible_checked(), Some(true));
        harness.reply("poll", json!({"unavailable":true}));
        sync();
        assert!(toggle("Маршрутизация VPN").is_none() && toggle("Работа").is_none());
    }

    #[test]
    fn quick_panels_use_live_routes_and_reject_stale_actions() {
        let mut initial = state(
            true,
            json!([route("work", "Работа", true, "not-for-the-panel")]),
        );
        initial["checks_supported"] = json!(true);
        initial["fallback"] = json!("work");
        let harness = Harness::new(initial);
        let (w, t) = (&harness.window, &harness.tray);
        let panel = macos::snapshot(w, t);
        assert_eq!(panel["state"], "protected");
        assert_eq!(panel["headline"], w.get_headline().as_str());
        assert_eq!(panel["summary"], w.get_summary().as_str());
        assert_eq!(panel["directions"][0]["fallback"], true);
        assert!(!panel.to_string().contains("not-for-the-panel"));
        #[cfg(windows)]
        {
            let p = TrayPanel::new().unwrap();
            quick::windows::Flyout::copy(&p, w, t);
            assert!(p.get_can_toggle() && p.get_running());
            assert_eq!(p.get_headline(), w.get_headline());
            assert_eq!(p.get_summary(), w.get_summary());
            assert_eq!(p.get_directions().row_data(0).unwrap().name, "Работа");
            assert_eq!(p.get_fallback(), "work");
        }
        let send = |input: &str| {
            let text = std::ffi::CString::new(input).unwrap();
            unsafe { macos::commutator_tray_action(text.as_ptr()) };
            macos::sync(w, t);
        };
        send(r#"{"op":"direction","id":"gone","enabled":false}"#);
        send(r#"{"op":"open","page":6}"#);
        assert_eq!(w.get_page(), 0);
        w.set_dirty(true);
        send(r#"{"op":"power","enabled":false}"#);
        assert!(harness.sent.try_recv().is_err());
        w.set_dirty(false);
        send(r#"{"op":"direction","id":"work","enabled":false}"#);
        assert_eq!(
            harness.next_request(),
            json!({"op":"set_direction","id":"work","enabled":false})
        );
        send(r#"{"op":"power","enabled":false}"#);
        assert!(harness.sent.try_recv().is_err());
        harness.reply("set_direction", json!({"unavailable":true}));
        assert_eq!(macos::snapshot(w, t)["state"], "error");
        assert_eq!(macos::snapshot(w, t)["headline"], "Служба недоступна");
        send(r#"{"op":"check"}"#);
        send(r#"{"op":"power","enabled":true}"#);
        assert!(harness.sent.try_recv().is_err());
        send(r#"{"op":"open","page":4}"#);
        assert_eq!(w.get_page(), 4);
    }

    #[test]
    fn quick_panel_navigation_respects_the_route_draft() {
        let harness = Harness::new(state(true, json!([route("work", "Работа", true, "")])));
        let w = &harness.window;
        harness.open_routes(0);
        assert_eq!(macos::snapshot(w, &harness.tray)["draftNotice"], "");
        field(w, "Правила").set_accessible_value("example.org");
        harness.sync();
        let menu = macos::snapshot(w, &harness.tray);
        assert_eq!(menu["canToggle"], false);
        assert_eq!(menu["canEdit"], true);
        let notice = menu["draftNotice"].as_str().unwrap();
        assert!(notice.contains("примените или отмените изменения"));
        assert!(!menu.to_string().contains("example.org"));
        #[cfg(windows)]
        {
            let panel = TrayPanel::new().unwrap();
            panel.set_windows(true);
            quick::windows::Flyout::prepare(&panel, w, &harness.tray);
            let page = Rc::new(Cell::new(-1));
            let target = page.clone();
            panel.on_open(move |value| target.set(value));
            settle();
            assert_eq!(panel.get_draft_notice(), notice);
            assert!(!panel.get_can_toggle() && panel.get_can_edit());
            ElementQuery::from_root(&panel)
                .match_descendants()
                .match_accessible_role(AccessibleRole::Button)
                .match_accessible_label("К изменениям")
                .find_first()
                .unwrap()
                .invoke_accessible_default_action();
            assert_eq!(page.get(), 1);
        }
        quick::perform(w, &harness.tray, quick::Action::Open { page: 1 });
        assert!(w.get_dirty() && !w.get_dialog_open());
        quick::perform(w, &harness.tray, quick::Action::Open { page: 3 });
        assert!(w.get_dialog_open() && w.get_dirty());
        harness.press_key(Key::Escape);
        assert!(w.get_dirty());
        assert_eq!(w.get_page(), 1);
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn tray_commands_go_out_at_once() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", false, "")])));
        let tray = &harness.tray;

        tray.invoke_toggle_routing(true);
        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["enabled"]),
            (&json!("set_routing"), &json!(true))
        );
        harness.sync();
        assert!(
            !tray.get_can_toggle(),
            "waits for the command, as the window does"
        );
        assert!(!tray.get_can_toggle_directions());
        harness.reply(
            "set_routing",
            json!({"state": state(true, json!([route("work", "Работа", false, "")]))}),
        );
        assert!(tray.get_running());
        assert!(tray.get_can_toggle());

        tray.invoke_toggle_direction("work".into(), true);
        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["id"], &request["enabled"]),
            (&json!("set_direction"), &json!("work"), &json!(true))
        );
        harness.reply(
            "set_direction",
            json!({"state": state(true, json!([route("work", "Работа", true, "")]))}),
        );

        harness.window.set_dirty(true);
        harness.sync();
        assert!(
            !tray.get_can_toggle(),
            "edits on «Маршруты» are applied or discarded first"
        );
    }

    #[test]
    fn quitting_with_vpn_off_needs_no_question() {
        let harness = Harness::new(state(false, json!([])));
        assert_eq!(harness.shell.request_exit(&harness.window), Next::Quit);
    }

    #[test]
    fn quitting_with_vpn_on_asks_and_turns_it_off_first() {
        let harness = Harness::new(state(true, json!([])));

        for key in [Key::Return, Key::Escape] {
            harness.tray.invoke_exit_app();
            settle();
            harness.press_key(key);
            assert!(!harness.window.get_dialog_open());
            assert!(harness.sent.try_recv().is_err());
        }

        harness.tray.invoke_exit_app();
        harness.assert_dialog(ask(
            "Выйти из Коммутатора?",
            "VPN тоже выключится: весь трафик пойдёт напрямую, без туннелей.",
            &["Выключить VPN и выйти", "Отмена"],
            true,
        ));
        let window = &harness.window;
        button(window, "Отмена").invoke_accessible_default_action();
        assert!(!window.get_dialog_open());
        assert!(harness.sent.try_recv().is_err());

        harness.tray.invoke_exit_app();
        button(window, "Выключить VPN и выйти")
            .mock_single_click(slint::platform::PointerEventButton::Left);
        assert_eq!(
            harness.next_request(),
            json!({"op": "set_routing", "enabled": false})
        );
        assert_eq!(
            harness.reply("set_routing", json!({"state": state(false, json!([]))})),
            Next::Quit
        );
    }

    #[test]
    fn quitting_waits_for_the_service_to_finish_stopping() {
        let harness = Harness::new(state(true, json!([])));
        harness.tray.invoke_exit_app();
        assert_eq!(
            harness.answer(0),
            Next::Send(json!({"op": "set_routing", "enabled": false}))
        );
        assert_eq!(
            harness.reply("poll", json!({"state": state(true, json!([]))})),
            Next::Nothing,
            "a poll can arrive before the stop reply"
        );

        let mut stopping = state(true, json!([]));
        stopping["phase"] = json!("stopping");
        stopping["can_toggle"] = json!(false);
        let stopping = json!({"state": stopping});
        assert_eq!(
            harness.reply("set_routing", stopping.clone()),
            Next::Nothing
        );
        assert!(harness.window.get_busy());
        assert!(exists(
            &harness.window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));
        harness.tray.invoke_exit_app();
        assert!(harness.sent.try_recv().is_err());
        assert_eq!(harness.reply("poll", stopping), Next::Nothing);
        assert_eq!(
            harness.reply("poll", json!({"state": state(false, json!([]))})),
            Next::Quit
        );
        assert!(!exists(
            &harness.window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));
    }

    #[test]
    fn quitting_reports_a_cleanup_failure_after_stopping() {
        let harness = Harness::new(state(true, json!([])));
        harness.tray.invoke_exit_app();
        harness.answer(0);

        let mut stopping = state(true, json!([]));
        stopping["phase"] = json!("stopping");
        harness.reply("set_routing", json!({"state": stopping}));
        let mut cleanup = state(true, json!([]));
        cleanup["phase"] = json!("cleanup");
        cleanup["message"] = json!("Не удалось восстановить настройки сети");
        assert_eq!(
            harness.reply("poll", json!({"state": cleanup})),
            Next::Dialog(ask(
                "VPN не выключился",
                "Не удалось восстановить настройки сети",
                &["OK"],
                false
            ))
        );
        assert!(!harness.window.get_busy());
        assert_eq!(
            harness.reply("poll", json!({"state": state(false, json!([]))})),
            Next::Nothing
        );
    }

    #[test]
    #[cfg(windows)]
    fn quitting_offline_allows_explicit_shell_exit() {
        let harness = Harness::new(state(true, json!([])));
        harness.reply("poll", json!({"unavailable":true}));
        harness.tray.invoke_exit_app();
        assert_eq!(harness.answer(1), Next::Nothing);
        harness.tray.invoke_exit_app();
        assert_eq!(harness.answer(0), Next::Quit);
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn quitting_stops_when_vpn_does_not_go_off() {
        let harness = Harness::new(state(true, json!([])));
        harness.tray.invoke_exit_app();
        harness.answer(0);
        let next = harness.reply(
            "set_routing",
            json!({"state": state(true, json!([])), "error": "Служба не ответила"}),
        );
        assert_eq!(
            next,
            Next::Dialog(ask(
                "VPN не выключился",
                "Служба не ответила",
                &["OK"],
                false
            ))
        );
        harness.answer(0);

        harness.tray.invoke_exit_app();
        harness.answer(0);
        let next = harness.reply("set_routing", json!({"unavailable": true}));
        if cfg!(windows) {
            assert!(matches!(next, Next::Dialog(_)));
            assert_eq!(harness.answer(1), Next::Nothing);
        } else {
            assert_eq!(
                next,
                Next::Dialog(ask(
                    "VPN не выключился",
                    "Системный компонент не ответил",
                    &["OK"],
                    false
                ))
            );
        }
        assert_eq!(
            harness.reply("set_routing", json!({"state": state(false, json!([]))})),
            Next::Nothing,
            "a later switch is not a quit"
        );
    }

    #[test]
    fn quitting_with_unapplied_routes_asks_to_apply_them() {
        let routes = json!([route("work", "Работа", true, "work.example")]);
        let harness = Harness::new(state(false, routes.clone()));
        let window = &harness.window;
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("edited.example");
        settle();

        window.set_page(0);
        harness.tray.invoke_exit_app();
        harness.assert_dialog(ask_about_edits());
        assert_eq!(window.get_page(), 1, "the edits are in view while asked");
        assert_eq!(harness.answer(2), Next::Nothing, "«Отмена» stays");
        assert!(window.get_dirty());

        harness.tray.invoke_exit_app();
        assert_eq!(harness.answer(1), Next::Quit, "«Не применять» drops them");
        assert!(!window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "work.example");

        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        harness.tray.invoke_exit_app();
        let Next::Send(save) = harness.answer(0) else {
            panic!("«Применить» applies first")
        };
        assert_eq!(
            (&save["op"], &save["routes"][0]["rules"]),
            (&json!("save_routes"), &json!("edited.example"))
        );
        assert_eq!(
            harness.reply(
                "save_routes",
                json!({"state": state(false, routes.clone()), "error": "Отказ"})
            ),
            Next::Dialog(ask("Ошибка", "Отказ", &["OK"], false)),
            "a refused apply keeps the app open with the edits and says why"
        );
        harness.answer(0);
        assert!(window.get_dirty());

        harness.tray.invoke_exit_app();
        harness.answer(0);
        let applied = json!([route("work", "Работа", true, "edited.example")]);
        assert_eq!(
            harness.reply("save_routes", json!({"state": state(false, applied)})),
            Next::Quit
        );
    }

    #[test]
    fn the_direction_list_reads_like_the_mac() {
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, ""),
                route("off", "Выкл", false, ""),
                {"id":"rest","name":"Остальное","vpn":"direct","enabled":true,"block":true,"rules":""}
            ]),
        );
        snapshot["fallback"] = json!("rest");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        harness.open_routes(0);
        let item = |label| element(window, label, AccessibleRole::ListItem);

        assert_eq!(
            item("Работа").accessible_description().unwrap(),
            "Профиль, Рабочий трафик"
        );
        assert_eq!(
            item("Выкл").accessible_description().unwrap(),
            "Профиль, Выключено"
        );
        assert_eq!(
            item("Остальное").accessible_description().unwrap(),
            "Без VPN, Остальной трафик"
        );
        assert_eq!(item("Работа").accessible_item_selected(), Some(true));

        item("Выкл").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_selected(), 1);

        window.set_selected(-1);
        settle();
        element(window, "Выберите направление", AccessibleRole::Text);
        assert!(!exists(
            window,
            "Добавить направление",
            AccessibleRole::Button
        ));
    }

    #[test]
    fn the_editor_shows_what_the_direction_runs() {
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, ""),
                {"id":"home","name":"Дом","vpn":"direct","enabled":true,"block":true,"rules":""},
                {"id":"sub","name":"Подписка","vpn":"paris","enabled":true,"block":true,"rules":""},
                {"id":"rest","name":"Остальное","vpn":"profile","enabled":true,"block":true,"rules":""}
            ]),
        );
        snapshot["fallback"] = json!("rest");
        snapshot["choices"] = json!([
            {"id":"profile","name":"Профиль","detail":"OpenVPN"},
            {"id":"xray","name":"Xray","detail":"Подписка Xray","subscription":true,"default_target":"amsterdam"},
            {"id":"amsterdam","name":"Амстердам","detail":"VLESS","parent":"xray"},
            {"id":"paris","name":"Париж","detail":"VLESS","parent":"xray"}
        ]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        let block = "Блокировать, если VPN отключился";

        harness.open_routes(0);
        assert_eq!(
            element(window, "VPN", AccessibleRole::Combobox)
                .accessible_value()
                .unwrap(),
            "Профиль · OpenVPN"
        );
        assert!(!exists(window, block, AccessibleRole::Switch));
        assert!(!exists(
            window,
            "Добавить новый VPN…",
            AccessibleRole::Button
        ));
        assert!(exists(window, "Правила", AccessibleRole::TextInput));
        assert!(!exists(window, "Сервер VPN", AccessibleRole::Combobox));

        harness.open_routes(1);
        assert!(
            !exists(window, block, AccessibleRole::Switch),
            "«Без VPN» has nothing to block"
        );
        assert!(
            !exists(window, "Добавить новый VPN…", AccessibleRole::Button),
            "«Без VPN» is a choice made, not a VPN missing"
        );

        harness.open_routes(2);
        assert_eq!(
            element(window, "Сервер VPN", AccessibleRole::Combobox)
                .accessible_value()
                .unwrap(),
            "Париж · VLESS"
        );

        harness.open_routes(3);
        assert!(!exists(
            window,
            "Для остального трафика",
            AccessibleRole::Switch
        ));
        assert!(
            !exists(window, "Правила", AccessibleRole::TextInput),
            "the rest comes here anyway"
        );
    }

    #[test]
    fn the_vpn_picker_offers_none_only_without_a_vpn_and_picking_one_turns_it_on() {
        let harness = Harness::new(state(
            false,
            json!([{"id":"work","name":"Работа","vpn":"","enabled":false,"block":true,"rules":""}]),
        ));
        let window = &harness.window;
        let options = |current: &str| -> Vec<String> {
            window
                .invoke_vpn_options_for(
                    window.get_vpn_choices(),
                    current.into(),
                    window.get_choices(),
                )
                .iter()
                .map(|vpn| vpn.name.to_string())
                .collect()
        };
        assert_eq!(options("profile"), ["Профиль", "Добавить VPN…"]);
        assert_eq!(options(""), ["Профиль", "Не выбран", "Добавить VPN…"]);
        assert_eq!(options("deleted"), options(""));

        harness.open_routes(0);
        window.invoke_pick_vpn(0);
        settle();
        let work = &harness.draft()[0];
        assert_eq!((work.vpn.as_str(), work.enabled), ("profile", true));

        window.invoke_pick_vpn(1);
        settle();
        assert_eq!(window.get_sheet(), Sheet::Add);
        assert_eq!(harness.draft()[0].vpn, "profile");
    }

    const MIN_WINDOW: slint::LogicalSize = slint::LogicalSize::new(740., 520.);
    const DEFAULT_WINDOW: slint::LogicalSize = slint::LogicalSize::new(1050., 650.);

    #[test]
    fn extra_editor_height_goes_to_rules() {
        let mut direct = route("direct", "Напрямую", true, "");
        direct["vpn"] = json!("direct");
        let harness = Harness::new(state(false, json!([direct])));
        harness.open_routes(0);
        let window = &harness.window;
        let measure = |height| {
            harness.resize(slint::LogicalSize::new(DEFAULT_WINDOW.width, height));
            assert!(exists(window, "Без VPN", AccessibleRole::Text));
            assert!(!exists(window, "VPN", AccessibleRole::Combobox));
            let rules = field(window, "Правила");
            (rules.absolute_position().y, rules.size().height)
        };
        let (top, height) = measure(DEFAULT_WINDOW.height);
        let (tall_top, tall_height) = measure(DEFAULT_WINDOW.height + 300.);
        assert_eq!(top, tall_top);
        assert!(tall_height > height);
    }

    #[test]
    fn general_actions_share_a_column_when_details_wrap() {
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            let harness = Harness::new(general_state());
            let window = &harness.window;
            harness.resize(size);
            window.set_page(3);
            settle();
            assert!(!exists(
                window,
                "Проверка обновлений вручную",
                AccessibleRole::Text
            ));
            let check = button(window, "Проверить сейчас");
            let remove = button(window, "Удалить Коммутатор…");
            let apply = button(window, "Применить");
            let agent = field(window, "User-Agent");
            let right = |a: &ElementHandle| a.absolute_position().x + a.size().width;
            assert!((right(&apply) - right(&check)).abs() < 1.);
            assert!((apply.absolute_position().y - agent.absolute_position().y).abs() < 1.);
            assert_eq!(apply.size().height, agent.size().height);
            assert_eq!(check.absolute_position().x, remove.absolute_position().x);
            assert_eq!(check.size(), remove.size());
            assert!(check.size().width < 240.);
            window.set_update_message("Установлена последняя версия".into());
            settle();
            harness.scroll_down(button(window, "Применить"), size.height);
            let check = button(window, "Проверить сейчас");
            let remove = button(window, "Удалить Коммутатор…");
            assert_eq!(check.absolute_position().x, remove.absolute_position().x);
            assert_eq!(check.size(), remove.size());
            assert_inside_window(window, check);
            assert_inside_window(window, remove);
            window.set_uninstall_supported(false);
            settle();
            assert!(exists(window, "Обновления", AccessibleRole::Text));
            assert!(!exists(window, "Удаление приложения", AccessibleRole::Text));
            assert_inside_window(window, button(window, "Проверить сейчас"));
        }
    }

    fn assert_inside_window(window: &DesktopWindow, control: ElementHandle) {
        let bounds = window
            .window()
            .size()
            .to_logical(window.window().scale_factor());
        let pos = control.absolute_position();
        let size = control.size();
        assert!(
            pos.x >= 0.
                && pos.y >= 0.
                && size.width > 0.
                && size.height > 0.
                && pos.x + size.width <= bounds.width
                && pos.y + size.height <= bounds.height,
            "{:?} at {pos:?} with {size:?} outside {bounds:?}",
            control.accessible_label()
        );
    }

    #[test]
    fn help_actions_fit_their_captions_and_the_report_aligns_with_the_menu() {
        let mut snapshot = general_state();
        snapshot["checks_supported"] = json!(true);
        let h = Harness::new(snapshot);
        let w = &h.window;
        for windows in [false, true] {
            w.set_on_windows(windows);
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                h.resize(size);
                let action = |page, name| {
                    w.set_page(page);
                    settle();
                    button(w, name)
                };
                let overview = action(0, "Как работает проверка подключения").size().width;
                w.set_page(3);
                settle();
                assert_inside_window(w, switch(w, "Автоматически проверять подключение"));
                assert!(!exists(
                    w,
                    "Какие сервисы видят мой IP",
                    AccessibleRole::Button
                ));
                assert!(!exists(
                    w,
                    "При активном VPN проверяем подключение при запуске и смене маршрутов. При прямом выходе сервис видит обычный IP.",
                    AccessibleRole::Text
                ));
                let vpn = action(2, "Как добавить VPN");
                assert_eq!(overview, 32.);
                assert_eq!(vpn.size().width, overview);
                let add = button(w, "Добавить VPN…");
                assert_inside_window(w, add.clone());
                assert!(vpn.absolute_position().x + vpn.size().width <= add.absolute_position().x);
                assert!(!exists(w, "Действия с VPN", AccessibleRole::Button));
                let report = action(4, "Просмотреть отчёт");
                assert_inside_window(w, report.clone());
                let right = |a: ElementHandle| a.absolute_position().x + a.size().width;
                let menu = button(w, "Действия диагностики");
                assert!((right(report) - right(menu)).abs() < 1.);
            }
        }
    }

    #[test]
    fn main_controls_fit_both_window_sizes() {
        let name = "Рабочие сервисы и внутренние сайты московского представительства компании";
        let mut snapshot = general_state();
        snapshot["routes"] = json!([
            route("work", name, true, ""),
            route("home", "Дом", false, "")
        ]);
        snapshot["choices"][0]["name"] = json!(name);
        snapshot["profiles"][0]["name"] = json!(name);
        snapshot["checks_supported"] = json!(true);
        snapshot["traffic_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        let page = |index| {
            window.set_page(index);
            settle();
            assert_inside_window(window, switch(window, "Маршрутизация VPN"));
        };
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            page(0);
            assert_inside_window(window, switch(window, name));
            assert_inside_window(window, button(window, "Проверить"));
            harness.scroll_down(button(window, "Проверить"), size.height);
            assert_inside_window(window, button(window, "Проверить сайт"));
            page(1);
            window.set_dirty(true);
            harness.open_routes(0);
            assert_route_actions_inside_window(window);
            element(window, name, AccessibleRole::ListItem)
                .mock_single_click(slint::platform::PointerEventButton::Left);
            harness.press_key(Key::DownArrow);
            assert_eq!(window.get_selected(), 1);
            assert_route_actions_inside_window(window);
            page(2);
            assert_inside_window(window, button(window, "Добавить VPN…"));
            assert_inside_window(
                window,
                button(window, &format!("Действия с профилем «{name}»")),
            );
            page(3);
            let (login, tray) = if cfg!(windows) {
                (
                    "Открывать при входе в Windows",
                    "Показывать в области уведомлений",
                )
            } else {
                ("Открывать при входе в macOS", "Показывать в строке меню")
            };
            assert_inside_window(window, switch(window, login));
            assert_inside_window(window, switch(window, tray));
            assert_inside_window(window, button(window, "Применить"));
            window.set_show_traffic(false);
            page(4);
            assert_inside_window(window, element(window, "Журнал", AccessibleRole::Tab));
            assert_inside_window(window, element(window, "Трафик", AccessibleRole::Tab));
            assert_inside_window(window, button(window, "Действия диагностики"));
            assert_inside_window(window, field(window, "Поиск по журналу"));
            window.set_show_traffic(true);
            settle();
            assert_inside_window(window, switch(window, "Записывать соединения"));
            assert_inside_window(window, button(window, "Действия диагностики"));
            assert!(!exists(window, "Очистить всё", AccessibleRole::Button));
        }
    }

    fn assert_route_actions_inside_window(window: &DesktopWindow) {
        for label in ["Применить", "Отменить", "Действия с маршрутами"]
        {
            assert_inside_window(window, button(window, label));
        }
        assert_inside_window(
            window,
            element(window, "Включить направление", AccessibleRole::Checkbox),
        );
        if window
            .get_routes()
            .row_data(window.get_selected() as usize)
            .unwrap()
            .vpn
            != "direct"
        {
            assert_inside_window(window, element(window, "VPN", AccessibleRole::Combobox));
        }
    }

    #[test]
    fn route_actions_fit_alongside_the_update() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        window.set_update_phase("ready".into());
        window.set_update_version("1.2.3".into());
        window.set_routes_copied(true);
        harness.open_routes(0);
        assert_route_actions_inside_window(window);
        let update = button(window, "Обновление 1.2.3 скачано");
        assert_inside_window(window, button(window, "Применить"));
        let list = element(window, "Направления", AccessibleRole::List);
        assert!(update.absolute_position().y + update.size().height <= list.absolute_position().y);
        assert_inside_window(window, update);
    }

    #[test]
    fn fixed_routes_fit_both_window_sizes_and_do_not_move() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let w = &harness.window;
        harness.open_routes(0);
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            assert_route_actions_inside_window(w);
            assert_inside_window(w, field(w, "Правила"));
            for label in [
                "Добавить направление",
                "Удалить направление",
                "Проверить ping",
            ] {
                assert!(!exists(w, label, AccessibleRole::Button));
            }
        }
    }

    #[test]
    fn rules_show_their_count_their_help_and_what_the_server_sent() {
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, "a.example\nb.example"),
                route("home", "Личный", true, "")
            ]),
        );
        snapshot["choices"] = json!([{"id":"profile","name":"Профиль","detail":"OpenVPN"}]);
        snapshot["profiles"] = snapshot["choices"].clone();
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        // Tall enough that the whole editor is in view: hidden elements are not found.
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 1400.0));
        harness.open_routes(0);

        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "a.example\nb.example"
        );
        element(window, "Сайты и сети · 2", AccessibleRole::Text);
        assert!(
            button(window, "Как записывать")
                .accessible_enabled()
                .unwrap()
        );
        assert!(!exists(window, "Данные OpenVPN", AccessibleRole::Button));
        window.set_page(2);
        settle();
        button(window, "Данные OpenVPN").invoke_accessible_default_action();
        settle();
        element(
            window,
            "Данные сервера появятся после первого подключения",
            AccessibleRole::Text,
        );

        snapshot["choices"][0]["server_rules"] =
            json!({"networks": ["10.8.0.0/16"], "domains": ["corp.example"], "dns": []});
        snapshot["choices"][0]["profile_networks"] = json!(["192.168.10.0/24"]);
        snapshot["profiles"] = snapshot["choices"].clone();
        harness.reply("poll", json!({ "state": snapshot }));
        element(window, "10.8.0.0/16", AccessibleRole::Text);
        element(window, "corp.example", AccessibleRole::Text);
        element(window, "192.168.10.0/24", AccessibleRole::Text);
        assert!(!exists(
            window,
            "Данные сервера появятся после первого подключения",
            AccessibleRole::Text
        ));
        harness.open_routes(0);
        field(window, "Правила")
            .set_accessible_value("a.example\nb.example\nhttps://www.site.org/page");
        settle();
        assert_eq!(
            harness.draft()[0].rules,
            "a.example\nb.example\nwww.site.org"
        );
    }

    #[test]
    fn migration_requires_confirmation_and_preserves_live_settings_until_apply() {
        let mut old = fixed_snapshot();
        old["routes"].as_array_mut().unwrap().swap(0, 1);
        old["routes"]
            .as_array_mut()
            .unwrap()
            .push(route("other", "Дом", true, "extra.example"));
        let harness = Harness::new(old.clone());
        let w = &harness.window;
        w.set_page(1);
        harness.resize(MIN_WINDOW);
        assert!(w.get_needs_migration());
        button(w, "Проверить направления…").invoke_accessible_default_action();
        settle();
        assert!(!w.get_transfer_ready());
        w.invoke_map_list(3, 4);
        assert!(w.get_transfer_ready());
        assert_inside_window(w, button(w, "В черновик"));
        w.invoke_accept_transfer();
        settle();
        assert_eq!(harness.draft().len(), 3);
        assert_eq!(harness.draft()[0].id, settings::legacy::WORK);
        assert_eq!(harness.draft()[1].vpn, "direct");
        assert_eq!(w.get_fallback(), settings::legacy::PERSONAL);
        assert!(w.get_dirty());
        harness.reply("poll", json!({"state":old}));
        assert_eq!(w.get_live_routes().row_count(), 4);
        assert_eq!(harness.draft().len(), 3);
        w.invoke_discard_routes();
        assert!(w.get_needs_migration());
        assert_eq!(harness.draft().len(), 4);
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn legacy_mac_opt_out_requires_review_and_cannot_disable_protection() {
        let mut old = fixed_snapshot();
        old["routes"][0]["block"] = json!(false);
        old["routes"][0]["name"] = json!("Офис");
        let h = Harness::new(fixed_snapshot());
        let w = &h.window;
        w.set_on_windows(false);
        h.reply("poll", json!({"state":old}));
        assert!(w.get_legacy_protection() && w.get_needs_migration());
        w.invoke_review_migration();
        assert!(w.get_transfer_ready());
        w.invoke_accept_transfer();
        assert!(h.draft().iter().all(|row| row.block));
        assert_eq!(h.draft()[0].name, "Офис");
        assert!(h.sent.try_recv().is_err());
    }

    #[test]
    fn windows_fixed_routes_keep_rules_in_role_order() {
        use settings::legacy::*;
        let h = Harness::new(fixed_snapshot());
        h.window.set_on_windows(true);
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut s = fixed_snapshot();
            s["profiles"][0]["kind"] = json!("openvpn");
            s["routes"] = json!(order.map(|i: usize| s["routes"][i].clone()));
            h.reply("poll", json!({"state":s}));
            let rows = h.draft();
            assert_eq!(
                rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                [WORK, DIRECT, PERSONAL]
            );
            assert_eq!(rows[0].rules, "work.example");
            assert_eq!(rows[1].rules, "old.example");
            assert_eq!(rows[1].vpn, "direct");
            assert!(!h.window.get_needs_migration() && !h.window.get_dirty());
        }
        assert!(h.sent.try_recv().is_err());
    }

    #[test]
    fn mac_old_default_order_is_safe_only_without_competing_server_rules() {
        let mut old = fixed_snapshot();
        old["routes"].as_array_mut().unwrap().swap(1, 2);
        old["profiles"][0]["kind"] = json!("openvpn");
        let h = Harness::new(fixed_snapshot());
        h.window.set_on_windows(false);
        h.reply("poll", json!({"state":old.clone()}));
        assert!(h.window.get_needs_migration());
        old["profiles"][0]["kind"] = json!("amneziawg");
        h.reply("poll", json!({"state":old}));
        assert!(!h.window.get_needs_migration());
        assert_eq!(h.draft()[1].vpn, "direct");
        assert!(!h.window.get_dirty());
    }

    fn fixed_snapshot() -> Value {
        use settings::legacy::*;
        let mut s = state(
            false,
            json!([route(WORK,"Работа",true,"work.example"),{"id":DIRECT,"name":"Напрямую","vpn":"direct","enabled":true,"block":true,"rules":"old.example"},route(PERSONAL,"Личный",true,"")]),
        );
        s["fallback"] = json!(PERSONAL);
        s["fixed_routes"] = json!(true);
        s
    }

    #[test]
    fn unknown_lists_wait_for_explicit_mapping_and_keep_other_rules() {
        let h = Harness::new(fixed_snapshot());
        h.open_routes(0);
        let w = &h.window;
        w.invoke_paste_routes();
        assert_eq!(h.next_request()["routes"], json!([]));
        h.reply(
            "paste_routes",
            json!({"draft":{"routes":[{"name":"Дом","rules":"home.example"}]}}),
        );
        assert!(!w.get_transfer_ready());
        w.invoke_map_list(0, 2);
        assert!(w.get_transfer_ready());
        w.invoke_accept_transfer();
        assert_eq!(h.draft()[0].rules, "work.example");
        assert_eq!(h.draft()[1].rules, "home.example");
        assert_eq!(h.draft().len(), 3);
        assert!(w.get_dirty());
    }

    #[test]
    fn routes_are_copied_and_pasted_as_a_draft_to_look_over() {
        let harness = Harness::new(fixed_snapshot());
        let window = &harness.window;
        harness.open_routes(0);

        window.invoke_copy_routes();
        let request = harness.next_request();
        assert_eq!(request["routes"].as_array().unwrap().len(), 2);
        assert_eq!(
            (&request["op"], &request["routes"][0]["rules"]),
            (&json!("copy_routes"), &json!("work.example"))
        );
        harness.reply("copy_routes", json!({}));
        assert!(
            window.get_routes_copied(),
            "«Скопировано в буфер обмена» for a moment"
        );

        window.invoke_paste_routes();
        assert_eq!(harness.next_request()["op"], "paste_routes");
        harness.reply(
            "paste_routes",
            json!({"draft": {"routes": [
                {"id":"work","name":"Работа","vpn":"profile","enabled":true,"block":true,"rules":"pasted.example"}
            ], "fallback": ""}}),
        );
        assert_eq!(window.get_sheet(), Sheet::Transfer);
        assert!(!window.get_dirty());
        window.invoke_accept_transfer();
        settle();
        assert!(window.get_dirty(), "pasted routes wait for «Применить»");
        assert_eq!(harness.draft()[0].rules, "pasted.example");

        button(window, "Отменить").invoke_accessible_default_action();
        settle();
        assert!(!window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "work.example");
    }

    #[test]
    fn help_offline_search_and_text_instructions() {
        let h = Harness::new(Value::Null);
        let w = &h.window;
        let click = |name: &str| {
            button(w, name).invoke_accessible_default_action();
            settle();
        };
        let search = |query| {
            field(w, "Поиск по справке").set_accessible_value(query);
            settle();
        };
        for windows in [true, false] {
            w.set_on_windows(windows);
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                h.resize(size);
                let entry = element(w, "Справка", AccessibleRole::ListItem);
                assert_inside_window(w, entry.clone());
                entry.invoke_accessible_default_action();
                settle();
                assert_eq!(w.get_page(), help::PAGE);
                assert_inside_window(w, field(w, "Поиск по справке"));
                let topics = w.get_help_results();
                assert_eq!(topics.row_count(), 5);
                for topic in topics.iter() {
                    assert_inside_window(w, button(w, &topic.title));
                }
                let import = topics.row_data(0).unwrap();
                let rule = topics.row_data(1).unwrap();
                let first_step = import.lines.row_data(0).unwrap();
                assert_eq!(
                    cursor_over(w, button(w, &import.title)),
                    i_slint_core::cursor::MouseCursorInner::BuiltIn(
                        i_slint_core::items::BuiltInMouseCursor::Pointer
                    )
                );
                click(&import.title);
                assert_eq!(w.get_help_topic(), "import");
                assert!(exists(w, &first_step, AccessibleRole::Text));
                assert!(!exists(w, "К началу справки", AccessibleRole::Button));
                click(&import.title);
                assert!(!exists(w, &first_step, AccessibleRole::Text));
                click("Что делать, если сайт не открывается");
                assert_eq!(w.get_help_topic(), "trouble");
                // Measuring the expanded row schedules the ScrollView's reveal handler.
                let last = button(w, "Что делать, если сайт не открывается");
                let _ = last.absolute_position();
                settle();
                assert_inside_window(w, button(w, "Что делать, если сайт не открывается"));
                assert_inside_window(w, button(w, "Открыть «Диагностику»"));
                for query in ["монитор", "скорость", "график"] {
                    search(query);
                    assert_eq!(w.get_help_results().row_count(), 1);
                    assert_eq!(w.get_help_topic(), "trouble");
                    assert!(
                        w.get_help_results()
                            .row_data(0)
                            .unwrap()
                            .lines
                            .iter()
                            .any(|line| line.contains("Мониторинг")
                                && line.contains("приостанавливаются"))
                    );
                }
                search("ПАРОЛЬ");
                assert_eq!(w.get_help_results().row_count(), 1);
                assert_eq!(w.get_help_topic(), "import");
                click(&import.title);
                assert_eq!(w.get_help_query(), "ПАРОЛЬ");
                assert_eq!(w.get_help_topic(), "");
                search("wiki.example");
                assert_eq!(w.get_help_topic(), "rule");
                assert!(exists(
                    w,
                    &rule.lines.row_data(1).unwrap(),
                    AccessibleRole::Text
                ));
                search("мой IP");
                assert_eq!(w.get_help_topic(), "site");
                assert!(
                    w.get_help_results()
                        .row_data(0)
                        .unwrap()
                        .note
                        .contains("Cloudflare")
                );
                search("DNS");
                assert_eq!(w.get_help_results().row_count(), 2);
                assert_eq!(w.get_help_topic(), "");
                click("Как работают правила");
                assert_eq!(w.get_help_topic(), "routing");
                assert_inside_window(w, button(w, "Открыть «Маршруты»"));
                search("Private Relay");
                assert_eq!(w.get_help_results().row_count(), usize::from(!windows));
                search("нет-совпадений");
                click("Сбросить поиск");
                assert_eq!(w.get_help_results().row_count(), 5);
                assert!(w.get_help_query().is_empty());
                assert!(!w.get_dirty());
                assert!(h.sent.try_recv().is_err());
                w.invoke_open_page(0);
                settle();
            }
        }
    }

    #[test]
    fn help_hover_and_return_follow_the_question_edges() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        let pointer = MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer);
        for windows in [true, false] {
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                let h = Harness::new(Value::Null);
                let w = &h.window;
                w.set_on_windows(windows);
                h.resize(size);
                w.invoke_show_help("".into());
                settle();
                let title = w.get_help_results().row_data(1).unwrap().title;
                let question = button(w, &title);
                assert_eq!(cursor_over(w, question.clone()), pointer);
                let p = question.absolute_position();
                left_click_at(w, p.x + 12., p.y + question.size().height * 0.5);
                assert_eq!(w.get_help_topic(), "rule");
                let back = button(w, "Вернуться в «Обзор»");
                let next = button(w, "Открыть «Маршруты»");
                let _ = back.absolute_position();
                settle();
                assert_inside_window(w, back.clone());
                assert_inside_window(w, next.clone());
                let q = button(w, &title);
                let p = back.absolute_position();
                let left = p.x - q.absolute_position().x;
                let right = q.absolute_position().x + q.size().width
                    - next.absolute_position().x
                    - next.size().width;
                assert!((left - 4.).abs() < 1. && (right - left).abs() < 1.);
                let y = p.y + back.size().height * 0.5;
                let gap = (p.x + back.size().width + next.absolute_position().x) * 0.5;
                assert_eq!(cursor_over(w, next), pointer);
                assert_ne!(cursor_at(w, gap, y), pointer);
                assert_eq!(cursor_over(w, back), pointer);
                left_click_at(w, p.x + 12., y);
                assert_eq!(w.get_page(), 0);
            }
        }
    }

    #[test]
    fn help_keyboard_opens_an_answer_and_returns_to_the_source() {
        let h = Harness::new(Value::Null);
        let w = &h.window;
        w.invoke_show_help("rule".into());
        settle();
        h.press_key(Key::Escape);
        assert!(w.get_help_topic().is_empty());
        field(w, "Поиск по справке").mock_single_click(slint::platform::PointerEventButton::Left);
        field(w, "Поиск по справке").set_accessible_value("DNS");
        settle();
        h.press_key(Key::Return);
        assert_eq!(w.get_help_topic(), "routing");
        h.press_key(Key::Escape);
        assert_eq!(w.get_help_topic(), "");
        h.press_key(Key::Escape);
        assert_eq!(w.get_help_query(), "");
        h.press_key(Key::Escape);
        assert_eq!(w.get_page(), 0);
    }

    #[test]
    fn help_keeps_the_route_draft_and_still_guards_navigation() {
        let h = Harness::new(fixed_snapshot());
        let w = &h.window;
        h.open_routes(0);
        field(w, "Правила").set_accessible_value("edited.example");
        settle();
        button(w, "Как записывать").invoke_accessible_default_action();
        settle();
        assert_eq!(w.get_page(), help::PAGE);
        assert_eq!(w.get_help_topic(), "rule");
        assert!(!w.get_modal_open());
        button(w, "Вернуться в «Маршруты»").invoke_accessible_default_action();
        settle();
        assert_eq!(w.get_selected(), 0);
        assert_eq!(
            field(w, "Правила").accessible_value().unwrap(),
            "edited.example"
        );
        w.invoke_open_page(help::PAGE);
        settle();
        assert!(w.get_dirty() && !w.get_modal_open());
        assert_eq!(w.get_help_topic(), "");
        assert!(h.sent.try_recv().is_err());
        w.invoke_open_page(2);
        h.assert_dialog(ask_about_edits());
        h.answer(2);
        assert_eq!(w.get_page(), 1);
        assert_eq!(h.draft()[0].rules, "edited.example");
    }

    #[test]
    fn leaving_routes_with_edits_asks_to_apply_or_drop_them() {
        let routes = json!([route("work", "Работа", true, "work.example")]);
        let harness = Harness::new(state(false, routes.clone()));
        let window = &harness.window;
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("edited.example");
        settle();

        element(window, "Обзор", AccessibleRole::ListItem).invoke_accessible_default_action();
        harness.assert_dialog(ask_about_edits());
        assert_eq!(harness.answer(2), Next::Nothing);
        assert_eq!(window.get_page(), 1, "«Отмена» stays");

        element(window, "Обзор", AccessibleRole::ListItem).invoke_accessible_default_action();
        let Next::Send(save) = harness.answer(0) else {
            panic!("«Применить» applies first")
        };
        assert_eq!(save["routes"][0]["rules"], "edited.example");
        harness.reply(
            "save_routes",
            json!({"state": state(false, routes.clone()), "error": "Отказ"}),
        );
        assert_eq!(window.get_page(), 1, "a refused apply stays with the edits");
        harness.answer(0);

        element(window, "Обзор", AccessibleRole::ListItem).invoke_accessible_default_action();
        harness.answer(1);
        assert_eq!(window.get_page(), 0, "«Не применять» leaves");
        assert!(!window.get_dirty());

        harness.open_routes(0);
        element(window, "VPN", AccessibleRole::ListItem).invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_page(), 2, "nothing to ask without edits");
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_shortcuts_leave_typing_altgr_and_latin_layouts_alone() {
        let key = KeyCode::KeyV.into();
        let ctrl = ModifiersState::CONTROL;
        assert_eq!(editing_shortcut(ModifiersState::empty(), key, "м"), None);
        assert_eq!(editing_shortcut(ctrl | ModifiersState::ALT, key, "м"), None);
        assert_eq!(
            editing_shortcut(ctrl | ModifiersState::SHIFT, key, "М"),
            None
        );
        assert_eq!(editing_shortcut(ctrl, key, "k"), None);
    }

    #[cfg(windows)]
    fn ctrl(window: &DesktopWindow, code: KeyCode, key: &str) {
        let key = editing_shortcut(ModifiersState::CONTROL, code.into(), key).unwrap_or(key);
        let w = window.window();
        w.dispatch_event(WindowEvent::KeyPressed {
            text: Key::Control.into(),
        });
        w.dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        w.dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        w.dispatch_event(WindowEvent::KeyReleased {
            text: Key::Control.into(),
        });
        settle();
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_paste_in_rules_and_password() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let window = &harness.window;
        harness.resize(slint::LogicalSize::new(1100.0, 760.0));
        harness.open_routes(0);
        let rules = field(window, "Правила");
        rules.set_accessible_value("test.example");
        settle();
        rules.mock_single_click(slint::platform::PointerEventButton::Left);
        ctrl(window, KeyCode::KeyA, "a");
        ctrl(window, KeyCode::KeyX, "x");
        assert_eq!(harness.draft()[0].rules, "");
        ctrl(window, KeyCode::KeyV, "v");
        assert_eq!(harness.draft()[0].rules, "test.example");
        ctrl(window, KeyCode::KeyA, "ф");
        ctrl(window, KeyCode::KeyX, "ч");
        ctrl(window, KeyCode::KeyV, "м");
        assert_eq!(harness.draft()[0].rules, "test.example");
        ctrl(window, KeyCode::KeyA, "ф");
        ctrl(window, KeyCode::KeyC, "с");
        window.set_login_needs_login(true);
        window.set_login_needs_key(true);
        window.set_sheet(Sheet::Login);
        settle();
        for label in ["Логин", "Пароль", "Пароль ключа"] {
            in_sheet(window, label, AccessibleRole::TextInput)
                .mock_single_click(slint::platform::PointerEventButton::Left);
            ctrl(window, KeyCode::KeyV, "М");
        }
        in_sheet(window, "Сохранить", AccessibleRole::Button).invoke_accessible_default_action();
        let request = harness.next_request();
        for field in ["username", "password", "key_password"] {
            assert_eq!(request[field], "test.example", "{field}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_key_password_keeps_focus_across_polls() {
        // The inline editor lives in a repeated profile card, unlike the import sheet.
        let mut snapshot = json!({"profiles":[{
            "id":"profile", "name":"Работа", "kind":"openvpn",
            "remotes":["test.example"], "ping":{"key":"p","host":"test.example"},
            "needs_login":true, "needs_key_password":true, "has_key_password":true
        }]});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.resize(DEFAULT_WINDOW);
        window.set_page(2);
        settle();
        let login = field(window, "Логин");
        login.set_accessible_value("test.example");
        login.mock_single_click(slint::platform::PointerEventButton::Left);
        ctrl(window, KeyCode::KeyA, "a");
        ctrl(window, KeyCode::KeyC, "c");
        field(window, "Пароль ключа").mock_single_click(slint::platform::PointerEventButton::Left);
        ctrl(window, KeyCode::KeyV, "v");
        let save_key = || button(window, "Сохранить пароль ключа");
        assert_eq!(save_key().accessible_enabled(), Some(true));
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(
            save_key().accessible_enabled(),
            Some(true),
            "an unchanged poll cleared the key password"
        );
        snapshot["pings"] = json!({"p":42});
        harness.reply("poll", json!({"state":snapshot}));
        assert!(exists(window, "42 мс", AccessibleRole::Text));
        assert_eq!(
            field(window, "Логин").accessible_value().as_deref(),
            Some("test.example")
        );
        ctrl(window, KeyCode::KeyV, "м");
        save_key().mock_single_click(slint::platform::PointerEventButton::Left);
        let saved = harness.next_request();
        assert_eq!(saved["id"], "profile");
        assert_eq!(saved["key_password"], "test.exampletest.example");
        harness.reply("save_credentials", json!({"state":snapshot}));
        assert_eq!(save_key().accessible_enabled(), Some(false));

        field(window, "Пароль ключа").mock_single_click(slint::platform::PointerEventButton::Left);
        ctrl(window, KeyCode::KeyV, "м");
        assert_eq!(save_key().accessible_enabled(), Some(true));
        snapshot["profiles"][0]["id"] = json!("another");
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(
            save_key().accessible_enabled(),
            Some(false),
            "a different profile must not inherit the input"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_uses_the_menu_space_and_keeps_settings_and_about() {
        let harness = Harness::new(general_state());
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        window.set_page(2);
        settle();
        let top = || button(window, "Добавить VPN…").absolute_position().y;
        let windows_top = top();
        window.set_on_windows(false);
        settle();
        assert!(!exists(window, "О программе", AccessibleRole::Button));
        assert!(
            top() > windows_top,
            "the menu must not reserve a row on Windows"
        );
        window.set_on_windows(true);
        settle();
        ctrl(window, KeyCode::Comma, ",");
        assert_eq!(window.get_page(), 3);
        button(window, "О программе").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_sheet(), Sheet::About);
        assert_inside_window(window, button(window, "Закрыть"));
    }

    #[test]
    fn control_s_applies_the_routes() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let window = &harness.window;
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 760.0));
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("site.example");
        settle();
        field(window, "Правила").mock_single_click(slint::platform::PointerEventButton::Left);

        window.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Control.into(),
        });
        window
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: "s".into() });
        window
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: "s".into() });
        window.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::Control.into(),
        });
        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["routes"][0]["rules"]),
            (&json!("save_routes"), &json!("site.example"))
        );
        assert_eq!(
            harness.draft()[0].rules,
            "site.example",
            "the shortcut types nothing"
        );
    }

    #[test]
    fn notice_waits_for_the_first_snapshot_even_if_the_service_starts_late() {
        let harness = Harness::new(Value::Null);
        harness.reply("poll", json!({"unavailable":true}));
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert_eq!(harness.shell.notice.take(), None);
        harness.reply("snapshot", json!({"state":state(true, json!([]))}));
        assert_eq!(harness.shell.notice.take(), None);
    }

    #[test]
    fn notice_hidden_tray_failure_and_activation_leave_the_draft_and_vpn_alone() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "work.example")]));
        snapshot["tray_visible"] = json!(false);
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        let draft = harness.draft();
        snapshot["phase"] = json!("degraded");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"reconnecting","outcome":"blocked"});
        snapshot["message"] = json!("secret.example");
        harness.reply("poll", json!({"state":snapshot}));
        assert!(!window.get_tray_visible());
        let mut attempts = 0;
        for _ in 0..2 {
            harness.shell.deliver_notice(|notice| {
                attempts += 1;
                assert!(notice.problem && !notice.body.contains("secret"));
                Err("disabled")
            });
        }
        assert_eq!(attempts, 1);
        assert!(!window.get_dialog_open());
        window.hide().unwrap();
        for _ in 0..2 {
            activate(window, Activation::Overview);
            assert!(window.window().is_visible());
            assert_eq!(window.get_page(), 0);
            assert!(window.get_dirty() && window.get_running());
            assert_eq!(harness.draft(), draft);
            assert!(harness.sent.try_recv().is_err());
        }
    }

    #[test]
    fn notice_and_tray_icon_describe_mixed_outages_recovery_and_service_loss() {
        let harness = Harness::new(state(true, json!([])));
        harness.tray.set_macos(false);
        let mut down = state(
            true,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Дом", true, ""),
            ]),
        );
        down["phase"] = json!("degraded");
        down["routes"][0]["tunnel"] = json!({"phase":"reconnecting", "outcome":"blocked"});
        down["routes"][1]["tunnel"] = json!({"phase":"reconnecting", "outcome":"direct"});
        harness.reply("poll", json!({"state":down}));
        let notice = harness.shell.notice.take().unwrap();
        for expected in [
            "🔒 «Работа» — трафик заблокирован",
            "⚠ «Дом» — выход без VPN разрешён",
        ] {
            assert!(notice.body.contains(expected), "{}", notice.body);
            assert!(harness.tray.get_tip().contains(expected));
        }
        down["routes"][1]["tunnel"] = json!({"phase":"connected"});
        down["routes"][0]["tunnel"] =
            json!({"phase":"error", "message":"secret", "outcome":"future"});
        harness.reply("poll", json!({"state":down}));
        assert_eq!(
            harness.shell.notice.take().unwrap().title,
            "«Работа» — путь не подтверждён"
        );
        for phase in ["starting", "starting"] {
            down["phase"] = json!(phase);
            harness.reply("poll", json!({"state":down}));
            assert_eq!(harness.shell.notice.take(), None);
        }
        harness.reply("poll", json!({"state":state(true, json!([]))}));
        assert_eq!(
            harness.shell.notice.take().unwrap().title,
            "VPN восстановлен"
        );
        harness.reply("poll", json!({"unavailable":true, "error":"secret"}));
        assert_eq!(
            harness.shell.notice.take().unwrap().title,
            "Служба недоступна"
        );
        assert_eq!(harness.tray.get_tip(), "Коммутатор: Служба недоступна");
        harness.reply("poll", json!({"unavailable":true}));
        assert_eq!(harness.shell.notice.take(), None);
        down["phase"] = json!("stopping");
        harness.reply("poll", json!({"state":down}));
        assert_eq!(harness.shell.notice.take(), None);
        harness.reply("poll", json!({"state":state(false, json!([]))}));
        assert_eq!(harness.shell.notice.take().unwrap().title, "VPN выключен");
    }

    #[test]
    fn notice_and_tray_icon_report_dns_failure_without_claiming_a_vpn_drop() {
        let harness = Harness::new(state(true, json!([])));
        harness.tray.set_macos(false);
        let mut down = state(
            true,
            json!([{"id":"rest","name":"Остальное","enabled":true,"vpn":"direct",
            "tunnel":{"phase":"error","outcome":"dns_unavailable","traffic":"secret"}}]),
        );
        down["phase"] = json!("degraded");
        harness.reply("poll", json!({"state":down}));
        let notice = harness.shell.notice.take().unwrap();
        assert_eq!(notice.title, "«Остальное» — DNS недоступен");
        assert!(!notice.body.contains("VPN"));
        assert!(harness.tray.get_tip().contains(&notice.title));
    }

    #[test]
    fn notice_names_changed_directions_even_if_totals_stay_the_same() {
        let mut down = state(true, json!([]));
        down["phase"] = json!("degraded");
        for id in ["A", "B", "C", "D"] {
            let mut row = route(id, id, true, "");
            row["tunnel"] = json!({"phase":"reconnecting", "outcome": if id == "D" {"direct"} else {"blocked"}});
            down["routes"].as_array_mut().unwrap().push(row);
        }
        let harness = Harness::new(down.clone());
        down["routes"][2]["tunnel"]["outcome"] = json!("direct");
        down["routes"][3]["tunnel"]["outcome"] = json!("blocked");
        harness.reply("poll", json!({"state":down}));
        let body = harness.shell.notice.take().unwrap().body;
        assert!(body.contains("«C» — выход без VPN разрешён"), "{body}");
        assert!(body.contains("«D» — трафик заблокирован"), "{body}");
    }

    #[test]
    fn notice_and_tray_icon_limit_long_names_and_keep_every_outcome() {
        let mut down = state(true, json!([]));
        down["phase"] = json!("degraded");
        let name = format!("A<&>\n{}", "🦊".repeat(55));
        for id in 0..128 {
            let mut row = route(&id.to_string(), &name, true, "");
            row["tunnel"] = json!({"phase":"reconnecting", "outcome": if id == 127 {"direct"} else {"blocked"}});
            down["routes"].as_array_mut().unwrap().push(row);
        }
        let harness = Harness::new(state(true, json!([])));
        harness.tray.set_macos(false);
        harness.reply("poll", json!({"state":down}));
        let tip = harness.tray.get_tip();
        assert!(tip.encode_utf16().count() <= 127);
        assert!(tip.contains("127") && tip.contains("без VPN"));
        let body = harness.shell.notice.take().unwrap().body;
        assert!(body.contains("127") && body.contains("без VPN") && body.len() < 500);
        down["routes"].as_array_mut().unwrap().truncate(1);
        harness.reply("poll", json!({"state":down}));
        let title = harness.shell.notice.take().unwrap().title;
        assert!(
            title.contains("A<&>")
                && !title.contains('\n')
                && title.ends_with("трафик заблокирован")
        );
        assert!(harness.tray.get_tip().encode_utf16().count() <= 127);
    }

    #[test]
    fn notice_follows_applied_outcome_even_without_a_phase_change() {
        let harness = Harness::new(state(true, json!([])));
        let mut down = state(
            true,
            json!([route("work", "Работа", true, "secret.example")]),
        );
        down["phase"] = json!("degraded");
        for (outcome, expected) in [
            ("blocked", "трафик заблокирован"),
            ("direct", "выход без VPN разрешён"),
        ] {
            down["routes"][0]["tunnel"] =
                json!({"phase":"reconnecting", "outcome":outcome,"traffic":"secret.example"});
            harness.reply("poll", json!({"state":down}));
            let Notice {
                title,
                body,
                problem,
            } = harness.shell.notice.take().unwrap();
            assert!(problem);
            assert!(
                title.contains(expected) && title.contains("Работа"),
                "{title}"
            );
            assert!(!body.contains("secret"));
            harness.reply("poll", json!({"state":down}));
            assert_eq!(harness.shell.notice.take(), None);
        }
    }

    #[test]
    fn a_notice_goes_out_when_routing_changes() {
        let harness = Harness::new(state(false, json!([])));
        assert_eq!(
            harness.shell.notice.take(),
            None,
            "the first state is no change"
        );

        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        harness.reply("set_routing", json!({ "state": starting }));
        assert_eq!(harness.shell.notice.take(), None);

        harness.reply("poll", json!({"state": state(true, json!([]))}));
        assert_eq!(
            harness.shell.notice.take(),
            Some(Notice {
                title: "VPN подключён".into(),
                body: "Трафик распределяется по правилам направлений.".into(),
                problem: false,
            })
        );
        harness.reply("poll", json!({"state": state(true, json!([]))}));
        assert_eq!(harness.shell.notice.take(), None, "no change, no notice");
    }

    fn cursor_over(
        w: &DesktopWindow,
        item: ElementHandle,
    ) -> i_slint_core::cursor::MouseCursorInner {
        let pos = item.absolute_position();
        let size = item.size();
        cursor_at(w, pos.x + size.width * 0.5, pos.y + size.height * 0.5)
    }

    fn cursor_at(w: &DesktopWindow, x: f32, y: f32) -> i_slint_core::cursor::MouseCursorInner {
        use i_slint_backend_testing::testing_backend::TestingWindow;
        use i_slint_core::{InternalToken, window::WindowInner};

        let adapter = WindowInner::from_pub(w.window()).window_adapter();
        let backend = (adapter.internal(InternalToken).unwrap() as &dyn std::any::Any)
            .downcast_ref::<TestingWindow>()
            .unwrap();
        w.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(x, y),
        });
        settle();
        backend.mouse_cursor()
    }

    #[test]
    fn system_sheet_distinguishes_loading_stale_and_unavailable_and_retries() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        for windows in [false, true] {
            let state = state(false, json!([]));
            let h = Harness::new(state.clone());
            let w = &h.window;
            w.set_on_windows(windows);
            w.set_page(4);
            h.resize(MIN_WINDOW);
            w.set_sheet(Sheet::System);
            let retry = || in_sheet(w, "Повторить", AccessibleRole::Button);
            let old = "Последние полученные сведения";
            assert_eq!(h.next_request()["view_log"], true);
            in_sheet(w, "Получаем сведения…", AccessibleRole::Text);
            assert_eq!(cursor_over(w, retry()), MouseCursorInner::default());
            h.reply("snapshot", json!({"state":state}));
            in_sheet(
                w,
                "Служба не передала сведения о системе.",
                AccessibleRole::Text,
            );
            assert!(!exists(w, old, AccessibleRole::Text));
            assert_eq!(
                cursor_over(w, retry()),
                MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer)
            );
            retry().invoke_accessible_default_action();
            assert_eq!(h.next_request()["view_log"], true);
            h.reply(
                "snapshot",
                json!({"state":state, "log":{"summary":LOG_SUMMARY,"system":"OS 1"}}),
            );
            let first = w.get_log_system();
            assert!(first.contains("OS 1"));
            h.reply("poll", json!({"unavailable":true, "error":"Нет связи."}));
            in_sheet(w, "Нет связи.", AccessibleRole::Text);
            in_sheet(w, old, AccessibleRole::Text);
            in_sheet(w, &first, AccessibleRole::Text);
            retry().invoke_accessible_default_action();
            assert_eq!(h.next_request()["view_log"], true);
            in_sheet(w, "Получаем сведения…", AccessibleRole::Text);
            h.reply(
                "snapshot",
                json!({"state":state, "log":{"summary":LOG_SUMMARY,"system":"OS 2"}}),
            );
            assert!(w.get_log_system().contains("OS 2"));
            assert!(!exists(w, old, AccessibleRole::Text));
            h.press_key(Key::Return);
            assert_eq!(w.get_sheet(), Sheet::Closed);
        }
    }

    #[test]
    fn sheet_actions_align_with_fields_and_only_enabled_buttons_point() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        let hand = MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer);
        let h = Harness::new(with_profiles_to_replace());
        let w = &h.window;
        let right = |item: &ElementHandle| item.absolute_position().x + item.size().width;
        for windows in [false, true] {
            w.set_on_windows(windows);
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                h.resize(size);
                w.invoke_show_adding_vpn();
                settle();
                let cancel = in_sheet(w, "Отмена", AccessibleRole::Button);
                let submit = in_sheet(w, "Добавить", AccessibleRole::Button);
                let field = in_sheet(w, "Ссылка", AccessibleRole::TextInput);
                assert!((right(&field) - right(&submit)).abs() <= 1.);
                assert_eq!(cancel.absolute_position().y, submit.absolute_position().y);
                assert_eq!(cancel.size().height, submit.size().height);
                assert_eq!(cursor_over(w, cancel), hand);
                assert_eq!(cursor_over(w, submit), MouseCursorInner::default());
                let formats = in_sheet(w, "Что подходит", AccessibleRole::Button);
                assert!(formats.size().width < field.size().width * 0.6);
                assert_eq!(cursor_over(w, formats.clone()), hand);
                formats.invoke_accessible_default_action();
                settle();
                assert_inside_window(w, in_sheet(w, "Добавить", AccessibleRole::Button));
                h.press_key(Key::Escape);
                assert_eq!(w.get_sheet(), Sheet::Closed);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn popup_menu_points_only_at_available_actions_and_opens_by_click() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        let h = Harness::new(state(false, json!([])));
        let w = &h.window;
        w.set_on_windows(true);
        w.set_page(4);
        w.set_show_traffic(true);
        h.resize(DEFAULT_WINDOW);
        let trigger = button(w, "Действия диагностики");
        let pos = trigger.absolute_position();
        let size = trigger.size();
        trigger.invoke_accessible_default_action();
        settle();
        let x = pos.x - 70.;
        let y = pos.y + size.height;
        // The empty history disables clearing. The next item opens the traffic guide.
        assert_eq!(cursor_at(w, x, y + 20.), MouseCursorInner::default());
        assert_eq!(
            cursor_at(w, x, y + 66.),
            MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer)
        );
        let position = slint::LogicalPosition::new(x, y + 66.);
        let button = slint::platform::PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        settle();
        assert_eq!(w.get_sheet(), Sheet::Traffic);
        h.press_key(Key::Escape);
        assert_eq!(w.get_sheet(), Sheet::Closed);
    }

    #[test]
    fn overview_actions_use_pointer_and_clear_inside_the_field() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        let hand = MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer);
        for windows in [false, true] {
            let mut snapshot = state(true, json!([]));
            snapshot["checks_supported"] = json!(true);
            let h = Harness::new(snapshot);
            let w = &h.window;
            w.set_on_windows(windows);
            h.resize(DEFAULT_WINDOW);
            assert_eq!(cursor_over(w, button(w, "Проверить")), hand);
            assert_eq!(
                cursor_over(w, button(w, "Проверить сайт")),
                MouseCursorInner::default()
            );
            let input = field(w, "Сайт или IP");
            let width = input.size().width;
            input.set_accessible_value("example.org");
            settle();
            assert_eq!(input.size().width, width);
            assert_eq!(cursor_over(w, button(w, "Проверить сайт")), hand);
            let clear = button(w, "Очистить адрес");
            assert_eq!(clear.size().width, clear.size().height);
            let inset = clear.absolute_position().y - input.absolute_position().y;
            assert!(inset >= 2.);
            assert!((2. * inset + clear.size().height - input.size().height).abs() <= 1.);
            assert_eq!(cursor_over(w, clear.clone()), hand);
            clear.mock_single_click(slint::platform::PointerEventButton::Left);
            settle();
            assert_eq!(w.get_site_input(), "");
            assert!(!exists(w, "Очистить адрес", AccessibleRole::Button));
            assert_eq!(
                cursor_over(w, input),
                MouseCursorInner::BuiltIn(BuiltInMouseCursor::Text)
            );
        }
    }

    #[test]
    fn route_shortcuts_use_pointer_and_leave_the_editor_cursor_alone() {
        use i_slint_core::{cursor::MouseCursorInner, items::BuiltInMouseCursor};
        let h = Harness::new(fixed_snapshot());
        let w = &h.window;
        w.set_on_windows(true);
        h.resize(DEFAULT_WINDOW);
        h.open_routes(0);
        let hover = |item| cursor_over(w, item);
        let hand = MouseCursorInner::BuiltIn(BuiltInMouseCursor::Pointer);
        for label in [
            "Свернуть разделы",
            "Действия с маршрутами",
            "Как записывать",
        ] {
            assert_eq!(hover(button(w, label)), hand, "{label}");
        }
        assert_eq!(
            hover(element(w, "Напрямую", AccessibleRole::ListItem)),
            hand
        );
        assert_eq!(
            hover(field(w, "Правила")),
            MouseCursorInner::BuiltIn(BuiltInMouseCursor::Text)
        );
        assert_eq!(hover(button(w, "Применить")), MouseCursorInner::default());
    }

    #[test]
    fn route_card_fits_three_directions_and_keeps_the_edit_marker() {
        for windows in [false, true] {
            for size in [MIN_WINDOW, DEFAULT_WINDOW] {
                let h = Harness::new(fixed_snapshot());
                let w = &h.window;
                w.set_on_windows(windows);
                h.resize(size);
                h.open_routes(0);
                let right_edge = |label| {
                    let action = button(w, label);
                    action.absolute_position().x + action.size().width
                };
                assert!((right_edge("Применить") - right_edge("Действия с маршрутами")).abs() < 1.);
                let list = element(w, "Направления", AccessibleRole::List);
                let bottom = list.absolute_position().y + list.size().height;
                let row = |name| element(w, name, AccessibleRole::ListItem);
                let row_height = row("Работа").size().height;
                let right = list.absolute_position().x + list.size().width;
                assert!(field(w, "Правила").absolute_position().x > right);
                for (i, name) in ["Работа", "Напрямую", "Личный"].into_iter().enumerate()
                {
                    let item = row(name);
                    assert_inside_window(w, item.clone());
                    let top = list.absolute_position().y + i as f32 * row_height;
                    assert!((item.absolute_position().y - top).abs() <= 1.);
                    assert!((item.size().width - list.size().width).abs() <= 1.);
                    assert!(item.absolute_position().y + item.size().height <= bottom + 1.);
                }
                let first = row("Работа").absolute_position();
                field(w, "Правила").set_accessible_value("edited.example");
                settle();
                row("Напрямую").invoke_accessible_default_action();
                settle();
                assert_eq!(row("Работа").absolute_position(), first);
                if !windows && size == MIN_WINDOW {
                    let in_editor = |label: &str| {
                        ElementQuery::from_root(w)
                            .match_descendants()
                            .match_accessible_role(AccessibleRole::Text)
                            .match_accessible_label(label)
                            .find_all()
                            .iter()
                            .any(|item| item.absolute_position().x > right)
                    };
                    assert!(in_editor("Без VPN"));
                    assert!(!in_editor("VPN"));
                }
                assert_inside_window(w, element(w, "Есть изменения", AccessibleRole::Text));
                assert_route_actions_inside_window(w);
            }
        }
    }

    #[test]
    fn route_fields_stay_aligned_across_fixed_directions() {
        let mut direct = route("direct", "Напрямую", true, ".ru");
        direct["vpn"] = json!("direct");
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, ""),
                direct,
                route("personal", "Личный", true, "")
            ]),
        );
        snapshot["fallback"] = json!("personal");
        let harness = Harness::new(snapshot);
        harness.open_routes(0);
        let window = &harness.window;
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            let measure = |index| {
                window.set_selected(index);
                settle();
                assert!(!exists(
                    window,
                    "Название направления",
                    AccessibleRole::TextInput
                ));
                let vpn = if index == 1 {
                    // The list on the left also has a “Без VPN” subtitle.
                    let list = element(window, "Направления", AccessibleRole::List);
                    ElementQuery::from_root(window)
                        .match_descendants()
                        .match_accessible_label("Без VPN")
                        .match_accessible_role(AccessibleRole::Text)
                        .find_all()
                        .into_iter()
                        .find(|item| {
                            item.absolute_position().x
                                >= list.absolute_position().x + list.size().width
                        })
                        .expect("direct connection label in the editor")
                } else {
                    element(window, "VPN", AccessibleRole::Combobox)
                };
                let checkbox = element(window, "Включить направление", AccessibleRole::Checkbox);
                (
                    vpn.absolute_position().x,
                    checkbox.absolute_position().x,
                    checkbox.absolute_position().y,
                )
            };
            let work = measure(0);
            assert!(exists(window, "Рабочий трафик", AccessibleRole::Text));
            let rules = field(window, "Правила").absolute_position();
            assert_eq!(measure(1), work);
            assert_eq!(field(window, "Правила").absolute_position(), rules);
            assert_eq!(measure(2), work);
            assert!(!exists(window, "Правила", AccessibleRole::TextInput));
        }
    }

    #[test]
    fn editor_shows_the_selected_direction_after_editing_another() {
        let harness = Harness::new(state(
            false,
            json!([
                route("work", "Работа", true, "work.example"),
                route("home", "Личный", false, "home.example")
            ]),
        ));
        let window = &harness.window;
        window.set_page(1);
        window.set_selected(0);
        settle();
        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        element(window, "Включить направление", AccessibleRole::Checkbox)
            .invoke_accessible_default_action();
        settle();
        let edited = harness.draft()[0].clone();
        assert_eq!(
            (edited.name.as_str(), edited.rules.as_str(), edited.enabled),
            ("Работа", "edited.example", false)
        );
        assert!(window.get_dirty());

        window.set_selected(1);
        settle();
        assert_eq!(harness.draft()[1].name, "Личный");
        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "home.example"
        );
        assert_eq!(
            element(window, "Включить направление", AccessibleRole::Checkbox).accessible_checked(),
            Some(false)
        );

        window.set_selected(0);
        settle();
        assert_eq!(harness.draft()[0].name, "Работа");
        harness.shell.restore_draft(window);
        settle();
        assert_eq!(harness.draft()[0].name, "Работа");
        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "work.example"
        );
        assert_eq!(
            element(window, "Включить направление", AccessibleRole::Checkbox).accessible_checked(),
            Some(true)
        );
    }

    #[test]
    fn a_reply_without_optional_fields_keeps_the_service_online() {
        let harness = Harness::new(state(false, json!([])));
        harness.reply("poll", json!({"state": {"routes": [{"id": "work"}]}}));
        assert!(harness.window.get_online());
        assert_eq!(harness.window.get_status(), "Выключен");
        assert_eq!(harness.overview(0).id, "work");
    }

    #[test]
    fn a_command_sent_during_another_waits_instead_of_being_dropped() {
        init();
        let window = DesktopWindow::new().unwrap();
        let (sender, receiver) = mpsc::channel();
        let commands = Commands::new(sender, Shell::new(&window, false));
        let tray = Tray::new().unwrap();

        commands.send(&window, json!({"op":"import_file"}));
        commands.send(&window, json!({"op":"set_routing","enabled":true}));
        let (first, import) = receiver.try_recv().unwrap();
        let (second, toggle) = receiver.try_recv().unwrap();
        assert_eq!(import["op"], "import_file");
        assert_eq!(toggle["op"], "set_routing");
        assert!(window.get_busy());
        commands.receive(&window, &tray, first, Reply::default());
        assert!(window.get_busy(), "the second command still runs");
        commands.receive(&window, &tray, second, Reply::default());
        assert!(!window.get_busy());
    }

    #[test]
    fn overview_status_updates_preserve_the_live_and_tray_models() {
        let mut state = fixed_snapshot();
        state["phase"] = json!("protected");
        state["running"] = json!(true);
        state["routes"][0]["tunnel"] = json!({"phase":"connected","traffic":"1 МБ"});
        let h = Harness::new(state.clone());
        let w = &h.window;
        let live = w.get_live_routes();
        let rules = w.get_rule_directions();
        let other = live.row_data(1);
        state["routes"][0]["tunnel"]["traffic"] = json!("2 МБ");
        h.reply("poll", json!({"state":state}));
        assert!(live == w.get_live_routes() && live == h.tray.get_directions());
        assert!(rules == w.get_rule_directions());
        assert_eq!(live.row_data(0).unwrap().extra, "2 МБ");
        assert!(live.row_data(1) == other);
        assert_eq!(w.get_routes().row_data(0).unwrap().extra, "2 МБ");
        state["routes"][0]["enabled"] = json!(false);
        h.reply("poll", json!({"state":state}));
        assert!(live != w.get_live_routes());
        assert!(!h.tray.get_directions().row_data(0).unwrap().enabled);
    }

    #[test]
    fn mihomo_tray_poll_uses_only_the_last_displayed_snapshot() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["engine_monitor"] = json!(true);
        snapshot["protection"] = json!({"mode":"mihomo", "result":"active"});
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        w.show().unwrap();
        h.reply_to(POLL, json!({"seq":7, "state":snapshot}));
        let poll = || h.commands.poll_request(w);
        assert!(poll()["tray_since"].is_null());
        w.hide().unwrap();
        assert_eq!(poll(), json!({"op":"poll", "tray_since":7}));
        h.reply_to(POLL, json!({"seq":8, "state":null}));
        assert_eq!(poll()["tray_since"], 7);
        assert!(w.get_online() && w.get_running());
        assert_eq!(h.tray.get_state(), TrayState::Protected);
        w.set_requesting_check(true);
        assert!(poll()["tray_since"].is_null());
        w.set_requesting_check(false);
        h.reply_to(
            POLL,
            json!({"seq":9, "unavailable":true, "error":"нет связи"}),
        );
        assert!(poll()["tray_since"].is_null());
        assert_eq!(h.tray.get_state(), TrayState::Error);
        h.reply_to(POLL, json!({"seq":10, "state":snapshot}));
        assert_eq!(poll()["tray_since"], 10);
        w.show().unwrap();
        assert!(poll()["tray_since"].is_null());
    }

    #[test]
    fn a_poll_that_overlapped_a_command_is_not_shown() {
        init();
        let window = DesktopWindow::new().unwrap();
        let (sender, receiver) = mpsc::channel();
        let commands = Commands::new(sender, Shell::new(&window, false));

        commands.poll_sent();
        assert!(commands.poll_is_current());
        commands.send(&window, json!({"op":"set_routing","enabled":true}));
        assert!(
            !commands.poll_is_current(),
            "sent before the command started"
        );
        commands.poll_sent();
        let (number, _) = receiver.try_recv().unwrap();
        commands.receive(&window, &Tray::new().unwrap(), number, Reply::default());
        assert!(
            !commands.poll_is_current(),
            "answered after the command finished"
        );
        commands.poll_sent();
        assert!(commands.poll_is_current());
    }

    #[test]
    fn empty_pages_keep_the_header_and_a_single_first_import() {
        let mut snapshot = state(false, json!([]));
        snapshot["profiles"] = json!([]);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        for size in [MIN_WINDOW, DEFAULT_WINDOW] {
            harness.resize(size);
            for (page, heading) in [(0, "Обзор"), (2, "VPN")] {
                window.set_page(page);
                settle();
                let buttons = ElementQuery::from_root(window)
                    .match_descendants()
                    .match_accessible_role(AccessibleRole::Button)
                    .match_accessible_label("Добавить VPN…")
                    .find_all();
                // A standard button exposes the same label on multiple nested elements.
                assert!(
                    buttons
                        .iter()
                        .all(|other| other.absolute_position() == buttons[0].absolute_position())
                );
                assert_eq!(
                    buttons[0].absolute_position().y > size.height / 2.,
                    page == 2
                );
                assert!(
                    ElementQuery::from_root(window)
                        .match_descendants()
                        .match_accessible_role(AccessibleRole::Text)
                        .match_accessible_label(heading)
                        .find_all()
                        .iter()
                        .any(|label| {
                            let pos = label.absolute_position();
                            let rail = element(window, "Разделы", AccessibleRole::List);
                            pos.x > rail.absolute_position().x + rail.size().width && pos.y < 54.
                        })
                );
            }
        }
        harness.open_routes(-1);
        assert!(exists(window, "Направлений пока нет", AccessibleRole::Text));
        assert!(!exists(
            window,
            "Добавить направление",
            AccessibleRole::Button
        ));
    }

    #[test]
    fn overview_flags_follow_the_reported_country_without_guessing_from_the_site() {
        let rows = include_str!("../ui/icons/countries.txt");
        let codes: Vec<_> = rows.split_ascii_whitespace().collect();
        assert_eq!(codes.len(), 250);
        assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        snapshot["foreign_check"] = json!({"status":"Проверено", "location":"RU, Voronezh"});
        snapshot["domestic_check"] = json!({"status":"Проверено", "location":"NL, Amsterdam"});
        let h = Harness::new(snapshot);
        assert_eq!(
            codes[h.window.get_foreign_check().flag_index as usize],
            "RU"
        );
        assert_eq!(
            codes[h.window.get_domestic_check().flag_index as usize],
            "NL"
        );
        assert_eq!(codes[flag_index("DE") as usize], "DE");
        for missing in ["", "Amsterdam", "XX", "ZZ, City", "Москва"] {
            assert_eq!(flag_index(missing), -1);
        }
    }

    #[test]
    fn overview_stale_answers_keep_details_without_a_success_mark() {
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        snapshot["foreign_check"] = json!({
            "status": "Проверено", "address": "203.0.113.1", "location": "DE"
        });
        let h = Harness::new(snapshot.clone());
        let w = &h.window;
        assert!(exists(w, "Ответ получен", AccessibleRole::Image));
        h.reply("poll", json!({"unavailable":true}));
        assert!(!exists(w, "Ответ получен", AccessibleRole::Image));
        assert!(exists(
            w,
            "Последний ответ до потери связи",
            AccessibleRole::Image
        ));
        assert!(exists(w, "203.0.113.1", AccessibleRole::Text));
        assert_inside_window(w, button(w, "Повторить"));
        h.reply("poll", json!({"state":snapshot}));
        assert!(exists(w, "Ответ получен", AccessibleRole::Image));
        assert!(!exists(w, "Повторить", AccessibleRole::Button));
        assert!(h.sent.try_recv().is_err());
    }

    #[test]
    fn without_a_vpn_the_overview_offers_to_add_one() {
        let mut snapshot = state(false, json!([route("work", "Работа", false, "")]));
        snapshot["profiles"] = json!([]);
        snapshot["choices"] = json!([]);
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        assert!(exists(window, "VPN не настроен", AccessibleRole::Text));
        assert_eq!(switch(window, "Работа").accessible_enabled(), Some(false));
        assert!(exists(window, "Проверить сайт", AccessibleRole::Button));
        assert!(!exists(window, "Маршрутизация VPN", AccessibleRole::Switch));

        button(window, "Добавить VPN…").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_page(), 2);
        assert_eq!(
            window.get_sheet(),
            Sheet::Add,
            "the page opens with the sheet to add one"
        );
        let formats = in_sheet(window, "Что подходит", AccessibleRole::Button);
        formats.invoke_accessible_default_action();
        settle();
        assert_eq!(formats.accessible_expanded(), Some(true));
        formats.invoke_accessible_default_action();
        settle();
        assert_eq!(formats.accessible_expanded(), Some(false));
    }

    #[test]
    fn with_vpn_off_a_direction_waits_for_it_and_connected_ones_show_since_when() {
        // 9 December 2026, 14:00 at UTC+3.
        let now = 1_796_814_000;
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Личный", false, ""),
                {"id":"ru","name":"Россия","vpn":"direct","enabled":true,"block":true,"rules":""}
            ]),
        );
        snapshot["now"] = json!(now);
        snapshot["utc_offset"] = json!(3 * 3600);
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        assert_eq!(window.get_summary(), "Трафик идёт напрямую, без VPN.");
        assert_eq!(harness.overview(0).connected, "Включится с VPN");
        assert_eq!(harness.overview(1).connected, "Выключено");
        assert_eq!(harness.overview(0).detail, "Профиль · включится с VPN");
        assert_eq!(harness.overview(1).detail, "Профиль");
        assert_eq!(harness.overview(2).detail, "Без VPN");
        assert!((0..3).all(|index| harness.overview(index).dot.is_empty()));
        assert!(switch(window, "Работа").accessible_enabled().unwrap());
        assert!(
            switch(window, "Личный").accessible_enabled().unwrap(),
            "a switch works with VPN off, as on the Mac"
        );
        for name in ["Работа", "Личный", "Россия"] {
            assert!(
                !exists(
                    window,
                    &format!("Проверить подключение · {name}"),
                    AccessibleRole::Button
                ) && !exists(
                    window,
                    &format!("Проверить сервер VPN · {name}"),
                    AccessibleRole::Button
                ),
                "no checks of a direction's own: the report and the ping rows have them"
            );
        }

        snapshot["phase"] = json!("protected");
        snapshot["running"] = json!(true);
        snapshot["routes"][0]["tunnel"] = json!({"phase":"connected","since": now - 7200});
        harness.reply("poll", json!({ "state": snapshot }));
        assert_eq!(harness.overview(0).detail, "Профиль · подключён с 12:00");
        assert_eq!(harness.overview(0).dot, "connected");
        assert_eq!(
            harness.overview(1).dot,
            "",
            "a direction that is off has no dot"
        );
        assert_eq!(harness.overview(2).dot, "", "nor has one without a VPN");
        assert!(!exists(window, "Журнал", AccessibleRole::Button));
    }

    #[test]
    fn a_direction_without_its_vpn_turns_on_only_once_it_has_one() {
        let harness = Harness::new(state(
            true,
            json!([{"id":"work","name":"Работа","vpn":"","enabled":false,"block":true,"rules":""}]),
        ));
        let window = &harness.window;
        switch(window, "Работа").invoke_accessible_default_action();
        settle();
        assert!(harness.sent.try_recv().is_err());
        assert_eq!(switch(window, "Работа").accessible_enabled(), Some(false));
        assert_eq!(switch(window, "Работа").accessible_checked(), Some(false));

        button(window, "Выбрать VPN").invoke_accessible_default_action();
        settle();
        assert_eq!((window.get_page(), window.get_selected()), (1, 0));
    }

    #[test]
    fn a_direction_switch_keeps_edits_waiting_to_be_applied() {
        let routes = json!([
            route("work", "Работа", true, "work.example"),
            route("home", "Личный", true, "")
        ]);
        let harness = Harness::new(state(true, routes.clone()));
        let window = &harness.window;
        harness.open_routes(0);
        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        assert!(window.get_dirty());

        window.set_page(0);
        settle();
        switch(window, "Личный").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(
            request,
            json!({"op":"set_direction","id":"home","enabled":false})
        );
        let mut saved = state(true, routes);
        saved["routes"][1]["enabled"] = json!(false);
        harness.reply("set_direction", json!({ "state": saved }));
        let draft = harness.draft();
        assert_eq!(draft[0].rules, "edited.example", "the edit stays");
        assert!(!draft[1].enabled, "and the switch is in the draft too");
        assert!(window.get_dirty());
    }

    #[test]
    fn overview_shortens_disabled_routes_but_keeps_interface_details() {
        let mut snapshot = state(false, json!([]));
        snapshot["checks_supported"] = json!(true);
        let known = "интерфейс «Беспроводная сеть 2», по правилам — напрямую: VPN выключен";
        let unknown = "интерфейс не определён, по правилам — напрямую: VPN выключен";
        snapshot["foreign_check"] = json!({"status":"Проверено", "route":known});
        snapshot["domestic_check"] = json!({"status":"Проверено", "route":unknown});
        let harness = Harness::new(snapshot);
        for (check, detail) in [
            (harness.window.get_foreign_check(), known),
            (harness.window.get_domestic_check(), unknown),
        ] {
            assert_eq!(check.route, "напрямую");
            assert_eq!(check.route_help, detail);
        }
    }

    #[test]
    fn overview_columns_follow_available_width_and_stay_stable_during_checks() {
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, ""),
                route("personal", "Личный", true, ""),
                route("direct", "Напрямую", true, "")
            ]),
        );
        snapshot["checks_supported"] = json!(true);
        snapshot["foreign_check"] = json!({
            "status":"Проверено", "address":"203.0.113.24", "route":"через «Личный» (cmwg-test)",
            "location":"Нидерланды, Амстердам", "provider":"Example Hosting", "duration":"48 мс"
        });
        snapshot["domestic_check"] = json!({
            "status":"Проверено", "address":"198.51.100.17", "route":"напрямую (Wi-Fi 2)",
            "duration":"12 мс"
        });
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        let position = |label| element(window, label, AccessibleRole::Text).absolute_position();
        assert_eq!(window.get_domestic_check().route, "напрямую");
        assert!(window.get_domestic_check().route_help.contains("Wi-Fi 2"));
        assert!(window.get_foreign_check().route_help.contains("cmwg-test"));
        for width in [740., 929., 930., 1050.] {
            harness.resize(slint::LogicalSize::new(width, 650.));
            let first = position("Зарубежные сайты");
            let second = position("Российские сайты");
            assert!(first.x < second.x && first.y == second.y);
            let ip = element(window, "203.0.113.24", AccessibleRole::Text);
            assert!(position("через «Личный»").y < ip.absolute_position().y);
            assert_eq!(ip.absolute_position().y, position("198.51.100.17").y);
            assert_eq!(
                position("Нидерланды, Амстердам · 48 мс").y,
                position("12 мс").y
            );
        }
        assert_inside_window(window, field(window, "Сайт или IP"));
        assert!(!exists(window, "Внешний IP", AccessibleRole::Text));
        for detail in [
            "Провайдер: Example Hosting",
            "Запрос: cloudflare.com/cdn-cgi/trace",
            "Запрос: whatismyip.ru/api/ip",
        ] {
            assert!(exists(window, detail, AccessibleRole::Text));
        }
        for result in [
            json!({"status":"Нет ответа"}),
            json!({"status":"Проверено", "address":"198.51.100.17"}),
            json!({"status":"Проверено", "route":"напрямую"}),
            json!({"status":"Проверено", "address":"198.51.100.17",
                "route":"через «Очень длинное название рабочего направления для внутренних сервисов»"}),
        ] {
            snapshot["domestic_check"] = result;
            harness.reply("poll", json!({"state":snapshot}));
            for width in [929., 930., 1050.] {
                harness.resize(slint::LogicalSize::new(width, 650.));
                assert_eq!(
                    position("Зарубежные сайты").y,
                    position("Российские сайты").y
                );
            }
        }
    }

    #[test]
    fn overview_check_controls_stay_put_as_answers_arrive() {
        let mut snapshot = state(true, json!([]));
        snapshot["checks_supported"] = json!(true);
        let checking = json!({"status":"Проверка…"});
        let answer = json!({
            "status":"Проверено", "address":"203.0.113.24", "route":"напрямую",
            "location":"Нидерланды, Амстердам", "provider":"Example Hosting", "duration":"48 мс"
        });
        for (windows, width, expand) in [
            (true, 740., false),
            (true, 740., true),
            (true, 929., true),
            (true, 930., true),
            (true, 1050., false),
            (false, 740., false),
            (false, 1050., false),
        ] {
            snapshot["foreign_check"] = json!({});
            snapshot["domestic_check"] = json!({});
            let harness = Harness::new(snapshot.clone());
            let window = &harness.window;
            window.set_on_windows(windows);
            harness.resize(slint::LogicalSize::new(width, 650.));
            if expand {
                button(window, "Развернуть разделы").invoke_accessible_default_action();
                settle();
            }
            field(window, "Сайт или IP").set_accessible_value("example.org");
            settle();
            let geometry = || {
                let bounds = |item: ElementHandle| (item.absolute_position(), item.size());
                (
                    element(window, "Зарубежные сайты", AccessibleRole::Text).absolute_position(),
                    element(window, "Российские сайты", AccessibleRole::Text).absolute_position(),
                    bounds(button(window, "Проверить")),
                    bounds(field(window, "Сайт или IP")),
                    bounds(button(window, "Проверить сайт")),
                )
            };
            let initial = geometry();
            for (foreign, domestic) in [
                (checking.clone(), checking.clone()),
                (answer.clone(), checking.clone()),
                (answer.clone(), answer.clone()),
                (checking.clone(), answer.clone()),
                (
                    json!({"status":"Нет ответа"}),
                    json!({"status":"Нет ответа"}),
                ),
            ] {
                snapshot["foreign_check"] = foreign;
                snapshot["domestic_check"] = domestic;
                harness.reply("poll", json!({"state":snapshot}));
                assert_eq!(
                    geometry(),
                    initial,
                    "windows={windows}, width={width}, expand={expand}"
                );
            }
            button(window, "Проверить сайт").invoke_accessible_default_action();
            assert_eq!(harness.next_request()["op"], "check_site");
            assert_eq!(geometry(), initial);
            harness.reply("check_site", json!({}));
            window.set_site_feedback("Правило добавлено.".into());
            settle();
            assert_eq!(geometry(), initial);
        }
    }

    #[test]
    fn short_overview_folds_only_secondary_details() {
        let mut snapshot = fixed_snapshot();
        snapshot["checks_supported"] = json!(true);
        snapshot["checked_at"] = json!("12:36");
        snapshot["foreign_check"] = json!({
            "status":"Проверено", "address":"203.0.113.24", "route":"через «Личный»",
            "location":"Нидерланды, Амстердам", "provider":"Example Hosting"
        });
        snapshot["domestic_check"] = json!({
            "status":"Проверено", "address":"198.51.100.17", "route":"напрямую"
        });
        for windows in [false, true] {
            let h = Harness::new(snapshot.clone());
            let w = &h.window;
            w.set_on_windows(windows);
            h.resize(MIN_WINDOW);
            let details = button(w, "Подробности");
            assert_inside_window(w, details.clone());
            assert_eq!(details.accessible_expanded(), Some(false));
            let text = |s: &str| exists(w, s, AccessibleRole::Text);
            assert!(
                text("203.0.113.24") && text("Нидерланды, Амстердам") && text("через «Личный»")
            );
            assert!(!text("Провайдер: Example Hosting"));
            assert!(!text("Запрос: cloudflare.com/cdn-cgi/trace"));
            assert_inside_window(w, field(w, "Сайт или IP"));
            let check_site = button(w, "Проверить сайт");
            assert_inside_window(w, check_site.clone());
            // The card has a 12 px bottom inset below the last action.
            assert!(
                check_site.absolute_position().y + check_site.size().height + 12.
                    <= MIN_WINDOW.height
            );
            details.invoke_accessible_default_action();
            settle();
            assert!(text("Провайдер: Example Hosting"));
            assert!(text("Запрос: cloudflare.com/cdn-cgi/trace"));
            assert!(text("Запрос: whatismyip.ru/api/ip"));
            details.invoke_accessible_default_action();
            let mut warning = snapshot.clone();
            warning["foreign_check"]["route"] =
                json!("интерфейс «Wi-Fi», по правилам — через «Работа»");
            warning["domestic_check"]["status"] = json!("Локальный адрес");
            h.reply("poll", json!({"state": warning}));
            assert!(exists(w, "Расхождение с правилами", AccessibleRole::Image));
            assert!(text(&w.get_foreign_check().route));
            assert!(text("Сервис вернул локальный адрес вместо внешнего IP"));
            assert!(!text("Провайдер: Example Hosting"));
            h.resize(DEFAULT_WINDOW);
            assert!(!exists(w, "Подробности", AccessibleRole::Button));
            assert!(text("Провайдер: Example Hosting"));
        }
    }

    #[test]
    fn overview_mihomo_details_fit_above_site_input() {
        let mut snapshot = state(true, json!([]));
        snapshot["checks_supported"] = json!(true);
        snapshot["foreign_check"] = json!({
            "status":"Проверено", "address":"203.0.113.24", "route":"По правилам — Личный",
            "provider":"Example Hosting", "duration":"422 мс"
        });
        snapshot["domestic_check"] = json!({
            "status":"Локальный адрес", "fallback":true, "route":"По правилам — Напрямую", "duration":"342 мс"
        });
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        let check = window.get_foreign_check();
        assert!(!check.route_warning);
        assert!(exists(
            window,
            "Сервис вернул локальный адрес вместо внешнего IP",
            AccessibleRole::Text
        ));
        assert!(!exists(window, &check.route_help, AccessibleRole::Text));
        assert!(exists(
            window,
            "Провайдер: Example Hosting",
            AccessibleRole::Text
        ));
        for width in [740., 929., 930., 1050.] {
            harness.resize(slint::LogicalSize::new(width, 650.));
            let help = button(window, "Как работает проверка подключения");
            let input = field(window, "Сайт или IP");
            let provider = element(window, "Провайдер: Example Hosting", AccessibleRole::Text);
            let submit = button(window, "Проверить сайт");
            assert!(
                provider.absolute_position().y + provider.size().height
                    < input.absolute_position().y
            );
            let check = button(window, "Проверить");
            assert_eq!(help.absolute_position().y, check.absolute_position().y);
            assert_eq!(help.size().height, check.size().height);
            let gap = check.absolute_position().x - help.absolute_position().x - help.size().width;
            assert!((0.0..=12.0).contains(&gap));
            assert!(help.absolute_position().y < provider.absolute_position().y);
            assert_eq!(input.size().height, submit.size().height);
            assert_eq!(input.absolute_position().y, submit.absolute_position().y);
            assert!(
                element(window, "Сайт или IP-адрес", AccessibleRole::Text)
                    .absolute_position()
                    .x
                    <= input.absolute_position().x + 1.
            );
        }
        button(window, "Как работает проверка подключения").invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_help_topic(), "site");
        assert!(exists(window, &check.route_help, AccessibleRole::Text));
        button(window, "Вернуться в «Обзор»").invoke_accessible_default_action();
        settle();
        assert!(!exists(window, &check.route_help, AccessibleRole::Text));
        assert!(exists(
            window,
            "Запрос: curlmyip.ru/ip",
            AccessibleRole::Text
        ));
    }

    #[test]
    fn tray_check_title_follows_the_first_result_even_without_a_timestamp() {
        let mut snapshot = state(true, json!([]));
        snapshot["checks_supported"] = json!(true);
        snapshot["foreign_check"] = json!({"status":"Проверка…"});
        let harness = Harness::new(snapshot.clone());
        assert_eq!(harness.tray.get_check_title(), "Проверить");
        snapshot["foreign_check"] = json!({"status":"Нет ответа"});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.tray.get_check_title(), "Проверить ещё раз");
    }

    #[test]
    fn connection_checks_read_like_the_mac() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        assert_eq!(window.get_foreign_check().answer, "ещё не проверялось");
        assert!(exists(
            window,
            "Запрос: cloudflare.com/cdn-cgi/trace",
            AccessibleRole::Text
        ));
        assert!(exists(
            window,
            "Запрос: whatismyip.ru/api/ip",
            AccessibleRole::Text
        ));
        assert_eq!(window.get_foreign_check().status, CheckStatus::Idle);
        assert!(!exists(window, "Ответ получен", AccessibleRole::Image));
        assert!(!exists(window, "Ответа нет", AccessibleRole::Image));
        assert_eq!(harness.tray.get_check_title(), "Проверить");
        harness.tray.invoke_check();
        assert_eq!(harness.next_request()["op"], "check_connection");
        harness.tray.invoke_check();
        assert!(harness.sent.try_recv().is_err());
        assert!(exists(window, "Проверяем…", AccessibleRole::Text));
        assert!(!exists(window, "Ответа нет", AccessibleRole::Image));

        snapshot["checked_at"] = json!("14:05");
        snapshot["foreign_check"] = json!({
            "status": "Проверено", "address": "203.0.113.1", "location": "DE",
            "route": "через «Работа»", "duration": "120 мс"
        });
        snapshot["domestic_check"] = json!({"status": "Нет ответа"});
        harness.reply("check_connection", json!({ "state": snapshot.clone() }));
        let foreign = window.get_foreign_check();
        assert_eq!(foreign.status, CheckStatus::Answered);
        assert_eq!(foreign.address, "203.0.113.1");
        assert_eq!(foreign.route, "через «Работа»");
        assert!(exists(window, "Ответ получен", AccessibleRole::Image));
        assert!(exists(window, "Ответа нет", AccessibleRole::Image));
        assert_eq!(window.get_domestic_check().answer, "не пришёл за 8 секунд");
        assert!(exists(window, "Проверено в 14:05", AccessibleRole::Text));
        assert!(exists(window, "203.0.113.1", AccessibleRole::Text));
        assert!(!exists(window, "203.0.113.1", AccessibleRole::Button));

        snapshot["foreign_check"]["address"] = json!("203.0.113.2");
        snapshot["domestic_check"] = json!({"status": "Проверка…"});
        harness.reply("poll", json!({ "state": snapshot }));
        assert!(
            exists(window, "203.0.113.2", AccessibleRole::Text),
            "a new answer replaces the old one"
        );
        assert_eq!(window.get_domestic_check().answer, "проверка…");
        assert!(!exists(window, "Ответа нет", AccessibleRole::Image));
        assert!(harness.tray.get_checking());
        assert_eq!(harness.tray.get_check_title(), "Проверить ещё раз");
        snapshot["checked_at"] = json!("");
        snapshot["foreign_check"]["route"] =
            json!("интерфейс «Wi-Fi», по правилам — через «Работа»");
        harness.reply("poll", json!({"state":snapshot}));
        assert!(window.get_foreign_check().route_warning);
        assert_eq!(window.get_foreign_check().status, CheckStatus::Answered);
        assert_eq!(harness.tray.get_check_title(), "Проверить ещё раз");
    }

    #[test]
    fn control_r_checks_the_connection() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["checks_supported"] = json!(true);
        snapshot["checked_at"] = json!("14:05");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        assert!(exists(window, "Проверено в 14:05", AccessibleRole::Text));
        field(window, "Сайт или IP").mock_single_click(slint::platform::PointerEventButton::Left);
        window.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Control.into(),
        });
        window
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: "r".into() });
        window
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: "r".into() });
        window.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::Control.into(),
        });
        assert_eq!(harness.next_request()["op"], "check_connection");
        assert_eq!(field(window, "Сайт или IP").accessible_value().unwrap(), "");
        assert!(
            !exists(window, "· проверено в 14:05", AccessibleRole::Text),
            "no time while the check runs"
        );
    }

    #[test]
    fn windows_site_check_separates_rules_from_tcp() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 1400.0));
        let mut site = json!({
            "host":"site.org","address":"203.0.113.7","connected":false,
            "via":"через «Работа»",
            "path":{"direction":"Работа","rule":"site.org",
                    "dns":"DNS VPN · интерфейс 11","dns_query":"нет наблюдения"}
        });
        harness.reply("check_site", json!({"site":site}));
        assert!(
            window
                .get_site_line()
                .contains("соединение не установилось")
        );
        assert!(!window.get_site_line().contains("таблице"));
        let note = window.get_site_note();
        assert!(note.contains("По правилам — через «Работа»"));
        assert!(note.contains("Правило — site.org"));
        assert!(note.contains("DNS VPN · интерфейс 11"));
        assert!(note.contains("нет наблюдения"));
        assert!(!window.get_site_ok());
        site["connected"] = json!(true);
        site["path"]["expected"] = json!(11);
        harness.reply("check_site", json!({"site":site}));
        assert!(window.get_site_line().contains("интерфейс не определён"));
        assert!(!window.get_site_ok());
        site["path"]["actual"] = json!(7);
        site["path"]["adapter"] = json!("Wi-Fi");
        harness.reply("check_site", json!({"site":site}));
        assert!(window.get_site_line().contains("интерфейс 7 (Wi-Fi)"));
        assert!(window.get_site_line().contains("ожидался интерфейс 11"));
        assert!(!window.get_site_ok());
        assert!(exists(
            window,
            "Соединение установлено, путь не подтверждён",
            AccessibleRole::Image
        ));
        site["path"]["actual"] = json!(11);
        site["path"]["adapter"] = json!("tun");
        harness.reply("check_site", json!({"site":site}));
        assert!(window.get_site_line().contains("интерфейс 11 (tun)"));
        assert!(window.get_site_ok());

        site["path"] = json!({"expected":0,"actual":61,"adapter":"cmip-test",
            "direction":"Напрямую","rule":"Предварительный выбор","dns":"Mihomo"});
        site["address"] = json!("198.19.128.32");
        harness.reply("check_site", json!({"site":site}));
        assert!(window.get_site_preliminary());
        assert!(!window.get_site_ok());
        assert_eq!(window.get_site_caption(), "По правилам — Напрямую");
        assert!(window.get_site_note().contains("локальное соединение"));
        assert!(exists(window, "198.19.128.32", AccessibleRole::Text));
        assert!(!exists(window, "198.19.128.32", AccessibleRole::Button));
    }

    #[test]
    fn a_checked_site_shows_its_way_and_offers_the_other_directions() {
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Личный", true, ""),
                route("rest", "Остальное", true, "")
            ]),
        );
        snapshot["checks_supported"] = json!(true);
        snapshot["fallback"] = json!("rest");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 1400.0));
        field(window, "Сайт или IP").set_accessible_value("https://site.org/page");
        settle();
        field(window, "Сайт или IP").mock_single_click(slint::platform::PointerEventButton::Left);
        harness.press_key(Key::Return);
        assert_eq!(
            harness.next_request(),
            json!({"op":"check_site","text":"https://site.org/page"})
        );
        settle();
        assert!(window.get_checking_site());
        harness.press_key(Key::Return);
        assert!(harness.sent.try_recv().is_err());
        assert!(exists(
            window,
            "Проверка сайта",
            AccessibleRole::ProgressIndicator
        ));
        assert!(
            !button(window, "Проверить сайт")
                .accessible_enabled()
                .unwrap()
        );

        harness.reply(
            "check_site",
            json!({
                "site": {"host":"site.org","address":"203.0.113.7","connected":true,
                         "via":"через «Работа» (Работа)","milliseconds":42,"shared":true},
                "site_rule_host": "site.org"
            }),
        );
        assert!(!exists(
            window,
            "Проверка сайта",
            AccessibleRole::ProgressIndicator
        ));
        assert_eq!(
            window.get_site_line(),
            "site.org → 203.0.113.7 · через «Работа» (Работа) · 42 мс"
        );
        assert!(window.get_site_ok());
        assert!(window.get_site_note().contains("недоступны все сайты"));
        assert!(
            button(window, "Добавить в Работа")
                .accessible_enabled()
                .unwrap()
        );
        assert_eq!(
            window
                .get_rule_directions()
                .iter()
                .map(|row| row.name.to_string())
                .collect::<Vec<_>>(),
            ["Работа", "Личный"],
            "not the rest's direction: applying drops its rules"
        );

        window.invoke_check_site("203.0.113.9".into());
        assert_eq!(harness.next_request()["op"], "check_site");
        harness.reply(
            "check_site",
            json!({
                "site": {"host":"203.0.113.9","address":"203.0.113.9","connected":false,
                         "via":"через «Личный»"},
                "site_rule_host": "203.0.113.9"
            }),
        );
        assert_eq!(
            window.get_site_line(),
            "203.0.113.9 → 203.0.113.9: соединение не установилось. По таблице маршрутов — через «Личный»."
        );
        assert!(!window.get_site_ok());
        assert_eq!(window.get_site_note(), "");
        assert!(exists(window, "Добавить в Работа", AccessibleRole::Button));
        window.invoke_add_site_rule("work".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"add_site_rule","id":"work","text":"203.0.113.9"})
        );
    }

    #[test]
    fn checked_site_merges_equivalent_addresses_without_rewriting_the_draft() {
        let mut snapshot = state(
            true,
            json!([
                route("work", "Работа", true, "192.0.2.7/32"),
                route("rest", "Остальное", true, "")
            ]),
        );
        snapshot["checks_supported"] = json!(true);
        snapshot["fallback"] = json!("rest");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        let mut edited = harness.draft()[0].clone();
        edited.rules = "unfinished!\n192.0.2.7/32\n2001:0DB8::7/128".into();
        edited.name = "Черновик".into();
        harness.shell.draft.set_row_data(0, edited.clone());
        window.set_dirty(true);
        for host in ["2001:db8::7", "192.0.2.7", "2001:db8::8"] {
            harness.reply(
                "check_site",
                json!({
                    "site":{"host":host,"address":host,"connected":true,"via":"напрямую"},
                    "site_rule_host":host
                }),
            );
            assert!(exists(window, "Добавить в Работа", AccessibleRole::Button));
            assert_eq!(window.get_rule_directions().row_count(), 1);
            window.invoke_add_site_rule("work".into());
            if host == "192.0.2.7" {
                assert!(harness.sent.try_recv().is_err());
                assert!(window.get_site_feedback().contains("уже в направлении"));
                continue;
            }
            assert_eq!(
                harness.next_request(),
                json!({"op":"add_site_rule","id":"work","text":host})
            );
            if host == "2001:db8::8" {
                harness.reply(
                    "add_site_rule",
                    json!({"error":"Разрешено не более 500 правил"}),
                );
            } else {
                harness.reply(
                    "add_site_rule",
                    json!({"site_rule":{"id":"work","host":host}}),
                );
            }
            assert_eq!(harness.draft()[0], edited);
            assert!(window.get_dirty());
            assert_eq!(harness.overview(0).rules, "192.0.2.7/32\n2001:db8::7");
        }
    }

    #[test]
    fn overview_move_uses_only_saved_rules_and_merges_after_confirmation() {
        let mut old = fixed_snapshot();
        old["checks_supported"] = json!(true);
        let h = Harness::new(old.clone());
        let w = &h.window;
        let mut work = h.draft()[0].clone();
        work.rules = "work.example\npending.example".into();
        h.shell.draft.set_row_data(0, work);
        w.set_dirty(true);
        w.set_site_rule_host("work.example".into());
        w.invoke_add_site_rule(settings::legacy::DIRECT.into());
        assert!(w.get_dialog_text().contains("Перенести"));
        assert_eq!(h.answer(1), Next::Nothing);
        assert_eq!(h.draft()[0].rules, "work.example\npending.example");
        w.invoke_add_site_rule(settings::legacy::DIRECT.into());
        let Next::Send(req) = h.answer(0) else {
            panic!("expected a single save")
        };
        assert_eq!(req["op"], "save_routes");
        assert_eq!(req["routes"][0]["rules"], "");
        assert_eq!(req["routes"][1]["rules"], "old.example\nwork.example");
        assert_eq!(h.draft()[0].rules, "work.example\npending.example");
        old["routes"] = req["routes"].clone();
        h.reply("save_routes", json!({"state":old}));
        assert_eq!(h.draft()[0].rules, "pending.example");
        assert_eq!(h.draft()[1].rules, "old.example\nwork.example");
        assert!(w.get_dirty());
        assert!(h.sent.try_recv().is_err());
    }

    #[test]
    fn overview_warns_before_shadowed_domain_or_network_and_disabled_target() {
        let mut s = fixed_snapshot();
        s["routes"][0]["rules"] = json!("work.example\n192.0.2.0/24");
        s["routes"][1]["enabled"] = json!(false);
        let h = Harness::new(s);
        for host in ["a.work.example", "192.0.2.4"] {
            h.window.set_site_rule_host(host.into());
            h.window
                .invoke_add_site_rule(settings::legacy::DIRECT.into());
            assert!(h.window.get_dialog_text().contains("приоритет"));
            assert!(h.window.get_dialog_text().contains("выключено"));
            assert_eq!(h.answer(1), Next::Nothing);
            assert!(h.sent.try_recv().is_err());
        }
    }

    #[test]
    fn overview_keeps_draft_on_refused_toggle_and_ignores_late_site() {
        let mut s = fixed_snapshot();
        s["checks_supported"] = json!(true);
        let h = Harness::new(s);
        let w = &h.window;
        w.set_dirty(true);
        h.sync();
        assert!(h.tray.get_can_toggle_directions());
        h.tray
            .invoke_toggle_direction(settings::legacy::WORK.into(), false);
        assert_eq!(h.next_request()["op"], "set_direction");
        assert_eq!(w.get_busy_direction(), settings::legacy::WORK);
        h.reply("set_direction", json!({"error":"Отказ"}));
        assert!(h.draft()[0].enabled && h.overview(0).enabled);
        assert!(w.get_busy_direction().is_empty());
        h.answer(0);
        w.invoke_check_site("old.example".into());
        assert_eq!(h.next_request()["op"], "check_site");
        w.set_site_revision(w.get_site_revision() + 1);
        h.reply("check_site",json!({"site":{"host":"old.example","connected":true,"via":"напрямую"},"site_rule_host":"old.example"}));
        assert!(w.get_site_line().is_empty() && w.get_site_rule_host().is_empty());
    }

    #[test]
    fn overview_counts_shared_tunnels_once_and_shows_confirmed_time_only() {
        let mut s = fixed_snapshot();
        s["running"] = json!(true);
        s["phase"] = json!("protected");
        s["now"] = json!(90000);
        for i in [0, 2] {
            s["routes"][i]["tunnel"] = json!({"phase":"connected","since":3600});
        }
        let h = Harness::new(s.clone());
        assert_eq!(h.window.get_headline(), "Подключён один VPN");
        assert!(h.overview(0).connection_help.contains("1 д 0 ч 0 мин"));
        s["routes"][2]["vpn"] = json!("other");
        s["choices"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"other","name":"Other"}));
        s["routes"][0]["tunnel"] = json!({"phase":"connected"});
        h.reply("poll", json!({"state":s}));
        assert_eq!(h.window.get_headline(), "Оба VPN подключены");
        assert!(h.window.get_summary().starts_with("Остальной трафик"));
        assert!(h.overview(0).connection_help.is_empty());
    }

    #[test]
    fn checked_site_confirms_the_saved_rule_without_rechecking() {
        let routes = json!([
            route("work", "Работа", true, ""),
            route("rest", "Остальное", true, "")
        ]);
        let mut snapshot = state(true, routes);
        snapshot["checks_supported"] = json!(true);
        snapshot["fallback"] = json!("rest");
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.reply(
            "check_site",
            json!({"site": {"host":"site.org","address":"203.0.113.7","connected":true,"via":"напрямую"},
                   "site_rule_host": "site.org"}),
        );
        window.invoke_add_site_rule("work".into());
        assert_eq!(
            harness.next_request(),
            json!({"op":"add_site_rule","id":"work","text":"site.org"})
        );
        snapshot["routes"][0]["rules"] = json!("site.org");
        harness.reply(
            "add_site_rule",
            json!({"state": snapshot, "site_rule": {"id":"work","host":"site.org"}}),
        );
        assert_eq!(harness.overview(0).rules, "site.org");
        assert!(window.get_site_feedback().contains("site.org"));
        assert!(harness.sent.try_recv().is_err());
        assert_eq!(window.get_error(), "");
        assert!(
            !window.get_dirty(),
            "the rule is applied, not left as an edit"
        );
    }

    #[test]
    fn adding_checked_site_keeps_other_draft_edits_and_skips_duplicate_rules() {
        init();
        let window = DesktopWindow::new().unwrap();
        let draft = VecModel::from(vec![
            Route {
                id: "work".into(),
                name: "Черновик".into(),
                rules: "# Правка\nold.example".into(),
                ..Route::default()
            },
            Route {
                id: "direct".into(),
                rules: "other.example".into(),
                ..Route::default()
            },
        ]);
        let (sender, receiver) = mpsc::channel();
        bind_site_rule(&window, Commands::new(sender, Shell::new(&window, false)));
        window.set_online(true);
        let mut row = draft.row_data(0).unwrap();
        row.enabled = true;
        window.set_rule_directions(model([row.clone()].into_iter()));
        window.set_live_routes(model([row].into_iter()));
        window.set_site_rule_host("check.example".into());
        window.invoke_add_site_rule("work".into());
        let (_, request) = receiver.try_recv().unwrap();
        assert_eq!(request["op"], "add_site_rule");
        assert_eq!(request["id"], "work");
        assert_eq!(request["text"], "check.example");
        assert!(request.get("routes").is_none());
        let saved = SiteRule {
            id: "work".into(),
            host: "check.example".into(),
        };
        saved.merge_into(&draft);
        saved.merge_into(&draft);
        let work = draft.row_data(0).unwrap();
        assert_eq!(work.name, "Черновик");
        assert_eq!(work.rules, "# Правка\nold.example\ncheck.example");
        assert_eq!(draft.row_data(1).unwrap().rules, "other.example");
    }
}
