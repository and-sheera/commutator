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
use slint::{
    ComponentHandle, DataTransfer, Model, ModelExt, ModelRc, SharedString, Timer, TimerMode,
    VecModel,
};

slint::include_modules!();

mod link;
mod log;
#[cfg(target_os = "macos")]
mod macos;
mod notice;
mod view;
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

/// Match the core's comparison of trimmed, case-insensitive direction names.
fn free_direction_name(base: &str, routes: impl Iterator<Item = Route>) -> SharedString {
    let taken: HashSet<_> = routes.map(|row| row.name.trim().to_lowercase()).collect();
    std::iter::once(base.to_owned())
        .chain((2..).map(|i| format!("{base} {i}")))
        .find(|name| !taken.contains(&name.to_lowercase()))
        .unwrap()
        .into()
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

#[derive(Clone, Default, Deserialize)]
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

#[derive(Clone, Default, Deserialize)]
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

#[derive(Clone, Default, Deserialize)]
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
    fn into_vpn(self, clock: Clock) -> Vpn {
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
            ..Vpn::from(self)
        }
    }
}

impl From<ProfileData> for Vpn {
    fn from(vpn: ProfileData) -> Self {
        Self {
            id: vpn.id.into(),
            name: if vpn.unavailable {
                format!("{} · Недоступен", vpn.name).into()
            } else {
                vpn.name.into()
            },
            detail: vpn.detail.into(),
            editable: vpn.editable,
            subscription: vpn.subscription,
            kind: vpn.kind.into(),
            parent: vpn.parent.into(),
            default_target: vpn.default_target.into(),
            server_rules: ServerRules::default(),
            ..Vpn::default()
        }
    }
}

/// The VPN picker of a direction: «Без VPN», each VPN with its protocol, and «Не выбран» only while
/// the direction has no VPN or its VPN is gone.
fn vpn_options(top: &ModelRc<Vpn>, current: &str, choices: &ModelRc<Vpn>) -> Vec<Vpn> {
    let mut options = vec![Vpn {
        id: "direct".into(),
        name: "Без VPN".into(),
        ..Vpn::default()
    }];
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
    options
}

/// The fields the user edits, to tell an edited draft from the applied one.
fn same_routes(a: impl Iterator<Item = Route>, b: impl Iterator<Item = Route>) -> bool {
    let key = |row: Route| (row.id, row.name, row.vpn, row.enabled, row.block, row.rules);
    a.map(key).eq(b.map(key))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Snapshot {
    phase: Phase,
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
    foreign_check: ConnectionCheckData,
    #[serde(default)]
    domestic_check: ConnectionCheckData,
    /// The last «Проверить сайт», where the client keeps it in its state.
    site: Option<SiteCheck>,
    site_rule_host: Option<String>,
    #[serde(default)]
    traffic_supported: bool,
    #[serde(default)]
    watching_traffic: bool,
    #[serde(default)]
    traffic: Vec<view::TrafficEntry>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ConnectionCheckData {
    status: String,
    address: String,
    location: String,
    provider: String,
    route: String,
    duration: String,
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
            "Адрес не получен" => (CheckStatus::Invalid, "адрес не получен"),
            _ => (CheckStatus::Idle, "ещё не проверялось"),
        };
        Self {
            status,
            route_warning: (route.starts_with("интерфейс ") && route.contains(", по правилам — "))
                || route.starts_with("через чужой туннель")
                || route == "через неизвестный интерфейс",
            answer: answer.into(),
            address: check.address.into(),
            location: check.location.into(),
            provider: check.provider.into(),
            route: route.into(),
            route_help: if route == check.route {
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
    fallback: String,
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

fn worker(backend: Arc<impl Backend>, replies: Sender<(u64, Reply)>) -> Sender<(u64, Value)> {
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
            if replies.send((number, reply)).is_err() {
                break;
            }
        }
    });
    tx
}

fn model<T: Clone + 'static>(items: impl IntoIterator<Item = T>) -> ModelRc<T> {
    Rc::new(VecModel::from_iter(items)).into()
}

fn restore_draft(window: &DesktopWindow, routes: &VecModel<Route>, fallback: SharedString) {
    let id = routes
        .row_data(window.get_selected() as usize)
        .map(|row| row.id);
    routes.set_vec(window.get_live_routes().iter().collect::<Vec<_>>());
    window.set_selected(
        id.and_then(|id| routes.iter().position(|row| row.id == id))
            .map_or(if routes.row_count() == 0 { -1 } else { 0 }, |i| i as i32),
    );
    window.set_fallback(fallback);
    window.set_dirty(false);
}

/// The overview's rows and the words under them, from the service's data.
fn present(state: &Snapshot, clock: Clock) -> (Vec<Route>, String) {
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
            tunnel: row.tunnel.as_ref(),
        })
        .collect::<Vec<_>>();
    let routes = state
        .routes
        .iter()
        .zip(&rows)
        .map(|(data, row)| Route {
            detail: row
                .subtitle(
                    &ProfileData::title(&state.choices, &data.vpn),
                    state.running,
                    clock,
                )
                .into(),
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
        })
        .collect();
    let mut summary = view::summary(state.phase, state.running, &rows, &state.message);
    if !state.fallback_warning.is_empty()
        && matches!(state.phase, Phase::Protected | Phase::Degraded)
        && !rows.iter().any(|row| row.enabled && row.fallback)
    {
        summary.push_str(" · ");
        summary.push_str(&state.fallback_warning);
    }
    (routes, summary)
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
    choice_data: RefCell<Vec<ProfileData>>,
    pings: RefCell<Pings>,
    clock: Cell<Clock>,
    /// Errors shown in each VPN's section.
    vpn_errors: RefCell<HashMap<String, String>>,
    /// Every log line the client sent, and those the page shows and «Скопировать» copies.
    log_lines: RefCell<Vec<String>>,
    log_status: RefCell<log::Status>,
    log_shown: RefCell<Option<Vec<String>>>,
    /// The connections the client recorded, newest first.
    traffic: RefCell<Vec<view::TrafficEntry>>,
    /// An error is shown until the user closes the dialog.
    alerting: Cell<bool>,
    /// The system component's message asked about last: asked once per message, as on the Mac.
    component_asked: RefCell<Option<String>>,
}

/// What to do when the user answers a confirmation.
#[derive(Clone, Debug, PartialEq)]
enum Question {
    ReleaseNotes,
    Uninstall,
    Install {
        version: String,
        confirmation: String,
    },
    Quit,
    Delete(String),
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
    let routes = routes.map(RouteData::from).collect::<Vec<_>>();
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
    window.set_site_line(site.line().into());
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
    fn from_entry(entry: &view::TrafficEntry, colors: &HashMap<String, i32>) -> Self {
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
            marker: match entry.via_kind() {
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
            tray_shown: Cell::new(tray_shown),
            errors: RefCell::default(),
            last_status: RefCell::default(),
            notice: RefCell::default(),
            exit_progress: Cell::default(),
            question: RefCell::default(),
            after_save: Cell::default(),
            keep_draft: Cell::default(),
            vpns: RefCell::default(),
            choice_data: RefCell::default(),
            pings: RefCell::default(),
            clock: Cell::default(),
            vpn_errors: RefCell::default(),
            log_lines: RefCell::default(),
            log_status: RefCell::default(),
            log_shown: RefCell::default(),
            traffic: RefCell::default(),
            alerting: Cell::default(),
            component_asked: RefCell::default(),
        });
        window.set_routes(shell.draft.clone().into());
        window.set_on_windows(cfg!(windows));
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

    fn continue_exit(&self, window: &DesktopWindow) -> Next {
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
        if window.get_page() == 1 && page != 1 {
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
        if window.get_dirty()
            && let Some(index) = self.draft.iter().position(|row| row.id == id)
            && let Some(mut row) = self.draft.row_data(index)
        {
            row.enabled = enabled;
            self.draft.set_row_data(index, row);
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

    /// The saved directions that run this VPN, by name.
    fn users_of(&self, window: &DesktopWindow, id: &str) -> Vec<SharedString> {
        window
            .get_live_routes()
            .iter()
            .filter(|row| !row.vpn.is_empty() && self.connection_of(&row.vpn) == id)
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
        let vpns = self
            .vpns
            .borrow()
            .iter()
            .map(|data| {
                let users = self.users_of(window, &data.id);
                let names = users.iter().map(SharedString::as_str).collect::<Vec<_>>();
                let subscription = view::Subscription::new(&data.quota, &data.announce, clock);
                let busy = data.busy
                    || pending
                        .iter()
                        .any(|sent| sent.vpn.as_ref() == Some(&data.id));
                let servers = data
                    .servers
                    .iter()
                    .map(|server| ServerLine {
                        name: server.name.clone().into(),
                        value: format!(
                            "{} · {}",
                            server.protocol,
                            pings.view(server.ping.as_ref()).text
                        )
                        .trim_start_matches(" · ")
                        .into(),
                    })
                    .collect::<Vec<_>>();
                Vpn {
                    users: view::users(&names).into(),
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
                    servers: model(servers),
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
                    ..data.clone().into_vpn(clock)
                }
            })
            .collect::<Vec<_>>();
        let profiles = window.get_profiles();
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
                if old.servers.iter().eq(new.servers.iter()) {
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

    /// The «Ping» row of whatever a direction runs, in «Маршруты».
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
        self.apply_now(
            window,
            |row| {
                if row.vpn.is_empty() || self.connection_of(&row.vpn) != owner {
                    return false;
                }
                row.vpn = "".into();
                row.enabled = false;
                true
            },
            None,
        )
    }

    fn delete_vpn(&self, id: &str) -> Next {
        Next::Send(json!({"op": "delete_profile", "id": id}))
    }

    /// Saved directions changed and applied at once, as AppModel.applySettings: edits waiting for
    /// «Применить» stay, with the same change made in them.
    fn apply_now(
        &self,
        window: &DesktopWindow,
        change: impl Fn(&mut Route) -> bool,
        insert: Option<Route>,
    ) -> Next {
        let mut saved = window.get_live_routes().iter().collect::<Vec<_>>();
        for row in &mut saved {
            change(row);
        }
        if let Some(row) = &insert {
            saved.insert(0, row.clone());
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
            if let Some(row) = insert {
                draft.insert(0, row);
                if window.get_selected() >= 0 {
                    window.set_selected(window.get_selected() + 1);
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

    /// AppModel.adopt: a new VPN goes where one is missing, or it would sit unused until someone
    /// found the direction waiting for it. A personal one takes the rest if that has none; a work
    /// one gets a direction of its own on top. One added for a direction goes to that direction.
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
        if target.is_empty() {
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
                .find(|row| row.id == slot)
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
            return self.apply_now(
                window,
                |row| {
                    if row.id != slot {
                        return false;
                    }
                    set(row);
                    true
                },
                None,
            );
        }
        let fallback = self.saved_fallback.borrow().clone();
        let openvpn = imported.kind == "openvpn";
        let waiting = if openvpn {
            live.iter()
                .find(|row| row.vpn.is_empty() && row.id != fallback)
        } else {
            live.iter()
                .find(|row| row.vpn.is_empty() && row.id == fallback)
                .or_else(|| live.iter().find(|row| row.vpn.is_empty()))
        };
        if let Some(waiting) = waiting {
            return self.apply_now(
                window,
                |row| {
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
                },
                None,
            );
        }
        let vpns = self.vpns.borrow();
        let runs_openvpn = live.iter().any(|row| {
            let owner = self.connection_of(&row.vpn);
            row.id.as_str() != ""
                && vpns
                    .iter()
                    .any(|vpn| vpn.id == owner && vpn.kind == "openvpn")
                && owner != imported.id
        });
        if openvpn && !runs_openvpn {
            let work = Route {
                id: uuid::Uuid::new_v4().to_string().into(),
                // apply_now inserts the same direction into the saved list and any pending draft.
                name: free_direction_name("Работа", live.into_iter().chain(self.draft.iter())),
                vpn: target.as_str().into(),
                enabled: true,
                block: true,
                ..Route::default()
            };
            drop(vpns);
            return self.apply_now(window, |_| false, Some(work));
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
        let (shown, events) = log::selection(
            &self.log_lines.borrow(),
            &self.log_status.borrow(),
            window.get_log_query().as_str(),
            limit,
        );
        if self.log_shown.borrow().as_ref() == Some(&shown)
            && window.get_log_events().iter().eq(events.iter().cloned())
        {
            return;
        }
        let plain = shown.join("\n");
        let mut dates = events
            .iter()
            .filter_map(|e| e.stamp.split_once(' ').map(|(d, _)| d));
        let first = dates.next().unwrap_or_default();
        let last = dates.next_back().unwrap_or(first);
        window.set_log_date(if first == last {
            first.into()
        } else {
            format!("{first} — {last}").into()
        });
        window.set_log_events(model(events));
        window.set_log_plain(plain.into());
        window.set_log_count(shown.len() as i32);
        *self.log_shown.borrow_mut() = Some(shown);
    }

    /// The table «Трафик» with its search and sorting applied, as TrafficView on the Mac.
    fn show_traffic(&self, window: &DesktopWindow) {
        let entries = self.traffic.borrow();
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
        let rows = view::traffic_rows(
            &entries,
            window.get_traffic_query().as_str(),
            window.get_traffic_sort_column(),
            window.get_traffic_sort_ascending(),
        )
        .into_iter()
        .map(|entry| TrafficRow::from_entry(entry, &colors))
        .collect::<Vec<_>>();
        window.set_traffic_count(entries.len() as i32);
        window.set_traffic_rows(model(rows));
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
            let level = event.label;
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

    /// «Удалить направление…»: confirmed first, as on the Mac.
    fn request_delete(&self, window: &DesktopWindow, id: &str) -> Next {
        let Some(row) = self.draft.iter().find(|row| row.id == id) else {
            return Next::Nothing;
        };
        let _ = window;
        self.put(
            Question::Delete(id.into()),
            ask(
                &format!("Удалить направление «{}»?", row.name),
                "Его сайты пойдут туда же, куда остальной трафик. Правила направления удалятся.",
                &["Удалить", "Отмена"],
                true,
            ),
        )
    }

    /// Gone at once rather than left as an edit waiting for «Применить»: a direction removed from
    /// the list must not keep running. Other edits stay as they are.
    fn delete_direction(&self, window: &DesktopWindow, id: &str) -> Next {
        let draft = &*self.draft;
        let Some(index) = draft.iter().position(|row| row.id == id) else {
            return Next::Nothing;
        };
        draft.remove(index);
        // Without the rest's direction the rest goes straight out, as on the Mac.
        if window.get_fallback() == id {
            window.set_fallback(SharedString::default());
        }
        let rows = draft.iter().collect::<Vec<_>>();
        window.set_selected(if rows.is_empty() { -1 } else { 0 });
        let live = window.get_live_routes();
        if !live.iter().any(|row| row.id == id) {
            window.set_dirty(
                !same_routes(draft.iter(), live.iter())
                    || window.get_fallback() != *self.saved_fallback.borrow(),
            );
            return Next::Nothing;
        }
        let saved = live.iter().filter(|row| row.id != id).collect::<Vec<_>>();
        let saved_fallback = Some(self.saved_fallback.borrow().clone())
            .filter(|fallback| fallback != id)
            .unwrap_or_default();
        self.keep_draft.set(
            !same_routes(draft.iter(), saved.iter().cloned())
                || window.get_fallback() != saved_fallback,
        );
        window.set_dirty(true);
        Next::Send(draft_request(
            "save_routes",
            saved.into_iter(),
            &saved_fallback,
        ))
    }

    /// The user's answer to the question put last.
    fn answer(&self, window: &DesktopWindow, choice: i32) -> Next {
        let Some(question) = self.question.take() else {
            return Next::Nothing;
        };
        match (question, choice) {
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
            (Question::Quit, 0) => {
                self.exit_progress.set(ExitProgress::AwaitingReply);
                window.set_exit_pending(true);
                Next::Send(json!({"op": "set_routing", "enabled": false}))
            }
            (Question::Delete(id), 0) => self.delete_direction(window, &id),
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

    fn move_direction(&self, window: &DesktopWindow, from: i32, to: i32) {
        let draft = &*self.draft;
        let count = draft.row_count() as i32;
        if from == to || !(0..count).contains(&from) || !(0..count).contains(&to) {
            return;
        }
        let row = draft.row_data(from as usize).unwrap();
        draft.remove(from as usize);
        draft.insert(to as usize, row);
        window.set_selected(to);
        window.set_dirty(true);
    }

    /// A new direction at the bottom of the list, selected for editing. Only «Применить» brings
    /// it into effect.
    fn add_direction(&self, window: &DesktopWindow) {
        let draft = &*self.draft;
        let name = free_direction_name("Новое направление", draft.iter());
        let vpn = window.get_vpn_choices().row_data(0).map_or_else(
            || "direct".into(),
            |vpn| {
                if vpn.default_target.is_empty() {
                    vpn.id
                } else {
                    vpn.default_target
                }
            },
        );
        let id = uuid::Uuid::new_v4().to_string();
        draft.push(Route {
            id: id.into(),
            name,
            vpn,
            enabled: true,
            block: true,
            ..Route::default()
        });
        window.set_selected(draft.row_count() as i32 - 1);
        window.set_dirty(true);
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
        if window.get_tray_supported() && self.tray_shown.replace(visible) != visible {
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
            free && window.get_can_toggle()
        );
        sync!(
            get_add_vpn,
            set_add_vpn,
            online && !window.get_modal_open() && window.get_profiles().row_count() == 0
        );
        sync!(
            get_checks_supported,
            set_checks_supported,
            window.get_checks_supported()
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
        }
        let exit = match (self.exit_progress.get(), operation) {
            (ExitProgress::AwaitingReply, "set_routing") | (ExitProgress::Stopping, "poll") => {
                Some(self.finish_exit(window, &reply))
            }
            _ => None,
        };
        let draft = &*self.draft;
        let failure = reply.error.clone();
        let quit = reply.quit;
        let imported = reply.imported.clone();
        let keep_draft = operation == "save_routes" && self.keep_draft.replace(false);
        let mut component = None;
        if let Some(state) = reply.state {
            if let Some(log) = &reply.log {
                let status = log::Status::from_snapshot(&state, log);
                if *self.log_status.borrow() != status {
                    status.show(window);
                    *self.log_status.borrow_mut() = status;
                }
            }
            let clock = Clock {
                now: state.now.unwrap_or_else(unix_now),
                offset: state.utc_offset,
            };
            let (routes, summary) = present(&state, clock);
            self.observe_status(tray, notice::Status::from(&state));
            self.errors.borrow_mut().routing(
                (state.phase == Phase::Error && !state.message.is_empty())
                    .then(|| state.message.clone()),
            );
            window.set_online(true);
            if !reply.unavailable {
                window.set_has_snapshot(true);
            }
            window.set_status(state.phase.title().into());
            window.set_summary(summary.into());
            window.set_running(state.running);
            window.set_can_toggle(state.can_toggle);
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
            if let Some(site) = &state.site {
                show_site(window, site);
            }
            if let Some(host) = state.site_rule_host {
                window.set_site_rule_host(host.into());
            }
            window.set_traffic_supported(state.traffic_supported);
            window.set_watching_traffic(state.watching_traffic);
            window.set_icon_state(match state.phase {
                Phase::Off => TrayState::Off,
                Phase::Starting | Phase::Stopping => TrayState::Transition,
                Phase::Protected => TrayState::Protected,
                Phase::Degraded => TrayState::Degraded,
                Phase::Error | Phase::Cleanup => TrayState::Error,
            });
            tray.set_status(window.get_status());
            if let Some(visible) = state.tray_visible {
                window.set_tray_visible(visible);
            }
            let colors_changed = !state.traffic.is_empty()
                && !window
                    .get_live_routes()
                    .iter()
                    .filter(|r| !r.vpn.is_empty())
                    .map(|r| r.name)
                    .eq(routes
                        .iter()
                        .filter(|r| !r.vpn.is_empty())
                        .map(|r| r.name.clone()));
            if !window.get_live_routes().iter().eq(routes.iter().cloned()) {
                window.set_live_routes(model(routes));
            }
            if *self.traffic.borrow() != state.traffic || colors_changed {
                *self.traffic.borrow_mut() = state.traffic;
                self.show_traffic(window);
            }
            let rule_directions = window
                .get_live_routes()
                .iter()
                .filter(|row| row.id != state.fallback)
                .collect::<Vec<_>>();
            if !window
                .get_rule_directions()
                .iter()
                .eq(rule_directions.iter().cloned())
            {
                window.set_rule_directions(model(rule_directions));
            }
            self.saved_fallback.replace(state.fallback.into());
            if (operation == "save_routes" && reply.error.is_none() && !keep_draft)
                || (!window.get_dirty()
                    && (!draft.iter().eq(window.get_live_routes().iter())
                        || window.get_fallback() != *self.saved_fallback.borrow()))
            {
                self.restore_draft(window);
            }

            self.clock.set(clock);
            let mut pings = state.pings;
            if window.get_on_windows() && state.running {
                pings.disable_active_servers(&state.routes, &state.profiles, &state.choices);
            }
            self.vpns.replace(state.profiles);
            self.choice_data.replace(state.choices.clone());
            if *self.pings.borrow() != pings {
                self.pings.replace(pings);
                window.set_ping_version(window.get_ping_version() + 1);
            }
            let choices = state
                .choices
                .into_iter()
                .map(|vpn| vpn.into_vpn(clock))
                .collect::<Vec<_>>();
            if !window.get_choices().iter().eq(choices.iter().cloned()) {
                window.set_vpn_choices(model(
                    choices.iter().filter(|vpn| vpn.parent.is_empty()).cloned(),
                ));
                window.set_choices(model(choices));
            }
        }
        if let Some(incoming) = reply.draft {
            let selected = draft
                .row_data(window.get_selected() as usize)
                .map(|row| row.id);
            draft.set_vec(
                incoming
                    .routes
                    .into_iter()
                    .map(Route::from)
                    .collect::<Vec<_>>(),
            );
            window.set_fallback(incoming.fallback.into());
            window.set_selected(
                selected
                    .and_then(|id| draft.iter().position(|row| row.id == id))
                    .unwrap_or(0) as i32,
            );
            window.set_dirty(true);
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
            self.observe_status(tray, notice::Status::default());
            window.set_online(false);
            window.set_routing_transition(false);
            window.set_status("Служба недоступна".into());
            tray.set_status(window.get_status());
            window.set_icon_state(TrayState::Error);
            // Not the user's to close: it says why nothing works, and goes once the service is back.
            window.set_error(
                reply
                    .error
                    .filter(|error| !error.is_empty())
                    .unwrap_or_else(|| "Нет связи со службой Коммутатора.".into())
                    .into(),
            );
            window.set_error_dismissable(false);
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
            window.set_log_system(
                format!(
                    "{}\n{}",
                    summary.lines().next().unwrap_or_default(),
                    log.system
                )
                .into(),
            );
            window.set_log_summary(summary.into());
            window.set_log_received(true);
            window.set_log_has_lines(!log.lines.is_empty());
            *self.log_lines.borrow_mut() = log.lines;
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
        if let Some(site) = &reply.site {
            show_site(window, site);
        }
        if let Some(host) = reply.site_rule_host {
            window.set_site_rule_host(host.into());
        }
        if let Some(rule) = reply.site_rule {
            rule.merge_into(&window.get_live_routes());
            rule.merge_into(draft);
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

// SystemTrayIcon takes a single image. Tint the two Regular-S layers as SwiftUI does.
fn menu_symbol(state: TrayState, foreground: slint::Color) -> slint::Image {
    let base = format!(
        "#{:02x}{:02x}{:02x}",
        foreground.red(),
        foreground.green(),
        foreground.blue()
    );
    let (symbol, lever) = match state {
        TrayState::Off | TrayState::Transition => {
            (include_str!("../ui/bar-off.svg"), base.as_str())
        }
        TrayState::Protected => (include_str!("../ui/bar-on.svg"), "#248a3d"),
        TrayState::Degraded => (include_str!("../ui/bar-on.svg"), "#e6a100"),
        TrayState::Error => (include_str!("../ui/bar-error.svg"), "#e43138"),
    };
    let svg = symbol
        .replace("#777777", lever)
        .replace("currentColor", &base);
    slint::Image::load_from_svg_data(svg.as_bytes()).expect("embedded menu symbol")
}

fn tray_icon(state: TrayState) -> slint::Image {
    status_icon(state, "-1.7", "translate(5.5 5.5) scale(.66)")
}

fn taskbar_icon(state: TrayState) -> slint::Image {
    status_icon(state, "0.3", "translate(7.5 0) scale(.53)")
}

// Slint takes one image, and its embedded SVG loader cannot resolve relative file paths.
fn status_icon(state: TrayState, art_y: &str, transform: &str) -> slint::Image {
    use base64::prelude::*;
    let mark = match state {
        TrayState::Off => include_str!("../ui/tray-off.svg"),
        TrayState::Transition => include_str!("../ui/tray-transition.svg"),
        TrayState::Protected => include_str!("../ui/tray-on.svg"),
        TrayState::Degraded => include_str!("../ui/tray-degraded.svg"),
        TrayState::Error => include_str!("../ui/tray-unavailable.svg"),
    };
    let art = BASE64_STANDARD.encode(include_bytes!("../../../Config/AppIcon.png"));
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="48" height="48" viewBox="0 0 16 16">
            <image xlink:href="data:image/png;base64,{art}" x="-1.7" y="{art_y}" width="17.4" height="17.4"/>
            <g transform="{transform}">{mark}</g>
        </svg>"#
    );
    slint::Image::load_from_svg_data(svg.as_bytes()).expect("embedded status icon")
}

/// Connects the tray menu. Its commands go out at once, like the window's.
fn bind_tray(window: &DesktopWindow, tray: &Tray, shell: &Rc<Shell>, tx: &Commands) {
    let weak = window.as_weak();
    tray.on_menu_symbol(menu_symbol);
    tray.on_tray_icon(tray_icon);
    window.on_taskbar_icon(taskbar_icon);
    tray.set_macos(cfg!(target_os = "macos"));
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
fn lane(operation: &str) -> Option<&'static str> {
    match operation {
        "check_connection" => Some("checking"),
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
    vpn: Option<String>,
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
}

impl Commands {
    fn new(tx: Sender<(u64, Value)>, shell: Rc<Shell>) -> Self {
        Self {
            tx,
            shell,
            in_flight: Rc::default(),
            epoch: Rc::default(),
            poll_epoch: Rc::default(),
        }
    }

    fn send(&self, window: &DesktopWindow, mut request: Value) {
        let operation = request["op"].as_str().unwrap_or("").to_owned();
        if operation == "update_check" && !window.get_can_check_update() {
            return;
        }
        if operation == "check_connection" && (!window.get_online() || window.get_checking()) {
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
        request["owner"] = json!(native_window_id(window));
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
                vpn,
                profile_only: false,
            });
            self.epoch.set(number);
            if let Some(id) = pending.last().and_then(|sent| sent.vpn.as_deref()) {
                self.shell.begin_vpn_action(window, id, &pending);
            }
            drop(pending);
            self.show(window);
        } else {
            self.in_flight.borrow_mut().clear();
            self.shell.show_vpns(window, &[]);
            self.show(window);
            window.set_online(false);
            window.set_error("Не удалось связаться с клиентом службы.".into());
            window.set_error_dismissable(false);
        }
    }

    fn receive(&self, window: &DesktopWindow, tray: &Tray, number: u64, reply: Reply) -> Next {
        if number == POLL {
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
        let running = |name| in_flight.iter().any(|sent| lane(&sent.operation) == name);
        window.set_command_busy(running(None));
        window.set_requesting_check(running(Some("checking")));
        window.set_checking_site(running(Some("checking-site")));
        window.set_copying_log(running(Some("copying-log")));
        window.set_checking_update(running(Some("checking-update")));
        window.set_switching(in_flight.iter().any(|sent| sent.operation == "set_routing"));
        window.set_saving_routes(in_flight.iter().any(|sent| sent.operation == "save_routes"));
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
            let host = window.get_site_rule_host();
            if !host.is_empty() {
                dispatch(
                    &window,
                    &tx,
                    json!({"op":"add_site_rule","id":id.as_str(),"text":host.as_str()}),
                );
            }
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
    window
        .on_route_drag(|index| DataTransfer::from(SharedString::from(format!("{DRAGGED}{index}"))));
    window.on_route_dragged(|data| {
        data.plain_text()
            .ok()
            .and_then(|text| text.strip_prefix(DRAGGED)?.parse().ok())
            .unwrap_or(-1)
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
        let (weak, adding) = (window.as_weak(), shell.clone());
        window.on_add_route(move || {
            if let Some(window) = weak.upgrade() {
                adding.add_direction(&window);
            }
        });
    }
    {
        let (weak, moving) = (window.as_weak(), shell.clone());
        window.on_move_route(move |from, to| {
            if let Some(window) = weak.upgrade() {
                moving.move_direction(&window, from, to);
            }
        });
    }
    {
        let (weak, deleting, commands) = (window.as_weak(), shell.clone(), tx.clone());
        window.on_request_delete(move |id| {
            if let Some(window) = weak.upgrade() {
                follow(deleting.request_delete(&window, &id), &window, &commands);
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
        let showing = Rc::downgrade(shell);
        window.on_ping_of(move |id, _version| {
            showing
                .upgrade()
                .map(|shell| shell.ping_of(&id))
                .unwrap_or_default()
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

/// What a dragged direction carries, before its place in the list.
const DRAGGED: &str = "commutator-direction:";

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

pub fn run(
    backend: impl Backend,
    check_activation: impl Fn() -> Option<Activation> + 'static,
) -> Result<(), slint::PlatformError> {
    let window = DesktopWindow::new()?;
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
    let tx = Commands::new(worker(backend.clone(), reply_tx.clone()), shell.clone());
    let poll_lane = worker(backend.clone(), reply_tx);

    bind(&window, &shell, &tx);
    bind_tray(&window, &tray, &shell, &tx);

    let weak = window.as_weak();
    let weak_tray = tray.as_weak();
    let action_tx = tx.clone();
    let updates = Timer::default();
    updates.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        if let (Some(window), Some(tray)) = (weak.upgrade(), weak_tray.upgrade()) {
            if let Some(activation) = check_activation() {
                activate(&window, activation);
            }
            while let Ok((number, reply)) = reply_rx.try_recv() {
                if number == POLL {
                    window.set_polling(false);
                    if !action_tx.poll_is_current() {
                        continue;
                    }
                }
                let next = action_tx.receive(&window, &tray, number, reply);
                follow(next, &window, &action_tx);
            }
            shell.deliver_notice(|notice| backend.notify(notice));
            shell.sync_tray(&window, &tray);
        }
    });
    let weak = window.as_weak();
    let poll_commands = tx.clone();
    let poll = Timer::default();
    let ticks = Cell::new(0u32);
    // The log and the connections refresh every second while they are shown, as LogView does;
    // the rest every three.
    poll.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        ticks.set(ticks.get().wrapping_add(1));
        if let Some(window) = weak.upgrade()
            && (ticks.get() % 3 == 0 || window.get_page() == 4)
            && !window.get_polling()
            && poll_lane
                .send((POLL, diagnostic_request(&window, "poll")))
                .is_ok()
        {
            poll_commands.poll_sent();
            window.set_polling(true);
        }
    });
    window.show()?;
    tray.show()?;
    dispatch(&window, &tx, json!({"op":"snapshot"}));
    #[cfg(windows)]
    return slint::run_event_loop_until_quit();
    #[cfg(not(windows))]
    slint::run_event_loop()
}

fn diagnostic_request(window: &DesktopWindow, operation: &str) -> Value {
    let diagnostics = window.get_page() == 4;
    json!({"op": operation, "view_log": diagnostics && !window.get_show_traffic(),
           "view_traffic": diagnostics && window.get_show_traffic()})
}

#[cfg(test)]
mod tests {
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
        assert_eq!(window.get_summary(), "Трафик идёт без VPN");

        switch(window, "Маршрутизация VPN").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["enabled"], true);
        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        harness.reply("set_routing", json!({ "state": starting }));
        assert_eq!(window.get_status(), "Подключается");
        assert_eq!(window.get_summary(), "Подключение VPN…");
        harness.reply("poll", json!({"state": state(true, json!([]))}));
        assert_eq!(window.get_status(), "Работает");
        assert_eq!(
            window.get_summary(),
            "Сайты из направлений — по своим VPN, остальной трафик — напрямую"
        );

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
            "Сайты из направлений — по своим VPN, остальной трафик — напрямую · нет шлюза IPv6 в обычной сети"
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
        harness.reply("snapshot", json!({"error":"Время ожидания истекло."}));
        assert!(exists(
            window,
            "Время ожидания истекло.",
            AccessibleRole::Text
        ));
        button(window, "Повторить").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "snapshot");
        harness.reply("snapshot", json!({"state":general_state()}));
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
        }
        snapshot["phase"] = json!("protected");
        snapshot["routes"][0]["tunnel"] = json!({"phase":"connected"});
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(harness.overview(0).detail, "Профиль · подключён");
        snapshot["phase"] = json!("off");
        snapshot["running"] = json!(false);
        harness.reply("poll", json!({"state":snapshot}));
        assert_eq!(window.get_summary(), "Трафик идёт без VPN");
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
        assert_eq!(
            window.get_summary(),
            "Сайты из направлений — по своим VPN, остальной трафик — через «Остальное»"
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

        button(window, "Добавить новый VPN…").invoke_accessible_default_action();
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
        button(window, "Добавить новый VPN…").invoke_accessible_default_action();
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

    fn import_openvpn(harness: &Harness, mut snapshot: Value) -> Value {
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
        let Next::Send(save) = harness.reply(
            "import_file",
            json!({"state":snapshot,"imported":{"id":"office","kind":"openvpn"}}),
        ) else {
            panic!("the first OpenVPN needs a direction");
        };
        assert_eq!(save["op"], "save_routes");
        save
    }

    #[test]
    fn openvpn_import_after_two_wireguards_applies_a_free_name_above_the_existing_routes() {
        let routes = json!([
            route("work", "рАБОТа", true, "work.example"),
            {"id":"home","name":"Личный","vpn":"wg2","enabled":true,"block":true,"rules":""},
            {"id":"direct","name":"РАБОТА 2","vpn":"direct","enabled":true,"block":false,"rules":".ru"}
        ]);
        let mut snapshot = state(false, routes.clone());
        snapshot["fallback"] = json!("home");
        snapshot["profiles"] = json!([
            {"id":"profile","name":"WG 1","kind":"amneziawg"},
            {"id":"wg2","name":"WG 2","kind":"amneziawg"}
        ]);
        snapshot["choices"] = snapshot["profiles"].clone();
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        let save = import_openvpn(&harness, snapshot);
        assert_eq!(save["fallback"], "home");
        let rows: Vec<RouteData> = serde_json::from_value(save["routes"].clone()).unwrap();
        assert_eq!(
            window.invoke_check_rules(model(rows.into_iter().map(Route::from)), "home".into()),
            ""
        );
        let saved = save["routes"].as_array().unwrap();
        assert_eq!(saved[0]["name"], "Работа 3");
        assert_eq!(saved[0]["vpn"], "office");
        assert_eq!(saved[0]["enabled"], true);
        assert_eq!(&saved[1..], routes.as_array().unwrap());
    }

    #[test]
    fn openvpn_import_reserves_draft_names_and_keeps_edits_and_profile_on_refusal() {
        let snapshot = state(
            false,
            json!([route("work", "Работа", true, "work.example")]),
        );
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.open_routes(0);
        field(window, "Название направления").set_accessible_value("  работа 2  ");
        settle();
        let edits = harness.draft();

        let save = import_openvpn(&harness, snapshot);
        assert_eq!(save["routes"][1]["name"], "Работа");
        assert_eq!(save["routes"][0]["name"], "Работа 3");
        assert_eq!(
            harness.reply("save_routes", json!({"error":"Отказ"})),
            Next::Dialog(ask("Ошибка", "Отказ", &["OK"], false))
        );
        assert!(window.get_profiles().iter().any(|vpn| vpn.id == "office"));
        assert_eq!(harness.overview(0).vpn, "profile");
        assert!(window.get_dirty());
        let draft = harness.draft();
        assert_eq!(&draft[1..], edits.as_slice());
        assert_eq!(draft[0].vpn, "office");
        assert_eq!(window.get_rules_error(), "");
    }

    #[test]
    fn openvpn_import_fills_a_saved_empty_direction_without_overwriting_a_draft_choice() {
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
        harness.window.invoke_pick_vpn(1);
        settle();
        assert_eq!(harness.draft()[1].vpn, "profile");

        let save = import_openvpn(&harness, snapshot.clone());
        let mut expected = snapshot["routes"].clone();
        expected[1]["vpn"] = json!("office");
        expected[1]["enabled"] = json!(true);
        assert_eq!(save["routes"], expected);
        assert_eq!(save["fallback"], "home");
        harness.reply("save_routes", json!({"error":"Отказ"}));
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
        switch(&harness.window, "Направление включено").invoke_accessible_default_action();
        settle();
        assert!(!harness.draft()[0].enabled);

        let save = import_openvpn(&harness, snapshot);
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
            (true, true, "Логин, пароль и пароль ключа"),
        ] {
            let snapshot = state(false, json!([]));
            let harness = Harness::new(snapshot.clone());
            let window = &harness.window;
            harness.resize(MIN_WINDOW);
            window.set_login_id("profile".into());
            window.set_login_needs_login(login);
            window.set_login_needs_key(key);
            window.set_sheet(Sheet::Login);
            settle();
            in_sheet(window, title, AccessibleRole::Text);
            let input = |label| in_sheet(window, label, AccessibleRole::TextInput);
            let save = || in_sheet(window, "Сохранить", AccessibleRole::Button);
            for (name, needed) in [("Логин", login), ("Пароль", login), ("Пароль ключа", key)]
            {
                assert_eq!(exists(window, name, AccessibleRole::TextInput), needed);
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
    fn an_openvpn_that_asks_for_a_login_asks_for_it_next_and_gets_a_direction_of_its_own() {
        let routes = json!([route("home", "Личный", true, "")]);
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
        assert!(exists(window, "Логин и пароль", AccessibleRole::Text));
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
        button(window, "Добавить VPN…").invoke_accessible_default_action();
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
        assert!(exists(window, "«Работа»", AccessibleRole::Text));
        button(window, "Удалить VPN «Профиль»").invoke_accessible_default_action();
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
        button(window, "Удалить VPN «Профиль»").invoke_accessible_default_action();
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
            "«Работа»",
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

        button(window, "Проверить ping").invoke_accessible_default_action();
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
            AccessibleRole::Checkbox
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
            button(window, "Очистить всё").absolute_position().y
                < element(window, "Совпадений нет", AccessibleRole::Text)
                    .absolute_position()
                    .y
        );
        assert_eq!(
            button(window, "Очистить всё").accessible_enabled(),
            Some(true)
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
        button(window, "Очистить всё").invoke_accessible_default_action();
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
        button(window, "Очистить всё").invoke_accessible_default_action();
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
        assert!(exists(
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
            "С ним Коммутатор загружает все подписки; после изменения они сразу обновятся. Пусто — VPNRouter/1.2.",
            AccessibleRole::Text
        ));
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

        // The folds open on their title.
        assert!(!exists(window, "DNS направления", AccessibleRole::Text));
        button(window, "Как направления узнают адреса и сети").invoke_accessible_default_action();
        settle();
        assert!(exists(
            window,
            "Для подключённого VPN используется его DNS или настроенный резервный DNS через тот же туннель. Если путь не подтверждён, запрос завершится ошибкой.",
            AccessibleRole::Text
        ));
        assert!(exists(window, "DNS направления", AccessibleRole::Text));
        assert!(exists(
            window,
            "Сети и домены от рабочего сервера",
            AccessibleRole::Text
        ));
        assert!(!exists(window, "Общие адреса CDN", AccessibleRole::Text));
        button(window, "Что обходит правила для сайтов").invoke_accessible_default_action();
        settle();
        for title in [
            "Безопасный DNS в браузере (DoH)",
            "Адреса, которые приложение уже помнит",
            "Общие адреса CDN",
        ] {
            assert!(exists(window, title, AccessibleRole::Text), "{title}");
        }
        assert!(
            !exists(
                window,
                "Частный узел iCloud (Private Relay)",
                AccessibleRole::Text
            ),
            "an Apple service only on the Mac"
        );

        button(window, "Удалить Коммутатор…").invoke_accessible_default_action();
        settle();
        assert!(harness.sent.try_recv().is_err());
        in_sheet(window, "Удалить", AccessibleRole::Button).invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"manage","task":"uninstall","confirmed":true})
        );
        assert!(exists(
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
                    harness.press_key(Key::DownArrow);
                    assert_eq!(window.get_page(), 4, "focus returns to navigation");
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
    fn the_sidebar_switch_turns_off_vpn_when_cleanup_is_required() {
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
    fn the_sidebar_spinner_is_centered_on_the_switch() {
        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        let harness = Harness::new(starting);
        harness.resize(MIN_WINDOW);
        let window = &harness.window;
        let spinner = element(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator,
        );
        let vpn = switch(window, "Маршрутизация VPN");
        assert!(vpn.absolute_position().x + vpn.size().width <= 166.);
        assert!(
            element(window, "Подключается", AccessibleRole::Text)
                .absolute_position()
                .y
                >= vpn.absolute_position().y + vpn.size().height - 1.
        );
        let center = |item: &ElementHandle| item.absolute_position().y + item.size().height / 2.0;
        assert_eq!(spinner.size(), slint::LogicalSize::new(16., 16.));
        assert!(
            (center(&spinner) - center(&vpn)).abs() <= 1.,
            "spinner center {}, switch center {}",
            center(&spinner),
            center(&vpn)
        );
    }

    #[test]
    fn the_sidebar_switch_says_what_it_does_and_ignores_unapplied_routes() {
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
        assert_eq!(
            vpn.accessible_enabled(),
            Some(true),
            "routing runs what was applied"
        );
        vpn.invoke_accessible_default_action();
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

        let mut starting = state(true, json!([]));
        starting["phase"] = json!("starting");
        harness.reply("poll", json!({ "state": starting }));
        assert!(exists(
            window,
            "Переключение VPN",
            AccessibleRole::ProgressIndicator
        ));

        // «Как записывать» from the menu opens over «Маршруты».
        window.set_format_help_requested(true);
        settle();
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(20));
        settle();
        assert!(!window.get_format_help_requested());
        assert!(exists(window, "Одна запись в строке", AccessibleRole::Text));
        assert_inside_window(window, button(window, "Закрыть"));
        harness.press_key(Key::Escape);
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
        button(window, "Очистить всё").invoke_accessible_default_action();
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
            json!({"op":"snapshot","view_log":false,"view_traffic":true}),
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
        element(window, "Записывать соединения", AccessibleRole::Checkbox)
            .invoke_accessible_default_action();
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
        assert!(
            !button(window, "Очистить всё")
                .accessible_enabled()
                .unwrap_or(true)
        );
    }

    fn log_shown(window: &DesktopWindow) -> String {
        element(window, "Журнал", AccessibleRole::Text)
            .accessible_value()
            .unwrap_or_default()
            .to_string()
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
                "10:00:03 UTC Сеанс 2 · Сквозная проверка DNS · нет подтверждения от Windows или sing-box".into(),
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
        let retry = button(window, "Интерфейс 55 · путь к DNS не подтверждён (1232) ×2");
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
            "Интерфейс 55 · путь к DNS не подтверждён (1232) ×4",
            AccessibleRole::Button
        ));
        field(window, "Поиск по журналу").set_accessible_value("восстановлен");
        settle();
        assert_eq!(log_shown(window), lines[3]);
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
        for label in [
            "Маршрутизация работает частично",
            "Работа",
            "Подключён",
            "Личный",
            "DNS недоступен",
            "Напрямую",
            "Без VPN",
        ] {
            assert!(exists(window, label, AccessibleRole::Text), "{label}");
        }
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
        assert!(exists(window, "Проверка маршрутов", AccessibleRole::Text));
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
        button(window, "Скопировать").invoke_accessible_default_action();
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
        let shown = log_shown(window);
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
        assert_eq!(log_shown(window).lines().count(), 3);
        assert!(log_shown(window).starts_with("10 Событие"));
        field(window, "Поиск по журналу").set_accessible_value("");
        window.set_log_size(1);
        window.invoke_log_filter_changed();
        assert_eq!(log_shown(window).lines().count(), 30, "«Последние 50»");
        assert!(
            exists(window, "Прокручивать к новым", AccessibleRole::Checkbox),
            "as the Mac's checkbox"
        );
        assert!(!exists(
            window,
            "Загрузить диагностику",
            AccessibleRole::Button
        ));

        // New lines wait while text is selected, so the selection stays.
        window.set_log_selected(true);
        with_log(&harness, &["31 Событие".to_string()]);
        assert!(log_shown(window).starts_with("01 Событие"));
        window.set_log_selected(false);
        window.invoke_log_filter_changed();
        assert_eq!(log_shown(window), "31 Событие");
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
        button(window, "Скопировать").invoke_accessible_default_action();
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
        assert_eq!(log_shown(window).lines().count(), 20);
        assert!(log_shown(window).starts_with(&lines[0]));
        assert!(!log_shown(window).contains(&lines[1]));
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
        assert_eq!(log_shown(window), "Свежая запись");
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
                assert_inside_window(window, button(window, "Текст отчёта"));
                assert_inside_window(window, button(window, "О системе"));
                let first = element(window, &format!("{name} 1"), AccessibleRole::Text);
                assert_inside_window(window, first.clone());
                assert!(first.size().width < size.width / 3.);
                assert_inside_window(window, button(window, "Строка 40"));
                let before = button(window, "Строка 40").absolute_position().y;
                window.set_log_follow(false);
                settle();
                harness.scroll_down(button(window, "Строка 40"), -2000.);
                assert_inside_window(window, button(window, "Строка 21"));
                assert!(before > button(window, "Строка 21").absolute_position().y);
                window.set_log_follow(true);
                settle();
                assert_inside_window(window, button(window, "Строка 40"));
                button(window, "О системе").invoke_accessible_default_action();
                settle();
                assert_inside_window(window, in_sheet(window, "Закрыть", AccessibleRole::Button));
                harness.press_key(Key::Escape);
            }
        }
    }

    #[test]
    fn log_tab_mac_time_and_original_order() {
        let state = state(true, json!([]));
        let harness = Harness::new(state.clone());
        let window = &harness.window;
        window.set_page(4);
        let original = "2026-12-13 01:15:07 [mgmt:1] >STATE:1797124507,CONNECTED,SUCCESS";
        harness.reply(
            "poll",
            json!({"state":state,"log":{"summary":"Коммутатор 1, компонент 1","system":"macOS 14",
            "utc":{"2026-12-13 01:15:07":"2026-12-12 22:15:07"},"lines":[original]}}),
        );
        assert!(exists(window, "22:15:07", AccessibleRole::Text));
        assert!(exists(window, "2026-12-12 · UTC", AccessibleRole::Text));
        assert!(exists(window, "Успех", AccessibleRole::Text));
        assert_eq!(log_shown(window), original);
        harness.reply(
            "poll",
            json!({"state":state,"log":{"summary":"Коммутатор 1, компонент 1",
            "utc":{"2026-12-13 01:15:07":"2026-12-12 22:15:07"},
            "lines":["2026-12-13 01:15:07 [router] Ошибка применения политики: отказ"]}}),
        );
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
            button(window, "Текст отчёта").invoke_accessible_default_action();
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
            json!({"op":"snapshot","view_log":true,"view_traffic":false}),
            "the log loads as soon as it is opened"
        );
        let lines: Vec<String> = ["первое", "Ошибка: второе", "третье"]
            .map(String::from)
            .to_vec();
        with_log(&harness, &lines);
        field(window, "Поиск по журналу").set_accessible_value("е");
        settle();
        button(window, "Скопировать").invoke_accessible_default_action();
        assert_eq!(
            harness.next_request(),
            json!({"op":"copy_log","text":window.get_log_summary().as_str(),
                "lines":["События · UTC","[Событие] первое","[Ошибка] Ошибка: второе","[Событие] третье"]})
        );
        harness.reply("copy_log", json!({}));
        assert!(exists(window, "Скопировано", AccessibleRole::Button));
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(1600));
        settle();
        assert!(exists(window, "Скопировать", AccessibleRole::Button));
    }

    #[test]
    fn profile_sheet_keeps_actions_visible_and_escape_returns_to_navigation() {
        let harness = Harness::new(with_profiles_to_replace());
        let window = &harness.window;
        harness.resize(MIN_WINDOW);
        element(window, "VPN", AccessibleRole::ListItem)
            .mock_single_click(slint::platform::PointerEventButton::Left);
        settle();
        button(window, "Заменить профиль «Офис»").invoke_accessible_default_action();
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
        assert_eq!(window.get_page(), 3);
        assert!(harness.sent.try_recv().is_err());
    }

    #[test]
    fn a_profile_is_replaced_by_a_new_text_and_the_sheet_closes_once_saved() {
        let harness = Harness::new(with_profiles_to_replace());
        let window = &harness.window;
        window.set_page(2);
        settle();
        assert!(
            !exists(window, "Заменить профиль «Ссылка»", AccessibleRole::Button),
            "Xray changes only by a new link"
        );
        button(window, "Заменить профиль «Офис»").invoke_accessible_default_action();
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
        button(window, "Заменить профиль «Офис»").invoke_accessible_default_action();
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
    fn the_routes_editor_pings_what_the_direction_runs() {
        let mut snapshot = state(false, json!([route("work", "Работа", true, "")]));
        snapshot["choices"] =
            json!([{"id":"profile","name":"Профиль","ping":{"key":"p","host":"p.example"}}]);
        snapshot["pings"] = json!({"p": 12});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        harness.open_routes(0);
        assert!(exists(window, "12 мс", AccessibleRole::Text));
        button(window, "Проверить ping").invoke_accessible_default_action();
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
    fn windows_ping_follows_active_tunnels_on_both_pages() {
        let mut snapshot = state(true, json!([route("work", "Работа", true, "")]));
        snapshot["profiles"] = json!([{"id":"profile", "name":"Офис", "kind":"openvpn",
            "ping":{"key":"p","host":"test.example"}}]);
        snapshot["pings"] = json!({"p": 42});
        let harness = Harness::new(snapshot.clone());
        let window = &harness.window;
        window.set_on_windows(true);
        window.set_page(2);
        settle();
        let enabled = || {
            button(window, "Проверить ping")
                .accessible_enabled()
                .unwrap()
        };
        assert!(enabled());
        assert!(exists(window, "42 мс", AccessibleRole::Text));
        for phase in ["connecting", "connected", "reconnecting"] {
            snapshot["routes"][0]["tunnel"] = json!({"phase":phase});
            harness.reply("poll", json!({"state":snapshot}));
            assert!(!enabled());
            assert!(!exists(window, "42 мс", AccessibleRole::Text));
            window.invoke_ping_vpn("profile".into());
            assert!(harness.sent.try_recv().is_err());
        }
        harness.open_routes(0);
        assert!(!enabled());
        snapshot["routes"][0]["tunnel"] = Value::Null;
        harness.reply("poll", json!({"state":snapshot}));
        assert!(enabled());
        button(window, "Проверить ping").invoke_accessible_default_action();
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
    fn moving_a_direction_up_saves_the_new_order_with_only_edited_fields() {
        let harness = Harness::new(state(
            false,
            json!([
                route("work", "Работа", true, "work.example"),
                route("home", "Личный", true, "home.example")
            ]),
        ));
        let window = &harness.window;
        window.set_page(1);
        window.set_selected(1);
        settle();

        window.invoke_move_route(1, 0);
        settle();
        assert_eq!(window.get_selected(), 0);
        button(window, "Применить").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(request["op"], "save_routes");
        let order: Vec<_> = request["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["home", "work"]);
        let mut fields: Vec<_> = request["routes"][0]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        fields.sort();
        assert_eq!(
            fields,
            ["block", "enabled", "id", "name", "rules", "vpn"],
            "the service gets the draft, not what the window shows about it"
        );

        harness.reply(
            "save_routes",
            json!({"state": state(false, json!([
                route("home", "Личный", true, "home.example"),
                route("work", "Работа", true, "work.example")
            ]))}),
        );
        assert!(!window.get_dirty());
        assert_eq!(harness.draft()[0].id, "home");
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
                let icon = harness.tray.invoke_tray_icon(expected).to_rgba8().unwrap();
                let taskbar = harness.window.get_app_icon().to_rgba8().unwrap();
                let color = match expected {
                    TrayState::Off => [0x74, 0x80, 0x94],
                    TrayState::Transition => [0x14, 0x79, 0xda],
                    TrayState::Protected => [0x09, 0x88, 0x54],
                    TrayState::Degraded => [0xee, 0xa3, 0x13],
                    TrayState::Error => [0xd6, 0x39, 0x42],
                };
                for (image, top) in [(&taskbar, 0), (&icon, 24)] {
                    assert_eq!((image.width(), image.height()), (48, 48));
                    let marked = image
                        .as_bytes()
                        .chunks_exact(4)
                        .enumerate()
                        .filter(|(i, p)| {
                            i % 48 >= 24 && (top..top + 24).contains(&(i / 48)) && p[..3] == color
                        })
                        .count();
                    assert!(marked > 100, "{phase}, top={top}, marked={marked}");
                }
                assert!(
                    icon.as_bytes()
                        .chunks_exact(4)
                        .take(48 * 14)
                        .filter(|p| p[3] > 128)
                        .count()
                        > 200
                );
                let symbol = harness
                    .tray
                    .invoke_menu_symbol(expected, slint::Color::from_rgb_u8(32, 32, 32));
                assert_eq!((symbol.size().width, symbol.size().height), (54, 54));
            }
        }
        harness.reply("poll", json!({"state": state(true, json!([]))}));
        harness.reply("poll", json!({"unavailable": true}));
        assert_eq!(harness.tray.get_state(), TrayState::Error);
        assert_eq!(harness.window.get_icon_state(), TrayState::Error);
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
        assert_eq!(
            next,
            Next::Dialog(ask(
                "VPN не выключился",
                "Системный компонент не ответил",
                &["OK"],
                false
            ))
        );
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

        assert_eq!(item("Работа").accessible_description().unwrap(), "Профиль");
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
        element(
            window,
            "Или добавьте новое кнопкой «+».",
            AccessibleRole::Text,
        );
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
        assert!(exists(window, block, AccessibleRole::Switch));
        element(
            window,
            "Пока VPN не подключён, сайты направления не открываются. Выключено — идут напрямую",
            AccessibleRole::Text,
        );
        assert!(exists(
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
        assert_eq!(
            switch(window, "Для остального трафика").accessible_checked(),
            Some(true)
        );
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
        assert_eq!(options("profile"), ["Без VPN", "Профиль"]);
        assert_eq!(options("direct"), ["Без VPN", "Профиль"]);
        assert_eq!(options(""), ["Без VPN", "Профиль", "Не выбран"]);
        assert_eq!(options("deleted"), ["Без VPN", "Профиль", "Не выбран"]);

        harness.open_routes(0);
        window.invoke_pick_vpn(1);
        settle();
        let work = &harness.draft()[0];
        assert_eq!((work.vpn.as_str(), work.enabled), ("profile", true));

        window.invoke_pick_vpn(0);
        settle();
        let work = &harness.draft()[0];
        assert_eq!((work.vpn.as_str(), work.enabled), ("direct", true));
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
            let title = element(window, "Для остального трафика", AccessibleRole::Text);
            let detail = element(
                window,
                &switch(window, "Для остального трафика")
                    .accessible_description()
                    .unwrap(),
                AccessibleRole::Text,
            );
            let gap =
                detail.absolute_position().y - title.absolute_position().y - title.size().height;
            assert!((0.0..=4.0).contains(&gap), "unexpected gap {gap}");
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
            assert_inside_window(window, button(window, &format!("Удалить VPN «{name}»")));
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
            assert_inside_window(window, button(window, "Скопировать"));
            assert_inside_window(
                window,
                element(window, "Прокручивать к новым", AccessibleRole::Checkbox),
            );
            window.set_show_traffic(true);
            settle();
            assert_inside_window(
                window,
                element(window, "Записывать соединения", AccessibleRole::Checkbox),
            );
            assert_inside_window(window, button(window, "Очистить всё"));
        }
    }

    fn assert_route_actions_inside_window(window: &DesktopWindow) {
        for label in [
            "Применить",
            "Отменить",
            "Скопировать маршруты",
            "Вставить маршруты",
            "Добавить направление",
            "Удалить направление",
        ] {
            assert_inside_window(window, button(window, label));
        }
        assert_inside_window(window, switch(window, "Направление включено"));
        assert_inside_window(window, element(window, "VPN", AccessibleRole::Combobox));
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
        let right = |item: ElementHandle| item.absolute_position().x + item.size().width;
        assert!(
            (right(button(window, "Применить")) - right(switch(window, "Направление включено")))
                .abs()
                <= 1.
        );
        let list = element(window, "Направления", AccessibleRole::List);
        assert!(update.absolute_position().y + update.size().height <= list.absolute_position().y);
        assert_inside_window(window, update);
    }

    #[test]
    fn route_actions_survive_dragging_the_divider_and_resizing() {
        let harness = Harness::new(state(false, json!([route("work", "Работа", true, "")])));
        let window = &harness.window;
        harness.resize(DEFAULT_WINDOW);
        harness.open_routes(0);
        let divider = || {
            ElementHandle::find_by_element_id(window, "DesktopWindow::route-divider")
                .next()
                .expect("divider between the directions and the editor")
        };
        let edge = || divider().absolute_position().x;
        let drag = |dx| {
            let handle = divider();
            let mut target = handle.absolute_position();
            target.x += dx;
            target.y += handle.size().height / 2.;
            handle.mock_drag(target, slint::platform::PointerEventButton::Left);
            settle();
            assert_route_actions_inside_window(window);
        };
        let initial = edge();
        drag(250.);
        let wide = edge();
        assert!(wide > initial);
        harness.resize(MIN_WINDOW);
        assert_route_actions_inside_window(window);
        let narrow = edge();
        assert!(narrow < initial);
        harness.resize(DEFAULT_WINDOW);
        assert_eq!(edge(), wide);
        harness.resize(MIN_WINDOW);
        drag(-5.);
        assert!(edge() < narrow);
        drag(250.);
        assert_eq!(edge(), narrow);

        let click = |control: ElementHandle| {
            control.mock_single_click(slint::platform::PointerEventButton::Left);
            settle();
        };
        click(button(window, "Вставить маршруты"));
        assert_eq!(harness.next_request()["op"], "paste_routes");
        harness.reply("paste_routes", json!({}));
        click(switch(window, "Направление включено"));
        assert!(!harness.draft()[0].enabled);
        click(element(window, "VPN", AccessibleRole::Combobox));
        harness.press_key(Key::UpArrow);
        harness.press_key(Key::Return);
        assert_eq!(harness.draft()[0].vpn, "direct");
        click(button(window, "Отменить"));
        assert!(harness.draft()[0].enabled);
        assert_eq!(harness.draft()[0].vpn, "profile");

        harness.scroll_down(field(window, "Название направления"), 180.);
        let block = switch(window, "Блокировать, если VPN отключился");
        click(block.clone());
        assert!(!harness.draft()[0].block);
        assert_inside_window(window, block);
        let rules = field(window, "Правила");
        assert!(
            rules.absolute_position().y + rules.size().height
                <= button(window, "Применить").absolute_position().y
        );
        assert_inside_window(window, rules);
        assert_inside_window(window, button(window, "Применить"));
        click(button(window, "Применить"));
        let request = harness.next_request();
        assert_eq!(request["op"], "save_routes");
        assert_eq!(request["routes"][0]["block"], false);
    }

    #[test]
    fn directions_move_by_dragging_and_from_the_keyboard() {
        let harness = Harness::new(state(
            false,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Личный", true, ""),
                route("rest", "Остальное", true, "")
            ]),
        ));
        let window = &harness.window;
        window
            .window()
            .set_size(slint::LogicalSize::new(1100.0, 760.0));
        harness.open_routes(0);
        let item = |label| element(window, label, AccessibleRole::ListItem);
        let order = || -> Vec<String> {
            harness
                .draft()
                .iter()
                .map(|row| row.id.to_string())
                .collect()
        };

        let target = item("Работа").absolute_position();
        item("Личный").mock_drag(
            slint::LogicalPosition::new(target.x + 20.0, target.y + 10.0),
            slint::platform::PointerEventButton::Left,
        );
        settle();
        assert_eq!(order(), ["home", "work", "rest"]);
        assert_eq!(
            window.get_selected(),
            0,
            "the moved direction stays selected"
        );
        assert!(window.get_dirty());

        item("Личный").mock_single_click(slint::platform::PointerEventButton::Left);
        for key in [Key::Alt, Key::DownArrow] {
            window
                .window()
                .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        }
        for key in [Key::DownArrow, Key::Alt] {
            window
                .window()
                .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        }
        settle();
        assert_eq!(order(), ["work", "home", "rest"]);
        assert_eq!(window.get_selected(), 1);

        harness.press_key(Key::DownArrow);
        assert_eq!(window.get_selected(), 2, "an arrow alone only selects");
        assert_eq!(order(), ["work", "home", "rest"]);
    }

    #[test]
    fn deleting_a_direction_asks_and_applies_it_at_once_keeping_other_edits() {
        let applied = json!([
            route("work", "Работа", true, "work.example"),
            route("home", "Личный", true, "home.example")
        ]);
        let harness = Harness::new(state(false, applied.clone()));
        let window = &harness.window;
        harness.open_routes(1);
        field(window, "Название направления").set_accessible_value("Личный 2");
        settle();
        harness.open_routes(0);

        button(window, "Удалить направление").invoke_accessible_default_action();
        harness.assert_dialog(ask(
            "Удалить направление «Работа»?",
            "Его сайты пойдут туда же, куда остальной трафик. Правила направления удалятся.",
            &["Удалить", "Отмена"],
            true,
        ));
        element(window, "Обзор", AccessibleRole::ListItem)
            .mock_single_click(slint::platform::PointerEventButton::Left);
        assert_eq!(window.get_page(), 1);
        assert!(
            window.get_dialog_open(),
            "a click outside cannot dismiss the dialog"
        );
        harness.press_key(Key::Escape);
        assert!(!window.get_dialog_open(), "Escape cancels the deletion");
        assert_eq!(harness.draft().len(), 2, "«Отмена» keeps it");

        button(window, "Удалить направление").invoke_accessible_default_action();
        settle();
        harness.press_key(Key::Return);
        assert!(!window.get_dialog_open(), "Return chooses the safe answer");
        assert_eq!(harness.draft().len(), 2);
        assert!(harness.sent.try_recv().is_err());

        button(window, "Удалить направление").invoke_accessible_default_action();
        let Next::Send(save) = harness.answer(0) else {
            panic!("a deleted direction is applied at once")
        };
        assert_eq!(save["op"], "save_routes");
        assert_eq!(save["routes"].as_array().unwrap().len(), 1);
        assert_eq!(
            save["routes"][0]["name"], "Личный",
            "only the deletion is applied, not the other edits"
        );
        assert_eq!(harness.draft().len(), 1);

        harness.reply(
            "save_routes",
            json!({"state": state(false, json!([route("home", "Личный", true, "home.example")]))}),
        );
        assert_eq!(harness.draft()[0].name, "Личный 2", "the other edit waits");
        assert!(window.get_dirty());

        // A direction never applied goes from the draft alone.
        button(window, "Отменить").invoke_accessible_default_action();
        settle();
        button(window, "Добавить направление").invoke_accessible_default_action();
        settle();
        button(window, "Удалить направление").invoke_accessible_default_action();
        assert_eq!(harness.answer(0), Next::Nothing);
        assert_eq!(harness.draft().len(), 1);
        assert!(!window.get_dirty());
    }

    #[test]
    fn the_rest_may_have_no_direction_like_the_mac() {
        let mut snapshot = state(
            false,
            json!([
                route("work", "Работа", true, "work.example"),
                route("home", "Личный", true, "")
            ]),
        );
        snapshot["fallback"] = json!("home");
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        harness.open_routes(1);
        let rest = switch(window, "Для остального трафика");
        assert_eq!(rest.accessible_checked(), Some(true));
        assert_eq!(rest.accessible_enabled(), Some(true), "it may be unchecked");
        rest.invoke_accessible_default_action();
        settle();
        assert_eq!(window.get_fallback(), "");

        // Deleting the rest's direction leaves the rest to go straight out.
        button(window, "Отменить").invoke_accessible_default_action();
        settle();
        harness.open_routes(1);
        button(window, "Удалить направление").invoke_accessible_default_action();
        let Next::Send(save) = harness.answer(0) else {
            panic!("a deleted direction is applied at once")
        };
        assert_eq!(save["fallback"], "");
        assert_eq!(window.get_fallback(), "");
    }

    #[test]
    fn deleting_the_only_edit_leaves_nothing_to_apply() {
        let harness = Harness::new(state(
            false,
            json!([
                route("work", "Работа", true, ""),
                route("home", "Личный", true, "")
            ]),
        ));
        let window = &harness.window;
        harness.open_routes(0);
        assert_eq!(
            harness.shell.request_delete(window, "work"),
            Next::Dialog(ask(
                "Удалить направление «Работа»?",
                "Его сайты пойдут туда же, куда остальной трафик. Правила направления удалятся.",
                &["Удалить", "Отмена"],
                true,
            ))
        );
        harness.answer(0);
        harness.reply(
            "save_routes",
            json!({"state": state(false, json!([route("home", "Личный", true, "")]))}),
        );
        assert!(!window.get_dirty());
        assert_eq!(window.get_selected(), 0);
    }

    #[test]
    fn a_new_direction_gets_a_name_of_its_own_and_the_first_vpn() {
        let harness = Harness::new(state(
            false,
            json!([route("old", "новое направление", true, "")]),
        ));
        let window = &harness.window;
        harness.open_routes(0);

        button(window, "Добавить направление").invoke_accessible_default_action();
        settle();
        let added = harness.draft()[1].clone();
        assert_eq!(
            (
                added.name.as_str(),
                added.vpn.as_str(),
                added.enabled,
                added.block
            ),
            ("Новое направление 2", "profile", true, true)
        );
        assert_eq!(window.get_selected(), 1);
        assert!(window.get_dirty());

        let mut none = state(false, json!([]));
        none["choices"] = json!([]);
        none["profiles"] = json!([]);
        let harness = Harness::new(none);
        harness.open_routes(-1);
        button(&harness.window, "Добавить направление").invoke_accessible_default_action();
        settle();
        let added = harness.draft()[0].clone();
        assert_eq!(
            (added.name.as_str(), added.vpn.as_str()),
            ("Новое направление", "direct")
        );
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
        element(
            window,
            &view::rules_note("a.example\nb.example", 2),
            AccessibleRole::Text,
        );
        assert!(
            button(window, "Как записывать")
                .accessible_enabled()
                .unwrap()
        );
        element(
            window,
            "Появится после первого подключения",
            AccessibleRole::Text,
        );

        snapshot["choices"][0]["server_rules"] =
            json!({"networks": ["10.8.0.0/16"], "domains": ["corp.example"], "dns": []});
        snapshot["choices"][0]["profile_networks"] = json!(["192.168.10.0/24"]);
        harness.reply("poll", json!({ "state": snapshot }));
        element(window, "10.8.0.0/16", AccessibleRole::Text);
        element(window, "corp.example", AccessibleRole::Text);
        element(window, "192.168.10.0/24", AccessibleRole::Text);
        element(window, "От сервера", AccessibleRole::Text);
        assert!(!exists(
            window,
            "Появится после первого подключения",
            AccessibleRole::Text
        ));

        field(window, "Правила")
            .set_accessible_value("a.example\nb.example\nhttps://www.site.org/page");
        settle();
        assert_eq!(
            harness.draft()[0].rules,
            "a.example\nb.example\nwww.site.org"
        );
    }

    #[test]
    fn routes_are_copied_and_pasted_as_a_draft_to_look_over() {
        let applied = json!([route("work", "Работа", true, "work.example")]);
        let harness = Harness::new(state(false, applied));
        let window = &harness.window;
        harness.open_routes(0);

        button(window, "Скопировать маршруты").invoke_accessible_default_action();
        let request = harness.next_request();
        assert_eq!(
            (&request["op"], &request["routes"][0]["rules"]),
            (&json!("copy_routes"), &json!("work.example"))
        );
        harness.reply("copy_routes", json!({}));
        assert!(
            window.get_routes_copied(),
            "«Скопировано в буфер обмена» for a moment"
        );

        button(window, "Вставить маршруты").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "paste_routes");
        harness.reply(
            "paste_routes",
            json!({"draft": {"routes": [
                {"id":"work","name":"Работа","vpn":"profile","enabled":true,"block":true,"rules":"pasted.example"}
            ], "fallback": ""}}),
        );
        assert!(window.get_dirty(), "pasted routes wait for «Применить»");
        assert_eq!(harness.draft()[0].rules, "pasted.example");

        button(window, "Отменить").invoke_accessible_default_action();
        settle();
        assert!(!window.get_dirty());
        assert_eq!(harness.draft()[0].rules, "work.example");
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
        field(window, "Название направления").set_accessible_value("Работа 2");
        settle();
        field(window, "Правила").set_accessible_value("edited.example");
        settle();
        switch(window, "Направление включено").invoke_accessible_default_action();
        settle();
        let edited = harness.draft()[0].clone();
        assert_eq!(
            (edited.name.as_str(), edited.rules.as_str(), edited.enabled),
            ("Работа 2", "edited.example", false)
        );
        assert!(window.get_dirty());

        window.set_selected(1);
        settle();
        assert_eq!(
            field(window, "Название направления")
                .accessible_value()
                .unwrap(),
            "Личный"
        );
        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "home.example"
        );
        assert_eq!(
            switch(window, "Направление включено").accessible_checked(),
            Some(false)
        );

        window.set_selected(0);
        settle();
        assert_eq!(
            field(window, "Название направления")
                .accessible_value()
                .unwrap(),
            "Работа 2"
        );
        harness.shell.restore_draft(window);
        settle();
        assert_eq!(
            field(window, "Название направления")
                .accessible_value()
                .unwrap(),
            "Работа"
        );
        assert_eq!(
            field(window, "Правила").accessible_value().unwrap(),
            "work.example"
        );
        assert_eq!(
            switch(window, "Направление включено").accessible_checked(),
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
                assert!(buttons[0].absolute_position().y > size.height / 2.);
                assert!(
                    ElementQuery::from_root(window)
                        .match_descendants()
                        .match_accessible_role(AccessibleRole::Text)
                        .match_accessible_label(heading)
                        .find_all()
                        .iter()
                        .any(|label| {
                            let pos = label.absolute_position();
                            pos.x > 166. && pos.y < 54.
                        })
                );
            }
        }
        harness.open_routes(-1);
        assert!(exists(window, "Направлений пока нет", AccessibleRole::Text));
        button(window, "Добавить направление").invoke_accessible_default_action();
        harness.open_routes(-1);
        assert!(exists(window, "Выберите направление", AccessibleRole::Text));
        window.invoke_copy_routes();
        harness.next_request();
        assert!(exists(
            window,
            "Есть неприменённые изменения",
            AccessibleRole::Text
        ));
        harness.reply("copy_routes", json!({}));
        button(window, "Применить").invoke_accessible_default_action();
        assert_eq!(harness.next_request()["op"], "save_routes");
        assert!(exists(
            window,
            "Сохранение маршрутов…",
            AccessibleRole::Text
        ));
    }

    #[test]
    fn without_a_vpn_the_overview_offers_to_add_one() {
        let mut snapshot = state(false, json!([route("work", "Работа", false, "")]));
        snapshot["profiles"] = json!([]);
        snapshot["choices"] = json!([]);
        snapshot["checks_supported"] = json!(true);
        let harness = Harness::new(snapshot);
        let window = &harness.window;
        assert!(exists(window, "Сначала добавьте VPN", AccessibleRole::Text));
        assert!(!exists(window, "Работа", AccessibleRole::Switch));
        assert!(!exists(window, "Проверить сайт", AccessibleRole::Button));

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
        assert_eq!(window.get_summary(), "Трафик идёт без VPN");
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
        harness.assert_dialog(ask(
            "Ошибка",
            "Сначала выберите VPN для «Работа» на странице «Маршруты»",
            &["OK"],
            false,
        ));
        assert_eq!(
            window.get_error(),
            "Сначала выберите VPN для «Работа» на странице «Маршруты»"
        );
        harness.answer(0);
        assert_eq!(switch(window, "Работа").accessible_checked(), Some(false));

        button(window, "Выбрать VPN…").invoke_accessible_default_action();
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
    fn overview_compares_two_successful_checks_only_when_they_fit() {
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
            if width < 930. {
                assert!(first.y < second.y);
            } else {
                assert!(first.x < second.x && first.y == second.y);
                assert!(position("через «Личный»").y < position("203.0.113.24").y);
                assert_eq!(position("203.0.113.24").y, position("198.51.100.17").y);
                assert_eq!(position("Нидерланды, Амстердам").y, position("12 мс").y);
            }
        }
        assert_inside_window(window, field(window, "Сайт или IP"));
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
                assert!(position("Зарубежные сайты").y < position("Российские сайты").y);
            }
        }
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
        assert_eq!(window.get_foreign_check().status, CheckStatus::Idle);
        assert!(!exists(window, "Ответ получен", AccessibleRole::Image));
        assert!(!exists(window, "Ответа нет", AccessibleRole::Image));
        assert_eq!(harness.tray.get_check_title(), "Проверить");
        harness.tray.invoke_check();
        assert_eq!(harness.next_request()["op"], "check_connection");
        harness.tray.invoke_check();
        assert!(harness.sent.try_recv().is_err());
        assert!(exists(window, "проверка…", AccessibleRole::Text));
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
        assert!(exists(window, "· проверено в 14:05", AccessibleRole::Text));
        assert!(exists(window, "203.0.113.1", AccessibleRole::Text));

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
        assert!(exists(window, "· проверено в 14:05", AccessibleRole::Text));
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
            button(window, "Добавить в направление")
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
        assert!(exists(
            window,
            "Добавить в направление",
            AccessibleRole::Button
        ));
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
            assert!(exists(
                window,
                "Добавить в направление",
                AccessibleRole::Button
            ));
            assert_eq!(window.get_rule_directions().row_count(), 1);
            window.invoke_add_site_rule("work".into());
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
    fn a_site_added_to_a_direction_says_nothing_more() {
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
