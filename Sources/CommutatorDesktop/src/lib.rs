use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use slint::winit_030::WinitWindowAccessor;
use slint::{
    ComponentHandle, Model, ModelRc, SharedString, StandardListViewItem, Timer, TimerMode, VecModel,
};

slint::include_modules!();

#[cfg(target_os = "macos")]
mod macos;

#[derive(Clone, Deserialize, Serialize)]
struct RouteData {
    id: String,
    name: String,
    vpn: String,
    enabled: bool,
    block: bool,
    rules: String,
    #[serde(default, skip_serializing)]
    detail: String,
    #[serde(default, skip_serializing)]
    server_check_supported: bool,
    #[serde(default, skip_serializing)]
    fix_profile: bool,
    #[serde(default, skip_serializing)]
    show_log: bool,
}

impl From<RouteData> for Route {
    fn from(row: RouteData) -> Self {
        Self {
            id: row.id.into(),
            name: row.name.into(),
            vpn: row.vpn.into(),
            enabled: row.enabled,
            block: row.block,
            rules: row.rules.into(),
            detail: row.detail.into(),
            server_check_supported: row.server_check_supported,
            fix_profile: row.fix_profile,
            show_log: row.show_log,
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
            detail: String::new(),
            server_check_supported: false,
            fix_profile: false,
            show_log: false,
        }
    }
}

#[derive(Deserialize)]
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
    credentials: bool,
    #[serde(default)]
    parent: String,
    #[serde(default)]
    default_target: String,
}

impl From<ProfileData> for Vpn {
    fn from(vpn: ProfileData) -> Self {
        Self {
            id: vpn.id.into(),
            name: vpn.name.into(),
            detail: vpn.detail.into(),
            editable: vpn.editable,
            subscription: vpn.subscription,
            credentials: vpn.credentials,
            parent: vpn.parent.into(),
            default_target: vpn.default_target.into(),
        }
    }
}

#[derive(Deserialize)]
struct Snapshot {
    status: String,
    #[serde(default)]
    summary: String,
    running: bool,
    can_toggle: bool,
    #[serde(default)]
    degraded: bool,
    routes: Vec<RouteData>,
    fallback: String,
    #[serde(default)]
    fallback_required: bool,
    profiles: Vec<ProfileData>,
    choices: Vec<ProfileData>,
    can_edit_profiles: bool,
    #[serde(default)]
    login_supported: bool,
    #[serde(default)]
    launch_at_login: bool,
    #[serde(default)]
    management_supported: bool,
    tray_visible: Option<bool>,
    #[serde(default)]
    subscription_agent_supported: bool,
    #[serde(default)]
    subscription_agent: String,
    #[serde(default)]
    checks_supported: bool,
    #[serde(default)]
    direction_checks_supported: bool,
    #[serde(default)]
    profile_name_supported: bool,
    #[serde(default)]
    checked_at: String,
    #[serde(default)]
    foreign_check: ConnectionCheckData,
    #[serde(default)]
    domestic_check: ConnectionCheckData,
    #[serde(default)]
    site_check: String,
    site_rule_host: Option<String>,
    #[serde(default)]
    traffic_supported: bool,
    #[serde(default)]
    watching_traffic: bool,
    #[serde(default)]
    traffic: String,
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
    fn from(check: ConnectionCheckData) -> Self {
        Self {
            status: check.status.into(),
            address: check.address.into(),
            location: check.location.into(),
            provider: check.provider.into(),
            route: check.route.into(),
            duration: check.duration.into(),
        }
    }
}

#[derive(Deserialize)]
struct Draft {
    routes: Vec<RouteData>,
    fallback: String,
}

#[derive(Deserialize)]
struct Assignment {
    direction: String,
    vpn: String,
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
        let exists = row.rules.lines().any(|line| {
            line.trim()
                .trim_start_matches("*.")
                .trim_matches('.')
                .eq_ignore_ascii_case(&self.host)
        });
        if !exists {
            let separator = if row.rules.is_empty() || row.rules.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            row.rules = format!("{}{separator}{}", row.rules, self.host).into();
            draft.set_row_data(index, row);
        }
    }
}

#[derive(Default, Deserialize)]
pub struct Reply {
    state: Option<Snapshot>,
    error: Option<String>,
    diagnostics: Option<String>,
    direction_check: Option<String>,
    site_result: Option<String>,
    site_rule_host: Option<String>,
    site_rule: Option<SiteRule>,
    tray_action: Option<TrayAction>,
    draft: Option<Draft>,
    assignment: Option<Assignment>,
    update: Option<UpdateStatus>,
    #[serde(default)]
    quit: bool,
    #[serde(default)]
    unavailable: bool,
}

#[derive(Deserialize)]
struct UpdateStatus {
    message: String,
    can_download: bool,
    can_install: bool,
}

#[derive(Deserialize)]
struct TrayAction {
    op: String,
    id: String,
    enabled: bool,
}

impl Reply {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            error: Some(message.into()),
            unavailable: true,
            ..Self::default()
        }
    }
}

pub trait Backend: Send + 'static {
    fn request(&mut self, request: Value) -> Reply;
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

fn apply_reply(
    window: &DesktopWindow,
    tray: &Tray,
    draft: &VecModel<Route>,
    saved_fallback: &std::cell::RefCell<SharedString>,
    operation: &str,
    reply: Reply,
) {
    let was_online = window.get_online();
    if let Some(state) = reply.state {
        window.set_online(true);
        window.set_status(state.status.into());
        window.set_summary(state.summary.into());
        window.set_running(state.running);
        window.set_can_toggle(state.can_toggle);
        window.set_fallback_required(state.fallback_required);
        window.set_can_edit_profiles(state.can_edit_profiles);
        window.set_login_supported(state.login_supported);
        window.set_launch_at_login(state.launch_at_login);
        window.set_management_supported(state.management_supported);
        window.set_subscription_agent_supported(state.subscription_agent_supported);
        window.set_subscription_agent(state.subscription_agent.into());
        window.set_checks_supported(state.checks_supported);
        window.set_direction_checks_supported(state.direction_checks_supported);
        window.set_profile_name_supported(state.profile_name_supported);
        window.set_checked_at(state.checked_at.into());
        window.set_foreign_check(state.foreign_check.into());
        window.set_domestic_check(state.domestic_check.into());
        window.set_site_check(state.site_check.into());
        if let Some(host) = state.site_rule_host {
            window.set_site_rule_host(host.into());
        }
        window.set_traffic_supported(state.traffic_supported);
        window.set_watching_traffic(state.watching_traffic);
        window.set_traffic(state.traffic.into());
        tray.set_state(if state.degraded {
            2
        } else {
            i32::from(state.running)
        });
        tray.set_status(window.get_status());
        if let Some(visible) = state.tray_visible
            && visible != window.get_tray_visible()
        {
            window.set_tray_visible(visible);
            let _ = if visible { tray.show() } else { tray.hide() };
        }
        let routes: Vec<Route> = state.routes.into_iter().map(Route::from).collect();
        if !window.get_live_routes().iter().eq(routes.iter().cloned()) {
            window.set_live_routes(model(routes));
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
            window.set_rule_direction_names(model(
                rule_directions.iter().map(|row| row.name.clone()),
            ));
            window.set_rule_directions(model(rule_directions));
        }
        saved_fallback.replace(state.fallback.into());
        if (operation == "save_routes" && reply.error.is_none())
            || (!window.get_dirty()
                && (!draft.iter().eq(window.get_live_routes().iter())
                    || window.get_fallback() != *saved_fallback.borrow()))
        {
            restore_draft(window, draft, saved_fallback.borrow().clone());
        }

        let profiles: Vec<Vpn> = state.profiles.into_iter().map(Vpn::from).collect();
        if !window.get_profiles().iter().eq(profiles.iter().cloned()) {
            window.set_profiles(model(profiles));
        }
        let choices = [
            Vpn {
                name: "VPN не выбран".into(),
                ..Vpn::default()
            },
            Vpn {
                id: "direct".into(),
                name: "Без VPN".into(),
                ..Vpn::default()
            },
        ]
        .into_iter()
        .chain(state.choices.into_iter().map(Vpn::from))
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
    if let Some(assignment) = reply.assignment
        && let Some(index) = draft
            .iter()
            .position(|row| row.id == assignment.direction.as_str())
        && let Some(mut row) = draft.row_data(index)
    {
        row.vpn = assignment.vpn.into();
        row.enabled = true;
        draft.set_row_data(index, row);
        window.set_selected(index as i32);
        window.set_dirty(true);
        window.set_page(1);
    }
    if reply.unavailable {
        window.set_online(false);
        window.set_status("Служба недоступна".into());
        tray.set_status(window.get_status());
        tray.set_state(2);
    }
    if let Some(error) = reply.error {
        window.set_error(error.into());
    } else if operation != "poll" || (!was_online && window.get_online()) {
        window.set_error("".into());
    }
    if let Some(diagnostics) = reply.diagnostics {
        #[cfg(windows)]
        let diagnostics = format!(
            "Версия оболочки Slint: {}\n{diagnostics}",
            env!("CARGO_PKG_VERSION")
        );
        window.set_diagnostics(diagnostics.into());
    }
    if let Some(result) = reply.direction_check {
        window.set_direction_check(result.into());
    }
    if let Some(result) = reply.site_result {
        window.set_site_result(result.into());
    }
    if let Some(host) = reply.site_rule_host {
        window.set_site_rule_host(host.into());
    }
    if let Some(rule) = reply.site_rule {
        rule.merge_into(&window.get_live_routes());
        rule.merge_into(draft);
        window.set_site_rule_notice("Правило добавлено.".into());
    }
    if let Some(update) = reply.update {
        window.set_update_message(update.message.into());
        window.set_update_can_download(update.can_download);
        window.set_update_can_install(update.can_install);
    }
    if reply.quit {
        let _ = slint::quit_event_loop();
    }
    if operation == "poll" {
        window.set_polling(false);
    } else {
        window.set_busy(false);
    }
}

fn dispatch(window: &DesktopWindow, tx: &Sender<Value>, mut request: Value) {
    if !window.get_busy() {
        window.set_busy(true);
        request["owner"] = json!(native_window_id(window));
        if tx.send(request).is_err() {
            window.set_online(false);
            window.set_busy(false);
            window.set_error("Не удалось связаться с клиентом службы.".into());
        }
    }
}

fn bind_site_rule(window: &DesktopWindow, tx: Sender<Value>) {
    let weak = window.as_weak();
    window.on_add_site_rule(move |id| {
        if let Some(window) = weak.upgrade() {
            let host = window.get_site_rule_host();
            if !host.is_empty() {
                window.set_site_rule_notice("".into());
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

fn show_window(window: &DesktopWindow) {
    if window.show().is_ok() {
        window.window().with_winit_window(|native| {
            native.set_minimized(false);
            native.focus_window();
        });
    }
}

pub fn run(
    mut backend: impl Backend,
    check_activation: impl Fn() -> bool + 'static,
) -> Result<(), slint::PlatformError> {
    let window = DesktopWindow::new()?;
    window.set_windows_updates(cfg!(windows));
    let tray = Tray::new()?;
    let about = AboutWindow::new()?;
    let draft = Rc::new(VecModel::<Route>::default());
    let saved_fallback = Rc::new(std::cell::RefCell::new(SharedString::default()));
    window.set_routes(draft.clone().into());
    window.on_route_items(|routes, fallback, choices| {
        Rc::new(slint::MapModel::new(routes, move |row: Route| {
            let detail = if row.id == fallback {
                "Остальной трафик".into()
            } else {
                choices
                    .iter()
                    .find(|vpn| vpn.id == row.vpn)
                    .map_or_else(SharedString::default, |vpn| vpn.name)
            };
            if detail.is_empty() {
                StandardListViewItem::from(row.name)
            } else {
                StandardListViewItem::from(SharedString::from(format!("{}\n{}", row.name, detail)))
            }
        }))
        .into()
    });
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

    // The GUI never waits for the service or for an open file dialog.
    let (tx, rx) = mpsc::channel::<Value>();
    let (reply_tx, reply_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for request in rx {
            let operation = request["op"].as_str().unwrap_or("").to_owned();
            if reply_tx
                .send((operation, backend.request(request)))
                .is_err()
            {
                break;
            }
        }
    });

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
        on_toggle_direction,
        |id, enabled| json!({"op":"set_direction","id":id.as_str(),"enabled":enabled})
    );
    action!(
        on_import_file,
        |direction| json!({"op":"import_file","direction":direction.as_str()})
    );
    action!(
        on_import_link,
        |name, source, subscription, direction| json!({
            "op":"import_link", "name":name.as_str(), "source":source.as_str(),
            "subscription":subscription, "direction":direction.as_str()
        })
    );
    action!(
        on_remove_vpn,
        |id| json!({"op":"delete_profile","id":id.as_str()})
    );
    action!(
        on_refresh_vpn,
        |id| json!({"op":"refresh_subscription","id":id.as_str()})
    );
    action!(
        on_server_rules,
        |id| json!({"op":"server_rules","id":id.as_str()})
    );
    action!(
        on_edit_credentials,
        |id| json!({"op":"credentials","id":id.as_str()})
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
        |text| json!({"op":"set_subscription_agent","text":text.as_str()})
    );
    action!(
        on_set_traffic,
        |enabled| json!({"op":"set_traffic","enabled":enabled})
    );
    action!(
        on_manage,
        |task| json!({"op":"manage","task":task.as_str()})
    );
    action!(on_update_check, || json!({"op":"update_check"}));
    action!(on_update_download, || json!({"op":"update_download"}));
    action!(on_update_install, || json!({"op":"update_install"}));
    {
        let weak = window.as_weak();
        let tx = tx.clone();
        window.on_load_diagnostics(move || {
            if let Some(window) = weak.upgrade() {
                dispatch(&window, &tx, diagnostic_request(&window, "diagnostics"));
            }
        });
    }
    action!(
        on_copy_diagnostics,
        |text| json!({"op":"copy","text":text.as_str()})
    );
    action!(on_check_connection, || json!({"op":"check_connection"}));
    action!(
        on_check_direction,
        |id| json!({"op":"check_direction","id":id.as_str()})
    );
    action!(
        on_check_server,
        |id| json!({"op":"check_server","id":id.as_str()})
    );
    action!(
        on_check_site,
        |site| json!({"op":"check_site","text":site.as_str()})
    );
    bind_site_rule(&window, tx.clone());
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
                let routes = window
                    .get_routes()
                    .iter()
                    .map(RouteData::from)
                    .collect::<Vec<_>>();
                dispatch(
                    &window,
                    &tx,
                    json!({"op":operation,"routes":routes,"fallback":window.get_fallback().as_str()}),
                );
            }
        }
    };
    window.on_save_routes(send_draft("save_routes"));
    window.on_copy_routes(send_draft("copy_routes"));
    window.on_paste_routes(send_draft("paste_routes"));
    {
        let weak = window.as_weak();
        let draft = draft.clone();
        let saved_fallback = saved_fallback.clone();
        window.on_discard_routes(move || {
            if let Some(window) = weak.upgrade() {
                restore_draft(&window, &draft, saved_fallback.borrow().clone());
            }
        });
    }
    {
        let weak = window.as_weak();
        let draft = draft.clone();
        window.on_add_route(move || {
            if let Some(window) = weak.upgrade() {
                let base = "Новое направление";
                let name = (1..)
                    .map(|i| {
                        if i == 1 {
                            base.to_owned()
                        } else {
                            format!("{base} {i}")
                        }
                    })
                    .find(|name| !draft.iter().any(|row| row.name.as_str() == name))
                    .unwrap();
                let id = uuid::Uuid::new_v4().to_string();
                if draft.row_count() == 0 && window.get_fallback_required() {
                    window.set_fallback(id.as_str().into());
                }
                draft.push(Route {
                    id: id.into(),
                    name: name.into(),
                    block: true,
                    ..Route::default()
                });
                window.set_selected(draft.row_count() as i32 - 1);
                window.set_dirty(true);
            }
        });
    }
    {
        let weak = window.as_weak();
        let draft = draft.clone();
        window.on_remove_route_at(move |index| {
            if let Some(window) = weak.upgrade() {
                draft.remove(index as usize);
                window.set_selected(index.min(draft.row_count() as i32 - 1));
            }
        });
    }
    {
        let weak = window.as_weak();
        tray.on_open_window(move || {
            if let Some(window) = weak.upgrade() {
                show_window(&window);
            }
        });
        let weak = about.as_weak();
        tray.on_about(move || {
            if let Some(about) = weak.upgrade() {
                let _ = about.show();
            }
        });
        let weak = about.as_weak();
        window.on_about(move || {
            if let Some(about) = weak.upgrade() {
                let _ = about.show();
            }
        });
        let weak = window.as_weak();
        tray.on_exit_app(move || {
            if let Some(window) = weak.upgrade() {
                if window.get_busy() || window.get_dirty() {
                    if window.get_dirty() {
                        window.set_page(1);
                        window.set_error("Примените или отмените правки перед выходом.".into());
                    }
                    show_window(&window);
                } else {
                    let _ = slint::quit_event_loop();
                }
            }
        });
    }

    let weak = window.as_weak();
    let weak_tray = tray.as_weak();
    let action_tx = tx.clone();
    let tray_actions = RefCell::new(VecDeque::new());
    let updates = Timer::default();
    updates.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        if let (Some(window), Some(tray)) = (weak.upgrade(), weak_tray.upgrade()) {
            if check_activation() {
                show_window(&window);
            }
            if let Ok((operation, mut reply)) = reply_rx.try_recv() {
                if let Some(action) = reply.tray_action.take() {
                    tray_actions.borrow_mut().push_back(action);
                }
                apply_reply(&window, &tray, &draft, &saved_fallback, &operation, reply);
            }
            if !window.get_busy()
                && let Some(action) = tray_actions.borrow_mut().pop_front()
            {
                match action.op.as_str() {
                    "about" => tray.invoke_about(),
                    "exit" => tray.invoke_exit_app(),
                    "set_routing" | "set_direction" if window.get_dirty() => {
                        window.set_page(1);
                        window.set_error("Примените или отмените правки маршрутов.".into());
                        show_window(&window);
                    }
                    "set_routing" | "set_direction"
                        if window.get_online() && window.get_can_toggle() =>
                    {
                        dispatch(
                            &window,
                            &action_tx,
                            json!({
                                "op": action.op, "id": action.id, "enabled": action.enabled
                            }),
                        );
                    }
                    _ => {}
                }
            }
        }
    });
    let weak = window.as_weak();
    let poll_tx = tx.clone();
    let poll = Timer::default();
    poll.start(TimerMode::Repeated, Duration::from_secs(3), move || {
        if let Some(window) = weak.upgrade()
            && !window.get_busy()
            && !window.get_polling()
            && poll_tx.send(diagnostic_request(&window, "poll")).is_ok()
        {
            window.set_polling(true);
        }
    });
    tray.set_state(2);
    tray.set_status(window.get_status());
    window.show()?;
    #[cfg(windows)]
    tray.hide()?;
    #[cfg(not(windows))]
    tray.show()?;
    dispatch(&window, &tx, json!({"op":"snapshot"}));
    #[cfg(windows)]
    return slint::run_event_loop_until_quit();
    #[cfg(not(windows))]
    slint::run_event_loop()
}

fn diagnostic_request(window: &DesktopWindow, operation: &str) -> Value {
    let count = [20, 50, 100, 200]
        .get(window.get_log_size() as usize)
        .copied()
        .unwrap_or(20);
    json!({
        "op": operation, "view_log": window.get_page() == 4 && !window.get_show_traffic(),
        "log_count": count, "query": window.get_log_query().as_str(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Platform, WindowAdapter};

    struct OverviewTestPlatform;

    impl Platform for OverviewTestPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
    }

    #[test]
    fn adding_checked_site_keeps_other_draft_edits_and_skips_duplicate_rules() {
        slint::platform::set_platform(Box::new(OverviewTestPlatform)).unwrap();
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
        bind_site_rule(&window, sender);
        window.set_site_rule_host("check.example".into());
        window.invoke_add_site_rule("work".into());
        let request = receiver.try_recv().unwrap();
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
