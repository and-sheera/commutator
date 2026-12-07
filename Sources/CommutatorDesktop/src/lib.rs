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
    profile_name_supported: bool,
    #[serde(default)]
    foreign_check: String,
    #[serde(default)]
    domestic_check: String,
    #[serde(default)]
    site_check: String,
    #[serde(default)]
    traffic_supported: bool,
    #[serde(default)]
    watching_traffic: bool,
    #[serde(default)]
    traffic: String,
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

#[derive(Default, Deserialize)]
pub struct Reply {
    state: Option<Snapshot>,
    error: Option<String>,
    diagnostics: Option<String>,
    draft: Option<Draft>,
    assignment: Option<Assignment>,
    #[serde(default)]
    unavailable: bool,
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
        window.set_profile_name_supported(state.profile_name_supported);
        window.set_foreign_check(state.foreign_check.into());
        window.set_domestic_check(state.domestic_check.into());
        window.set_site_check(state.site_check.into());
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
        window.set_diagnostics(diagnostics.into());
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
    let tray = Tray::new()?;
    let about = AboutWindow::new()?;
    let draft = Rc::new(VecModel::<Route>::default());
    let saved_fallback = Rc::new(std::cell::RefCell::new(SharedString::default()));
    window.set_routes(draft.clone().into());
    window.set_route_names(
        Rc::new(slint::MapModel::new(draft.clone(), |row: Route| {
            StandardListViewItem::from(row.name)
        }))
        .into(),
    );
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
        on_check_site,
        |site| json!({"op":"check_site","text":site.as_str()})
    );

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
    let updates = Timer::default();
    updates.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        if let (Some(window), Some(tray)) = (weak.upgrade(), weak_tray.upgrade()) {
            if check_activation() {
                show_window(&window);
            }
            if let Ok((operation, reply)) = reply_rx.try_recv() {
                apply_reply(&window, &tray, &draft, &saved_fallback, &operation, reply);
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
    tray.show()?;
    dispatch(&window, &tx, json!({"op":"snapshot"}));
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
