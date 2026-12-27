//! What the window says about the service's data. The service sends phases, states and times;
//! the words come from here, copied from the SwiftUI window (VPNRouterApp.swift, AppModel.swift),
//! so both platforms describe the same state the same way.

use serde::Deserialize;

/// With routing off there is no expected adapter to compare with the observed one.
/// Keep mismatches and unknown interfaces visible while routing is active.
pub fn check_route(route: &str) -> &str {
    if route == "напрямую: VPN выключен"
        || (route.starts_with("интерфейс ")
            && route.ends_with(", по правилам — напрямую: VPN выключен"))
    {
        return "напрямую";
    }
    if route.ends_with(')') {
        if route.starts_with("напрямую (") {
            return "напрямую";
        }
        if route.starts_with("через «")
            && let Some(end) = route.rfind("» (")
        {
            return &route[..end + '»'.len_utf8()];
        }
    }
    route
}

/// One connection the client saw, as TrafficEntry on the Mac: data only. The words over it,
/// its tooltips and its colour come from here, copied from the SwiftUI table.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct TrafficEntry {
    pub id: String,
    /// Local time as the client formats it, and seconds since 1970 for sorting.
    pub time: String,
    pub stamp: f64,
    pub app: String,
    pub process: String,
    pub path: String,
    /// The system's own program: a macOS service, or a Windows one.
    pub system: bool,
    /// Commutator's own service.
    pub component: bool,
    /// The window's own process: the ping of servers.
    pub own_check: bool,
    pub address: String,
    pub port: String,
    pub proto: String,
    /// The name from Commutator's DNS («dns») or the address's PTR («reverse»); empty unknown.
    pub name: String,
    pub name_source: String,
    pub fake: String,
    pub planned: String,
    pub rule: String,
    pub mismatch: bool,
    /// A direction's name, «Напрямую (…)», «Чужой туннель (…)» or «Закрытый интерфейс (…)».
    pub via: String,
    /// «before_tunnel» or «before_recording»: why a direct connection need not be a rule's doing.
    pub early: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViaKind {
    Vpn,
    Direct,
    Foreign,
}

impl TrafficEntry {
    /// The service's own lookups: each route's names are asked of its own resolver.
    fn router_dns(&self) -> Option<(String, &'static str)> {
        if !self.component || self.port != "53" {
            return None;
        }
        if self.via.starts_with("Напрямую") {
            return Some((
                "DNS текущей сети".into(),
                "Коммутатор спрашивает имя у DNS вашей сети",
            ));
        }
        if self.via.starts_with("Чужой") || self.via.starts_with("Закрытый") {
            return None;
        }
        Some((
            format!("DNS «{}»", self.via),
            "Коммутатор спрашивает имя сайта у DNS этого направления через его туннель",
        ))
    }

    /// What «Добавить … в направление» and «Скопировать …» take.
    pub fn host(&self) -> &str {
        if self.name.is_empty() {
            &self.address
        } else {
            &self.name
        }
    }

    pub fn destination(&self) -> String {
        match self.router_dns() {
            Some((label, _)) => format!("{label} · {}", self.address),
            None => self.host().to_string(),
        }
    }

    /// A PTR name is shown slanted: it names the address's owner, not the site.
    pub fn reverse_name(&self) -> bool {
        self.router_dns().is_none() && self.name_source == "reverse" && !self.name.is_empty()
    }

    /// «TCP 443» after the destination.
    pub fn detail(&self) -> String {
        format!("{} {}", self.proto.to_uppercase(), self.port)
    }

    // Tooltips stay one phrase: the long story is in «Как читать».
    pub fn name_help(&self) -> &'static str {
        if let Some((_, help)) = self.router_dns() {
            return help;
        }
        match (self.name.is_empty(), self.name_source.as_str()) {
            (true, "mihomo") => "Mihomo не сообщил домен",
            (false, "mihomo") => "Имя из соединения Mihomo",
            (false, "reverse") => "Обратное имя адреса: чей сервер, а не какой сайт",
            (false, _) => "",
            (true, _) => "Имя неизвестно: DNS-запрос прошёл мимо Коммутатора",
        }
    }

    pub fn owner_help(&self) -> String {
        if self.name_source == "mihomo" {
            return if self.app == "Не определено" {
                "Нет однозначного соответствия сокету Windows"
            } else {
                "По TCP-сокету Windows"
            }
            .into();
        }
        let path = if self.path.is_empty() {
            String::new()
        } else {
            format!("\n{}", self.path)
        };
        if self.component {
            return format!("Системный компонент Коммутатора{path}");
        }
        if self.app != self.process {
            return format!("Открыл вспомогательный процесс «{}»{path}", self.process);
        }
        if self.system {
            let os = if cfg!(windows) { "Windows" } else { "macOS" };
            return format!("{} — служба {os}{path}", self.process);
        }
        format!("{}{path}", self.process)
    }

    pub fn via_label(&self) -> &str {
        if self.via.starts_with("Напрямую (") && self.via.ends_with(')') {
            "Напрямую"
        } else {
            &self.via
        }
    }

    pub fn via_help(&self) -> &'static str {
        if self.name_source == "mihomo" {
            return "По цепочке Mihomo. Внешний IP сайта отдельно не проверялся";
        }
        if self.via.starts_with("Чужой") {
            return if cfg!(windows) {
                "Интерфейс другой VPN-программы, виртуальной машины или Windows"
            } else {
                "Интерфейс другой VPN-программы, виртуальной машины или macOS"
            };
        }
        if self.via.starts_with("Закрытый") {
            return "Прежний туннель: соединение ещё не закрылось";
        }
        match self.early.as_str() {
            "before_tunnel" => {
                return "Открыто до VPN, перейдёт на туннель при переподключении приложения";
            }
            "before_recording" => return "Было открыто до начала записи",
            _ => {}
        }
        if !self.via.starts_with("Напрямую") {
            return "";
        }
        if self.own_check {
            "Проверка Коммутатора: пинг серверов идёт мимо туннеля"
        } else {
            "Напрямую по правилам, в локальную сеть или к серверу VPN"
        }
    }

    pub fn via_kind(&self) -> ViaKind {
        if self.via.starts_with("Чужой") {
            ViaKind::Foreign
        } else if self.via.starts_with("Напрямую") || self.via.starts_with("Закрытый")
        {
            ViaKind::Direct
        } else {
            ViaKind::Vpn
        }
    }

    fn matches(&self, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        // The query is already lowercase. Search the stored fields directly on
        // every keystroke and only format the special labels when necessary.
        let contains = |field: &str| {
            if field.is_ascii() {
                field
                    .as_bytes()
                    .windows(query.len())
                    .any(|part| part.eq_ignore_ascii_case(query.as_bytes()))
            } else {
                field.to_lowercase().contains(query)
            }
        };
        let destination = if self.component && self.port == "53" {
            contains(&self.destination())
        } else {
            contains(self.host())
        };
        destination
            || contains(&self.address)
            || contains(&self.app)
            || (self.app != self.process && contains(&self.process))
            || contains(&self.fake)
            || contains(&self.planned)
            || contains(&self.rule)
            || contains(&self.via)
            || if query.contains(' ') || !self.proto.is_ascii() {
                contains(&self.detail())
            } else {
                contains(&self.port) || contains(&self.proto)
            }
    }
}

/// The rows the table shows: those with the search text in a destination, address, app, process
/// or route, case ignored, sorted by a column (0 time, 1 app, 2 destination, 3 route, 4 port) or, with
/// none, in the order they came, newest first.
pub fn traffic_rows(
    entries: &[TrafficEntry],
    query: &str,
    column: i32,
    ascending: bool,
) -> Vec<usize> {
    let query = query.trim().to_lowercase();
    let mut rows: Vec<_> = (0..entries.len())
        .filter(|&i| entries[i].matches(&query))
        .collect();
    let key = |entry: &TrafficEntry| match column {
        1 => entry.app.to_lowercase(),
        2 => entry.destination().to_lowercase(),
        _ => entry.via.to_lowercase(),
    };
    match column {
        0 => rows.sort_by(|&a, &b| entries[a].stamp.total_cmp(&entries[b].stamp)),
        1..=3 => rows.sort_by_cached_key(|&i| key(&entries[i])),
        4 => rows.sort_by_key(|&i| entries[i].port.parse::<u16>().ok()),
        _ => return rows,
    }
    if !ascending {
        rows.reverse();
    }
    rows
}

/// LogText on the Mac paints these lines red.
pub fn log_line_failed(line: &str) -> bool {
    line.to_lowercase().contains("ошибк") || line.contains("ERROR")
}

/// The shown lines as the markup StyledText reads: one paragraph a line, so a copied selection
/// keeps the line breaks, failures in red. Every ASCII punctuation mark is escaped, so a log line
/// never turns into a list, a link or a tag.
pub fn log_markup(plain: &str, error: slint::Color) -> String {
    let rgb = error.as_argb_encoded() & 0xffffff;
    plain
        .split('\n')
        .map(|line| {
            let mut text = String::with_capacity(line.len() + 8);
            let mut leading = true;
            for c in line.chars() {
                // Leading spaces would start a code block, and an empty paragraph would vanish.
                if leading && (c == ' ' || c == '\t') {
                    text.push('\u{a0}');
                    continue;
                }
                leading = false;
                if c.is_ascii_punctuation() {
                    text.push('\\');
                }
                text.push(c);
            }
            if text.is_empty() {
                text.push('\u{a0}');
            }
            if log_line_failed(line) {
                format!("<font color=\"#{rgb:06x}\">{text}</font>")
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Routing as a whole. Windows also reports the unified traffic block and shutdown steps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Off,
    Starting,
    Protected,
    Degraded,
    Error,
    Blocked,
    Unconfirmed,
    Stopping,
    Cleanup,
}

impl Phase {
    /// Short: it shares a line with the main switch.
    pub fn title(self) -> &'static str {
        match self {
            Self::Off => "Выключен",
            Self::Starting => "Подключается",
            Self::Protected => "Работает",
            Self::Degraded => "Работает частично",
            Self::Blocked => "Трафик заблокирован",
            Self::Unconfirmed => "Защита не подтверждена",
            Self::Error => "Ошибка",
            Self::Stopping => "Выключается",
            Self::Cleanup => "Нужно восстановление",
        }
    }
}

/// One direction's tunnel, as macOS TunnelPhase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelPhase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

impl TunnelPhase {
    pub fn title(self) -> &'static str {
        match self {
            Self::Disconnected => "Не подключён",
            Self::Connecting => "Подключение",
            Self::Connected => "Подключён",
            Self::Reconnecting => "Переподключение",
            Self::Error => "Ошибка",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Tunnel {
    pub phase: TunnelPhase,
    /// The service is admitting a manually re-enabled route in the live plan.
    pub opening: bool,
    pub pending_routes: bool,
    /// Windows reports the applied policy separately from the saved switch.
    pub traffic: Option<String>,
    pub outcome: super::notice::Outcome,
    /// Why it failed, in the service's words.
    pub message: Option<String>,
    /// Unix seconds of the last phase change.
    pub since: Option<i64>,
}

impl Tunnel {
    pub fn opening_direction(&self) -> bool {
        self.opening
            && self.phase == TunnelPhase::Connecting
            && self.outcome == super::notice::Outcome::Unknown
    }
}

/// What a subscription's provider reports about its limits.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Quota {
    /// Unix seconds.
    pub expires_at: Option<i64>,
    pub used: Option<u64>,
    pub total: Option<u64>,
}

impl Quota {
    /// What the provider is about to cut off, if anything.
    pub fn warning(&self, clock: Clock) -> Option<String> {
        if let Some(expires) = self.expires_at {
            if expires < clock.now {
                return Some("Подписка закончилась".into());
            }
            if expires - clock.now < 3 * 86_400 {
                return Some(format!(
                    "Подписка заканчивается {}",
                    relative(expires - clock.now)
                ));
            }
        }
        if let (Some(used), Some(total)) = (self.used, self.total)
            && total > 0
            && used.saturating_mul(10) >= total.saturating_mul(9)
        {
            return Some(format!(
                "Трафика подписки осталось {}",
                bytes(total.saturating_sub(used))
            ));
        }
        None
    }
}

/// The time the service saw when it answered, in its own time zone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clock {
    pub now: i64,
    /// Seconds east of UTC.
    pub offset: i64,
}

impl Clock {
    fn local(self, time: i64) -> (i64, u32, u32, u32, u32) {
        let local = time + self.offset;
        let (year, month, day) = civil(local.div_euclid(86_400));
        let seconds = local.rem_euclid(86_400) as u32;
        (year, month, day, seconds / 3600, seconds / 60 % 60)
    }

    /// «14:05» today, «9 дек., 14:05» before.
    pub fn time(self, time: i64) -> String {
        let (year, month, day, hour, minute) = self.local(time);
        let today = self.local(self.now);
        if (year, month, day) == (today.0, today.1, today.2) {
            format!("{hour}:{minute:02}")
        } else {
            format!("{day} {}, {hour}:{minute:02}", MONTHS[month as usize - 1])
        }
    }

    /// «12 дек. 2026 г.», as SwiftUI's abbreviated date.
    pub fn date(self, time: i64) -> String {
        let (year, month, day, ..) = self.local(time);
        format!("{day} {} {year} г.", MONTHS[month as usize - 1])
    }
}

const MONTHS: [&str; 12] = [
    "янв.",
    "февр.",
    "мар.",
    "апр.",
    "мая",
    "июн.",
    "июл.",
    "авг.",
    "сент.",
    "окт.",
    "нояб.",
    "дек.",
];

/// Year, month and day of a day count from 1970-01-01 (Howard Hinnant's algorithm).
pub(super) fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// «минуту», «минуты», «минут» for 1, 2 and 5.
fn plural(count: i64, forms: [&str; 3]) -> String {
    let form = match (count % 10, count % 100) {
        (_, 11..=14) => forms[2],
        (1, _) => forms[0],
        (2..=4, _) => forms[1],
        _ => forms[2],
    };
    format!("{count} {form}")
}

/// A time ahead as the SwiftUI window names it, for the three days a warning covers.
fn relative(seconds: i64) -> String {
    match seconds {
        ..60 => format!(
            "через {}",
            plural(seconds, ["секунду", "секунды", "секунд"])
        ),
        ..3600 => format!(
            "через {}",
            plural(seconds / 60, ["минуту", "минуты", "минут"])
        ),
        ..86_400 => format!("через {}", plural(seconds / 3600, ["час", "часа", "часов"])),
        ..172_800 => "завтра".into(),
        _ => "послезавтра".into(),
    }
}

/// A file size in decimal units, as the macOS byte formatter writes it.
fn bytes(count: u64) -> String {
    if count < 1000 {
        return plural(count as i64, ["байт", "байта", "байт"]);
    }
    let units = [("КБ", 0), ("МБ", 1), ("ГБ", 2), ("ТБ", 2)];
    let mut value = count as f64;
    let mut unit = units[0];
    for candidate in units {
        value /= 1000.0;
        unit = candidate;
        if value < 1000.0 {
            break;
        }
    }
    let text = format!("{value:.*}", unit.1);
    let text = if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        &text
    };
    format!("{} {}", text.replace('.', ","), unit.0)
}

/// A direction as the overview row needs it.
pub struct Row<'a> {
    pub name: &'a str,
    pub vpn: &'a str,
    pub enabled: bool,
    pub block: bool,
    pub broken: bool,
    pub fallback: bool,
    pub tunnel: Option<&'a Tunnel>,
}

impl Row<'_> {
    fn direct(&self) -> bool {
        self.vpn == "direct"
    }

    /// A tunnel meant to be up right now, so its phase is worth a coloured dot before the
    /// subtitle: the phase, as the window names its colour.
    pub fn dot(&self, routing_on: bool) -> &'static str {
        match self.tunnel {
            Some(tunnel) if routing_on && self.enabled && !self.broken && !self.direct() => {
                match tunnel.phase {
                    TunnelPhase::Connected => "connected",
                    TunnelPhase::Connecting => "connecting",
                    TunnelPhase::Reconnecting => "reconnecting",
                    TunnelPhase::Error => "error",
                    TunnelPhase::Disconnected => "disconnected",
                }
            }
            _ => "",
        }
    }

    /// Where the traffic goes, then its state, then whether it takes the rest. The switch
    /// already says on or off.
    pub fn subtitle(&self, vpn_title: &str, routing_on: bool, clock: Clock) -> String {
        [Some(vpn_title.to_owned()), self.state(routing_on, clock)]
            .into_iter()
            .chain([self.fallback.then(|| "остальной трафик".to_owned())])
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ")
    }

    fn state(&self, routing_on: bool, clock: Clock) -> Option<String> {
        if self.enabled
            && routing_on
            && let Some(reason) = self.traffic()
        {
            return Some(reason.to_owned());
        }
        if !self.enabled || self.broken || self.direct() {
            return None;
        }
        if !routing_on {
            return Some("включится с VPN".into());
        }
        let tunnel = self.tunnel?;
        // The service says why; «Ошибка» alone sent people to the log for it.
        if tunnel.phase == TunnelPhase::Error
            && let Some(message) = &tunnel.message
        {
            return Some(message.clone());
        }
        if tunnel.phase != TunnelPhase::Connected {
            return Some(tunnel.phase.title().to_lowercase());
        }
        Some(match tunnel.since {
            Some(since) => format!("подключён с {}", clock.time(since)),
            None => tunnel.phase.title().to_lowercase(),
        })
    }

    fn traffic(&self) -> Option<&str> {
        self.tunnel?.traffic.as_deref()
    }

    /// A tunnel that failed: the row offers the log.
    pub fn shows_log(&self) -> bool {
        self.enabled
            && !self.broken
            && self
                .tunnel
                .is_some_and(|tunnel| tunnel.phase == TunnelPhase::Error)
    }
}

/// What the state means for traffic, below the connection headline.
pub fn summary(phase: Phase, running: bool, rows: &[Row], message: &str) -> String {
    // Older services can repeat the same startup detail for every route.
    if phase == Phase::Starting {
        let mut enabled = rows.iter().filter(|row| row.enabled).peekable();
        if let Some(reason) = enabled.next().and_then(Row::traffic)
            && enabled.peek().is_some()
            && enabled.all(|row| row.traffic() == Some(reason))
        {
            return format!("Все направления · {reason}");
        }
    }
    if matches!(phase, Phase::Starting | Phase::Degraded) {
        let applied = rows
            .iter()
            .filter(|row| row.enabled)
            .filter_map(|row| {
                row.traffic()
                    .map(|reason| format!("«{}»: {reason}", row.name))
            })
            .collect::<Vec<_>>();
        if !applied.is_empty() {
            return applied.join(", ");
        }
    }
    match phase {
        Phase::Off => "Трафик идёт напрямую, без VPN.".into(),
        Phase::Starting => "Ожидаем подтверждения подключения.".into(),
        Phase::Blocked => "Трафик всех направлений заблокирован до восстановления связи.".into(),
        Phase::Unconfirmed => "Неизвестно, заблокирован ли трафик вне VPN.".into(),
        Phase::Protected => match rows
            .iter()
            .find(|row| row.fallback && row.enabled && !row.direct())
        {
            Some(rest) => format!("Остальной трафик идёт через «{}».", rest.name),
            None => "Остальной трафик идёт напрямую.".into(),
        },
        Phase::Degraded => {
            let down = rows
                .iter()
                .filter(|row| {
                    row.enabled
                        && row
                            .tunnel
                            .is_some_and(|tunnel| tunnel.phase != TunnelPhase::Connected)
                })
                .map(|row| {
                    format!(
                        "«{}»: {}",
                        row.name,
                        if row.block {
                            "заблокировано"
                        } else {
                            "напрямую"
                        }
                    )
                })
                .collect::<Vec<_>>();
            if down.is_empty() {
                "Не все VPN подключены.".into()
            } else {
                format!("{} — пока VPN не подключится", down.join(", "))
            }
        }
        Phase::Error if running => "Не удалось применить правила".into(),
        Phase::Error => "Маршрутизация выключена из-за ошибки".into(),
        // Steps of the Windows service with no macOS counterpart: its own words.
        Phase::Stopping | Phase::Cleanup => message.into(),
    }
}

/// An error the user should see. A failed action is theirs to read and close; a lost service
/// stays until it is back.
#[derive(Default)]
pub struct Errors {
    action: Option<String>,
    routing: Option<String>,
    dismissed: Option<String>,
}

impl Errors {
    /// A failed action shows even when it reads like one closed before: remembered by text
    /// alone, a second try that failed the same way said nothing.
    pub fn failed(&mut self, message: String) {
        self.action = Some(message);
        self.dismissed = None;
    }

    /// Each action clears its own error when it next succeeds; polls never clear it.
    pub fn succeeded(&mut self) {
        self.action = None;
    }

    /// The service keeps reporting its error until its next successful run, so closing is
    /// remembered by text: closing one does not close the next.
    pub fn routing(&mut self, message: Option<String>) {
        self.routing = message;
    }

    fn current(&self) -> Option<&String> {
        self.action.as_ref().or(self.routing.as_ref())
    }

    pub fn dismiss(&mut self) {
        self.dismissed = self.current().cloned();
    }

    pub fn visible(&self) -> Option<&String> {
        self.current()
            .filter(|error| Some(*error) != self.dismissed.as_ref())
    }
}

/// A ping as PingRow shows it: the time, or that nothing answered.
pub fn ping_text(milliseconds: Option<i64>) -> String {
    match milliseconds {
        Some(value) if value < 1 => "<1 мс".into(),
        Some(value) => format!("{value} мс"),
        None => "нет ответа".into(),
    }
}

/// Green on the Mac below 150 ms.
pub fn ping_good(milliseconds: Option<i64>) -> bool {
    milliseconds.is_some_and(|value| value < 150)
}

/// «Направления» of a VPN: the directions that run it, or that none does.
pub fn users(names: &[&str]) -> String {
    if names.is_empty() {
        "не используется".into()
    } else {
        names
            .iter()
            .map(|name| format!("«{name}»"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A subscription as CompactSubscriptionStatus and SubscriptionAnnouncement put it.
#[derive(Debug, Default, PartialEq)]
pub struct Subscription {
    /// «Активна» from the provider's first announcement line «Подписка: active».
    pub status: String,
    /// «до 12 дек. 2026 г.» or «истекла».
    pub expiry: String,
    /// Under three days left: the expiry turns orange.
    pub expiry_soon: bool,
    /// «1,07 ГБ из 10,74 ГБ» or «1,07 ГБ, без лимита».
    pub traffic: String,
    /// The rest of the announcement.
    pub details: String,
}

impl Subscription {
    pub fn new(quota: &Quota, announce: &str, clock: Clock) -> Self {
        let mut lines = announce.lines().map(str::to_owned).collect::<Vec<_>>();
        let mut status = String::new();
        if let Some(first) = lines.first() {
            let lower = first.to_lowercase();
            for marker in ["подписка:", "subscription:"] {
                let Some(at) = lower.find(marker) else {
                    continue;
                };
                // The marker is ASCII or Cyrillic of the same length in either case.
                let value = first[at + marker.len()..].trim().to_owned();
                if !value.is_empty() {
                    status = match value.to_lowercase().as_str() {
                        "active" => "Активна".into(),
                        "inactive" => "Неактивна".into(),
                        "expired" => "Истекла".into(),
                        _ => value,
                    };
                    lines.remove(0);
                }
                break;
            }
        }
        let (expiry, expiry_soon) = quota.expires_at.map_or((String::new(), false), |at| {
            (
                if at < clock.now {
                    "истекла".into()
                } else {
                    format!("до {}", clock.date(at))
                },
                at - clock.now < 3 * 86_400,
            )
        });
        let traffic = quota.used.map_or(String::new(), |used| match quota.total {
            Some(total) if total > 0 => format!("{} из {}", bytes(used), bytes(total)),
            _ => format!("{}, без лимита", bytes(used)),
        });
        Self {
            status,
            expiry,
            expiry_soon,
            traffic,
            details: lines.join("\n").trim().to_owned(),
        }
    }
}

/// «Проверить сайт»: a real connection to the site's port 443 and the way it went.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SiteCheck {
    pub host: String,
    pub address: String,
    /// Only macOS consults the routing table when TCP fails.
    pub connected: bool,
    pub via: String,
    pub path: Option<SitePath>,
    pub milliseconds: Option<i64>,
    /// Another site also resolved to this address.
    pub shared: bool,
    /// That site's name, where the system may say it.
    pub shared_with: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SitePath {
    expected: u32,
    actual: u32,
    adapter: String,
    direction: String,
    rule: String,
    dns: String,
    dns_query: String,
}

impl SiteCheck {
    /// A successful TCP handshake with the shared TUN only proves local connectivity.
    pub fn preliminary_direction(&self) -> Option<&str> {
        let path = self.path.as_ref()?;
        (self.connected
            && !self.shared
            && path.expected == 0
            && !path.direction.is_empty()
            && (path.dns == "Mihomo" || path.rule == "Предварительный выбор"))
            .then_some(path.direction.as_str())
    }

    pub fn confirmed(&self) -> bool {
        self.connected
            && self
                .path
                .as_ref()
                .is_none_or(|path| path.actual != 0 && path.actual == path.expected)
    }

    /// The line under the field, as RouteCheckRow words it.
    pub fn line(&self) -> String {
        if self.path.is_some() && !self.connected {
            if self.address.is_empty() {
                return format!("{} — DNS не вернул адрес", self.host);
            }
            return format!(
                "{} → {} · соединение не установилось",
                self.host, self.address
            );
        }
        if !self.connected {
            return format!(
                "{} → {}: соединение не установилось. По таблице маршрутов — {}.",
                self.host,
                self.address,
                self.via.trim_end_matches('.')
            );
        }
        let time = self
            .milliseconds
            .map(|ms| format!(" · {ms} мс"))
            .unwrap_or_default();
        if let Some(path) = &self.path {
            let observed = match path.actual {
                0 => "интерфейс не определён".into(),
                index if path.adapter.is_empty() => format!("интерфейс {index}"),
                index => format!("интерфейс {index} ({})", path.adapter),
            };
            let warning = if path.expected == 0 {
                " · путь не подтверждён".into()
            } else if path.actual != path.expected {
                format!(" · ожидался интерфейс {}", path.expected)
            } else {
                String::new()
            };
            return format!(
                "{} → {} · TCP — {observed}{time}{warning}",
                self.host, self.address
            );
        }
        format!("{} → {} · {}{time}", self.host, self.address, self.via)
    }

    /// How sharing a CDN address affects the route on this platform.
    pub fn note(&self) -> String {
        if self.preliminary_direction().is_some() {
            return "Проверка видит только локальное соединение с Mihomo. Доступность сайта и фактический выход не подтверждены.".into();
        }
        if let Some(path) = &self.path {
            let mut lines = vec![format!("По правилам — {}", self.via)];
            if !path.direction.is_empty() && !self.via.contains(&format!("«{}»", path.direction))
            {
                lines.push(format!("Направление — «{}»", path.direction));
            }
            if !path.rule.is_empty() {
                lines.push(format!("Правило — {}", path.rule));
            }
            lines.push(if path.dns_query.is_empty() {
                path.dns.clone()
            } else {
                format!(
                    "{} · Последний запрос DNS с ответом — {}",
                    path.dns, path.dns_query
                )
            });
            if self.shared {
                lines.push(
                    "У нескольких сайтов общий IP. При разных путях этот адрес блокируется.".into(),
                );
            }
            return lines.join("\n");
        }
        if !self.connected || !(self.shared || !self.shared_with.is_empty()) {
            return String::new();
        }
        if self.shared_with.is_empty() {
            "У нескольких сайтов общий IP. Пока им нужны разные пути, недоступны все сайты \
             на этом адресе, даже из направления «Напрямую»."
                .into()
        } else {
            format!(
                "Этот адрес последним получил сайт {}: у сайтов общий адрес, и путь выбрал тот, \
                 чьё правило выше в списке направлений.",
                self.shared_with
            )
        }
    }
}

/// Under a direction's rules: how to write them, how many there are and, with more than one
/// direction, which wins.
pub fn rules_note(rules: &str, _directions: usize) -> String {
    rules
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count()
        .to_string()
}

/// A link pasted into the rules becomes its site as it lands. Only a paste: typed one key at a
/// time, a half-written https://… would jump about.
pub fn clean_rules(old: &str, new: &str) -> String {
    if new.chars().count() <= old.chars().count() + 1 || !new.contains("://") {
        return new.into();
    }
    new.split('\n')
        .map(|line| {
            if line.contains("://") {
                commutator_routing::rules::site(line.trim())
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    fn entry(via: &str) -> TrafficEntry {
        TrafficEntry {
            app: "Safari".into(),
            process: "Safari".into(),
            address: "17.253.144.10".into(),
            port: "443".into(),
            proto: "tcp".into(),
            via: via.into(),
            ..TrafficEntry::default()
        }
    }

    #[test]
    fn check_route_preserves_names_and_unconfirmed_paths() {
        assert_eq!(
            check_route("через «Работа (офис)» (VPN (2))"),
            "через «Работа (офис)»"
        );
        for route in [
            "интерфейс «Wi-Fi», по правилам — через «Работа»",
            "интерфейс не определён, по правилам — напрямую",
            "через чужой туннель (utun8)",
            "напрямую: VPN «Работа» недоступен (Wi-Fi)",
        ] {
            assert_eq!(check_route(route), route);
        }
    }

    #[test]
    fn traffic_search_matches_rendered_labels_and_keeps_field_boundaries() {
        let mut row = entry("Работа");
        row.name = "Mixed.Host".into();
        row.proto = "tCp".into();
        row.port = "443".into();
        let rows = [row];
        for needle in ["", "miXEd", "рАБОТа", "TCP 443", "443", "17.253"] {
            assert_eq!(traffic_rows(&rows, needle, -1, false), vec![0], "{needle}");
        }
        assert!(traffic_rows(&rows, "host17", -1, false).is_empty());
        let [mut dns] = rows;
        dns.port = "53".into();
        dns.component = true;
        assert!(dns.matches("dns «работа»"));
        assert!(!dns.matches("mixed.host"));
    }

    #[test]
    fn traffic_rows_say_what_the_mac_table_says() {
        let direct = entry("Напрямую (Ethernet)");
        assert_eq!(direct.via_kind(), ViaKind::Direct);
        assert_eq!(
            direct.via_help(),
            "Напрямую по правилам, в локальную сеть или к серверу VPN"
        );
        assert_eq!(direct.destination(), "17.253.144.10");
        assert_eq!(
            direct.name_help(),
            "Имя неизвестно: DNS-запрос прошёл мимо Коммутатора"
        );
        assert_eq!(direct.owner_help(), "Safari");

        let ping = TrafficEntry {
            own_check: true,
            ..direct.clone()
        };
        assert_eq!(
            ping.via_help(),
            "Проверка Коммутатора: пинг серверов идёт мимо туннеля"
        );

        let early = TrafficEntry {
            early: "before_tunnel".into(),
            ..direct.clone()
        };
        assert_eq!(
            early.via_help(),
            "Открыто до VPN, перейдёт на туннель при переподключении приложения"
        );
        let open = TrafficEntry {
            early: "before_recording".into(),
            ..direct.clone()
        };
        assert_eq!(open.via_help(), "Было открыто до начала записи");

        let vpn = TrafficEntry {
            name: "apple.com".into(),
            name_source: "dns".into(),
            ..entry("Работа")
        };
        assert_eq!(
            (vpn.via_kind(), vpn.via_help(), vpn.name_help()),
            (ViaKind::Vpn, "", "")
        );
        assert_eq!(
            (vpn.destination(), vpn.host()),
            ("apple.com".to_string(), "apple.com")
        );

        let reverse = TrafficEntry {
            name: "a.1e100.net".into(),
            name_source: "reverse".into(),
            ..entry("Работа")
        };
        assert!(reverse.reverse_name());
        assert_eq!(
            reverse.name_help(),
            "Обратное имя адреса: чей сервер, а не какой сайт"
        );

        assert_eq!(entry("Чужой туннель (TAP)").via_kind(), ViaKind::Foreign);
        let closed = entry("Закрытый интерфейс (10.8.0.6)");
        assert_eq!(
            (closed.via_kind(), closed.via_help()),
            (
                ViaKind::Direct,
                "Прежний туннель: соединение ещё не закрылось"
            )
        );

        let dns = TrafficEntry {
            component: true,
            port: "53".into(),
            proto: "udp".into(),
            ..entry("Работа")
        };
        assert_eq!(dns.destination(), "DNS «Работа» · 17.253.144.10");
        assert_eq!(dns.owner_help(), "Системный компонент Коммутатора");
        let network_dns = TrafficEntry {
            early: "before_tunnel".into(),
            ..TrafficEntry {
                via: "Напрямую (Ethernet)".into(),
                ..dns.clone()
            }
        };
        assert_eq!(
            network_dns.destination(),
            "DNS текущей сети · 17.253.144.10"
        );

        let helper = TrafficEntry {
            app: "Google Chrome".into(),
            process: "chrome_helper".into(),
            path: "C:\\chrome".into(),
            ..direct.clone()
        };
        assert_eq!(
            helper.owner_help(),
            "Открыл вспомогательный процесс «chrome_helper»\nC:\\chrome"
        );
        let service = TrafficEntry {
            system: true,
            app: "svchost".into(),
            process: "svchost".into(),
            ..direct
        };
        assert!(service.owner_help().starts_with("svchost — служба "));
    }

    #[test]
    fn the_log_markup_keeps_every_line_as_written_and_paints_failures() {
        let lines: Vec<String> = [
            "  1. *важно* [ссылка](https://x) <i>тег</i> # `код` \\ _",
            "Ошибка подключения",
            "",
            "tunnel ERROR 5",
            "обычная строка",
        ]
        .map(String::from)
        .to_vec();
        let markup = log_markup(&lines.join("\n"), slint::Color::from_rgb_u8(1, 2, 3));
        assert_eq!(markup.matches("#010203").count(), 2);
        assert!(
            slint::StyledText::from_markdown(&markup).is_ok(),
            "{markup}"
        );
        assert_eq!(markup.matches("<font color=").count(), 2);
        assert!(markup.starts_with("\u{a0}\u{a0}1\\. \\*важно\\* \\[ссылка\\]"));
        assert_eq!(markup.split("\n\n").count(), lines.len());
        assert_eq!(
            crate::log::selection(
                &lines,
                &Default::default(),
                " СТРОКА ",
                20,
                crate::EventFilter::All
            )
            .0,
            vec!["обычная строка".to_string()]
        );
        assert_eq!(
            crate::log::selection(&lines, &Default::default(), "", 2, crate::EventFilter::All).0,
            lines[3..].to_vec()
        );
    }

    #[test]
    fn vpn_page_lines_read_like_the_mac() {
        assert_eq!(ping_text(Some(0)), "<1 мс");
        assert_eq!(ping_text(Some(42)), "42 мс");
        assert_eq!(ping_text(None), "нет ответа");
        assert!(ping_good(Some(149)) && !ping_good(Some(150)) && !ping_good(None));
        assert_eq!(users(&[]), "не используется");
        assert_eq!(users(&["Работа", "Личный"]), "«Работа», «Личный»");

        // 9 December 2026, 14:00 at UTC+3.
        let clock = Clock {
            now: 1_796_814_000,
            offset: 3 * 3600,
        };
        let quota = Quota {
            expires_at: Some(clock.now + 2 * 86_400),
            used: Some(1_070_000_000),
            total: Some(10_740_000_000),
        };
        let lines = Subscription::new(&quota, "Подписка: active\nНовости провайдера", clock);
        assert_eq!(lines.status, "Активна");
        assert_eq!(lines.expiry, "до 11 дек. 2026 г.");
        assert!(lines.expiry_soon);
        assert_eq!(lines.traffic, "1,07 ГБ из 10,74 ГБ");
        assert_eq!(lines.details, "Новости провайдера");
        let lines = Subscription::new(
            &Quota {
                expires_at: Some(clock.now - 1),
                used: Some(5_000_000),
                total: None,
            },
            "Subscription: paused",
            clock,
        );
        assert_eq!(
            (
                lines.status.as_str(),
                lines.expiry.as_str(),
                lines.traffic.as_str()
            ),
            ("paused", "истекла", "5 МБ, без лимита")
        );
        assert_eq!(lines.details, "");
        assert_eq!(
            Subscription::new(&Quota::default(), "Просто текст", clock).details,
            "Просто текст"
        );
    }

    #[test]
    fn a_site_check_reads_like_the_mac() {
        let mut check = SiteCheck {
            host: "site.org".into(),
            address: "203.0.113.7".into(),
            connected: true,
            via: "через «Работа»".into(),
            milliseconds: Some(42),
            ..SiteCheck::default()
        };
        assert_eq!(
            check.line(),
            "site.org → 203.0.113.7 · через «Работа» · 42 мс"
        );
        assert_eq!(check.note(), "");
        check.shared_with = "cdn.example".into();
        assert!(
            check
                .note()
                .starts_with("Этот адрес последним получил сайт cdn.example:")
        );
        check.shared_with.clear();
        check.shared = true;
        assert!(check.note().contains("недоступны все сайты"));
        check.connected = false;
        assert_eq!(
            check.line(),
            "site.org → 203.0.113.7: соединение не установилось. По таблице маршрутов — через «Работа»."
        );
        assert_eq!(
            check.note(),
            "",
            "a site that did not answer shares nothing"
        );
    }

    #[test]
    fn the_rules_note_counts_nonempty_entries() {
        assert_eq!(rules_note("a.example\n\n  \n10.0.0.0/8\n", 1), "2");
        assert_eq!(rules_note("", 2), "0");
    }

    #[test]
    fn a_pasted_link_becomes_its_site_but_typing_one_is_left_alone() {
        assert_eq!(
            clean_rules("a.example", "a.example\nhttps://www.site.org/path?q=1"),
            "a.example\nwww.site.org"
        );
        assert_eq!(clean_rules("https:/", "https://"), "https://");
        assert_eq!(
            clean_rules("", "site.org\nother.org"),
            "site.org\nother.org"
        );
    }

    use super::*;

    const NOW: i64 = 1_765_288_800; // 2025-12-09 14:00:00 UTC

    #[test]
    fn connection_time_reads_like_the_mac() {
        let clock = Clock {
            now: NOW,
            offset: 3 * 3600,
        };
        assert_eq!(clock.time(NOW - 3600), "16:00");
        assert_eq!(clock.time(NOW - 2 * 86_400 + 300), "7 дек., 17:05");
    }

    #[test]
    fn subscription_warnings_count_down() {
        let clock = Clock {
            now: NOW,
            offset: 0,
        };
        let quota = |expires_at, used, total| Quota {
            expires_at,
            used,
            total,
        };
        assert_eq!(
            quota(Some(NOW - 1), None, None).warning(clock).unwrap(),
            "Подписка закончилась"
        );
        assert_eq!(
            quota(Some(NOW + 5 * 3600), None, None)
                .warning(clock)
                .unwrap(),
            "Подписка заканчивается через 5 часов"
        );
        assert_eq!(
            quota(Some(NOW + 30 * 3600), None, None)
                .warning(clock)
                .unwrap(),
            "Подписка заканчивается завтра"
        );
        assert_eq!(
            quota(Some(NOW + 4 * 86_400), None, None).warning(clock),
            None
        );
        assert_eq!(
            quota(None, Some(9_500_000_000), Some(10_000_000_000))
                .warning(clock)
                .unwrap(),
            "Трафика подписки осталось 500 МБ"
        );
        assert_eq!(
            quota(None, Some(1), Some(10_000_000_000)).warning(clock),
            None
        );
    }

    #[test]
    fn sizes_and_counts_take_russian_forms() {
        assert_eq!(bytes(1), "1 байт");
        assert_eq!(bytes(3), "3 байта");
        assert_eq!(bytes(1_250_000_000), "1,25 ГБ");
        assert_eq!(bytes(2_000_000), "2 МБ");
        assert_eq!(relative(21 * 3600), "через 21 час");
        assert_eq!(relative(12 * 60), "через 12 минут");
    }

    #[test]
    fn a_closed_error_stays_closed_until_another_failure() {
        let mut errors = Errors::default();
        errors.routing(Some("Сбой".into()));
        errors.dismiss();
        assert_eq!(errors.visible(), None);
        errors.routing(Some("Сбой".into()));
        assert_eq!(
            errors.visible(),
            None,
            "the service repeats the closed error"
        );
        errors.failed("Сбой".into());
        assert_eq!(
            errors.visible().unwrap(),
            "Сбой",
            "a new failure of the user's own"
        );
        errors.succeeded();
        assert_eq!(
            errors.visible().unwrap(),
            "Сбой",
            "the service still reports it"
        );
        errors.routing(None);
        assert_eq!(errors.visible(), None);
    }
}
