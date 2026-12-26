//! Offline content. The catalogue never reads the user's profiles, routes or connection history.
use super::{DesktopWindow, HelpArticle};
use slint::{ModelRc, VecModel};

pub const PAGE: i32 = 5;

struct Topic {
    id: &'static str,
    page: i32,
    title: &'static str,
    intro: &'static str,
    steps: &'static [&'static str],
    note: &'static str,
    keywords: &'static str,
}

const TOPICS: [Topic; 5] = [
    Topic {
        id: "interface",
        page: 0,
        title: "Обзор интерфейса",
        intro: "Переключатель VPN внизу боковой панели управляет всеми направлениями. Рядом видно текущее состояние подключения.",
        steps: &[
            "В разделе «VPN» добавьте профиль. Если профилей несколько, рядом с каждым видно, какое направление его использует.",
            "В «Маршрутах» выберите направление, укажите VPN и добавьте сайты или сети. Нажмите «Применить».",
            "Включите VPN в боковой панели. На странице «Обзор» проверьте состояние направлений. В поле «Сайт или IP-адрес» можно проверить путь конкретного сайта.",
            "Если сайт не открывается, зайдите в «Диагностику». В «Трафике» найдите соединение, а в «Журнале» раскройте событие, чтобы узнать подробности.",
            "В разделе «Общие» настройте запуск приложения и автоматическую проверку подключения.",
        ],
        note: "Для направления «Напрямую» профиль VPN не нужен. Сайты из его списка открываются через обычное подключение.",
        keywords: "меню разделы навигация переключатель состояние щит журнал диагностика настройки",
    },
    Topic {
        id: "import",
        page: 2,
        title: "Как добавить VPN",
        intro: "Подготовьте профиль от администратора или провайдера VPN.",
        steps: &[
            "На странице «VPN» нажмите «Добавить VPN…». Если профили уже есть, откройте меню «…» в заголовке страницы.",
            "Перетащите файл .ovpn для OpenVPN или .conf для WireGuard и AmneziaWG. Можно вставить ссылку или адрес подписки Xray.",
            "При необходимости введите данные входа OpenVPN. Их можно указать позже в карточке профиля.",
        ],
        note: "OpenVPN назначается свободной «Работе», другие типы VPN — свободному «Личному». Если место занято, выберите профиль в «Маршрутах» сами.",
        keywords: "импорт профиль настройка логин пароль ключ сервер подписка файл vless",
    },
    Topic {
        id: "rule",
        page: 1,
        title: "Как добавить сайт в «Работу»",
        intro: "Например, для рабочей вики нужен офисный VPN. Добавьте её адрес в правила «Работы».",
        steps: &[
            "В «Маршрутах» выберите «Работа». Проверьте, что направление включено и выбран рабочий VPN.",
            "В поле «Сайты и сети» добавьте адрес с новой строки. Вместо wiki.example укажите свой сайт.",
            "Нажмите «Применить». На «Обзоре» проверьте путь сайта.",
        ],
        note: "",
        keywords: "домен формат список правила подсеть диапазон IP поддомены CIDR",
    },
    Topic {
        id: "site",
        page: 0,
        title: "Как проверить путь сайта",
        intro: "Проверка сайта открывает соединение с указанным адресом и показывает направление по действующим правилам.",
        steps: &[
            "На «Обзоре» найдите раздел «Проверка подключения».",
            "Введите домен или IP-адрес. Нажмите «Проверить сайт».",
            "Если результат неожиданный, сверьте списки в «Маршрутах». Открытые соединения можно найти в «Диагностика» → «Трафик».",
        ],
        note: "Страна и IP в двух колонках относятся к проверочным сервисам. Путь конкретного сайта проверяйте отдельно.",
        keywords: "адрес маршрут соединение сайт геолокация страна IP автопроверка внешний какие сервисы видят мой IP провайдер Cloudflare whatismyip.ru curlmyip.ru ipinfo.io",
    },
    Topic {
        id: "routing",
        page: 1,
        title: "Как работают правила",
        intro: "Коммутатор проверяет включённые направления сверху вниз. Трафик идёт через первое подходящее направление. Если совпадений нет, действует направление для остального трафика.",
        steps: &[],
        note: "",
        keywords: "как направления узнают адреса и сети что обходит правила для сайтов домены OpenVPN DNS DoH HTTPS браузер IP CDN частный узел iCloud Private Relay кеш Mihomo",
    },
];

impl From<&Topic> for HelpArticle {
    fn from(t: &Topic) -> Self {
        Self {
            id: t.id.into(),
            page: t.page,
            title: t.title.into(),
            intro: t.intro.into(),
            steps: ModelRc::new(VecModel::from_iter(t.steps.iter().map(|s| (*s).into()))),
            note: t.note.into(),
        }
    }
}

fn normalize(value: &str) -> String {
    value.to_lowercase().replace('ё', "е")
}

pub fn bind(window: &DesktopWindow) {
    window.on_help_topics(|query| {
        let query = normalize(&query);
        ModelRc::new(VecModel::from_iter(
            TOPICS
                .iter()
                .filter(|t| {
                    if query.is_empty() {
                        return true;
                    }
                    let text = normalize(
                        &[t.title, t.intro, &t.steps.join(" "), t.note, t.keywords].join(" "),
                    );
                    query.split_whitespace().all(|word| text.contains(word))
                })
                .map(HelpArticle::from),
        ))
    });
    window.on_help_article(|id| {
        TOPICS
            .iter()
            .find(|t| t.id == id.as_str())
            .map(HelpArticle::from)
            .unwrap_or_default()
    });
}
