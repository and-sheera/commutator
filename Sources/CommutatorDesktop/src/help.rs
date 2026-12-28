//! Offline instructions. The search index uses the same text as the expanded answers.
use super::{DesktopWindow, HelpArticle, HelpContext};
use slint::{ModelRc, VecModel};

pub const PAGE: i32 = 5;

struct Topic {
    id: &'static str,
    page: i32,
    title: &'static str,
    lines: &'static [&'static str],
    note: &'static str,
    keywords: &'static str,
}

fn topics(context: HelpContext) -> [Topic; 5] {
    let dns = if context.minimal_vpn {
        "DNS обслуживает Mihomo. Защита от утечек отключена."
    } else if context.shared_protection {
        "Mihomo различает сайты с общим IP по доменным именам. Если DNS внутри VPN не отвечает, запрос не уходит напрямую."
    } else if context.protection_unknown {
        "Служба не сообщает, как обрабатываются запросы DNS при обрыве VPN."
    } else if context.windows {
        "Запросы DNS для VPN идут через его туннель. Если путь не подтверждён, запрос завершится ошибкой."
    } else {
        "Если у VPN нет своего DNS, Коммутатор использует DNS текущей сети."
    };

    [
        Topic {
            id: "import",
            page: 2,
            title: "Как добавить и включить VPN",
            lines: &[
                "В разделе «VPN» нажмите «Добавить VPN…».",
                "Выберите файл .ovpn или .conf. Для сервера или подписки Xray вставьте ссылку и нажмите «Добавить».",
                "Если профиль без направления, выберите его в «Маршрутах» и нажмите «Применить». Включите VPN внизу боковой панели.",
            ],
            note: "Логин и пароль OpenVPN можно указать в карточке профиля.",
            keywords: "импорт профиль ключ OpenVPN WireGuard AmneziaWG Xray vless happ переключатель отключить",
        },
        Topic {
            id: "rule",
            page: 1,
            title: "Как добавить сайт или сеть",
            lines: &[
                "В «Маршрутах» включите «Работу» для рабочего VPN или «Напрямую» для доступа без VPN.",
                "В поле «Сайты и сети» пишите по одному адресу в строке. Для сайта с поддоменами подойдёт wiki.example, для устройства — 192.168.1.10, для сети — 10.0.0.0/8.",
                "Нажмите «Применить». На «Обзоре» введите адрес и нажмите «Проверить сайт».",
            ],
            note: "Можно вставить ссылку целиком. В списке останется только доменное имя.",
            keywords: "правило правила работа маршрут формат запись диапазон IP подсеть CIDR",
        },
        Topic {
            id: "routing",
            page: 1,
            title: "Как работают правила",
            lines: &[
                "Сначала Коммутатор сверяет адрес со списком «Работы», затем со списком «Напрямую». Действует первое совпадение. Остальной трафик идёт через «Личный».",
                "Сети и домены от сервера OpenVPN добавляются автоматически. Чтобы увидеть их, раскройте «Данные OpenVPN» в карточке VPN.",
                "Если отдельный OpenVPN «Работы» выключен или потерял связь, рабочие правила временно пропускаются. Сайты и запросы DNS могут идти через «Личный» или напрямую.",
            ],
            note: dns,
            keywords: "порядок приоритет маршрутизация исключения DNS CDN",
        },
        Topic {
            id: "site",
            page: 0,
            title: "Как проверить подключение и маршрут сайта",
            lines: &[
                "Нажмите «Проверить» на «Обзоре», чтобы узнать, какой IP видят проверочные сервисы.",
                "Чтобы узнать направление для сайта, введите домен или IP и нажмите «Проверить сайт».",
                "Отключить автопроверку при активном VPN можно в «Общих».",
            ],
            note: "При прямом выходе сервисы видят ваш обычный IP. Адрес проверяют Cloudflare и whatismyip.ru, резервный сервис — curlmyip.ru. Страну, город и провайдера определяет ipinfo.io.",
            keywords: "сервис видит мой IP геолокация маршрут автопроверка внешний страна",
        },
        Topic {
            id: "trouble",
            page: 4,
            title: "Что делать, если сайт не открывается",
            lines: &[
                "На «Обзоре» проверьте, включено ли нужное направление. Если меняли правила, перезапустите браузер.",
                "В «Диагностике» откройте «Трафик» и включите «Записывать соединения». Откройте сайт снова и проверьте его направление в списке.",
                "В «Журнале» раскройте событие за это время, чтобы узнать подробности ошибки.",
                "В режиме Mihomo откройте «Диагностика» → «Монитор» и включите «Мониторинг». При сворачивании окна или выходе из «Диагностики» замеры скорости приостанавливаются.",
            ],
            note: if context.windows {
                "Если правило для сайта не срабатывает, проверьте настройки безопасного DNS (DoH) в браузере."
            } else {
                "Если правило для сайта не срабатывает, проверьте безопасный DNS (DoH) в браузере и «Частный узел iCloud» (Private Relay)."
            },
            keywords: "диагностика ошибка сбой журнал проблемы не работает кеш соединение DNS HTTPS монитор скорость график",
        },
    ]
}

fn normalize(value: &str) -> String {
    value.to_lowercase().replace('ё', "е")
}

pub fn bind(window: &DesktopWindow) {
    window.on_help_topics(|query, context| {
        let query = normalize(&query);
        let matches = topics(context).into_iter().filter(|t| {
            if query.is_empty() {
                return true;
            }
            let text = normalize(&[t.title, &t.lines.join(" "), t.note, t.keywords].join(" "));
            query.split_whitespace().all(|word| text.contains(word))
        });
        ModelRc::new(VecModel::from_iter(matches.map(|t| HelpArticle {
            id: t.id.into(),
            page: t.page,
            title: t.title.into(),
            lines: ModelRc::new(VecModel::from_iter(t.lines.iter().map(|s| (*s).into()))),
            note: t.note.into(),
        })))
    });
}
