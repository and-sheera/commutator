//! The service retains the last applied plan until the operator accepts the new draft.
use super::*;
use settings::legacy::{DIRECT, PERSONAL, WORK};

const IDS: [&str; 3] = [WORK, DIRECT, PERSONAL];
const NAMES: [&str; 3] = ["Работа", "Напрямую", "Личный"];

fn role(id: &str) -> Option<usize> {
    IDS.iter().position(|v| id.eq_ignore_ascii_case(v))
}

pub(super) fn prepare(s: &mut Snapshot, w: &DesktopWindow) {
    if !s.fixed_routes && !s.routes.iter().any(|r| role(&r.id).is_some()) {
        return;
    }
    let old_protection =
        !w.get_on_windows() && s.routes.iter().any(|r| !r.block && r.vpn != "direct");
    w.set_legacy_protection(old_protection);
    for row in &mut s.routes {
        row.block = true;
    }
    let order = s
        .routes
        .iter()
        .map(|r| role(&r.id))
        .collect::<Option<Vec<_>>>();
    // Older Windows snapshots can still arrive in the saved order.
    let standard = match order.as_deref() {
        Some(roles) if w.get_on_windows() && roles.len() == IDS.len() => {
            (0..IDS.len()).all(|i| roles.contains(&i))
        }
        // On Mac a legacy OpenVPN fallback may still precede Direct.
        Some([0, 1, 2]) => true,
        Some([0, 2, 1]) => {
            let p = &s.routes[1];
            !p.enabled
                || !s.routes[2].enabled
                || s.profiles
                    .iter()
                    .any(|v| v.id == p.vpn && v.kind != "openvpn" && !v.kind.is_empty())
        }
        _ => false,
    } && role(&s.fallback) == Some(2)
        && s.routes
            .iter()
            .all(|r| (role(&r.id) == Some(1)) == (r.vpn == "direct"));
    if standard {
        s.routes.sort_by_key(|r| role(&r.id));
    }
    let pending = !standard || old_protection;
    if !w.get_dirty() {
        w.set_migrated_draft(false);
        w.set_needs_migration(pending);
    }
}

fn count(s: &str) -> usize {
    s.lines().filter(|l| !l.trim().is_empty()).count()
}

pub(super) struct Review {
    migrate: bool,
    original: Vec<Route>,
    source: Vec<Route>,
    mapping: Vec<Mapping>,
    fallback: SharedString,
}

impl Review {
    fn new(w: &DesktopWindow, incoming: Option<Vec<Route>>) -> Self {
        let original = w.get_routes().iter().collect::<Vec<_>>();
        let migrate = incoming.is_none();
        let source = incoming.unwrap_or_else(|| original.clone());
        let fallback = w.get_fallback();
        let mapping = source
            .iter()
            .map(|r| {
                let mut options = vec!["Выберите…".to_string()];
                let mut target = 0;
                if migrate {
                    options.extend(NAMES.map(String::from));
                    options.push("Пропустить".into());
                    if let Some(i) = role(&r.id)
                        && (i == 1) == (r.vpn == "direct")
                        && (i != 2 || (r.id == fallback && r.rules.trim().is_empty()))
                    {
                        target = i as i32 + 1;
                    }
                } else {
                    for (i, id) in [WORK, DIRECT].iter().enumerate() {
                        let dest = original.iter().find(|x| x.id.eq_ignore_ascii_case(id));
                        options.push(
                            dest.map_or_else(|| NAMES[i].to_string(), |x| x.name.to_string()),
                        );
                        if dest.is_some_and(|x| {
                            x.name.trim().to_lowercase() == r.name.trim().to_lowercase()
                        }) {
                            target = i as i32 + 1;
                        }
                    }
                    options.push("Пропустить".into());
                    if r.rules.trim().is_empty()
                        && original
                            .iter()
                            .any(|x| x.id == fallback && x.name == r.name)
                    {
                        target = 3;
                    }
                }
                let via = if migrate {
                    format!(
                        " · {}{}{}",
                        w.invoke_vpn_title(w.get_choices(), r.vpn.clone()),
                        if r.enabled {
                            ""
                        } else {
                            " · выключено"
                        },
                        if r.id == fallback {
                            " · остальной трафик"
                        } else {
                            ""
                        }
                    )
                } else {
                    String::new()
                };
                Mapping {
                    label: format!("{} · {} зап.{}", r.name, count(&r.rules), via).into(),
                    target,
                    choices: model(options.into_iter().map(SharedString::from)),
                }
            })
            .collect();
        Self {
            migrate,
            original,
            source,
            mapping,
            fallback,
        }
    }

    fn result(&self) -> Result<Vec<Route>, String> {
        let mut rows = if self.migrate {
            IDS.iter()
                .enumerate()
                .map(|(i, id)| Route {
                    id: (*id).into(),
                    name: NAMES[i].into(),
                    block: true,
                    ..Default::default()
                })
                .collect::<Vec<_>>()
        } else {
            self.original.clone()
        };
        let mut used = HashSet::new();
        for (src, m) in self.source.iter().zip(&self.mapping) {
            if m.target == 0 {
                return Err("Выберите назначение каждого списка или пропустите его.".into());
            }
            if m.target == if self.migrate { 4 } else { 3 } {
                continue;
            }
            let i = (m.target - 1) as usize;
            if self.migrate {
                if !used.insert(i) {
                    return Err("Для каждого направления выберите один источник. Лишние списки останутся в резервной копии.".into());
                }
                let dest = &mut rows[i];
                if role(&src.id) == Some(i) {
                    dest.name = src.name.clone();
                }
                dest.enabled = src.enabled;
                if i != 1 && src.vpn != "direct" {
                    dest.vpn = src.vpn.clone()
                }
                if i != 1 && dest.vpn.is_empty() {
                    dest.enabled = false
                }
                if i != 2 && src.id != self.fallback {
                    dest.rules = src.rules.clone()
                }
            } else {
                let Some(dest) = rows.iter_mut().find(|x| role(&x.id) == Some(i)) else {
                    return Err("Сначала завершите переход на три направления.".into());
                };
                if used.insert(i) {
                    dest.rules = src.rules.clone()
                } else if !src.rules.is_empty() {
                    dest.rules = format!("{}\n{}", dest.rules.trim_end(), src.rules)
                        .trim_start_matches('\n')
                        .into()
                }
            }
        }
        if self.migrate {
            rows[1].vpn = "direct".into();
        } else if used.is_empty() {
            return Err("Не выбран ни один список.".into());
        }
        Ok(rows)
    }

    fn refresh(&self, w: &DesktopWindow) {
        let result = self.result();
        let title = if self.migrate {
            "Переход на три направления"
        } else {
            "Вставить маршруты"
        };
        w.set_transfer_title(title.into());
        w.set_transfer_ready(result.is_ok());
        let summary = match result {
            Err(e) => e,
            Ok(rows) if self.migrate => format!(
                "Новый порядок: Работа → Напрямую → Личный. Остальной трафик — {}. Пропущенные и отложенные списки, правила «Личного» останутся в резервной копии. Проверьте профили перед применением.",
                if rows[2].enabled {
                    "через «Личный»"
                } else if (w.get_on_windows() || w.get_independent_switches())
                    && !rows[2].vpn.is_empty()
                {
                    "заблокирован"
                } else {
                    "напрямую"
                }
            ),
            Ok(rows) => format!(
                "Замена списков в черновике. {}. Профили VPN не изменятся.",
                rows.iter()
                    .zip(&self.original)
                    .filter(|(a, _)| a.id != self.fallback)
                    .map(|(a, b)| format!("{}: {} → {}", a.name, count(&b.rules), count(&a.rules)))
                    .collect::<Vec<_>>()
                    .join(" · ")
            ),
        };
        w.set_transfer_summary(summary.into());
    }
}

impl Shell {
    pub(super) fn review(&self, w: &DesktopWindow, incoming: Option<Vec<Route>>) {
        let review = Review::new(w, incoming);
        w.set_mappings(model(review.mapping.clone()));
        review.refresh(w);
        self.review.replace(Some(review));
        w.set_sheet(Sheet::Transfer);
    }
    pub(super) fn bind_review(self: &Rc<Self>, window: &DesktopWindow) {
        let (shell, weak) = (self.clone(), window.as_weak());
        window.on_review_migration(move || {
            if let Some(w) = weak.upgrade() {
                shell.review(&w, None)
            }
        });
        let (shell, weak) = (self.clone(), window.as_weak());
        window.on_map_list(move |index, target| {
            let Some(w) = weak.upgrade() else { return };
            let mut review = shell.review.borrow_mut();
            let Some(r) = review.as_mut() else { return };
            let Some(item) = r.mapping.get_mut(index as usize) else {
                return;
            };
            if target < 0 || target as usize >= item.choices.row_count() {
                return;
            }
            item.target = target;
            w.get_mappings().set_row_data(index as usize, item.clone());
            r.refresh(&w);
        });
        let (shell, weak) = (self.clone(), window.as_weak());
        window.on_accept_transfer(move || {
            let Some(w) = weak.upgrade() else { return };
            let Some(r) = shell.review.take() else { return };
            w.set_sheet(Sheet::Closed);
            if !same_routes(r.original.iter().cloned(), shell.draft.iter())
                || r.fallback != w.get_fallback()
            {
                shell.review(&w, if r.migrate { None } else { Some(r.source) });
                return;
            }
            let Ok(rows) = r.result() else { return };
            if r.migrate {
                w.set_migrated_draft(true);
                w.set_needs_migration(false);
                w.set_fallback(PERSONAL.into());
                w.set_selected(0);
            }
            shell.draft.set_vec(rows);
            w.set_dirty(true);
        });
    }
}
