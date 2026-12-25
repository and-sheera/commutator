use commutator_routing::network::{Network, layout};
use commutator_routing::rules::{self, Kind};
use commutator_routing::settings::{self, Exit, Settings, legacy};
use commutator_routing::{call, transfer, version};
use serde_json::{Value, json};

fn draft(directions: Value, fallback: Value) -> Settings {
    serde_json::from_value(json!({"directions": directions, "fallback": fallback})).unwrap()
}

#[test]
fn a_new_install_matches_the_mac() {
    let defaults = settings::defaults();
    let shape: Vec<_> = defaults
        .directions
        .iter()
        .map(|direction| {
            (
                direction.id.as_str(),
                direction.name.as_str(),
                direction.exit.clone(),
                direction.enabled,
                direction.rules.as_str(),
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            (legacy::WORK, "Работа", Exit::Unset, false, ""),
            (legacy::PERSONAL, "Личный", Exit::Unset, false, ""),
            (
                legacy::DIRECT,
                "Напрямую",
                Exit::Direct,
                true,
                ".ru\n.su\n.рф"
            ),
        ]
    );
    assert_eq!(defaults.fallback.as_deref(), Some(legacy::PERSONAL));
    assert!(!defaults.launch_at_login && !defaults.watch_traffic);
    assert!(
        defaults
            .directions
            .iter()
            .all(|direction| direction.block_when_down)
    );
    // The defaults pass the same checks a user's draft does.
    assert_eq!(settings::apply(&defaults).unwrap(), defaults);
}

#[test]
fn rules_read_sites_addresses_ranges_and_links() {
    let parsed = rules::parse(
        " Corp.Example.COM \n*.mail.example\n.РФ.\nпример.рф\n\n10.1.2.3/8\n192.0.2.7\n2001:db8::/32\n::1\nhttps://cloudflare.com/cdn-cgi/trace\nhttp://[2001:db8::5]:8080/x\nhttps://user@site.org:443/?q=1",
    )
    .unwrap();
    let shape: Vec<_> = parsed
        .iter()
        .map(|rule| {
            (
                rule.kind,
                rule.value.as_str(),
                rule.normalized.as_str(),
                rule.family,
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            (Kind::Domain, "Corp.Example.COM", "corp.example.com", None),
            (Kind::Domain, "*.mail.example", "mail.example", None),
            (Kind::Domain, ".РФ.", "xn--p1ai", None),
            (Kind::Domain, "пример.рф", "xn--e1afmkfd.xn--p1ai", None),
            (Kind::Cidr, "10.1.2.3/8", "10.0.0.0/8", Some(4)),
            (Kind::Ip, "192.0.2.7", "192.0.2.7/32", Some(4)),
            (Kind::Cidr, "2001:db8::/32", "2001:db8::/32", Some(6)),
            (Kind::Ip, "::1", "::1/128", Some(6)),
            (Kind::Domain, "cloudflare.com", "cloudflare.com", None),
            (Kind::Ip, "2001:db8::5", "2001:db8::5/128", Some(6)),
            (Kind::Domain, "site.org", "site.org", None),
        ]
    );
    assert_eq!(
        rules::canonical(&parsed[8..9]),
        "cloudflare.com",
        "a link is kept as its site"
    );
}

#[test]
fn site_rule_matches_one_host_even_in_an_unfinished_draft() {
    let check = |host: &str| {
        let request = json!({"host": host, "text": "unfinished!\n192.0.2.7/32\n2001:0DB8::7/128\n*.Пример.РФ.\n2001:db8::/64"});
        serde_json::from_str::<Value>(&call("site_rule", &request.to_string())).unwrap()
    };
    for (input, host, kind, existing) in [
        (" 192.0.2.7 ", "192.0.2.7", "ip", Some(1)),
        ("2001:db8::7", "2001:db8::7", "ip", Some(2)),
        ("Пример.рф.", "xn--e1afmkfd.xn--p1ai", "domain", Some(3)),
        ("2001:0db8:0:0::8", "2001:db8::8", "ip", None),
    ] {
        assert_eq!(
            check(input),
            json!({"ok":{"host": host, "kind": kind, "existing": existing}})
        );
    }
    for invalid in [
        "",
        "localhost",
        "1.2.3",
        "2001:::1",
        "192.0.2.7/32",
        "a.test\nb.test",
        "https://a.test",
    ] {
        assert!(check(invalid)["error"].is_string(), "{invalid}");
    }
}

#[test]
fn a_line_that_is_not_a_rule_is_named_in_the_error() {
    for line in [
        "not a site!",
        "1.2.3",
        "10.0.0.0/33",
        "under_score.example",
        "-bad.example",
        "a/b",
    ] {
        let error = rules::parse(&format!("ok.example\n{line}")).unwrap_err();
        assert!(
            error.starts_with(&format!("Не понимаю строку «{line}»")),
            "{line}: {error}"
        );
    }
    let error = rules::parse("0.0.0.0/1").unwrap_err();
    assert!(error.contains("охватывает весь интернет"), "{error}");
    assert!(rules::parse("::/0").is_err());
    assert_eq!(rules::normalize_domain("192.168.0.1"), None);
    assert_eq!(rules::normalize_domain("ru").as_deref(), Some("ru"));
}

#[test]
fn a_draft_applies_whole_or_not_at_all() {
    let work = json!({"id": "w", "name": " Работа ", "exit": {"vpn": "corp"}, "rules": "https://site.org/path?q=1\n\n10.0.0.0/8"});
    let personal = json!({"id": "p", "name": "Личный", "exit": "unset", "enabled": false, "rules": "kept, not checked"});
    let applied = settings::apply(&draft(json!([work, personal]), json!("p"))).unwrap();
    assert_eq!(applied.directions[0].name, "Работа");
    assert_eq!(applied.directions[0].rules, "site.org\n10.0.0.0/8");
    // The rest's direction applies no rules; its list waits for when it stops taking the rest.
    assert_eq!(applied.directions[1].rules, "kept, not checked");
    assert_eq!(applied.fallback.as_deref(), Some("p"));

    let mut broken = draft(json!([work, personal]), json!(null));
    assert!(
        settings::apply(&broken)
            .unwrap_err()
            .starts_with("«Личный»: Не понимаю строку «kept, not checked»")
    );
    broken.directions[1].rules.clear();
    broken.directions[1].name = "работа".into();
    assert_eq!(
        settings::apply(&broken).unwrap_err(),
        "Названия направлений должны различаться: «работа» повторяется"
    );
    broken.directions[1].name = "  ".into();
    assert_eq!(
        settings::apply(&broken).unwrap_err(),
        "У направления должно быть название"
    );

    let many = (0..501)
        .map(|i| format!("site{i}.example"))
        .collect::<Vec<_>>()
        .join("\n");
    let crowded = draft(
        json!([{"id": "w", "name": "Работа", "exit": "direct", "rules": many}]),
        json!(null),
    );
    assert_eq!(
        settings::apply(&crowded).unwrap_err(),
        "Разрешено не более 500 правил"
    );
    let unknown = draft(
        json!([{"id": "w", "name": "Работа", "exit": "direct"}]),
        json!("gone"),
    );
    assert_eq!(settings::apply(&unknown).unwrap().fallback, None);
}

fn mac_draft() -> Settings {
    draft(
        json!([
            {"id": "w", "name": "Работа", "exit": {"vpn": "corp"}, "rules": "corp.example.com\n10.0.0.0/8"},
            {"id": "d", "name": "Напрямую", "exit": "direct", "rules": ".ru\nexample.com"},
        ]),
        json!(null),
    )
}

#[test]
fn routes_survive_the_clipboard_and_reject_anything_else() {
    let draft = mac_draft();
    let exported = transfer::export(&draft).unwrap();
    assert_eq!(
        exported,
        "# Коммутатор: маршруты. Импорт — в разделе «Маршруты».\n[Работа]\ncorp.example.com\n10.0.0.0/8\n[Напрямую]\n.ru\nexample.com\n"
    );
    assert_eq!(transfer::import(&draft, &exported).unwrap(), draft);
    assert!(
        transfer::import(&draft, "просто текст из буфера")
            .unwrap_err()
            .starts_with("В буфере обмена нет маршрутов")
    );
    assert!(transfer::import(&draft, "# только комментарий\n").is_err());

    // Elsewhere, unknown directions arrive off and without a VPN.
    let elsewhere = transfer::import(&Settings::default(), &exported).unwrap();
    let names: Vec<_> = elsewhere
        .directions
        .iter()
        .map(|direction| direction.name.as_str())
        .collect();
    assert_eq!(names, ["Работа", "Напрямую"]);
    assert!(
        elsewhere
            .directions
            .iter()
            .all(|direction| !direction.enabled && direction.exit == Exit::Unset)
    );
    assert_eq!(
        elsewhere.directions[0].rules,
        "corp.example.com\n10.0.0.0/8"
    );
    let id = &elsewhere.directions[0].id;
    assert_eq!(id.len(), 36);
    assert_ne!(id, &elsewhere.directions[1].id);
}

#[test]
fn an_export_from_a_mac_with_ipv6_links_and_old_section_names_imports() {
    let mac = "# Коммутатор: маршруты. Импорт — в разделе «Маршруты».\r\n[работа]\r\ncorp.example.com\r\n2001:db8::/32\r\nhttps://wiki.corp.example/page\r\n\u{2028}[Новое]\nfd00::1\n";
    let imported = transfer::import(&mac_draft(), mac).unwrap();
    assert_eq!(
        imported.directions[0].rules,
        "corp.example.com\n2001:db8::/32\nhttps://wiki.corp.example/page"
    );
    assert_eq!(imported.directions[2].name, "Новое");

    let old = transfer::import(
        &mac_draft(),
        "[openvpn]\nnew.corp.example\n[direct]\n.ru\n.рф\n",
    )
    .unwrap();
    assert_eq!(old.directions.len(), 2);
    assert_eq!(old.directions[0].rules, "new.corp.example");
    assert_eq!(old.directions[1].rules, ".ru\n.рф");

    // A direction that is itself called "direct" keeps its name, as does one among new names.
    let mut literal = mac_draft();
    literal.directions[1].name = "Direct".into();
    let kept = transfer::import(&literal, "[direct]\nnew.example\n").unwrap();
    assert_eq!(kept.directions[1].rules, "new.example");
    let mixed =
        transfer::import(&mac_draft(), "[Работа]\na.example\n[openvpn]\nb.example\n").unwrap();
    assert_eq!(mixed.directions[2].name, "openvpn");

    let error = transfer::import(&mac_draft(), "[Работа]\nok.example\nnot a site!\n").unwrap_err();
    assert!(
        error.starts_with("«Работа»: Не понимаю строку «not a site!»"),
        "{error}"
    );
    let error = transfer::export(&draft(
        json!([{"id": "w", "name": "Работа", "exit": "direct", "rules": "[Личный]"}]),
        json!(null),
    ))
    .unwrap_err();
    assert_eq!(
        error,
        "«Работа»: исправьте строку «[Личный]» перед копированием."
    );
}

#[test]
fn lower_lanes_keep_only_what_higher_ones_leave() {
    let net = |text: &str| Network::parse(text).unwrap();
    let laid = layout(
        &[net("127.0.0.0/8"), net("10.0.0.5")],
        &[
            vec![net("10.1.0.0/16"), net("2001:db8::/32")],
            vec![
                net("10.0.0.0/14"),
                net("10.1.2.0/24"),
                net("2001:db8:1::/48"),
                net("2001:db9::/32"),
            ],
        ],
    );
    let shape: Vec<_> = laid
        .iter()
        .map(|(network, lane)| (network.to_string(), *lane))
        .collect();
    assert_eq!(
        shape,
        [
            ("10.1.0.0/16".into(), 0),
            ("2001:db8::/32".into(), 0),
            ("10.2.0.0/15".into(), 1),
            ("10.0.128.0/17".into(), 1),
            ("10.0.64.0/18".into(), 1),
            ("10.0.32.0/19".into(), 1),
            ("10.0.16.0/20".into(), 1),
            ("10.0.8.0/21".into(), 1),
            ("10.0.4.0/22".into(), 1),
            ("10.0.2.0/23".into(), 1),
            ("10.0.1.0/24".into(), 1),
            ("10.0.0.128/25".into(), 1),
            ("10.0.0.64/26".into(), 1),
            ("10.0.0.32/27".into(), 1),
            ("10.0.0.16/28".into(), 1),
            ("10.0.0.8/29".into(), 1),
            ("10.0.0.0/30".into(), 1),
            ("10.0.0.6/31".into(), 1),
            ("10.0.0.4/32".into(), 1),
            ("2001:db9::/32".into(), 1),
        ]
    );
}

#[test]
fn versions_compare_by_number() {
    assert!(version::is_newer("v1.0.10", "1.0.9"));
    assert!(version::is_newer("v2.2.1", "2.2.0.0"));
    assert!(!version::is_newer("v2.2.0", "2.2.0.0"));
    assert!(!version::is_newer("v2.2.0", "2.2"));
    assert!(!version::is_newer("1.0.9", "1.0.10"));
    assert!(!version::is_newer("v3.0.0-beta", "1.0.0"));
    assert!(!version::is_newer("v1.2.3.4.5", "1.0.0"));
}

#[test]
fn settings_from_before_directions_become_work_direct_and_personal() {
    let old = json!({
        "rules": [
            {"id": "A", "target": "corporate", "kind": "domain", "value": "corp.example", "enabled": true},
            {"id": "B", "target": "direct", "kind": "domain", "value": "bank.example", "enabled": true}
        ],
        "directRU": true, "directSU": false, "directRF": true, "useOpenVPN": false, "useAmneziaWG": true,
        "killSwitch": false, "exitEngine": "xray", "corporateDNSFallbackToCurrent": false, "launchAtLogin": true
    });
    let settings = commutator_routing::legacy::read(&old).unwrap().settings;
    let ids: Vec<_> = settings
        .directions
        .iter()
        .map(|direction| direction.id.as_str())
        .collect();
    assert_eq!(ids, [legacy::WORK, legacy::DIRECT, legacy::PERSONAL]);
    let (work, direct, personal) = (
        &settings.directions[0],
        &settings.directions[1],
        &settings.directions[2],
    );
    assert!(
        work.exit == Exit::Vpn(legacy::OPENVPN.into()) && !work.enabled && work.block_when_down
    );
    assert_eq!(work.rules, "corp.example");
    assert!(direct.exit == Exit::Direct && direct.rules == ".ru\n.рф\nbank.example");
    assert!(
        personal.exit == Exit::Vpn(legacy::XRAY.into())
            && personal.enabled
            && !personal.block_when_down
    );
    assert_eq!(settings.fallback.as_deref(), Some(legacy::PERSONAL));
    assert!(settings.launch_at_login);

    let zones = commutator_routing::legacy::read(&json!({"useOpenVPN": false, "directRU": true, "directSU": false, "directRF": false, "rules": []})).unwrap();
    let zones = zones.settings;
    assert_eq!(zones.directions[1].rules, ".ru");
    assert_eq!(
        zones.directions[2].exit,
        Exit::Vpn(legacy::AMNEZIAWG.into())
    );
}

fn read_mac(saved: &Value) -> Value {
    let response: Value =
        serde_json::from_str(&call("read_macos_settings", &saved.to_string())).unwrap();
    assert!(response["ok"].is_object(), "{response}");
    response["ok"].clone()
}

#[test]
fn mac_disabled_direct_exception_stays_out_of_the_active_list() {
    let mut saved = json!({"directions": [
        {"id": legacy::DIRECT.to_uppercase(), "name": "Напрямую", "path": {"direct": {}},
         "rules": [{"value": "public.work.test"}, {"value": "private.work.test", "enabled": false},
                   {"value": "bank.test", "enabled": true}]},
        {"id": legacy::WORK, "name": "Работа", "path": {"vpn": {"_0": legacy::OPENVPN}},
         "rules": [{"value": "work.test"}]}
    ]});
    let result = read_mac(&saved);
    let direct = &result["directions"][0];
    assert_eq!(direct["id"], legacy::DIRECT);
    assert_eq!(direct["rules"], "public.work.test\nbank.test");
    assert_eq!(
        result["saved_rules"][legacy::DIRECT],
        json!([
            {"value": "public.work.test", "enabled": true},
            {"value": "private.work.test", "enabled": false},
            {"value": "bank.test", "enabled": true}
        ])
    );
    // Mirror the Mac's write of the full list and classify only the active
    // text, using the same domain matcher as RuleSet.
    saved["directions"][0]["rules"] = result["saved_rules"][legacy::DIRECT].clone();
    let restored = read_mac(&saved);
    assert_eq!(restored, result);
    let winner = |settings: &Value, domain: &str| {
        let mut policy = commutator_routing::Policy::new(2, None);
        for (rank, route) in settings["directions"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            for rule in rules::parse(route["rules"].as_str().unwrap()).unwrap() {
                policy.add_domain(rank, rule.normalized);
            }
        }
        policy.match_domain(domain)
    };
    assert_eq!(winner(&restored, "private.work.test"), Some(1));
    assert_eq!(winner(&restored, "public.work.test"), Some(0));
    saved["directions"][0]["rules"][1]["enabled"] = json!(true);
    let enabled = read_mac(&saved);
    assert_eq!(winner(&enabled, "private.work.test"), Some(0));
    assert!(enabled.get("saved_rules").is_none());
}

#[test]
fn mac_pre_direction_switches_stay_with_their_rules_after_zones_and_grouping() {
    let result = read_mac(&json!({
        "directRU": true, "directSU": false, "directRF": true,
        "useOpenVPN": false, "useAmneziaWG": true, "killSwitch": false,
        "rules": [
            {"target": "corporate", "value": "corp.test", "enabled": false},
            {"target": "direct", "value": "private.test", "enabled": false},
            {"target": "corporate", "value": "10.0.0.0/8"},
            {"target": "direct", "value": "public.test"},
            {"target": "direct", "value": "2001:db8::/32", "enabled": false}
        ]
    }));
    let directions = result["directions"].as_array().unwrap();
    assert_eq!(
        directions
            .iter()
            .map(|d| d["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [legacy::WORK, legacy::DIRECT, legacy::PERSONAL]
    );
    assert_eq!(directions[0]["enabled"], false);
    assert_eq!(directions[0]["rules"], "10.0.0.0/8");
    assert_eq!(directions[1]["enabled"], true);
    assert_eq!(directions[1]["rules"], ".ru\n.рф\npublic.test");
    assert_eq!(directions[2]["exit"]["vpn"], legacy::AMNEZIAWG);
    assert_eq!(directions[2]["enabled"], true);
    assert_eq!(directions[2]["block_when_down"], false);
    assert_eq!(result["fallback"], legacy::PERSONAL);
    assert_eq!(
        result["saved_rules"][legacy::WORK],
        json!([
            {"value": "corp.test", "enabled": false}, {"value": "10.0.0.0/8", "enabled": true}
        ])
    );
    assert_eq!(
        result["saved_rules"][legacy::DIRECT],
        json!([
            {"value": ".ru", "enabled": true}, {"value": ".рф", "enabled": true},
            {"value": "private.test", "enabled": false}, {"value": "public.test", "enabled": true},
            {"value": "2001:db8::/32", "enabled": false}
        ])
    );
}

#[test]
fn mac_switches_do_not_change_windows_drafts() {
    let input = json!({"directions": [
        {"id":"work", "name":"Работа", "exit":{"vpn":"work.ovpn"}, "enabled":false,
         "block_when_down":true, "rules":"work.test\n10.0.0.0/8"},
        {"id":"direct", "name":"Напрямую", "exit":"direct", "enabled":true,
         "block_when_down":false, "rules":"bank.test"}
    ], "fallback":null, "launch_at_login":false, "watch_traffic":false});
    let output: Value = serde_json::from_str(&call("apply_draft", &input.to_string())).unwrap();
    assert_eq!(output["ok"], input);
}

#[test]
fn saved_mac_directions_keep_ids_order_and_rules() {
    let saved = json!({
        "directions": [
            {"id": "C0DE0000-0000-4000-8000-000000000011", "name": "Работа", "path": {"vpn": {"_0": "C0DE0000-0000-4000-8000-000000000001"}},
             "rules": [{"id": "X", "kind": "domain", "value": "corp.example", "enabled": true},
                       {"id": "Y", "kind": "cidr", "value": "10.0.0.0/8", "enabled": true}],
             "enabled": true, "blockWhenDown": false},
            {"id": "9E1A5B8C-1111-4222-8333-444455556666", "name": "AI", "path": {"unset": {}}, "rules": [], "enabled": false,
             "blockWhenDown": true, "server": {"name": "NL", "host": "nl.example"}},
            {"id": "C0DE0000-0000-4000-8000-000000000012", "name": "Напрямую", "path": {"direct": {}},
             "rules": [{"id": "Z", "kind": "domain", "value": ".ru", "enabled": true}], "enabled": true, "blockWhenDown": true}
        ],
        "defaultDirection": "9E1A5B8C-1111-4222-8333-444455556666",
        "launchAtLogin": false, "watchTraffic": true, "subscriptionUserAgent": "Agent/1"
    });
    let settings = commutator_routing::legacy::read(&saved).unwrap().settings;
    let shape: Vec<_> = settings
        .directions
        .iter()
        .map(|direction| {
            (
                direction.id.as_str(),
                direction.exit.clone(),
                direction.rules.as_str(),
                direction.block_when_down,
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            (
                legacy::WORK,
                Exit::Vpn(legacy::OPENVPN.into()),
                "corp.example\n10.0.0.0/8",
                false
            ),
            (
                "9e1a5b8c-1111-4222-8333-444455556666",
                Exit::Unset,
                "",
                true
            ),
            (legacy::DIRECT, Exit::Direct, ".ru", true),
        ]
    );
    assert_eq!(
        settings.directions[1].server,
        Some(json!({"name": "NL", "host": "nl.example"}))
    );
    assert_eq!(
        settings.fallback.as_deref(),
        Some("9e1a5b8c-1111-4222-8333-444455556666")
    );
    assert!(settings.watch_traffic);
    assert_eq!(settings.subscription_user_agent.as_deref(), Some("Agent/1"));
}

#[test]
fn every_platform_calls_the_core_with_json() {
    let reply: Value = serde_json::from_str(&call("defaults", "")).unwrap();
    assert_eq!(reply["ok"]["fallback"], legacy::PERSONAL);
    assert_eq!(reply["ok"]["directions"][2]["exit"], "direct");

    let reply: Value =
        serde_json::from_str(&call("parse_rules", r#"{"text":"https://пример.рф/x"}"#)).unwrap();
    assert_eq!(
        reply["ok"][0],
        json!({"kind": "domain", "value": "пример.рф", "normalized": "xn--e1afmkfd.xn--p1ai"})
    );

    let reply: Value = serde_json::from_str(&call(
        "apply_draft",
        r#"{"directions":[{"id":"w","name":"","exit":"direct"}]}"#,
    ))
    .unwrap();
    assert_eq!(
        reply,
        json!({"error": "У направления должно быть название"})
    );

    let reply: Value = serde_json::from_str(&call(
        "layout_networks",
        r#"{"exceptions":["10.0.0.0/9"],"lanes":[["10.0.0.0/8"]]}"#,
    ))
    .unwrap();
    assert_eq!(reply["ok"], json!([{"network": "10.128.0.0/9", "lane": 0}]));

    let reply: Value = serde_json::from_str(&call(
        "version_newer",
        r#"{"candidate":"v1.2.0","installed":"1.1.9.0"}"#,
    ))
    .unwrap();
    assert_eq!(reply["ok"], true);
    for (operation, input) in [
        ("no_such_operation", "{}"),
        ("parse_rules", "{not json"),
        ("parse_rules", "{}"),
    ] {
        let reply: Value = serde_json::from_str(&call(operation, input)).unwrap();
        assert!(reply["error"].is_string(), "{operation} {input}");
    }
}
