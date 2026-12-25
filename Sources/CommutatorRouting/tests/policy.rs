use commutator_routing::{
    NetworkClaims, Path, Policy, RouteRequest, Traffic, call, dns::Resolver, network::Network,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Cases {
    rules: BTreeMap<String, Vec<String>>,
    orders: [Order; 6],
    states: [State; 4],
    decisions: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Order {
    ids: [String; 3],
    winners: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct State {
    up: bool,
    block: bool,
    reason: String,
    expected: BTreeMap<String, Option<String>>,
}

impl State {
    fn path(&self) -> Path {
        if self.up {
            Path::TunnelUp
        } else {
            Path::TunnelDown
        }
    }
}

#[test]
fn shared_addresses_require_compatible_paths_even_during_an_outage() {
    let owner = |claims: &str| {
        let reply: serde_json::Value =
            serde_json::from_str(&call("address_owner", claims)).unwrap();
        reply.get("ok").unwrap().clone()
    };
    assert_eq!(
        owner(r#"[{"rank":2,"path":"work"},{"rank":1,"path":"work"}]"#),
        1
    );
    for path in [r#""personal""#, r#""direct""#, "null"] {
        let claims = format!(r#"[{{"rank":0,"path":"work"}},{{"rank":1,"path":{path}}}]"#);
        assert_eq!(owner(&claims), "conflict");
    }
}

#[test]
fn decisions_distinguish_outages_from_unsupported_families() {
    let cases: Cases = serde_json::from_str(include_str!("policy.json")).unwrap();
    for mut example in cases.decisions {
        let expected = example.as_object_mut().unwrap().remove("expected").unwrap();
        let request: RouteRequest = serde_json::from_value(example.clone()).unwrap();
        assert_eq!(serde_json::json!(request.decide()), expected);
        let reply: serde_json::Value =
            serde_json::from_str(&call("route_decision", &example.to_string())).unwrap();
        assert_eq!(reply["ok"], expected);
    }
}

impl Cases {
    fn policy(&self, ids: &[&str], rest: &str) -> Policy {
        let fallback = ids.iter().position(|&id| id == rest);
        let mut policy = Policy::new(ids.len(), fallback);
        for (rank, &id) in ids.iter().enumerate() {
            // Policy receives only active rules. The service parks the fallback list.
            if Some(rank) == fallback {
                continue;
            }
            for rule in &self.rules[id] {
                if let Some(net) = Network::parse(rule) {
                    policy.add_network(rank, net.address, net.prefix);
                } else {
                    policy.add_domain(rank, rule.clone());
                }
            }
        }
        policy
    }
}

#[test]
fn direction_order_and_outages_match_the_windows_examples() {
    let cases: Cases = serde_json::from_str(include_str!("policy.json")).unwrap();
    let mut checked = std::collections::BTreeSet::new();
    for order in &cases.orders {
        let ids = order.ids.each_ref().map(String::as_str);
        let owner = |rank: Option<usize>| rank.map_or("none", |i| ids[i]);
        for (rest, winner) in &order.winners {
            let policy = cases.policy(&ids, rest);
            let matched = owner(policy.select(policy.match_domain("api.dev.office.test")));
            let outside = owner(policy.select(policy.match_domain("outside.test")));
            assert_eq!(matched, winner, "{ids:?} / {rest}");
            assert_eq!(outside, rest, "{ids:?} / {rest}");
            for ip in ["192.0.2.42", "2001:db8:1::42"] {
                let rank = policy.match_address(ip.parse().unwrap(), None);
                assert_eq!(owner(rank), winner, "{ids:?} / {rest} / {ip}");
            }
            for work in &cases.states {
                for personal in &cases.states {
                    for (id, expected_id) in [(matched, winner), (outside, rest)] {
                        let (path, block) = match id {
                            "work" => (work.path(), work.block),
                            "personal" => (personal.path(), personal.block),
                            "direct" | "none" => (Path::Direct, true),
                            _ => unreachable!(),
                        };
                        let (expected, reason) = match expected_id.as_str() {
                            "work" => (work.expected["work"].as_deref(), work.reason.as_str()),
                            "personal" => (
                                personal.expected["personal"].as_deref(),
                                personal.reason.as_str(),
                            ),
                            "direct" | "none" => (Some("direct"), "normal"),
                            _ => unreachable!(),
                        };
                        let resolver = match expected {
                            Some("direct") => Resolver::Network,
                            Some(_) => Resolver::Tunnel,
                            None => Resolver::None,
                        };
                        for family in [4, 6] {
                            let vpn = matches!(id, "work" | "personal");
                            let decision = RouteRequest {
                                path,
                                family,
                                block,
                                ipv6: vpn,
                                own_dns: vpn,
                            }
                            .decide();
                            let actual = match decision.traffic {
                                Traffic::Tunnel => Some(id),
                                Traffic::Direct => Some("direct"),
                                Traffic::Blocked => None,
                            };
                            assert_eq!(
                                actual, expected,
                                "{ids:?} / {rest} / {id}: {work:?} {personal:?}"
                            );
                            assert_eq!(decision.resolver, resolver);
                            assert_eq!(serde_json::json!(decision.reason), reason);
                        }
                    }
                    checked.insert((ids, rest, work.up, work.block, personal.up, personal.block));
                }
            }
        }
    }
    assert_eq!(checked.len(), 384);
}

#[test]
fn additional_directions_keep_their_priority_up_to_the_settings_limit() {
    for count in 4..=commutator_routing::settings::MAX_DIRECTIONS {
        let last = count - 1;
        let mut policy = Policy::new(count, Some(1));
        policy.add_domain(last - 1, "project.test".into());
        policy.add_domain(last, "api.project.test".into());
        policy.add_domain(last, "last.test".into());
        policy.add_network(last, "2001:db8:42::".parse().unwrap(), 48);

        assert_eq!(policy.match_domain("api.project.test"), Some(last - 1));
        assert_eq!(policy.match_domain("last.test"), Some(last));
        assert_eq!(
            policy.match_address("2001:db8:42::1".parse().unwrap(), None),
            Some(last)
        );
        assert_eq!(policy.select(policy.match_domain("outside.test")), Some(1));
    }
}

#[test]
fn list_order_wins_over_the_longer_domain_suffix() {
    let mut policy = Policy::new(3, Some(2));
    policy.add_domain(0, "office.test".into());
    policy.add_domain(1, "sub.office.test".into());

    assert_eq!(policy.match_domain("SUB.OFFICE.TEST"), Some(0));
    assert_eq!(policy.match_domain("notoffice.test"), None);
    assert_eq!(
        policy.select(policy.match_domain("notoffice.test")),
        Some(2)
    );

    let mut reordered = Policy::new(3, Some(2));
    reordered.add_domain(0, "sub.office.test".into());
    reordered.add_domain(1, "office.test".into());
    assert_eq!(reordered.match_domain("sub.office.test"), Some(0));
    assert_eq!(reordered.match_domain("other.office.test"), Some(1));
}

#[test]
fn address_uses_the_first_claim_from_a_name_or_network() {
    let address = "192.0.2.127".parse().unwrap();
    let mut policy = Policy::new(4, Some(3));
    policy.add_domain(0, "office.test".into());
    policy.add_network(1, "192.0.2.0".parse().unwrap(), 24);
    policy.add_network(2, "192.0.2.0".parse().unwrap(), 25);
    policy.add_network(2, "2001:db8::".parse().unwrap(), 32);

    assert_eq!(policy.match_address(address, None), Some(1));
    assert_eq!(policy.match_address(address, Some(2)), Some(1));
    assert_eq!(
        policy.match_address(address, policy.match_domain("office.test")),
        Some(0)
    );
    assert_eq!(
        policy.match_address("2001:db8::1".parse().unwrap(), None),
        Some(2)
    );
    assert_eq!(
        policy.select(policy.match_address("203.0.113.8".parse().unwrap(), None)),
        Some(3)
    );
    assert_eq!(Policy::new(0, None).select(None), None);
}

#[test]
fn outage_blocks_or_goes_direct_according_to_the_winning_direction() {
    assert_eq!(Path::TunnelUp.traffic(true), Traffic::Tunnel);
    assert_eq!(Path::TunnelDown.traffic(true), Traffic::Blocked);
    assert_eq!(Path::TunnelDown.traffic(false), Traffic::Direct);
    assert_eq!(Path::Direct.traffic(true), Traffic::Direct);
    assert_eq!(Path::Unavailable.traffic(false), Traffic::Blocked);
    assert_eq!(Path::Unavailable.traffic(true), Traffic::Blocked);
}

#[test]
fn a_route_is_skipped_when_an_earlier_claim_covers_its_entire_network() {
    let mut claims = NetworkClaims::default();
    assert!(claims.claim("192.0.2.10".parse().unwrap(), 32));
    assert!(claims.claim("192.0.2.0".parse().unwrap(), 24));
    assert!(!claims.claim("192.0.2.128".parse().unwrap(), 25));
    assert!(claims.claim("2001:db8::".parse().unwrap(), 32));
    assert!(!claims.claim("2001:db8:1::".parse().unwrap(), 48));
    assert!(claims.claim("198.51.100.0".parse().unwrap(), 24));
}
