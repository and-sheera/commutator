use commutator_routing::{NetworkClaims, Path, Policy, Traffic};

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
