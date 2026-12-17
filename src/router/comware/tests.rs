use super::*;

fn scope(vpn_instance: Option<&str>, family: ComwareFamily) -> ComwareScope {
    ComwareScope {
        vpn_instance: vpn_instance.map(str::to_owned),
        family,
    }
}

#[test]
fn detects_software_major_without_confusing_release_numbers() {
    assert_eq!(
        detect_version("H3C Comware Software, Version 7.1.075, Release 8260P22").unwrap(),
        ComwareVersion::V7
    );
    assert_eq!(
        detect_version("HP Comware Platform Software\r\nComware Software, Version 8.1.005")
            .unwrap(),
        ComwareVersion::V8
    );
    for banner in [
        "Other Software, Version 8.1",
        "Copyright Comware\nSystem image version: 8.1",
        "H3C Comware Software, Version 9.1",
        "H3C Comware Software, Version 5.20, Release 8000",
    ] {
        assert!(detect_version(banner).is_err(), "{banner}");
    }
}

#[test]
fn discovers_vpn_instances_even_without_peers_and_checks_reported_count() {
    let output = "Total VPN-Instances configured : 2\n\
        VPN-Instance Name     RD         Address family      Create time\n\
        Blue                  65000:1    IPv4                2024/01/01 00:00:00\n\
        IdleVPN               <not set>  IPv6                2024/01/01 00:00:00\n";
    assert_eq!(
        parse_vpn_instances(output).unwrap(),
        [
            scope(Some("Blue"), ComwareFamily::Ipv4),
            scope(Some("IdleVPN"), ComwareFamily::Ipv6)
        ]
    );
    let continuation = concat!(
        "Total VPN-Instances configured: 1\n",
        "  VPN-Instance Name   RD      Address family   Create time\n",
        "  Blue                1:1     IPv4             2024/01/01 00:00:00\n",
        "                      1:2     IPv6             2024/01/01 00:00:00\n",
    );
    assert_eq!(
        parse_vpn_instances(continuation).unwrap(),
        [
            scope(Some("Blue"), ComwareFamily::Ipv4),
            scope(Some("Blue"), ComwareFamily::Ipv6)
        ]
    );
    let old = concat!(
        "Total VPN-Instances configured: 1\n",
        "  VPN-Instance Name                 RD          Create time\n",
        "  long-vpn-instance-name-12345678 1:1         2024/01/01 00:00:00\n",
    );
    assert_eq!(
        parse_vpn_instances(old).unwrap(),
        FAMILIES.map(|family| scope(Some("long-vpn-instance-name-12345678"), family))
    );
    assert!(parse_vpn_instances("Total VPN-Instances configured: 0")
        .unwrap()
        .is_empty());
    assert!(parse_vpn_instances(&output.replace("configured : 2", "configured : 3")).is_err());
    assert!(parse_vpn_instances("% Unrecognized command found at '^' position.").is_err());
}

#[test]
fn overlapping_peer_addresses_keep_vpn_and_nlri_family() {
    let body = "BGP local router ID: 192.0.2.1\nLocal AS number: 65000\n\
        Total number of peers: 1       Peers in established state: 1\n\
        Peer                 AS    MsgRcvd MsgSent OutQ PrefRcv Up/Down State\n\
        *2001:db8::2         1.10  20      30      0    3       00:10:34 Established";
    let public = scope(None, ComwareFamily::Ipv4);
    let blue = scope(Some("Blue"), ComwareFamily::Ipv4);
    let red = scope(Some("Red"), ComwareFamily::Ipv6);
    let a = parse_peers(body, &public).unwrap().peers.remove(0);
    let b = parse_peers(&format!("VPN instance: Blue\n{body}"), &blue)
        .unwrap()
        .peers
        .remove(0);
    let c = parse_peers(&format!("VPN instance: Red\n{body}"), &red)
        .unwrap()
        .peers
        .remove(0);
    assert_ne!(a.identity(), b.identity());
    assert_ne!(b.identity(), c.identity());
    assert_eq!(b.neighbor_ip, "2001:db8::2");
    assert_eq!(b.remote_as, Some(65546));
    assert_eq!(b.prefixes_received, Some(3));
    assert_eq!(b.state, BgpState::Established);
    assert!(parse_peers(&format!("VPN instance: Red\n{body}"), &blue).is_err());
    assert_eq!(
        peer_route_command(&b.identity(), PeerRouteDirection::Received).unwrap(),
        "display bgp routing-table ipv4 unicast vpn-instance Blue peer 2001:db8::2 received-routes"
    );
    assert_eq!(
        peer_route_command(&c.identity(), PeerRouteDirection::Advertised).unwrap(),
        "display bgp routing-table ipv6 unicast vpn-instance Red peer 2001:db8::2 advertised-routes"
    );
    let key = PeerKey::Comware {
        scope: scope(Some("Blue|include"), ComwareFamily::Ipv4),
        address: "192.0.2.2".parse().unwrap(),
    };
    assert!(peer_route_command(&key, PeerRouteDirection::Received).is_err());
    assert!(parse_peers("% Unrecognized command found at '^' position.", &blue).is_err());
}

#[test]
fn parses_ipv4_columns_and_alternate_paths_without_conflating_preferences() {
    let blue = scope(Some("Blue"), ComwareFamily::Ipv4);
    let raw = format!(
        "Total number of routes: 2\n\
         {:5}{:<19}{:<16}{:<11}{:<11}{:<8}Path/Ogn\n\
         {:5}{:<19}{:<16}{:<11}{:<11}{:<8}65010i\n\
         {:5}{:<19}{:<16}{:<11}{:<11}{:<8}65020 1.10?\n",
        "",
        "Network",
        "NextHop",
        "MED",
        "LocPrf",
        "PrefVal",
        "* >e",
        "192.0.2.0/24",
        "192.0.2.1",
        "",
        "",
        "0",
        "*  e",
        "",
        "192.0.2.2",
        "42",
        "100",
        "0",
    );
    let routes = parse_routes(&raw, &blue).unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].network, "192.0.2.0/24");
    assert_eq!(routes[0].metric, None);
    assert_eq!(routes[0].local_pref, None);
    assert_eq!(routes[0].origin, Some(RouteOrigin::Igp));
    assert_eq!(routes[0].as_path, Some(vec![65010]));
    assert_eq!(routes[0].scope.as_ref(), Some(&blue));
    assert_eq!(routes[1].network, routes[0].network);
    assert_eq!(routes[1].metric, Some(42));
    assert_eq!(routes[1].local_pref, Some(100));
    assert_eq!(routes[1].as_path, Some(vec![65020, 65546]));
    assert_eq!(routes[1].weight, None);
}

#[test]
fn parses_ipv6_route_blocks_and_distinguishes_empty_from_cli_errors() {
    let red = scope(Some("Red"), ComwareFamily::Ipv6);
    let routes = parse_routes(
        "Total number of routes: 1\n\
         * >e Network : 2001:db8::               PrefixLen : 64\n\
         NextHop : ::FFFF:192.0.2.1               LocPrf    :\n\
         PrefVal : 0                              OutLabel  : NULL\n\
         MED     : 0\n\
         Path/Ogn: 65000 65001... i",
        &red,
    )
    .unwrap();
    assert_eq!(routes[0].network, "2001:db8::/64");
    assert_eq!(routes[0].metric, Some(0));
    assert_eq!(routes[0].local_pref, None);
    assert_eq!(routes[0].as_path, None);
    assert_eq!(routes[0].as_path_raw.as_deref(), Some("65000 65001..."));
    assert!(parse_routes("Total number of routes: 0", &red)
        .unwrap()
        .is_empty());
    assert!(parse_routes("Total number of routes: 1", &red).is_err());
    assert!(parse_routes("% Unrecognized command found at '^' position.", &red).is_err());
}

#[test]
fn ipv4_as_path_can_wrap_at_start_of_line() {
    let output = format!(
        "Total number of routes: 1\n{:5}{:<19}{:<16}{:<11}{:<11}{:<8}Path/Ogn\n{:5}{:<19}{:<16}{:<11}{:<11}{:<8}65001\n 65002 65003... i",
        "", "Network", "NextHop", "MED", "LocPrf", "PrefVal",
        "* >e", "192.0.2.0", "192.0.2.1", "0", "100", "0",
    );
    let routes = parse_routes(&output, &scope(None, ComwareFamily::Ipv4)).unwrap();
    assert_eq!(routes[0].network, "192.0.2.0/24");
    assert_eq!(routes[0].origin, Some(RouteOrigin::Igp));
    assert_eq!(routes[0].as_path, None);
    assert_eq!(
        routes[0].as_path_raw.as_deref(),
        Some("65001 65002 65003...")
    );
}
