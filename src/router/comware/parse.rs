use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::*;

#[derive(Default)]
pub(super) struct PeerSummary {
    pub router_id: Option<IpAddr>,
    pub local_as: Option<u32>,
    pub peers: Vec<BgpPeer>,
}

fn count(output: &str, label: &str) -> Option<usize> {
    output.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        if field.trim() != label {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

pub(super) const FAMILIES: [ComwareFamily; 2] = [ComwareFamily::Ipv4, ComwareFamily::Ipv6];

pub(super) fn parse_vpn_instances(output: &str) -> Result<Vec<ComwareScope>> {
    checked_output(output)?;
    let expected = count(output, "Total VPN-Instances configured")
        .context("Comware VPN instance count missing")?;
    if expected == 0 {
        return Ok(Vec::new());
    }

    let mut lines = output.lines();
    let header = lines
        .find(|line| line.trim_start().starts_with("VPN-Instance Name"))
        .context("Comware VPN instance table missing")?;
    let rd_start = header.find("RD").context("Comware VPN RD column missing")?;
    let mut name = None;
    let mut seen = HashSet::new();
    let mut scopes = Vec::new();
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.is_empty()
            || trimmed.starts_with('<')
            || trimmed == "quit"
            || trimmed.trim_end().bytes().all(|byte| byte == b'-')
        {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        // Devices can print an IPv6 RD on a second line without repeating the name.
        if line.len() - trimmed.len() < rd_start {
            let vpn = fields.next().context("Comware VPN instance name missing")?;
            ensure!(valid_vpn_name(vpn), "Unsupported Comware VPN instance name");
            seen.insert(vpn);
            name = Some(vpn);
        }
        let vpn = name.context("Comware VPN instance continuation without a name")?;
        let families = fields
            .find_map(|word| match word {
                "IPv4" => Some(&FAMILIES[..1]),
                "IPv6" => Some(&FAMILIES[1..]),
                "IPv4/IPv6" => Some(&FAMILIES[..]),
                _ => None,
            })
            .unwrap_or(&FAMILIES);
        for &family in families {
            let scope = ComwareScope {
                vpn_instance: Some(vpn.to_owned()),
                family,
            };
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
    }
    ensure!(
        seen.len() == expected,
        "Incomplete Comware VPN instance table"
    );
    Ok(scopes)
}

fn as_number(value: &str) -> Option<u32> {
    if let Some((high, low)) = value.split_once('.') {
        let high: u16 = high.parse().ok()?;
        let low: u16 = low.parse().ok()?;
        Some(u32::from(high) * 65536 + u32::from(low))
    } else {
        value.parse().ok()
    }
}

fn has_no_bgp_table(output: &str) -> bool {
    output.lines().any(inactive_bgp)
}

pub(super) fn inactive_bgp(line: &str) -> bool {
    let line = line.trim().trim_start_matches('%').trim_start();
    let line = line
        .strip_prefix("Error:")
        .unwrap_or(line)
        .trim()
        .trim_end_matches('.');
    [
        "BGP is not running",
        "BGP is not active",
        "BGP is not enabled",
        "BGP is not configured",
        "The address family is not configured",
        "The BGP instance does not exist",
    ]
    .iter()
    .any(|message| line.eq_ignore_ascii_case(message))
}

fn validate_scope(output: &str, scope: &ComwareScope) -> Result<()> {
    for name in output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("VPN instance:"))
    {
        ensure!(
            scope.vpn_instance.as_deref() == Some(name.trim()),
            "Unexpected VPN instance in Comware output"
        );
    }
    Ok(())
}

pub(super) fn parse_peers(output: &str, scope: &ComwareScope) -> Result<PeerSummary> {
    checked_output(output)?;
    validate_scope(output, scope)?;
    let mut summary = PeerSummary::default();
    for line in output.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("BGP local router ID:") {
            summary.router_id = value.trim().parse().ok();
        }
        if let Some(value) = line.strip_prefix("Local AS number:") {
            summary.local_as = as_number(value.trim());
        }
    }

    let expected = match count(output, "Total number of peers") {
        Some(count) => count,
        None if has_no_bgp_table(output) => return Ok(summary),
        None => bail!("Comware peer count missing"),
    };
    if expected == 0 {
        return Ok(summary);
    }
    let mut lines = output.lines();
    lines
        .find(|line| line.split_whitespace().next() == Some("Peer") && line.contains("PrefRcv"))
        .context("Comware peer table missing")?;

    let mut seen = HashSet::new();
    let mut wrapped_address = None;
    for line in lines {
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        let address = first.trim_start_matches(['*', '^']);
        let remainder;
        let (address, stats) = if let Some(address) = wrapped_address.take() {
            (address, line)
        } else if let Ok(address) = address.parse::<IpAddr>() {
            remainder = fields.collect::<Vec<_>>().join(" ");
            if remainder.is_empty() {
                wrapped_address = Some(address);
                continue;
            }
            (address, remainder.as_str())
        } else {
            continue;
        };
        let stats: Vec<&str> = stats.split_whitespace().collect();
        let [asn, received, sent, _, prefixes, uptime, state, ..] = stats.as_slice() else {
            bail!("Incomplete Comware peer row");
        };
        ensure!(
            seen.insert(address),
            "Ambiguous Comware peer address in {scope}"
        );
        summary.peers.push(BgpPeer {
            key: Some(PeerKey::Comware {
                scope: scope.clone(),
                address,
            }),
            admin_disabled: None,
            native_source: None,
            neighbor_ip: address.to_string(),
            remote_as: as_number(asn),
            local_as: summary.local_as,
            state: BgpState::from_str(state),
            uptime: (*uptime != "-").then(|| (*uptime).to_owned()),
            prefixes_received: prefixes.parse().ok(),
            prefixes_advertised: None,
            description: None,
            update_source: None,
            next_hop_self: None,
            route_reflector_client: None,
            password_configured: None,
            msg_rcvd: received.parse().ok(),
            msg_sent: sent.parse().ok(),
            hold_time: None,
            keepalive: None,
            communities: Vec::new(),
            route_map_in: None,
            route_map_out: None,
            reset_count: None,
            last_reset_reason: None,
            notifs_sent: None,
            notifs_rcvd: None,
            bfd_state: None,
            mtu_probe: None,
        });
    }
    ensure!(
        summary.peers.len() == expected,
        "Incomplete Comware peer table"
    );
    Ok(summary)
}

pub(super) fn parse_routes(output: &str, scope: &ComwareScope) -> Result<Vec<BgpRoute>> {
    checked_output(output)?;
    validate_scope(output, scope)?;
    if has_no_bgp_table(output) {
        return Ok(Vec::new());
    }
    let expected =
        count(output, "Total number of routes").context("Comware route count missing")?;
    if expected == 0 {
        return Ok(Vec::new());
    }
    let routes = if output.lines().any(|line| {
        line.contains("Network") && line.contains("NextHop") && line.contains("Path/Ogn")
    }) {
        parse_route_columns(output, scope)?
    } else {
        parse_route_blocks(output, scope)?
    };
    ensure!(routes.len() == expected, "Incomplete Comware routing table");
    Ok(routes)
}

fn normalize_network(network: &str, family: ComwareFamily) -> Result<String> {
    let (ip, length) = network
        .split_once('/')
        .map_or((network, None), |(ip, length)| (ip, Some(length)));
    let ip: IpAddr = ip.parse().context("Invalid Comware route prefix")?;
    let length = match (ip, family, length) {
        (IpAddr::V4(_), ComwareFamily::Ipv4, Some(length)) => length.parse::<u8>()?,
        (IpAddr::V6(_), ComwareFamily::Ipv6, Some(length)) => length.parse::<u8>()?,
        // Comware's compact IPv4 table can omit the mask for classful networks.
        (IpAddr::V4(ip), ComwareFamily::Ipv4, None) => match ip.octets() {
            [0, 0, 0, 0] => 0,
            [1..=127, 0, 0, 0] => 8,
            [128..=191, _, 0, 0] => 16,
            [192..=223, _, _, 0] => 24,
            _ => bail!("Comware IPv4 route prefix length missing"),
        },
        _ => bail!("Unexpected address family in Comware routing table"),
    };
    ensure!(
        length <= if ip.is_ipv4() { 32 } else { 128 },
        "Invalid prefix length"
    );
    Ok(format!("{ip}/{length}"))
}

fn status(flags: &str) -> Option<RouteStatus> {
    if flags.contains('>') {
        Some(if flags.contains('*') && flags.contains('e') {
            RouteStatus::BestExternal
        } else {
            RouteStatus::Best
        })
    } else if flags.contains('s') {
        Some(RouteStatus::Suppressed)
    } else if flags.contains('h') {
        Some(RouteStatus::History)
    } else if flags.contains('*') {
        Some(RouteStatus::Valid)
    } else if flags.contains('i') {
        Some(RouteStatus::Internal)
    } else {
        None
    }
}

fn route(scope: &ComwareScope, flags: &str, network: String, next_hop: &str) -> BgpRoute {
    BgpRoute {
        scope: Some(scope.clone()),
        status: status(flags),
        native_flags: Some(flags.to_owned()),
        as_path_raw: None,
        network,
        next_hop: next_hop.to_owned(),
        metric: None,
        local_pref: None,
        weight: None,
        as_path: None,
        origin: None,
        communities: None,
    }
}

fn apply_path(route: &mut BgpRoute, path_origin: &str) {
    let path_origin = path_origin.trim();
    let Some(origin) = path_origin.chars().next_back() else {
        return;
    };
    route.origin = match origin {
        'i' => Some(RouteOrigin::Igp),
        'e' => Some(RouteOrigin::Egp),
        '?' => Some(RouteOrigin::Incomplete),
        _ => None,
    };
    let path = if route.origin.is_some() {
        path_origin[..path_origin.len() - origin.len_utf8()].trim_end()
    } else {
        path_origin
    };
    route.as_path = path.split_whitespace().map(as_number).collect();
    route.as_path_raw = (!path.is_empty()).then(|| path.to_owned());
}

fn is_path_continuation(line: &str) -> bool {
    let line = line.trim();
    let path = line.trim_end_matches(['i', 'e', '?']).trim_end();
    !line.is_empty()
        && path.bytes().all(|byte| {
            byte.is_ascii_digit() || byte.is_ascii_whitespace() || b".,(){}[]".contains(&byte)
        })
}

fn column(line: &str, start: usize, end: usize) -> &str {
    line.get(start..end.min(line.len())).unwrap_or("").trim()
}

fn parse_route_columns(output: &str, scope: &ComwareScope) -> Result<Vec<BgpRoute>> {
    let mut columns = None;
    let mut routes: Vec<BgpRoute> = Vec::new();
    let mut previous_network = String::new();
    let mut current_path = String::new();
    for line in output.lines() {
        if let (Some(network), Some(next_hop), Some(med), Some(local_pref), Some(path)) = (
            line.find("Network"),
            line.find("NextHop"),
            line.find("MED"),
            line.find("LocPrf"),
            line.find("Path/Ogn"),
        ) {
            let pref_value = line.find("PrefVal").unwrap_or(path);
            ensure!(
                network < next_hop
                    && next_hop < med
                    && med < local_pref
                    && local_pref < pref_value
                    && pref_value <= path,
                "Invalid Comware route columns"
            );
            columns = Some((network, next_hop, med, local_pref, pref_value, path));
            previous_network.clear();
            continue;
        }
        let Some((network, next_hop, med, local_pref, pref_value, path)) = columns else {
            continue;
        };
        let hop = column(line, next_hop, med);
        let flags = column(line, 0, network);
        let prefix = column(line, network, next_hop);
        if hop.parse::<IpAddr>().is_ok() {
            if let Some(previous) = routes.last_mut() {
                apply_path(previous, &current_path);
            }
            if !prefix.is_empty() {
                previous_network = normalize_network(prefix, scope.family)?;
            }
            ensure!(!previous_network.is_empty(), "Comware route prefix missing");
            let mut parsed = route(scope, flags, previous_network.clone(), hop);
            parsed.metric = column(line, med, local_pref).parse().ok();
            parsed.local_pref = column(line, local_pref, pref_value).parse().ok();
            routes.push(parsed);
            current_path = line.get(path..).unwrap_or("").trim().to_owned();
        } else if !routes.is_empty() && is_path_continuation(line) {
            current_path.push(' ');
            current_path.push_str(line.trim());
        }
    }
    if let Some(previous) = routes.last_mut() {
        apply_path(previous, &current_path);
    }
    Ok(routes)
}

fn parse_route_blocks(output: &str, scope: &ComwareScope) -> Result<Vec<BgpRoute>> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(Network|PrefixLen|NextHop|LocPrf|PrefVal|OutLabel|MED|Path/Ogn)\s*:")
            .expect("static Comware route field regex")
    });
    let mut routes = Vec::new();
    let mut current: Option<BgpRoute> = None;
    let mut path = None::<String>;
    for line in output.lines() {
        let fields: Vec<_> = FIELD.captures_iter(line).collect();
        if fields.is_empty() && is_path_continuation(line) {
            if let Some(path) = path.as_mut() {
                path.push(' ');
                path.push_str(line.trim());
            }
        }
        for (index, captures) in fields.iter().enumerate() {
            let field = captures.get(0).context("Missing Comware route field")?;
            let end = fields
                .get(index + 1)
                .and_then(|next| next.get(0))
                .map_or(line.len(), |next| next.start());
            let value = line[field.end()..end].trim();
            if &captures[1] == "Network" {
                if let Some(mut prior) = current.take() {
                    if let Some(path) = path.take() {
                        apply_path(&mut prior, &path);
                    }
                    routes.push(prior);
                }
                current = Some(route(
                    scope,
                    line[..field.start()].trim(),
                    value.to_owned(),
                    "",
                ));
            } else if let Some(parsed) = current.as_mut() {
                match &captures[1] {
                    "PrefixLen" => {
                        parsed.network =
                            normalize_network(&format!("{}/{value}", parsed.network), scope.family)?
                    }
                    "NextHop" => parsed.next_hop = value.to_owned(),
                    "LocPrf" => parsed.local_pref = value.parse().ok(),
                    "MED" => parsed.metric = value.parse().ok(),
                    "Path/Ogn" => path = Some(value.to_owned()),
                    _ => {}
                }
            }
        }
    }
    if let Some(mut final_route) = current {
        if let Some(path) = path {
            apply_path(&mut final_route, &path);
        }
        routes.push(final_route);
    }
    for route in &routes {
        ensure!(
            route.network.contains('/') && route.next_hop.parse::<IpAddr>().is_ok(),
            "Incomplete Comware route block"
        );
    }
    Ok(routes)
}
