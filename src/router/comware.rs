use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use chrono::Utc;
use futures::{stream, StreamExt, TryStreamExt};

use crate::bgp::{
    BgpPeer, BgpRoute, BgpState, BgpSummary, ComwareFamily, ComwareScope, PeerKey,
    PeerRouteDirection, RouteOrigin, RouteStatus,
};
use crate::router::{ConnectionStatus, RouterConfig};
use crate::ssh::SshSessionManager;

mod parse;
use parse::{inactive_bgp, parse_peers, parse_routes, parse_vpn_instances, FAMILIES};

#[cfg(test)]
mod tests;

pub(crate) const VERSION_SCRIPT: &str = "\nscreen-length disable\ndisplay version\nquit\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ComwareVersion {
    V7,
    V8,
}

impl ComwareVersion {
    // Both recognized majors use the VPN-instance dialect. Release numbers
    // can differ independently of the software major.
    fn label(self) -> &'static str {
        match self {
            Self::V7 => "Comware 7",
            Self::V8 => "Comware 8",
        }
    }
}

pub(crate) fn detect_version(output: &str) -> Result<ComwareVersion> {
    let version = output
        .lines()
        .filter_map(|line| line.split_once("Comware Software, Version "))
        .filter_map(|(_, remainder)| remainder.split_whitespace().next())
        .next()
        .context("Comware software version missing from display version")?;
    let major = version.trim_end_matches(',').split('.').next();
    match major {
        Some("7") => Ok(ComwareVersion::V7),
        Some("8") => Ok(ComwareVersion::V8),
        _ => bail!("Unsupported Comware software version"),
    }
}

pub struct ComwareSnapshot {
    pub summary: BgpSummary,
    pub routes: Vec<BgpRoute>,
    pub rendered: String,
}

pub struct ComwareBackend {
    config: RouterConfig,
    ssh: Arc<SshSessionManager>,
    status: ConnectionStatus,
}

impl ComwareBackend {
    pub(crate) fn new(config: &RouterConfig, ssh: Arc<SshSessionManager>) -> Self {
        Self {
            config: config.clone(),
            ssh,
            status: ConnectionStatus::Disconnected,
        }
    }

    pub(crate) fn status(&self) -> &ConnectionStatus {
        &self.status
    }

    pub(crate) async fn connect(&mut self) -> Result<()> {
        self.status = ConnectionStatus::Connecting;
        let result = self.version().await;
        self.status = match &result {
            Ok(_) => ConnectionStatus::Connected,
            Err(error) => ConnectionStatus::Error(error.to_string()),
        };
        result.map(|_| ())
    }

    pub(crate) fn disconnect(&mut self) {
        self.status = ConnectionStatus::Disconnected;
    }

    async fn version(&self) -> Result<ComwareVersion> {
        let output = self.ssh.run_piped_for(&self.config, VERSION_SCRIPT).await?;
        detect_version(&output)
    }

    async fn display(&self, command: &str) -> Result<String> {
        let script = format!("\nscreen-length disable\n{command}\nquit\n");
        let output = self.ssh.run_piped_for(&self.config, &script).await?;
        checked_output(&output).with_context(|| format!("Comware command failed: {command}"))?;
        Ok(output)
    }

    pub(crate) async fn refresh(&self) -> Result<ComwareSnapshot> {
        let version = self.version().await?;
        let instances = parse_vpn_instances(&self.display("display ip vpn-instance").await?)?;
        let scopes = FAMILIES
            .into_iter()
            .map(|family| ComwareScope {
                vpn_instance: None,
                family,
            })
            .chain(instances);
        // Limit concurrent CLI channels to avoid exhausting the device's VTYs.
        let scoped = stream::iter(scopes)
            .map(|scope| async move {
                let suffix = scope_suffix(&scope)?;
                let peers = self.display(&format!("display bgp peer {suffix}")).await?;
                let peers = parse_peers(&peers, &scope)
                    .with_context(|| format!("Comware peer summary for {scope}"))?;
                let routes = self
                    .display(&format!("display bgp routing-table {suffix}"))
                    .await?;
                let routes = parse_routes(&routes, &scope)
                    .with_context(|| format!("Comware routing table for {scope}"))?;
                Ok::<_, anyhow::Error>((scope, peers, routes))
            })
            .buffered(2)
            .try_collect::<Vec<_>>()
            .await?;

        let mut summary = BgpSummary {
            router_id: None,
            local_as: self.config.local_as,
            table_version: None,
            peers: Vec::new(),
            fetched_at: Utc::now(),
        };
        let mut routes = Vec::new();
        let mut rendered = format!("# {} BGP unicast\n", version.label());
        for (scope, peers, scoped_routes) in scoped {
            use std::fmt::Write as _;

            if scope.vpn_instance.is_none() {
                summary.router_id = summary.router_id.or(peers.router_id);
                summary.local_as = peers.local_as.or(summary.local_as);
            }
            writeln!(rendered, "# {scope}").ok();
            for peer in peers.peers {
                writeln!(
                    rendered,
                    "# {} AS {} {}",
                    peer.neighbor_ip,
                    crate::bgp::known_text(peer.remote_as),
                    peer.state,
                )
                .ok();
                summary.peers.push(peer);
            }
            routes.extend(scoped_routes);
        }
        Ok(ComwareSnapshot {
            summary,
            routes,
            rendered,
        })
    }

    pub(crate) async fn get_peer_routes(
        &self,
        key: &PeerKey,
        direction: PeerRouteDirection,
    ) -> Result<Vec<BgpRoute>> {
        let command = peer_route_command(key, direction)?;
        let PeerKey::Comware { scope, .. } = key else {
            bail!("Comware peer routes require a VPN and address-family identity");
        };
        parse_routes(&self.display(&command).await?, scope)
    }
}

fn scope_suffix(scope: &ComwareScope) -> Result<String> {
    let mut suffix = format!("{} unicast", scope.family.cli_name());
    if let Some(name) = &scope.vpn_instance {
        ensure!(
            valid_vpn_name(name),
            "Unsupported Comware VPN instance name"
        );
        suffix.push_str(" vpn-instance ");
        suffix.push_str(name);
    }
    Ok(suffix)
}

fn valid_vpn_name(name: &str) -> bool {
    (1..=31).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-:@/".contains(&byte))
}

fn peer_route_command(key: &PeerKey, direction: PeerRouteDirection) -> Result<String> {
    let PeerKey::Comware { scope, address } = key else {
        bail!("Comware peer routes require a VPN and address-family identity");
    };
    ensure!(
        !matches!(address, IpAddr::V6(ip) if ip.is_unicast_link_local()),
        "Comware link-local peer routes require an interface"
    );
    let suffix = scope_suffix(scope)?;
    let direction = match direction {
        PeerRouteDirection::Received => "received-routes",
        PeerRouteDirection::Advertised => "advertised-routes",
    };
    Ok(format!(
        "display bgp routing-table {suffix} peer {address} {direction}"
    ))
}

fn checked_output(output: &str) -> Result<()> {
    ensure!(
        !output.lines().any(|line| {
            let line = line.trim_start();
            let rejected = line.starts_with('%') || line.starts_with("Error:");
            (rejected && !inactive_bgp(line)) || line.contains("---- More ----")
        }),
        "Comware CLI rejected the command or paged the output"
    );
    Ok(())
}
