mod a10;
mod cisco;
mod cumulus;
mod fortigate;
pub(crate) mod mikrotik;
mod vyos;

use crate::bgp::naming::{generate_cumulus_policy_names, generate_policy_names};
use crate::bgp::{CommunityListEntry, NeighborDraft, PrefixListEntry, RouteMapEntry};
use crate::router::RouterVendor;

// ─── Create neighbor ─────────────────────────────────────────────────────────

pub fn create_neighbor_commands(
    vendor: &RouterVendor,
    draft: &NeighborDraft,
    local_as: u32,
) -> Vec<String> {
    let names = if matches!(vendor, RouterVendor::Cumulus) {
        generate_cumulus_policy_names(&draft.description, draft.neighbor_ip.trim())
    } else {
        generate_policy_names(&draft.description)
    };
    match vendor {
        RouterVendor::Cisco | RouterVendor::PfSense | RouterVendor::CitrixVpx => {
            cisco::cisco_create(draft, local_as, &names)
        }
        RouterVendor::VyOs => vyos::vyos_create(draft, local_as, &names),
        RouterVendor::Cumulus => cumulus::cumulus_create(draft, &names),
        RouterVendor::FortiGate => fortigate::fortigate_create(draft, &names),
        RouterVendor::A10 => a10::a10_create(draft, local_as, &names),
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
    }
}

// ─── Delete neighbor ─────────────────────────────────────────────────────────

pub fn delete_neighbor_commands(
    vendor: &RouterVendor,
    neighbor_ip: &str,
    local_as: u32,
    description: &str,
) -> Vec<String> {
    let names = generate_policy_names(description);
    let ip = neighbor_ip.to_string();

    match vendor {
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
        RouterVendor::Cisco
        | RouterVendor::PfSense
        | RouterVendor::CitrixVpx
        | RouterVendor::A10 => {
            vec![
                format!("router bgp {local_as}"),
                format!(" no neighbor {ip}"),
                "exit".into(),
                format!("no route-map {}", names.rm_in),
                format!("no route-map {}", names.rm_out),
                format!("no ip prefix-list {}", names.pl_in),
                format!("no ip prefix-list {}", names.pl_out),
            ]
        }
        RouterVendor::VyOs => {
            vec![
                format!("delete protocols bgp neighbor {ip}"),
                format!("delete policy route-map {}", names.rm_in),
                format!("delete policy route-map {}", names.rm_out),
                format!("delete policy prefix-list {}", names.pl_in),
                format!("delete policy prefix-list {}", names.pl_out),
            ]
        }
        RouterVendor::Cumulus => cumulus::cumulus_delete(neighbor_ip, description),
        RouterVendor::FortiGate => {
            vec![
                "config router bgp".into(),
                "config neighbor".into(),
                format!("delete {ip}"),
                "end".into(),
                "end".into(),
                "config router route-map".into(),
                format!("delete {}", names.rm_in),
                "end".into(),
                "config router route-map".into(),
                format!("delete {}", names.rm_out),
                "end".into(),
                "config router prefix-list".into(),
                format!("delete {}", names.pl_in),
                "end".into(),
                "config router prefix-list".into(),
                format!("delete {}", names.pl_out),
                "end".into(),
            ]
        }
    }
}

// ─── Route-map save (replace) ───────────────────────────────────────────────

pub fn routemap_save_commands(
    vendor: &RouterVendor,
    name: &str,
    entries: &[RouteMapEntry],
) -> Vec<String> {
    match vendor {
        RouterVendor::Cisco | RouterVendor::PfSense | RouterVendor::CitrixVpx => {
            cisco::cisco_routemap_save(name, entries)
        }
        RouterVendor::VyOs => vyos::vyos_routemap_save(name, entries),
        RouterVendor::Cumulus => cumulus::cumulus_routemap_save(name, entries),
        RouterVendor::FortiGate => fortigate::fortigate_routemap_save(name, entries),
        RouterVendor::A10 => a10::a10_routemap_save(name, entries),
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
    }
}

// ─── Prefix-list save (replace) ─────────────────────────────────────────────

pub fn prefixlist_save_commands(
    vendor: &RouterVendor,
    name: &str,
    entries: &[PrefixListEntry],
) -> Vec<String> {
    match vendor {
        RouterVendor::Cisco | RouterVendor::PfSense | RouterVendor::CitrixVpx => {
            cisco::cisco_prefixlist_save(name, entries)
        }
        RouterVendor::VyOs => vyos::vyos_prefixlist_save(name, entries),
        RouterVendor::Cumulus => cumulus::cumulus_prefixlist_save(name, entries),
        RouterVendor::FortiGate => fortigate::fortigate_prefixlist_save(name, entries),
        RouterVendor::A10 => a10::a10_prefixlist_save(name, entries),
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
    }
}

// ─── Community-list save (replace) ───────────────────────────────────────────

pub fn communitylist_save_commands(
    vendor: &RouterVendor,
    name: &str,
    entries: &[CommunityListEntry],
) -> Vec<String> {
    match vendor {
        RouterVendor::Cisco | RouterVendor::PfSense | RouterVendor::CitrixVpx => {
            cisco::cisco_communitylist_save(name, entries)
        }
        RouterVendor::VyOs => vyos::vyos_communitylist_save(name, entries),
        RouterVendor::Cumulus => cumulus::cumulus_communitylist_save(name, entries),
        RouterVendor::FortiGate => fortigate::fortigate_communitylist_save(name, entries),
        RouterVendor::A10 => a10::a10_communitylist_save(name, entries),
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
    }
}

// ─── Neighbor shutdown toggle ────────────────────────────────────────────────

pub fn shutdown_neighbor_commands(vendor: &RouterVendor, ip: &str, local_as: u32) -> Vec<String> {
    let ip = ip.to_string();
    match vendor {
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
        RouterVendor::Cisco
        | RouterVendor::PfSense
        | RouterVendor::CitrixVpx
        | RouterVendor::A10 => {
            vec![
                format!("router bgp {local_as}"),
                format!(" neighbor {ip} shutdown"),
                "exit".into(),
            ]
        }
        RouterVendor::VyOs => {
            vec![format!("set protocols bgp neighbor {ip} shutdown")]
        }
        RouterVendor::Cumulus => cumulus::cumulus_shutdown(&ip),
        RouterVendor::FortiGate => {
            vec![
                "config router bgp".into(),
                "config neighbor".into(),
                format!("edit {ip}"),
                "set shutdown enable".into(),
                "next".into(),
                "end".into(),
                "end".into(),
            ]
        }
    }
}

pub fn no_shutdown_neighbor_commands(
    vendor: &RouterVendor,
    ip: &str,
    local_as: u32,
) -> Vec<String> {
    let ip = ip.to_string();
    match vendor {
        RouterVendor::MikroTik | RouterVendor::Comware => vec![],
        RouterVendor::Cisco
        | RouterVendor::PfSense
        | RouterVendor::CitrixVpx
        | RouterVendor::A10 => {
            vec![
                format!("router bgp {local_as}"),
                format!(" no neighbor {ip} shutdown"),
                "exit".into(),
            ]
        }
        RouterVendor::VyOs => {
            vec![format!("delete protocols bgp neighbor {ip} shutdown")]
        }
        RouterVendor::Cumulus => cumulus::cumulus_no_shutdown(&ip),
        RouterVendor::FortiGate => {
            vec![
                "config router bgp".into(),
                "config neighbor".into(),
                format!("edit {ip}"),
                "set shutdown disable".into(),
                "next".into(),
                "end".into(),
                "end".into(),
            ]
        }
    }
}

#[cfg(test)]
mod mikrotik_tests {
    use super::*;

    #[test]
    fn mikrotik_management_generators_never_emit_legacy_commands() {
        let vendor = RouterVendor::MikroTik;
        assert!(create_neighbor_commands(&vendor, &NeighborDraft::default(), 65000).is_empty());
        assert!(delete_neighbor_commands(&vendor, "192.0.2.2", 65000, "test").is_empty());
        assert!(shutdown_neighbor_commands(&vendor, "192.0.2.2", 65000).is_empty());
        assert!(no_shutdown_neighbor_commands(&vendor, "192.0.2.2", 65000).is_empty());
        assert!(routemap_save_commands(&vendor, "native-chain", &[]).is_empty());
        assert!(prefixlist_save_commands(&vendor, "native-list", &[]).is_empty());
        assert!(communitylist_save_commands(&vendor, "native-list", &[]).is_empty());
        for vendor in [
            RouterVendor::Cisco,
            RouterVendor::VyOs,
            RouterVendor::Cumulus,
            RouterVendor::CitrixVpx,
            RouterVendor::PfSense,
            RouterVendor::FortiGate,
            RouterVendor::A10,
        ] {
            assert!(!shutdown_neighbor_commands(&vendor, "192.0.2.2", 65000).is_empty());
        }
    }
}
