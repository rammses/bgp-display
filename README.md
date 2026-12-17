# bgp-link-manager

> A terminal UI (TUI) for monitoring and managing BGP sessions across multi-vendor routers — live over SSH, encrypted credentials, real-time state — all inside your terminal.

![Dashboard](res/dashboard.png)

---

## Features

- Live BGP peer state for every router on a single screen
- Neighbor management — vendor-specific wizard or guarded native MikroTik workflow
- Route-map, prefix-list, and community-list editors; native ordered RouterOS filter-rule editor
- BGP RIB navigation without leaving the TUI (native availability/scope limits below)
- Config history with legacy rollback support; MikroTik receipts are non-replayable
- Peer state alerting and transition timeline
- Ping monitor with RTT, packet loss, and sparkline
- Per-tab search/filter across all views
- Encrypted credential storage (AES-256-GCM, Argon2id key derivation)
- SSH via system OpenSSH with ControlMaster multiplexing

**Supported routers:** Cisco IOS / IOS-XE · VyOS 1.5 (FRRouting) · Cumulus Linux 5.x · Citrix VPX · pfSense · FortiGate (with VDOM) · A10 Networks ADC · MikroTik RouterOS **7.24.7** (live read and edit-preview testing) · H3C / HPE Comware (read-only BGP)

---

## Install

### Homebrew (macOS & Linux)

```bash
brew install rammses/tap/bgp-link-manager
```

### Download binary

Pre-built binaries for macOS (ARM + Intel), Linux (ARM + x64), and Windows x64 are available on the [Releases](https://github.com/rammses/bgp-display/releases) page.

### Build from source

**Prerequisites:** Rust 1.75+, OpenSSH client on `$PATH`, a 256-colour terminal.

```bash
git clone https://github.com/rammses/bgp-display.git
cd bgp-display
cargo build --release
# binary: target/release/bgp-link-manager
```

---

## First launch

```bash
bgp-link-manager
```

You will be prompted for an **encryption passphrase**. This protects the router credential database:

```
~/Library/Application Support/bgp-link-manager/routers.db   # macOS
~/.local/share/bgp-link-manager/routers.db                   # Linux
```

> The passphrase is never stored — enter it each time you launch.

After unlocking, press **`6`** to open the **Routers** tab and add your first router. See [HELP.md](HELP.md) for a full walkthrough of every tab and shortcut.

---

### Comware routers

Choose **Comware** in the router editor. The app reads the software major from
`display version` and discovers VPN instances automatically. Peers and routes
in the default BGP process are scoped by VPN instance and IPv4 or IPv6 unicast
family. The Peers tab offers received and advertised routes for the selected
peer and scope. Comware 8.x detection is covered by fixtures using the
Comware 7 CLI. Live Comware 8.x compatibility still needs a device transcript.
Configuration changes and MTU probes are unavailable. Link-local peers that
require an interface identifier are outside the supported scope.

## Quick reference

| Key | Action |
|-----|--------|
| `q` / `Ctrl-C` | Quit |
| `Tab` / `Shift-Tab` | Next / previous tab |
| `1`–`7` | Jump to tab |
| `↑`/`↓` or `j`/`k` | Navigate |
| `r` / `F5` | Refresh |
| `p` | Projects popup |
| `?` | Keyboard shortcut help overlay |
| `/` | Filter (Peers, Routes, Config, Logs, SSH Log) |

---

## Tabs

| # | Tab | Purpose |
|---|-----|---------|
| 1 | Dashboard | Router list + BGP summary + peer state sparkline |
| 2 | Peers | Neighbor table, per-peer routes, MTU probe where supported |
| 3 | Routes | BGP RIB; selected effective-main stored routes for MikroTik |
| 4 | Config | Live config/policy editors; guarded MikroTik connection and filter-chain editing |
| 5 | BGP Log | Application event log |
| 6 | Routers | Add / edit / delete routers |
| 7 | SSH Log | Connectivity events + ping monitor |

---

## Vendor support

| Vendor | SSH method | Status |
|--------|-----------|--------|
| Cisco IOS / IOS-XE | Direct shell | Full |
| VyOS 1.5 (FRRouting) | `vtysh` wrapper | Full |
| Cumulus Linux 5.x | FRR reads, NVUE writes | BGP peers, routes, policies, unnumbered |
| Citrix VPX | Shell pipe | Full |
| pfSense | Piped stdin | Full |
| FortiGate | Piped stdin + VDOM | Full |
| A10 Networks ADC | Direct shell + piped config | Full |
| MikroTik RouterOS 7.24.7 | Strict native single-line RouterOS exec over system OpenSSH | BGP monitoring and guarded configuration editing in the selected main-table instance |

For Cumulus BGP unnumbered, enter the interface name (for example `swp51` or `peerlink.4094`) in the neighbor field. New neighbors start with deny-all inbound and outbound route maps; edit the policies to allow intended prefixes. Cumulus configuration uses the default VRF. BFD and the wizard's direct local-preference field are unavailable for Cumulus; set local preference in a route map.

### MikroTik native workflow and validation status

Version 0.6.2 enables editing of static BGP connections even when RouterOS omits the false `dynamic` flag from the printed row. In **Config**, select a connection or filter chain and press `e` to open its editor. Preview the proposed changes before confirming an apply.

**Router setup and BGP instance discovery**

![MikroTik router setup with a discovered BGP instance](res/routers.png)

**Native BGP configuration**

![MikroTik Config tab with editable static connection rows](res/mikrotik_config.png)

- **Exact release only:** accepts `7.24.7`, including installed channel labels such as `7.24.7 (long-term)`. Live read-only checks on four lab routers verified instance discovery, peer and route monitoring, and previews for connection and filter edits. Write workflows are covered by automated transcript tests.
- **Select an existing instance:** in Routers choose `MikroTik` and set **BGP Instance** (`mikrotik_instance` in JSON import/export). Router settings lists discovered main-table instances. A blank field monitors the eligible instance named `default` or the sole eligible instance. If multiple eligible instances remain, choose one by name. Configuration changes require an explicit instance name. Each connection's direct **and inherited** routing table/VRF must independently resolve to `main`; non-main, ambiguous or unreadable scope is read-only, even under a main-table instance.
- **Neighbor lifecycle:** `n` creates a fixed IPv4/IPv6 host with explicit remote ASN, supported role (`ebgp`, `ibgp`, `ibgp-rr`) and independent IPv4/IPv6 unicast AFI. Creation verifies two enabled `reject;` chains, then a **disabled** connection with both bindings. Inspect/edit policy before **separately reviewing and confirming enable** with `s`. `e` patches changed native fields only; `x` deletes the exact connection and **preserves templates, chains and lists**. MD5 is explicit **Keep / Replace / Clear**, never inferred from a hidden/omitted value; Replace/Clear require trustworthy private on-device proof or remain indeterminate.
- **Native Config/filter editor:** select a metadata-backed connection/chain row and press `e`, not a Cisco route-map editor. Raw multiline rule text is a quoted native property, not general CLI. `Ctrl-S` saves a field **locally**, Enter inserts a newline there; return to the ordered list for Review, distinct shared-chain acknowledgment and second-Enter confirmation. Live updates are **not atomic** and shared consumers may be affected. Cross-scope/unknown direct consumers fail closed; nested/other-protocol references are not a complete dependency audit.
- **Honest limits:** unknown counters/fields remain `N/A` (or labeled partial totals); original AS-path text/native flags are retained. Received routes are associated **stored** session routes, not full pre-policy Adj-RIB-In. Advertisements are currently unavailable: no retention, dump, PCAP, MTU or hidden probe mutations. No generic CLI/clone, template/list editing, connection identity/scope changes, Cisco max-prefix/soft-reconfiguration translation, or connection-form weight/local-pref controls.
- **Budgets and outcomes:** application limits are **30 seconds / 64 MiB per native read command** and **32 KiB per generated payload**, preflighted before any write and rechecked when materialized. No silent truncation; last-good cache stays marked stale on failed reads. Sequential guarded steps stop on error; no automatic mutation retry, replay, legacy fallback, cleanup or rollback. `VerifiedApplied` requires structured results and independent post-reads, not merely SSH exit status; partial/indeterminate outcomes need inspection and a fresh preview. The local endpoint lock and observable guard cannot exclude another administrator's race.

MikroTik's [versioned 7.24 BGP guide](https://manual.mikrotik.com/docs/7.24/user-guides/routing-and-networking-protocols/unicast/bgp/understanding-bgp) excludes **SMIPS** devices (hAP lite, hAP lite TC, hAP mini). Additional models and architectures, live write behavior, traffic effects, and Internet-scale RIB performance remain unvalidated. See [the native operator workflow and lab checklist](HELP.md#mikrotik-routeros-7247-native-workflow) before attempting authorized lab writes.

---

## Diagnostics

Logs are written to a daily-rotating file (never to the terminal):

```
~/Library/Application Support/bgp-link-manager/logs/   # macOS
~/.local/share/bgp-link-manager/logs/                    # Linux
```

Control verbosity with `BGP_LM_LOG`:

```bash
BGP_LM_LOG=debug bgp-link-manager   # legacy SSH commands; native safe labels only
BGP_LM_LOG=trace bgp-link-manager   # per-frame draw timing
```

---

## Project layout

```
src/
├── main.rs              Entry point + passphrase prompt
├── tui.rs               Terminal setup / event loop
├── events.rs            AppEvent + FetchRequest enums
├── app.rs               Application state + key handler
├── config.rs            Config loading
├── db.rs                Encrypted SQLite (AES-256-GCM)
├── ssh.rs               SshSessionManager (ControlMaster pool)
├── fetch.rs             Background data fetch service
├── export.rs            JSON export/import
├── bgp/
│   ├── mod.rs           BGP types + parsers
│   └── naming.rs        Policy naming conventions
├── router/
│   ├── mod.rs           RouterBackend enum dispatch
│   ├── cisco.rs         Cisco IOS/IOS-XE
│   ├── vyos.rs          VyOS (FRRouting)
│   ├── cumulus.rs       Cumulus Linux 5.x (FRR + NVUE)
│   ├── citrix.rs        Citrix VPX
│   ├── pfsense.rs       pfSense
│   ├── fortigate.rs     FortiGate (VDOM)
│   ├── a10.rs           A10 Networks ADC (ACOS)
│   ├── mikrotik.rs      Native RouterOS 7.24.7 (domain/read/apply/filter modules)
│   └── commands/        Vendor-specific CLI generation
└── ui/
    ├── mod.rs            Layout, colour palette, overlays
    ├── dashboard.rs      Tab 1
    ├── peers.rs          Tab 2
    ├── routes.rs         Tab 3
    ├── config_tab.rs     Tab 4
    ├── logs.rs           Tab 5
    ├── router_editor.rs  Tab 6
    ├── conn_log.rs       Tab 7 + ping monitor
    ├── neighbor_wizard.rs
    ├── routemap_editor.rs
    ├── prefixlist_editor.rs
    ├── communitylist_editor.rs
    ├── project_popup.rs
    └── help_overlay.rs
```

---

## Contributing

Contributions welcome — bug fixes, new vendor backends, parser improvements.

```bash
git clone https://github.com/rammses/bgp-display.git
cd bgp-display
cargo build && cargo clippy -- -D warnings
```

See [AGENTS.md](AGENTS.md) for architecture details and the vendor backend guide.

---

## License

MIT
