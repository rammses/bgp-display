use anyhow::Result;
use crossterm::event::{Event, EventStream, KeyEvent};
use futures::StreamExt;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

// ─── App Events ───────────────────────────────────────────────────────────────

pub enum AppEvent {
    Key(KeyEvent),
    Tick,
    Resize,
    /// Result of a background TCP reachability probe.
    /// The Option<Duration> is the round-trip time (None = unreachable/timeout).
    PingResult(Uuid, Option<std::time::Duration>),
    /// BGP summary fetched successfully (includes pre-rendered config stanza).
    BgpData(Uuid, Box<crate::bgp::BgpSummary>, String),
    /// Comware refresh completion correlated to the saved router's current request.
    ComwareRefresh(
        Uuid,
        Uuid,
        Result<Box<crate::router::comware::ComwareSnapshot>, String>,
    ),
    /// BGP fetch failed for a router.
    BgpError(Uuid, String),
    NativeData(Uuid, Uuid, Box<crate::router::mikrotik::NativeDiscovery>),
    NativeError(Uuid, Uuid, String),
    MikroTikEditorInstances(Uuid, Result<(bool, Vec<String>), String>),
    MikroTikEditorCreated(Uuid, Result<(), String>),
    MikroTikApplied(crate::router::mikrotik::NativeReceipt),
    NativeRoutes(
        crate::app::NativeRouteRequest,
        crate::router::mikrotik::NativeRead<Vec<crate::bgp::BgpRoute>>,
    ),
    /// BGP route table fetched successfully.
    RouteData(Uuid, Vec<crate::bgp::BgpRoute>),
    /// Route-map detail (entries + expanded prefix/community lists) fetched.
    RouteMapDetail(Uuid, Box<crate::bgp::RouteMapDetail>),
    /// Per-peer routes fetched (received or advertised).
    PeerRoutes(PeerRouteRequest, Vec<crate::bgp::BgpRoute>),
    /// Per-peer routes fetch failed.
    PeerRoutesError(PeerRouteRequest, String),
    /// Path-MTU probe result. The u16 is the max IP-frame size that succeeded (0 = all failed).
    MtuProbeResult(Uuid, IpAddr, u16),
    /// Path-MTU probe could not be executed (SSH error etc.).
    MtuProbeError(Uuid, IpAddr, String),
    /// SSH ControlMaster warm-up completed: (ready_count, failed: Vec<(name, error)>).
    SshWarmComplete(usize, Vec<(String, String)>),
    /// Periodic SSH health-check report: (healthy, re-warmed, still_dead).
    SshHealthReport {
        healthy: usize,
        rewarmed: usize,
        dead: Vec<String>,
    },
    /// Parsed prefix-list and community-list data from policy stanza fetch.
    PolicyData {
        router_id: Uuid,
        prefix_lists: std::collections::HashMap<String, Vec<crate::bgp::PrefixListEntry>>,
        community_lists: std::collections::HashMap<String, Vec<crate::bgp::CommunityListEntry>>,
    },
    /// Config commands successfully applied to a router.
    ConfigApplied {
        router_id: Uuid,
        description: String,
    },
    /// Config push failed.
    ConfigError {
        router_id: Uuid,
        description: String,
        error: String,
    },
}

// ─── Fetch Requests (App → DataFetchService) ────────────────────────────────

/// Messages sent from the App to the background DataFetchService.
#[expect(
    clippy::large_enum_variant,
    reason = "approved inline ApplyMikroTik(NativePreview) request contract; do not silently box or serialize intentions"
)]
pub enum FetchRequest {
    ApplyMikroTik(crate::router::mikrotik::NativePreview),
    ProbeMikroTikEditor(Uuid, Box<crate::router::RouterConfig>),
    CreateMikroTikDefaultInstance {
        request: Uuid,
        config: Box<crate::router::RouterConfig>,
        asn: u32,
        router_id: std::net::Ipv4Addr,
    },
    RefreshMikroTik {
        router_id: Uuid,
        request: Uuid,
        instance: Option<String>,
    },
    FetchNativeRoutes {
        request: crate::app::NativeRouteRequest,
        source: std::sync::Arc<crate::router::mikrotik::MikroTikSnapshot>,
    },
    // Credential-bearing control: intentionally no Debug/logging of payloads.
    UpdateNativeRegistration(crate::router::RouterConfig),
    RemoveNativeRegistration(Uuid),
    /// Full BGP refresh for a single router (summary + routes).
    RefreshRouter(Uuid),
    RefreshComware(crate::router::RouterConfig, Uuid),
    /// Refresh all connected routers (IDs supplied by caller).
    RefreshMany(Vec<Uuid>),
    /// Fetch route-map detail for a router.
    FetchRouteMap {
        router_id: Uuid,
        rm_name: String,
    },
    /// Fetch per-peer received/advertised routes.
    FetchPeerRoutes(PeerRouteRequest),
    /// Run a DF-bit MTU probe from a router to target.
    FetchMtu {
        router_id: Uuid,
        target: IpAddr,
    },
    /// TCP reachability probes: vec of (router_id, "host:port").
    Ping(Vec<(Uuid, String)>),
    /// Push CLI commands to a router and save running config.
    ApplyConfig {
        router_id: Uuid,
        commands: Vec<String>,
        description: String,
    },
    /// Rollback a previous config change by applying the stored rollback commands.
    RollbackConfig {
        router_id: Uuid,
        history_action: String,
        #[allow(dead_code)]
        history_id: Uuid,
        commands: Vec<String>,
        description: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRouteRequest {
    pub router_id: Uuid,
    pub id: Uuid,
    pub key: crate::bgp::PeerKey,
    pub direction: crate::bgp::PeerRouteDirection,
}

// ─── Event Handler ────────────────────────────────────────────────────────────

pub struct EventHandler {
    rx: mpsc::UnboundedReceiver<AppEvent>,
    /// Held so callers can clone it to inject events (e.g. ping results).
    pub tx: mpsc::UnboundedSender<AppEvent>,
}

impl EventHandler {
    pub fn new(tick_rate: Duration) -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<AppEvent>();

        // ── Tick task ─────────────────────────────────────────────────────────
        let tx_tick = tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_rate);
            loop {
                interval.tick().await;
                if tx_tick.send(AppEvent::Tick).is_err() {
                    break;
                }
            }
        });

        // ── Crossterm event reader task ───────────────────────────────────────
        let tx_ev = tx.clone();
        tokio::spawn(async move {
            let mut stream = EventStream::new();
            while let Some(Ok(event)) = stream.next().await {
                let app_event = match event {
                    Event::Key(k) => AppEvent::Key(k),
                    Event::Resize(_, _) => AppEvent::Resize,
                    _ => continue,
                };
                if tx_ev.send(app_event).is_err() {
                    break;
                }
            }
        });

        Self { rx, tx }
    }

    /// Return a sender that can be used to inject events from background tasks.
    pub fn sender(&self) -> mpsc::UnboundedSender<AppEvent> {
        self.tx.clone()
    }

    pub async fn next(&mut self) -> Result<AppEvent> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("Event channel closed"))
    }
}
