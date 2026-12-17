use super::peer_routes::draw_peer_route_view;
use crate::{
    app::{App, FilterMode},
    bgp::{BgpState, MtuProbeState},
    ui::{
        fmt_num, state_style, C_BORDER, C_DIM, C_EBGP, C_ERROR, C_ESTABLISHED, C_HEADER, C_IBGP,
        C_SELECTED, C_WARN,
    },
};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
    Frame,
};

// ─── Peers tab ────────────────────────────────────────────────────────────────

pub fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    // Per-peer route drill-down replaces the normal view
    if app.peer_route_view.is_some() {
        draw_peer_route_view(f, app, area);
        return;
    } // Split off a filter bar between table and detail when filter is active
    let (table_area, filter_area, detail_area) = if app.peer_filter_mode != FilterMode::Off {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(0),
                Constraint::Length(3),
                Constraint::Length(19),
            ])
            .split(area);
        (chunks[0], Some(chunks[1]), chunks[2])
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(19)])
            .split(area);
        (chunks[0], None, chunks[1])
    };

    draw_peer_table(f, app, table_area);
    if let Some(fa) = filter_area {
        draw_filter_bar(
            f,
            &app.peer_filter,
            app.peer_filter_mode == FilterMode::Typing,
            fa,
        );
    }
    draw_peer_detail(f, app, detail_area);
}

// ─── Peer table ───────────────────────────────────────────────────────────────

fn peer_state_cell(state: &BgpState) -> Cell<'static> {
    Cell::from(state.as_str().to_string()).style(state_style(state))
}

fn draw_peer_table(f: &mut Frame, app: &mut App, area: Rect) {
    let router_name = app
        .selected_router()
        .map(|r| r.name.clone())
        .unwrap_or_else(|| "—".into());

    let comware = app.is_comware_selected();
    let columns = if comware {
        &[
            "VPN instance",
            "Family",
            "Neighbor",
            "Remote AS",
            "State",
            "Uptime",
            "Pfx/Rx",
        ][..]
    } else {
        &[
            "Neighbor",
            "Remote AS",
            "Type",
            "State",
            "Uptime",
            "Pfx/Rx",
            "Pfx/Tx",
            "RM-In",
            "RM-Out",
            "Description",
        ][..]
    };
    let header = Row::new(columns.iter().map(|&label| {
        Cell::from(label).style(Style::default().fg(C_HEADER).add_modifier(Modifier::BOLD))
    }))
    .height(1)
    .style(Style::default().add_modifier(Modifier::UNDERLINED));

    let rows: Vec<Row> = app
        .peer_indices
        .iter()
        .map(|&idx| {
            let peer = &app.current_peers[idx];
            let type_style = if peer.session_type() == "Unknown" {
                Style::default().fg(C_DIM)
            } else if peer.session_type() == "iBGP" {
                Style::default().fg(C_IBGP)
            } else {
                Style::default().fg(C_EBGP)
            };

            if comware {
                let scope = match &peer.key {
                    Some(crate::bgp::PeerKey::Comware { scope, .. }) => Some(scope),
                    _ => None,
                };
                return Row::new([
                    Cell::from(
                        scope
                            .map_or("—", |scope| {
                                scope.vpn_instance.as_deref().unwrap_or("(public)")
                            })
                            .to_owned(),
                    ),
                    Cell::from(scope.map_or("—", |scope| scope.family.label())),
                    Cell::from(peer.neighbor_ip.clone()),
                    Cell::from(crate::bgp::known_text(peer.remote_as)),
                    peer_state_cell(&peer.state),
                    Cell::from(peer.uptime.as_deref().unwrap_or("—").to_owned()),
                    Cell::from(fmt_num(peer.prefixes_received)),
                ])
                .height(1);
            }
            Row::new(vec![
                Cell::from(peer.neighbor_ip.clone()),
                Cell::from(crate::bgp::known_text(peer.remote_as)),
                Cell::from(peer.session_type().to_string()).style(type_style),
                peer_state_cell(&peer.state),
                Cell::from(peer.uptime.as_deref().unwrap_or("—").to_string()),
                Cell::from(fmt_num(peer.prefixes_received)),
                Cell::from(fmt_num(peer.prefixes_advertised)),
                Cell::from(peer.route_map_in.as_deref().unwrap_or("—").to_string()),
                Cell::from(peer.route_map_out.as_deref().unwrap_or("—").to_string()),
                Cell::from(peer.description.as_deref().unwrap_or("").to_string()),
            ])
            .height(1)
        })
        .collect();

    let total = app.current_peers.len();
    let shown = app.peer_indices.len();
    let title = if app.peer_filter_mode != FilterMode::Off {
        format!(" BGP Peers: {} ({}/{} match) ", router_name, shown, total)
    } else {
        format!(" BGP Peers: {} ({} peers) ", router_name, total)
    };

    let widths = if comware {
        &[
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Min(15),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(9),
            Constraint::Length(7),
        ][..]
    } else {
        &[
            Constraint::Length(16),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Min(16),
        ][..]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_BORDER))
                .title(Span::styled(title, Style::default().fg(C_HEADER))),
        )
        .row_highlight_style(
            Style::default()
                .bg(ratatui::style::Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    f.render_stateful_widget(table, area, &mut app.peer_table_state);
}

// ─── Peer detail pane ─────────────────────────────────────────────────────────

fn draw_peer_detail(f: &mut Frame, app: &App, area: Rect) {
    let selected = app.peer_table_state.selected();
    // Resolve through the filter index map to the actual peer
    let peer = selected
        .and_then(|i| app.peer_indices.get(i))
        .and_then(|&idx| app.current_peers.get(idx));

    let mut lines: Vec<Line> = if let Some(p) = peer {
        let type_color = if p.session_type() == "Unknown" {
            C_DIM
        } else if p.session_type() == "iBGP" {
            C_IBGP
        } else {
            C_EBGP
        };

        vec![
            Line::from(vec![
                kv("  Neighbor   ", p.display_name().into_owned()),
                Span::raw("   "),
                kv("Session ", p.session_type().to_string()),
                Span::styled(
                    format!("  ({}) ", p.session_type()),
                    Style::default().fg(type_color),
                ),
            ]),
            Line::from(vec![
                kv("  State     ", p.state.to_string()),
                Span::raw("   "),
                kv("Uptime ", p.uptime.clone().unwrap_or_else(|| "—".into())),
            ]),
            Line::from(vec![
                kv("  Msg Rcvd  ", fmt_num(p.msg_rcvd)),
                Span::raw("   "),
                kv("Msg Sent ", fmt_num(p.msg_sent)),
            ]),
            Line::from(vec![
                kv(
                    "  Hold Time ",
                    p.hold_time
                        .map(|n| format!("{n}s"))
                        .unwrap_or_else(|| "N/A (native raw)".into()),
                ),
                Span::raw("   "),
                kv(
                    "Keepalive ",
                    p.keepalive
                        .map(|n| format!("{n}s"))
                        .unwrap_or_else(|| "N/A (native raw)".into()),
                ),
                Span::raw("   "),
                kv("Auth ", bool_str(p.password_configured).into()),
            ]),
            Line::from(vec![
                kv("  NH-Self   ", bool_str(p.next_hop_self).to_string()),
                Span::raw("   "),
                kv("RR-Client ", bool_str(p.route_reflector_client).to_string()),
            ]),
            Line::from(vec![
                kv(
                    "  RM-In     ",
                    p.route_map_in.clone().unwrap_or_else(|| "—".into()),
                ),
                Span::raw("   "),
                kv(
                    "RM-Out    ",
                    p.route_map_out.clone().unwrap_or_else(|| "—".into()),
                ),
            ]),
            Line::from(vec![
                kv(
                    "  Upd-Src   ",
                    p.update_source
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "—".into()),
                ),
                Span::raw("   "),
                kv(
                    "Communities ",
                    if p.native_source.is_some() {
                        "N/A (native raw)".into()
                    } else {
                        p.communities.join(" ")
                    },
                ),
            ]),
            Line::from(vec![
                kv("  Resets    ", crate::bgp::known_text(p.reset_count)),
                Span::raw("   "),
                kv("Notifs Sent ", crate::bgp::known_text(p.notifs_sent)),
                Span::raw("   "),
                kv("Rcvd ", crate::bgp::known_text(p.notifs_rcvd)),
            ]),
            {
                let reason = p.last_reset_reason.clone().unwrap_or_else(|| "—".into());
                Line::from(vec![
                    Span::styled("  Last Reset  ", Style::default().fg(C_DIM)),
                    Span::raw(reason),
                ])
            },
            Line::from(vec![
                kv("  BFD       ", {
                    match p.bfd_state.as_deref() {
                        Some(s) => s.to_string(),
                        None => "—".into(),
                    }
                }),
                Span::raw("   "),
                kv("MTU probe ", {
                    match &p.mtu_probe {
                        None if p.native_source.is_some() => "N/A (native MTU unavailable)".into(),
                        None => "— (m to probe)".into(),
                        Some(MtuProbeState::Running) => "⏳ running…".into(),
                        Some(MtuProbeState::Ok(n)) => format!("✅ ≥{n} B"),
                        Some(MtuProbeState::Degraded(n)) => format!("⚠️ {n} B (tunnel?)"),
                        Some(MtuProbeState::Failed(e)) => format!("❌ {e}"),
                    }
                }),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            "  Select a peer with ↑/↓",
            Style::default().fg(C_DIM),
        ))]
    };

    if let Some(peer) = peer {
        if let Some(source) = &peer.native_source {
            lines.insert(
                0,
                Line::from(format!(
                    "  Administrative disabled: {} — separate from runtime",
                    crate::bgp::known_text(peer.admin_disabled)
                )),
            );
            lines.push(Line::from(format!(
                "  Raw native observations (unmapped values): {source}"
            )));
        }
    }

    let peer_for_history = selected
        .and_then(|i| app.peer_indices.get(i))
        .and_then(|&idx| app.current_peers.get(idx));

    if let Some(p) = peer_for_history {
        if let Some(router) = app.selected_router() {
            let key = (router.id, p.identity());
            if let Some(history) = app.peer_state_history.get(&key) {
                if !history.is_empty() {
                    lines.push(Line::from(Span::styled(
                        "  ── State History ─────────────────────",
                        Style::default().fg(C_DIM),
                    )));
                    let start = history.len().saturating_sub(5);
                    for (ts, old_s, new_s) in history.iter().skip(start) {
                        let time_str = ts.format("%H:%M:%S").to_string();
                        let arrow_color = if new_s == "Established" {
                            C_ESTABLISHED
                        } else if old_s == "Established" {
                            C_ERROR
                        } else {
                            C_WARN
                        };
                        lines.push(Line::from(vec![
                            Span::styled(format!("  {time_str}  "), Style::default().fg(C_DIM)),
                            Span::styled(
                                format!("{old_s} → {new_s}"),
                                Style::default().fg(arrow_color),
                            ),
                        ]));
                    }
                }
            }
        }
    }

    let title = selected
        .and_then(|i| app.peer_indices.get(i))
        .and_then(|&idx| app.current_peers.get(idx))
        .map(|p| format!(" Peer Detail: {} ", p.display_name()))
        .unwrap_or_else(|| " Peer Detail ".into());

    let para = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(C_BORDER))
            .title(Span::styled(title, Style::default().fg(C_SELECTED))),
    );
    f.render_widget(para, area);
}

fn kv(key: &str, val: String) -> Span<'static> {
    Span::raw(format!("{key}{val}"))
}

fn bool_str(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "Yes",
        Some(false) => "No",
        None => "N/A",
    }
}

// ─── Filter bar ───────────────────────────────────────────────────────────────

fn draw_filter_bar(f: &mut Frame, filter: &str, is_typing: bool, area: Rect) {
    let cursor = if is_typing { "▌" } else { "" };
    let hint = if is_typing {
        " Enter: apply  Esc: clear"
    } else {
        " /: edit  Esc: clear"
    };
    let content = Line::from(vec![
        Span::styled(
            format!(" / {filter}{cursor}"),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(hint.to_string(), Style::default().fg(C_DIM)),
    ]);
    let border_style = if is_typing {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(C_WARN)
    };
    let para = Paragraph::new(content).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(Span::styled(" Filter ", Style::default().fg(C_SELECTED))),
    );
    f.render_widget(para, area);
}
