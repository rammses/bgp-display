use super::{
    apply_buf_to_draft, editor_field_value, editor_field_visible, App, ConfirmAction,
    EditorInstanceCreation, EditorMode, EDITOR_NFIELDS,
};
use crate::events::FetchRequest;
use crate::router::{RouterConfig, RouterVendor};
use uuid::Uuid;

impl App {
    // ── Router editor ─────────────────────────────────────────────────────────

    pub fn editor_start_add(&mut self) {
        self.editor_reset_instance_probe();
        self.editor_draft = Some(RouterConfig::default());
        self.editor_field = 0;
        self.editor_buf = String::new();
        self.editor_mode = EditorMode::EditField;
        self.set_status("New router — Tab/Enter: next field  Shift-Tab: prev  Esc: cancel");
    }

    pub fn editor_start_edit(&mut self) {
        if let Some(idx) = self.editor_list_state.selected() {
            if let Some(router) = self.routers.get(idx) {
                let draft = router.clone();
                self.editor_buf = editor_field_value(&draft, 0);
                self.editor_field = 0;
                self.editor_reset_instance_probe();
                self.editor_draft = Some(draft);
                self.editor_mode = EditorMode::EditField;
                self.set_status(
                    "Editing router — Tab/Enter: next field  Shift-Tab: prev  Esc: cancel",
                );
            }
        }
    }

    pub fn editor_request_delete(&mut self) {
        if let Some(idx) = self.editor_list_state.selected() {
            if idx < self.routers.len() {
                self.confirm_action = Some(ConfirmAction::DeleteRouter(self.routers[idx].id));
            }
        }
    }

    pub fn editor_delete_selected(&mut self) {
        if let Some(idx) = self.editor_list_state.selected() {
            if idx < self.routers.len() {
                let selected_id = self.selected_router().map(|router| router.id);
                let native_id = (self.routers[idx].vendor == RouterVendor::MikroTik)
                    .then_some(self.routers[idx].id);
                if let Some(id) = native_id {
                    self.invalidate_native(id);
                    self.send_fetch(FetchRequest::RemoveNativeRegistration(id));
                }
                let removed = self.routers.remove(idx);
                if removed.vendor == RouterVendor::Comware {
                    self.invalidate_comware(removed.id);
                    self.send_fetch(FetchRequest::RemoveNativeRegistration(removed.id));
                }
                self.router_status.remove(&removed.id);
                if let Some(pos) = self.all_routers.iter().position(|r| r.id == removed.id) {
                    self.all_routers.remove(pos);
                }
                self.db_delete(removed.id);
                let msg = format!("Router '{}' removed", removed.name);
                self.conn_log(msg);
                let fallback = (!self.routers.is_empty())
                    .then_some(idx.min(self.routers.len().saturating_sub(1)));
                self.editor_list_state.select(fallback);
                let selected = selected_id
                    .and_then(|id| self.routers.iter().position(|router| router.id == id))
                    .or(fallback);
                self.router_list_state.select(selected);
                if self.selected_router().map(|router| router.id) != selected_id {
                    self.reload_selected_router();
                }
                self.set_status(format!("Deleted '{}' — saved to DB", removed.name));
            }
        }
    }

    pub fn editor_save_config(&mut self) {
        // No-op: all mutations are now auto-persisted. Keep the method so
        // existing key-bindings compile without changes.
        self.set_status("All changes are auto-saved to the encrypted DB");
    }

    pub fn editor_commit_and_advance(&mut self) {
        if self.editor_field == 7 && matches!(self.editor_instances, Some(Ok((true, _)))) {
            self.editor_buf.clear();
        }
        let Some(draft) = self.editor_draft.as_mut() else {
            return;
        };
        apply_buf_to_draft(draft, self.editor_field, &self.editor_buf);
        if let Some(field) = (self.editor_field + 1..EDITOR_NFIELDS)
            .find(|&field| editor_field_visible(&draft.vendor, field))
        {
            self.editor_field = field;
            self.editor_buf = editor_field_value(draft, field);
            if field == 7 {
                self.editor_probe_instances();
            }
        } else {
            self.editor_persist_draft();
        }
    }

    pub fn editor_commit_and_retreat(&mut self) {
        self.editor_reset_instance_probe();
        let Some(draft) = self.editor_draft.as_mut() else {
            return;
        };
        apply_buf_to_draft(draft, self.editor_field, &self.editor_buf);
        if let Some(field) = (0..self.editor_field)
            .rev()
            .find(|&field| editor_field_visible(&draft.vendor, field))
        {
            self.editor_field = field;
            self.editor_buf = editor_field_value(draft, field);
        }
    }

    pub(crate) fn editor_reset_instance_probe(&mut self) {
        self.editor_instance_request = None;
        self.editor_instances = None;
        self.editor_instance_creation = None;
    }

    pub(crate) fn editor_probe_instances(&mut self) {
        let Some(draft) = self.editor_draft.as_ref().filter(|r| {
            r.vendor == RouterVendor::MikroTik && !r.hostname.is_empty() && !r.username.is_empty()
        }) else {
            return;
        };
        let request = Uuid::new_v4();
        let sent = self.fetch_tx.as_ref().is_some_and(|tx| {
            tx.send(FetchRequest::ProbeMikroTikEditor(
                request,
                Box::new(draft.clone()),
            ))
            .is_ok()
        });
        self.editor_instance_request = sent.then_some(request);
        self.editor_instances =
            (!sent).then(|| Err("Router discovery service is unavailable.".into()));
    }

    pub(crate) fn editor_cycle_instance(&mut self, forward: bool) {
        let Some(Ok((_, names))) = self
            .editor_instances
            .as_ref()
            .filter(|result| matches!(result, Ok((_, names)) if !names.is_empty()))
        else {
            return;
        };
        let current = names.iter().position(|name| name == &self.editor_buf);
        let index = match (current, forward) {
            (Some(index), true) => (index + 1) % names.len(),
            (Some(index), false) => (index + names.len() - 1) % names.len(),
            (None, true) => 0,
            (None, false) => names.len() - 1,
        };
        self.editor_buf.clone_from(&names[index]);
    }

    pub(crate) fn editor_offer_instance_creation(&mut self) {
        if matches!(self.editor_instances, Some(Ok((true, _)))) {
            self.editor_instance_creation = Some(EditorInstanceCreation::Input(String::new()));
        }
    }

    pub(crate) fn editor_instance_creation_key(&mut self, key: crossterm::event::KeyCode) {
        use crossterm::event::KeyCode;

        match (&mut self.editor_instance_creation, key) {
            (Some(EditorInstanceCreation::Applying), _) => {}
            (_, KeyCode::Esc) => self.editor_instance_creation = None,
            (Some(EditorInstanceCreation::Input(input)), KeyCode::Char(c)) => input.push(c),
            (Some(EditorInstanceCreation::Input(input)), KeyCode::Backspace) => {
                input.pop();
            }
            (Some(EditorInstanceCreation::Input(input)), KeyCode::Enter) => {
                let values: Vec<_> = input.split_whitespace().collect();
                if let [asn, router_id] = values.as_slice() {
                    if let (Ok(asn), Ok(router_id)) =
                        (asn.parse::<u32>(), router_id.parse::<std::net::Ipv4Addr>())
                    {
                        if asn != 0 && !router_id.is_unspecified() {
                            self.editor_instance_creation =
                                Some(EditorInstanceCreation::Review(asn, router_id));
                            return;
                        }
                    }
                }
                self.set_status("Enter a nonzero ASN and an IPv4 router ID separated by a space");
            }
            (Some(EditorInstanceCreation::Review(asn, router_id)), KeyCode::Enter) => {
                let Some(config) = self.editor_draft.clone() else {
                    return;
                };
                let request = Uuid::new_v4();
                let asn = *asn;
                let router_id = *router_id;
                let sent = self.fetch_tx.as_ref().is_some_and(|tx| {
                    tx.send(FetchRequest::CreateMikroTikDefaultInstance {
                        request,
                        config: Box::new(config),
                        asn,
                        router_id,
                    })
                    .is_ok()
                });
                if sent {
                    self.editor_instance_request = Some(request);
                    self.editor_instance_creation = Some(EditorInstanceCreation::Applying);
                } else {
                    self.editor_instance_creation = None;
                    self.editor_instances =
                        Some(Err("Router configuration service is unavailable.".into()));
                }
            }
            _ => {}
        }
    }

    fn editor_persist_draft(&mut self) {
        let Some(draft) = self.editor_draft.as_ref() else {
            return;
        };
        let is_new = !self.all_routers.iter().any(|r| r.id == draft.id);
        let project_index = self
            .projects
            .iter()
            .position(|project| is_new && self.active_project == Some(project.id));
        let Some(db) = self.router_db.as_ref() else {
            self.set_status("Could not save router. The database is unavailable.");
            return;
        };
        let result = match project_index {
            Some(index) => db.upsert_with_project(draft, self.projects[index].id),
            None => db.upsert(draft),
        };
        if let Err(error) = result {
            tracing::warn!(%error, "router save failed");
            self.set_status("Could not save router. Check the database log and retry.");
            return;
        }
        self.editor_reset_instance_probe();
        if let Some(draft) = self.editor_draft.take() {
            if let Some(index) = project_index {
                self.projects[index].router_ids.push(draft.id);
            }
            let native_involved = draft.vendor == RouterVendor::MikroTik
                || self
                    .all_routers
                    .iter()
                    .any(|r| r.id == draft.id && r.vendor == RouterVendor::MikroTik);
            let comware_involved = draft.vendor == RouterVendor::Comware
                || self
                    .all_routers
                    .iter()
                    .any(|r| r.id == draft.id && r.vendor == RouterVendor::Comware);
            if native_involved {
                self.invalidate_native(draft.id);
            }
            if comware_involved {
                self.invalidate_comware(draft.id);
            }
            let name = draft.name.clone();
            if let Some(pos) = self.routers.iter().position(|r| r.id == draft.id) {
                self.routers[pos] = draft.clone();
                // Also update in all_routers
                if let Some(apos) = self.all_routers.iter().position(|r| r.id == draft.id) {
                    self.all_routers[apos] = draft.clone();
                }
                self.conn_log(format!("Router '{name}' updated"));
            } else {
                self.routers.push(draft.clone());
                self.all_routers.push(draft.clone());
                let new_idx = self.routers.len() - 1;
                self.editor_list_state.select(Some(new_idx));
                if self.router_list_state.selected().is_none() {
                    self.router_list_state.select(Some(0));
                }
                self.conn_log(format!("Router '{name}' added"));
            }
            if native_involved || comware_involved {
                self.send_fetch(FetchRequest::UpdateNativeRegistration(draft.clone()));
                self.request_refresh_ids(vec![draft.id]);
                if self.selected_router().is_some_and(|r| r.id == draft.id) {
                    self.reload_selected_router();
                }
            }
            self.editor_mode = EditorMode::Browse;
            self.editor_buf.clear();
            self.set_status(format!("'{name}' saved to DB ✓"));
        }
    }

    // ── DB write helpers ──────────────────────────────────────────────────────

    fn db_delete(&self, id: Uuid) {
        if let Some(db) = self.router_db.as_ref() {
            if let Err(e) = db.delete(id) {
                eprintln!("warn: db delete failed: {e}");
            }
        }
    }
}
