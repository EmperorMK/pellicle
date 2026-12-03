use crate::crypto::{seal_bytes, unseal_bytes};
use async_trait::async_trait;
use pellicle_core::{
    generate_id, generate_lease_token, generate_placeholder, now_unix_secs, AuditEvent,
    AuditEventKind, AuthorizedSwap, CapabilityLease, DenialReason, DeniedPlaceholder,
    IssueLeaseInput, LeaseDenialReason, RegisterSecretInput, ResolveDecision, ResolveRequest,
    SecretMetadata, SecretRecord, TargetContext, UndoResult, VaultBackend, VaultError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
enum UndoEntry {
    RestorableSecret {
        secret: SecretRecord,
    },
    AddedSecret {
        secret_id: String,
        previous: Option<SecretRecord>,
    },
    RevokedLease {
        lease_id: String,
        prev_revoked: bool,
        prev_revoked_at: Option<u64>,
        prev_revoked_reason: Option<String>,
    },
}

#[derive(Default, Serialize, Deserialize)]
struct VaultState {
    secrets: BTreeMap<String, SecretRecord>,
    leases: BTreeMap<String, CapabilityLease>,
    audit: Vec<AuditEvent>,
    #[serde(default)]
    undo_stack: Vec<UndoEntry>,
}

pub struct LocalVault {
    state: Arc<RwLock<VaultState>>,
    persist_path: Option<PathBuf>,
    master_key: Option<Zeroizing<[u8; 32]>>,
}

impl LocalVault {
    pub fn in_memory() -> Self {
        Self {
            state: Arc::new(RwLock::new(VaultState::default())),
            persist_path: None,
            master_key: None,
        }
    }

    pub fn open_or_create(
        path: impl AsRef<Path>,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        let state = if path.exists() {
            let sealed = fs::read(&path)
                .map_err(|e| VaultError::Storage(format!("failed reading vault {}: {e}", path.display())))?;
            let plaintext = unseal_bytes(&master_key, &sealed)?;
            serde_json::from_slice::<VaultState>(&plaintext)
                .map_err(|e| VaultError::Storage(format!("corrupt vault json: {e}")))?
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| VaultError::Storage(format!("create vault dir failed: {e}")))?;
                }
            }
            let empty = VaultState::default();
            persist_state(&path, &master_key, &empty)?;
            empty
        };

        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            persist_path: Some(path),
            master_key: Some(master_key),
        })
    }

    fn flush_locked(&self, state: &VaultState) -> Result<(), VaultError> {
        if let (Some(path), Some(key)) = (&self.persist_path, &self.master_key) {
            persist_state(path, key, state)?;
        }
        Ok(())
    }
}

fn persist_state(path: &Path, key: &[u8; 32], state: &VaultState) -> Result<(), VaultError> {
    let raw = Zeroizing::new(
        serde_json::to_vec(state)
            .map_err(|e| VaultError::Storage(format!("serialize vault failed: {e}")))?,
    );
    let sealed = seal_bytes(key, &raw)?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &sealed)
        .map_err(|e| VaultError::Storage(format!("write temp vault failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
        .map_err(|e| VaultError::Storage(format!("rename vault failed: {e}")))?;
    Ok(())
}

#[async_trait]
impl VaultBackend for LocalVault {
    async fn resolve_and_authorize(
        &self,
        req: ResolveRequest,
    ) -> Result<ResolveDecision, VaultError> {
        let now = now_unix_secs();
        let mut state = self.state.write().await;

        let by_placeholder: HashMap<&str, &SecretRecord> = state
            .secrets
            .values()
            .map(|s| (s.placeholder.as_str(), s))
            .collect();

        let lease_id_opt = req.lease_token.as_ref().and_then(|tok| {
            state
                .leases
                .values()
                .find(|l| l.lease_token == *tok)
                .map(|l| l.lease_id.clone())
        });

        let dest_label = match &req.target {
            TargetContext::Http {
                host,
                port,
                method,
                path,
            } => format!("{method} https://{host}:{port}{path}"),
            TargetContext::Mcp {
                server_id,
                tool_name,
                method,
            } => format!(
                "mcp://{}/{} ({})",
                server_id,
                tool_name.as_deref().unwrap_or("*"),
                method
            ),
        };

        let mut swaps = Vec::new();
        let mut denied = Vec::new();
        let mut unknown_placeholders = Vec::new();
        let mut new_events = Vec::new();

        for ph in &req.placeholders {
            let Some(secret) = by_placeholder.get(ph.as_str()).copied() else {
                unknown_placeholders.push(ph.clone());
                continue;
            };

            // 1. Strict destination pinning check
            let pin_ok = match &req.target {
                TargetContext::Http {
                    host,
                    port,
                    method,
                    path,
                } => secret
                    .pinned_hosts
                    .iter()
                    .any(|pin| pin.matches(host, *port, method, path)),
                TargetContext::Mcp {
                    server_id,
                    tool_name,
                    ..
                } => secret
                    .pinned_mcp_servers
                    .iter()
                    .any(|pin| pin.matches(server_id, tool_name.as_deref())),
            };

            if !pin_ok {
                let (reason, kind, detail) = match &req.target {
                    TargetContext::Http { host, .. } => (
                        DenialReason::HostPinMismatch,
                        AuditEventKind::HostPinMismatchBlockedOrDummy,
                        format!(
                            "destination host '{}' is not pinned for secret '{}'; real credential withheld",
                            host, secret.id
                        ),
                    ),
                    TargetContext::Mcp {
                        server_id,
                        tool_name,
                        ..
                    } => (
                        DenialReason::McpPinMismatch,
                        AuditEventKind::McpPinMismatchBlockedOrDummy,
                        format!(
                            "mcp server '{}' tool '{}' is not pinned for secret '{}'; real credential withheld",
                            server_id,
                            tool_name.as_deref().unwrap_or("*"),
                            secret.id
                        ),
                    ),
                };
                denied.push(DeniedPlaceholder {
                    secret_id: secret.id.clone(),
                    placeholder: ph.clone(),
                    reason,
                });
                new_events.push(AuditEvent {
                    timestamp: now,
                    kind,
                    secret_id: Some(secret.id.clone()),
                    lease_id: lease_id_opt.clone(),
                    agent_id: lease_id_opt
                        .as_ref()
                        .and_then(|id| state.leases.get(id).map(|l| l.agent_id.clone())),
                    destination: dest_label.clone(),
                    detail,
                });
                continue;
            }

            // 2. Revocable capability lease check
            let lease_check = match (&req.lease_token, &lease_id_opt) {
                (None, _) => Err(LeaseDenialReason::MissingLease),
                (Some(_), None) => Err(LeaseDenialReason::InvalidLeaseToken),
                (Some(_), Some(lid)) => {
                    let lease = &state.leases[lid];
                    lease.check_active(now).and_then(|_| {
                        if !lease.allows_secret(&secret.id) {
                            Err(LeaseDenialReason::SecretNotInLeaseScope)
                        } else {
                            match &req.target {
                                TargetContext::Http { host, .. } => {
                                    if !lease.allows_host(host) {
                                        Err(LeaseDenialReason::HostNotInLeaseScope)
                                    } else {
                                        Ok(())
                                    }
                                }
                                TargetContext::Mcp { tool_name, .. } => {
                                    if !lease.allows_mcp_tool(tool_name.as_deref()) {
                                        Err(LeaseDenialReason::McpToolNotInLeaseScope)
                                    } else {
                                        Ok(())
                                    }
                                }
                            }
                        }
                    })
                }
            };

            match lease_check {
                Ok(()) => {
                    swaps.push(AuthorizedSwap {
                        secret_id: secret.id.clone(),
                        placeholder: ph.clone(),
                        real_secret: secret.real_secret.clone(),
                    });
                }
                Err(reason) => {
                    denied.push(DeniedPlaceholder {
                        secret_id: secret.id.clone(),
                        placeholder: ph.clone(),
                        reason: DenialReason::Lease(reason.clone()),
                    });
                    new_events.push(AuditEvent {
                        timestamp: now,
                        kind: AuditEventKind::LeaseDenied,
                        secret_id: Some(secret.id.clone()),
                        lease_id: lease_id_opt.clone(),
                        agent_id: lease_id_opt
                            .as_ref()
                            .and_then(|id| state.leases.get(id).map(|l| l.agent_id.clone())),
                        destination: dest_label.clone(),
                        detail: format!("capability lease denied: {:?}", reason),
                    });
                }
            }
        }

        // Increment lease usage atomically once per authorized request that performs swaps
        if !swaps.is_empty() {
            if let Some(lid) = &lease_id_opt {
                if let Some(lease) = state.leases.get_mut(lid) {
                    lease.uses += 1;
                    let agent = lease.agent_id.clone();
                    for s in &swaps {
                        new_events.push(AuditEvent {
                            timestamp: now,
                            kind: AuditEventKind::SecretInjected,
                            secret_id: Some(s.secret_id.clone()),
                            lease_id: Some(lid.clone()),
                            agent_id: Some(agent.clone()),
                            destination: dest_label.clone(),
                            detail: format!("injected credential for '{}' onto wire", s.secret_id),
                        });
                    }
                }
            }
        }

        if !new_events.is_empty() {
            state.audit.extend(new_events);
            if state.audit.len() > 2000 {
                let excess = state.audit.len() - 2000;
                state.audit.drain(0..excess);
            }
            self.flush_locked(&state)?;
        }

        Ok(ResolveDecision {
            swaps,
            denied,
            unknown_placeholders,
        })
    }

    async fn list_secrets(&self) -> Result<Vec<SecretMetadata>, VaultError> {
        let state = self.state.read().await;
        Ok(state.secrets.values().map(SecretMetadata::from).collect())
    }

    async fn list_leases(&self) -> Result<Vec<CapabilityLease>, VaultError> {
        let state = self.state.read().await;
        Ok(state.leases.values().cloned().collect())
    }

    async fn issue_lease(&self, input: IssueLeaseInput) -> Result<CapabilityLease, VaultError> {
        let now = now_unix_secs();
        let lease = CapabilityLease {
            lease_id: generate_id("lease"),
            lease_token: generate_lease_token(),
            agent_id: input.agent_id.clone(),
            secret_ids: input.secret_ids,
            allowed_hosts: input.allowed_hosts,
            allowed_mcp_tools: input.allowed_mcp_tools,
            issued_at: now,
            expires_at: now.saturating_add(input.ttl_secs),
            max_uses: input.max_uses,
            uses: 0,
            revoked: false,
            revoked_at: None,
            revoked_reason: None,
        };
        let mut state = self.state.write().await;
        state.leases.insert(lease.lease_id.clone(), lease.clone());
        state.audit.push(AuditEvent {
            timestamp: now,
            kind: AuditEventKind::LeaseIssued,
            secret_id: None,
            lease_id: Some(lease.lease_id.clone()),
            agent_id: Some(lease.agent_id.clone()),
            destination: "vault".into(),
            detail: format!("issued lease {} for agent {}", lease.lease_id, lease.agent_id),
        });
        self.flush_locked(&state)?;
        Ok(lease)
    }

    async fn revoke_lease(
        &self,
        lease_id: &str,
        reason: Option<String>,
    ) -> Result<CapabilityLease, VaultError> {
        let now = now_unix_secs();
        let mut state = self.state.write().await;
        let lease = state
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| VaultError::LeaseNotFound(lease_id.to_string()))?;
        let undo_entry = UndoEntry::RevokedLease {
            lease_id: lease.lease_id.clone(),
            prev_revoked: lease.revoked,
            prev_revoked_at: lease.revoked_at,
            prev_revoked_reason: lease.revoked_reason.clone(),
        };
        lease.revoked = true;
        lease.revoked_at = Some(now);
        lease.revoked_reason = reason.clone();
        let updated = lease.clone();
        state.undo_stack.push(undo_entry);
        if state.undo_stack.len() > 20 {
            state.undo_stack.remove(0);
        }
        state.audit.push(AuditEvent {
            timestamp: now,
            kind: AuditEventKind::LeaseRevoked,
            secret_id: None,
            lease_id: Some(updated.lease_id.clone()),
            agent_id: Some(updated.agent_id.clone()),
            destination: "vault".into(),
            detail: format!(
                "revoked lease {}: {}",
                updated.lease_id,
                reason.unwrap_or_else(|| "operator revoked".into())
            ),
        });
        self.flush_locked(&state)?;
        Ok(updated)
    }

    async fn register_secret(
        &self,
        input: RegisterSecretInput,
    ) -> Result<SecretMetadata, VaultError> {
        let placeholder = input
            .placeholder
            .unwrap_or_else(|| generate_placeholder(&input.id));
        let record = SecretRecord {
            id: input.id.clone(),
            env_var: input.env_var,
            placeholder,
            real_secret: Zeroizing::new(input.real_secret),
            pinned_hosts: input.pinned_hosts,
            pinned_mcp_servers: input.pinned_mcp_servers,
            created_at: now_unix_secs(),
        };
        let meta = SecretMetadata::from(&record);
        let mut state = self.state.write().await;
        let previous = state.secrets.insert(record.id.clone(), record);
        state.undo_stack.push(UndoEntry::AddedSecret {
            secret_id: meta.id.clone(),
            previous,
        });
        if state.undo_stack.len() > 20 {
            state.undo_stack.remove(0);
        }
        self.flush_locked(&state)?;
        Ok(meta)
    }

    async fn remove_secret(&self, secret_id: &str) -> Result<(), VaultError> {
        let mut state = self.state.write().await;
        let removed = state
            .secrets
            .remove(secret_id)
            .ok_or_else(|| VaultError::SecretNotFound(secret_id.to_string()))?;
        state
            .undo_stack
            .push(UndoEntry::RestorableSecret { secret: removed });
        if state.undo_stack.len() > 20 {
            state.undo_stack.remove(0);
        }
        self.flush_locked(&state)?;
        Ok(())
    }

    async fn render_placeholder_env(&self) -> Result<BTreeMap<String, String>, VaultError> {
        let state = self.state.read().await;
        let mut env = BTreeMap::new();
        for sec in state.secrets.values() {
            env.insert(sec.env_var.clone(), sec.placeholder.clone());
        }
        Ok(env)
    }

    async fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, VaultError> {
        let state = self.state.read().await;
        let start = state.audit.len().saturating_sub(limit);
        Ok(state.audit[start..].to_vec())
    }

    async fn record_audit(&self, event: AuditEvent) -> Result<(), VaultError> {
        let mut state = self.state.write().await;
        state.audit.push(event);
        if state.audit.len() > 2000 {
            let excess = state.audit.len() - 2000;
            state.audit.drain(0..excess);
        }
        self.flush_locked(&state)?;
        Ok(())
    }

    async fn undo_last_action(&self) -> Result<UndoResult, VaultError> {
        let now = now_unix_secs();
        let mut state = self.state.write().await;
        let entry = state.undo_stack.pop().ok_or(VaultError::NothingToUndo)?;
        let result = match entry {
            UndoEntry::RestorableSecret { secret } => {
                let id = secret.id.clone();
                state.secrets.insert(id.clone(), secret);
                UndoResult {
                    action: "restored_secret".into(),
                    target_id: id.clone(),
                    detail: format!("Restored removed secret '{id}'"),
                }
            }
            UndoEntry::AddedSecret {
                secret_id,
                previous,
            } => {
                if let Some(prev) = previous {
                    state.secrets.insert(secret_id.clone(), prev);
                    UndoResult {
                        action: "reverted_secret".into(),
                        target_id: secret_id.clone(),
                        detail: format!("Reverted secret '{secret_id}' to its previous value"),
                    }
                } else {
                    state.secrets.remove(&secret_id);
                    UndoResult {
                        action: "removed_added_secret".into(),
                        target_id: secret_id.clone(),
                        detail: format!("Removed newly added secret '{secret_id}'"),
                    }
                }
            }
            UndoEntry::RevokedLease {
                lease_id,
                prev_revoked,
                prev_revoked_at,
                prev_revoked_reason,
            } => {
                let lease = state
                    .leases
                    .get_mut(&lease_id)
                    .ok_or_else(|| VaultError::LeaseNotFound(lease_id.clone()))?;
                lease.revoked = prev_revoked;
                lease.revoked_at = prev_revoked_at;
                lease.revoked_reason = prev_revoked_reason;
                UndoResult {
                    action: "unrevoked_lease".into(),
                    target_id: lease_id.clone(),
                    detail: format!("Restored capability lease '{lease_id}'"),
                }
            }
        };
        state.audit.push(AuditEvent {
            timestamp: now,
            kind: AuditEventKind::UndoApplied,
            secret_id: None,
            lease_id: None,
            agent_id: None,
            destination: "vault".into(),
            detail: result.detail.clone(),
        });
        self.flush_locked(&state)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decode_master_key_hex, generate_master_key};
    use pellicle_core::HostPin;

    #[tokio::test]
    async fn local_vault_encrypts_secrets_at_rest_and_rejects_wrong_key() {
        let dir = std::env::temp_dir().join(format!("pellicle_test_{}", generate_id("v")));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.enc");
        let key = generate_master_key();
        let real_secret = "sk-super-secret-never-plaintext-on-disk";

        {
            let v = LocalVault::open_or_create(&vault_path, key.clone()).unwrap();
            v.register_secret(RegisterSecretInput {
                id: "openai".into(),
                env_var: "OPENAI_API_KEY".into(),
                real_secret: real_secret.into(),
                placeholder: None,
                pinned_hosts: vec![HostPin::exact("api.openai.com").with_port(443)],
                pinned_mcp_servers: vec![],
            })
            .await
            .unwrap();
        }

        // Verify plaintext real_secret does NOT appear anywhere on disk
        let raw_disk = fs::read_to_string(&vault_path).unwrap();
        assert!(!raw_disk.contains(real_secret));

        // Wrong key fails decryption
        let wrong_key = decode_master_key_hex(&"00".repeat(32)).unwrap();
        assert!(LocalVault::open_or_create(&vault_path, wrong_key).is_err());

        // Correct key restores vault cleanly
        let reopened = LocalVault::open_or_create(&vault_path, key).unwrap();
        let secrets = reopened.list_secrets().await.unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].id, "openai");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn undo_restores_removed_secret_and_revoked_lease() {
        let v = LocalVault::in_memory();
        v.register_secret(RegisterSecretInput {
            id: "openai".into(),
            env_var: "OPENAI_API_KEY".into(),
            real_secret: "sk-undo-test".into(),
            placeholder: None,
            pinned_hosts: vec![HostPin::exact("api.openai.com")],
            pinned_mcp_servers: vec![],
        })
        .await
        .unwrap();
        let lease = v
            .issue_lease(IssueLeaseInput {
                agent_id: "a1".into(),
                secret_ids: vec!["openai".into()],
                allowed_hosts: vec![],
                allowed_mcp_tools: None,
                ttl_secs: 600,
                max_uses: None,
            })
            .await
            .unwrap();

        v.revoke_lease(&lease.lease_id, Some("mistake".into()))
            .await
            .unwrap();
        assert!(v.list_leases().await.unwrap()[0].revoked);

        let u1 = v.undo_last_action().await.unwrap();
        assert_eq!(u1.action, "unrevoked_lease");
        assert!(!v.list_leases().await.unwrap()[0].revoked);

        v.remove_secret("openai").await.unwrap();
        assert!(v.list_secrets().await.unwrap().is_empty());

        let u2 = v.undo_last_action().await.unwrap();
        assert_eq!(u2.action, "restored_secret");
        assert_eq!(v.list_secrets().await.unwrap().len(), 1);
    }
}
