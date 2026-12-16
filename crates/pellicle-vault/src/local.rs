use crate::crypto::{seal_bytes, unseal_bytes};
use async_trait::async_trait;
use pellicle_core::{
    ensure_private_parent, fsync_dir, generate_id, generate_lease_token, generate_placeholder,
    now_unix_secs, AuditEvent, AuditEventKind, AuthorizedSwap, CapabilityLease, DenialReason,
    DeniedPlaceholder, IssueLeaseInput, LeaseDenialReason, RegisterSecretInput, ResolveDecision,
    ResolveRequest, SecretMetadata, SecretRecord, TargetContext, UndoResult, VaultBackend,
    VaultError,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{RwLock, RwLockWriteGuard};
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

#[derive(Clone, Default, Serialize, Deserialize)]
struct VaultState {
    secrets: BTreeMap<String, SecretRecord>,
    leases: BTreeMap<String, CapabilityLease>,
    audit: Vec<AuditEvent>,
    #[serde(default)]
    undo_stack: Vec<UndoEntry>,
}

/// Encrypted local vault.
///
/// Single-writer discipline: every operation on a file-backed vault
/// (mutations, resolve, and reads) takes an exclusive advisory file
/// lock (`flock`) on `<vault>.lock`, then reloads the sealed state
/// from disk if another process changed it, before touching the
/// in-memory copy. That makes CLI revocation live for a running proxy
/// and stops concurrent processes from clobbering each other with
/// whole-state flushes of stale snapshots. Writes are atomic: an
/// unpredictable temp file in the same directory, fsynced, renamed
/// over the vault, then the directory is fsynced.
pub struct LocalVault {
    state: Arc<RwLock<VaultState>>,
    persist_path: Option<PathBuf>,
    master_key: Option<Zeroizing<[u8; 32]>>,
    /// Read-only snapshot (dry-run): no lock file, no directory
    /// creation, no chmod, and flushes are refused. Opening and
    /// reading write nothing at all.
    read_only: bool,
    /// Sealed bytes as last read from or written to disk, used to
    /// detect changes by other processes.
    last_sealed: StdMutex<Option<Vec<u8>>>,
}

/// RAII guard for the vault file lock. Dropping it closes the lock
/// file, which releases the flock.
struct FileLockGuard {
    _file: File,
}

fn lock_path_for(vault_path: &Path) -> PathBuf {
    let mut name = vault_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    vault_path.with_file_name(name)
}

fn open_lock_file(vault_path: &Path) -> Result<File, VaultError> {
    ensure_private_parent(vault_path)
        .map_err(|e| VaultError::Storage(format!("create vault dir failed: {e}")))?;
    let lock_path = lock_path_for(vault_path);
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(VaultError::Storage(format!(
                "refusing vault lock through symlink {}",
                lock_path.display()
            )));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(&lock_path).map_err(|e| {
        VaultError::Storage(format!(
            "open vault lock {} failed: {e}",
            lock_path.display()
        ))
    })
}

#[cfg(unix)]
fn try_flock(file: &File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if ret == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(not(unix))]
fn try_flock(_file: &File) -> std::io::Result<bool> {
    // No flock equivalent wired up off Unix; reload-on-change still
    // applies, but concurrent writers are not serialized there.
    Ok(true)
}

fn acquire_file_lock_blocking(vault_path: &Path) -> Result<FileLockGuard, VaultError> {
    let file = open_lock_file(vault_path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if ret != 0 {
            return Err(VaultError::Storage(format!(
                "flock vault lock failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(FileLockGuard { _file: file })
}

async fn acquire_file_lock(vault_path: &Path) -> Result<FileLockGuard, VaultError> {
    let file = open_lock_file(vault_path)?;
    // Poll with LOCK_NB instead of blocking a runtime thread in flock.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match try_flock(&file) {
            Ok(true) => return Ok(FileLockGuard { _file: file }),
            Ok(false) => {
                if std::time::Instant::now() >= deadline {
                    return Err(VaultError::Storage(
                        "timed out waiting for vault file lock (another pellicle process holds it)"
                            .into(),
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(e) => {
                return Err(VaultError::Storage(format!("flock vault lock failed: {e}")));
            }
        }
    }
}

fn refuse_vault_symlink(path: &Path) -> Result<(), VaultError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(VaultError::Storage(format!(
                "refusing vault through symlink {}: state files must not be symlinks",
                path.display()
            )));
        }
    }
    Ok(())
}

fn decode_state(key: &[u8; 32], sealed: &[u8]) -> Result<VaultState, VaultError> {
    let plaintext = unseal_bytes(key, sealed)?;
    serde_json::from_slice::<VaultState>(&plaintext)
        .map_err(|e| VaultError::Storage(format!("corrupt vault json: {e}")))
}

impl LocalVault {
    pub fn in_memory() -> Self {
        Self {
            state: Arc::new(RwLock::new(VaultState::default())),
            persist_path: None,
            master_key: None,
            read_only: false,
            last_sealed: StdMutex::new(None),
        }
    }

    pub fn open_or_create(
        path: impl AsRef<Path>,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        ensure_private_parent(&path)
            .map_err(|e| VaultError::Storage(format!("create vault dir failed: {e}")))?;
        refuse_vault_symlink(&path)?;
        // Serialize creation and first load against other processes.
        let _lock = acquire_file_lock_blocking(&path)?;
        let (state, sealed) = if path.exists() {
            let sealed = fs::read(&path).map_err(|e| {
                VaultError::Storage(format!("failed reading vault {}: {e}", path.display()))
            })?;
            let state = decode_state(&master_key, &sealed)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            (state, sealed)
        } else {
            let empty = VaultState::default();
            let sealed = persist_state(&path, &master_key, &empty)?;
            (empty, sealed)
        };

        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            persist_path: Some(path),
            master_key: Some(master_key),
            read_only: false,
            last_sealed: StdMutex::new(Some(sealed)),
        })
    }

    /// Opens an existing vault read-only: reads and decrypts the
    /// sealed state, writes nothing (no lock file, no directory
    /// creation, no permission changes), and refuses flushes. Used
    /// for --dry-run, which must write nothing.
    pub fn open_readonly(
        path: impl AsRef<Path>,
        master_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        refuse_vault_symlink(&path)?;
        let sealed = fs::read(&path).map_err(|e| {
            VaultError::Storage(format!("failed reading vault {}: {e}", path.display()))
        })?;
        let state = decode_state(&master_key, &sealed)?;
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            persist_path: Some(path),
            master_key: Some(master_key),
            read_only: true,
            last_sealed: StdMutex::new(Some(sealed)),
        })
    }

    /// Takes the file lock (file-backed vaults), then the in-memory
    /// write lock, then reloads from disk if another process changed
    /// the vault. Every operation goes through here so no process
    /// ever acts on a stale snapshot.
    async fn locked_state(
        &self,
    ) -> Result<(Option<FileLockGuard>, RwLockWriteGuard<'_, VaultState>), VaultError> {
        if self.read_only {
            // Snapshot semantics: no lock file, no reload, no writes.
            let state = self.state.write().await;
            return Ok((None, state));
        }
        let guard = match &self.persist_path {
            Some(path) => Some(acquire_file_lock(path).await?),
            None => None,
        };
        let mut state = self.state.write().await;
        if let (Some(path), Some(key)) = (&self.persist_path, &self.master_key) {
            self.reload_if_changed(path, key, &mut state)?;
        }
        Ok((guard, state))
    }

    fn reload_if_changed(
        &self,
        path: &Path,
        key: &[u8; 32],
        state: &mut VaultState,
    ) -> Result<(), VaultError> {
        let sealed = fs::read(path).map_err(|e| {
            VaultError::Storage(format!("failed reading vault {}: {e}", path.display()))
        })?;
        {
            let last = self.last_sealed.lock().unwrap();
            if last.as_deref() == Some(sealed.as_slice()) {
                return Ok(());
            }
        }
        *state = decode_state(key, &sealed)?;
        *self.last_sealed.lock().unwrap() = Some(sealed);
        Ok(())
    }

    /// Persists `state` atomically. Caller must hold the file lock via
    /// `locked_state`. On failure the in-memory state is rolled back
    /// to what is on disk so memory and disk never diverge silently.
    fn flush_locked(&self, state: &mut VaultState) -> Result<(), VaultError> {
        if self.read_only {
            return Err(VaultError::Storage(
                "vault opened read-only (dry-run); refusing to write".into(),
            ));
        }
        if let (Some(path), Some(key)) = (&self.persist_path, &self.master_key) {
            match persist_state(path, key, state) {
                Ok(sealed) => {
                    *self.last_sealed.lock().unwrap() = Some(sealed);
                }
                Err(e) => {
                    if let Ok(sealed) = fs::read(path) {
                        if let Ok(disk_state) = decode_state(key, &sealed) {
                            *state = disk_state;
                            *self.last_sealed.lock().unwrap() = Some(sealed);
                        }
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

/// Atomically writes the sealed state: unpredictable temp file in the
/// same directory (create_new, 0600), fsync, rename over the vault,
/// fsync the directory. Returns the sealed bytes written.
fn persist_state(path: &Path, key: &[u8; 32], state: &VaultState) -> Result<Vec<u8>, VaultError> {
    let raw = Zeroizing::new(
        serde_json::to_vec(state)
            .map_err(|e| VaultError::Storage(format!("serialize vault failed: {e}")))?,
    );
    let sealed = seal_bytes(key, &raw)?;
    refuse_vault_symlink(path)?;
    ensure_private_parent(path)
        .map_err(|e| VaultError::Storage(format!("create vault dir failed: {e}")))?;

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());

    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let mut rand = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut rand);
        let tmp = dir.join(format!(
            ".{base}.tmp.{}.{}",
            std::process::id(),
            hex::encode(rand)
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(VaultError::Storage(format!("write temp vault failed: {e}")));
            }
        };
        let write_result = file.write_all(&sealed).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Storage(format!("write temp vault failed: {e}")));
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::Storage(format!("rename vault failed: {e}")));
        }
        // Fsync the directory so the rename itself is durable.
        fsync_dir(dir)
            .map_err(|e| VaultError::Storage(format!("fsync vault directory failed: {e}")))?;
        return Ok(sealed);
    }
    Err(VaultError::Storage(format!(
        "could not create temp vault file: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".into())
    )))
}

/// Pushes an audit event with every field byte-capped and the log
/// itself bounded to the most recent 2000 events.
fn push_audit(state: &mut VaultState, event: AuditEvent) {
    state.audit.push(event.capped());
    if state.audit.len() > 2000 {
        let excess = state.audit.len() - 2000;
        state.audit.drain(0..excess);
    }
}

#[async_trait]
impl VaultBackend for LocalVault {
    async fn resolve_and_authorize(
        &self,
        req: ResolveRequest,
    ) -> Result<ResolveDecision, VaultError> {
        let now = now_unix_secs();
        let (_lock, mut state) = self.locked_state().await?;

        let by_placeholder: HashMap<String, SecretRecord> = state
            .secrets
            .values()
            .map(|s| (s.placeholder.clone(), s.clone()))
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
                cleartext,
            } => format!(
                "{method} {}://{host}:{port}{path}",
                if *cleartext { "http" } else { "https" }
            ),
            TargetContext::Mcp {
                server_id,
                tool_name,
                method,
                ..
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
            let Some(secret) = by_placeholder.get(ph.as_str()) else {
                unknown_placeholders.push(ph.clone());
                continue;
            };

            // 1. Strict destination pinning check, plus cleartext
            // policy: a matching pin only authorizes a cleartext swap
            // when it explicitly opts in.
            #[derive(PartialEq)]
            enum PinOutcome {
                Ok,
                Mismatch,
                CleartextDenied,
            }
            // Swap position opt-ins from the pins that match and
            // allow this transport. Union: each pin is operator
            // configuration for this destination, so if one matching
            // pin opted in to query swaps, the operator opted in.
            let mut swap_flags = (false, false, false, false);
            let pin_outcome = match &req.target {
                TargetContext::Http {
                    host,
                    port,
                    method,
                    path,
                    cleartext,
                } => {
                    let mut matched = false;
                    let mut allowed = false;
                    for pin in &secret.pinned_hosts {
                        if pin.matches(host, *port, method, path) {
                            matched = true;
                            if !cleartext || pin.allow_cleartext {
                                allowed = true;
                                swap_flags.0 |= pin.allow_query_swap;
                                swap_flags.1 |= pin.allow_body_swap;
                                swap_flags.2 |= pin.allow_path_swap;
                            }
                        }
                    }
                    if allowed {
                        PinOutcome::Ok
                    } else if matched {
                        PinOutcome::CleartextDenied
                    } else {
                        PinOutcome::Mismatch
                    }
                }
                TargetContext::Mcp {
                    server_id,
                    tool_name,
                    cleartext,
                    ..
                } => {
                    let mut matched = false;
                    let mut allowed = false;
                    for pin in &secret.pinned_mcp_servers {
                        if pin.matches(server_id, tool_name.as_deref()) {
                            matched = true;
                            if !cleartext || pin.allow_cleartext {
                                allowed = true;
                                swap_flags.3 |= pin.allow_argument_swap;
                            }
                        }
                    }
                    if allowed {
                        PinOutcome::Ok
                    } else if matched {
                        PinOutcome::CleartextDenied
                    } else {
                        PinOutcome::Mismatch
                    }
                }
            };

            if pin_outcome != PinOutcome::Ok {
                let (reason, kind, detail) = if pin_outcome == PinOutcome::CleartextDenied {
                    (
                        DenialReason::CleartextSwapDenied,
                        AuditEventKind::CleartextSwapDenied,
                        format!(
                            "cleartext swap for secret '{}' denied: pin does not opt in to cleartext; real credential withheld",
                            secret.id
                        ),
                    )
                } else {
                    match &req.target {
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
                    }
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
                    let mut swap = AuthorizedSwap::new(
                        secret.id.clone(),
                        ph.clone(),
                        secret.real_secret.clone(),
                    );
                    swap.allow_query_swap = swap_flags.0;
                    swap.allow_body_swap = swap_flags.1;
                    swap.allow_path_swap = swap_flags.2;
                    swap.allow_argument_swap = swap_flags.3;
                    swaps.push(swap);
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
            for event in new_events {
                push_audit(&mut state, event);
            }
            self.flush_locked(&mut state)?;
        }

        Ok(ResolveDecision {
            swaps,
            denied,
            unknown_placeholders,
        })
    }

    async fn list_secrets(&self) -> Result<Vec<SecretMetadata>, VaultError> {
        let (_lock, state) = self.locked_state().await?;
        Ok(state.secrets.values().map(SecretMetadata::from).collect())
    }

    async fn list_leases(&self) -> Result<Vec<CapabilityLease>, VaultError> {
        let (_lock, state) = self.locked_state().await?;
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
        let (_lock, mut state) = self.locked_state().await?;
        state.leases.insert(lease.lease_id.clone(), lease.clone());
        push_audit(
            &mut state,
            AuditEvent {
                timestamp: now,
                kind: AuditEventKind::LeaseIssued,
                secret_id: None,
                lease_id: Some(lease.lease_id.clone()),
                agent_id: Some(lease.agent_id.clone()),
                destination: "vault".into(),
                detail: format!(
                    "issued lease {} for agent {}",
                    lease.lease_id, lease.agent_id
                ),
            },
        );
        self.flush_locked(&mut state)?;
        Ok(lease)
    }

    async fn revoke_lease(
        &self,
        lease_id: &str,
        reason: Option<String>,
    ) -> Result<CapabilityLease, VaultError> {
        let now = now_unix_secs();
        let (_lock, mut state) = self.locked_state().await?;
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
        push_audit(
            &mut state,
            AuditEvent {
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
            },
        );
        self.flush_locked(&mut state)?;
        Ok(updated)
    }

    async fn register_secret(
        &self,
        input: RegisterSecretInput,
    ) -> Result<SecretMetadata, VaultError> {
        // Pins must be explicit in every dimension: narrowed, or an
        // explicit wildcard the operator chose. Silently permissive
        // pins (empty port/methods/path/tools) are rejected here so
        // no caller, CLI or API, can create one by omission.
        for pin in &input.pinned_hosts {
            pin.validate_registration().map_err(VaultError::Invalid)?;
        }
        for pin in &input.pinned_mcp_servers {
            pin.validate_registration().map_err(VaultError::Invalid)?;
        }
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
        let (_lock, mut state) = self.locked_state().await?;
        let previous = state.secrets.insert(record.id.clone(), record);
        state.undo_stack.push(UndoEntry::AddedSecret {
            secret_id: meta.id.clone(),
            previous,
        });
        if state.undo_stack.len() > 20 {
            state.undo_stack.remove(0);
        }
        self.flush_locked(&mut state)?;
        Ok(meta)
    }

    async fn remove_secret(&self, secret_id: &str) -> Result<(), VaultError> {
        let (_lock, mut state) = self.locked_state().await?;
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
        self.flush_locked(&mut state)?;
        Ok(())
    }

    async fn render_placeholder_env(&self) -> Result<BTreeMap<String, String>, VaultError> {
        let (_lock, state) = self.locked_state().await?;
        let mut env = BTreeMap::new();
        for sec in state.secrets.values() {
            env.insert(sec.env_var.clone(), sec.placeholder.clone());
        }
        Ok(env)
    }

    async fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, VaultError> {
        let (_lock, state) = self.locked_state().await?;
        let start = state.audit.len().saturating_sub(limit);
        Ok(state.audit[start..].to_vec())
    }

    async fn record_audit(&self, event: AuditEvent) -> Result<(), VaultError> {
        let (_lock, mut state) = self.locked_state().await?;
        push_audit(&mut state, event);
        self.flush_locked(&mut state)?;
        Ok(())
    }

    async fn undo_last_action(&self) -> Result<UndoResult, VaultError> {
        let now = now_unix_secs();
        let (_lock, mut state) = self.locked_state().await?;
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
        push_audit(
            &mut state,
            AuditEvent {
                timestamp: now,
                kind: AuditEventKind::UndoApplied,
                secret_id: None,
                lease_id: None,
                agent_id: None,
                destination: "vault".into(),
                detail: result.detail.clone(),
            },
        );
        self.flush_locked(&mut state)?;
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
            pinned_hosts: vec![HostPin::exact("api.openai.com").with_port(443)],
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

    /// Helper entry point re-executed in a child process by the
    /// multi-process test below. No-op in a normal test run.
    #[tokio::test]
    async fn multiprocess_helper_entry() {
        let Ok(action) = std::env::var("PELLICLE_MP_ACTION") else {
            return;
        };
        let vault_path = std::env::var("PELLICLE_MP_VAULT").unwrap();
        let key_hex = std::env::var("PELLICLE_MP_KEY").unwrap();
        let key = decode_master_key_hex(&key_hex).unwrap();
        let vault = LocalVault::open_or_create(&vault_path, key).unwrap();
        match action.as_str() {
            "revoke" => {
                let lease_id = std::env::var("PELLICLE_MP_LEASE").unwrap();
                vault
                    .revoke_lease(&lease_id, Some("revoked from another process".into()))
                    .await
                    .unwrap();
            }
            "add" => {
                let id = std::env::var("PELLICLE_MP_SECRET_ID").unwrap();
                vault
                    .register_secret(RegisterSecretInput {
                        env_var: format!("{}_KEY", id.to_ascii_uppercase()),
                        id,
                        real_secret: "mp-real-secret".into(),
                        placeholder: None,
                        pinned_hosts: vec![HostPin::exact("api.example.com").with_port(443)],
                        pinned_mcp_servers: vec![],
                    })
                    .await
                    .unwrap();
            }
            other => panic!("unknown mp action {other}"),
        }
    }

    fn spawn_mp_helper(
        action: &str,
        vault_path: &Path,
        key_hex: &str,
        extra: &[(&str, &str)],
    ) -> std::process::Child {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["multiprocess_helper_entry", "--nocapture"])
            .env("PELLICLE_MP_ACTION", action)
            .env("PELLICLE_MP_VAULT", vault_path)
            .env("PELLICLE_MP_KEY", key_hex);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.spawn().unwrap()
    }

    #[tokio::test]
    async fn multiprocess_revoke_is_live_and_concurrent_adds_both_survive() {
        let dir = std::env::temp_dir().join(format!("pellicle_mp_{}", generate_id("v")));
        let state_dir = dir.join("state");
        let vault_path = state_dir.join("vault.enc");
        let key = generate_master_key();
        let key_hex = hex::encode(&*key);

        let vault = LocalVault::open_or_create(&vault_path, key.clone()).unwrap();
        let meta = vault
            .register_secret(RegisterSecretInput {
                id: "openai".into(),
                env_var: "OPENAI_API_KEY".into(),
                real_secret: "sk-real".into(),
                placeholder: None,
                pinned_hosts: vec![HostPin::exact("api.openai.com").with_port(443)],
                pinned_mcp_servers: vec![],
            })
            .await
            .unwrap();
        let lease = vault
            .issue_lease(IssueLeaseInput {
                agent_id: "agent-1".into(),
                secret_ids: vec!["openai".into()],
                allowed_hosts: vec![],
                allowed_mcp_tools: None,
                ttl_secs: 600,
                max_uses: None,
            })
            .await
            .unwrap();

        // Revoke from a separate process, like `pellicle lease revoke`
        // while a proxy holding this vault instance keeps running.
        let status = spawn_mp_helper(
            "revoke",
            &vault_path,
            &key_hex,
            &[("PELLICLE_MP_LEASE", &lease.lease_id)],
        )
        .wait()
        .unwrap();
        assert!(status.success());

        // The long-lived instance must see the revocation on resolve.
        let decision = vault
            .resolve_and_authorize(ResolveRequest {
                placeholders: vec![meta.placeholder.clone()],
                target: TargetContext::Http {
                    host: "api.openai.com".into(),
                    port: 443,
                    method: "POST".into(),
                    path: "/v1/chat".into(),
                    cleartext: false,
                },
                lease_token: Some(lease.lease_token.clone()),
            })
            .await
            .unwrap();
        assert!(decision.swaps.is_empty(), "revoked lease still swapped");
        assert_eq!(
            decision.denied[0].reason,
            DenialReason::Lease(LeaseDenialReason::Revoked)
        );

        // Concurrent adds from two processes must both survive; neither
        // may clobber the other with a stale whole-state flush.
        let mut a = spawn_mp_helper(
            "add",
            &vault_path,
            &key_hex,
            &[("PELLICLE_MP_SECRET_ID", "alpha")],
        );
        let mut b = spawn_mp_helper(
            "add",
            &vault_path,
            &key_hex,
            &[("PELLICLE_MP_SECRET_ID", "beta")],
        );
        assert!(a.wait().unwrap().success());
        assert!(b.wait().unwrap().success());

        let ids: Vec<String> = vault
            .list_secrets()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(ids.contains(&"openai".to_string()), "ids: {ids:?}");
        assert!(ids.contains(&"alpha".to_string()), "ids: {ids:?}");
        assert!(ids.contains(&"beta".to_string()), "ids: {ids:?}");

        // No temp files left behind, state dir and vault are private.
        let leftovers: Vec<String> = fs::read_dir(&state_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
