use async_trait::async_trait;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

pub mod local_isolation;
pub mod tls;

pub use local_isolation::{
    ensure_private_dir, ensure_private_parent, is_sensitive_env_name, same_directory,
    sanitize_child_env, sanitize_child_env_from, write_private_file,
    write_private_file_exclusive, CHILD_ENV_ALLOWLIST, CHILD_ENV_HARD_DENY,
};

pub use tls::install_pq_provider;

mod zeroizing_serde {
    use super::*;
    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        val.as_str().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

pub const PLACEHOLDER_PREFIX: &str = "pl_ph_";
pub const LEASE_TOKEN_PREFIX: &str = "pl_lease_";

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn generate_placeholder(secret_id: &str) -> String {
    let sanitized: String = secret_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    let mut random = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut random);
    format!("{}{}_{}", PLACEHOLDER_PREFIX, sanitized, hex::encode(random))
}

pub fn generate_lease_token() -> String {
    let mut random = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut random);
    format!("{}{}", LEASE_TOKEN_PREFIX, hex::encode(random))
}

pub fn generate_id(prefix: &str) -> String {
    let mut random = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut random);
    format!("{}_{}", prefix, hex::encode(random))
}

pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_brackets = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    no_brackets.trim_end_matches('.').to_ascii_lowercase()
}

pub fn parse_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let host = normalize_host(&trimmed[..=end]);
        let rest = &trimmed[end + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            return None;
        };
        if host.is_empty() {
            return None;
        }
        return Some((host, port));
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if host_part.contains(':') {
            // Bare IPv6 without brackets
            let host = normalize_host(trimmed);
            return Some((host, default_port));
        }
        let host = normalize_host(host_part);
        let port = port_part.parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host, port))
    } else {
        let host = normalize_host(trimmed);
        if host.is_empty() {
            None
        } else {
            Some((host, default_port))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostPin {
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    /// Explicit per-pin opt-in to swapping the real secret onto a
    /// cleartext HTTP request. Default false: swaps only happen over
    /// TLS, so a pinned secret is never sent in plaintext by accident.
    #[serde(default)]
    pub allow_cleartext: bool,
}

impl HostPin {
    pub fn exact(host: impl Into<String>) -> Self {
        Self {
            host: normalize_host(&host.into()),
            port: None,
            path_prefixes: Vec::new(),
            methods: Vec::new(),
            allow_cleartext: false,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_allow_cleartext(mut self, allow: bool) -> Self {
        self.allow_cleartext = allow;
        self
    }

    pub fn matches(&self, dest_host: &str, dest_port: u16, method: &str, path: &str) -> bool {
        let pinned = normalize_host(&self.host);
        let target = normalize_host(dest_host);
        if pinned.is_empty() || pinned != target {
            return false;
        }
        if let Some(p) = self.port {
            if p != dest_port {
                return false;
            }
        }
        if !self.methods.is_empty() {
            let m_upper = method.to_ascii_uppercase();
            if !self
                .methods
                .iter()
                .any(|allowed| allowed.to_ascii_uppercase() == m_upper)
            {
                return false;
            }
        }
        if !self.path_prefixes.is_empty() {
            let clean_path = path.split('?').next().unwrap_or(path);
            let ok = self.path_prefixes.iter().any(|prefix| {
                if prefix == "/" {
                    return true;
                }
                let p = prefix.trim_end_matches('/');
                clean_path == p || clean_path.starts_with(&format!("{}/", p))
            });
            if !ok {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpPin {
    pub server_id: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Explicit per-pin opt-in to swapping onto a cleartext HTTP MCP
    /// upstream. Default false. Stdio MCP is local IPC, not cleartext
    /// network traffic, and is unaffected.
    #[serde(default)]
    pub allow_cleartext: bool,
}

impl McpPin {
    pub fn server(server_id: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            allowed_tools: Vec::new(),
            allow_cleartext: false,
        }
    }

    pub fn matches(&self, server_id: &str, tool_name: Option<&str>) -> bool {
        if self.server_id != server_id {
            return false;
        }
        if self.allowed_tools.is_empty() {
            return true;
        }
        match tool_name {
            Some(tool) => self.allowed_tools.iter().any(|t| t == tool),
            None => false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: String,
    pub env_var: String,
    pub placeholder: String,
    #[serde(with = "zeroizing_serde")]
    pub real_secret: Zeroizing<String>,
    #[serde(default)]
    pub pinned_hosts: Vec<HostPin>,
    #[serde(default)]
    pub pinned_mcp_servers: Vec<McpPin>,
    pub created_at: u64,
}

impl fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRecord")
            .field("id", &self.id)
            .field("env_var", &self.env_var)
            .field("placeholder", &self.placeholder)
            .field("real_secret", &"[REDACTED]")
            .field("pinned_hosts", &self.pinned_hosts)
            .field("pinned_mcp_servers", &self.pinned_mcp_servers)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub id: String,
    pub env_var: String,
    pub placeholder: String,
    pub secret_sha256_prefix: String,
    pub pinned_hosts: Vec<HostPin>,
    pub pinned_mcp_servers: Vec<McpPin>,
    pub created_at: u64,
}

impl From<&SecretRecord> for SecretMetadata {
    fn from(r: &SecretRecord) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(r.real_secret.as_bytes());
        let digest = hex::encode(hasher.finalize());
        Self {
            id: r.id.clone(),
            env_var: r.env_var.clone(),
            placeholder: r.placeholder.clone(),
            secret_sha256_prefix: digest[..12].to_string(),
            pinned_hosts: r.pinned_hosts.clone(),
            pinned_mcp_servers: r.pinned_mcp_servers.clone(),
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityLease {
    pub lease_id: String,
    pub lease_token: String,
    pub agent_id: String,
    pub secret_ids: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_mcp_tools: Option<Vec<String>>,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub max_uses: Option<u64>,
    #[serde(default)]
    pub uses: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<u64>,
    #[serde(default)]
    pub revoked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeaseDenialReason {
    MissingLease,
    InvalidLeaseToken,
    Revoked,
    Expired,
    MaxUsesExceeded,
    SecretNotInLeaseScope,
    HostNotInLeaseScope,
    McpToolNotInLeaseScope,
}

impl CapabilityLease {
    pub fn check_active(&self, now: u64) -> Result<(), LeaseDenialReason> {
        if self.revoked {
            return Err(LeaseDenialReason::Revoked);
        }
        if now >= self.expires_at {
            return Err(LeaseDenialReason::Expired);
        }
        if let Some(max) = self.max_uses {
            if self.uses >= max {
                return Err(LeaseDenialReason::MaxUsesExceeded);
            }
        }
        Ok(())
    }

    pub fn allows_secret(&self, secret_id: &str) -> bool {
        self.secret_ids.iter().any(|s| s == "*" || s == secret_id)
    }

    pub fn allows_host(&self, dest_host: &str) -> bool {
        if self.allowed_hosts.is_empty() {
            return true;
        }
        let target = normalize_host(dest_host);
        self.allowed_hosts
            .iter()
            .any(|h| normalize_host(h) == target)
    }

    pub fn allows_mcp_tool(&self, tool_name: Option<&str>) -> bool {
        match &self.allowed_mcp_tools {
            None => true,
            Some(allowed) => match tool_name {
                Some(t) => allowed.iter().any(|a| a == t),
                None => false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExfilMode {
    /// Leave dummy placeholder on the wire so attacker only receives fake string.
    #[default]
    PassthroughDummy,
    /// Reject unpinned host requests carrying placeholders with HTTP 403.
    Block,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeaseFailureMode {
    /// Reject pinned-host requests whose lease is missing/revoked/expired with HTTP 403.
    #[default]
    FailClosed,
    /// Leave dummy placeholder on the wire without swapping.
    PassthroughDummy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetContext {
    Http {
        host: String,
        port: u16,
        method: String,
        path: String,
        /// True when the request would leave over cleartext HTTP
        /// rather than TLS. Missing in older payloads means TLS.
        #[serde(default)]
        cleartext: bool,
    },
    Mcp {
        server_id: String,
        tool_name: Option<String>,
        method: String,
        /// True for a cleartext HTTP MCP upstream. Stdio is false.
        #[serde(default)]
        cleartext: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveRequest {
    pub placeholders: Vec<String>,
    pub target: TargetContext,
    pub lease_token: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthorizedSwap {
    pub secret_id: String,
    pub placeholder: String,
    #[serde(with = "zeroizing_serde")]
    pub real_secret: Zeroizing<String>,
}

impl fmt::Debug for AuthorizedSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedSwap")
            .field("secret_id", &self.secret_id)
            .field("placeholder", &self.placeholder)
            .field("real_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeniedPlaceholder {
    pub secret_id: String,
    pub placeholder: String,
    pub reason: DenialReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DenialReason {
    HostPinMismatch,
    McpPinMismatch,
    /// Pin matched but the swap would go over cleartext and the pin
    /// does not opt in to cleartext.
    CleartextSwapDenied,
    /// Generic denial returned to proxy-scoped vaultd callers. The
    /// detailed reason (pin mismatch vs revoked vs unknown) would turn
    /// resolve into an oracle for probing secrets and leases, so the
    /// server collapses every denial to this for the proxy token.
    Denied,
    Lease(LeaseDenialReason),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveDecision {
    pub swaps: Vec<AuthorizedSwap>,
    pub denied: Vec<DeniedPlaceholder>,
    pub unknown_placeholders: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    SecretInjected,
    HostPinMismatchBlockedOrDummy,
    McpPinMismatchBlockedOrDummy,
    LeaseDenied,
    CleartextSwapDenied,
    DomainFrontingRejected,
    LeaseIssued,
    LeaseRevoked,
    ResponseScrubbed,
    UndoApplied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: u64,
    pub kind: AuditEventKind,
    pub secret_id: Option<String>,
    pub lease_id: Option<String>,
    pub agent_id: Option<String>,
    pub destination: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoResult {
    pub action: String,
    pub target_id: String,
    pub detail: String,
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("secret already exists: {0}")]
    SecretAlreadyExists(String),
    #[error("lease not found: {0}")]
    LeaseNotFound(String),
    #[error("nothing to undo")]
    NothingToUndo,
    #[error("unauthorized vault access")]
    Unauthorized,
    #[error("vault storage error: {0}")]
    Storage(String),
    #[error("vault crypto error: {0}")]
    Crypto(String),
    #[error("remote vault transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterSecretInput {
    pub id: String,
    pub env_var: String,
    pub real_secret: String,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub pinned_hosts: Vec<HostPin>,
    #[serde(default)]
    pub pinned_mcp_servers: Vec<McpPin>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueLeaseInput {
    pub agent_id: String,
    pub secret_ids: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_mcp_tools: Option<Vec<String>>,
    pub ttl_secs: u64,
    #[serde(default)]
    pub max_uses: Option<u64>,
}

#[async_trait]
pub trait VaultBackend: Send + Sync {
    async fn resolve_and_authorize(
        &self,
        req: ResolveRequest,
    ) -> Result<ResolveDecision, VaultError>;

    async fn list_secrets(&self) -> Result<Vec<SecretMetadata>, VaultError>;

    async fn list_leases(&self) -> Result<Vec<CapabilityLease>, VaultError>;

    async fn issue_lease(&self, input: IssueLeaseInput) -> Result<CapabilityLease, VaultError>;

    async fn revoke_lease(
        &self,
        lease_id: &str,
        reason: Option<String>,
    ) -> Result<CapabilityLease, VaultError>;

    async fn register_secret(
        &self,
        input: RegisterSecretInput,
    ) -> Result<SecretMetadata, VaultError>;

    async fn remove_secret(&self, secret_id: &str) -> Result<(), VaultError>;

    async fn render_placeholder_env(&self) -> Result<BTreeMap<String, String>, VaultError>;

    async fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, VaultError>;

    async fn record_audit(&self, event: AuditEvent) -> Result<(), VaultError>;

    async fn undo_last_action(&self) -> Result<UndoResult, VaultError>;
}

/// Scans arbitrary byte slices for Pellicle placeholder tokens (`pl_ph_...`).
pub fn find_placeholders_in_bytes(data: &[u8]) -> Vec<String> {
    let prefix = PLACEHOLDER_PREFIX.as_bytes();
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i + prefix.len() <= data.len() {
        if &data[i..i + prefix.len()] == prefix {
            let start = i;
            let mut end = i + prefix.len();
            while end < data.len() && is_placeholder_byte(data[end]) {
                end += 1;
            }
            if end > start + prefix.len() {
                if let Ok(tok) = std::str::from_utf8(&data[start..end]) {
                    if seen.insert(tok.to_string()) {
                        found.push(tok.to_string());
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

fn is_placeholder_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Replaces all placeholder occurrences with their authorized real secrets.
/// Returns a `Zeroizing<Vec<u8>>` so swapped wire buffers are wiped on drop.
pub fn apply_swaps_to_bytes(input: &[u8], swaps: &[AuthorizedSwap]) -> (Zeroizing<Vec<u8>>, usize) {
    if swaps.is_empty() || input.is_empty() {
        return (Zeroizing::new(input.to_vec()), 0);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut replacements = 0usize;
    let mut i = 0;
    while i < input.len() {
        let mut matched: Option<&AuthorizedSwap> = None;
        for swap in swaps {
            let ph = swap.placeholder.as_bytes();
            if !ph.is_empty() && i + ph.len() <= input.len() && &input[i..i + ph.len()] == ph {
                matched = Some(swap);
                break;
            }
        }
        if let Some(swap) = matched {
            out.extend_from_slice(swap.real_secret.as_bytes());
            i += swap.placeholder.len();
            replacements += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, replacements)
}

/// Scrubs any occurrences of real secrets (raw or percent-encoded) back into their placeholder
/// tokens before returning upstream response data to the agent.
pub fn scrub_secrets_in_bytes(input: &[u8], swaps: &[AuthorizedSwap]) -> (Vec<u8>, usize) {
    if swaps.is_empty() || input.is_empty() {
        return (input.to_vec(), 0);
    }
    let mut current = input.to_vec();
    let mut total = 0usize;
    for swap in swaps {
        let real = swap.real_secret.as_bytes();
        if real.is_empty() {
            continue;
        }
        let (next, count) = replace_subslice(&current, real, swap.placeholder.as_bytes());
        current = next;
        total += count;

        // Also scrub URL-encoded variant of the secret if present
        let url_encoded: String = url::form_urlencoded::byte_serialize(real).collect();
        if url_encoded.as_bytes() != real {
            let (next_enc, count_enc) = replace_subslice(
                &current,
                url_encoded.as_bytes(),
                swap.placeholder.as_bytes(),
            );
            current = next_enc;
            total += count_enc;
        }
    }
    (current, total)
}

fn replace_subslice(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (haystack.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut count = 0usize;
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
            count += 1;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_pin_rejects_subdomain_and_user_info_tricks() {
        let pin = HostPin::exact("api.openai.com").with_port(443);
        assert!(pin.matches("API.OpenAI.com", 443, "POST", "/v1/chat/completions"));
        assert!(!pin.matches("evil.com", 443, "POST", "/v1/chat/completions"));
        assert!(!pin.matches("api.openai.com.evil.com", 443, "POST", "/v1/chat"));
        assert!(!pin.matches("api.openai.com", 8443, "POST", "/v1/chat"));

        assert!(parse_authority_host_port("api.openai.com@evil.com:443", 443).is_none());
        assert_eq!(
            parse_authority_host_port("API.OpenAI.COM:443", 443),
            Some(("api.openai.com".to_string(), 443))
        );
    }

    #[test]
    fn placeholder_scan_swap_and_response_scrub() {
        let swap = AuthorizedSwap {
            secret_id: "openai".into(),
            placeholder: "pl_ph_openai_deadbeef".into(),
            real_secret: Zeroizing::new("sk-live-supersecret-123".into()),
        };
        let wire_in = b"Authorization: Bearer pl_ph_openai_deadbeef\r\n";
        let hits = find_placeholders_in_bytes(wire_in);
        assert_eq!(hits, vec!["pl_ph_openai_deadbeef"]);

        let (swapped, count) = apply_swaps_to_bytes(wire_in, &[swap.clone()]);
        assert_eq!(count, 1);
        assert_eq!(swapped.as_slice(), b"Authorization: Bearer sk-live-supersecret-123\r\n");

        let upstream_echo = b"{\"echo\":\"sk-live-supersecret-123\"}";
        let (scrubbed, scrubbed_count) = scrub_secrets_in_bytes(upstream_echo, &[swap]);
        assert_eq!(scrubbed_count, 1);
        assert_eq!(scrubbed.as_slice(), b"{\"echo\":\"pl_ph_openai_deadbeef\"}");
    }

    #[test]
    fn lease_ttl_revocation_and_max_uses() {
        let mut lease = CapabilityLease {
            lease_id: "lease_1".into(),
            lease_token: "pl_lease_abc".into(),
            agent_id: "agent-1".into(),
            secret_ids: vec!["openai".into()],
            allowed_hosts: vec!["api.openai.com".into()],
            allowed_mcp_tools: None,
            issued_at: 100,
            expires_at: 200,
            max_uses: Some(2),
            uses: 1,
            revoked: false,
            revoked_at: None,
            revoked_reason: None,
        };
        assert_eq!(lease.check_active(150), Ok(()));
        assert_eq!(lease.check_active(200), Err(LeaseDenialReason::Expired));

        lease.uses = 2;
        assert_eq!(lease.check_active(150), Err(LeaseDenialReason::MaxUsesExceeded));

        lease.uses = 0;
        lease.revoked = true;
        assert_eq!(lease.check_active(150), Err(LeaseDenialReason::Revoked));
    }
}
