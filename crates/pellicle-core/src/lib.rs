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
    /// Explicit per-pin opt-in to swapping in the URL query string.
    /// Default false: query strings are logged by servers and proxies,
    /// so a credential there is a leak waiting to happen. Header swaps
    /// are the default credential slot.
    #[serde(default)]
    pub allow_query_swap: bool,
    /// Explicit per-pin opt-in to swapping in arbitrary body
    /// positions. Default false: body swaps only happen in credential
    /// slots (a credential shaped JSON or form field, or a value that
    /// is exactly the placeholder).
    #[serde(default)]
    pub allow_body_swap: bool,
    /// Explicit per-pin opt-in to swapping in the URL path. Default
    /// false, for the same logging reasons as the query string.
    #[serde(default)]
    pub allow_path_swap: bool,
}

impl HostPin {
    pub fn exact(host: impl Into<String>) -> Self {
        Self {
            host: normalize_host(&host.into()),
            port: None,
            path_prefixes: Vec::new(),
            methods: Vec::new(),
            allow_cleartext: false,
            allow_query_swap: false,
            allow_body_swap: false,
            allow_path_swap: false,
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
    /// Explicit per-pin opt-in to swapping in arbitrary MCP argument
    /// positions. Default false: swaps only happen in credential slots
    /// (a credential shaped argument name, or a value that is exactly
    /// the placeholder, optionally Bearer prefixed).
    #[serde(default)]
    pub allow_argument_swap: bool,
}

impl McpPin {
    pub fn server(server_id: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            allowed_tools: Vec::new(),
            allow_cleartext: false,
            allow_argument_swap: false,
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
    /// Swap positions the matching pin explicitly opted in to. Header
    /// swaps (and credential slots in bodies and MCP arguments) are
    /// always allowed; query, path, and arbitrary body or argument
    /// positions are not, unless the pin said so at registration.
    #[serde(default)]
    pub allow_query_swap: bool,
    #[serde(default)]
    pub allow_body_swap: bool,
    #[serde(default)]
    pub allow_path_swap: bool,
    #[serde(default)]
    pub allow_argument_swap: bool,
}

impl AuthorizedSwap {
    pub fn new(secret_id: String, placeholder: String, real_secret: Zeroizing<String>) -> Self {
        Self {
            secret_id,
            placeholder,
            real_secret,
            allow_query_swap: false,
            allow_body_swap: false,
            allow_path_swap: false,
            allow_argument_swap: false,
        }
    }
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

/// True for field or argument names that conventionally carry a
/// credential: `authorization`, `api_key`, `access_token`, and kin.
/// Used to decide whether a body or MCP argument position is a
/// credential slot where swapping is allowed by default.
pub fn is_credential_slot_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let normalized: String = lower.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    const MARKERS: &[&str] = &[
        "authorization",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "token",
        "secret",
        "password",
        "passwd",
        "credential",
        "privatekey",
        "auth",
        "bearer",
        "cookie",
        "sessionkey",
        "clientsecret",
    ];
    if MARKERS.iter().any(|m| normalized.contains(m)) {
        return true;
    }
    // A bare "key" field is a credential slot in API bodies
    // ({"key": "..."}), but "monkey" or "keyboard" are not.
    normalized == "key" || normalized.ends_with("apikey") || normalized == "xapikey"
}

/// True when `value` is exactly the placeholder, optionally with a
/// `Bearer ` prefix: the value itself is the credential slot.
fn value_is_placeholder_slot(value: &[u8], placeholder: &[u8]) -> bool {
    let trimmed = trim_ascii(value);
    if trimmed == placeholder {
        return true;
    }
    if let Some(rest) = strip_ascii_prefix_ci(trimmed, b"bearer ") {
        return trim_ascii(rest) == placeholder;
    }
    false
}

fn trim_ascii(mut b: &[u8]) -> &[u8] {
    while let Some((first, rest)) = b.split_first() {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = b.split_last() {
        if last.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn strip_ascii_prefix_ci<'a>(b: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if b.len() >= prefix.len() && b[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&b[prefix.len()..])
    } else {
        None
    }
}

/// Swaps placeholders in a request body, credential-slot aware.
///
/// By default a placeholder is only swapped when it sits in a
/// credential slot: a JSON string value under a credential shaped key,
/// a form field with a credential shaped name, a value that is exactly
/// the placeholder (optionally Bearer prefixed), or an
/// `Authorization:` style labelled line. A placeholder embedded in
/// arbitrary prose (a note field, a chat message) is left as the dummy
/// unless the pin opted in with `allow_body_swap`, in which case every
/// occurrence is swapped.
pub fn apply_swaps_to_body(input: &[u8], swaps: &[AuthorizedSwap]) -> (Zeroizing<Vec<u8>>, usize) {
    if swaps.is_empty() || input.is_empty() {
        return (Zeroizing::new(input.to_vec()), 0);
    }
    let unrestricted: Vec<AuthorizedSwap> = swaps
        .iter()
        .filter(|s| s.allow_body_swap)
        .cloned()
        .collect();
    let (mut current, mut total) = apply_swaps_to_bytes(input, &unrestricted);
    let restricted: Vec<&AuthorizedSwap> =
        swaps.iter().filter(|s| !s.allow_body_swap).collect();
    if restricted.is_empty() {
        return (current, total);
    }
    // JSON string pairs and form fields, scanned over the bytes. This
    // is deliberately conservative: it only ever swaps inside a value
    // span whose key is credential shaped or whose whole value is the
    // placeholder, so a miss leaves the dummy on the wire (fail safe),
    // never the real secret in a new place.
    for swap in restricted {
        let (next, count) = swap_in_credential_slots(&current, swap);
        current = Zeroizing::new(next);
        total += count;
    }
    (current, total)
}

fn swap_in_credential_slots(input: &[u8], swap: &AuthorizedSwap) -> (Vec<u8>, usize) {
    let ph = swap.placeholder.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        if i + ph.len() <= input.len() && &input[i..i + ph.len()] == ph {
            if placeholder_in_credential_slot(input, i, ph) {
                out.extend_from_slice(swap.real_secret.as_bytes());
                count += 1;
            } else {
                out.extend_from_slice(ph);
            }
            i += ph.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, count)
}

/// Decides whether the placeholder occurrence at `pos` is in a
/// credential slot, by looking at the enclosing JSON string, form
/// field, or labelled line.
fn placeholder_in_credential_slot(input: &[u8], pos: usize, ph: &[u8]) -> bool {
    // Form field or labelled line: scan back to the previous field or
    // line boundary, then look for `name=` or `name:` before pos.
    let mut boundary = pos;
    while boundary > 0 {
        let c = input[boundary - 1];
        if c == b'&' || c == b'\n' || c == b';' || c == b',' || c == b'{' || c == b'[' {
            break;
        }
        boundary -= 1;
    }
    let before = &input[boundary..pos];
    // JSON: "key" : "value...<ph>..." . Find the opening quote of the
    // value string, then the key string before the colon.
    if let Some(slot) = json_value_slot(input, pos, ph) {
        return slot;
    }
    if let Some(eq) = before.iter().rposition(|&c| c == b'=') {
        let name = trim_ascii(&before[..eq]);
        let name = name.rsplit(|&c| c == b'"' || c == b'\'' || c == b' ').next().unwrap_or(name);
        if let Ok(name) = std::str::from_utf8(name) {
            if is_credential_slot_name(name) {
                return true;
            }
        }
        // Whole form value is exactly the placeholder.
        let value_start = boundary + eq + 1;
        let mut value_end = pos + ph.len();
        while value_end < input.len()
            && !matches!(input[value_end], b'&' | b'\n' | b'\r' | b';' | b'"' | b'\'')
        {
            value_end += 1;
        }
        if value_is_placeholder_slot(&input[value_start..value_end], ph) {
            return true;
        }
    }
    if let Some(colon) = before.iter().rposition(|&c| c == b':') {
        let name = trim_ascii(&before[..colon]);
        let name = name
            .rsplit(|&c| c == b'"' || c == b'\'' || c == b' ' || c == b'{')
            .next()
            .unwrap_or(name);
        if let Ok(name) = std::str::from_utf8(name) {
            if is_credential_slot_name(name) {
                return true;
            }
        }
    }
    // The whole body (or line) is exactly the placeholder.
    let line_start = input[..pos]
        .iter()
        .rposition(|&c| c == b'\n')
        .map(|p| p + 1)
        .unwrap_or(0);
    let line_end = input[pos..]
        .iter()
        .position(|&c| c == b'\n')
        .map(|p| pos + p)
        .unwrap_or(input.len());
    value_is_placeholder_slot(&input[line_start..line_end], ph)
}

/// If the placeholder at `pos` is inside a JSON string value, returns
/// whether that value is a credential slot. Returns None when the
/// occurrence is not recognizably inside a JSON string pair.
fn json_value_slot(input: &[u8], pos: usize, ph: &[u8]) -> Option<bool> {
    // Walk back to the opening quote of the enclosing string,
    // skipping escaped quotes. Bail out at structural characters that
    // cannot appear unescaped inside a JSON string value context we
    // care about.
    let mut i = pos;
    let value_quote = loop {
        if i == 0 {
            return None;
        }
        i -= 1;
        match input[i] {
            b'"' => {
                // Count preceding backslashes: odd means escaped.
                let mut backslashes = 0;
                let mut j = i;
                while j > 0 && input[j - 1] == b'\\' {
                    backslashes += 1;
                    j -= 1;
                }
                if backslashes % 2 == 0 {
                    break i;
                }
            }
            b'\n' | b'\r' => return None,
            _ => {}
        }
        if pos - i > 8192 {
            return None;
        }
    };
    // Find the closing quote of the value.
    let mut k = pos + ph.len();
    let value_end = loop {
        if k >= input.len() {
            return None;
        }
        match input[k] {
            b'\\' => k += 2,
            b'"' => break k,
            b'\n' | b'\r' => return None,
            _ => k += 1,
        }
        if k - pos > 8192 {
            return None;
        }
    };
    let value = &input[value_quote + 1..value_end];
    if value_is_placeholder_slot(value, ph) {
        return Some(true);
    }
    // Before the value quote there should be `:` and a key string.
    let mut i = value_quote;
    while i > 0 && input[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i == 0 || input[i - 1] != b':' {
        // A bare string in an array or at top level: only an exact
        // placeholder value (handled above) is a credential slot.
        return Some(false);
    }
    i -= 1;
    while i > 0 && input[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i == 0 || input[i - 1] != b'"' {
        return Some(false);
    }
    let key_end = i - 1;
    let mut j = key_end;
    let key_start = loop {
        if j == 0 {
            return Some(false);
        }
        j -= 1;
        if input[j] == b'"' {
            let mut backslashes = 0;
            let mut t = j;
            while t > 0 && input[t - 1] == b'\\' {
                backslashes += 1;
                t -= 1;
            }
            if backslashes % 2 == 0 {
                break j + 1;
            }
        }
        if key_end - j > 256 {
            return Some(false);
        }
    };
    match std::str::from_utf8(&input[key_start..key_end]) {
        Ok(key) => Some(is_credential_slot_name(key)),
        Err(_) => Some(false),
    }
}

fn base64_encode(data: &[u8], url_safe: bool, padding: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(table[(n >> 18) as usize & 63] as char);
        out.push(table[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(table[(n >> 6) as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[n as usize & 63] as char);
        } else if padding {
            out.push('=');
        }
    }
    out
}

fn percent_encode(data: &[u8], space_plus: bool, upper_hex: bool) -> String {
    let mut out = String::new();
    for &byte in data {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' if space_plus => out.push('+'),
            b'*' if space_plus => out.push('*'),
            _ => {
                if upper_hex {
                    out.push_str(&format!("%{byte:02X}"));
                } else {
                    out.push_str(&format!("%{byte:02x}"));
                }
            }
        }
    }
    out
}

fn json_escaped(secret: &str, escape_slash: bool, unicode_escape_all: bool) -> String {
    let mut out = String::new();
    for ch in secret.chars() {
        if unicode_escape_all && (ch as u32) < 0x10000 {
            out.push_str(&format!("\\u{:04x}", ch as u32));
            continue;
        }
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '/' if escape_slash => out.push_str("\\/"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Every encoded form of a secret that scrubbing recognizes: raw,
/// base64 (standard and URL safe, with and without padding), hex
/// (lower and upper), percent-encoded and form-urlencoded (upper and
/// lower hex), and JSON-escaped. Sorted longest first so a longer
/// encoding is never partially eaten by a shorter one.
///
/// This cannot cover every transformation: base64 of a larger string
/// containing the secret at an unknown offset, a secret split across
/// chunks or fields, reversed or otherwise re-encoded forms, and
/// selective percent-encoding beyond the common encoder outputs are
/// not recognized. The README states this limit plainly.
pub fn secret_scrub_variants(secret: &str) -> Vec<String> {
    let bytes = secret.as_bytes();
    let mut variants = vec![
        secret.to_string(),
        base64_encode(bytes, false, true),
        base64_encode(bytes, false, false),
        base64_encode(bytes, true, true),
        base64_encode(bytes, true, false),
        hex::encode(bytes),
        hex::encode_upper(bytes),
        percent_encode(bytes, false, true),
        percent_encode(bytes, false, false),
        percent_encode(bytes, true, true),
        percent_encode(bytes, true, false),
        json_escaped(secret, false, false),
        json_escaped(secret, true, false),
        json_escaped(secret, false, true),
    ];
    variants.retain(|v| !v.is_empty());
    variants.sort_by(|a, b| b.len().cmp(&a.len()));
    variants.dedup();
    variants
}

/// Scrubs occurrences of real secrets, in raw or commonly encoded
/// form (see `secret_scrub_variants`), back into their placeholder
/// tokens before returning upstream data to the agent.
pub fn scrub_secrets_in_bytes(input: &[u8], swaps: &[AuthorizedSwap]) -> (Vec<u8>, usize) {
    if swaps.is_empty() || input.is_empty() {
        return (input.to_vec(), 0);
    }
    let mut current = input.to_vec();
    let mut total = 0usize;
    for swap in swaps {
        if swap.real_secret.is_empty() {
            continue;
        }
        for variant in secret_scrub_variants(&swap.real_secret) {
            // A variant identical to the placeholder would loop the
            // replacement into itself; that only happens if the real
            // secret equals its placeholder, which registration must
            // never allow, but guard anyway.
            if variant == swap.placeholder {
                continue;
            }
            let (next, count) =
                replace_subslice(&current, variant.as_bytes(), swap.placeholder.as_bytes());
            current = next;
            total += count;
        }
    }
    (current, total)
}

/// Bounded, TTL-limited memory of recently swapped secrets, so a
/// secret echoed back on a later request (or an unsolicited MCP
/// notification, or child stderr) is still scrubbed even when that
/// message carries no swap of its own.
///
/// The tradeoff is explicit: real secrets stay in process memory for
/// up to the TTL after their last swap, bounded by entry count. The
/// defaults (64 secrets, 15 minutes) keep that window small while
/// covering realistic echo delays.
#[derive(Debug)]
pub struct ScrubCache {
    entries: Vec<(AuthorizedSwap, u64)>,
    max_entries: usize,
    ttl_secs: u64,
}

impl Default for ScrubCache {
    fn default() -> Self {
        Self::new(64, 15 * 60)
    }
}

impl ScrubCache {
    pub fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.max(1),
            ttl_secs,
        }
    }

    pub fn record(&mut self, swaps: &[AuthorizedSwap]) {
        self.record_at(swaps, now_unix_secs());
    }

    pub fn record_at(&mut self, swaps: &[AuthorizedSwap], now: u64) {
        self.prune(now);
        for swap in swaps {
            self.entries
                .retain(|(existing, _)| existing.placeholder != swap.placeholder);
            self.entries.push((swap.clone(), now.saturating_add(self.ttl_secs)));
        }
        while self.entries.len() > self.max_entries {
            self.entries.remove(0);
        }
    }

    fn prune(&mut self, now: u64) {
        self.entries.retain(|(_, expiry)| *expiry > now);
    }

    /// Live swaps for scrubbing, pruning expired entries first.
    pub fn snapshot(&mut self) -> Vec<AuthorizedSwap> {
        self.snapshot_at(now_unix_secs())
    }

    pub fn snapshot_at(&mut self, now: u64) -> Vec<AuthorizedSwap> {
        self.prune(now);
        self.entries.iter().map(|(s, _)| s.clone()).collect()
    }

    pub fn is_empty(&mut self) -> bool {
        self.prune(now_unix_secs());
        self.entries.is_empty()
    }

    pub fn scrub(&mut self, input: &[u8]) -> (Vec<u8>, usize) {
        let swaps = self.snapshot();
        scrub_secrets_in_bytes(input, &swaps)
    }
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
        let swap = AuthorizedSwap::new(
            "openai".into(),
            "pl_ph_openai_deadbeef".into(),
            Zeroizing::new("sk-live-supersecret-123".into()),
        );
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
    fn test_swap(secret: &str) -> AuthorizedSwap {
        AuthorizedSwap::new(
            "openai".into(),
            "pl_ph_openai_deadbeef".into(),
            Zeroizing::new(secret.into()),
        )
    }

    #[test]
    fn scrub_covers_common_encodings() {
        // Secret chosen so encodings differ from raw: slash, plus,
        // space, quote, and a length needing base64 padding.
        let secret = "sk/a+b c\"d";
        let swap = test_swap(secret);
        let variants = secret_scrub_variants(secret);
        // raw, b64 std/url padded/unpadded, hex lower/upper,
        // percent upper/lower, form upper/lower, json escaped,
        // json slash escaped, json unicode escaped.
        assert!(variants.len() >= 10, "variants: {variants:?}");
        for variant in &variants {
            let echo = format!("{{\"echo\":\"{variant}\"}}");
            let (scrubbed, hits) = scrub_secrets_in_bytes(echo.as_bytes(), &[swap.clone()]);
            assert_eq!(hits, 1, "variant {variant} not scrubbed");
            assert_eq!(
                scrubbed.as_slice(),
                b"{\"echo\":\"pl_ph_openai_deadbeef\"}",
                "variant {variant}"
            );
        }
        // Spot check exact encodings an upstream would produce.
        assert!(variants.iter().any(|v| v == "c2svYStiIGMiZA=="));
        assert!(variants.iter().any(|v| v == "c2svYStiIGMiZA"));
        assert!(variants.iter().any(|v| v == &hex::encode(secret)));
        assert!(variants.iter().any(|v| v == "sk%2Fa%2Bb%20c%22d"));
        assert!(variants.iter().any(|v| v == "sk%2fa%2bb+c%22d"));
        assert!(variants.iter().any(|v| v == "sk/a+b c\\\"d"));
    }

    #[test]
    fn body_swap_only_in_credential_slots_by_default() {
        let swap = test_swap("sk-live-secret");
        let ph = "pl_ph_openai_deadbeef";
        let cases: &[(&str, bool)] = &[
            // JSON credential fields swap.
            (r#"{"api_key":"PH"}"#, true),
            (r#"{"Authorization":"Bearer PH"}"#, true),
            (r#"{"nested":{"access_token":"PH"}}"#, true),
            // Exact placeholder value swaps under any key.
            (r#"{"value":"PH"}"#, true),
            (r#"{"value":"Bearer PH"}"#, true),
            // Arbitrary prose does not swap.
            (r#"{"note":"my key is PH please use it"}"#, false),
            (r#"{"message":"PH"}"#, true),
            // Form fields.
            ("api_key=PH&x=1", true),
            ("note=the+key+is+PH+ok&x=1", false),
            ("token=Bearer PH", true),
            // Labelled line.
            ("Authorization: Bearer PH", true),
            ("just some text PH here", false),
            // Whole body is the placeholder.
            ("PH", true),
        ];
        for (template, should_swap) in cases {
            let body = template.replace("PH", ph);
            let (out, count) = apply_swaps_to_body(body.as_bytes(), &[swap.clone()]);
            if *should_swap {
                assert_eq!(count, 1, "expected swap in {body}");
                assert!(
                    String::from_utf8_lossy(&out).contains("sk-live-secret"),
                    "expected secret in {body}"
                );
            } else {
                assert_eq!(count, 0, "expected no swap in {body}");
                assert_eq!(out.as_slice(), body.as_bytes());
            }
        }
        // Opt-in swaps everywhere.
        let mut opted = swap.clone();
        opted.allow_body_swap = true;
        let (out, count) =
            apply_swaps_to_body(br#"{"note":"my key is pl_ph_openai_deadbeef ok"}"#, &[opted]);
        assert_eq!(count, 1);
        assert!(String::from_utf8_lossy(&out).contains("sk-live-secret"));
    }

    #[test]
    fn scrub_cache_is_bounded_and_expires() {
        let mut cache = ScrubCache::new(2, 60);
        let a = test_swap("secret-a");
        let mut b = test_swap("secret-b");
        b.placeholder = "pl_ph_b".into();
        let mut c = test_swap("secret-c");
        c.placeholder = "pl_ph_c".into();
        cache.record_at(&[a, b], 1000);
        assert_eq!(cache.snapshot_at(1000).len(), 2);
        cache.record_at(&[c], 1001);
        let snap = cache.snapshot_at(1001);
        assert_eq!(snap.len(), 2);
        assert!(!snap.iter().any(|s| s.placeholder == "pl_ph_openai_deadbeef"));
        // After the TTL everything is forgotten.
        assert!(cache.snapshot_at(2000).is_empty());
    }

}
