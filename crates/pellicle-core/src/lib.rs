use async_trait::async_trait;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

pub mod local_isolation;
pub mod tls;

pub use local_isolation::{
    ensure_private_dir, ensure_private_parent, fsync_dir, is_sensitive_env_name, same_directory,
    sanitize_child_env, sanitize_child_env_from, write_file_atomic, write_file_exclusive,
    write_private_file, write_private_file_exclusive, write_state_file_atomic, CHILD_ENV_ALLOWLIST,
    CHILD_ENV_HARD_DENY,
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

/// Resource limits shared by every network and IPC surface. Bodies are
/// buffered so credentials can be swapped and responses scrubbed, so
/// every buffer has a hard cap and exceeding it is a clear error,
/// never unbounded growth. Streaming and SSE responses are buffered
/// up to the same cap; a stream that outgrows it, or outlives the
/// upstream body timeout, is refused with 502 rather than forwarded
/// unscrubbed. See README "Limits and streaming".
pub mod limits {
    use std::time::Duration;
    pub const MAX_PROXY_BODY_BYTES: usize = 32 * 1024 * 1024;
    pub const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_STDERR_LINE_BYTES: usize = 64 * 1024;
    pub const MAX_VAULT_BODY_BYTES: usize = 1024 * 1024;
    pub const MAX_VAULT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_HEADER_COUNT: usize = 100;
    pub const MAX_HEADER_BYTES: usize = 64 * 1024;
    pub const MAX_HEADERS_BUFFER_BYTES: usize = 128 * 1024;
    pub const MAX_PROXY_CONNECTIONS: usize = 128;
    pub const MAX_MCP_HTTP_CONNECTIONS: usize = 64;
    pub const MAX_VAULTD_CONNECTIONS: usize = 128;
    pub const MAX_PLACEHOLDERS_PER_REQUEST: usize = 64;
    pub const MAX_PENDING_MCP_SWAPS: usize = 1024;
    pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
    pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    pub const DNS_TIMEOUT: Duration = Duration::from_secs(5);
    pub const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
    pub const UPSTREAM_BODY_TIMEOUT: Duration = Duration::from_secs(120);
    pub const CLIENT_BODY_TIMEOUT: Duration = Duration::from_secs(60);
    pub const VAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
}

/// Truncates `value` to at most `max` bytes on a char boundary.
pub fn cap_string(value: &mut String, max: usize) {
    if value.len() > max {
        let mut end = max;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
}

/// Header names that are hop-by-hop and must never be forwarded by a
/// proxy in either direction (RFC 9110 section 7.6.1), plus the
/// Pellicle control headers.
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-authorization"
            | "proxy-authenticate"
    )
}

/// Parses a `Connection` header value into the header names it marks
/// as hop-by-hop for this message. Those names must also be stripped.
pub fn connection_header_tokens(value: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(value)
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .take(32)
        .collect()
}

/// True when `name` must be stripped: a fixed hop-by-hop name, or one
/// named by the message's own `Connection` header tokens.
pub fn header_must_strip(name: &str, connection_tokens: &[String]) -> bool {
    is_hop_by_hop_header(name)
        || connection_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(name))
}

/// Validates header count and total size for a message. Returns an
/// error string naming the exceeded limit.
pub fn check_header_limits<'a>(
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), String> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for (name, value) in headers {
        count += 1;
        bytes = bytes.saturating_add(name.len() + value.len() + 4);
        if count > limits::MAX_HEADER_COUNT {
            return Err(format!(
                "too many headers (limit {})",
                limits::MAX_HEADER_COUNT
            ));
        }
        if bytes > limits::MAX_HEADER_BYTES {
            return Err(format!(
                "headers too large (limit {} bytes)",
                limits::MAX_HEADER_BYTES
            ));
        }
    }
    Ok(())
}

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
    format!(
        "{}{}_{}",
        PLACEHOLDER_PREFIX,
        sanitized,
        hex::encode(random)
    )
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

/// Canonicalizes and validates a host name or IP literal.
///
/// Lowercases, strips one trailing dot and IPv6 brackets, and rejects
/// anything that is not a plausible DNS name or IP: empty labels,
/// underscores, whitespace, percent-encoding, userinfo, non-ASCII
/// (use punycode), labels starting or ending with a hyphen, and
/// overlong names. Two spellings of the same host canonicalize to the
/// same string, so pin, Host header, and CONNECT authority checks all
/// compare the same form.
pub fn canonicalize_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 254 || !raw.is_ascii() {
        return None;
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let host = normalize_host(raw);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    // IP literals: accept canonical forms only, via std parsing.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    if host.contains(':') {
        // Colons only appear in IPv6 literals, handled above.
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(host)
}

/// Normalizes a URL path for pin matching and forwarding, so the path
/// the pin checked is the path the upstream receives.
///
/// Percent-encoded dots and slashes are decoded, duplicate slashes
/// collapse, backslashes become slashes, and `.` / `..` segments are
/// resolved without escaping above the root. Other percent-encodings
/// are kept, with uppercase hex; unreserved characters are decoded.
/// Returns None for a malformed percent escape.
pub fn normalize_path(raw: &str) -> Option<String> {
    let path = raw.split('?').next().unwrap_or(raw);
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = path.get(i + 1..i + 3)?;
                let value = u8::from_str_radix(hex, 16).ok()?;
                match value {
                    // Decode dots, slashes, backslashes, and
                    // unreserved characters so encoded forms cannot
                    // sneak past segment checks.
                    b'.'
                    | b'/'
                    | b'\\'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'-'
                    | b'_'
                    | b'~' => decoded.push(value),
                    _ => {
                        decoded.extend_from_slice(format!("%{value:02X}").as_bytes());
                    }
                }
                i += 3;
            }
            b'\\' => {
                decoded.push(b'/');
                i += 1;
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }
    let decoded = String::from_utf8(decoded).ok()?;
    let trailing_slash = decoded.ends_with('/') && decoded.len() > 1;
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    if trailing_slash && !segments.is_empty() {
        out.push('/');
    }
    Some(out)
}

pub fn parse_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let host = canonicalize_host(&trimmed[..=end])?;
        let rest = &trimmed[end + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p) = rest.strip_prefix(':') {
            parse_port(p)?
        } else {
            return None;
        };
        return Some((host, port));
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if host_part.contains(':') {
            // Bare IPv6 without brackets: only valid as a whole.
            let host = canonicalize_host(trimmed)?;
            return Some((host, default_port));
        }
        let host = canonicalize_host(host_part)?;
        let port = parse_port(port_part)?;
        Some((host, port))
    } else {
        let host = canonicalize_host(trimmed)?;
        Some((host, default_port))
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // No leading zeros: "0443" is a classic parser differential.
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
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
    /// Explicit wildcard: any port. Without this, a pin with no port
    /// matches nothing. Empty used to mean any, which made a forgotten
    /// port silently permissive; now permissive must be said out loud.
    #[serde(default)]
    pub allow_any_port: bool,
    /// Explicit wildcard: any method. Without this, a pin with no
    /// methods matches nothing.
    #[serde(default)]
    pub allow_any_method: bool,
    /// Explicit wildcard: any path. Without this, a pin with no path
    /// prefixes matches nothing.
    #[serde(default)]
    pub allow_any_path: bool,
}

impl HostPin {
    /// A host pin with explicit any-method and any-path wildcards.
    /// The port is still required: call `with_port` or
    /// `with_any_port`, otherwise the pin matches nothing and
    /// registration rejects it.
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
            allow_any_port: false,
            allow_any_method: true,
            allow_any_path: true,
        }
    }

    pub fn with_any_port(mut self) -> Self {
        self.allow_any_port = true;
        self
    }

    pub fn with_methods(mut self, methods: Vec<String>) -> Self {
        self.methods = methods;
        self.allow_any_method = false;
        self
    }

    pub fn with_path_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.path_prefixes = prefixes;
        self.allow_any_path = false;
        self
    }

    /// Registration-time validation: every dimension must be either
    /// narrowed or an explicit wildcard. A pin that is silently
    /// permissive because a field was left empty is rejected, with a
    /// message naming the fix.
    pub fn validate_registration(&self) -> Result<(), String> {
        if canonicalize_host(&self.host).is_none() {
            return Err(format!(
                "pin host '{}' is not a valid host name or IP",
                self.host
            ));
        }
        if self.port.is_none() && !self.allow_any_port {
            return Err(format!(
                "pin for '{}' has no port: specify host:port, or explicitly allow any port",
                self.host
            ));
        }
        if self.methods.is_empty() && !self.allow_any_method {
            return Err(format!(
                "pin for '{}' has no methods: list methods, or explicitly allow any method",
                self.host
            ));
        }
        if self.path_prefixes.is_empty() && !self.allow_any_path {
            return Err(format!(
                "pin for '{}' has no path prefixes: list path prefixes, or explicitly allow any path",
                self.host
            ));
        }
        for prefix in &self.path_prefixes {
            if !prefix.starts_with('/') {
                return Err(format!(
                    "pin path prefix '{prefix}' for '{}' must start with '/'",
                    self.host
                ));
            }
        }
        Ok(())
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
        let Some(pinned) = canonicalize_host(&self.host) else {
            return false;
        };
        let Some(target) = canonicalize_host(dest_host) else {
            return false;
        };
        if pinned != target {
            return false;
        }
        match self.port {
            Some(p) => {
                if p != dest_port {
                    return false;
                }
            }
            None => {
                if !self.allow_any_port {
                    return false;
                }
            }
        }
        if self.methods.is_empty() {
            if !self.allow_any_method {
                return false;
            }
        } else {
            let m_upper = method.to_ascii_uppercase();
            if !self
                .methods
                .iter()
                .any(|allowed| allowed.to_ascii_uppercase() == m_upper)
            {
                return false;
            }
        }
        if self.path_prefixes.is_empty() {
            if !self.allow_any_path {
                return false;
            }
        } else {
            // Pin matching happens on the normalized path, with a
            // segment boundary: /v1 matches /v1 and /v1/users, never
            // /v1evil, and /v1/../admin normalizes before the check.
            let Some(clean_path) = normalize_path(path) else {
                return false;
            };
            let ok = self.path_prefixes.iter().any(|prefix| {
                let Some(prefix) = normalize_path(prefix) else {
                    return false;
                };
                if prefix == "/" {
                    return true;
                }
                let p = prefix.trim_end_matches('/');
                clean_path == p || clean_path.starts_with(&format!("{p}/"))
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
    /// Explicit wildcard: any tool on this server. Without this, a
    /// pin with no allowed tools matches nothing.
    #[serde(default)]
    pub allow_any_tool: bool,
    /// Identity binding for stdio servers: SHA-256 of the exact
    /// command and arguments recorded at registration. When set, a
    /// wrap of a different command under the same server id does
    /// not match the pin. See `mcp_command_hash`.
    #[serde(default)]
    pub command_hash: Option<String>,
    /// Identity binding for HTTP servers: normalized upstream URL
    /// recorded at registration. When set, an interceptor pointed
    /// at a different upstream does not match the pin.
    #[serde(default)]
    pub upstream_url: Option<String>,
}

/// SHA-256 over a stdio MCP command and its arguments, length
/// prefixed so argument boundaries cannot be smuggled. This binds a
/// pin to the exact command line, not to the binary contents: a
/// replaced binary at the same path with the same arguments hashes
/// the same, which the README states plainly.
pub fn mcp_command_hash(command: &str, args: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"pellicle-mcp-command:v1:");
    for part in std::iter::once(command).chain(args.iter().map(String::as_str)) {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Normalizes an MCP upstream URL for identity binding: lowercase
/// scheme and host, explicit port, normalized path, and no
/// userinfo, query, or fragment. Two spellings of the same upstream
/// normalize identically; anything ambiguous is rejected.
pub fn normalize_mcp_upstream_url(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = parse_authority_host_port(authority, default_port)?;
    let path = normalize_path(&path)?;
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Some(format!("{scheme}://{host_part}:{port}{path}"))
}

impl McpPin {
    /// A server pin with an explicit any-tool wildcard. Narrow it
    /// with `with_tools` to restrict to named tools.
    pub fn server(server_id: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            allowed_tools: Vec::new(),
            allow_cleartext: false,
            allow_argument_swap: false,
            allow_any_tool: true,
            command_hash: None,
            upstream_url: None,
        }
    }

    pub fn with_command_hash(mut self, hash: String) -> Self {
        self.command_hash = Some(hash);
        self
    }

    pub fn with_upstream_url(mut self, url: String) -> Self {
        self.upstream_url = Some(url);
        self
    }

    pub fn with_tools(mut self, tools: Vec<String>) -> Self {
        self.allowed_tools = tools;
        self.allow_any_tool = false;
        self
    }

    pub fn validate_registration(&self) -> Result<(), String> {
        if self.server_id.trim().is_empty() {
            return Err("MCP pin server id must not be empty".to_string());
        }
        if self.allowed_tools.is_empty() && !self.allow_any_tool {
            return Err(format!(
                "MCP pin for '{}' has no allowed tools: list tools, or explicitly allow any tool",
                self.server_id
            ));
        }
        if let Some(hash) = &self.command_hash {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "MCP pin for '{}' has an invalid command hash: use the SHA-256 hex from 'pellicle mcp-hash'",
                    self.server_id
                ));
            }
        }
        if let Some(url) = &self.upstream_url {
            if normalize_mcp_upstream_url(url).as_deref() != Some(url.as_str()) {
                return Err(format!(
                    "MCP pin for '{}' has a non-normalized upstream URL '{url}'",
                    self.server_id
                ));
            }
        }
        Ok(())
    }

    pub fn matches(&self, server_id: &str, tool_name: Option<&str>) -> bool {
        self.matches_identity(server_id, tool_name, None, None)
    }

    /// Pin match including identity binding. A pin with a recorded
    /// command hash or upstream URL only matches a target presenting
    /// exactly that identity; a target presenting none does not
    /// match a bound pin. Unbound pins (registered before identity
    /// binding, or deliberately) match on server id and tool only.
    pub fn matches_identity(
        &self,
        server_id: &str,
        tool_name: Option<&str>,
        command_hash: Option<&str>,
        upstream_url: Option<&str>,
    ) -> bool {
        if self.server_id != server_id {
            return false;
        }
        if let Some(expected) = &self.command_hash {
            match command_hash {
                Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
                _ => return false,
            }
        }
        if let Some(expected) = &self.upstream_url {
            match upstream_url {
                Some(actual) if actual == expected => {}
                _ => return false,
            }
        }
        if self.allowed_tools.is_empty() {
            return self.allow_any_tool;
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
    pub pinned_hosts: Vec<HostPin>,
    pub pinned_mcp_servers: Vec<McpPin>,
    pub created_at: u64,
}

impl From<&SecretRecord> for SecretMetadata {
    fn from(r: &SecretRecord) -> Self {
        // No hash of the real secret: an unsalted hash prefix is an
        // offline guessing oracle for low-entropy credentials.
        Self {
            id: r.id.clone(),
            env_var: r.env_var.clone(),
            placeholder: r.placeholder.clone(),
            pinned_hosts: r.pinned_hosts.clone(),
            pinned_mcp_servers: r.pinned_mcp_servers.clone(),
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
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
    /// Uses counted per secret. `max_uses` applies to each secret in
    /// scope, not to requests. `uses` remains the total.
    #[serde(default)]
    pub uses_by_secret: BTreeMap<String, u64>,
    /// Denied resolve attempts attributed to this lease, visible in
    /// listings and audit so probing is rate-visible, not silent.
    #[serde(default)]
    pub denied_attempts: u64,
}

impl fmt::Debug for CapabilityLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityLease")
            .field("lease_id", &self.lease_id)
            .field("lease_token", &"[REDACTED]")
            .field("agent_id", &self.agent_id)
            .field("secret_ids", &self.secret_ids)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_mcp_tools", &self.allowed_mcp_tools)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("max_uses", &self.max_uses)
            .field("uses", &self.uses)
            .field("uses_by_secret", &self.uses_by_secret)
            .field("denied_attempts", &self.denied_attempts)
            .field("revoked", &self.revoked)
            .finish()
    }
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
        // max_uses is per secret; see check_secret_use.
        Ok(())
    }

    /// Effective recorded uses of one secret. Leases issued before
    /// per-secret counting have only the request total; that total
    /// is the conservative count for every secret until per-secret
    /// counts are materialized at resolve time.
    pub fn secret_uses(&self, secret_id: &str) -> u64 {
        match self.uses_by_secret.get(secret_id) {
            Some(count) => *count,
            None => {
                if self.uses_by_secret.is_empty() {
                    self.uses
                } else {
                    self.uses_by_secret.get("*").copied().unwrap_or(0)
                }
            }
        }
    }

    pub fn check_secret_use(&self, secret_id: &str) -> Result<(), LeaseDenialReason> {
        if let Some(max) = self.max_uses {
            if self.secret_uses(secret_id) >= max {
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
        /// Identity of the actual stdio command being wrapped.
        #[serde(default)]
        command_hash: Option<String>,
        /// Normalized identity of the actual HTTP upstream.
        #[serde(default)]
        upstream_url: Option<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ResolveRequest {
    pub placeholders: Vec<String>,
    pub target: TargetContext,
    pub lease_token: Option<String>,
}

impl fmt::Debug for ResolveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolveRequest")
            .field("placeholders", &self.placeholders)
            .field("target", &self.target)
            .field(
                "lease_token",
                &self.lease_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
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

impl AuditEvent {
    /// Byte-caps every string field. Audit events are built from
    /// attacker-influenced input (hosts, paths, tool names, reasons),
    /// so no field may grow the vault or log without bound.
    pub fn cap_fields(&mut self) {
        cap_string(&mut self.destination, 512);
        cap_string(&mut self.detail, 1024);
        for field in [&mut self.secret_id, &mut self.lease_id, &mut self.agent_id] {
            if let Some(value) = field {
                cap_string(value, 128);
            }
        }
    }

    pub fn capped(mut self) -> Self {
        self.cap_fields();
        self
    }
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
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("vault storage error: {0}")]
    Storage(String),
    #[error("vault crypto error: {0}")]
    Crypto(String),
    #[error("remote vault transport error: {0}")]
    Transport(String),
}

#[derive(Clone, Serialize, Deserialize)]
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
    /// Explicitly replace an existing secret with the same id.
    /// Without this, registering an existing id is an error, never
    /// a silent overwrite.
    #[serde(default)]
    pub replace: bool,
}

impl fmt::Debug for RegisterSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterSecretInput")
            .field("id", &self.id)
            .field("env_var", &self.env_var)
            .field("real_secret", &"[REDACTED]")
            .field("placeholder", &self.placeholder)
            .field("pinned_hosts", &self.pinned_hosts)
            .field("pinned_mcp_servers", &self.pinned_mcp_servers)
            .field("replace", &self.replace)
            .finish()
    }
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
    /// Explicitly allow a wildcard (`*`) secret scope. Without
    /// this, a wildcard lease is rejected at issuance.
    #[serde(default)]
    pub allow_wildcard_secrets: bool,
}

/// Registration and lease input validation, shared by every caller
/// (CLI, vaultd API, in-process) so no path can register a secret
/// or lease the others would reject.
pub mod validate {
    pub const MAX_SECRET_BYTES: usize = 16 * 1024;
    pub const MAX_TTL_SECS: u64 = 366 * 24 * 3600;

    fn no_control(value: &str) -> bool {
        value.chars().all(|c| !c.is_control() || c == '\t')
    }

    pub fn secret_id(id: &str) -> Result<(), String> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || id == "*"
        {
            return Err(format!(
                "secret id '{id}' is invalid: use 1 to 128 letters, digits, '-', '_' or '.'"
            ));
        }
        Ok(())
    }

    pub fn env_var(name: &str) -> Result<(), String> {
        let first_ok = name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false);
        if !first_ok
            || name.len() > 128
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!(
                "env var name '{name}' is invalid: use [A-Za-z_][A-Za-z0-9_]*, at most 128 characters"
            ));
        }
        Ok(())
    }

    /// A real secret must be safe in an HTTP header or MCP argument:
    /// no CR, LF, NUL, or other control characters (tab excepted).
    /// That rejects multiline PEM-style values; register the
    /// single-line credential the API actually expects.
    pub fn real_secret(secret: &str) -> Result<(), String> {
        if secret.is_empty() {
            return Err("real secret must not be empty".into());
        }
        if secret.len() > MAX_SECRET_BYTES {
            return Err(format!("real secret exceeds {MAX_SECRET_BYTES} bytes"));
        }
        if secret.contains(['\r', '\n', '\0']) || !no_control(secret) {
            return Err(
                "real secret contains CR, LF, NUL, or control characters; header-unsafe secrets are rejected"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn placeholder(value: &str) -> Result<(), String> {
        let Some(rest) = value.strip_prefix(crate::PLACEHOLDER_PREFIX) else {
            return Err(format!(
                "placeholder must start with '{}'",
                crate::PLACEHOLDER_PREFIX
            ));
        };
        if rest.len() < 8
            || value.len() > 256
            || !rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(
                "placeholder is invalid: use pl_ph_ followed by 8 or more letters, digits, '-' or '_'"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn agent_id(id: &str) -> Result<(), String> {
        if id.trim().is_empty() || id.len() > 128 || !no_control(id) {
            return Err("agent id must be 1 to 128 non-control characters".into());
        }
        Ok(())
    }

    pub fn label(kind: &str, value: &str) -> Result<(), String> {
        if value.trim().is_empty() || value.len() > 256 || !no_control(value) {
            return Err(format!(
                "{kind} '{value}' is invalid: use 1 to 256 non-control characters"
            ));
        }
        Ok(())
    }

    pub fn ttl(ttl_secs: u64) -> Result<(), String> {
        if ttl_secs == 0 {
            return Err("lease ttl must be greater than zero; a zero TTL lease is rejected".into());
        }
        if ttl_secs > MAX_TTL_SECS {
            return Err(format!(
                "lease ttl exceeds {MAX_TTL_SECS} seconds (366 days)"
            ));
        }
        Ok(())
    }

    pub fn max_uses(max_uses: Option<u64>) -> Result<(), String> {
        if max_uses == Some(0) {
            return Err("max_uses must be greater than zero when set".into());
        }
        Ok(())
    }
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

    /// Purges retained undo entries, including deleted secret
    /// plaintext kept for restore. Returns how many were dropped.
    async fn purge_undo(&self) -> Result<usize, VaultError>;

    /// Liveness and credential scope check that works with the
    /// least-privilege proxy token: no admin endpoint, no audit read.
    /// Returns a short role label ("local", "proxy", "admin").
    async fn health_check(&self) -> Result<String, VaultError> {
        Ok("local".to_string())
    }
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
            // A placeholder token longer than any registered
            // placeholder can never match; cap the scan so a crafted
            // megabyte token is not copied around.
            if end > start + prefix.len() && end - start <= 256 {
                if let Ok(tok) = std::str::from_utf8(&data[start..end]) {
                    if seen.insert(tok.to_string()) {
                        found.push(tok.to_string());
                        if found.len() >= limits::MAX_PLACEHOLDERS_PER_REQUEST {
                            return found;
                        }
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
    let normalized: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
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
    let restricted: Vec<&AuthorizedSwap> = swaps.iter().filter(|s| !s.allow_body_swap).collect();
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
        let name = name
            .rsplit(|&c| c == b'"' || c == b'\'' || c == b' ')
            .next()
            .unwrap_or(name);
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
            self.entries
                .push((swap.clone(), now.saturating_add(self.ttl_secs)));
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
        assert_eq!(
            swapped.as_slice(),
            b"Authorization: Bearer sk-live-supersecret-123\r\n"
        );

        let upstream_echo = b"{\"echo\":\"sk-live-supersecret-123\"}";
        let (scrubbed, scrubbed_count) = scrub_secrets_in_bytes(upstream_echo, &[swap]);
        assert_eq!(scrubbed_count, 1);
        assert_eq!(scrubbed.as_slice(), b"{\"echo\":\"pl_ph_openai_deadbeef\"}");
    }

    #[test]
    fn hop_by_hop_and_connection_named_headers_strip() {
        let tokens = connection_header_tokens(b"keep-alive, X-Custom-Hop");
        assert!(header_must_strip("Connection", &tokens));
        assert!(header_must_strip("transfer-encoding", &tokens));
        assert!(header_must_strip("x-custom-hop", &tokens));
        assert!(!header_must_strip("authorization", &tokens));
        assert!(check_header_limits((0..101).map(|_| ("x-a", b"v".as_slice()))).is_err());
        assert!(check_header_limits([("x-a", vec![b'v'; 70_000].as_slice())].into_iter()).is_err());
    }

    #[test]
    fn audit_event_fields_are_capped() {
        let event = AuditEvent {
            timestamp: 0,
            kind: AuditEventKind::LeaseDenied,
            secret_id: Some("s".repeat(500)),
            lease_id: None,
            agent_id: Some("a".repeat(500)),
            destination: "d".repeat(5000),
            detail: "x".repeat(5000),
        }
        .capped();
        assert_eq!(event.secret_id.unwrap().len(), 128);
        assert_eq!(event.destination.len(), 512);
        assert_eq!(event.detail.len(), 1024);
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
            uses_by_secret: BTreeMap::new(),
            denied_attempts: 0,
        };
        assert_eq!(lease.check_active(150), Ok(()));
        assert_eq!(lease.check_active(200), Err(LeaseDenialReason::Expired));

        // max_uses is per secret: the legacy total counts until
        // per-secret counts exist, then each secret is independent.
        lease.uses = 2;
        assert_eq!(
            lease.check_secret_use("openai"),
            Err(LeaseDenialReason::MaxUsesExceeded)
        );
        lease.uses_by_secret.insert("openai".into(), 2);
        lease.uses_by_secret.insert("github".into(), 0);
        assert_eq!(lease.check_secret_use("github"), Ok(()));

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
        let (out, count) = apply_swaps_to_body(
            br#"{"note":"my key is pl_ph_openai_deadbeef ok"}"#,
            &[opted],
        );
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
        assert!(!snap
            .iter()
            .any(|s| s.placeholder == "pl_ph_openai_deadbeef"));
        // After the TTL everything is forgotten.
        assert!(cache.snapshot_at(2000).is_empty());
    }

    #[test]
    fn canonical_host_validation() {
        assert_eq!(
            canonicalize_host("API.OpenAI.com.").as_deref(),
            Some("api.openai.com")
        );
        assert_eq!(canonicalize_host("[::1]").as_deref(), Some("::1"));
        assert_eq!(canonicalize_host("127.0.0.1").as_deref(), Some("127.0.0.1"));
        for bad in [
            "",
            "evil_host.com",
            "a..b.com",
            "-bad.com",
            "bad-.com",
            "ho st.com",
            "user@evil.com",
            "%65vil.com",
            "evil.com:443",
            "münchen.de",
        ] {
            assert_eq!(canonicalize_host(bad), None, "{bad} should be rejected");
        }
        assert_eq!(
            parse_authority_host_port("api.openai.com:443", 80),
            Some(("api.openai.com".into(), 443))
        );
        // Leading zero ports and port 0 are parser differentials.
        assert_eq!(parse_authority_host_port("api.openai.com:0443", 80), None);
        assert_eq!(parse_authority_host_port("api.openai.com:0", 80), None);
        assert_eq!(parse_authority_host_port("api.openai.com:", 80), None);
    }

    #[test]
    fn path_normalization_and_segment_boundary() {
        assert_eq!(normalize_path("/v1//users").as_deref(), Some("/v1/users"));
        assert_eq!(normalize_path("/v1/./users").as_deref(), Some("/v1/users"));
        assert_eq!(normalize_path("/v1/../admin").as_deref(), Some("/admin"));
        assert_eq!(normalize_path("/%2e%2e/admin").as_deref(), Some("/admin"));
        assert_eq!(normalize_path("/v1%2fusers").as_deref(), Some("/v1/users"));
        assert_eq!(
            normalize_path("/v1%2F..%2Fadmin").as_deref(),
            Some("/admin")
        );
        assert_eq!(normalize_path("/a\\b").as_deref(), Some("/a/b"));
        assert_eq!(normalize_path("/../../etc").as_deref(), Some("/etc"));
        assert_eq!(normalize_path("").as_deref(), Some("/"));
        assert_eq!(normalize_path("/v1/%zz"), None);
        assert_eq!(normalize_path("/v1/%2"), None);

        let pin = HostPin::exact("api.example.com")
            .with_port(443)
            .with_path_prefixes(vec!["/v1".into()]);
        assert!(pin.matches("api.example.com", 443, "GET", "/v1"));
        assert!(pin.matches("api.example.com", 443, "GET", "/v1/users"));
        assert!(!pin.matches("api.example.com", 443, "GET", "/v1evil"));
        assert!(!pin.matches("api.example.com", 443, "GET", "/v1/../admin"));
        assert!(!pin.matches("api.example.com", 443, "GET", "/%2e%2e/admin"));
        assert!(pin.matches("api.example.com", 443, "GET", "//v1//users"));
        assert!(pin.matches("API.example.COM.", 443, "GET", "/v1/users"));
    }

    #[test]
    fn pin_defaults_are_strict_not_permissive() {
        // No port, no explicit wildcard: matches nothing, and
        // registration validation rejects it.
        let pin = HostPin::exact("api.example.com");
        assert!(!pin.matches("api.example.com", 443, "GET", "/v1"));
        assert!(pin.validate_registration().is_err());
        let pin = pin.with_any_port();
        assert!(pin.matches("api.example.com", 8443, "GET", "/v1"));
        assert!(pin.validate_registration().is_ok());

        // Legacy shape: empty methods/path without explicit wildcards
        // (what an old stored pin deserializes to) denies.
        let legacy: HostPin = serde_json::from_str(
            r#"{"host":"api.example.com","port":443,"path_prefixes":[],"methods":[]}"#,
        )
        .unwrap();
        assert!(!legacy.matches("api.example.com", 443, "GET", "/v1"));
        assert!(legacy.validate_registration().is_err());

        let legacy_mcp: McpPin =
            serde_json::from_str(r#"{"server_id":"github-mcp","allowed_tools":[]}"#).unwrap();
        assert!(!legacy_mcp.matches("github-mcp", Some("create_issue")));
        assert!(legacy_mcp.validate_registration().is_err());
        assert!(McpPin::server("github-mcp").matches("github-mcp", Some("anything")));
        let narrowed = McpPin::server("github-mcp").with_tools(vec!["create_issue".into()]);
        assert!(narrowed.matches("github-mcp", Some("create_issue")));
        assert!(!narrowed.matches("github-mcp", Some("delete_repo")));
    }
}
