use crate::crypto::ct_eq;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pellicle_core::limits;
use pellicle_core::{
    check_header_limits, install_pq_provider, now_unix_secs, AuditEvent, AuditEventKind,
    DenialReason, DeniedPlaceholder, IssueLeaseInput, RegisterSecretInput, ResolveDecision,
    ResolveRequest, VaultBackend, VaultError,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info};

#[derive(Clone)]
pub struct VaultServerConfig {
    pub proxy_token: String,
    pub admin_token: String,
    pub tls_cert_pem: Option<Vec<u8>>,
    pub tls_key_pem: Option<Vec<u8>>,
    /// Max /v1/resolve calls per source IP per minute. Resolve is an
    /// extraction oracle if unthrottled, even with generic denials.
    pub resolve_rate_limit_per_minute: u32,
    /// Max failed auth attempts per source IP per minute before
    /// further attempts get 429.
    pub auth_failure_limit_per_minute: u32,
}

impl Default for VaultServerConfig {
    fn default() -> Self {
        Self {
            proxy_token: String::new(),
            admin_token: String::new(),
            tls_cert_pem: None,
            tls_key_pem: None,
            resolve_rate_limit_per_minute: 1200,
            auth_failure_limit_per_minute: 30,
        }
    }
}

impl std::fmt::Debug for VaultServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultServerConfig")
            .field("proxy_token", &"[REDACTED]")
            .field("admin_token", &"[REDACTED]")
            .field("tls", &self.tls_cert_pem.is_some())
            .finish()
    }
}

pub const MIN_VAULT_TOKEN_LEN: usize = 32;

/// Fail-closed validation, run before serving and available to CLIs so
/// they can error before printing a success banner. Empty or short
/// tokens, proxy == admin, one-sided TLS, and cleartext beyond
/// loopback are all hard errors, never silent downgrades.
pub fn validate_vault_server_config(
    config: &VaultServerConfig,
    listen_addr: SocketAddr,
) -> Result<(), VaultError> {
    for (name, token) in [
        ("proxy token", &config.proxy_token),
        ("admin token", &config.admin_token),
    ] {
        if token.is_empty() {
            return Err(VaultError::Unauthorized);
        }
        if token.len() < MIN_VAULT_TOKEN_LEN {
            return Err(VaultError::Storage(format!(
                "vaultd {name} must be at least {MIN_VAULT_TOKEN_LEN} characters"
            )));
        }
    }
    if ct_eq(config.proxy_token.as_bytes(), config.admin_token.as_bytes()) {
        return Err(VaultError::Storage(
            "vaultd proxy token and admin token must be different".into(),
        ));
    }
    match (&config.tls_cert_pem, &config.tls_key_pem) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => {
            return Err(VaultError::Storage(
                "vaultd TLS config is one-sided: pass both --tls-cert and --tls-key, or neither for loopback only".into(),
            ));
        }
    }
    if !listen_addr.ip().is_loopback() && config.tls_cert_pem.is_none() {
        return Err(VaultError::Storage(format!(
            "refusing vaultd on non-loopback {listen_addr} without TLS: bearer tokens and resolved secrets must not travel in cleartext"
        )));
    }
    if config.resolve_rate_limit_per_minute == 0 || config.auth_failure_limit_per_minute == 0 {
        return Err(VaultError::Storage(
            "vaultd rate limits must be greater than zero".into(),
        ));
    }
    Ok(())
}

/// Sliding-window per-IP rate limiter.
#[derive(Default)]
struct RateLimiter {
    hits: Mutex<HashMap<(IpAddr, &'static str), VecDeque<Instant>>>,
}

impl RateLimiter {
    /// Records a hit and returns true when still within `limit` hits
    /// in the last minute.
    fn allow(&self, ip: IpAddr, bucket: &'static str, limit: u32) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        // Bound the map itself: a flood of distinct source IPs must
        // not grow it without limit. Expired buckets are pruned, and
        // past the cap new sources are refused (fail closed).
        if hits.len() > 10_000 {
            hits.retain(|_, queue| {
                queue
                    .back()
                    .map(|last| now.duration_since(*last) < Duration::from_secs(60))
                    .unwrap_or(false)
            });
            if hits.len() > 10_000 && !hits.contains_key(&(ip, bucket)) {
                return false;
            }
        }
        let queue = hits.entry((ip, bucket)).or_default();
        while let Some(front) = queue.front() {
            if now.duration_since(*front) >= Duration::from_secs(60) {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= limit as usize {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// True when the bucket is already at the limit, without
    /// recording a hit. Used for auth failures so successful auth is
    /// not throttled by its own traffic.
    fn is_limited(&self, ip: IpAddr, bucket: &'static str, limit: u32) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        if hits.len() > 10_000 && !hits.contains_key(&(ip, bucket)) {
            return true;
        }
        let queue = hits.entry((ip, bucket)).or_default();
        while let Some(front) = queue.front() {
            if now.duration_since(*front) >= Duration::from_secs(60) {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.len() >= limit as usize
    }
}

/// Server-stamps and byte-caps an audit event, and stops the proxy
/// token forging server-generated events (lease issued/revoked,
/// secret injected, pin or lease denials, undo). The proxy may only
/// report events it genuinely originates: domain fronting rejections
/// and response scrubbing.
fn sanitize_audit_event(
    mut event: AuditEvent,
    is_admin: bool,
) -> Result<AuditEvent, Response<Full<Bytes>>> {
    if !is_admin
        && !matches!(
            event.kind,
            AuditEventKind::DomainFrontingRejected | AuditEventKind::ResponseScrubbed
        )
    {
        return Err(err_response(
            StatusCode::FORBIDDEN,
            "proxy token may only record domain-fronting and response-scrubbed audit events",
        ));
    }
    event.timestamp = now_unix_secs();
    event.cap_fields();
    Ok(event)
}

/// Collapses denial detail for proxy-scoped callers so resolve cannot
/// be used as an oracle distinguishing unknown placeholders, pin
/// mismatches, and revoked or expired leases.
fn genericize_decision(decision: &mut ResolveDecision) {
    for denied in &mut decision.denied {
        denied.secret_id = "redacted".to_string();
        denied.reason = DenialReason::Denied;
    }
    for placeholder in decision.unknown_placeholders.drain(..) {
        decision.denied.push(DeniedPlaceholder {
            secret_id: "redacted".to_string(),
            placeholder,
            reason: DenialReason::Denied,
        });
    }
}

#[derive(Deserialize)]
struct RevokeBody {
    reason: Option<String>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn err_response(status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    json_response(status, &ErrorBody { error: msg.into() })
}

fn extract_bearer(req: &Request<Incoming>) -> Option<&str> {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
}

fn build_tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, VaultError> {
    install_pq_provider();
    let mut cert_reader = BufReader::new(cert_pem);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| VaultError::Crypto(format!("invalid tls cert pem: {e}")))?;
    let mut key_reader = BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| VaultError::Crypto(format!("invalid tls key pem: {e}")))?
        .ok_or_else(|| VaultError::Crypto("no private key found in pem".into()))?;
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| VaultError::Crypto(format!("rustls server config failed: {e}")))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn limited_builder() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .max_headers(limits::MAX_HEADER_COUNT)
        .max_buf_size(limits::MAX_HEADERS_BUFFER_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(limits::HEADER_READ_TIMEOUT);
    builder
}

pub async fn start_vault_server(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    config: VaultServerConfig,
) -> Result<(), VaultError> {
    let addr: SocketAddr = listener
        .local_addr()
        .map_err(|e| VaultError::Transport(e.to_string()))?;
    validate_vault_server_config(&config, addr)?;
    let tls_acceptor = match (&config.tls_cert_pem, &config.tls_key_pem) {
        (Some(cert), Some(key)) => Some(build_tls_acceptor(cert, key)?),
        _ => None,
    };
    info!(
        "pellicle-vaultd listening on {} (tls={})",
        addr,
        tls_acceptor.is_some()
    );

    let cfg = Arc::new(config);
    let limiter = Arc::new(RateLimiter::default());
    let connections = Arc::new(Semaphore::new(limits::MAX_VAULTD_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("vaultd accept error: {e}");
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            error!("vaultd connection limit reached; dropping {peer}");
            continue;
        };
        let vault = vault.clone();
        let cfg = cfg.clone();
        let limiter = limiter.clone();
        let tls = tls_acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| {
                handle_vault_http(req, peer, vault.clone(), cfg.clone(), limiter.clone())
            });
            if let Some(acceptor) = tls {
                match tokio::time::timeout(limits::CONNECT_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(tls_stream)) => {
                        let io = TokioIo::new(tls_stream);
                        if let Err(e) = limited_builder().serve_connection(io, service).await {
                            error!("vaultd https connection error: {e}");
                        }
                    }
                    Ok(Err(e)) => error!("vaultd tls handshake error: {e}"),
                    Err(_) => error!("vaultd tls handshake timed out"),
                }
            } else {
                let io = TokioIo::new(stream);
                if let Err(e) = limited_builder().serve_connection(io, service).await {
                    error!("vaultd http connection error: {e}");
                }
            }
        });
    }
}

async fn handle_vault_http(
    req: Request<Incoming>,
    peer: SocketAddr,
    vault: Arc<dyn VaultBackend>,
    cfg: Arc<VaultServerConfig>,
    limiter: Arc<RateLimiter>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let show_tokens = req
        .uri()
        .query()
        .map(|q| {
            q.split('&')
                .any(|kv| kv == "show_tokens=1" || kv == "show_tokens=true")
        })
        .unwrap_or(false);
    if let Err(e) = check_header_limits(
        req.headers()
            .iter()
            .map(|(name, val)| (name.as_str(), val.as_bytes())),
    ) {
        return Ok(err_response(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, e));
    }
    {
        let mut hosts = req.headers().get_all(http::header::HOST).iter();
        let first = hosts.next();
        if hosts.next().is_some() || first.map(|v| v.to_str().is_err()).unwrap_or(false) {
            return Ok(err_response(
                StatusCode::BAD_REQUEST,
                "duplicate or invalid Host header",
            ));
        }
    }

    if method == Method::GET && path == "/health" {
        return Ok(json_response(
            StatusCode::OK,
            &serde_json::json!({ "status": "ok" }),
        ));
    }

    if limiter.is_limited(peer.ip(), "auth_failure", cfg.auth_failure_limit_per_minute) {
        return Ok(err_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many authentication failures",
        ));
    }
    let Some(token) = extract_bearer(&req) else {
        limiter.allow(peer.ip(), "auth_failure", cfg.auth_failure_limit_per_minute);
        return Ok(err_response(
            StatusCode::UNAUTHORIZED,
            "missing bearer token",
        ));
    };
    let is_admin = ct_eq(token.as_bytes(), cfg.admin_token.as_bytes());
    let is_proxy = ct_eq(token.as_bytes(), cfg.proxy_token.as_bytes()) || is_admin;

    if !is_proxy {
        limiter.allow(peer.ip(), "auth_failure", cfg.auth_failure_limit_per_minute);
        return Ok(err_response(StatusCode::UNAUTHORIZED, "invalid token"));
    }

    // Byte-cap request bodies: audit posts are small, everything else
    // fits in 1 MiB. Unbounded collect would be a memory DoS.
    let body_cap = if path == "/v1/audit" {
        16 * 1024
    } else {
        1024 * 1024
    };
    let body_bytes = match tokio::time::timeout(
        limits::CLIENT_BODY_TIMEOUT,
        Limited::new(req.into_body(), body_cap).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            return Ok(err_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ))
        }
        Err(_) => {
            return Ok(err_response(
                StatusCode::REQUEST_TIMEOUT,
                "timed out reading request body",
            ))
        }
    };

    if method == Method::GET && path == "/v1/whoami" {
        // Doctor and liveness checks with a proxy-scoped token: no
        // admin endpoint and no audit read required.
        return Ok(json_response(
            StatusCode::OK,
            &serde_json::json!({ "role": if is_admin { "admin" } else { "proxy" } }),
        ));
    }

    // Proxy-scoped endpoints (least privilege: cannot list or extract secrets, cannot mint/revoke leases)
    if method == Method::POST && path == "/v1/resolve" {
        if !limiter.allow(peer.ip(), "resolve", cfg.resolve_rate_limit_per_minute) {
            return Ok(err_response(
                StatusCode::TOO_MANY_REQUESTS,
                "resolve rate limit exceeded",
            ));
        }
        let resolve_req: ResolveRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return Ok(err_response(
                    StatusCode::BAD_REQUEST,
                    format!("invalid json: {e}"),
                ))
            }
        };
        if resolve_req.placeholders.len() > limits::MAX_PLACEHOLDERS_PER_REQUEST {
            return Ok(err_response(
                StatusCode::BAD_REQUEST,
                "too many placeholders in resolve request",
            ));
        }
        return match vault.resolve_and_authorize(resolve_req).await {
            Ok(mut decision) => {
                if !is_admin {
                    genericize_decision(&mut decision);
                }
                Ok(json_response(StatusCode::OK, &decision))
            }
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        };
    }

    if method == Method::POST && path == "/v1/audit" {
        let ev: AuditEvent = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => {
                return Ok(err_response(
                    StatusCode::BAD_REQUEST,
                    format!("invalid json: {e}"),
                ))
            }
        };
        let ev = match sanitize_audit_event(ev, is_admin) {
            Ok(ev) => ev,
            Err(resp) => return Ok(resp),
        };
        return match vault.record_audit(ev).await {
            Ok(()) => Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({"ok": true}),
            )),
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        };
    }

    // Admin-only endpoints
    if !is_admin {
        return Ok(err_response(
            StatusCode::FORBIDDEN,
            "admin token required for vault management endpoint",
        ));
    }

    match (method.clone(), path.as_str()) {
        (Method::GET, "/v1/secrets") => match vault.list_secrets().await {
            Ok(list) => Ok(json_response(StatusCode::OK, &list)),
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        (Method::POST, "/v1/secrets") => {
            let input: RegisterSecretInput = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(err_response(
                        StatusCode::BAD_REQUEST,
                        format!("invalid json: {e}"),
                    ))
                }
            };
            match vault.register_secret(input).await {
                Ok(meta) => Ok(json_response(StatusCode::CREATED, &meta)),
                Err(VaultError::SecretAlreadyExists(m)) => {
                    Ok(err_response(StatusCode::CONFLICT, m))
                }
                Err(VaultError::Invalid(m)) => Ok(err_response(StatusCode::BAD_REQUEST, m)),
                Err(e) => Ok(err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )),
            }
        }
        (Method::DELETE, p) if p.starts_with("/v1/secrets/") => {
            let id = p.trim_start_matches("/v1/secrets/");
            match vault.remove_secret(id).await {
                Ok(()) => Ok(json_response(
                    StatusCode::OK,
                    &serde_json::json!({"deleted": id}),
                )),
                Err(VaultError::SecretNotFound(m)) => Ok(err_response(StatusCode::NOT_FOUND, m)),
                Err(e) => Ok(err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )),
            }
        }
        (Method::GET, "/v1/leases") => match vault.list_leases().await {
            Ok(mut list) => {
                // Tokens are redacted by default even for admin
                // callers; showing them is explicit.
                if !show_tokens {
                    for lease in &mut list {
                        lease.lease_token = "redacted".to_string();
                    }
                }
                Ok(json_response(StatusCode::OK, &list))
            }
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        (Method::POST, "/v1/leases") => {
            let input: IssueLeaseInput = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(err_response(
                        StatusCode::BAD_REQUEST,
                        format!("invalid json: {e}"),
                    ))
                }
            };
            match vault.issue_lease(input).await {
                Ok(lease) => Ok(json_response(StatusCode::CREATED, &lease)),
                Err(VaultError::Invalid(m)) => Ok(err_response(StatusCode::BAD_REQUEST, m)),
                Err(e) => Ok(err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )),
            }
        }
        (Method::POST, p) if p.starts_with("/v1/leases/") && p.ends_with("/revoke") => {
            let id = p
                .trim_start_matches("/v1/leases/")
                .trim_end_matches("/revoke");
            let reason = if body_bytes.is_empty() {
                None
            } else {
                serde_json::from_slice::<RevokeBody>(&body_bytes)
                    .ok()
                    .and_then(|b| b.reason)
            };
            match vault.revoke_lease(id, reason).await {
                Ok(lease) => Ok(json_response(StatusCode::OK, &lease)),
                Err(VaultError::LeaseNotFound(m)) => Ok(err_response(StatusCode::NOT_FOUND, m)),
                Err(e) => Ok(err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )),
            }
        }
        (Method::GET, "/v1/env") => match vault.render_placeholder_env().await {
            Ok(env) => Ok(json_response(StatusCode::OK, &env)),
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        (Method::GET, "/v1/audit") => match vault.list_audit(200).await {
            Ok(events) => Ok(json_response(StatusCode::OK, &events)),
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        (Method::POST, "/v1/undo/purge") => match vault.purge_undo().await {
            Ok(purged) => Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({"purged": purged}),
            )),
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        (Method::POST, "/v1/undo") => match vault.undo_last_action().await {
            Ok(res) => Ok(json_response(StatusCode::OK, &res)),
            Err(VaultError::NothingToUndo) => {
                Ok(err_response(StatusCode::BAD_REQUEST, "nothing to undo"))
            }
            Err(e) => Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            )),
        },
        _ => Ok(err_response(StatusCode::NOT_FOUND, "unknown endpoint")),
    }
}
