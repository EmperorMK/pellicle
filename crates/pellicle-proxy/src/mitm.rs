use crate::ca::CertificateAuthority;
use anyhow::Result;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, PROXY_AUTHORIZATION, TRANSFER_ENCODING};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pellicle_core::limits;
use pellicle_core::{
    apply_swaps_to_body, apply_swaps_to_bytes, check_header_limits, connection_header_tokens,
    find_placeholders_in_bytes, header_must_strip, install_pq_provider, normalize_host,
    normalize_path, now_unix_secs, parse_authority_host_port, scrub_secrets_in_bytes, AuditEvent,
    AuditEventKind, AuthorizedSwap, DenialReason, ExfilMode, LeaseFailureMode, ResolveRequest,
    ScrubCache, TargetContext, VaultBackend,
};
use rustls::pki_types::ServerName;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

pub const LEASE_HEADER: &str = "x-pellicle-lease";

#[derive(Clone)]
pub struct ProxyConfig {
    pub default_lease_token: Option<String>,
    pub exfil_mode: ExfilMode,
    pub lease_failure_mode: LeaseFailureMode,
    pub upstream_ca_pem: Option<Vec<u8>>,
    /// Client credential required from proxy clients, presented as
    /// `Proxy-Authorization: Bearer <token>` or HTTP Basic with the
    /// token as password. Required (or `allowed_client_ips`) whenever
    /// the listener is not loopback: an unauthenticated proxy that can
    /// swap real credentials must never be reachable by other hosts.
    pub client_auth_token: Option<String>,
    /// Source IP binding: when non-empty, only these peer IPs may use
    /// the proxy. Also satisfies the non-loopback requirement, and is
    /// the only option for transparent mode where clients cannot
    /// present proxy credentials.
    pub allowed_client_ips: Vec<std::net::IpAddr>,
    /// Destination allowlist: `host`, `host:port`, or `*.host`
    /// entries. Empty means any destination (subject to pinning for
    /// swaps and the private IP policy below).
    pub allowed_destinations: Vec<String>,
    /// Explicit opt-in for local development: allow destinations that
    /// resolve to private or reserved IPs. Default false.
    pub allow_private_ips: bool,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field(
                "default_lease_token",
                &self.default_lease_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("exfil_mode", &self.exfil_mode)
            .field("lease_failure_mode", &self.lease_failure_mode)
            .field(
                "client_auth_token",
                &self.client_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_client_ips", &self.allowed_client_ips)
            .field("allowed_destinations", &self.allowed_destinations)
            .field("allow_private_ips", &self.allow_private_ips)
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            default_lease_token: None,
            exfil_mode: ExfilMode::PassthroughDummy,
            lease_failure_mode: LeaseFailureMode::FailClosed,
            upstream_ca_pem: None,
            client_auth_token: None,
            allowed_client_ips: Vec::new(),
            allowed_destinations: Vec::new(),
            allow_private_ips: false,
        }
    }
}

/// True for IPs the proxy must never connect to by default: loopback,
/// RFC1918 private, link-local (including the cloud metadata address
/// 169.254.169.254), CGNAT shared space, multicast, unspecified,
/// broadcast, documentation and other reserved ranges, and the IPv6
/// equivalents (including IPv4-mapped forms).
pub fn is_private_or_reserved_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                // 0.0.0.0/8 "this host on this network"
                || o[0] == 0
                // 100.64.0.0/10 CGNAT shared address space
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                // 192.0.0.0/24 IETF protocol assignments, 192.88.99.0/24 deprecated 6to4 relay
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                // 198.18.0.0/15 benchmarking
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                // 240.0.0.0/4 reserved
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fe80::/10 link-local
                || (seg[0] & 0xffc0) == 0xfe80
                // fc00::/7 unique local
                || (seg[0] & 0xfe00) == 0xfc00
                // 2001:db8::/32 documentation
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                // 100::/64 discard-only
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        }
    }
}

/// Destination allowlist matching. Entries are `host`, `host:port`, or
/// `*.host` (any subdomain, not the bare host). Empty list allows all.
pub fn destination_allowed(allowlist: &[String], host: &str, port: u16) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let host = normalize_host(host);
    allowlist.iter().any(|entry| {
        let entry = entry.trim();
        if let Some(suffix) = entry.strip_prefix("*.") {
            let suffix = normalize_host(suffix);
            return host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"));
        }
        match parse_authority_host_port(entry, 0) {
            Some((entry_host, entry_port)) => {
                entry_host == host && (entry_port == 0 || entry_port == port)
            }
            None => false,
        }
    })
}

/// Validates that a listener is not exposed without client auth or
/// source binding. Called by both proxy entry points before serving.
pub fn validate_proxy_config(
    config: &ProxyConfig,
    listen_addr: SocketAddr,
    transparent: bool,
) -> Result<()> {
    if let Some(token) = &config.client_auth_token {
        if token.len() < 16 {
            anyhow::bail!("proxy client auth token must be at least 16 characters");
        }
    }
    if listen_addr.ip().is_loopback() {
        return Ok(());
    }
    if transparent {
        if config.allowed_client_ips.is_empty() {
            anyhow::bail!(
                "refusing transparent proxy on non-loopback {listen_addr} without allowed_client_ips source binding"
            );
        }
        return Ok(());
    }
    if config.client_auth_token.is_none() && config.allowed_client_ips.is_empty() {
        anyhow::bail!(
            "refusing proxy on non-loopback {listen_addr} without a client auth token or allowed_client_ips source binding: an unauthenticated credential-swapping proxy must not be reachable by other hosts"
        );
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut vals = Vec::new();
    for ch in input.trim().bytes() {
        if ch == b'=' {
            break;
        }
        vals.push(TABLE.iter().position(|&c| c == ch)? as u32);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut acc: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            acc |= v << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Checks source binding and client credential for one proxy request.
/// Returns an error response to send when the client is not allowed.
fn check_client_auth(
    headers: &HeaderMap,
    config: &ProxyConfig,
    peer: SocketAddr,
) -> Result<(), Response<Full<Bytes>>> {
    if !config.allowed_client_ips.is_empty() && !config.allowed_client_ips.contains(&peer.ip()) {
        return Err(text_response(
            StatusCode::FORBIDDEN,
            "Pellicle: client source address is not allowed",
        ));
    }
    if let Some(expected) = &config.client_auth_token {
        let presented = headers
            .get(PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|value| {
                if let Some(tok) = value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("bearer "))
                {
                    Some(tok.trim().to_string())
                } else if let Some(b64) = value
                    .strip_prefix("Basic ")
                    .or_else(|| value.strip_prefix("basic "))
                {
                    let decoded = base64_decode(b64)?;
                    let text = String::from_utf8(decoded).ok()?;
                    // user:password, password is the token; a bare
                    // token without a colon is also accepted.
                    Some(
                        text.split_once(':')
                            .map(|(_, pass)| pass.to_string())
                            .unwrap_or(text),
                    )
                } else {
                    None
                }
            });
        match presented {
            Some(tok) if ct_eq(tok.as_bytes(), expected.as_bytes()) => {}
            _ => {
                let mut resp = text_response(
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "Pellicle: proxy client authentication required",
                );
                resp.headers_mut().insert(
                    "proxy-authenticate",
                    HeaderValue::from_static("Basic realm=\"pellicle\""),
                );
                return Err(resp);
            }
        }
    }
    Ok(())
}

struct ProxyState {
    vault: Arc<dyn VaultBackend>,
    ca: Arc<CertificateAuthority>,
    tls_connector: TlsConnector,
    config: ProxyConfig,
    /// Recently swapped secrets, for scrubbing echoes that arrive on
    /// a later request carrying no swap of their own. Bounded count
    /// and TTL; see pellicle_core::ScrubCache.
    scrub_cache: Mutex<ScrubCache>,
}

fn build_upstream_tls_connector(custom_ca_pem: Option<&[u8]>) -> Result<TlsConnector> {
    install_pq_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = custom_ca_pem {
        let mut reader = BufReader::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            root_store.add(cert?)?;
        }
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// HTTP/1 server builder with header count, buffer, and header read
/// (idle) timeout limits applied to every listener in this crate.
fn limited_server_builder() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .preserve_header_case(true)
        .title_case_headers(true)
        .max_headers(limits::MAX_HEADER_COUNT)
        .max_buf_size(limits::MAX_HEADERS_BUFFER_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(limits::HEADER_READ_TIMEOUT);
    builder
}

fn limited_client_builder() -> hyper::client::conn::http1::Builder {
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder
        .max_headers(limits::MAX_HEADER_COUNT)
        .max_buf_size(limits::MAX_HEADERS_BUFFER_BYTES);
    builder
}

pub async fn start_mitm_proxy(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    ca: Arc<CertificateAuthority>,
    config: ProxyConfig,
) -> Result<()> {
    let addr: SocketAddr = listener.local_addr()?;
    validate_proxy_config(&config, addr, false)?;
    let tls_connector = build_upstream_tls_connector(config.upstream_ca_pem.as_deref())?;
    info!("pellicle-proxy listening on {}", addr);

    let state = Arc::new(ProxyState {
        vault,
        ca,
        tls_connector,
        config,
        scrub_cache: Mutex::new(ScrubCache::default()),
    });

    let connections = Arc::new(Semaphore::new(limits::MAX_PROXY_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("proxy accept failed: {e}");
                continue;
            }
        };
        // Bounded connection count: excess connections are dropped
        // immediately rather than queued into unbounded tasks.
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            warn!("proxy connection limit reached; dropping connection from {peer}");
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_outer_request(req, peer, state.clone()));
            if let Err(e) = limited_server_builder()
                .serve_connection(io, svc)
                .with_upgrades()
                .await
            {
                error!("outer proxy connection error: {e}");
            }
        });
    }
}

/// Linux transparent proxy: connections keep their original destination via
/// iptables DNAT/REDIRECT (SO_ORIGINAL_DST), so tools that ignore proxy
/// environment variables are still intercepted.
#[cfg(target_os = "linux")]
pub async fn start_transparent_proxy(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    ca: Arc<CertificateAuthority>,
    config: ProxyConfig,
) -> Result<()> {
    let addr: SocketAddr = listener.local_addr()?;
    validate_proxy_config(&config, addr, true)?;
    let tls_connector = build_upstream_tls_connector(config.upstream_ca_pem.as_deref())?;
    info!("pellicle-transparent proxy listening on {}", addr);

    let state = Arc::new(ProxyState {
        vault,
        ca,
        tls_connector,
        config,
        scrub_cache: Mutex::new(ScrubCache::default()),
    });

    let connections = Arc::new(Semaphore::new(limits::MAX_PROXY_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("transparent accept failed: {e}");
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            warn!("transparent proxy connection limit reached; dropping {peer}");
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_transparent(stream, peer, state).await {
                warn!("transparent connection from {peer} failed: {e}");
            }
        });
    }
}

/// Reads the pre-NAT destination of a redirected TCP connection.
#[cfg(target_os = "linux")]
fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    use std::os::fd::AsRawFd;
    // SO_ORIGINAL_DST (Linux): getsockopt(SOL_IP, 80) returns the original sockaddr_in.
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some(SocketAddr::new(ip.into(), port))
}

/// Extracts the server_name (SNI) from a peeked TLS ClientHello. Every access
/// is bounds-checked; malformed input yields None instead of a panic.
fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record = buf.get(5..5 + record_len)?;
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | record[3] as usize;
    let hs = record.get(4..4 + hs_len)?;
    let mut i = 2 + 32; // version + random
    let sid_len = *hs.get(i)? as usize;
    i += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]) as usize;
    i += 2 + cs_len;
    let comp_len = *hs.get(i)? as usize;
    i += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?]) as usize;
    i += 2;
    let exts = hs.get(i..i + ext_len)?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[j], exts[j + 1]]);
        let len = u16::from_be_bytes([exts[j + 2], exts[j + 3]]) as usize;
        let body = exts.get(j + 4..j + 4 + len)?;
        if ext_type == 0 {
            let list_len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
            let list = body.get(2..2 + list_len)?;
            let mut k = 0;
            while k + 3 <= list.len() {
                let name_type = list[k];
                let name_len = u16::from_be_bytes([list[k + 1], list[k + 2]]) as usize;
                let name = list.get(k + 3..k + 3 + name_len)?;
                if name_type == 0 {
                    return std::str::from_utf8(name).ok().map(str::to_string);
                }
                k += 3 + name_len;
            }
            return None;
        }
        j += 4 + len;
    }
    None
}

#[cfg(target_os = "linux")]
async fn handle_transparent(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<ProxyState>,
) -> Result<()> {
    // Transparent clients cannot present credentials; source binding
    // is the control, enforced here for every connection.
    if !state.config.allowed_client_ips.is_empty()
        && !state.config.allowed_client_ips.contains(&peer.ip())
    {
        warn!("transparent connection from disallowed source {peer} dropped");
        return Ok(());
    }
    let Some(dest) = original_dst(&stream) else {
        warn!("transparent connection without an original destination");
        return Ok(());
    };
    let mut peek_buf = [0u8; 8192];
    let n =
        match tokio::time::timeout(limits::HEADER_READ_TIMEOUT, stream.peek(&mut peek_buf)).await {
            Ok(result) => result?,
            Err(_) => return Ok(()),
        };
    if n == 0 {
        return Ok(());
    }
    if peek_buf[0] == 0x16 && peek_buf[1] == 0x03 {
        let Some(host) = parse_tls_client_hello_sni(&peek_buf[..n]) else {
            warn!("transparent TLS connection without SNI for {dest}");
            return Ok(());
        };
        let leaf_cfg = state.ca.server_config_for_host(&host)?;
        let acceptor = TlsAcceptor::from(leaf_cfg);
        let tls_stream =
            tokio::time::timeout(limits::CONNECT_TIMEOUT, acceptor.accept(stream)).await??;
        let port = dest.port();
        let svc = service_fn(move |inner_req| {
            handle_inner_https_request(inner_req, host.clone(), port, state.clone())
        });
        limited_server_builder()
            .serve_connection(TokioIo::new(tls_stream), svc)
            .await?;
    } else {
        let port = dest.port();
        let svc = service_fn(move |req| handle_transparent_plain(req, port, state.clone()));
        limited_server_builder()
            .serve_connection(TokioIo::new(stream), svc)
            .await?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn handle_transparent_plain(
    req: Request<Incoming>,
    dest_port: u16,
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let host_hdr = match require_single_host(req.headers()) {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some((dest_host, dest_port)) = parse_authority_host_port(&host_hdr, dest_port) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: invalid Host header",
        ));
    };
    Ok(forward_and_swap(req, dest_host, dest_port, false, state).await)
}

/// Exactly one valid Host header, or a 400. Duplicate Host headers
/// are the classic anti-fronting bypass (the proxy checks one, the
/// upstream routes on the other), and a non-UTF8 Host cannot be
/// canonicalized, so both are rejected outright. Returns the raw
/// value for the caller to parse against its destination.
fn single_host_header(headers: &HeaderMap) -> Result<Option<String>, Response<Full<Bytes>>> {
    let mut values = headers.get_all(HOST).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: duplicate Host headers rejected",
        ));
    }
    match first.to_str() {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v.to_string())),
        _ => Err(text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: invalid Host header",
        )),
    }
}

fn require_single_host(headers: &HeaderMap) -> Result<String, Response<Full<Bytes>>> {
    match single_host_header(headers)? {
        Some(v) => Ok(v),
        None => Err(text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: missing Host header",
        )),
    }
}

fn text_response(status: StatusCode, body: impl Into<String>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.into())))
        .unwrap()
}

async fn handle_outer_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(resp) = check_client_auth(req.headers(), &state.config, peer) {
        return Ok(resp);
    }
    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
        let Some((connect_host, connect_port)) = parse_authority_host_port(authority, 443) else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "invalid CONNECT authority",
            ));
        };
        // Exactly one Host header, matching the CONNECT authority.
        let connect_host_hdr = match require_single_host(req.headers()) {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        match parse_authority_host_port(&connect_host_hdr, connect_port) {
            Some((hh, hp)) if hh == connect_host && hp == connect_port => {}
            _ => {
                return Ok(text_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "Pellicle: CONNECT Host header does not match CONNECT authority",
                ));
            }
        }

        let leaf_cfg = match state.ca.server_config_for_host(&connect_host) {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("failed minting leaf cert for {}: {e}", connect_host);
                return Ok(text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed minting TLS certificate",
                ));
            }
        };

        let upgraded = hyper::upgrade::on(req);
        let state_clone = state.clone();
        tokio::spawn(async move {
            match upgraded.await {
                Ok(client_stream) => {
                    let acceptor = TlsAcceptor::from(leaf_cfg);
                    match tokio::time::timeout(
                        limits::CONNECT_TIMEOUT,
                        acceptor.accept(TokioIo::new(client_stream)),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "client TLS handshake timed out",
                        ))
                    }) {
                        Ok(tls_stream) => {
                            let host = connect_host.clone();
                            let svc = service_fn(move |inner_req| {
                                handle_inner_https_request(
                                    inner_req,
                                    host.clone(),
                                    connect_port,
                                    state_clone.clone(),
                                )
                            });
                            if let Err(e) = limited_server_builder()
                                .serve_connection(TokioIo::new(tls_stream), svc)
                                .await
                            {
                                warn!("inner MITM TLS HTTP error for {}: {e}", connect_host);
                            }
                        }
                        Err(e) => warn!("client TLS handshake failed for {}: {e}", connect_host),
                    }
                }
                Err(e) => warn!("CONNECT upgrade error: {e}"),
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    // Plain HTTP proxy request (absolute-form URI: http://host[:port]/path)
    let uri = req.uri().clone();
    let Some(auth) = uri.authority() else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "missing target authority in HTTP proxy request",
        ));
    };
    let Some((dest_host, dest_port)) = parse_authority_host_port(auth.as_str(), 80) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "invalid target authority",
        ));
    };
    {
        let host_hdr = match require_single_host(req.headers()) {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        if let Some((hdr_host, hdr_port)) = parse_authority_host_port(&host_hdr, dest_port) {
            if hdr_host != dest_host || hdr_port != dest_port {
                let _ = state
                    .vault
                    .record_audit(AuditEvent {
                        timestamp: now_unix_secs(),
                        kind: AuditEventKind::DomainFrontingRejected,
                        secret_id: None,
                        lease_id: None,
                        agent_id: None,
                        destination: format!("{}:{}", dest_host, dest_port),
                        detail: format!(
                            "HTTP Host header '{}' did not match URI authority '{}'",
                            hdr_host, dest_host
                        ),
                    })
                    .await;
                return Ok(text_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "Pellicle: Host header mismatch rejected",
                ));
            }
        } else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "invalid Host header",
            ));
        }
    }

    Ok(forward_and_swap(req, dest_host, dest_port, false, state).await)
}

async fn handle_inner_https_request(
    req: Request<Incoming>,
    connect_host: String,
    connect_port: u16,
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // Anti-domain-fronting: inner Host header & URI authority must strictly match CONNECT host
    if let Some(uri_auth) = req.uri().authority() {
        match parse_authority_host_port(uri_auth.as_str(), connect_port) {
            Some((uh, up)) if uh == normalize_host(&connect_host) && up == connect_port => {}
            _ => {
                let _ = state
                    .vault
                    .record_audit(AuditEvent {
                        timestamp: now_unix_secs(),
                        kind: AuditEventKind::DomainFrontingRejected,
                        secret_id: None,
                        lease_id: None,
                        agent_id: None,
                        destination: format!("{}:{}", connect_host, connect_port),
                        detail: "inner URI authority mismatched CONNECT tunnel host".into(),
                    })
                    .await;
                return Ok(text_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "Pellicle: inner URI host does not match CONNECT tunnel",
                ));
            }
        }
    }

    {
        let host_hdr = match require_single_host(req.headers()) {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        match parse_authority_host_port(&host_hdr, connect_port) {
            Some((hh, hp)) if hh == normalize_host(&connect_host) && hp == connect_port => {}
            _ => {
                let _ = state
                    .vault
                    .record_audit(AuditEvent {
                        timestamp: now_unix_secs(),
                        kind: AuditEventKind::DomainFrontingRejected,
                        secret_id: None,
                        lease_id: None,
                        agent_id: None,
                        destination: format!("{}:{}", connect_host, connect_port),
                        detail: format!(
                            "inner Host header '{}' mismatched CONNECT tunnel '{}:{}'",
                            host_hdr, connect_host, connect_port
                        ),
                    })
                    .await;
                return Ok(text_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "Pellicle: inner Host header does not match CONNECT tunnel",
                ));
            }
        }
    }

    Ok(forward_and_swap(req, connect_host, connect_port, true, state).await)
}

fn extract_lease_token(headers: &HeaderMap, default_token: Option<&str>) -> Option<String> {
    // Only the dedicated header carries a lease. Proxy-Authorization
    // is reserved for proxy client authentication and is never treated
    // as a lease token.
    if let Some(val) = headers.get(LEASE_HEADER).and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    default_token.map(|s| s.to_string())
}

async fn forward_and_swap(
    req: Request<Incoming>,
    dest_host: String,
    dest_port: u16,
    is_tls: bool,
    state: Arc<ProxyState>,
) -> Response<Full<Bytes>> {
    // Destination allowlist, checked before any vault resolve or DNS.
    if !destination_allowed(&state.config.allowed_destinations, &dest_host, dest_port) {
        return text_response(
            StatusCode::FORBIDDEN,
            format!("Pellicle: destination '{dest_host}:{dest_port}' is not in the proxy destination allowlist"),
        );
    }

    // Reject HTTP request smuggling ambiguity (Content-Length + Transfer-Encoding together)
    if req.headers().contains_key(CONTENT_LENGTH) && req.headers().contains_key(TRANSFER_ENCODING) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: ambiguous Content-Length and Transfer-Encoding rejected",
        );
    }

    let method = req.method().clone();
    let raw_path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    // Normalize the path before the pin check and forward the
    // normalized form, so dot segments, encoded slashes, and
    // duplicate slashes cannot make the checked path differ from the
    // path the upstream routes on.
    let (raw_path_part, raw_query_part) = match raw_path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_path_and_query.clone(), None),
    };
    let Some(normalized_path) = normalize_path(&raw_path_part) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: malformed percent-encoding in request path",
        );
    };
    let path_and_query = match &raw_query_part {
        Some(q) => format!("{normalized_path}?{q}"),
        None => normalized_path.clone(),
    };
    let lease_token =
        extract_lease_token(req.headers(), state.config.default_lease_token.as_deref());

    let orig_headers = req.headers().clone();
    if let Err(e) = check_header_limits(
        orig_headers
            .iter()
            .map(|(name, val)| (name.as_str(), val.as_bytes())),
    ) {
        return text_response(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, e);
    }
    if let Some(len) = orig_headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > limits::MAX_PROXY_BODY_BYTES {
            return text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "Pellicle: request body exceeds {} byte buffered limit",
                    limits::MAX_PROXY_BODY_BYTES
                ),
            );
        }
    }
    let body_bytes = match tokio::time::timeout(
        limits::CLIENT_BODY_TIMEOUT,
        Limited::new(req.into_body(), limits::MAX_PROXY_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) => {
            return text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "Pellicle: request body exceeds {} byte buffered limit or could not be read",
                    limits::MAX_PROXY_BODY_BYTES
                ),
            )
        }
        Err(_) => {
            return text_response(
                StatusCode::REQUEST_TIMEOUT,
                "Pellicle: timed out reading request body",
            )
        }
    };

    // Scan URI, headers, and body for Pellicle placeholders
    let mut scan_buf = Vec::new();
    scan_buf.extend_from_slice(path_and_query.as_bytes());
    scan_buf.push(b'\n');
    for (name, val) in orig_headers.iter() {
        if name == LEASE_HEADER || name == PROXY_AUTHORIZATION {
            continue;
        }
        scan_buf.extend_from_slice(val.as_bytes());
        scan_buf.push(b'\n');
    }
    scan_buf.extend_from_slice(&body_bytes);

    let placeholders = find_placeholders_in_bytes(&scan_buf);
    let mut active_swaps: Vec<AuthorizedSwap> = Vec::new();

    if !placeholders.is_empty() {
        let resolve_req = ResolveRequest {
            placeholders,
            target: TargetContext::Http {
                host: dest_host.clone(),
                port: dest_port,
                method: method.to_string(),
                path: path_and_query.clone(),
                cleartext: !is_tls,
            },
            lease_token,
        };
        match state.vault.resolve_and_authorize(resolve_req).await {
            Ok(decision) => {
                for denied in &decision.denied {
                    match &denied.reason {
                        DenialReason::HostPinMismatch | DenialReason::McpPinMismatch => {
                            if state.config.exfil_mode == ExfilMode::Block {
                                return text_response(
                                    StatusCode::FORBIDDEN,
                                    format!(
                                        "Pellicle: destination '{}' is not pinned for secret '{}'",
                                        dest_host, denied.secret_id
                                    ),
                                );
                            }
                            // PassthroughDummy: intentionally do NOT swap so only dummy string leaves
                        }
                        DenialReason::CleartextSwapDenied => {
                            // Never send the real secret in cleartext,
                            // and do not silently forward the dummy
                            // either: the caller clearly expected a swap.
                            return text_response(
                                StatusCode::FORBIDDEN,
                                format!(
                                    "Pellicle: cleartext HTTP swap denied for '{}': pin does not opt in to cleartext",
                                    denied.secret_id
                                ),
                            );
                        }
                        DenialReason::Denied => {
                            return text_response(
                                StatusCode::FORBIDDEN,
                                "Pellicle: credential swap denied",
                            );
                        }
                        DenialReason::Lease(reason) => {
                            if state.config.lease_failure_mode == LeaseFailureMode::FailClosed {
                                return text_response(
                                    StatusCode::FORBIDDEN,
                                    format!(
                                        "Pellicle: capability lease denied for '{}': {:?}",
                                        denied.secret_id, reason
                                    ),
                                );
                            }
                        }
                    }
                }
                active_swaps = decision.swaps;
            }
            Err(e) => {
                error!("vault resolve error: {e}");
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("Pellicle: vault authorization failed: {e}"),
                );
            }
        }
    }

    // Remember swapped secrets for scrubbing later echoes, then do
    // the last-millisecond wire swap into Zeroizing buffers.
    // Position aware: headers always swap; the URL path and query
    // only swap when the pin opted in (they are logged everywhere);
    // the body only swaps in credential slots unless the pin opted
    // in to arbitrary body positions. A placeholder in a position
    // that is not allowed stays the dummy string on the wire.
    if !active_swaps.is_empty() {
        state.scrub_cache.lock().unwrap().record(&active_swaps);
    }
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query.as_str(), None),
    };
    let path_swaps: Vec<AuthorizedSwap> = active_swaps
        .iter()
        .filter(|s| s.allow_path_swap)
        .cloned()
        .collect();
    let (swapped_path_bytes, _) = apply_swaps_to_bytes(raw_path.as_bytes(), &path_swaps);
    let mut swapped_path_str = String::from_utf8_lossy(&swapped_path_bytes).into_owned();
    if let Some(query) = raw_query {
        let query_swaps: Vec<AuthorizedSwap> = active_swaps
            .iter()
            .filter(|s| s.allow_query_swap)
            .cloned()
            .collect();
        let (swapped_query, _) = apply_swaps_to_bytes(query.as_bytes(), &query_swaps);
        swapped_path_str.push('?');
        swapped_path_str.push_str(&String::from_utf8_lossy(&swapped_query));
    }
    let uri: Uri = match swapped_path_str.parse() {
        Ok(u) => u,
        Err(e) => {
            return text_response(StatusCode::BAD_REQUEST, format!("invalid swapped URI: {e}"))
        }
    };

    let (swapped_body, _) = apply_swaps_to_body(&body_bytes, &active_swaps);
    let mut out_headers = HeaderMap::new();
    let req_connection_tokens: Vec<String> = orig_headers
        .get_all("connection")
        .iter()
        .flat_map(|v| connection_header_tokens(v.as_bytes()))
        .collect();
    for (name, val) in orig_headers.iter() {
        // Always strip proxy/lease control headers, hop-by-hop
        // headers (including any named by Connection), and framing
        // headers we recompute.
        if name == LEASE_HEADER
            || name == HOST
            || name.as_str().eq_ignore_ascii_case("accept-encoding")
            || name == CONTENT_LENGTH
            || header_must_strip(name.as_str(), &req_connection_tokens)
        {
            // Accept-Encoding is stripped and replaced with identity
            // below: a compressed response body cannot be scrubbed,
            // so the upstream must not compress it.
            continue;
        }
        let (swapped_val, _) = apply_swaps_to_bytes(val.as_bytes(), &active_swaps);
        match HeaderValue::from_bytes(&swapped_val) {
            Ok(hv) => {
                out_headers.append(name.clone(), hv);
            }
            Err(e) => {
                return text_response(
                    StatusCode::BAD_REQUEST,
                    format!("invalid swapped header {}: {e}", name),
                )
            }
        }
    }

    out_headers.insert("accept-encoding", HeaderValue::from_static("identity"));
    // The forwarded Host is always derived from the validated
    // destination, never copied from the client: what the pin and
    // fronting checks validated is what the upstream routes on.
    {
        let host_part = if dest_host.contains(':') {
            format!("[{dest_host}]")
        } else {
            dest_host.clone()
        };
        let host_val = if (is_tls && dest_port == 443) || (!is_tls && dest_port == 80) {
            host_part
        } else {
            format!("{host_part}:{dest_port}")
        };
        if let Ok(hv) = HeaderValue::from_str(&host_val) {
            out_headers.insert(HOST, hv);
        }
    }

    let body_len = swapped_body.len();
    if body_len > 0 || matches!(method, Method::POST | Method::PUT | Method::PATCH) {
        if let Ok(hv) = HeaderValue::from_str(&body_len.to_string()) {
            out_headers.insert(CONTENT_LENGTH, hv);
        }
    }

    let mut out_req_builder = Request::builder().method(method).uri(uri);
    {
        let headers_mut = out_req_builder.headers_mut().unwrap();
        *headers_mut = out_headers;
    }
    let body_zeroizing: Zeroizing<Vec<u8>> = swapped_body;
    let out_req = out_req_builder
        .body(Full::new(Bytes::from(body_zeroizing.to_vec())))
        .unwrap();
    drop(body_zeroizing);

    // Resolve DNS ourselves, apply the private/reserved policy to
    // every answer, and connect to a validated IP directly. Connecting
    // by hostname after checking would reopen a DNS rebinding window
    // between the check and the connect.
    let resolved: Vec<SocketAddr> = match tokio::time::timeout(
        limits::DNS_TIMEOUT,
        tokio::net::lookup_host((dest_host.as_str(), dest_port)),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DNS resolution timed out",
        ))
    }) {
        Ok(addrs) => addrs.collect(),
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("upstream DNS resolution for {dest_host} failed: {e}"),
            )
        }
    };
    if resolved.is_empty() {
        return text_response(
            StatusCode::BAD_GATEWAY,
            format!("upstream DNS resolution for {dest_host} returned no addresses"),
        );
    }
    if !state.config.allow_private_ips {
        if let Some(bad) = resolved
            .iter()
            .find(|addr| is_private_or_reserved_ip(addr.ip()))
        {
            warn!(
                "egress to {dest_host}:{dest_port} denied: resolves to private/reserved {}",
                bad.ip()
            );
            return text_response(
                StatusCode::FORBIDDEN,
                format!(
                    "Pellicle: destination '{dest_host}' resolves to a private or reserved address; denied (use --allow-private-ips for local development)"
                ),
            );
        }
    }
    let mut tcp = None;
    let mut last_err = None;
    for addr in &resolved {
        match tokio::time::timeout(limits::CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream connect timed out",
                ))
            }) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = match tcp {
        Some(stream) => stream,
        None => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!(
                    "upstream connect {dest_host}:{dest_port} failed: {}",
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "no address".into())
                ),
            )
        }
    };

    let upstream_resp = if is_tls {
        let sni = match ServerName::try_from(dest_host.clone()) {
            Ok(s) => s,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_REQUEST,
                    format!("invalid upstream SNI host '{dest_host}': {e}"),
                )
            }
        };
        let tls_stream = match tokio::time::timeout(
            limits::CONNECT_TIMEOUT,
            state.tls_connector.connect(sni, tcp),
        )
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream TLS handshake timed out",
            ))
        }) {
            Ok(s) => s,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream TLS handshake failed for {dest_host}: {e}"),
                )
            }
        };
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = match tokio::time::timeout(
            limits::CONNECT_TIMEOUT,
            limited_client_builder().handshake(io),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP handshake failed: {e}"),
                )
            }
            Err(_) => {
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP handshake timed out")
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match tokio::time::timeout(
            limits::UPSTREAM_HEADER_TIMEOUT,
            sender.send_request(out_req),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {e}"),
                )
            }
            Err(_) => return text_response(StatusCode::BAD_GATEWAY, "upstream response timed out"),
        }
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = match tokio::time::timeout(
            limits::CONNECT_TIMEOUT,
            limited_client_builder().handshake(io),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP handshake failed: {e}"),
                )
            }
            Err(_) => {
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP handshake timed out")
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match tokio::time::timeout(
            limits::UPSTREAM_HEADER_TIMEOUT,
            sender.send_request(out_req),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {e}"),
                )
            }
            Err(_) => return text_response(StatusCode::BAD_GATEWAY, "upstream response timed out"),
        }
    };

    // Response path: scrub any leaked real secret back to placeholder.
    // Scrub against every recently swapped secret, not just this
    // request's swaps: an upstream can echo a credential on a later,
    // unrelated response.
    let scrub_swaps = state.scrub_cache.lock().unwrap().snapshot();
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    if !scrub_swaps.is_empty() {
        if let Some(encoding) = resp_headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
        {
            let encoding = encoding.trim().to_ascii_lowercase();
            if !encoding.is_empty() && encoding != "identity" {
                // We asked for identity; an upstream that compresses
                // anyway gives us a body we cannot scrub. Fail closed
                // rather than forward a body that may contain an
                // encoded echo of a real secret.
                warn!(
                    "upstream {dest_host}:{dest_port} returned content-encoding {encoding} despite identity request; refusing to forward unscrubbable response"
                );
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    "Pellicle: upstream returned a compressed response that cannot be scrubbed for leaked credentials; refusing to forward it",
                );
            }
        }
    }
    if let Err(e) = check_header_limits(
        resp_headers
            .iter()
            .map(|(name, val)| (name.as_str(), val.as_bytes())),
    ) {
        return text_response(
            StatusCode::BAD_GATEWAY,
            format!("Pellicle: upstream response {e}"),
        );
    }
    let is_sse = resp_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let resp_bytes = match tokio::time::timeout(
        limits::UPSTREAM_BODY_TIMEOUT,
        Limited::new(upstream_resp.into_body(), limits::MAX_PROXY_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!(
                    "Pellicle: upstream {} exceeds {} byte buffered limit; refusing to forward it unscrubbed",
                    if is_sse { "SSE/streaming response" } else { "response" },
                    limits::MAX_PROXY_BODY_BYTES
                ),
            )
        }
        Err(_) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Pellicle: timed out reading upstream response (streaming/SSE responses are buffered and must complete within the upstream body timeout)",
            )
        }
    };

    let (scrubbed_body, mut scrub_hits) = scrub_secrets_in_bytes(&resp_bytes, &scrub_swaps);
    let mut final_headers = HeaderMap::new();
    let resp_connection_tokens: Vec<String> = resp_headers
        .get_all("connection")
        .iter()
        .flat_map(|v| connection_header_tokens(v.as_bytes()))
        .collect();
    for (name, val) in resp_headers.iter() {
        if name == CONTENT_LENGTH || header_must_strip(name.as_str(), &resp_connection_tokens) {
            continue;
        }
        let (scrubbed_hdr, hdr_hits) = scrub_secrets_in_bytes(val.as_bytes(), &scrub_swaps);
        scrub_hits += hdr_hits;
        if let Ok(hv) = HeaderValue::from_bytes(&scrubbed_hdr) {
            final_headers.append(HeaderName::from(name), hv);
        }
    }
    if let Ok(hv) = HeaderValue::from_str(&scrubbed_body.len().to_string()) {
        final_headers.insert(CONTENT_LENGTH, hv);
    }

    if scrub_hits > 0 {
        let _ = state
            .vault
            .record_audit(AuditEvent {
                timestamp: now_unix_secs(),
                kind: AuditEventKind::ResponseScrubbed,
                secret_id: scrub_swaps.first().map(|s| s.secret_id.clone()),
                lease_id: None,
                agent_id: None,
                destination: format!("{}:{}", dest_host, dest_port),
                detail: format!(
                    "scrubbed {} occurrence(s) of real secret from upstream response",
                    scrub_hits
                ),
            })
            .await;
    }

    let mut resp_builder = Response::builder().status(status);
    *resp_builder.headers_mut().unwrap() = final_headers;
    resp_builder
        .body(Full::new(Bytes::from(scrubbed_body)))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal TLS ClientHello record carrying one SNI extension.
    fn build_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(&((name.len() as u16) + 3).to_be_bytes());
        body.push(0); // host_name
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x00]); // server_name
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&body);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]); // legacy version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        hs.extend_from_slice(&[0x01, 0x00]); // compression
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let mut record = Vec::new();
        record.push(0x01); // ClientHello
        record.extend_from_slice(&[
            (hs.len() >> 16) as u8,
            (hs.len() >> 8) as u8,
            hs.len() as u8,
        ]);
        record.extend_from_slice(&hs);

        let mut out = Vec::new();
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(record.len() as u16).to_be_bytes());
        out.extend_from_slice(&record);
        out
    }

    #[test]
    fn parses_sni_from_client_hello() {
        assert_eq!(
            parse_tls_client_hello_sni(&build_client_hello("example.com")).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn rejects_malformed_client_hello() {
        assert_eq!(parse_tls_client_hello_sni(&[]), None);
        assert_eq!(parse_tls_client_hello_sni(&[0x16]), None);
        let hello = build_client_hello("example.com");
        assert_eq!(parse_tls_client_hello_sni(&hello[..20]), None);
        let mut bad = hello;
        bad[0] = 0x17;
        assert_eq!(parse_tls_client_hello_sni(&bad), None);
    }
    #[test]
    fn private_and_reserved_ips_are_denied() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            assert!(is_private_or_reserved_ip(addr), "{ip} should be denied");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            assert!(!is_private_or_reserved_ip(addr), "{ip} should be allowed");
        }
    }

    #[test]
    fn destination_allowlist_matching() {
        let list = vec![
            "api.openai.com:443".to_string(),
            "example.com".to_string(),
            "*.internal.example.org".to_string(),
        ];
        assert!(destination_allowed(&list, "api.openai.com", 443));
        assert!(!destination_allowed(&list, "api.openai.com", 8443));
        assert!(destination_allowed(&list, "EXAMPLE.com", 80));
        assert!(destination_allowed(&list, "svc.internal.example.org", 443));
        assert!(!destination_allowed(&list, "internal.example.org", 443));
        assert!(!destination_allowed(&list, "evil.com", 443));
        assert!(destination_allowed(&[], "anything.example", 443));
    }

    #[test]
    fn non_loopback_bind_requires_auth_or_source_binding() {
        let public: SocketAddr = "0.0.0.0:8800".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:8800".parse().unwrap();
        assert!(validate_proxy_config(&ProxyConfig::default(), public, false).is_err());
        assert!(validate_proxy_config(&ProxyConfig::default(), loopback, false).is_ok());
        let with_auth = ProxyConfig {
            client_auth_token: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        assert!(validate_proxy_config(&with_auth, public, false).is_ok());
        let short_auth = ProxyConfig {
            client_auth_token: Some("short".into()),
            ..Default::default()
        };
        assert!(validate_proxy_config(&short_auth, loopback, false).is_err());
        let with_source = ProxyConfig {
            allowed_client_ips: vec!["10.0.0.2".parse().unwrap()],
            ..Default::default()
        };
        assert!(validate_proxy_config(&with_source, public, false).is_ok());
        // Transparent mode cannot use client auth; source binding only.
        assert!(validate_proxy_config(&with_auth, public, true).is_err());
        assert!(validate_proxy_config(&with_source, public, true).is_ok());
    }

    #[test]
    fn client_auth_bearer_basic_and_source_binding() {
        let peer: SocketAddr = "203.0.113.9:1234".parse().unwrap();
        let cfg = ProxyConfig {
            client_auth_token: Some("0123456789abcdef".into()),
            ..Default::default()
        };
        let mut headers = HeaderMap::new();
        assert!(check_client_auth(&headers, &cfg, peer).is_err());
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token-value"),
        );
        assert!(check_client_auth(&headers, &cfg, peer).is_err());
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef"),
        );
        assert!(check_client_auth(&headers, &cfg, peer).is_ok());
        // Basic base64("agent:0123456789abcdef")
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic YWdlbnQ6MDEyMzQ1Njc4OWFiY2RlZg=="),
        );
        assert!(check_client_auth(&headers, &cfg, peer).is_ok());

        let bound = ProxyConfig {
            allowed_client_ips: vec!["10.0.0.2".parse().unwrap()],
            ..Default::default()
        };
        assert!(check_client_auth(&HeaderMap::new(), &bound, peer).is_err());
        let allowed_peer: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        assert!(check_client_auth(&HeaderMap::new(), &bound, allowed_peer).is_ok());
    }
}
