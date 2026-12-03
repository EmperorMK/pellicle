use crate::ca::CertificateAuthority;
use anyhow::Result;
use bytes::Bytes;
use pellicle_core::{
    apply_swaps_to_bytes, find_placeholders_in_bytes, normalize_host, now_unix_secs,
    parse_authority_host_port, scrub_secrets_in_bytes, AuditEvent, AuditEventKind,
    AuthorizedSwap, DenialReason, ExfilMode, LeaseFailureMode, ResolveRequest, TargetContext,
    VaultBackend,
};
use http::header::{CONTENT_LENGTH, HOST, PROXY_AUTHORIZATION, TRANSFER_ENCODING};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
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
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            default_lease_token: None,
            exfil_mode: ExfilMode::PassthroughDummy,
            lease_failure_mode: LeaseFailureMode::FailClosed,
            upstream_ca_pem: None,
        }
    }
}

struct ProxyState {
    vault: Arc<dyn VaultBackend>,
    ca: Arc<CertificateAuthority>,
    tls_connector: TlsConnector,
    config: ProxyConfig,
}

fn build_upstream_tls_connector(custom_ca_pem: Option<&[u8]>) -> Result<TlsConnector> {
    let _ = rustls::crypto::ring::default_provider().install_default();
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

pub async fn start_mitm_proxy(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    ca: Arc<CertificateAuthority>,
    config: ProxyConfig,
) -> Result<()> {
    let tls_connector = build_upstream_tls_connector(config.upstream_ca_pem.as_deref())?;
    let addr: SocketAddr = listener.local_addr()?;
    info!("pellicle-proxy listening on {}", addr);

    let state = Arc::new(ProxyState {
        vault,
        ca,
        tls_connector,
        config,
    });

    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("proxy accept failed: {e}");
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_outer_request(req, state.clone()));
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(true)
                .serve_connection(io, svc)
                .with_upgrades()
                .await
            {
                error!("outer proxy connection error: {e}");
            }
        });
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
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
        let Some((connect_host, connect_port)) = parse_authority_host_port(authority, 443) else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "invalid CONNECT authority",
            ));
        };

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
                    match acceptor.accept(TokioIo::new(client_stream)).await {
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
                            if let Err(e) = hyper::server::conn::http1::Builder::new()
                                .preserve_header_case(true)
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
    if let Some(host_hdr) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        if let Some((hdr_host, hdr_port)) = parse_authority_host_port(host_hdr, dest_port) {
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
            return Ok(text_response(StatusCode::BAD_REQUEST, "invalid Host header"));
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
            Some((uh, _)) if uh == normalize_host(&connect_host) => {}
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

    if let Some(host_hdr) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        match parse_authority_host_port(host_hdr, connect_port) {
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
    if let Some(val) = headers.get(LEASE_HEADER).and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(val) = headers
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = val
            .strip_prefix("Bearer ")
            .or_else(|| val.strip_prefix("bearer "))
        {
            return Some(tok.trim().to_string());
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
    // Reject HTTP request smuggling ambiguity (Content-Length + Transfer-Encoding together)
    if req.headers().contains_key(CONTENT_LENGTH) && req.headers().contains_key(TRANSFER_ENCODING) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Pellicle: ambiguous Content-Length and Transfer-Encoding rejected",
        );
    }

    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let lease_token = extract_lease_token(req.headers(), state.config.default_lease_token.as_deref());

    let orig_headers = req.headers().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                format!("failed reading request body: {e}"),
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

    // Last-millisecond wire swap into Zeroizing buffers
    let (swapped_path_bytes, _) = apply_swaps_to_bytes(path_and_query.as_bytes(), &active_swaps);
    let swapped_path_str = String::from_utf8_lossy(&swapped_path_bytes).to_string();
    let uri: Uri = match swapped_path_str.parse() {
        Ok(u) => u,
        Err(e) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                format!("invalid swapped URI: {e}"),
            )
        }
    };

    let (swapped_body, _) = apply_swaps_to_bytes(&body_bytes, &active_swaps);
    let mut out_headers = HeaderMap::new();
    for (name, val) in orig_headers.iter() {
        // Always strip proxy/lease control headers and hop-by-hop framing headers we recompute
        if name == LEASE_HEADER
            || name == PROXY_AUTHORIZATION
            || name.as_str().eq_ignore_ascii_case("proxy-connection")
            || name == CONTENT_LENGTH
            || name == TRANSFER_ENCODING
        {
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

    if !out_headers.contains_key(HOST) {
        let host_val = if (is_tls && dest_port == 443) || (!is_tls && dest_port == 80) {
            dest_host.clone()
        } else {
            format!("{}:{}", dest_host, dest_port)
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

    // Connect upstream and transmit at the last millisecond
    let tcp = match TcpStream::connect((dest_host.as_str(), dest_port)).await {
        Ok(s) => s,
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("upstream connect {dest_host}:{dest_port} failed: {e}"),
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
        let tls_stream = match state.tls_connector.connect(sni, tcp).await {
            Ok(s) => s,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream TLS handshake failed for {dest_host}: {e}"),
                )
            }
        };
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(c) => c,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP handshake failed: {e}"),
                )
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(out_req).await {
            Ok(r) => r,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {e}"),
                )
            }
        }
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(c) => c,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream HTTP handshake failed: {e}"),
                )
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(out_req).await {
            Ok(r) => r,
            Err(e) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {e}"),
                )
            }
        }
    };

    // Response path: scrub any leaked real secret back to placeholder
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = match upstream_resp.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("failed reading upstream response: {e}"),
            )
        }
    };

    let (scrubbed_body, mut scrub_hits) = scrub_secrets_in_bytes(&resp_bytes, &active_swaps);
    let mut final_headers = HeaderMap::new();
    for (name, val) in resp_headers.iter() {
        if name == CONTENT_LENGTH || name == TRANSFER_ENCODING {
            continue;
        }
        let (scrubbed_hdr, hdr_hits) = scrub_secrets_in_bytes(val.as_bytes(), &active_swaps);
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
                secret_id: active_swaps.first().map(|s| s.secret_id.clone()),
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
