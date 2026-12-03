use crate::crypto::ct_eq;
use bytes::Bytes;
use pellicle_core::{
    AuditEvent, IssueLeaseInput, RegisterSecretInput, ResolveRequest, VaultBackend, VaultError,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info};

#[derive(Clone)]
pub struct VaultServerConfig {
    pub proxy_token: String,
    pub admin_token: String,
    pub tls_cert_pem: Option<Vec<u8>>,
    pub tls_key_pem: Option<Vec<u8>>,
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
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
}

fn build_tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, VaultError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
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

pub async fn start_vault_server(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    config: VaultServerConfig,
) -> Result<(), VaultError> {
    let tls_acceptor = match (&config.tls_cert_pem, &config.tls_key_pem) {
        (Some(cert), Some(key)) => Some(build_tls_acceptor(cert, key)?),
        _ => None,
    };
    let addr: SocketAddr = listener
        .local_addr()
        .map_err(|e| VaultError::Transport(e.to_string()))?;
    info!(
        "pellicle-vaultd listening on {} (tls={})",
        addr,
        tls_acceptor.is_some()
    );

    let cfg = Arc::new(config);
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                error!("vaultd accept error: {e}");
                continue;
            }
        };
        let vault = vault.clone();
        let cfg = cfg.clone();
        let tls = tls_acceptor.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                handle_vault_http(req, vault.clone(), cfg.clone())
            });
            if let Some(acceptor) = tls {
                match acceptor.accept(stream).await {
                    Ok(tls_stream) => {
                        let io = TokioIo::new(tls_stream);
                        if let Err(e) = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await
                        {
                            error!("vaultd https connection error: {e}");
                        }
                    }
                    Err(e) => error!("vaultd tls handshake error: {e}"),
                }
            } else {
                let io = TokioIo::new(stream);
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await
                {
                    error!("vaultd http connection error: {e}");
                }
            }
        });
    }
}

async fn handle_vault_http(
    req: Request<Incoming>,
    vault: Arc<dyn VaultBackend>,
    cfg: Arc<VaultServerConfig>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == Method::GET && path == "/health" {
        return Ok(json_response(
            StatusCode::OK,
            &serde_json::json!({ "status": "ok" }),
        ));
    }

    let Some(token) = extract_bearer(&req) else {
        return Ok(err_response(StatusCode::UNAUTHORIZED, "missing bearer token"));
    };
    let is_admin = ct_eq(token.as_bytes(), cfg.admin_token.as_bytes());
    let is_proxy = ct_eq(token.as_bytes(), cfg.proxy_token.as_bytes()) || is_admin;

    if !is_proxy {
        return Ok(err_response(StatusCode::UNAUTHORIZED, "invalid token"));
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return Ok(err_response(StatusCode::BAD_REQUEST, format!("body read failed: {e}"))),
    };

    // Proxy-scoped endpoints (least privilege: cannot list or extract secrets, cannot mint/revoke leases)
    if method == Method::POST && path == "/v1/resolve" {
        let resolve_req: ResolveRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => return Ok(err_response(StatusCode::BAD_REQUEST, format!("invalid json: {e}"))),
        };
        return match vault.resolve_and_authorize(resolve_req).await {
            Ok(decision) => Ok(json_response(StatusCode::OK, &decision)),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        };
    }

    if method == Method::POST && path == "/v1/audit" {
        let ev: AuditEvent = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => return Ok(err_response(StatusCode::BAD_REQUEST, format!("invalid json: {e}"))),
        };
        return match vault.record_audit(ev).await {
            Ok(()) => Ok(json_response(StatusCode::OK, &serde_json::json!({"ok": true}))),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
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
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        },
        (Method::POST, "/v1/secrets") => {
            let input: RegisterSecretInput = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => return Ok(err_response(StatusCode::BAD_REQUEST, format!("invalid json: {e}"))),
            };
            match vault.register_secret(input).await {
                Ok(meta) => Ok(json_response(StatusCode::CREATED, &meta)),
                Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
            }
        }
        (Method::DELETE, p) if p.starts_with("/v1/secrets/") => {
            let id = p.trim_start_matches("/v1/secrets/");
            match vault.remove_secret(id).await {
                Ok(()) => Ok(json_response(StatusCode::OK, &serde_json::json!({"deleted": id}))),
                Err(VaultError::SecretNotFound(m)) => Ok(err_response(StatusCode::NOT_FOUND, m)),
                Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
            }
        }
        (Method::GET, "/v1/leases") => match vault.list_leases().await {
            Ok(list) => Ok(json_response(StatusCode::OK, &list)),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        },
        (Method::POST, "/v1/leases") => {
            let input: IssueLeaseInput = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => return Ok(err_response(StatusCode::BAD_REQUEST, format!("invalid json: {e}"))),
            };
            match vault.issue_lease(input).await {
                Ok(lease) => Ok(json_response(StatusCode::CREATED, &lease)),
                Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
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
                Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
            }
        }
        (Method::GET, "/v1/env") => match vault.render_placeholder_env().await {
            Ok(env) => Ok(json_response(StatusCode::OK, &env)),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        },
        (Method::GET, "/v1/audit") => match vault.list_audit(200).await {
            Ok(events) => Ok(json_response(StatusCode::OK, &events)),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        },
        (Method::POST, "/v1/undo") => match vault.undo_last_action().await {
            Ok(res) => Ok(json_response(StatusCode::OK, &res)),
            Err(VaultError::NothingToUndo) => Ok(err_response(StatusCode::BAD_REQUEST, "nothing to undo")),
            Err(e) => Ok(err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
        },
        _ => Ok(err_response(StatusCode::NOT_FOUND, "unknown endpoint")),
    }
}
