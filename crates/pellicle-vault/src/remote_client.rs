use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use pellicle_core::limits;
use pellicle_core::{
    install_pq_provider, AuditEvent, CapabilityLease, IssueLeaseInput, RegisterSecretInput,
    ResolveDecision, ResolveRequest, SecretMetadata, UndoResult, VaultBackend, VaultError,
};
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::BufReader;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

impl std::fmt::Debug for RemoteVaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteVaultClient")
            .field("base_url", &self.base_url)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

pub struct RemoteVaultClient {
    base_url: Url,
    auth_token: String,
    tls_connector: TlsConnector,
}

impl RemoteVaultClient {
    pub fn new(
        base_url: &str,
        auth_token: impl Into<String>,
        custom_ca_pem: Option<&[u8]>,
    ) -> Result<Self, VaultError> {
        install_pq_provider();
        let auth_token = auth_token.into();
        if auth_token.len() < crate::server::MIN_VAULT_TOKEN_LEN {
            return Err(VaultError::Transport(format!(
                "vault token must be at least {} characters",
                crate::server::MIN_VAULT_TOKEN_LEN
            )));
        }
        let url = Url::parse(base_url)
            .map_err(|e| VaultError::Transport(format!("invalid vault url '{base_url}': {e}")))?;
        match url.scheme() {
            "https" => {}
            "http" => {
                // Bearer tokens and resolved secrets must not travel
                // in cleartext beyond this host.
                let host = url.host_str().unwrap_or("");
                let loopback = host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<std::net::IpAddr>()
                        .map(|ip| ip.is_loopback())
                        .unwrap_or(false);
                if !loopback {
                    return Err(VaultError::Transport(format!(
                        "refusing http:// vault url for non-loopback host '{host}': use https://"
                    )));
                }
            }
            other => {
                return Err(VaultError::Transport(format!(
                    "unsupported vault url scheme '{other}': use https:// (http:// only for loopback)"
                )));
            }
        }

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = custom_ca_pem {
            let mut reader = BufReader::new(pem);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| VaultError::Crypto(format!("invalid ca pem: {e}")))?;
                root_store
                    .add(cert)
                    .map_err(|e| VaultError::Crypto(format!("add ca cert failed: {e}")))?;
            }
        }
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Self {
            base_url: url,
            auth_token,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        })
    }

    async fn request_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Req>,
    ) -> Result<Resp, VaultError> {
        tokio::time::timeout(
            limits::VAULT_REQUEST_TIMEOUT,
            self.request_json_inner(method, path, body),
        )
        .await
        .map_err(|_| VaultError::Transport("vaultd request timed out".into()))?
    }

    async fn request_json_inner<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Req>,
    ) -> Result<Resp, VaultError> {
        let host = self
            .base_url
            .host_str()
            .ok_or_else(|| VaultError::Transport("vault url missing host".into()))?;
        let is_https = self.base_url.scheme() == "https";
        let port = self
            .base_url
            .port_or_known_default()
            .ok_or_else(|| VaultError::Transport("unknown vault scheme".into()))?;

        let tcp = tokio::time::timeout(limits::CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| VaultError::Transport(format!("connect vaultd {host}:{port}: timed out")))?
            .map_err(|e| VaultError::Transport(format!("connect vaultd {host}:{port}: {e}")))?;

        let payload = match body {
            Some(b) => Bytes::from(
                serde_json::to_vec(b)
                    .map_err(|e| VaultError::Transport(format!("serialize req: {e}")))?,
            ),
            None => Bytes::new(),
        };

        let authority = if (is_https && port == 443) || (!is_https && port == 80) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };

        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", authority)
            .header("authorization", format!("Bearer {}", self.auth_token))
            .header("content-type", "application/json")
            .body(Full::new(payload))
            .map_err(|e| VaultError::Transport(format!("build req: {e}")))?;

        let resp = if is_https {
            let sni = ServerName::try_from(host.to_string())
                .map_err(|e| VaultError::Transport(format!("invalid tls server name: {e}")))?;
            let tls_stream =
                self.tls_connector.connect(sni, tcp).await.map_err(|e| {
                    VaultError::Transport(format!("vaultd tls connect failed: {e}"))
                })?;
            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| VaultError::Transport(format!("http1 handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| VaultError::Transport(format!("send req: {e}")))?
        } else {
            let io = TokioIo::new(tcp);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| VaultError::Transport(format!("http1 handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| VaultError::Transport(format!("send req: {e}")))?
        };

        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), limits::MAX_VAULT_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| {
                VaultError::Transport(format!(
                    "read resp (limit {} bytes): {e}",
                    limits::MAX_VAULT_RESPONSE_BYTES
                ))
            })?
            .to_bytes();

        if status == StatusCode::UNAUTHORIZED {
            return Err(VaultError::Unauthorized);
        }
        if !status.is_success() {
            let mut msg = String::from_utf8_lossy(&bytes).into_owned();
            pellicle_core::cap_string(&mut msg, 512);
            return Err(VaultError::Transport(format!(
                "vaultd returned {status}: {msg}"
            )));
        }

        serde_json::from_slice(&bytes)
            .map_err(|e| VaultError::Transport(format!("decode vaultd response: {e}")))
    }
}

#[async_trait]
impl VaultBackend for RemoteVaultClient {
    async fn resolve_and_authorize(
        &self,
        req: ResolveRequest,
    ) -> Result<ResolveDecision, VaultError> {
        self.request_json(Method::POST, "/v1/resolve", Some(&req))
            .await
    }

    async fn list_secrets(&self) -> Result<Vec<SecretMetadata>, VaultError> {
        self.request_json::<(), _>(Method::GET, "/v1/secrets", None)
            .await
    }

    async fn list_leases(&self) -> Result<Vec<CapabilityLease>, VaultError> {
        self.request_json::<(), _>(Method::GET, "/v1/leases?show_tokens=1", None)
            .await
    }

    async fn issue_lease(&self, input: IssueLeaseInput) -> Result<CapabilityLease, VaultError> {
        self.request_json(Method::POST, "/v1/leases", Some(&input))
            .await
    }

    async fn revoke_lease(
        &self,
        lease_id: &str,
        reason: Option<String>,
    ) -> Result<CapabilityLease, VaultError> {
        let body = serde_json::json!({ "reason": reason });
        self.request_json(
            Method::POST,
            &format!("/v1/leases/{lease_id}/revoke"),
            Some(&body),
        )
        .await
    }

    async fn register_secret(
        &self,
        input: RegisterSecretInput,
    ) -> Result<SecretMetadata, VaultError> {
        self.request_json(Method::POST, "/v1/secrets", Some(&input))
            .await
    }

    async fn remove_secret(&self, secret_id: &str) -> Result<(), VaultError> {
        let _: serde_json::Value = self
            .request_json::<(), _>(Method::DELETE, &format!("/v1/secrets/{secret_id}"), None)
            .await?;
        Ok(())
    }

    async fn render_placeholder_env(&self) -> Result<BTreeMap<String, String>, VaultError> {
        self.request_json::<(), _>(Method::GET, "/v1/env", None)
            .await
    }

    async fn list_audit(&self, _limit: usize) -> Result<Vec<AuditEvent>, VaultError> {
        self.request_json::<(), _>(Method::GET, "/v1/audit", None)
            .await
    }

    async fn record_audit(&self, event: AuditEvent) -> Result<(), VaultError> {
        let _: serde_json::Value = self
            .request_json(Method::POST, "/v1/audit", Some(&event))
            .await?;
        Ok(())
    }

    async fn undo_last_action(&self) -> Result<UndoResult, VaultError> {
        self.request_json::<(), _>(Method::POST, "/v1/undo", None)
            .await
    }

    async fn purge_undo(&self) -> Result<usize, VaultError> {
        let value: serde_json::Value = self
            .request_json::<(), _>(Method::POST, "/v1/undo/purge", None)
            .await?;
        Ok(value.get("purged").and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    }

    async fn health_check(&self) -> Result<String, VaultError> {
        let value: serde_json::Value = self
            .request_json::<(), _>(Method::GET, "/v1/whoami", None)
            .await?;
        Ok(value
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string())
    }
}
