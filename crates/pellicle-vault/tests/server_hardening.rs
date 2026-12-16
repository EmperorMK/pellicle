use pellicle_core::{now_unix_secs, HostPin, IssueLeaseInput, RegisterSecretInput, VaultBackend};
use pellicle_vault::{
    start_vault_server, validate_vault_server_config, LocalVault, RemoteVaultClient,
    VaultServerConfig,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PROXY: &str = "proxy-token-0123456789abcdef0123";
const ADMIN: &str = "admin-token-0123456789abcdef0123";

fn config() -> VaultServerConfig {
    VaultServerConfig {
        proxy_token: PROXY.into(),
        admin_token: ADMIN.into(),
        ..Default::default()
    }
}

#[test]
fn token_and_tls_validation_fails_closed() {
    let loopback: SocketAddr = "127.0.0.1:8900".parse().unwrap();
    let public: SocketAddr = "0.0.0.0:8900".parse().unwrap();
    assert!(validate_vault_server_config(&config(), loopback).is_ok());
    // Cleartext beyond loopback.
    assert!(validate_vault_server_config(&config(), public).is_err());
    // Empty token.
    let mut c = config();
    c.proxy_token = String::new();
    assert!(validate_vault_server_config(&c, loopback).is_err());
    // Short token.
    let mut c = config();
    c.admin_token = "short".into();
    assert!(validate_vault_server_config(&c, loopback).is_err());
    // Proxy == admin.
    let mut c = config();
    c.admin_token = c.proxy_token.clone();
    assert!(validate_vault_server_config(&c, loopback).is_err());
    // One-sided TLS, either way.
    let mut c = config();
    c.tls_cert_pem = Some(b"cert".to_vec());
    assert!(validate_vault_server_config(&c, loopback).is_err());
    let mut c = config();
    c.tls_key_pem = Some(b"key".to_vec());
    assert!(validate_vault_server_config(&c, loopback).is_err());
    // Both TLS halves on a public bind passes validation (PEM parsing
    // happens later in start).
    let mut c = config();
    c.tls_cert_pem = Some(b"cert".to_vec());
    c.tls_key_pem = Some(b"key".to_vec());
    assert!(validate_vault_server_config(&c, public).is_ok());
}

#[test]
fn remote_client_refuses_cleartext_beyond_loopback_and_short_tokens() {
    assert!(RemoteVaultClient::new("http://vaultd.internal:8900", PROXY, None).is_err());
    assert!(RemoteVaultClient::new("http://203.0.113.5:8900", PROXY, None).is_err());
    assert!(RemoteVaultClient::new("ftp://127.0.0.1:8900", PROXY, None).is_err());
    assert!(RemoteVaultClient::new("https://vaultd.internal:8900", "short", None).is_err());
    assert!(RemoteVaultClient::new("http://127.0.0.1:8900", PROXY, None).is_ok());
    assert!(RemoteVaultClient::new("http://localhost:8900", PROXY, None).is_ok());
    assert!(RemoteVaultClient::new("https://vaultd.internal:8900", PROXY, None).is_ok());
}

async fn spawn_server(config: VaultServerConfig) -> (SocketAddr, Arc<LocalVault>) {
    let vault = Arc::new(LocalVault::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vault_dyn: Arc<dyn VaultBackend> = vault.clone();
    tokio::spawn(async move {
        let _ = start_vault_server(listener, vault_dyn, config).await;
    });
    (addr, vault)
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    if let Some(token) = token {
        req.push_str(&format!("authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_string(&mut resp),
    )
    .await;
    let status = resp
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn resolve_denials_are_generic_for_proxy_token_detailed_for_admin() {
    let (addr, vault) = spawn_server(config()).await;
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "openai".into(),
            env_var: "OPENAI_API_KEY".into(),
            real_secret: "sk-real".into(),
            placeholder: None,
            pinned_hosts: vec![HostPin::exact("api.openai.com").with_port(443)],
            pinned_mcp_servers: vec![],
            replace: false,
        })
        .await
        .unwrap();
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "a1".into(),
            secret_ids: vec!["openai".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();
    vault.revoke_lease(&lease.lease_id, None).await.unwrap();

    // Wrong host and revoked lease and unknown placeholder, via proxy token.
    let body = serde_json::json!({
        "placeholders": [meta.placeholder, "pl_ph_unknown_deadbeef"],
        "target": {"kind": "http", "host": "evil.example", "port": 443, "method": "POST", "path": "/steal"},
        "lease_token": lease.lease_token,
    })
    .to_string();
    let (status, resp) = http(addr, "POST", "/v1/resolve", Some(PROXY), &body).await;
    assert_eq!(status, 200, "{resp}");
    assert!(
        resp.contains("\"denied\""),
        "generic reason expected: {resp}"
    );
    assert!(!resp.contains("host_pin_mismatch"), "oracle leak: {resp}");
    assert!(!resp.contains("revoked"), "oracle leak: {resp}");
    assert!(
        resp.contains("\"secret_id\":\"redacted\""),
        "secret id not redacted: {resp}"
    );
    assert!(
        !resp.contains("unknown_placeholders\":[\"pl_ph"),
        "unknown leak: {resp}"
    );

    // Admin gets the detailed reason.
    let (status, resp) = http(addr, "POST", "/v1/resolve", Some(ADMIN), &body).await;
    assert_eq!(status, 200, "{resp}");
    assert!(resp.contains("host_pin_mismatch"), "admin detail: {resp}");
}

#[tokio::test]
async fn resolve_and_auth_failure_rate_limits() {
    let mut cfg = config();
    cfg.resolve_rate_limit_per_minute = 2;
    cfg.auth_failure_limit_per_minute = 2;
    let (addr, _vault) = spawn_server(cfg).await;
    let body = serde_json::json!({
        "placeholders": [],
        "target": {"kind": "http", "host": "api.openai.com", "port": 443, "method": "GET", "path": "/"},
        "lease_token": null,
    })
    .to_string();
    for i in 0..2 {
        let (status, _) = http(addr, "POST", "/v1/resolve", Some(PROXY), &body).await;
        assert_eq!(status, 200, "resolve {i}");
    }
    let (status, _) = http(addr, "POST", "/v1/resolve", Some(PROXY), &body).await;
    assert_eq!(status, 429, "third resolve must be rate limited");

    // Auth failures: two bad tokens, then even a good token is throttled.
    let (addr, _vault) = spawn_server({
        let mut cfg = config();
        cfg.auth_failure_limit_per_minute = 2;
        cfg
    })
    .await;
    for i in 0..2 {
        let (status, _) = http(
            addr,
            "GET",
            "/v1/secrets",
            Some("wrong-token-0123456789abcdef0123"),
            "",
        )
        .await;
        assert_eq!(status, 401, "bad auth {i}");
    }
    let (status, _) = http(addr, "GET", "/v1/secrets", Some(ADMIN), "").await;
    assert_eq!(status, 429, "auth failures must throttle the source");
}

#[tokio::test]
async fn audit_events_server_stamped_capped_and_not_forgeable_by_proxy() {
    let (addr, vault) = spawn_server(config()).await;
    // Proxy token forging a server-generated event kind.
    let forged = serde_json::json!({
        "timestamp": 1,
        "kind": "lease_revoked",
        "secret_id": null,
        "lease_id": "lease_fake",
        "agent_id": "attacker",
        "destination": "vault",
        "detail": "forged revocation",
    })
    .to_string();
    let (status, resp) = http(addr, "POST", "/v1/audit", Some(PROXY), &forged).await;
    assert_eq!(status, 403, "forged audit: {resp}");

    // Proxy reporting a genuine kind, with a fake old timestamp and an
    // oversized detail: server stamps time and caps bytes.
    let legit = serde_json::json!({
        "timestamp": 1,
        "kind": "response_scrubbed",
        "secret_id": "openai",
        "lease_id": null,
        "agent_id": null,
        "destination": "api.openai.com:443",
        "detail": "x".repeat(5000),
    })
    .to_string();
    let (status, resp) = http(addr, "POST", "/v1/audit", Some(PROXY), &legit).await;
    assert_eq!(status, 200, "legit audit: {resp}");

    let events = vault.list_audit(10).await.unwrap();
    assert_eq!(events.len(), 1, "forged event must not be stored");
    let ev = &events[0];
    assert!(
        ev.timestamp >= now_unix_secs() - 5,
        "server-stamped: {}",
        ev.timestamp
    );
    assert!(
        ev.detail.len() <= 1024,
        "detail capped: {}",
        ev.detail.len()
    );

    // Oversized audit body is rejected outright.
    let huge = serde_json::json!({
        "timestamp": 1,
        "kind": "response_scrubbed",
        "secret_id": null,
        "lease_id": null,
        "agent_id": null,
        "destination": "x",
        "detail": "y".repeat(64 * 1024),
    })
    .to_string();
    let (status, _) = http(addr, "POST", "/v1/audit", Some(PROXY), &huge).await;
    assert_eq!(status, 413, "oversized audit body");
}

#[tokio::test]
async fn whoami_works_with_proxy_token_for_doctor() {
    let (addr, _vault) = spawn_server(config()).await;
    let client = RemoteVaultClient::new(&format!("http://{addr}"), PROXY, None).unwrap();
    // Doctor path: proxy-scoped token, no admin audit requirement.
    assert_eq!(client.health_check().await.unwrap(), "proxy");
    // But audit listing stays admin-only.
    assert!(client.list_audit(1).await.is_err());
    let admin = RemoteVaultClient::new(&format!("http://{addr}"), ADMIN, None).unwrap();
    assert_eq!(admin.health_check().await.unwrap(), "admin");
}
