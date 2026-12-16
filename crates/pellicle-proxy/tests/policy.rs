use pellicle_core::{HostPin, IssueLeaseInput, RegisterSecretInput, VaultBackend};
use pellicle_proxy::{start_mitm_proxy, CertificateAuthority, ProxyConfig};
use pellicle_vault::LocalVault;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Plain HTTP upstream capturing Authorization headers.
async fn spawn_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_bg.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                for line in req.lines() {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("authorization:") {
                        seen.lock().unwrap().push(v.trim().to_string());
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (addr, seen)
}

struct Fixture {
    proxy_addr: SocketAddr,
    placeholder: String,
    upstream_addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn fixture(allow_cleartext: bool, mut config: ProxyConfig) -> Fixture {
    let (upstream_addr, seen) = spawn_upstream().await;
    let vault = Arc::new(LocalVault::in_memory());
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "svc".into(),
            env_var: "SVC_KEY".into(),
            real_secret: "real-svc-secret".into(),
            placeholder: None,
            pinned_hosts: vec![HostPin::exact("127.0.0.1")
                .with_port(upstream_addr.port())
                .with_allow_cleartext(allow_cleartext)],
            pinned_mcp_servers: vec![],
            replace: false,
        })
        .await
        .unwrap();
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "policy-test".into(),
            secret_ids: vec!["svc".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();
    config.default_lease_token = Some(lease.lease_token);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let ca = Arc::new(CertificateAuthority::generate().unwrap());
    let vault_dyn: Arc<dyn VaultBackend> = vault;
    tokio::spawn(async move {
        let _ = start_mitm_proxy(listener, vault_dyn, ca, config).await;
    });
    Fixture {
        proxy_addr,
        placeholder: meta.placeholder,
        upstream_addr,
        seen,
    }
}

async fn plain_proxy_get(
    proxy_addr: SocketAddr,
    target: &str,
    placeholder: Option<&str>,
    proxy_auth: Option<&str>,
) -> String {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut req = format!(
        "GET {target} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n",
        target
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
    );
    if let Some(ph) = placeholder {
        req.push_str(&format!("authorization: Bearer {ph}\r\n"));
    }
    if let Some(auth) = proxy_auth {
        req.push_str(&format!("proxy-authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_string(&mut resp),
    )
    .await;
    resp
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

#[tokio::test]
async fn non_loopback_proxy_without_auth_is_refused() {
    let vault: Arc<dyn VaultBackend> = Arc::new(LocalVault::in_memory());
    let ca = Arc::new(CertificateAuthority::generate().unwrap());
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let result = start_mitm_proxy(listener, vault, ca, ProxyConfig::default()).await;
    assert!(result.is_err(), "0.0.0.0 without auth must be refused");
}

#[tokio::test]
async fn proxy_client_auth_required_and_accepted() {
    let fx = fixture(
        true,
        ProxyConfig {
            client_auth_token: Some("0123456789abcdef".into()),
            allow_private_ips: true,
            ..Default::default()
        },
    )
    .await;
    let target = format!("http://{}/data", fx.upstream_addr);

    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 407, "no auth: {resp}");
    let resp = plain_proxy_get(
        fx.proxy_addr,
        &target,
        Some(&fx.placeholder),
        Some("Bearer wrong-token-value"),
    )
    .await;
    assert_eq!(status(&resp), 407, "wrong auth: {resp}");
    assert!(fx.seen.lock().unwrap().is_empty());

    let resp = plain_proxy_get(
        fx.proxy_addr,
        &target,
        Some(&fx.placeholder),
        Some("Bearer 0123456789abcdef"),
    )
    .await;
    assert_eq!(status(&resp), 200, "bearer auth: {resp}");
    assert_eq!(
        fx.seen.lock().unwrap().as_slice(),
        ["bearer real-svc-secret"]
    );
}

#[tokio::test]
async fn private_and_metadata_destinations_denied_by_default() {
    let fx = fixture(true, ProxyConfig::default()).await;
    // Pinned loopback upstream, but private egress is denied by default.
    let target = format!("http://{}/data", fx.upstream_addr);
    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 403, "loopback egress: {resp}");
    assert!(fx.seen.lock().unwrap().is_empty());
    // Cloud metadata address, no placeholder involved.
    let resp = plain_proxy_get(
        fx.proxy_addr,
        "http://169.254.169.254/latest/meta-data/",
        None,
        None,
    )
    .await;
    assert_eq!(status(&resp), 403, "metadata egress: {resp}");
}

#[tokio::test]
async fn destination_allowlist_enforced() {
    let fx = fixture(
        true,
        ProxyConfig {
            allow_private_ips: true,
            allowed_destinations: vec!["example.com".into()],
            ..Default::default()
        },
    )
    .await;
    let target = format!("http://{}/data", fx.upstream_addr);
    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 403, "allowlist: {resp}");
    assert!(fx.seen.lock().unwrap().is_empty());

    let fx = fixture(
        true,
        ProxyConfig {
            allow_private_ips: true,
            allowed_destinations: vec!["127.0.0.1".into()],
            ..Default::default()
        },
    )
    .await;
    let target = format!("http://{}/data", fx.upstream_addr);
    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 200, "allowlisted: {resp}");
}

#[tokio::test]
async fn cleartext_swap_denied_without_per_pin_opt_in() {
    let fx = fixture(
        false,
        ProxyConfig {
            allow_private_ips: true,
            ..Default::default()
        },
    )
    .await;
    let target = format!("http://{}/data", fx.upstream_addr);
    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 403, "cleartext default: {resp}");
    assert!(
        fx.seen.lock().unwrap().is_empty(),
        "real secret must not reach a cleartext upstream by default"
    );

    let fx = fixture(
        true,
        ProxyConfig {
            allow_private_ips: true,
            ..Default::default()
        },
    )
    .await;
    let target = format!("http://{}/data", fx.upstream_addr);
    let resp = plain_proxy_get(fx.proxy_addr, &target, Some(&fx.placeholder), None).await;
    assert_eq!(status(&resp), 200, "cleartext opt-in: {resp}");
    assert_eq!(
        fx.seen.lock().unwrap().as_slice(),
        ["bearer real-svc-secret"]
    );
}
