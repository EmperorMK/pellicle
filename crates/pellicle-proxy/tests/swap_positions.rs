//! Audit item 5: swap positions are credential-slot aware, scrubbing
//! is stateful across requests and encoding aware, and
//! Accept-Encoding is stripped so responses stay scrubbable.
use pellicle_core::{HostPin, IssueLeaseInput, RegisterSecretInput, VaultBackend};
use pellicle_proxy::{start_mitm_proxy, CertificateAuthority, ProxyConfig};
use pellicle_vault::LocalVault;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const REAL: &str = "sk-live-position-secret";

#[derive(Default, Clone)]
struct Captured {
    request_line: String,
    headers: String,
    body: String,
}

/// Plain HTTP upstream that captures the request and echoes the real
/// secret back base64-encoded, in a header and the body, on every
/// response. The agent must never see either form.
async fn spawn_upstream() -> (u16, Arc<Mutex<Vec<Captured>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = captured.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured = captured_bg.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers, then body per content-length.
                let header_end;
                loop {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_length {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length])
                    .into_owned();
                captured.lock().unwrap().push(Captured {
                    request_line: head.lines().next().unwrap_or("").to_string(),
                    headers: head.clone(),
                    body,
                });
                // base64("sk-live-position-secret")
                let encoded = "c2stbGl2ZS1wb3NpdGlvbi1zZWNyZXQ=";
                let resp_body = format!("{{\"echo\":\"{encoded}\",\"raw\":\"{REAL}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-echo-encoded: {encoded}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    (port, captured)
}

async fn raw_proxy_request(proxy_port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk)).await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&chunk[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n")
                    && String::from_utf8_lossy(&out).contains("echo")
                {
                    // Give the body a moment, then stop: hyper keeps
                    // the connection alive otherwise.
                    if out.len() > 200 {
                        break;
                    }
                }
            }
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn swap_positions_and_stateful_scrubbing() {
    let (upstream_port, captured) = spawn_upstream().await;
    let vault = Arc::new(LocalVault::in_memory());
    let mut pin = HostPin::exact("127.0.0.1").with_port(upstream_port);
    pin.allow_cleartext = true;
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "openai".into(),
            env_var: "OPENAI_API_KEY".into(),
            real_secret: REAL.into(),
            placeholder: None,
            pinned_hosts: vec![pin],
            pinned_mcp_servers: vec![],
            replace: false,
        })
        .await
        .unwrap();
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "agent".into(),
            secret_ids: vec!["openai".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();

    let ca = Arc::new(CertificateAuthority::generate().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let vault_dyn: Arc<dyn VaultBackend> = vault.clone();
    tokio::spawn(async move {
        start_mitm_proxy(
            listener,
            vault_dyn,
            ca,
            ProxyConfig {
                default_lease_token: Some(lease.lease_token.clone()),
                allow_private_ips: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    });

    let ph = &meta.placeholder;
    let body = format!("{{\"api_key\":\"{ph}\",\"note\":\"the key is {ph} ok\"}}");
    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/v1/chat?api_key={ph}&x=1 HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Authorization: Bearer {ph}\r\n\
         Accept-Encoding: gzip, deflate, br\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = raw_proxy_request(proxy_port, &request).await;
    assert!(resp.contains("200"), "resp: {resp}");
    // Encoded and raw echoes scrubbed back to the placeholder.
    assert!(!resp.contains(REAL), "raw secret leaked: {resp}");
    assert!(
        !resp.contains("c2stbGl2ZS1wb3NpdGlvbi1zZWNyZXQ="),
        "base64 secret leaked: {resp}"
    );
    assert!(resp.contains(ph.as_str()), "placeholder missing: {resp}");

    {
        let cap = captured.lock().unwrap();
        assert_eq!(cap.len(), 1);
        // Header swapped.
        assert!(
            cap[0].headers.contains(&format!("Bearer {REAL}")),
            "headers: {}",
            cap[0].headers
        );
        // Query did NOT swap, even under an api_key parameter name.
        assert!(
            cap[0].request_line.contains(&format!("api_key={ph}")),
            "request line: {}",
            cap[0].request_line
        );
        assert!(!cap[0].request_line.contains(REAL));
        // Body credential slot swapped, prose note did not.
        assert!(
            cap[0].body.contains(&format!("\"api_key\":\"{REAL}\"")),
            "body: {}",
            cap[0].body
        );
        assert!(
            cap[0].body.contains(&format!("the key is {ph} ok")),
            "body: {}",
            cap[0].body
        );
        // Accept-Encoding forced to identity upstream.
        let lower = cap[0].headers.to_ascii_lowercase();
        assert!(
            lower.contains("accept-encoding: identity"),
            "headers: {}",
            cap[0].headers
        );
        assert!(!lower.contains("gzip"), "headers: {}", cap[0].headers);
    }

    // Second request carries no placeholder at all. The upstream
    // still echoes the secret; the stateful scrub cache must catch
    // it anyway.
    let request2 = format!(
        "GET http://127.0.0.1:{upstream_port}/v1/models HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp2 = raw_proxy_request(proxy_port, &request2).await;
    assert!(resp2.contains("200"), "resp2: {resp2}");
    assert!(!resp2.contains(REAL), "stateful scrub missed raw: {resp2}");
    assert!(
        !resp2.contains("c2stbGl2ZS1wb3NpdGlvbi1zZWNyZXQ="),
        "stateful scrub missed base64: {resp2}"
    );
}

#[tokio::test]
async fn duplicate_host_and_missing_host_rejected() {
    let (upstream_port, captured) = spawn_upstream().await;
    let vault = Arc::new(LocalVault::in_memory());
    let ca = Arc::new(CertificateAuthority::generate().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let vault_dyn: Arc<dyn VaultBackend> = vault;
    tokio::spawn(async move {
        start_mitm_proxy(
            listener,
            vault_dyn,
            ca,
            ProxyConfig {
                allow_private_ips: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    });

    // Duplicate Host: proxy would check one, upstream route on other.
    let dup = format!(
        "GET http://127.0.0.1:{upstream_port}/v1 HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Host: evil.example.com\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = raw_proxy_request(proxy_port, &dup).await;
    assert!(resp.contains("400"), "duplicate host resp: {resp}");
    assert!(resp.contains("duplicate Host"), "resp: {resp}");

    // Missing Host on a plain proxy request.
    let missing = format!(
        "GET http://127.0.0.1:{upstream_port}/v1 HTTP/1.1\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = raw_proxy_request(proxy_port, &missing).await;
    assert!(resp.contains("400"), "missing host resp: {resp}");

    // Neither request reached the upstream.
    assert_eq!(captured.lock().unwrap().len(), 0);

    // A well-formed request still works, and the forwarded Host is
    // derived from the validated destination.
    let ok = format!(
        "GET http://127.0.0.1:{upstream_port}/v1//users/../models HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = raw_proxy_request(proxy_port, &ok).await;
    assert!(resp.contains("200"), "ok resp: {resp}");
    let cap = captured.lock().unwrap();
    assert_eq!(cap.len(), 1);
    assert!(
        cap[0].request_line.contains("/v1/models"),
        "path not normalized before forwarding: {}",
        cap[0].request_line
    );
    assert!(
        cap[0]
            .headers
            .contains(&format!("127.0.0.1:{upstream_port}")),
        "forwarded host not derived: {}",
        cap[0].headers
    );
}
