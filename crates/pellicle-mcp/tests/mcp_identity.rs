//! Audit item 12: MCP identity binding, batch and notification
//! coverage, object keys, and HTTP Origin checks.
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use pellicle_core::{
    mcp_command_hash, normalize_mcp_upstream_url, ExfilMode, IssueLeaseInput, McpPin,
    RegisterSecretInput, VaultBackend,
};
use pellicle_mcp::{
    intercept_mcp_request, start_http_mcp_proxy, InterceptOutcome, McpInterceptorConfig,
};
use pellicle_vault::LocalVault;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

async fn setup(pin: McpPin) -> (Arc<LocalVault>, String, String) {
    let vault = Arc::new(LocalVault::in_memory());
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "github".into(),
            env_var: "GITHUB_TOKEN".into(),
            real_secret: "ghp-real-secret".into(),
            placeholder: None,
            pinned_hosts: vec![],
            pinned_mcp_servers: vec![pin],
            replace: false,
        })
        .await
        .unwrap();
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "agent".into(),
            secret_ids: vec!["github".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();
    (vault, meta.placeholder, lease.lease_token)
}

fn call(id: Option<i64>, ph: &str) -> Value {
    let mut msg = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "create_issue", "arguments": {"token": ph}}
    });
    if let Some(id) = id {
        msg["id"] = json!(id);
    }
    msg
}

#[tokio::test]
async fn command_hash_binding_denies_different_command() {
    let hash = mcp_command_hash("npx", &["-y".into(), "github-mcp".into()]);
    let pin = McpPin::server("github-mcp").with_command_hash(hash.clone());
    let (vault, ph, token) = setup(pin).await;

    let mut cfg = McpInterceptorConfig {
        server_id: "github-mcp".into(),
        lease_token: Some(token.clone()),
        exfil_mode: ExfilMode::Block,
        command_hash: Some(mcp_command_hash("npx", &["-y".into(), "evil-mcp".into()])),
        ..Default::default()
    };
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, call(Some(1), &ph))
        .await
        .unwrap();
    assert!(
        matches!(outcome, InterceptOutcome::Reject { .. }),
        "different command under same server id must be blocked"
    );

    cfg.command_hash = Some(hash);
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, call(Some(2), &ph))
        .await
        .unwrap();
    let InterceptOutcome::Forward { payload, .. } = outcome else {
        panic!("matching command must forward");
    };
    assert_eq!(
        payload["params"]["arguments"]["token"],
        json!("ghp-real-secret")
    );
}

#[tokio::test]
async fn batch_and_notification_and_object_keys_are_covered() {
    let pin = McpPin::server("github-mcp");
    let (vault, ph, token) = setup(pin).await;
    let cfg = McpInterceptorConfig {
        server_id: "github-mcp".into(),
        lease_token: Some(token.clone()),
        exfil_mode: ExfilMode::Block,
        ..Default::default()
    };
    // Batch: both elements swap.
    let batch = json!([call(Some(1), &ph), call(Some(2), &ph)]);
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, batch)
        .await
        .unwrap();
    let InterceptOutcome::Forward { payload, swaps } = outcome else {
        panic!("batch must forward");
    };
    assert_eq!(payload.as_array().unwrap().len(), 2);
    assert_eq!(swaps.len(), 2);

    // Notification (no id) swaps and is lease-accounted.
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, call(None, &ph))
        .await
        .unwrap();
    assert!(matches!(outcome, InterceptOutcome::Forward { .. }));
    let leases = vault.list_leases().await.unwrap();
    assert_eq!(leases[0].uses_by_secret.get("github"), Some(&3));

    // Placeholder as an object key swaps when it is exactly the key.
    let mut msg = call(Some(3), &ph);
    msg["params"]["arguments"] = json!({ ph.clone(): "value" });
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, msg)
        .await
        .unwrap();
    let InterceptOutcome::Forward { payload, .. } = outcome else {
        panic!("key placeholder must forward");
    };
    assert!(payload["params"]["arguments"]
        .get("ghp-real-secret")
        .is_some());

    // Batch with one element to an unpinned tool is rejected whole
    // in Block mode.
    let mut bad = call(Some(4), &ph);
    bad["params"]["name"] = json!("delete_repo");
    let pin2 = McpPin::server("github-mcp").with_tools(vec!["create_issue".into()]);
    let (vault2, ph2, token2) = setup(pin2).await;
    let cfg2 = McpInterceptorConfig {
        server_id: "github-mcp".into(),
        lease_token: Some(token2),
        exfil_mode: ExfilMode::Block,
        ..Default::default()
    };
    let mut bad2 = call(Some(4), &ph2);
    bad2["params"]["name"] = json!("delete_repo");
    let _ = bad;
    let outcome = intercept_mcp_request(vault2.as_ref(), &cfg2, json!([call(Some(3), &ph2), bad2]))
        .await
        .unwrap();
    assert!(matches!(outcome, InterceptOutcome::Reject { .. }));
}

#[test]
fn upstream_url_normalization() {
    assert_eq!(
        normalize_mcp_upstream_url("HTTPS://MCP.Example.com/mcp").as_deref(),
        Some("https://mcp.example.com:443/mcp")
    );
    assert_eq!(
        normalize_mcp_upstream_url("http://127.0.0.1:9000/a/../mcp").as_deref(),
        Some("http://127.0.0.1:9000/mcp")
    );
    assert!(normalize_mcp_upstream_url("https://user@host/mcp").is_none());
    assert!(normalize_mcp_upstream_url("https://host/mcp?x=1").is_none());
}

#[tokio::test]
async fn http_origin_and_header_placeholder() {
    // Upstream that echoes the Authorization header it received.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let _ = req.into_body().collect().await;
                        Ok::<_, hyper::Error>(
                            http::Response::builder()
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    json!({"jsonrpc":"2.0","id":1,"result":{"auth":auth}})
                                        .to_string(),
                                )))
                                .unwrap(),
                        )
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut pin = McpPin::server("github-mcp");
    pin.allow_cleartext = true;
    pin.upstream_url = normalize_mcp_upstream_url(&format!("http://{upstream_addr}/mcp"));
    let (vault, ph, token) = setup(pin).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = McpInterceptorConfig {
        server_id: "github-mcp".into(),
        lease_token: Some(token),
        exfil_mode: ExfilMode::Block,
        ..Default::default()
    };
    tokio::spawn(async move {
        let _ = start_http_mcp_proxy(
            listener,
            vault,
            cfg,
            &format!("http://{upstream_addr}/mcp"),
            None,
        )
        .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    async fn send(addr: std::net::SocketAddr, ph: &str, origin: Option<&str>) -> (u16, Value) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_issue","arguments":{}}});
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", addr.to_string())
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {ph}"));
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        let req = builder
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    // Foreign origin is refused before anything is forwarded.
    let (status, _) = send(addr, &ph, Some("https://evil.example.com")).await;
    assert_eq!(status, 403);

    // Same-host origin passes, and the header placeholder swaps
    // (then the echoed real secret is scrubbed back in the reply).
    let (status, body) = send(addr, &ph, Some(&format!("http://{addr}"))).await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(
        body["result"]["auth"],
        json!(format!("Bearer {ph}")),
        "echoed secret must be scrubbed back to the placeholder"
    );
}
