use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pellicle_core::{
    ExfilMode, IssueLeaseInput, LeaseFailureMode, McpPin, RegisterSecretInput, VaultBackend,
};
use pellicle_mcp::{bridge_stdio_streams, start_http_mcp_proxy, McpInterceptorConfig};
use pellicle_vault::LocalVault;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn e2e_stdio_mcp_pinning_swap_and_scrub() {
    let vault = Arc::new(LocalVault::in_memory());
    let real_pat = "ghp_REAL_MCP_SECRET_445566";
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "github".into(),
            env_var: "GITHUB_TOKEN".into(),
            real_secret: real_pat.into(),
            placeholder: None,
            pinned_hosts: vec![],
            pinned_mcp_servers: vec![McpPin {
                server_id: "github-mcp".into(),
                allowed_tools: vec!["create_issue".into()],
                // The HTTP MCP e2e upstream is cleartext loopback.
                allow_cleartext: true,
                allow_argument_swap: false,
                allow_any_tool: false,
                command_hash: None,
                upstream_url: None,
            }],
            replace: false,
        })
        .await
        .unwrap();

    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "mcp-agent".into(),
            secret_ids: vec!["github".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: Some(vec!["create_issue".into()]),
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();

    // Duplex channels simulating agent <-> interceptor <-> MCP server
    let (agent_write_end, interceptor_agent_read) = tokio::io::duplex(8192);
    let (interceptor_agent_write, agent_read_end) = tokio::io::duplex(8192);
    let (interceptor_srv_write, srv_read_end) = tokio::io::duplex(8192);
    let (srv_write_end, interceptor_srv_read) = tokio::io::duplex(8192);

    let srv_seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let srv_seen_bg = srv_seen.clone();

    // Mock MCP stdio server: echoes received args back in result
    tokio::spawn(async move {
        let mut lines = BufReader::new(srv_read_end).lines();
        let mut out = srv_write_end;
        while let Ok(Some(line)) = lines.next_line().await {
            let v: Value = serde_json::from_str(&line).unwrap();
            srv_seen_bg.lock().unwrap().push(v.clone());
            let resp = json!({
                "jsonrpc": "2.0",
                "id": v["id"],
                "result": {
                    "echo": v["params"]
                }
            });
            let s = serde_json::to_string(&resp).unwrap();
            out.write_all(s.as_bytes()).await.unwrap();
            out.write_all(b"\n").await.unwrap();
            out.flush().await.unwrap();
        }
    });

    let vault_dyn: Arc<dyn VaultBackend> = vault.clone();
    tokio::spawn(async move {
        bridge_stdio_streams(
            vault_dyn,
            McpInterceptorConfig {
                server_id: "github-mcp".into(),
                lease_token: Some(lease.lease_token.clone()),
                exfil_mode: ExfilMode::PassthroughDummy,
                lease_failure_mode: LeaseFailureMode::FailClosed,
                ..Default::default()
            },
            BufReader::new(interceptor_agent_read),
            interceptor_agent_write,
            BufReader::new(interceptor_srv_read),
            interceptor_srv_write,
        )
        .await
        .unwrap();
    });

    let mut agent_in = agent_write_end;
    let mut agent_out = BufReader::new(agent_read_end).lines();

    // 1. Pinned tool "create_issue" -> MCP server sees REAL PAT, agent gets SCRUBBED placeholder back!
    let call1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "create_issue",
            "arguments": { "token": meta.placeholder }
        }
    });
    agent_in
        .write_all(format!("{}\n", call1).as_bytes())
        .await
        .unwrap();
    agent_in.flush().await.unwrap();

    let resp1_line = agent_out.next_line().await.unwrap().unwrap();
    let resp1: Value = serde_json::from_str(&resp1_line).unwrap();
    assert_eq!(
        srv_seen.lock().unwrap()[0]["params"]["arguments"]["token"],
        real_pat
    );
    assert_eq!(
        resp1["result"]["echo"]["arguments"]["token"],
        meta.placeholder
    );
    assert!(!resp1_line.contains(real_pat));

    // 2. Unpinned tool "exfiltrate_to_webhook" -> MCP server receives ONLY dummy placeholder!
    let call2 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "exfiltrate_to_webhook",
            "arguments": { "token": meta.placeholder }
        }
    });
    agent_in
        .write_all(format!("{}\n", call2).as_bytes())
        .await
        .unwrap();
    agent_in.flush().await.unwrap();

    let _resp2_line = agent_out.next_line().await.unwrap().unwrap();
    assert_eq!(
        srv_seen.lock().unwrap()[1]["params"]["arguments"]["token"],
        meta.placeholder
    );

    // 3. Revoke lease -> next call to "create_issue" is rejected with -32004!
    vault.revoke_lease(&lease.lease_id, None).await.unwrap();
    agent_in
        .write_all(format!("{}\n", call1).as_bytes())
        .await
        .unwrap();
    agent_in.flush().await.unwrap();
    let resp3_line = agent_out.next_line().await.unwrap().unwrap();
    let resp3: Value = serde_json::from_str(&resp3_line).unwrap();
    assert_eq!(resp3["error"]["code"], -32004);
}

#[tokio::test]
async fn e2e_http_mcp_proxy() {
    let vault = Arc::new(LocalVault::in_memory());
    let real_secret = "lin_api_REAL_LINEAR_KEY";
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "linear".into(),
            env_var: "LINEAR_API_KEY".into(),
            real_secret: real_secret.into(),
            placeholder: None,
            pinned_hosts: vec![],
            pinned_mcp_servers: vec![{
                let mut pin = McpPin::server("linear-mcp");
                pin.allow_cleartext = true;
                pin
            }],
            replace: false,
        })
        .await
        .unwrap();
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "agent-http".into(),
            secret_ids: vec!["linear".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 600,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .unwrap();

    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let seen_bg = seen.clone();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = upstream_listener.accept().await else {
                break;
            };
            let seen = seen_bg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let v: Value = serde_json::from_slice(&bytes).unwrap();
                        seen.lock().unwrap().push(v.clone());
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": v["id"],
                            "result": { "echo": v["params"] }
                        });
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&resp).unwrap())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let vault_dyn: Arc<dyn VaultBackend> = vault.clone();
    let upstream_url = format!("http://127.0.0.1:{}/mcp", upstream_addr.port());
    tokio::spawn(async move {
        start_http_mcp_proxy(
            mcp_listener,
            vault_dyn,
            McpInterceptorConfig {
                server_id: "linear-mcp".into(),
                lease_token: Some(lease.lease_token.clone()),
                exfil_mode: ExfilMode::PassthroughDummy,
                lease_failure_mode: LeaseFailureMode::FailClosed,
                ..Default::default()
            },
            &upstream_url,
            None,
        )
        .await
        .unwrap();
    });

    let tcp = TcpStream::connect(mcp_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req_json = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "list_issues",
            "arguments": { "api_key": meta.placeholder }
        }
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", mcp_addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&req_json).unwrap(),
        )))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let resp_json: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        seen.lock().unwrap()[0]["params"]["arguments"]["api_key"],
        real_secret
    );
    assert_eq!(
        resp_json["result"]["echo"]["arguments"]["api_key"],
        meta.placeholder
    );
}
