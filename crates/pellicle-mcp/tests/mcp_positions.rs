//! Audit item 5 (MCP side): argument swaps are credential-slot
//! aware, and response scrubbing covers encoded forms and keys.
use pellicle_core::{IssueLeaseInput, McpPin, RegisterSecretInput, VaultBackend};
use pellicle_mcp::{
    intercept_mcp_request, scrub_mcp_response, InterceptOutcome, McpInterceptorConfig,
};
use pellicle_vault::LocalVault;
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test]
async fn mcp_argument_slots_and_encoded_scrub() {
    let vault = Arc::new(LocalVault::in_memory());
    let real = "ghp_real_mcp_secret";
    let mut pin = McpPin::server("github-mcp");
    pin.allowed_tools = vec!["create_issue".into()];
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "github".into(),
            env_var: "GITHUB_TOKEN".into(),
            real_secret: real.into(),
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
    let cfg = McpInterceptorConfig {
        server_id: "github-mcp".into(),
        lease_token: Some(lease.lease_token.clone()),
        ..Default::default()
    };
    let ph = &meta.placeholder;
    let msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "create_issue",
            "arguments": {
                "token": ph,
                "note": format!("use {ph} for this"),
                "headers": { "Authorization": format!("Bearer {ph}") }
            }
        }
    });
    let outcome = intercept_mcp_request(vault.as_ref(), &cfg, msg)
        .await
        .unwrap();
    let InterceptOutcome::Forward { payload, swaps } = outcome else {
        panic!("expected forward");
    };
    let args = &payload["params"]["arguments"];
    assert_eq!(args["token"], json!(real), "credential slot must swap");
    assert_eq!(
        args["note"],
        json!(format!("use {ph} for this")),
        "prose argument must not swap"
    );
    assert_eq!(
        args["headers"]["Authorization"],
        json!(format!("Bearer {real}"))
    );

    // Response scrubbing: raw, base64, hex, and as an object key.
    let b64 = "Z2hwX3JlYWxfbWNwX3NlY3JldA=="; // base64(real)
    let hexed = hex_encode(real.as_bytes());
    let mut resp = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "raw": real,
            "encoded": b64,
            "hexed": hexed,
        }
    });
    resp["result"][real] = json!("key echo");
    let scrubbed = scrub_mcp_response(vault.as_ref(), "github-mcp", resp, &swaps).await;
    let text = serde_json::to_string(&scrubbed).unwrap();
    assert!(!text.contains(real), "raw leaked: {text}");
    assert!(!text.contains(b64), "base64 leaked: {text}");
    assert!(!text.contains(&hexed), "hex leaked: {text}");
    assert!(text.contains(ph.as_str()), "placeholder missing: {text}");
    assert_eq!(scrubbed["result"][ph.as_str()], json!("key echo"));
    let _: Value = scrubbed;
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn non_json_stdout_dropped_and_stderr_scrubbed() {
    use pellicle_core::{AuthorizedSwap, ScrubCache};
    use pellicle_mcp::{bridge_stdio_streams, scrub_child_stderr};
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let vault = Arc::new(LocalVault::in_memory());
    let (agent_write, interceptor_agent_read) = tokio::io::duplex(8192);
    let (interceptor_agent_write, agent_read) = tokio::io::duplex(8192);
    let (interceptor_srv_write, _srv_read) = tokio::io::duplex(8192);
    let (mut srv_write, interceptor_srv_read) = tokio::io::duplex(8192);
    let vault_dyn: Arc<dyn VaultBackend> = vault;
    tokio::spawn(async move {
        let _ = bridge_stdio_streams(
            vault_dyn,
            McpInterceptorConfig {
                server_id: "s".into(),
                ..Default::default()
            },
            BufReader::new(interceptor_agent_read),
            interceptor_agent_write,
            BufReader::new(interceptor_srv_read),
            interceptor_srv_write,
        )
        .await;
    });
    drop(agent_write);
    // Server prints a banner with a credential, then valid JSON-RPC.
    srv_write
        .write_all(
            b"starting with key sk-banner-secret\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n",
        )
        .await
        .unwrap();
    srv_write.flush().await.unwrap();
    let mut agent_lines = BufReader::new(agent_read).lines();
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), agent_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        first.contains("\"result\""),
        "non-JSON banner must be dropped, got: {first}"
    );
    assert!(!first.contains("sk-banner-secret"));

    // Child stderr scrubbing against the shared cache.
    let cache = Arc::new(Mutex::new(ScrubCache::default()));
    cache.lock().unwrap().record(&[AuthorizedSwap::new(
        "github".into(),
        "pl_ph_github_deadbeef".into(),
        zeroize::Zeroizing::new("ghp_real_mcp_secret".into()),
    )]);
    let (mut stderr_write, stderr_read) = tokio::io::duplex(8192);
    let (out_write, out_read) = tokio::io::duplex(8192);
    let task = tokio::spawn(scrub_child_stderr(
        BufReader::new(stderr_read),
        cache,
        out_write,
    ));
    stderr_write
        .write_all(b"auth failed for ghp_real_mcp_secret, retrying\n")
        .await
        .unwrap();
    drop(stderr_write);
    task.await.unwrap();
    let mut out_lines = BufReader::new(out_read).lines();
    let line = out_lines.next_line().await.unwrap().unwrap();
    assert!(!line.contains("ghp_real_mcp_secret"), "{line}");
    assert!(line.contains("pl_ph_github_deadbeef"), "{line}");
}
