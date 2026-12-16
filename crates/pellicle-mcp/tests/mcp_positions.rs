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
