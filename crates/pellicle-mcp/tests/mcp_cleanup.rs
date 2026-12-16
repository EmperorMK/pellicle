//! Audit item 13 (MCP side): the stdio bridge must not hang when
//! the client closes stdin and the server ignores EOF.
use pellicle_mcp::{bridge_stdio_streams, McpInterceptorConfig};
use pellicle_vault::LocalVault;
use std::sync::Arc;
use tokio::io::BufReader;

#[tokio::test]
async fn bridge_stops_when_client_closes_and_server_ignores_eof() {
    let vault = Arc::new(LocalVault::in_memory());
    // Agent stdin is already at EOF.
    let agent_in = BufReader::new(tokio::io::empty());
    // Server stdout stays open forever (write half held here).
    let (srv_out_read, _srv_out_write) = tokio::io::duplex(1024);
    let srv_out = BufReader::new(srv_out_read);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        bridge_stdio_streams(
            vault,
            McpInterceptorConfig::default(),
            agent_in,
            tokio::io::sink(),
            srv_out,
            tokio::io::sink(),
        ),
    )
    .await;
    assert!(result.is_ok(), "bridge hung after client EOF");
    result.unwrap().unwrap();
}
