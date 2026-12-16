use anyhow::{Context, Result};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pellicle_core::limits;
use pellicle_core::{
    apply_swaps_to_bytes, check_header_limits, connection_header_tokens,
    find_placeholders_in_bytes, header_must_strip, install_pq_provider, is_credential_slot_name,
    mcp_command_hash, normalize_mcp_upstream_url, now_unix_secs, sanitize_child_env,
    scrub_secrets_in_bytes, AuditEvent, AuditEventKind, AuthorizedSwap, DenialReason, ExfilMode,
    LeaseFailureMode, ResolveRequest, ScrubCache, TargetContext, VaultBackend,
};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::BufReader;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};
use url::Url;

#[derive(Clone)]
pub struct McpInterceptorConfig {
    pub server_id: String,
    pub lease_token: Option<String>,
    pub exfil_mode: ExfilMode,
    pub lease_failure_mode: LeaseFailureMode,
    /// Extra environment variable names to pass to a stdio MCP child.
    /// The child environment is otherwise built from an allowlist, and
    /// credential shaped names are refused even when listed here.
    pub pass_env: Vec<String>,
    /// Client credential for the HTTP MCP proxy, presented as
    /// `Authorization: Bearer <token>`. Required when the HTTP proxy
    /// binds a non-loopback address.
    pub client_auth_token: Option<String>,
    /// Set by the HTTP proxy when the upstream is cleartext HTTP, so
    /// the vault can enforce per-pin cleartext opt-in. Stdio is false.
    pub upstream_cleartext: bool,
    /// Identity of the stdio command being wrapped, computed by the
    /// wrapper. Pins recorded with a command hash only match this.
    pub command_hash: Option<String>,
    /// Normalized identity of the HTTP upstream, set by the HTTP
    /// proxy. Pins recorded with an upstream URL only match this.
    pub upstream_url: Option<String>,
    /// Browser origins allowed to call the MCP HTTP proxy in
    /// addition to same-host origins. Any other Origin is refused,
    /// which blocks DNS-rebinding style browser attacks.
    pub allowed_origins: Vec<String>,
    /// Set by the HTTP proxy when it binds loopback without a
    /// client token: the Host header must then be a loopback name
    /// or address, so a rebound public hostname cannot reach it.
    pub loopback_only_host: bool,
}

impl std::fmt::Debug for McpInterceptorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpInterceptorConfig")
            .field("server_id", &self.server_id)
            .field(
                "lease_token",
                &self.lease_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("exfil_mode", &self.exfil_mode)
            .field("lease_failure_mode", &self.lease_failure_mode)
            .field(
                "client_auth_token",
                &self.client_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("upstream_cleartext", &self.upstream_cleartext)
            .finish()
    }
}

impl Default for McpInterceptorConfig {
    fn default() -> Self {
        Self {
            server_id: String::new(),
            lease_token: None,
            exfil_mode: ExfilMode::PassthroughDummy,
            lease_failure_mode: LeaseFailureMode::FailClosed,
            pass_env: Vec::new(),
            client_auth_token: None,
            upstream_cleartext: false,
            command_hash: None,
            upstream_url: None,
            allowed_origins: Vec::new(),
            loopback_only_host: false,
        }
    }
}

pub enum InterceptOutcome {
    Forward {
        payload: Value,
        swaps: Vec<AuthorizedSwap>,
    },
    Reject {
        error_response: Value,
    },
}

fn collect_placeholders_from_json(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            for p in find_placeholders_in_bytes(s.as_bytes()) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_placeholders_from_json(item, out);
            }
        }
        Value::Object(map) => {
            for (key, v) in map {
                // Object keys are covered too: a placeholder used as
                // a key is still a credential on the wire.
                for p in find_placeholders_in_bytes(key.as_bytes()) {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
                collect_placeholders_from_json(v, out);
            }
        }
        _ => {}
    }
}

/// Swaps placeholders in MCP params, credential-slot aware: a string
/// value swaps when its key is credential shaped (`token`,
/// `authorization`, ...), when the value is exactly the placeholder
/// (optionally Bearer prefixed), or when the pin opted in to arbitrary
/// argument positions. A placeholder embedded in arbitrary prose (a
/// note or message argument) stays the dummy.
fn swap_json_strings(val: &mut Value, swaps: &[AuthorizedSwap], key_context: Option<&str>) {
    if swaps.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            let allowed: Vec<AuthorizedSwap> = swaps
                .iter()
                .filter(|swap| {
                    if swap.allow_argument_swap {
                        return true;
                    }
                    if key_context.map(is_credential_slot_name).unwrap_or(false) {
                        return true;
                    }
                    let trimmed = s.trim();
                    trimmed == swap.placeholder
                        || trimmed
                            .strip_prefix("Bearer ")
                            .or_else(|| trimmed.strip_prefix("bearer "))
                            .map(|rest| rest.trim() == swap.placeholder)
                            .unwrap_or(false)
                })
                .cloned()
                .collect();
            if allowed.is_empty() {
                return;
            }
            let (replaced, count) = apply_swaps_to_bytes(s.as_bytes(), &allowed);
            if count > 0 {
                *s = String::from_utf8_lossy(&replaced).into_owned();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                swap_json_strings(item, swaps, key_context);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut v) in old {
                swap_json_strings(&mut v, swaps, Some(key.as_str()));
                // A key that is exactly the placeholder (or the pin
                // opted in to arbitrary positions) swaps as well.
                let key_swaps: Vec<AuthorizedSwap> = swaps
                    .iter()
                    .filter(|swap| swap.allow_argument_swap || key.trim() == swap.placeholder)
                    .cloned()
                    .collect();
                let new_key = if key_swaps.is_empty() {
                    key
                } else {
                    let (replaced, count) = apply_swaps_to_bytes(key.as_bytes(), &key_swaps);
                    if count > 0 {
                        String::from_utf8_lossy(&replaced).into_owned()
                    } else {
                        key
                    }
                };
                map.insert(new_key, v);
            }
        }
        _ => {}
    }
}

fn scrub_json_strings(val: &mut Value, swaps: &[AuthorizedSwap]) -> usize {
    if swaps.is_empty() {
        return 0;
    }
    let mut hits = 0;
    match val {
        Value::String(s) => {
            let (scrubbed, count) = scrub_secrets_in_bytes(s.as_bytes(), swaps);
            if count > 0 {
                *s = String::from_utf8_lossy(&scrubbed).into_owned();
                hits += count;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += scrub_json_strings(item, swaps);
            }
        }
        Value::Object(map) => {
            // Keys are scrubbed too: a secret echoed as a JSON object
            // key is still a leak.
            let old = std::mem::take(map);
            for (key, mut v) in old {
                hits += scrub_json_strings(&mut v, swaps);
                let (scrubbed_key, key_hits) = scrub_secrets_in_bytes(key.as_bytes(), swaps);
                hits += key_hits;
                let new_key = String::from_utf8_lossy(&scrubbed_key).into_owned();
                map.insert(new_key, v);
            }
        }
        _ => {}
    }
    hits
}

/// Intercepts one MCP message or a JSON-RPC batch. Every element
/// of a batch goes through pin, identity, lease accounting, and
/// audit individually; if any element is rejected in Block or
/// fail-closed mode the whole batch is rejected, so a batch cannot
/// smuggle a denied element past a forwarded one. Notifications
/// (method without id) are intercepted exactly like requests.
pub async fn intercept_mcp_request(
    vault: &dyn VaultBackend,
    cfg: &McpInterceptorConfig,
    msg: Value,
) -> Result<InterceptOutcome> {
    if let Value::Array(items) = msg {
        if items.is_empty() || items.len() > 64 {
            return Ok(InterceptOutcome::Reject {
                error_response: json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32600, "message": "Pellicle: invalid or oversized JSON-RPC batch"}
                }),
            });
        }
        let mut payloads = Vec::new();
        let mut all_swaps = Vec::new();
        let mut errors = Vec::new();
        for item in items {
            match intercept_mcp_single(vault, cfg, item).await? {
                InterceptOutcome::Forward { payload, swaps } => {
                    payloads.push(payload);
                    all_swaps.extend(swaps);
                }
                InterceptOutcome::Reject { error_response } => errors.push(error_response),
            }
        }
        if !errors.is_empty() {
            return Ok(InterceptOutcome::Reject {
                error_response: Value::Array(errors),
            });
        }
        return Ok(InterceptOutcome::Forward {
            payload: Value::Array(payloads),
            swaps: all_swaps,
        });
    }
    intercept_mcp_single(vault, cfg, msg).await
}

async fn intercept_mcp_single(
    vault: &dyn VaultBackend,
    cfg: &McpInterceptorConfig,
    mut msg: Value,
) -> Result<InterceptOutcome> {
    let method = msg
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let tool_name = if method == "tools/call" {
        msg.get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(|s| s.to_string())
    } else {
        None
    };

    // Placeholders anywhere in the message count, not only in
    // params: object keys, nested structures, and fields outside
    // params all go through pin, lease, and audit. Swapping itself
    // stays inside params credential slots; an authorized
    // placeholder outside params stays the dummy on the wire.
    let mut placeholders = Vec::new();
    collect_placeholders_from_json(&msg, &mut placeholders);

    if placeholders.is_empty() {
        return Ok(InterceptOutcome::Forward {
            payload: msg,
            swaps: Vec::new(),
        });
    }

    let decision = vault
        .resolve_and_authorize(ResolveRequest {
            placeholders,
            target: TargetContext::Mcp {
                server_id: cfg.server_id.clone(),
                tool_name: tool_name.clone(),
                method: method.clone(),
                cleartext: cfg.upstream_cleartext,
                command_hash: cfg.command_hash.clone(),
                upstream_url: cfg.upstream_url.clone(),
            },
            lease_token: cfg.lease_token.clone(),
        })
        .await?;

    let rpc_id = msg.get("id").cloned().unwrap_or(Value::Null);
    for denied in &decision.denied {
        match &denied.reason {
            DenialReason::McpPinMismatch | DenialReason::HostPinMismatch => {
                if cfg.exfil_mode == ExfilMode::Block {
                    return Ok(InterceptOutcome::Reject {
                        error_response: json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32003,
                                "message": format!(
                                    "Pellicle: MCP server '{}' tool '{}' is not pinned for secret '{}'",
                                    cfg.server_id,
                                    tool_name.as_deref().unwrap_or("*"),
                                    denied.secret_id
                                )
                            }
                        }),
                    });
                }
            }
            DenialReason::CleartextSwapDenied => {
                return Ok(InterceptOutcome::Reject {
                    error_response: json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {
                            "code": -32005,
                            "message": format!(
                                "Pellicle: cleartext MCP swap denied for '{}': pin does not opt in to cleartext",
                                denied.secret_id
                            )
                        }
                    }),
                });
            }
            DenialReason::Denied => {
                return Ok(InterceptOutcome::Reject {
                    error_response: json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": {
                            "code": -32006,
                            "message": "Pellicle: credential swap denied"
                        }
                    }),
                });
            }
            DenialReason::Lease(reason) => {
                if cfg.lease_failure_mode == LeaseFailureMode::FailClosed {
                    return Ok(InterceptOutcome::Reject {
                        error_response: json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32004,
                                "message": format!(
                                    "Pellicle: capability lease denied for '{}': {:?}",
                                    denied.secret_id, reason
                                )
                            }
                        }),
                    });
                }
            }
        }
    }

    if !decision.swaps.is_empty() {
        if let Some(params) = msg.get_mut("params") {
            swap_json_strings(params, &decision.swaps, None);
        }
    }

    Ok(InterceptOutcome::Forward {
        payload: msg,
        swaps: decision.swaps,
    })
}

pub async fn scrub_mcp_response(
    vault: &dyn VaultBackend,
    server_id: &str,
    mut msg: Value,
    swaps: &[AuthorizedSwap],
) -> Value {
    if swaps.is_empty() {
        return msg;
    }
    let hits = scrub_json_strings(&mut msg, swaps);
    if hits > 0 {
        let _ = vault
            .record_audit(AuditEvent {
                timestamp: now_unix_secs(),
                kind: AuditEventKind::ResponseScrubbed,
                secret_id: swaps.first().map(|s| s.secret_id.clone()),
                lease_id: None,
                agent_id: None,
                destination: format!("mcp://{server_id}"),
                detail: format!("scrubbed {hits} real secret occurrence(s) from MCP response"),
            })
            .await;
    }
    msg
}

/// Reads one newline-terminated line with a hard byte cap. Returns
/// `Ok(None)` at EOF, `Ok(Some(Err(())))` for an overlong line (the
/// remainder is consumed in bounded chunks so the stream resyncs at
/// the next newline without ever buffering it), and
/// `Ok(Some(Ok(line)))` otherwise. Memory stays bounded by `max`
/// plus one read buffer no matter what the peer sends.
pub async fn read_line_limited<R>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<Result<Vec<u8>, ()>>>
where
    R: AsyncBufRead + Unpin,
{
    let mut line: Vec<u8> = Vec::new();
    let mut overlong = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line.is_empty() && !overlong {
                return Ok(None);
            }
            return Ok(Some(if overlong { Err(()) } else { Ok(line) }));
        }
        let (chunk, consumed, found_newline) = match available.iter().position(|b| *b == b'\n') {
            Some(pos) => (&available[..pos], pos + 1, true),
            None => (available, available.len(), false),
        };
        if !overlong {
            if line.len() + chunk.len() > max {
                overlong = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(chunk);
            }
        }
        reader.consume(consumed);
        if found_newline {
            if !overlong && line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(if overlong { Err(()) } else { Ok(line) }));
        }
    }
}

/// Bridges an MCP client stream (agent_in/agent_out) with an MCP server stream (srv_in/srv_out)
/// over newline-delimited JSON-RPC 2.0, swapping credentials only for pinned server/tools & active leases.
pub async fn bridge_stdio_streams<R1, W1, R2, W2>(
    vault: Arc<dyn VaultBackend>,
    cfg: McpInterceptorConfig,
    agent_in: R1,
    agent_out: W1,
    srv_out: R2,
    srv_in: W2,
) -> Result<()>
where
    R1: AsyncBufRead + Unpin + Send + 'static,
    W1: AsyncWrite + Unpin + Send + 'static,
    R2: AsyncBufRead + Unpin + Send + 'static,
    W2: AsyncWrite + Unpin + Send + 'static,
{
    bridge_stdio_streams_with_cache(
        vault,
        cfg,
        agent_in,
        agent_out,
        srv_out,
        srv_in,
        Arc::new(std::sync::Mutex::new(ScrubCache::default())),
    )
    .await
}

/// Same bridge, with a caller supplied scrub cache so child stderr
/// (captured separately) is scrubbed against the same recently
/// swapped secrets as protocol responses.
pub async fn bridge_stdio_streams_with_cache<R1, W1, R2, W2>(
    vault: Arc<dyn VaultBackend>,
    cfg: McpInterceptorConfig,
    agent_in: R1,
    agent_out: W1,
    srv_out: R2,
    mut srv_in: W2,
    recent_swaps: Arc<std::sync::Mutex<ScrubCache>>,
) -> Result<()>
where
    R1: AsyncBufRead + Unpin + Send + 'static,
    W1: AsyncWrite + Unpin + Send + 'static,
    R2: AsyncBufRead + Unpin + Send + 'static,
    W2: AsyncWrite + Unpin + Send + 'static,
{
    let agent_out = Arc::new(Mutex::new(agent_out));
    let pending_swaps: Arc<Mutex<HashMap<String, Vec<AuthorizedSwap>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let vault_c2s = vault.clone();
    let cfg_c2s = cfg.clone();
    let agent_out_c2s = agent_out.clone();
    let pending_c2s = pending_swaps.clone();
    let recent_c2s = recent_swaps.clone();

    let c2s_task = tokio::spawn(async move {
        let mut agent_in = agent_in;
        loop {
            let line = match read_line_limited(&mut agent_in, limits::MAX_MCP_LINE_BYTES).await {
                Ok(Some(Ok(bytes))) => String::from_utf8_lossy(&bytes).into_owned(),
                Ok(Some(Err(()))) => {
                    warn!(
                        "dropping overlong MCP client line (limit {} bytes)",
                        limits::MAX_MCP_LINE_BYTES
                    );
                    let err = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Pellicle: MCP message exceeds buffered line limit"}});
                    let encoded = err.to_string();
                    let mut out = agent_out_c2s.lock().await;
                    let _ = out.write_all(encoded.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                    continue;
                }
                _ => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    warn!("invalid JSON-RPC from MCP client: {e}");
                    continue;
                }
            };
            match intercept_mcp_request(vault_c2s.as_ref(), &cfg_c2s, parsed).await {
                Ok(InterceptOutcome::Forward { payload, swaps }) => {
                    if !swaps.is_empty() {
                        {
                            let ids: Vec<String> = match &payload {
                                Value::Array(items) => items
                                    .iter()
                                    .filter_map(|item| item.get("id").filter(|v| !v.is_null()))
                                    .map(|id| id.to_string())
                                    .collect(),
                                _ => payload
                                    .get("id")
                                    .filter(|v| !v.is_null())
                                    .map(|id| vec![id.to_string()])
                                    .unwrap_or_default(),
                            };
                            if !ids.is_empty() {
                                let mut pending = pending_c2s.lock().await;
                                for id in ids {
                                    if pending.len() >= limits::MAX_PENDING_MCP_SWAPS {
                                        if let Some(oldest) = pending.keys().next().cloned() {
                                            pending.remove(&oldest);
                                        }
                                    }
                                    pending.insert(id, swaps.clone());
                                }
                            }
                        }
                        recent_c2s.lock().unwrap().record(&swaps);
                    }
                    let encoded = serde_json::to_string(&payload).unwrap_or_default();
                    if srv_in.write_all(encoded.as_bytes()).await.is_err()
                        || srv_in.write_all(b"\n").await.is_err()
                        || srv_in.flush().await.is_err()
                    {
                        break;
                    }
                }
                Ok(InterceptOutcome::Reject { error_response }) => {
                    let encoded = serde_json::to_string(&error_response).unwrap_or_default();
                    let mut out = agent_out_c2s.lock().await;
                    let _ = out.write_all(encoded.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                }
                Err(e) => {
                    error!("MCP intercept error: {e}");
                }
            }
        }
    });

    let server_id = cfg.server_id.clone();
    let s2c_task = tokio::spawn(async move {
        let mut srv_out = srv_out;
        loop {
            let line = match read_line_limited(&mut srv_out, limits::MAX_MCP_LINE_BYTES).await {
                Ok(Some(Ok(bytes))) => String::from_utf8_lossy(&bytes).into_owned(),
                Ok(Some(Err(()))) => {
                    warn!(
                        "dropping overlong MCP server line (limit {} bytes)",
                        limits::MAX_MCP_LINE_BYTES
                    );
                    continue;
                }
                _ => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => {
                    // Non-JSON on MCP stdio stdout is a protocol
                    // violation and a classic leak channel (banners,
                    // debug prints, echoed credentials). Drop it; log
                    // only the byte count, never the content.
                    warn!(
                        "dropping {} bytes of non-JSON MCP server stdout",
                        trimmed.len()
                    );
                    continue;
                }
            };

            let mut swaps_for_msg = if let Some(id_val) = parsed.get("id").filter(|v| !v.is_null())
            {
                pending_swaps
                    .lock()
                    .await
                    .remove(&id_val.to_string())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if swaps_for_msg.is_empty() {
                swaps_for_msg = recent_swaps.lock().unwrap().snapshot();
            }

            let scrubbed =
                scrub_mcp_response(vault.as_ref(), &server_id, parsed, &swaps_for_msg).await;
            let encoded = serde_json::to_string(&scrubbed).unwrap_or_default();
            let mut out = agent_out.lock().await;
            if out.write_all(encoded.as_bytes()).await.is_err()
                || out.write_all(b"\n").await.is_err()
                || out.flush().await.is_err()
            {
                break;
            }
        }
    });

    // Whichever side ends first ends the session. If the client
    // closes stdin, the server gets EOF on its stdin when the c2s
    // task drops it; a server that ignores EOF gets a short grace
    // period to flush a final response, then the bridge stops
    // instead of hanging forever. If the server exits first, the
    // client side is stopped immediately.
    let mut c2s_task = c2s_task;
    let mut s2c_task = s2c_task;
    tokio::select! {
        _ = &mut c2s_task => {
            if tokio::time::timeout(
                std::time::Duration::from_secs(2),
                &mut s2c_task,
            )
            .await
            .is_err()
            {
                s2c_task.abort();
                let _ = s2c_task.await;
            }
        }
        _ = &mut s2c_task => {
            c2s_task.abort();
            let _ = c2s_task.await;
        }
    }
    Ok(())
}

/// Copies MCP child stderr to `out`, scrubbing recently swapped
/// secrets from every line. Child stderr is captured, never
/// inherited: a server that logs its credential must not leak it to
/// the operator terminal or log files.
pub async fn scrub_child_stderr<R, W>(
    reader: R,
    scrub_cache: Arc<std::sync::Mutex<ScrubCache>>,
    mut out: W,
) where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = reader;
    loop {
        let line = match read_line_limited(&mut reader, limits::MAX_STDERR_LINE_BYTES).await {
            Ok(Some(Ok(bytes))) => bytes,
            Ok(Some(Err(()))) => {
                let _ = out
                    .write_all(b"[pellicle: overlong child stderr line dropped]\n")
                    .await;
                let _ = out.flush().await;
                continue;
            }
            _ => break,
        };
        let (scrubbed, _) = scrub_cache.lock().unwrap().scrub(&line);
        let _ = out.write_all(&scrubbed).await;
        let _ = out.write_all(b"\n").await;
        let _ = out.flush().await;
    }
}

pub async fn run_stdio_mcp_wrapper(
    vault: Arc<dyn VaultBackend>,
    cfg: McpInterceptorConfig,
    command: &str,
    args: &[String],
    proxy_env: Option<(&str, Option<&str>)>,
) -> Result<i32> {
    // Identity binding: the actual command hash is presented to the
    // vault on every resolve. If the operator recorded an expected
    // hash in the config, a different command is refused before
    // spawning anything.
    let mut cfg = cfg;
    let actual_hash = mcp_command_hash(command, args);
    if let Some(expected) = &cfg.command_hash {
        if !expected.eq_ignore_ascii_case(&actual_hash) {
            anyhow::bail!(
                "MCP command identity mismatch for server '{}': expected command hash {expected}, actual {actual_hash}; refusing to spawn",
                cfg.server_id
            );
        }
    }
    cfg.command_hash = Some(actual_hash);
    let mut cmd = Command::new(command);
    // Never inherit the parent environment: it may hold the master key,
    // vault or lease tokens, or real secrets. Start from an allowlist.
    let (child_env, refused) = sanitize_child_env(&cfg.pass_env);
    for name in &refused {
        warn!("refusing to pass credential shaped env var {name} to MCP child");
    }
    cmd.env_clear()
        .envs(child_env)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Placeholder env vars pass through to the child: a host config
    // env entry like GITHUB_TOKEN=pl_ph_... is exactly what the
    // server should see, and the interceptor swaps it on the wire.
    // Only values that are placeholders pass; a real credential in
    // the parent env under the same name does not.
    for (name, value) in std::env::vars() {
        if value.starts_with(pellicle_core::PLACEHOLDER_PREFIX) && !name.starts_with("PELLICLE_") {
            cmd.env(name, value);
        }
    }
    if let Some((proxy_url, ca_cert_path)) = proxy_env {
        cmd.env("HTTP_PROXY", proxy_url)
            .env("HTTPS_PROXY", proxy_url)
            .env("ALL_PROXY", proxy_url);
        if let Some(ca_path) = ca_cert_path {
            cmd.env("SSL_CERT_FILE", ca_path)
                .env("NODE_EXTRA_CA_CERTS", ca_path)
                .env("REQUESTS_CA_BUNDLE", ca_path);
        }
    }

    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning MCP server '{command}'"))?;
    let child_pid = child.id();
    let child_stdin = child.stdin.take().context("missing child stdin")?;
    let child_stdout = child.stdout.take().context("missing child stdout")?;
    let child_stderr = child.stderr.take().context("missing child stderr")?;

    let scrub_cache = Arc::new(std::sync::Mutex::new(ScrubCache::default()));
    // Capture child stderr and scrub it against recently swapped
    // secrets before it reaches the operator terminal or logs. A
    // server that logs its credential must not leak it there.
    let stderr_cache = scrub_cache.clone();
    let stderr_task = tokio::spawn(async move {
        scrub_child_stderr(
            TokioBufReader::new(child_stderr),
            stderr_cache,
            tokio::io::stderr(),
        )
        .await;
    });

    let agent_in = TokioBufReader::new(tokio::io::stdin());
    let agent_out = tokio::io::stdout();
    let srv_out = TokioBufReader::new(child_stdout);

    bridge_stdio_streams_with_cache(
        vault,
        cfg,
        agent_in,
        agent_out,
        srv_out,
        child_stdin,
        scrub_cache,
    )
    .await?;
    // The bridge is over: the server must not outlive it, and
    // neither must grandchildren in its process group. SIGTERM the
    // group, brief grace, then SIGKILL whatever remains.
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
        }
    }
    let status = match tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            #[cfg(unix)]
            if let Some(pid) = child_pid {
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            child.wait().await?
        }
    };
    // Leader reaped; sweep any grandchildren left in the group.
    #[cfg(unix)]
    if let Some(pid) = child_pid {
        unsafe {
            if libc::kill(-(pid as libc::pid_t), 0) == 0 {
                libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
                std::thread::sleep(std::time::Duration::from_millis(200));
                if libc::kill(-(pid as libc::pid_t), 0) == 0 {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
        }
    }
    stderr_task.abort();
    let _ = stderr_task.await;
    Ok(status.code().unwrap_or(1))
}

/// HTTP / Streamable-HTTP MCP interceptor proxy.
pub async fn start_http_mcp_proxy(
    listener: TcpListener,
    vault: Arc<dyn VaultBackend>,
    cfg: McpInterceptorConfig,
    upstream_url: &str,
    upstream_ca_pem: Option<&[u8]>,
) -> Result<()> {
    install_pq_provider();
    let listen_addr = listener.local_addr()?;
    if let Some(token) = &cfg.client_auth_token {
        if token.len() < 16 {
            anyhow::bail!("MCP proxy client auth token must be at least 16 characters");
        }
    }
    if !listen_addr.ip().is_loopback() && cfg.client_auth_token.is_none() {
        anyhow::bail!(
            "refusing MCP HTTP proxy on non-loopback {listen_addr} without a client auth token"
        );
    }
    let url = Url::parse(upstream_url).context("parse upstream MCP URL")?;
    let mut cfg = cfg;
    cfg.upstream_cleartext = url.scheme() == "http";
    let normalized_upstream = normalize_mcp_upstream_url(upstream_url)
        .context("upstream MCP URL cannot be normalized for identity binding")?;
    if let Some(expected) = &cfg.upstream_url {
        if expected != &normalized_upstream {
            anyhow::bail!(
                "MCP upstream identity mismatch for server '{}': expected {expected}, actual {normalized_upstream}; refusing to start",
                cfg.server_id
            );
        }
    }
    cfg.upstream_url = Some(normalized_upstream);
    if listen_addr.ip().is_loopback() && cfg.client_auth_token.is_none() {
        cfg.loopback_only_host = true;
    }
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = upstream_ca_pem {
        let mut reader = BufReader::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            root_store.add(cert?)?;
        }
    }
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let tls_connector = TlsConnector::from(Arc::new(tls_cfg));

    info!(
        "pellicle MCP HTTP interceptor listening on {} -> {} (server_id={})",
        listener.local_addr()?,
        url,
        cfg.server_id
    );

    let state = Arc::new(HttpMcpState {
        vault,
        cfg,
        upstream_url: url,
        tls_connector,
        scrub_cache: std::sync::Mutex::new(ScrubCache::default()),
    });

    let connections = Arc::new(Semaphore::new(limits::MAX_MCP_HTTP_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                error!("mcp http accept failed: {e}");
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            warn!("MCP HTTP connection limit reached; dropping {peer}");
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_http_mcp(req, state.clone()));
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .max_headers(limits::MAX_HEADER_COUNT)
                .max_buf_size(limits::MAX_HEADERS_BUFFER_BYTES)
                .timer(TokioTimer::new())
                .header_read_timeout(limits::HEADER_READ_TIMEOUT);
            if let Err(e) = builder.serve_connection(io, svc).await {
                error!("mcp http connection error: {e}");
            }
        });
    }
}

struct HttpMcpState {
    vault: Arc<dyn VaultBackend>,
    cfg: McpInterceptorConfig,
    upstream_url: Url,
    tls_connector: TlsConnector,
    scrub_cache: std::sync::Mutex<ScrubCache>,
}

fn mcp_text_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body.into()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}

fn mcp_error(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    mcp_text_response(status, Bytes::from(json!({"error": message}).to_string()))
}

async fn handle_http_mcp(
    req: Request<Incoming>,
    state: Arc<HttpMcpState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let mut req_headers = req.headers().clone();
    if let Err(e) = check_header_limits(
        req_headers
            .iter()
            .map(|(name, val)| (name.as_str(), val.as_bytes())),
    ) {
        return Ok(mcp_error(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, &e));
    }
    // Exactly one valid Host header; the forwarded Host is derived
    // from the configured upstream, never copied from the client.
    {
        let mut hosts = req_headers.get_all(HOST).iter();
        let first = hosts.next();
        let duplicate = hosts.next().is_some();
        let invalid = first.map(|v| v.to_str().is_err()).unwrap_or(false);
        if duplicate || invalid {
            return Ok(mcp_error(
                StatusCode::BAD_REQUEST,
                "duplicate or invalid Host header",
            ));
        }
    }
    // Browser origin and DNS-rebinding checks. A request carrying
    // an Origin must be same-host or explicitly allowed; when the
    // proxy is loopback without a client token, Host itself must be
    // loopback, so a public name rebound to 127.0.0.1 cannot drive
    // the interceptor from a browser.
    {
        let host_value = req_headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let host_name = host_value
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']).to_string())
            .unwrap_or_else(|| host_value.trim_matches(['[', ']']).to_string());
        if state.cfg.loopback_only_host {
            let loopback = host_name.eq_ignore_ascii_case("localhost")
                || host_name
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !loopback {
                return Ok(mcp_error(
                    StatusCode::FORBIDDEN,
                    "Host header is not loopback; refusing possible DNS rebinding",
                ));
            }
        }
        if let Some(origin) = req_headers.get("origin").and_then(|v| v.to_str().ok()) {
            let origin = origin.trim();
            let origin_host = origin
                .split_once("://")
                .map(|(_, rest)| {
                    rest.split(['/', ':'])
                        .next()
                        .unwrap_or("")
                        .trim_matches(['[', ']'])
                        .to_string()
                })
                .unwrap_or_default();
            let allowed = state
                .cfg
                .allowed_origins
                .iter()
                .any(|allowed| allowed == origin)
                || (!origin_host.is_empty() && origin_host.eq_ignore_ascii_case(&host_name));
            if !allowed {
                return Ok(mcp_error(
                    StatusCode::FORBIDDEN,
                    "Origin is not allowed for this MCP proxy",
                ));
            }
        }
    }
    if let Some(expected) = &state.cfg.client_auth_token {
        let presented = req_headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(|v| v.trim().to_string())
            .or_else(|| {
                req_headers
                    .get("x-pellicle-proxy-auth")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.trim().to_string())
            });
        let ok = presented
            .map(|tok| {
                tok.len() == expected.len()
                    && tok
                        .bytes()
                        .zip(expected.bytes())
                        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                        == 0
            })
            .unwrap_or(false);
        if !ok {
            return Ok(mcp_error(
                StatusCode::UNAUTHORIZED,
                "proxy client authentication required",
            ));
        }
    }
    if let Some(len) = req_headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > limits::MAX_MCP_BODY_BYTES {
            return Ok(mcp_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "MCP request body exceeds buffered limit",
            ));
        }
    }
    let body_bytes = match tokio::time::timeout(
        limits::CLIENT_BODY_TIMEOUT,
        Limited::new(req.into_body(), limits::MAX_MCP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            return Ok(mcp_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "MCP request body exceeds buffered limit or could not be read",
            ))
        }
        Err(_) => {
            return Ok(mcp_error(
                StatusCode::REQUEST_TIMEOUT,
                "timed out reading MCP request body",
            ))
        }
    };

    let mut cfg = state.cfg.clone();
    if let Some(hdr_lease) = req_headers
        .get("x-pellicle-lease")
        .and_then(|v| v.to_str().ok())
    {
        if !hdr_lease.trim().is_empty() {
            cfg.lease_token = Some(hdr_lease.trim().to_string());
        }
    }

    let mut active_swaps: Vec<AuthorizedSwap> = Vec::new();
    let outbound_bytes: Bytes = if !body_bytes.is_empty() {
        if let Ok(json_val) = serde_json::from_slice::<Value>(&body_bytes) {
            match intercept_mcp_request(state.vault.as_ref(), &cfg, json_val).await {
                Ok(InterceptOutcome::Forward { payload, swaps }) => {
                    active_swaps = swaps;
                    Bytes::from(serde_json::to_vec(&payload).unwrap_or_default())
                }
                Ok(InterceptOutcome::Reject { error_response }) => {
                    return Ok(mcp_text_response(
                        StatusCode::FORBIDDEN,
                        Bytes::from(serde_json::to_vec(&error_response).unwrap_or_default()),
                    ));
                }
                Err(e) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("MCP vault error: {e}"),
                    ));
                }
            }
        } else {
            body_bytes
        }
    } else {
        body_bytes
    };

    // Placeholders in request headers go through the same pin,
    // identity, lease accounting, and audit as body placeholders,
    // and swap only when authorized. Pellicle control and
    // hop-by-hop headers are excluded; they are stripped below.
    {
        let mut header_placeholders: Vec<String> = Vec::new();
        for (name, val) in req_headers.iter() {
            if name.as_str() == "x-pellicle-lease"
                || name.as_str() == "x-pellicle-proxy-auth"
                || header_must_strip(name.as_str(), &[])
            {
                continue;
            }
            for ph in find_placeholders_in_bytes(val.as_bytes()) {
                if !header_placeholders.contains(&ph) {
                    header_placeholders.push(ph);
                }
            }
        }
        if !header_placeholders.is_empty() {
            let tool_name = serde_json::from_slice::<Value>(&outbound_bytes)
                .ok()
                .and_then(|v| {
                    if v.get("method").and_then(|m| m.as_str()) == Some("tools/call") {
                        v.get("params")
                            .and_then(|p| p.get("name"))
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    } else {
                        None
                    }
                });
            let decision = match state
                .vault
                .resolve_and_authorize(ResolveRequest {
                    placeholders: header_placeholders,
                    target: TargetContext::Mcp {
                        server_id: cfg.server_id.clone(),
                        tool_name,
                        method: "headers".to_string(),
                        cleartext: cfg.upstream_cleartext,
                        command_hash: cfg.command_hash.clone(),
                        upstream_url: cfg.upstream_url.clone(),
                    },
                    lease_token: cfg.lease_token.clone(),
                })
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("MCP vault error: {e}"),
                    ))
                }
            };
            for denied in &decision.denied {
                let reject = match &denied.reason {
                    DenialReason::McpPinMismatch | DenialReason::HostPinMismatch => {
                        cfg.exfil_mode == ExfilMode::Block
                    }
                    DenialReason::CleartextSwapDenied | DenialReason::Denied => true,
                    DenialReason::Lease(_) => {
                        cfg.lease_failure_mode == LeaseFailureMode::FailClosed
                    }
                };
                if reject {
                    return Ok(mcp_error(
                        StatusCode::FORBIDDEN,
                        "Pellicle: credential swap denied for MCP request header",
                    ));
                }
            }
            if !decision.swaps.is_empty() {
                let mut swapped_headers = http::HeaderMap::new();
                for (name, val) in req_headers.iter() {
                    let (swapped, _) = apply_swaps_to_bytes(val.as_bytes(), &decision.swaps);
                    match http::HeaderValue::from_bytes(&swapped) {
                        Ok(hv) => {
                            swapped_headers.append(name.clone(), hv);
                        }
                        Err(_) => {
                            swapped_headers.append(name.clone(), val.clone());
                        }
                    }
                }
                req_headers = swapped_headers;
                active_swaps.extend(decision.swaps);
            }
        }
    }

    let host = state
        .upstream_url
        .host_str()
        .unwrap_or("localhost")
        .to_string();
    let is_https = state.upstream_url.scheme() == "https";
    let port = state
        .upstream_url
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let path_q = match state.upstream_url.query() {
        Some(q) => format!("{}?{}", state.upstream_url.path(), q),
        None => state.upstream_url.path().to_string(),
    };
    let path_q = if path_q.is_empty() {
        "/".to_string()
    } else {
        path_q
    };

    let mut out_req = Request::builder().method(method).uri(path_q);
    {
        let Some(h) = out_req.headers_mut() else {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                "could not build upstream MCP request",
            ));
        };
        let connection_tokens: Vec<String> = req_headers
            .get_all("connection")
            .iter()
            .flat_map(|v| connection_header_tokens(v.as_bytes()))
            .collect();
        for (name, val) in req_headers.iter() {
            // Never forward Pellicle control headers, hop-by-hop
            // headers (including Connection-named ones), or framing
            // we recompute. When client auth is configured,
            // Authorization carried the proxy credential, so it is
            // stripped too rather than leaked upstream.
            if name == HOST
                || name == CONTENT_LENGTH
                || name.as_str() == "accept-encoding"
                || name.as_str() == "x-pellicle-lease"
                || name.as_str() == "x-pellicle-proxy-auth"
                || header_must_strip(name.as_str(), &connection_tokens)
                || (state.cfg.client_auth_token.is_some() && name.as_str() == "authorization")
            {
                continue;
            }
            h.append(name.clone(), val.clone());
        }
        let host_header = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        match http::HeaderValue::from_str(&host_header) {
            Ok(v) => {
                h.insert(HOST, v);
            }
            Err(_) => {
                return Ok(mcp_error(
                    StatusCode::BAD_GATEWAY,
                    "invalid upstream MCP host",
                ))
            }
        }
        // Identity only: a compressed MCP response cannot be scrubbed.
        h.insert(
            "accept-encoding",
            http::HeaderValue::from_static("identity"),
        );
        if let Ok(v) = http::HeaderValue::from_str(&outbound_bytes.len().to_string()) {
            h.insert(CONTENT_LENGTH, v);
        }
    }
    let out_req = match out_req.body(Full::new(outbound_bytes)) {
        Ok(r) => r,
        Err(e) => {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                &format!("could not build upstream MCP request: {e}"),
            ))
        }
    };

    let tcp = match tokio::time::timeout(
        limits::CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                &format!("connect upstream mcp: {e}"),
            ))
        }
        Err(_) => {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                "connect upstream mcp: timed out",
            ))
        }
    };

    // Every upstream failure is a 502, never a panic: a dead or
    // misbehaving MCP upstream must not take the proxy down.
    macro_rules! upstream_round_trip {
        ($stream:expr) => {{
            let mut client_builder = hyper::client::conn::http1::Builder::new();
            client_builder
                .max_headers(limits::MAX_HEADER_COUNT)
                .max_buf_size(limits::MAX_HEADERS_BUFFER_BYTES);
            let handshake = tokio::time::timeout(
                limits::CONNECT_TIMEOUT,
                client_builder.handshake(TokioIo::new($stream)),
            )
            .await;
            let (mut sender, conn) = match handshake {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream MCP HTTP handshake failed: {e}"),
                    ))
                }
                Err(_) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream MCP HTTP handshake timed out",
                    ))
                }
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            match tokio::time::timeout(
                limits::UPSTREAM_HEADER_TIMEOUT,
                sender.send_request(out_req),
            )
            .await
            {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream MCP request failed: {e}"),
                    ))
                }
                Err(_) => {
                    return Ok(mcp_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream MCP request timed out",
                    ))
                }
            }
        }};
    }

    let resp = if is_https {
        let sni = match ServerName::try_from(host.clone()) {
            Ok(s) => s,
            Err(e) => {
                return Ok(mcp_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("invalid upstream MCP TLS server name: {e}"),
                ))
            }
        };
        let tls = match tokio::time::timeout(
            limits::CONNECT_TIMEOUT,
            state.tls_connector.connect(sni, tcp),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Ok(mcp_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("tls upstream mcp: {e}"),
                ))
            }
            Err(_) => {
                return Ok(mcp_error(
                    StatusCode::BAD_GATEWAY,
                    "tls upstream mcp: timed out",
                ))
            }
        };
        upstream_round_trip!(tls)
    } else {
        upstream_round_trip!(tcp)
    };

    if !active_swaps.is_empty() {
        state.scrub_cache.lock().unwrap().record(&active_swaps);
    }
    let scrub_swaps = state.scrub_cache.lock().unwrap().snapshot();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    if let Err(e) = check_header_limits(
        resp_headers
            .iter()
            .map(|(name, val)| (name.as_str(), val.as_bytes())),
    ) {
        return Ok(mcp_error(
            StatusCode::BAD_GATEWAY,
            &format!("upstream MCP response {e}"),
        ));
    }
    if !scrub_swaps.is_empty() {
        if let Some(encoding) = resp_headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
        {
            let encoding = encoding.trim().to_ascii_lowercase();
            if !encoding.is_empty() && encoding != "identity" {
                return Ok(mcp_error(
                    StatusCode::BAD_GATEWAY,
                    "upstream MCP returned a compressed response that cannot be scrubbed; refusing to forward it",
                ));
            }
        }
    }
    let is_sse = resp_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let resp_body = match tokio::time::timeout(
        limits::UPSTREAM_BODY_TIMEOUT,
        Limited::new(resp.into_body(), limits::MAX_MCP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "upstream MCP {} exceeds {} byte buffered limit; refusing to forward it unscrubbed",
                    if is_sse {
                        "SSE/streaming response"
                    } else {
                        "response"
                    },
                    limits::MAX_MCP_BODY_BYTES
                ),
            ))
        }
        Err(_) => {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                "timed out reading upstream MCP response (streaming/SSE responses are buffered and must complete within the upstream body timeout)",
            ))
        }
    };

    let final_body = if !scrub_swaps.is_empty() {
        if let Ok(json_resp) = serde_json::from_slice::<Value>(&resp_body) {
            let scrubbed = scrub_mcp_response(
                state.vault.as_ref(),
                &state.cfg.server_id,
                json_resp,
                &scrub_swaps,
            )
            .await;
            Bytes::from(serde_json::to_vec(&scrubbed).unwrap_or_default())
        } else {
            let (scrubbed, _) = scrub_secrets_in_bytes(&resp_body, &scrub_swaps);
            Bytes::from(scrubbed)
        }
    } else {
        resp_body
    };

    let mut builder = Response::builder().status(status);
    {
        let Some(h) = builder.headers_mut() else {
            return Ok(mcp_error(
                StatusCode::BAD_GATEWAY,
                "could not build MCP response",
            ));
        };
        let connection_tokens: Vec<String> = resp_headers
            .get_all("connection")
            .iter()
            .flat_map(|v| connection_header_tokens(v.as_bytes()))
            .collect();
        for (name, val) in resp_headers.iter() {
            if name == CONTENT_LENGTH || header_must_strip(name.as_str(), &connection_tokens) {
                continue;
            }
            let (scrubbed_val, _) = scrub_secrets_in_bytes(val.as_bytes(), &scrub_swaps);
            if let Ok(hv) = http::HeaderValue::from_bytes(&scrubbed_val) {
                h.append(name.clone(), hv);
            }
        }
        if let Ok(v) = http::HeaderValue::from_str(&final_body.len().to_string()) {
            h.insert(CONTENT_LENGTH, v);
        }
    }
    match builder.body(Full::new(final_body)) {
        Ok(resp) => Ok(resp),
        Err(e) => Ok(mcp_error(
            StatusCode::BAD_GATEWAY,
            &format!("could not build MCP response: {e}"),
        )),
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[tokio::test]
    async fn overlong_line_is_dropped_and_stream_resyncs() {
        let data = b"0123456789abcdef\n{\"ok\":true}\n".to_vec();
        let mut reader = TokioBufReader::new(&data[..]);
        let first = read_line_limited(&mut reader, 8).await.unwrap();
        assert_eq!(first, Some(Err(())));
        let second = read_line_limited(&mut reader, 64).await.unwrap();
        assert_eq!(second, Some(Ok(b"{\"ok\":true}".to_vec())));
        assert_eq!(read_line_limited(&mut reader, 64).await.unwrap(), None);
    }
}
