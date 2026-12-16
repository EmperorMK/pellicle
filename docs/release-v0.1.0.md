# Pellicle v0.1.0 release preparation

Status: prepared locally, not published. This file is the draft pack
for the first public release: GitHub About text, topics, and release
notes. Nothing here is live until the publish steps at the bottom are
approved and run.

## GitHub About (draft)

Homepage: https://pellicle.auxlo.xyz

About description:

> Keep real API keys out of your agent's environment: it only ever
> sees fake placeholder tokens, while a local proxy swaps the real
> credential onto the wire for the one pinned host, under a revocable
> lease. HTTP/HTTPS MITM and MCP interception, response scrubbing,
> encrypted vault, in static Rust binaries for Linux amd64 and arm64.

Topics (10):

rust, ai-agents, mcp, credential-management, secrets-management,
mitm-proxy, security, cli, capability-security, llm-tools

## Release notes (draft)

### Pellicle v0.1.0

First public release. Pellicle is a credential proxy and MCP
interceptor: your agent's environment holds only fake placeholder
tokens (`pl_ph_*`), and a Rust HTTP/HTTPS MITM proxy plus MCP
JSON-RPC interceptor swap the real credential onto the wire at the
last millisecond, pinned strictly to the destination host or MCP
server and gated by revocable capability leases.

Read the threat model in the README before relying on this. In local
mode Pellicle protects against accidental leakage: a prompt injected
agent that dumps its environment or sends its key to an attacker host
only leaks a dummy string. It does not isolate a hostile process
running as your user. The remote `pellicle-vaultd` deployment, on a
separate trusted host, is the actual trust boundary. Pellicle is not
a sandbox and makes no zero-trust claim for same-user local mode.

Highlights:

- Placeholder tokens everywhere the agent can see: `.env` files, MCP
  host configs (Claude Desktop, Claude Code, Cursor, VS Code,
  Windsurf, Codex via `pellicle mcp-install`), and child process
  environments hold only `pl_ph_*` dummies.
- Strict pinning: host, port, method, and path pins for HTTP;
  server and tool pins for MCP, with optional stdio command hash and
  HTTP upstream URL identity binding. Empty pin dimensions match
  nothing unless a wildcard is recorded explicitly, and the CLI warns
  about every wildcard it records.
- Revocable capability leases with TTL, per-secret max uses, denied
  attempt accounting, and live revocation: revoking from another CLI
  process takes effect for a running proxy.
- Response scrubbing: real secrets echoed upstream are scrubbed back
  to placeholders in raw, base64, hex, percent-encoded,
  form-urlencoded, and JSON-escaped forms.
- Swap position discipline: credentials swap in headers and
  credential slots by default; query strings, URL paths, and prose
  need explicit per-pin opt-in. Cleartext HTTP swaps need explicit
  per-pin opt-in too.
- Anti-domain-fronting and anti-smuggling checks, proxy-side DNS
  resolution with private and reserved destinations denied by
  default, and connect-to-validated-IP so answers cannot change
  between check and connect.
- Encrypted local vault (AES-256-GCM, envelope v2 with rollback
  detection) and `pellicle-vaultd` for split deployments, with
  separated proxy and admin bearer scopes, generic resolve denials,
  and rate limiting.
- Resource limits everywhere: bounded bodies, headers, connection
  counts, and timeouts across the proxies, MCP paths, and vaultd.
- `pellicle doctor`, `--dry-run` that writes nothing, CA fingerprint
  reporting, and an audit log.

Install (Linux amd64 and arm64, static musl binaries):

```bash
curl -fsSL https://pellicle.auxlo.xyz/install.sh | sh
```

The installer places `pellicle` and `pellicle-vaultd` in
`~/.local/bin` after verifying SHA-256 checksums against the release
manifest. Pin a version with
`curl -fsSL https://pellicle.auxlo.xyz/install.sh | sh -s -- 0.1.0`,
or set `PELLICLE_VERSION`. Add `--no-modify-path` to leave your
shell profile alone.

Build from source (Rust 1.100.1, pinned in rust-toolchain.toml):

```bash
git clone https://github.com/EmperorMK/pellicle
cd pellicle
cargo build --release -p pellicle-cli
```

Artifacts and SHA-256 checksums are listed in SHA256SUMS with this
release and in the manifest at
https://pellicle.auxlo.xyz/releases/0.1.0/manifest.json.

Breaking changes and migration notes: this is the first public
release, so there is no earlier public version to migrate from. If
you ran a pre-release snapshot, read the Migration Notes section of
the README: pins with empty dimensions now match nothing,
`--pin-host` requires a port, placeholders in query strings, paths,
and prose no longer swap without opt-in, MCP host configs no longer
carry the lease token, repo-local config is no longer auto-trusted,
and duplicate or missing Host headers are rejected. The CHANGELOG
lists the full set, including vault envelope v2 (version 1 vaults
open and upgrade in place; older binaries cannot open version 2).

License: Apache-2.0.

## Artifacts

Built from the release commit as static musl binaries, stripped.
`pellicle-vaultd` ships alongside `pellicle` because the remote
deployment runs it standalone on a separate trusted host; the
`pellicle vaultd` subcommand covers the same daemon from the main
binary, but the standalone binary is the documented control-box
artifact and keeps that host's surface minimal. The installer
installs both.

| File | Size | SHA-256 |
| --- | --- | --- |
| pellicle-linux-amd64 | 8,970,448 bytes (8.6 MiB) | `69668dd2dd5af5bb15dabda53e4e5fd008b8db1c41ff522c3fb06e7d315f179c` |
| pellicle-vaultd-linux-amd64 | 5,717,296 bytes (5.5 MiB) | `9a2f68395febf9a28c9384bf9e143c127a71a94b412e26765dfa07a274e02bcc` |
| pellicle-linux-arm64 | 6,789,680 bytes (6.5 MiB) | `98de5ec79a60ecf09a9d1ffc6fdb9f4a4f6c23a378d70bea1a9ce01c85d65580` |
| pellicle-vaultd-linux-arm64 | 4,222,456 bytes (4.0 MiB) | `ccf8b102a16a868090afc0e54289016c6336c0c564c8fe81e7744397faefecc7` |

## Publish steps (need approval, not run)

1. Push local main (audit fixes plus release prep commits) to
   EmperorMK/pellicle. Remote main is still at the pre-audit mirror
   commit, so this is a large fast-forward.
2. Flip EmperorMK/pellicle from private to public, set the About
   text, homepage, and topics above.
3. Create the GitHub release v0.1.0 with the notes above. Release
   asset upload may reject the push token; fallback is the prepared
   single-commit `dist-v0.1.0` branch with artifacts under `dist/`,
   linked from the notes.
4. Push the prepared `Pellicle/` tree to the private
   EmperorMK/Releases repo and sync `site/worker.js` and
   `site/wrangler.toml` there after deploy.
5. Cloudflare: create the `pellicle-releases` R2 bucket, upload
   install.sh, releases/latest, releases/0.1.0/manifest.json,
   SHA256SUMS, and the four binaries, then deploy the shared
   `faze-releases` Worker with the additive pellicle binding and
   routes. Wrangler auth needs the device login flow approved by
   Emperor M.K on his phone.
6. Verify the live installer end to end in a throwaway HOME, and
   recheck that the faze, ceraa, and ocellus installers still
   return 200 after the Worker deploy.
