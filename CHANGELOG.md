# Changelog

All notable changes to Pellicle are recorded here. The format is
based on Keep a Changelog, and the project uses semantic
versioning once it leaves 0.1.x.

## [0.1.0] (prepared 2026-12-16, not yet published)

Initial public release: local encrypted vault, capability leases,
MITM and transparent proxies with placeholder swapping, MCP stdio
and HTTP interception, vaultd for split deployments, and egress
shaping via network namespaces. The audit-hardening work below is
part of this first release.

### Added

- Resource limits everywhere: bounded bodies, lines, headers,
  connection counts, and read/write/idle timeouts in the MITM and
  transparent proxy, MCP HTTP, MCP stdio, and vaultd. CA leaf
  minting is rate limited with a bounded cache. Audit and event
  strings are capped. Streaming responses are buffered within a
  hard bound and refused with a clear error past it.
- MCP identity binding: pins can record a stdio command hash
  (`--pin-mcp-command`, `--pin-mcp-command-hash`, `pellicle
  mcp-hash`) or a normalized HTTP upstream URL (`--pin-mcp-url`),
  verified at wrap and HTTP proxy time. Batch requests,
  notifications, object keys, placeholders outside `params`, and
  MCP HTTP headers are covered by Block mode, lease accounting,
  and audit. MCP HTTP gained Origin checks and a loopback Host
  requirement when no client token is set.
- Per-secret lease use counting (`max_uses` is per secret), denied
  attempt accounting on leases, and `pellicle undo --purge`.
- CA SHA-256 fingerprint printed at init, quickstart, and doctor.
- Release hygiene: LICENSE, CI (fmt, clippy with warnings denied,
  workspace tests), SECURITY.md, pinned rust-toolchain.toml, and
  a cargo-deny configuration.

### Changed

- File discipline: state files are created O_EXCL at 0600 inside a
  0700 state directory, temp names are unpredictable, file and
  directory fsyncs are enforced, and symlinked state files are
  refused. The CA has pathlen 0, explicit validity, name
  constraints limited to DNS and IP names, and its key is held in
  zeroizing memory.
- Vault envelope version 2 binds ciphertext to purpose and a
  monotonic generation with a keyed sidecar for rollback
  detection. Version 1 vaults open and upgrade in place. Undo
  retention is bounded to 20 entries and 7 days.
- Sandbox egress cleanup tracks exactly which resources a run
  created, uses random namespace/veth/subnet identity, deletes
  the MASQUERADE rule with the exact child /32, reference-counts
  `ip_forward`, kills orphan grandchildren, and honors SIGTERM
  during setup. `run` and `mcp-wrap` terminate remaining
  process-group members after the leader exits.
- MCP HTTP upstream failures return 502 instead of panicking, and
  hop-by-hop headers are stripped in both directions.

### Breaking

- Registering an existing secret id now fails without `--replace`;
  placeholder and env var names must be unique across secrets.
- Secrets containing CR, LF, NUL, or other control characters
  (including multiline PEM-style values) are rejected.
- Wildcard leases require `--allow-wildcard-secrets`; zero TTL,
  zero `max_uses`, and nonexistent secret ids are rejected at
  lease issuance.
- `pellicle lease list` and vaultd redact lease tokens by
  default; pass `--show-tokens` to reveal them.
- Secret metadata no longer exposes a hash of the secret.
- Symlinked vault, config, token, CA, and placeholder env files
  are refused on write.
- Older binaries cannot open version 2 vault envelopes; keep the
  `.generation` sidecar file with the vault for rollback
  detection.

