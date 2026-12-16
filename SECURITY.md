# Security policy

## Supported versions

Only the latest 0.1.x release line receives security fixes. There
are no backports to older snapshots.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub private
vulnerability reporting on this repository (Security tab, "Report a
vulnerability"). If that is unavailable, contact the repository
owner through GitHub and ask for a private channel before sending
details.

Do not open a public issue for a vulnerability, and never include
real secrets, lease tokens, master keys, CA private keys, or vault
files in a report. Redact placeholders and tokens from logs and
audit output; a minimal reproduction with dummy credentials is
ideal.

A useful report includes:

- The Pellicle version or commit.
- The deployment shape (local vault, vaultd, MITM proxy, MCP wrap,
  MCP HTTP, run, or sandbox egress shaping).
- What an attacker gains, and what access they need first.
- Steps to reproduce with dummy secrets.

## Threat model in brief

Pellicle keeps real credentials out of an agent process by giving
it placeholders and swapping them only for pinned destinations
under a revocable, use-limited lease. It is not a sandbox: a
hostile process running as the same user can read local Pellicle
state, including the vault and its key if they are stored together.
Real isolation needs a separate user, container, VM, or host
between the agent and the vault, with `pellicle-vaultd` holding the
secrets. Reports that assume same-user local access are still
welcome when they show a way around a documented boundary, such as
pin matching, lease accounting, swap positions, or redaction.
