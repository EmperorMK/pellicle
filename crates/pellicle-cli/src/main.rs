mod config;
mod mcp_install;
mod runtime;
mod ui;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use config::{
    expand_user_alias, load_config, resolve_config, save_config, PellicleConfig, ProfileConfig,
};
use pellicle_core::{
    ensure_private_dir, mcp_command_hash, normalize_mcp_upstream_url, now_unix_secs,
    same_directory, write_file_exclusive, write_private_file, write_private_file_exclusive,
    write_state_file_atomic, AuditEventKind, ExfilMode, HostPin, IssueLeaseInput, LeaseFailureMode,
    McpPin, RegisterSecretInput, ResolveRequest, TargetContext, VaultBackend,
};
use pellicle_mcp::{run_stdio_mcp_wrapper, start_http_mcp_proxy, McpInterceptorConfig};
use pellicle_proxy::{cert_fingerprint_pem, start_mitm_proxy, CertificateAuthority, ProxyConfig};
use pellicle_vault::{
    decode_master_key_hex, generate_master_key, start_vault_server, validate_vault_server_config,
    LocalVault, RemoteVaultClient, VaultServerConfig,
};
use serde_json::json;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use ui::{safe_print, safe_println, CliError, ColorMode, OutputFormat, Ui};

#[derive(Parser)]
#[command(
    name = "pellicle",
    version,
    about = "Placeholder .env + host-pinned MITM proxy & MCP interceptor gated by revocable capability leases (see README threat model)",
    after_help = "Examples:\n  pellicle quickstart              Guided interactive first-time setup\n  pellicle init                    Initialize encrypted vault and local Root CA\n  pellicle secret add              Interactively add and host-pin a secret\n  pellicle env --out .env.agent    Write safe fake placeholder .env for your agent\n  pellicle lease issue             Issue a time-limited capability lease\n  pellicle proxy                   Start local HTTP/HTTPS MITM credential proxy\n  pellicle doctor                  Check vault, CA, permissions, and lease health"
)]
struct Cli {
    /// Profile name from config file
    #[arg(short = 'p', long, global = true, env = "PELLICLE_PROFILE")]
    profile: Option<String>,

    /// Path to config.toml file
    #[arg(long, global = true, env = "PELLICLE_CONFIG")]
    config: Option<PathBuf>,

    /// Path to encrypted local vault file (ignored if --remote-vault is set)
    #[arg(long, global = true, env = "PELLICLE_VAULT_PATH")]
    vault: Option<PathBuf>,

    /// Path to 32-byte hex master key file for local vault
    #[arg(long, global = true, env = "PELLICLE_KEY_FILE")]
    key_file: Option<PathBuf>,

    /// Optional hex master key directly via env
    #[arg(long, global = true, env = "PELLICLE_MASTER_KEY")]
    master_key: Option<String>,

    /// Remote pellicle-vaultd URL (for worker boxes with no local vault; this is the real trust boundary)
    #[arg(long, global = true, env = "PELLICLE_VAULT_URL")]
    remote_vault: Option<String>,

    /// Bearer token for remote pellicle-vaultd (proxy or admin token)
    #[arg(long, global = true, env = "PELLICLE_VAULT_TOKEN")]
    vault_token: Option<String>,

    /// Optional custom CA PEM path for verifying remote pellicle-vaultd TLS
    #[arg(long, global = true, env = "PELLICLE_VAULT_CA")]
    vault_ca: Option<PathBuf>,

    /// Output format
    #[arg(short = 'o', long, global = true, value_enum)]
    output: Option<OutputFormat>,

    /// Terminal color mode
    #[arg(long, global = true, value_enum)]
    color: Option<ColorMode>,

    /// Automatically confirm prompts
    #[arg(short = 'y', long, global = true)]
    yes: bool,

    /// Never prompt for input; fail with guidance if required arguments are missing
    #[arg(long, global = true)]
    non_interactive: bool,

    /// Suppress informational output
    #[arg(short = 'q', long, global = true)]
    quiet: bool,

    /// Show detailed diagnostic output
    #[arg(short = 'v', long, global = true)]
    verbose: bool,

    /// Preview changes without modifying files or vault state
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, ValueEnum)]
enum ExfilModeArg {
    PassthroughDummy,
    Block,
}

impl From<ExfilModeArg> for ExfilMode {
    fn from(v: ExfilModeArg) -> Self {
        match v {
            ExfilModeArg::PassthroughDummy => ExfilMode::PassthroughDummy,
            ExfilModeArg::Block => ExfilMode::Block,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum LeaseFailureArg {
    FailClosed,
    PassthroughDummy,
}

impl From<LeaseFailureArg> for LeaseFailureMode {
    fn from(v: LeaseFailureArg) -> Self {
        match v {
            LeaseFailureArg::FailClosed => LeaseFailureMode::FailClosed,
            LeaseFailureArg::PassthroughDummy => LeaseFailureMode::PassthroughDummy,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl From<ShellArg> for Shell {
    fn from(s: ShellArg) -> Self {
        match s {
            ShellArg::Bash => Shell::Bash,
            ShellArg::Zsh => Shell::Zsh,
            ShellArg::Fish => Shell::Fish,
            ShellArg::Powershell => Shell::PowerShell,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Guided interactive first-time setup wizard
    #[command(visible_alias = "setup")]
    Quickstart,

    /// Interactive hands-on tutorial (in memory only, no files or network modified)
    Tutorial,

    /// Check vault, master key permissions, Root CA, and connectivity health
    Doctor {
        /// Optional path to MITM Root CA certificate PEM
        #[arg(long, env = "PELLICLE_CA_CERT")]
        ca_cert: Option<PathBuf>,
        /// Optional path to MITM Root CA private key PEM
        #[arg(long, env = "PELLICLE_CA_KEY")]
        ca_key: Option<PathBuf>,
    },

    /// Initialize local encrypted vault, master key, and local MITM Root CA
    #[command(
        after_help = "Examples:\n  pellicle init\n  pellicle init --ca-dir ./certs --force --yes"
    )]
    Init {
        /// Directory to write ca.crt and ca.key
        #[arg(long, default_value = ".pellicle")]
        ca_dir: PathBuf,
        /// Re-generate CA if files already exist
        #[arg(long)]
        force: bool,
    },

    /// Manage secrets in the vault
    #[command(visible_alias = "s")]
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Render fake placeholder .env entries for the agent/container
    #[command(after_help = "Examples:\n  pellicle env\n  pellicle env --out .env.agent")]
    Env {
        /// Optional path to write .env file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Manage revocable capability leases
    #[command(visible_alias = "l")]
    Lease {
        #[command(subcommand)]
        action: LeaseAction,
    },

    /// Reverse the last secret addition/removal or lease revocation.
    /// Undo history is bounded (20 entries, 7 days) because deleted
    /// secrets are retained for restore; --purge drops it all now.
    Undo {
        /// Purge retained undo history instead of undoing
        #[arg(long)]
        purge: bool,
    },

    /// View recent security audit events
    #[command(visible_alias = "logs")]
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    /// Run local HTTP/HTTPS MITM proxy
    #[command(
        visible_alias = "p",
        after_help = "Examples:\n  pellicle proxy --listen 127.0.0.1:8800 --lease-token pl_lease_...\n  pellicle proxy --exfil-mode block"
    )]
    Proxy {
        #[arg(long)]
        listen: Option<String>,

        /// Path to MITM Root CA certificate PEM
        #[arg(long, env = "PELLICLE_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Path to MITM Root CA private key PEM
        #[arg(long, env = "PELLICLE_CA_KEY")]
        ca_key: Option<PathBuf>,

        /// Default capability lease token bound to this proxy listener
        #[arg(
            long,
            env = "PELLICLE_LEASE_TOKEN",
            conflicts_with = "lease_token_file"
        )]
        lease_token: Option<String>,
        /// File (mode 0600) holding the lease token, instead of
        /// passing it on the command line or in the environment
        #[arg(long, env = "PELLICLE_LEASE_TOKEN_FILE")]
        lease_token_file: Option<PathBuf>,

        /// Behavior when a placeholder is sent to an unpinned host
        #[arg(long, value_enum)]
        exfil_mode: Option<ExfilModeArg>,

        /// Behavior when a pinned-host request has a missing/revoked/expired lease
        #[arg(long, value_enum)]
        lease_failure_mode: Option<LeaseFailureArg>,

        /// Client credential proxy clients must present as
        /// Proxy-Authorization (Bearer or Basic password). Required
        /// when --listen is not loopback, unless --allowed-client-ip
        /// source binding is used.
        #[arg(long, env = "PELLICLE_PROXY_AUTH_TOKEN")]
        proxy_auth_token: Option<String>,

        /// Only allow proxy clients from this source IP (repeatable).
        #[arg(long = "allowed-client-ip")]
        allowed_client_ips: Vec<String>,

        /// Only allow destinations matching host, host:port, or
        /// *.host (repeatable). Default: any destination.
        #[arg(long = "allow-destination")]
        allowed_destinations: Vec<String>,

        /// Allow destinations resolving to private or reserved IPs
        /// (local development only). Default: denied, including
        /// 169.254.169.254.
        #[arg(long)]
        allow_private_ips: bool,
    },

    /// Wrap a stdio MCP server process with JSON-RPC credential interception
    McpWrap {
        #[arg(long)]
        server_id: String,
        #[arg(
            long,
            env = "PELLICLE_LEASE_TOKEN",
            conflicts_with = "lease_token_file"
        )]
        lease_token: Option<String>,
        /// File (mode 0600) holding the lease token
        #[arg(long, env = "PELLICLE_LEASE_TOKEN_FILE")]
        lease_token_file: Option<PathBuf>,
        #[arg(long, value_enum)]
        exfil_mode: Option<ExfilModeArg>,
        #[arg(long, value_enum)]
        lease_failure_mode: Option<LeaseFailureArg>,
        /// Optional HTTP proxy URL to inject into child MCP server env
        #[arg(long)]
        http_proxy: Option<String>,
        /// Optional CA cert file path to inject into child MCP server env
        #[arg(long)]
        ca_cert_path: Option<String>,
        /// Extra env var name to pass to the MCP child (repeatable).
        /// The child env is allowlisted by default and credential
        /// shaped names are refused.
        #[arg(long = "pass-env")]
        pass_env: Vec<String>,
        /// Expected command hash from 'pellicle mcp-hash'; a
        /// different command is refused before spawning
        #[arg(long)]
        command_hash: Option<String>,
        /// Command and arguments for the MCP server (after --)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Run an HTTP MCP JSON-RPC interceptor proxy
    McpHttp {
        #[arg(long, default_value = "127.0.0.1:8810")]
        listen: String,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        upstream: String,
        #[arg(
            long,
            env = "PELLICLE_LEASE_TOKEN",
            conflicts_with = "lease_token_file"
        )]
        lease_token: Option<String>,
        /// File (mode 0600) holding the lease token
        #[arg(long, env = "PELLICLE_LEASE_TOKEN_FILE")]
        lease_token_file: Option<PathBuf>,
        #[arg(long, value_enum)]
        exfil_mode: Option<ExfilModeArg>,
        #[arg(long, value_enum)]
        lease_failure_mode: Option<LeaseFailureArg>,
        /// Client credential clients must present as Authorization:
        /// Bearer. Required when --listen is not loopback.
        #[arg(long, env = "PELLICLE_PROXY_AUTH_TOKEN")]
        proxy_auth_token: Option<String>,
        /// Browser origin allowed to call this proxy (repeatable).
        /// Other origins are refused; same-host origins are allowed.
        #[arg(long = "allow-origin")]
        allowed_origins: Vec<String>,
    },

    /// Print the identity hash of an MCP stdio command, for
    /// 'secret add --pin-mcp-command-hash'
    McpHash {
        /// Command and arguments (after --)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Run a command with placeholder env, a scoped lease and the MITM proxy wired in
    #[command(
        visible_alias = "shell",
        after_help = "Examples:\n  pellicle run -- cargo test\n  pellicle run --secret openai -- npm run agent\n  pellicle run          # interactive shell with the environment wired"
    )]
    Run {
        /// Secret IDs to authorize (default: all secrets in the vault)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Lease lifetime in seconds
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        /// Optional maximum number of lease uses
        #[arg(long)]
        max_uses: Option<u64>,
        /// Agent / worker ID recorded on the lease
        #[arg(long, default_value = "pellicle-run")]
        agent: String,
        /// Do not inject the CA trust environment matrix into the child
        #[arg(long)]
        no_ca_env: bool,
        /// Behavior when a placeholder is sent to an unpinned host
        #[arg(long, value_enum)]
        exfil_mode: Option<ExfilModeArg>,
        /// Behavior when a pinned-host request has a missing/revoked/expired lease
        #[arg(long, value_enum)]
        lease_failure_mode: Option<LeaseFailureArg>,
        /// Extra env var name to pass to the child (repeatable). The
        /// child env is allowlisted by default and credential shaped
        /// names are refused, so real secrets in your shell env do
        /// not reach the agent.
        #[arg(long = "pass-env")]
        pass_env: Vec<String>,
        /// Allow proxy destinations resolving to private or reserved
        /// IPs (local development only).
        #[arg(long)]
        allow_private_ips: bool,
        /// Command to run (defaults to $SHELL)
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Show and install the CA trust wiring used by 'pellicle run'
    Trust {
        /// Append the Pellicle CA to user-level trust stores that were found
        #[arg(long)]
        install: bool,
    },

    /// Rewrite MCP host configs so their servers run through 'pellicle mcp-wrap'
    McpInstall {
        /// Host to patch: claude-desktop, claude-code, cursor, vscode, windsurf, codex
        #[arg(long)]
        host: Option<String>,
        /// Explicit MCP host config file path (overrides --host).
        /// --config is kept as an alias; the global --config names
        /// Pellicle's own config and belongs before the subcommand.
        #[arg(long = "host-config", alias = "config")]
        config: Option<PathBuf>,
        /// Only patch these server names (repeatable; default all stdio servers)
        #[arg(long = "server")]
        servers: Vec<String>,
        /// Lease token for wrapped servers. Written to a 0600 token
        /// file; host configs only reference the file path, never the
        /// token itself. Defaults to $PELLICLE_LEASE_TOKEN.
        #[arg(long, env = "PELLICLE_LEASE_TOKEN")]
        lease_token: Option<String>,
        /// Lease token file to reference in host configs (default:
        /// ~/.config/pellicle/mcp-lease-token when a token is given)
        #[arg(long, env = "PELLICLE_LEASE_TOKEN_FILE")]
        lease_token_file: Option<PathBuf>,
        /// Do not write .bak backup files
        #[arg(long)]
        no_backup: bool,
        /// Unwrap servers instead of wrapping them
        #[arg(long)]
        uninstall: bool,
    },

    /// Reverse 'pellicle mcp-install': unwrap MCP host config servers
    McpUninstall {
        /// Host to patch: claude-desktop, claude-code, cursor, vscode, windsurf, codex
        #[arg(long)]
        host: Option<String>,
        /// Explicit MCP host config file path (overrides --host).
        /// --config is kept as an alias; the global --config names
        /// Pellicle's own config and belongs before the subcommand.
        #[arg(long = "host-config", alias = "config")]
        config: Option<PathBuf>,
        /// Only patch these server names (repeatable; default all)
        #[arg(long = "server")]
        servers: Vec<String>,
        /// Do not write .bak backup files
        #[arg(long)]
        no_backup: bool,
    },

    /// Egress shaping (not a sandbox): run a command in a network namespace whose TCP egress is transparently proxied. The child shares the host filesystem and runs as the invoking user; this shapes network egress only and does not isolate a hostile same-user process.
    #[command(
        visible_alias = "egress",
        after_help = "Requires Linux and root (CAP_NET_ADMIN) to build the namespace; the child is dropped back to the invoking user (SUDO_UID). Examples:\n  sudo pellicle sandbox -- curl https://example.com\n  sudo pellicle sandbox --secret openai -- npm run agent"
    )]
    Sandbox {
        /// Secret IDs to authorize (default: all secrets in the vault)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Lease lifetime in seconds
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        /// Agent / worker ID recorded on the lease
        #[arg(long, default_value = "pellicle-sandbox")]
        agent: String,
        /// Do not inject the CA trust environment matrix into the child
        #[arg(long)]
        no_ca_env: bool,
        /// DNS server for the namespace (default: first non-loopback from /etc/resolv.conf, else 1.1.1.1)
        #[arg(long)]
        dns: Option<String>,
        /// Keep the network namespace and veth pair after exit (debugging)
        #[arg(long)]
        keep: bool,
        /// Extra env var name to pass to the child (repeatable);
        /// credential shaped names are refused.
        #[arg(long = "pass-env")]
        pass_env: Vec<String>,
        /// Allow egress destinations resolving to private or reserved
        /// IPs (local development only).
        #[arg(long)]
        allow_private_ips: bool,
        /// Behavior when a placeholder is sent to an unpinned host
        #[arg(long, value_enum)]
        exfil_mode: Option<ExfilModeArg>,
        /// Behavior when a pinned-host request has a missing/revoked/expired lease
        #[arg(long, value_enum)]
        lease_failure_mode: Option<LeaseFailureArg>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Run standalone remote vault server (pellicle-vaultd)
    Vaultd {
        #[arg(long, default_value = "127.0.0.1:8900")]
        listen: String,
        #[arg(long, env = "PELLICLE_VAULTD_PROXY_TOKEN")]
        proxy_token: String,
        #[arg(long, env = "PELLICLE_VAULTD_ADMIN_TOKEN")]
        admin_token: String,
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
    },

    /// Manage named environment profiles (development, production, isolated)
    #[command(visible_alias = "prof")]
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },

    /// Manage custom command aliases in config
    Alias {
        #[command(subcommand)]
        action: AliasAction,
    },

    /// Update default color or output preferences in config
    Config {
        #[arg(long, value_enum)]
        color: Option<ColorMode>,
        #[arg(long, value_enum)]
        output: Option<OutputFormat>,
    },

    /// Generate shell tab-completion scripts (bash, zsh, fish, powershell)
    #[command(visible_alias = "comp")]
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
}

// Parsed once at startup; boxing clap variant fields is not
// practical, and the size does not matter here.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum SecretAction {
    /// Register a real secret and pin it to destination hosts / MCP servers
    #[command(
        visible_alias = "set",
        after_help = "Examples:\n  pellicle secret add --id openai --env-var OPENAI_API_KEY --pin-host api.openai.com:443\n  echo \"$KEY\" | pellicle secret add --id openai --env-var OPENAI_API_KEY --secret-stdin --pin-host api.openai.com:443"
    )]
    Add {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        env_var: Option<String>,
        /// Real secret value. Discouraged: argv is visible in shell
        /// history and process listings. Prefer the hidden prompt,
        /// --secret-stdin, or --secret-file.
        #[arg(long, conflicts_with_all = ["secret_stdin", "secret_file"])]
        secret: Option<String>,
        /// Read real secret from stdin (avoids shell history exposure)
        #[arg(long, conflicts_with = "secret_file")]
        secret_stdin: bool,
        /// Read real secret from a file (mode 0600 recommended)
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Replace an existing secret with the same id. Without
        /// this, adding an existing id is an error.
        #[arg(long)]
        replace: bool,
        /// Pin to host[:port] (repeatable, e.g. --pin-host api.openai.com:443)
        #[arg(long = "pin-host")]
        pin_hosts: Vec<String>,
        /// Pin to MCP server id (repeatable)
        #[arg(long = "pin-mcp")]
        pin_mcps: Vec<String>,
        /// Bind MCP pins to this exact stdio command (whitespace
        /// split), recorded as a command hash. A wrap of a different
        /// command under the same server id will not match.
        #[arg(long = "pin-mcp-command", conflicts_with = "pin_mcp_command_hash")]
        pin_mcp_command: Option<String>,
        /// Bind MCP pins to this command hash from 'pellicle mcp-hash'
        #[arg(long = "pin-mcp-command-hash")]
        pin_mcp_command_hash: Option<String>,
        /// Bind MCP pins to this HTTP upstream URL. An interceptor
        /// pointed at a different upstream will not match.
        #[arg(long = "pin-mcp-url")]
        pin_mcp_url: Option<String>,
        /// Restrict host pins to this HTTP method (repeatable).
        /// Without it, host pins allow any method and Pellicle warns.
        #[arg(long = "pin-method", conflicts_with = "pin_any_method")]
        pin_methods: Vec<String>,
        /// Restrict host pins to this path prefix (repeatable, must
        /// start with /). Without it, host pins allow any path and
        /// Pellicle warns.
        #[arg(long = "pin-path", conflicts_with = "pin_any_path")]
        pin_paths: Vec<String>,
        /// Restrict MCP pins to this tool name (repeatable). Without
        /// it, MCP pins allow any tool and Pellicle warns.
        #[arg(long = "pin-tool", conflicts_with = "pin_any_tool")]
        pin_tools: Vec<String>,
        /// Explicitly allow host pins without a port to match any
        /// port. Without this, --pin-host must include a port.
        #[arg(long)]
        pin_any_port: bool,
        /// Explicitly allow any HTTP method on host pins.
        #[arg(long)]
        pin_any_method: bool,
        /// Explicitly allow any path on host pins.
        #[arg(long)]
        pin_any_path: bool,
        /// Explicitly allow any tool on MCP pins.
        #[arg(long)]
        pin_any_tool: bool,
        /// Explicitly allow swapping this secret onto cleartext HTTP
        /// requests to its pins. Default: TLS only.
        #[arg(long)]
        allow_cleartext: bool,
        /// Explicitly allow swapping this secret in URL query strings
        /// to its host pins. Default: headers and credential slots
        /// only; query strings are logged everywhere.
        #[arg(long)]
        allow_query_swap: bool,
        /// Explicitly allow swapping this secret in arbitrary request
        /// body positions. Default: credential slots only.
        #[arg(long)]
        allow_body_swap: bool,
        /// Explicitly allow swapping this secret in URL paths to its
        /// host pins. Default: off, paths are logged like queries.
        #[arg(long)]
        allow_path_swap: bool,
        /// Explicitly allow swapping this secret in arbitrary MCP
        /// argument positions. Default: credential slots only.
        #[arg(long)]
        allow_argument_swap: bool,
    },
    /// List registered secret metadata (never prints real secrets)
    #[command(visible_alias = "ls")]
    List,
    /// Remove a secret from the vault
    #[command(visible_aliases = ["rm", "del"])]
    Remove { id: String },
}

#[derive(Subcommand)]
enum LeaseAction {
    /// Issue a time-limited, revocable capability lease
    #[command(
        visible_aliases = ["create", "new"],
        after_help = "Examples:\n  pellicle lease issue --agent worker-1 --secret openai --ttl-secs 3600 --max-uses 50"
    )]
    Issue {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(long = "host")]
        hosts: Vec<String>,
        #[arg(long = "mcp-tool")]
        mcp_tools: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        /// Maximum uses per secret in scope (not per request)
        #[arg(long)]
        max_uses: Option<u64>,
        /// Explicitly allow a wildcard '*' secret scope
        #[arg(long)]
        allow_wildcard_secrets: bool,
    },
    /// List capability leases and their status (tokens redacted
    /// unless --show-tokens)
    #[command(visible_alias = "ls")]
    List {
        /// Show lease tokens in full. Default: redacted.
        #[arg(long)]
        show_tokens: bool,
    },
    /// Revoke an active capability lease immediately
    #[command(visible_alias = "kill")]
    Revoke {
        lease_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    #[command(visible_alias = "ls")]
    List,
    Use {
        name: String,
    },
    Create {
        name: String,
        #[arg(long = "profile-vault")]
        profile_vault: Option<String>,
        #[arg(long = "profile-key-file")]
        profile_key_file: Option<String>,
        #[arg(long = "profile-remote-vault")]
        profile_remote_vault: Option<String>,
        #[arg(long = "profile-listen")]
        profile_listen: Option<String>,
    },
    Show,
}

#[derive(Subcommand)]
enum AliasAction {
    #[command(visible_alias = "ls")]
    List,
    Set {
        name: String,
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    #[command(visible_aliases = ["rm", "del"])]
    Remove { name: String },
}

struct EffectivePaths {
    vault: PathBuf,
    key_file: PathBuf,
    ca_cert: PathBuf,
    ca_key: PathBuf,
    remote_vault: Option<String>,
    vault_ca: Option<PathBuf>,
    default_listen: String,
    /// Profile-configured modes; CLI flags override these.
    exfil_mode: ExfilMode,
    lease_failure_mode: LeaseFailureMode,
}

fn resolve_paths(cli: &Cli, cfg: &PellicleConfig) -> (String, EffectivePaths) {
    let profile_name = cli
        .profile
        .clone()
        .unwrap_or_else(|| cfg.active_profile.clone());
    let prof = cfg.profiles.get(&profile_name).cloned().unwrap_or_default();

    let vault = cli
        .vault
        .clone()
        .or_else(|| prof.vault.clone().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(".pellicle/vault.enc"));
    let key_file = cli
        .key_file
        .clone()
        .or_else(|| prof.key_file.clone().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(".pellicle/master.key"));
    let ca_cert = prof
        .ca_cert
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".pellicle/ca.crt"));
    let ca_key = prof
        .ca_key
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".pellicle/ca.key"));
    let remote_vault = cli
        .remote_vault
        .clone()
        .or_else(|| prof.remote_vault.clone());
    let vault_ca = cli
        .vault_ca
        .clone()
        .or_else(|| prof.vault_ca.clone().map(PathBuf::from));
    let default_listen = prof
        .listen
        .clone()
        .unwrap_or_else(|| "127.0.0.1:8800".to_string());
    // Validated at config load; unwrap_or_default is only a belt to
    // the braces for configs constructed in code.
    let exfil_mode = prof.exfil_mode().ok().flatten().unwrap_or_default();
    let lease_failure_mode = prof.lease_failure_mode().ok().flatten().unwrap_or_default();

    (
        profile_name,
        EffectivePaths {
            vault,
            key_file,
            ca_cert,
            ca_key,
            remote_vault,
            vault_ca,
            default_listen,
            exfil_mode,
            lease_failure_mode,
        },
    )
}

fn parse_color_pref(s: &str) -> ColorMode {
    match s.to_ascii_lowercase().as_str() {
        "always" => ColorMode::Always,
        "never" => ColorMode::Never,
        _ => ColorMode::Auto,
    }
}

fn parse_output_pref(s: &str) -> OutputFormat {
    match s.to_ascii_lowercase().as_str() {
        "json" => OutputFormat::Json,
        "yaml" => OutputFormat::Yaml,
        "plain" => OutputFormat::Plain,
        _ => OutputFormat::Table,
    }
}

fn warn_master_key_placement(key_file: &Path, vault_path: Option<&Path>) {
    if let Some(vault) = vault_path {
        if same_directory(key_file, vault) {
            eprintln!(
                "WARNING: master key {} sits beside the vault {} it decrypts.                  Anyone who can read that directory (including an agent running                  as your user) can decrypt every secret. Local mode protects                  against accidental leakage, not a hostile same-user process.                  Move the key elsewhere, or use a remote pellicle-vaultd as the                  trust boundary.",
                key_file.display(),
                vault.display()
            );
        }
    }
}

fn load_or_create_master_key(
    master_key_opt: &Option<String>,
    key_file: &Path,
    create_if_missing: bool,
    vault_path: Option<&Path>,
) -> Result<zeroize::Zeroizing<[u8; 32]>, CliError> {
    if let Some(hex_key) = master_key_opt {
        eprintln!(
            "WARNING: master key supplied via environment or command line.              Environment variables are readable by same-user processes and              often leak into logs and child processes. Prefer a 0600 key              file outside the vault directory, or a remote pellicle-vaultd."
        );
        return decode_master_key_hex(hex_key).map_err(CliError::from_vault_error);
    }
    warn_master_key_placement(key_file, vault_path);
    if key_file.exists() {
        let content = fs::read_to_string(key_file).map_err(|e| {
            CliError::runtime("Could not read master key file.".to_string())
                .with_location(key_file.display().to_string())
                .with_cause(e.to_string())
        })?;
        return decode_master_key_hex(&content).map_err(CliError::from_vault_error);
    }
    if !create_if_missing {
        return Err(CliError::not_initialized(
            "No Pellicle vault or master key is initialized for this profile.",
        )
        .with_location(key_file.display().to_string())
        .with_hint("Run 'pellicle quickstart' for guided setup, or 'pellicle init' to create a local vault."));
    }
    let key = generate_master_key();
    // O_EXCL create at 0600 inside a 0700 directory: never follow a
    // planted symlink and never leave a window where the key file is
    // readable by other local users.
    match write_private_file_exclusive(key_file, hex::encode(*key).as_bytes()) {
        Ok(()) => Ok(key),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Another process created it first; load theirs so both
            // processes agree on the key.
            let content = fs::read_to_string(key_file)
                .map_err(|e| CliError::runtime(format!("Could not read master key file: {e}")))?;
            decode_master_key_hex(&content).map_err(CliError::from_vault_error)
        }
        Err(e) => Err(CliError::runtime(format!("Failed writing master key: {e}"))),
    }
}

fn open_backend(
    cli: &Cli,
    paths: &EffectivePaths,
    ui: &Ui,
) -> Result<Arc<dyn VaultBackend>, CliError> {
    if let Some(url) = &paths.remote_vault {
        let token = cli.vault_token.as_deref().ok_or_else(|| {
            CliError::auth("Remote vault URL is configured, but no bearer token was provided.")
                .with_location(url.clone())
                .with_hint("Pass --vault-token <TOKEN> or set PELLICLE_VAULT_TOKEN.")
        })?;
        let ca_pem = match &paths.vault_ca {
            Some(p) => Some(fs::read(p).map_err(|e| {
                CliError::not_initialized(format!("Could not read vault CA file: {e}"))
                    .with_location(p.display().to_string())
            })?),
            None => None,
        };
        ui.verbose(&format!("Connecting to remote vaultd at {url}"));
        let client = RemoteVaultClient::new(url, token, ca_pem.as_deref())
            .map_err(CliError::from_vault_error)?;
        return Ok(Arc::new(client));
    }

    let key =
        load_or_create_master_key(&cli.master_key, &paths.key_file, false, Some(&paths.vault))?;
    ui.verbose(&format!(
        "Opening encrypted vault {}",
        paths.vault.display()
    ));
    if ui.dry_run {
        // Dry-run writes nothing: no vault creation, no lock file,
        // no directory creation, no chmod. Read-only snapshot only.
        if !paths.vault.exists() {
            return Err(CliError::not_initialized(
                "No Pellicle vault is initialized for this profile.",
            )
            .with_location(paths.vault.display().to_string())
            .with_hint("Run 'pellicle init' first; --dry-run does not create it."));
        }
        let vault =
            LocalVault::open_readonly(&paths.vault, key).map_err(CliError::from_vault_error)?;
        return Ok(Arc::new(vault));
    }
    let vault =
        LocalVault::open_or_create(&paths.vault, key).map_err(CliError::from_vault_error)?;
    Ok(Arc::new(vault))
}

fn parse_host_pin(raw: &str) -> Result<HostPin, CliError> {
    parse_host_pin_with(raw, false)
}

fn parse_host_pin_with(raw: &str, allow_any_port: bool) -> Result<HostPin, CliError> {
    if let Some((h, p)) = pellicle_core::parse_authority_host_port(raw, 0) {
        let mut pin = HostPin::exact(h);
        if p != 0 {
            pin = pin.with_port(p);
        } else if allow_any_port {
            pin = pin.with_any_port();
        } else {
            return Err(CliError::usage(format!(
                "--pin-host '{raw}' has no port. A pin without a port used to match every port; that is now an explicit choice."
            ))
            .with_location("--pin-host".to_string())
            .with_hint("Use 'hostname:port' (e.g. api.openai.com:443), or pass --pin-any-port to allow any port."));
        }
        Ok(pin)
    } else {
        Err(
            CliError::usage(format!("Invalid --pin-host value '{raw}'."))
                .with_location("--pin-host".to_string())
                .with_hint("Use 'hostname:port' without scheme or '@', e.g. api.openai.com:443."),
        )
    }
}

/// Resolves a lease token from the direct value or a 0600 token
/// file. The file form keeps the token out of command lines, host
/// configs, and shell history.
fn resolve_lease_token(
    token: Option<String>,
    token_file: Option<PathBuf>,
) -> Result<Option<String>, CliError> {
    if let Some(path) = token_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(&path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    eprintln!(
                        "WARNING: lease token file {} has mode {mode:o}; tighten it to 0600.",
                        path.display()
                    );
                }
            }
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            CliError::not_initialized(format!(
                "Could not read lease token file {}: {e}",
                path.display()
            ))
            .with_hint("Write a lease token there with mode 0600, or pass --lease-token.")
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(CliError::usage(format!(
                "Lease token file {} is empty.",
                path.display()
            )));
        }
        return Ok(Some(trimmed));
    }
    Ok(token)
}

fn load_ca(cert_path: &Path, key_path: &Path) -> Result<Arc<CertificateAuthority>, CliError> {
    if !cert_path.exists() {
        return Err(
            CliError::not_initialized("MITM Root CA certificate not found.")
                .with_location(cert_path.display().to_string())
                .with_hint("Run 'pellicle init' to generate a local Root CA, or pass --ca-cert."),
        );
    }
    if !key_path.exists() {
        return Err(
            CliError::not_initialized("MITM Root CA private key not found.")
                .with_location(key_path.display().to_string())
                .with_hint("Run 'pellicle init' on the proxy host, or pass --ca-key."),
        );
    }
    let cert = fs::read_to_string(cert_path)
        .map_err(|e| CliError::runtime(format!("Failed reading CA cert: {e}")))?;
    let key = fs::read_to_string(key_path)
        .map_err(|e| CliError::runtime(format!("Failed reading CA key: {e}")))?;
    let ca = CertificateAuthority::from_pem(&cert, &key)
        .map_err(|e| CliError::auth(format!("Invalid MITM CA PEM files: {e}")))?;
    Ok(Arc::new(ca))
}

fn suggest_similar_command(raw_args: &[String]) -> Option<&'static str> {
    let mut i = 1;
    let mut candidate = None;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg.starts_with('-') {
            let takes_val = matches!(
                arg.as_str(),
                "-p" | "--profile"
                    | "--config"
                    | "--vault"
                    | "--key-file"
                    | "--master-key"
                    | "--remote-vault"
                    | "--vault-token"
                    | "--vault-ca"
                    | "-o"
                    | "--output"
                    | "--color"
            );
            i += if takes_val { 2 } else { 1 };
            continue;
        }
        candidate = Some(arg.to_ascii_lowercase());
        break;
    }
    let candidate = candidate?;
    match candidate.as_str() {
        "setup" | "configure" | "start" | "onboard" => Some("quickstart"),
        "create" | "install" => Some("init"),
        "keys" | "secrets" | "creds" | "credentials" => Some("secret"),
        "token" | "tokens" | "leases" => Some("lease"),
        "check" | "verify" | "health" | "status" => Some("doctor"),
        "run" | "serve" | "mitm" => Some("proxy"),
        "revert" | "rollback" => Some("undo"),
        _ => None,
    }
}

/// Finds an explicit --config for the Pellicle config file before
/// clap parsing, so aliases can expand. Only a --config in global
/// position or after a known subcommand counts: `mcp-install
/// --config host.json` names an MCP host config, not Pellicle's, and
/// must never be loaded as Pellicle config. An unknown first token
/// may be a user alias, so --config after it is not peeked either.
fn peek_config_arg(args: &[String]) -> Option<PathBuf> {
    const KNOWN_SUBCOMMANDS: &[&str] = &[
        "quickstart",
        "setup",
        "tutorial",
        "doctor",
        "init",
        "secret",
        "s",
        "env",
        "lease",
        "l",
        "undo",
        "audit",
        "logs",
        "proxy",
        "p",
        "mcp-wrap",
        "mcp-http",
        "run",
        "shell",
        "trust",
        "sandbox",
        "egress",
        "vaultd",
        "profile",
        "prof",
        "alias",
        "config",
        "completions",
        "comp",
    ];
    let mut i = 1;
    let mut seen_subcommand = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--config" {
            return args.get(i + 1).map(PathBuf::from);
        }
        if let Some(val) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(val));
        }
        if !arg.starts_with('-') {
            if seen_subcommand {
                break;
            }
            if KNOWN_SUBCOMMANDS.contains(&arg.as_str()) {
                seen_subcommand = true;
            } else {
                // mcp-install / mcp-uninstall (their --config is a
                // host config) or a user alias: stop peeking.
                break;
            }
        }
        i += 1;
    }
    None
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let peeked_cfg = peek_config_arg(&raw_args);
    let resolved_cfg = resolve_config(peeked_cfg.as_deref());
    if let Some(ignored) = &resolved_cfg.ignored_local {
        eprintln!(
            "WARNING: ignoring repo-local config {}: it is not auto-trusted. Pass --config {} to use it explicitly, or set PELLICLE_TRUST_LOCAL_CONFIG=1.",
            ignored.display(),
            ignored.display()
        );
    }
    let preloaded_cfg = if resolved_cfg.ignored_local.as_ref() == Some(&resolved_cfg.path) {
        // No user config dir and the only config is the untrusted
        // repo-local one: load defaults, never the repo file.
        PellicleConfig::default()
    } else {
        match load_config(&resolved_cfg.path) {
            Ok((cfg, warnings)) => {
                for warning in warnings {
                    eprintln!("WARNING: config {}: {warning}", resolved_cfg.path.display());
                }
                cfg
            }
            Err(e) => {
                eprintln!("Error: {e}");
                eprintln!("Fix the config file, or pass --config <path> to use a different one. Nothing was run.");
                std::process::exit(2);
            }
        }
    };
    let expanded_args = expand_user_alias(raw_args.clone(), &preloaded_cfg);

    let matches = match Cli::command().try_get_matches_from(&expanded_args) {
        Ok(m) => m,
        Err(e) => {
            // Check custom friendly command hint before clap exits
            let is_subcmd_err = matches!(
                e.kind(),
                clap::error::ErrorKind::InvalidSubcommand | clap::error::ErrorKind::UnknownArgument
            );
            let _ = e.print();
            if is_subcmd_err {
                if let Some(suggestion) = suggest_similar_command(&expanded_args) {
                    eprintln!("Hint: Try 'pellicle {suggestion}' (or 'pellicle --help').");
                }
            }
            std::process::exit(if e.use_stderr() { 2 } else { 0 });
        }
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            std::process::exit(2);
        }
    };

    let mut cfg_path = resolved_cfg.path.clone();
    let mut cfg = preloaded_cfg;
    // If clap found an explicit global --config that the pre-parse
    // peek could not see (for example after a flag value), honor it:
    // an explicitly named config is trusted. mcp-install's
    // --host-config is not Pellicle config and never lands here.
    if let Some(explicit) = &cli.config {
        let is_mcp_install = matches!(
            cli.command,
            Some(Commands::McpInstall { .. }) | Some(Commands::McpUninstall { .. })
        );
        if !is_mcp_install && *explicit != cfg_path {
            match load_config(explicit) {
                Ok((loaded, warnings)) => {
                    for warning in warnings {
                        eprintln!("WARNING: config {}: {warning}", explicit.display());
                    }
                    cfg = loaded;
                    cfg_path = explicit.clone();
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(2);
                }
            }
        }
    }
    let (active_profile, paths) = resolve_paths(&cli, &cfg);

    let color_mode = cli
        .color
        .unwrap_or_else(|| parse_color_pref(&cfg.preferences.color));
    let output_fmt = cli
        .output
        .unwrap_or_else(|| parse_output_pref(&cfg.preferences.output));
    let quiet = cli.quiet || cfg.preferences.quiet;
    let verbose = cli.verbose || cfg.preferences.verbose;

    let ui = Ui::new(
        color_mode,
        output_fmt,
        quiet,
        verbose,
        cli.non_interactive,
        cli.yes,
        cli.dry_run,
    );

    let filter = if verbose {
        "pellicle=debug,info"
    } else {
        "pellicle=warn,error"
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| filter.into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match run_cli(cli, &mut cfg, &cfg_path, &active_profile, paths, &ui).await {
        Ok(()) => {}
        Err(err) => {
            ui.print_error(&err);
            std::process::exit(err.code);
        }
    }
}

/// Placeholder env map for mcp-install substitution. Best effort: if
/// no vault is initialized or it cannot be read (for example a
/// proxy-scoped remote token, which cannot list secrets), install
/// still proceeds, scrubbing credential shaped env entries, and the
/// warning says substitution was skipped.
async fn placeholder_env_for_install(
    cli: &Cli,
    paths: &EffectivePaths,
    ui: &Ui,
) -> (std::collections::BTreeMap<String, String>, Option<String>) {
    if paths.remote_vault.is_none() && !paths.vault.exists() {
        return (
            Default::default(),
            Some(
                "No vault found: host config env entries cannot be substituted with placeholders; credential shaped entries will be removed instead. Run 'pellicle init' and register secrets first to get placeholders."
                    .to_string(),
            ),
        );
    }
    match open_backend(cli, paths, ui) {
        Ok(vault) => match vault.list_secrets().await {
            Ok(secrets) => (
                secrets
                    .into_iter()
                    .map(|s| (s.env_var, s.placeholder))
                    .collect(),
                None,
            ),
            Err(e) => (
                Default::default(),
                Some(format!(
                    "Could not list secrets for placeholder substitution ({e}); credential shaped host config env entries will be removed instead of substituted."
                )),
            ),
        },
        Err(e) => (
            Default::default(),
            Some(format!(
                "Could not open the vault for placeholder substitution ({}); credential shaped host config env entries will be removed instead of substituted.",
                e.message
            )),
        ),
    }
}

async fn run_cli(
    mut cli: Cli,
    cfg: &mut PellicleConfig,
    cfg_path: &Path,
    active_profile: &str,
    paths: EffectivePaths,
    ui: &Ui,
) -> Result<(), CliError> {
    let Some(command) = cli.command.take() else {
        show_welcome(ui, active_profile, &paths);
        return Ok(());
    };

    match command {
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let sh: Shell = shell.into();
            let mut buf = Vec::new();
            generate(sh, &mut cmd, "pellicle", &mut buf);
            if let Err(e) = io::stdout().write_all(&buf) {
                if e.kind() != io::ErrorKind::BrokenPipe {
                    return Err(CliError::runtime(format!(
                        "Failed writing completions: {e}"
                    )));
                }
            }
            return Ok(());
        }
        Commands::Config { color, output } => {
            if let Some(c) = color {
                cfg.preferences.color = format!("{c:?}").to_ascii_lowercase();
            }
            if let Some(o) = output {
                cfg.preferences.output = format!("{o:?}").to_ascii_lowercase();
            }
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would write preferences to {}",
                    ui.cyan("[dry-run]"),
                    cfg_path.display()
                ));
                return Ok(());
            }
            save_config(cfg_path, cfg)
                .map_err(|e| CliError::runtime(format!("Failed saving config: {e}")))?;
            ui.success(&format!(
                "Updated preferences in {} (color={}, output={})",
                ui.cyan(&cfg_path.display().to_string()),
                cfg.preferences.color,
                cfg.preferences.output
            ));
            return Ok(());
        }
        Commands::Profile { action } => {
            return handle_profile(action, cfg, cfg_path, active_profile, ui);
        }
        Commands::Alias { action } => {
            return handle_alias(action, cfg, cfg_path, ui);
        }
        Commands::McpHash { command } => {
            safe_println(&mcp_command_hash(&command[0], &command[1..]));
            return Ok(());
        }
        Commands::Tutorial => {
            return run_tutorial(ui).await;
        }
        Commands::Quickstart => {
            return run_quickstart(cfg, cfg_path, ui).await;
        }
        Commands::Doctor { ca_cert, ca_key } => {
            return run_doctor(&cli, &paths, cfg_path, ca_cert, ca_key, active_profile, ui).await;
        }
        Commands::Init { ca_dir, force } => {
            return run_init(&cli, &paths, &ca_dir, force, ui);
        }
        Commands::Trust { install } => {
            return runtime::run_trust(&paths.ca_cert, install, ui);
        }
        Commands::McpInstall {
            host,
            config,
            servers,
            lease_token,
            lease_token_file,
            no_backup,
            uninstall,
        } => {
            let (placeholder_env, placeholder_warning) =
                placeholder_env_for_install(&cli, &paths, ui).await;
            return mcp_install::run_mcp_install(
                mcp_install::McpInstallOptions {
                    host,
                    config,
                    servers,
                    lease_token,
                    lease_token_file,
                    no_backup,
                    uninstall,
                    placeholder_env,
                    placeholder_warning,
                },
                ui,
            );
        }
        Commands::McpUninstall {
            host,
            config,
            servers,
            no_backup,
        } => {
            return mcp_install::run_mcp_install(
                mcp_install::McpInstallOptions {
                    host,
                    config,
                    servers,
                    lease_token: None,
                    lease_token_file: None,
                    no_backup,
                    uninstall: true,
                    placeholder_env: Default::default(),
                    placeholder_warning: None,
                },
                ui,
            );
        }
        Commands::Vaultd {
            listen,
            proxy_token,
            admin_token,
            tls_cert,
            tls_key,
        } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would start pellicle-vaultd on {listen}. No files changed, nothing bound.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            let key = load_or_create_master_key(
                &cli.master_key,
                &paths.key_file,
                false,
                Some(&paths.vault),
            )?;
            let vault: Arc<dyn VaultBackend> = Arc::new(
                LocalVault::open_or_create(&paths.vault, key)
                    .map_err(CliError::from_vault_error)?,
            );
            let cert_pem = tls_cert
                .as_ref()
                .map(fs::read)
                .transpose()
                .map_err(|e| CliError::runtime(format!("Read tls_cert: {e}")))?;
            let key_pem = tls_key
                .as_ref()
                .map(fs::read)
                .transpose()
                .map_err(|e| CliError::runtime(format!("Read tls_key: {e}")))?;
            let listener = TcpListener::bind(&listen).await.map_err(|e| {
                CliError::network(format!("Could not bind vaultd on '{listen}': {e}"))
                    .with_hint("Try a different --listen port, e.g. 127.0.0.1:8901.")
            })?;
            // Fail closed on weak/equal tokens, one-sided TLS, or
            // cleartext beyond loopback before claiming to listen.
            let server_config = VaultServerConfig {
                proxy_token,
                admin_token,
                tls_cert_pem: cert_pem,
                tls_key_pem: key_pem,
                ..Default::default()
            };
            let listen_addr = listener
                .local_addr()
                .map_err(|e| CliError::network(format!("Could not read vaultd address: {e}")))?;
            validate_vault_server_config(&server_config, listen_addr)
                .map_err(CliError::from_vault_error)?;
            ui.success(&format!(
                "pellicle-vaultd listening on {} (tls={})",
                ui.cyan(&listen),
                server_config.tls_cert_pem.is_some()
            ));
            ui.info(&ui.dim("Press Ctrl+C to stop gracefully."));
            tokio::select! {
                res = start_vault_server(listener, vault, server_config) => {
                    res.map_err(CliError::from_vault_error)?;
                }
                _ = tokio::signal::ctrl_c() => {
                    ui.info("\nShutting down pellicle-vaultd gracefully.");
                    std::process::exit(130);
                }
            }
            return Ok(());
        }
        _ => {}
    }

    let sp = ui.spinner("Connecting to vault...");
    let vault = open_backend(&cli, &paths, ui);
    sp.finish();
    let vault = vault?;

    match command {
        Commands::Secret { action } => match action {
            SecretAction::Add {
                id,
                env_var,
                secret,
                secret_stdin,
                secret_file,
                replace,
                pin_hosts,
                pin_mcps,
                pin_mcp_command,
                pin_mcp_command_hash,
                pin_mcp_url,
                pin_methods,
                pin_paths,
                pin_tools,
                pin_any_port,
                pin_any_method,
                pin_any_path,
                pin_any_tool,
                allow_cleartext,
                allow_query_swap,
                allow_body_swap,
                allow_path_swap,
                allow_argument_swap,
            } => {
                let id = match id {
                    Some(v) => v,
                    None => {
                        let v = ui.prompt_text("Secret ID (e.g. openai, github)", None)?;
                        if v.is_empty() {
                            return Err(CliError::usage("Secret ID cannot be empty.")
                                .with_hint("Pass --id <name>, e.g. --id openai."));
                        }
                        v
                    }
                };
                let default_env = format!("{}_API_KEY", id.to_ascii_uppercase().replace('-', "_"));
                let env_var = match env_var {
                    Some(v) => v,
                    None => ui.prompt_text("Environment variable name", Some(&default_env))?,
                };
                if secret.is_some() {
                    ui.warn("--secret puts the credential in argv, visible in shell history and process listings. Prefer the hidden prompt, --secret-stdin, or --secret-file.");
                }
                let real_secret = if let Some(path) = &secret_file {
                    let content = fs::read_to_string(path).map_err(|e| {
                        CliError::runtime(format!(
                            "Failed reading secret file {}: {e}",
                            path.display()
                        ))
                    })?;
                    content.trim_end_matches(['\r', '\n']).to_string()
                } else if secret_stdin {
                    let mut buf = String::new();
                    io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| CliError::runtime(format!("Failed reading stdin: {e}")))?;
                    buf.trim_end_matches(['\r', '\n']).to_string()
                } else if let Some(s) = secret {
                    s
                } else {
                    ui.prompt_secret(&format!("Real secret for {env_var} (input hidden)"))?
                };
                if real_secret.is_empty() {
                    return Err(CliError::usage("Real secret value cannot be empty.")
                        .with_hint("Provide the credential interactively, via --secret-stdin, or --secret."));
                }

                let raw_hosts = if pin_hosts.is_empty() && pin_mcps.is_empty() && ui.is_tty_in() {
                    let entered = ui.prompt_text(
                        "Pinned destination host[:port] (comma-separated, e.g. api.openai.com:443)",
                        None,
                    )?;
                    entered
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                } else {
                    pin_hosts
                };

                for path in &pin_paths {
                    if !path.starts_with('/') {
                        return Err(CliError::usage(format!(
                            "--pin-path '{path}' must start with '/'."
                        )));
                    }
                }
                let parsed_hosts = raw_hosts
                    .iter()
                    .map(|h| {
                        parse_host_pin_with(h, pin_any_port).map(|mut pin| {
                            pin.allow_cleartext = allow_cleartext;
                            pin.allow_query_swap = allow_query_swap;
                            pin.allow_body_swap = allow_body_swap;
                            pin.allow_path_swap = allow_path_swap;
                            if !pin_methods.is_empty() {
                                pin = pin.with_methods(pin_methods.clone());
                            }
                            if !pin_paths.is_empty() {
                                pin = pin.with_path_prefixes(pin_paths.clone());
                            }
                            pin
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let pin_command_hash = match (&pin_mcp_command, &pin_mcp_command_hash) {
                    (Some(command), _) => {
                        let parts: Vec<String> =
                            command.split_whitespace().map(|p| p.to_string()).collect();
                        if parts.is_empty() {
                            return Err(CliError::usage("--pin-mcp-command must not be empty."));
                        }
                        Some(mcp_command_hash(&parts[0], &parts[1..]))
                    }
                    (None, Some(hash)) => Some(hash.to_ascii_lowercase()),
                    (None, None) => None,
                };
                let pin_upstream_url = match &pin_mcp_url {
                    Some(url) => Some(normalize_mcp_upstream_url(url).ok_or_else(|| {
                        CliError::usage(format!(
                            "--pin-mcp-url '{url}' is not a valid http(s) upstream URL without userinfo, query, or fragment."
                        ))
                    })?),
                    None => None,
                };
                if !pin_mcps.is_empty() && pin_command_hash.is_none() && pin_upstream_url.is_none()
                {
                    ui.warn("MCP pins are not identity-bound. Add --pin-mcp-command or --pin-mcp-url so a different server under the same id cannot receive the secret.");
                }
                let parsed_mcps: Vec<McpPin> = pin_mcps
                    .into_iter()
                    .map(|id| {
                        let mut pin = McpPin::server(id);
                        pin.allow_cleartext = allow_cleartext;
                        pin.allow_argument_swap = allow_argument_swap;
                        pin.command_hash = pin_command_hash.clone();
                        pin.upstream_url = pin_upstream_url.clone();
                        if !pin_tools.is_empty() {
                            pin = pin.with_tools(pin_tools.clone());
                        }
                        pin
                    })
                    .collect();
                // Loud warnings for every explicit wildcard recorded
                // on these pins, so permissive is a choice the
                // operator saw, never a default they missed.
                if !parsed_hosts.is_empty() {
                    if pin_any_port {
                        ui.warn("Pin wildcard: host pins match ANY port (--pin-any-port).");
                    }
                    if pin_methods.is_empty() {
                        ui.warn(
                            "Pin wildcard: host pins match ANY method. Narrow with --pin-method.",
                        );
                    }
                    if pin_paths.is_empty() {
                        ui.warn("Pin wildcard: host pins match ANY path. Narrow with --pin-path.");
                    }
                }
                if !parsed_mcps.is_empty() && pin_tools.is_empty() {
                    ui.warn("Pin wildcard: MCP pins match ANY tool on the server. Narrow with --pin-tool.");
                }
                let _ = (pin_any_method, pin_any_path, pin_any_tool);
                if allow_cleartext {
                    ui.warn("Cleartext swap opt-in set: this secret may be sent over plaintext HTTP to its pins.");
                }
                if allow_query_swap {
                    ui.warn("Query swap opt-in set: this secret may appear in URL query strings, which servers and proxies log.");
                }
                if allow_path_swap {
                    ui.warn("Path swap opt-in set: this secret may appear in URL paths, which servers and proxies log.");
                }
                if allow_body_swap {
                    ui.warn("Body swap opt-in set: this secret may be swapped in arbitrary request body positions, not just credential slots.");
                }
                if allow_argument_swap {
                    ui.warn("Argument swap opt-in set: this secret may be swapped in arbitrary MCP argument positions, not just credential slots.");
                }

                if parsed_hosts.is_empty() && parsed_mcps.is_empty() {
                    ui.warn("No --pin-host or --pin-mcp specified; this placeholder will never swap onto the wire.");
                }

                if ui.dry_run {
                    ui.info(&format!(
                        "{} Would register secret '{}' ({}) pinned to {} host(s) and {} MCP server(s).",
                        ui.cyan("[dry-run]"),
                        id,
                        env_var,
                        parsed_hosts.len(),
                        parsed_mcps.len()
                    ));
                    return Ok(());
                }

                let meta = vault
                    .register_secret(RegisterSecretInput {
                        id,
                        env_var,
                        real_secret,
                        placeholder: None,
                        pinned_hosts: parsed_hosts,
                        pinned_mcp_servers: parsed_mcps,
                        replace,
                    })
                    .await
                    .map_err(CliError::from_vault_error)?;

                if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                    ui.print_structured(&meta)?;
                } else {
                    ui.success(&format!(
                        "Registered secret {} (placeholder: {})",
                        ui.bold(&meta.id),
                        ui.cyan(&meta.placeholder)
                    ));
                    ui.info(&format!(
                        "  Next: run {} to export fake .env tokens, or {} to grant access.",
                        ui.cyan("pellicle env --out .env.agent"),
                        ui.cyan(&format!(
                            "pellicle lease issue --agent worker --secret {}",
                            meta.id
                        ))
                    ));
                }
            }
            SecretAction::List => {
                let list = vault
                    .list_secrets()
                    .await
                    .map_err(CliError::from_vault_error)?;
                if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                    ui.print_structured(&list)?;
                } else if list.is_empty() {
                    ui.info("No secrets registered yet.");
                    ui.info(&format!("  Try: {}", ui.cyan("pellicle secret add")));
                } else {
                    let rows: Vec<Vec<String>> = list
                        .iter()
                        .map(|s| {
                            let hosts = if s.pinned_hosts.is_empty() {
                                "-".to_string()
                            } else {
                                s.pinned_hosts
                                    .iter()
                                    .map(|h| match h.port {
                                        Some(p) => format!("{}:{p}", h.host),
                                        None => h.host.clone(),
                                    })
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            let mcps = if s.pinned_mcp_servers.is_empty() {
                                "-".to_string()
                            } else {
                                s.pinned_mcp_servers
                                    .iter()
                                    .map(|m| m.server_id.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            vec![
                                ui.bold(&s.id),
                                s.env_var.clone(),
                                ui.cyan(&s.placeholder),
                                hosts,
                                mcps,
                            ]
                        })
                        .collect();
                    ui.print_table(
                        &["ID", "ENV VAR", "PLACEHOLDER", "PINNED HOSTS", "PINNED MCP"],
                        &rows,
                    );
                }
            }
            SecretAction::Remove { id } => {
                let confirmed = ui.confirm_destructive(
                    &format!("remove secret '{id}'"),
                    &[
                        format!(
                            "Secret '{id}' will be removed from {}",
                            paths.vault.display()
                        ),
                        "Any agent using its placeholder will stop receiving credentials"
                            .to_string(),
                        "Reversible immediately with 'pellicle undo'".to_string(),
                    ],
                )?;
                if !confirmed {
                    if !ui.dry_run {
                        ui.info("Cancelled. Nothing changed.");
                    }
                    return Ok(());
                }
                vault
                    .remove_secret(&id)
                    .await
                    .map_err(CliError::from_vault_error)?;
                ui.success(&format!(
                    "Removed secret '{}'. (Run {} to restore.)",
                    ui.bold(&id),
                    ui.cyan("pellicle undo")
                ));
            }
        },
        Commands::Env { out } => {
            let env_map = vault
                .render_placeholder_env()
                .await
                .map_err(CliError::from_vault_error)?;
            let mut rendered = String::new();
            rendered.push_str(
                "# Pellicle placeholder .env: safe dummy tokens only, zero real secrets\n",
            );
            for (k, v) in &env_map {
                rendered.push_str(&format!("{k}={v}\n"));
            }
            if let Some(path) = out {
                if path.exists() {
                    let ok = ui.confirm_destructive(
                        &format!("overwrite {}", path.display()),
                        &[format!(
                            "Will replace existing {} with {} placeholder entry/entries",
                            path.display(),
                            env_map.len()
                        )],
                    )?;
                    if !ok {
                        if !ui.dry_run {
                            ui.info("Cancelled. Existing file kept.");
                        }
                        return Ok(());
                    }
                } else if ui.dry_run {
                    ui.info(&format!(
                        "{} Would write {} placeholder entries to {}",
                        ui.cyan("[dry-run]"),
                        env_map.len(),
                        path.display()
                    ));
                    return Ok(());
                }
                write_state_file_atomic(&path, rendered.as_bytes(), 0o600).map_err(|e| {
                    CliError::runtime(format!("Failed writing {}: {e}", path.display()))
                })?;
                ui.success(&format!(
                    "Wrote {} fake placeholder token(s) to {}",
                    env_map.len(),
                    ui.cyan(&path.display().to_string())
                ));
            } else {
                match ui.format {
                    OutputFormat::Json | OutputFormat::Yaml => ui.print_structured(&env_map)?,
                    _ => safe_print(&rendered),
                }
            }
        }
        Commands::Lease { action } => {
            match action {
                LeaseAction::Issue {
                    agent,
                    secrets,
                    hosts,
                    mcp_tools,
                    ttl_secs,
                    max_uses,
                    allow_wildcard_secrets,
                } => {
                    let agent = match agent {
                        Some(a) => a,
                        None => {
                            let a = ui.prompt_text("Agent / worker ID", Some("worker-1"))?;
                            if a.is_empty() {
                                return Err(CliError::usage("Agent ID cannot be empty."));
                            }
                            a
                        }
                    };
                    let secrets = if secrets.is_empty() {
                        let available = vault
                            .list_secrets()
                            .await
                            .map_err(CliError::from_vault_error)?;
                        let default_sec = available.first().map(|s| s.id.as_str());
                        let entered = ui.prompt_text(
                            "Secret IDs to authorize (comma-separated, or *)",
                            default_sec,
                        )?;
                        let list: Vec<String> = entered
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if list.is_empty() {
                            return Err(CliError::usage("At least one --secret ID is required."));
                        }
                        list
                    } else {
                        secrets
                    };

                    if ui.dry_run {
                        ui.info(&format!(
                        "{} Would issue lease for agent '{}' covering secrets [{}] (ttl={}s, max_uses={:?}).",
                        ui.cyan("[dry-run]"),
                        agent,
                        secrets.join(", "),
                        ttl_secs,
                        max_uses
                    ));
                        return Ok(());
                    }

                    let lease = vault
                        .issue_lease(IssueLeaseInput {
                            agent_id: agent,
                            secret_ids: secrets,
                            allowed_hosts: hosts,
                            allowed_mcp_tools: if mcp_tools.is_empty() {
                                None
                            } else {
                                Some(mcp_tools)
                            },
                            ttl_secs,
                            max_uses,
                            allow_wildcard_secrets,
                        })
                        .await
                        .map_err(CliError::from_vault_error)?;

                    if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                        ui.print_structured(&lease)?;
                    } else {
                        ui.success(&format!(
                            "Issued capability lease {}",
                            ui.bold(&lease.lease_id)
                        ));
                        ui.info(&format!("  Agent:   {}", lease.agent_id));
                        ui.info(&format!("  Secrets: {}", lease.secret_ids.join(", ")));
                        ui.info(&format!("  Token:   {}", ui.cyan(&lease.lease_token)));
                        ui.info(&format!(
                            "  Next:    {}",
                            ui.cyan(&format!(
                                "pellicle proxy --lease-token {}",
                                lease.lease_token
                            ))
                        ));
                    }
                }
                LeaseAction::List { show_tokens } => {
                    let mut leases = vault
                        .list_leases()
                        .await
                        .map_err(CliError::from_vault_error)?;
                    if !show_tokens {
                        for lease in &mut leases {
                            lease.lease_token = "redacted".to_string();
                        }
                    }
                    if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                        ui.print_structured(&leases)?;
                    } else if leases.is_empty() {
                        ui.info("No capability leases issued yet.");
                        ui.info(&format!("  Try: {}", ui.cyan("pellicle lease issue")));
                    } else {
                        let now = now_unix_secs();
                        let rows: Vec<Vec<String>> = leases
                            .iter()
                            .map(|l| {
                                let status = if l.revoked {
                                    ui.red_err("REVOKED")
                                } else if now >= l.expires_at {
                                    ui.yellow("EXPIRED")
                                } else if l.max_uses.map(|m| l.uses >= m).unwrap_or(false) {
                                    ui.yellow("EXHAUSTED")
                                } else {
                                    ui.green("ACTIVE")
                                };
                                let budget = match l.max_uses {
                                    Some(m) => format!("{}/{}", l.uses, m),
                                    None => format!("{}/∞", l.uses),
                                };
                                vec![
                                    ui.bold(&l.lease_id),
                                    l.agent_id.clone(),
                                    l.secret_ids.join(", "),
                                    status,
                                    budget,
                                    l.denied_attempts.to_string(),
                                ]
                            })
                            .collect();
                        ui.print_table(
                            &["LEASE ID", "AGENT", "SECRETS", "STATUS", "USES", "DENIED"],
                            &rows,
                        );
                    }
                }
                LeaseAction::Revoke { lease_id, reason } => {
                    let confirmed = ui.confirm_destructive(
                    &format!("revoke capability lease '{lease_id}'"),
                    &[
                        format!("Lease '{lease_id}' will immediately stop authorizing credential swaps"),
                        "Reversible with 'pellicle undo' if revoked by mistake".to_string(),
                    ],
                )?;
                    if !confirmed {
                        if !ui.dry_run {
                            ui.info("Cancelled. Lease remains unchanged.");
                        }
                        return Ok(());
                    }
                    let lease = vault
                        .revoke_lease(&lease_id, reason)
                        .await
                        .map_err(CliError::from_vault_error)?;
                    if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                        ui.print_structured(&lease)?;
                    } else {
                        ui.success(&format!(
                            "Revoked lease {}. (Run {} to restore.)",
                            ui.bold(&lease.lease_id),
                            ui.cyan("pellicle undo")
                        ));
                    }
                }
            }
        }
        Commands::Undo { purge } => {
            if purge {
                if ui.dry_run {
                    ui.info(&format!(
                        "{} Would purge retained undo history.",
                        ui.cyan("[dry-run]")
                    ));
                    return Ok(());
                }
                let purged = vault
                    .purge_undo()
                    .await
                    .map_err(CliError::from_vault_error)?;
                ui.success(&format!("Purged {purged} retained undo entr(ies)."));
                return Ok(());
            }
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would revert the most recent reversible vault action.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            let res = vault
                .undo_last_action()
                .await
                .map_err(CliError::from_vault_error)?;
            if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                ui.print_structured(&res)?;
            } else {
                ui.success(&res.detail);
            }
        }
        Commands::Audit { limit } => {
            let events = vault
                .list_audit(limit)
                .await
                .map_err(CliError::from_vault_error)?;
            if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                ui.print_structured(&events)?;
            } else if events.is_empty() {
                ui.info("No audit events recorded yet.");
            } else {
                let rows: Vec<Vec<String>> = events
                    .iter()
                    .map(|e| {
                        let kind = match e.kind {
                            AuditEventKind::SecretInjected | AuditEventKind::LeaseIssued => {
                                ui.green(&format!("{:?}", e.kind))
                            }
                            AuditEventKind::HostPinMismatchBlockedOrDummy
                            | AuditEventKind::McpPinMismatchBlockedOrDummy
                            | AuditEventKind::DomainFrontingRejected
                            | AuditEventKind::LeaseDenied
                            | AuditEventKind::LeaseRevoked => ui.yellow(&format!("{:?}", e.kind)),
                            _ => format!("{:?}", e.kind),
                        };
                        vec![
                            e.timestamp.to_string(),
                            kind,
                            e.secret_id.clone().unwrap_or_else(|| "-".into()),
                            e.destination.clone(),
                            e.detail.clone(),
                        ]
                    })
                    .collect();
                ui.print_table(&["TIME", "EVENT", "SECRET", "DESTINATION", "DETAIL"], &rows);
            }
        }
        Commands::Proxy {
            listen,
            ca_cert,
            ca_key,
            lease_token,
            lease_token_file,
            exfil_mode,
            lease_failure_mode,
            proxy_auth_token,
            allowed_client_ips,
            allowed_destinations,
            allow_private_ips,
        } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would start the MITM proxy on {}. No files changed, nothing bound.",
                    ui.cyan("[dry-run]"),
                    listen.as_deref().unwrap_or(&paths.default_listen)
                ));
                return Ok(());
            }
            let lease_token = resolve_lease_token(lease_token, lease_token_file)?;
            let listen_addr = listen.unwrap_or(paths.default_listen.clone());
            let ca_cert_path = ca_cert.unwrap_or(paths.ca_cert.clone());
            let ca_key_path = ca_key.unwrap_or(paths.ca_key.clone());
            let ca = load_ca(&ca_cert_path, &ca_key_path)?;
            let listener = TcpListener::bind(&listen_addr).await.map_err(|e| {
                CliError::network(format!("Could not bind MITM proxy on '{listen_addr}': {e}"))
                    .with_hint("Try another port with --listen 127.0.0.1:8801.")
            })?;
            ui.success(&format!(
                "Pellicle MITM proxy listening on {}",
                ui.cyan(&format!("http://{listen_addr}"))
            ));
            ui.info(&format!(
                "  Point agent traffic with: {}",
                ui.cyan(&format!(
                    "HTTPS_PROXY=http://{listen_addr} SSL_CERT_FILE={}",
                    ca_cert_path.display()
                ))
            ));
            if lease_token.is_none() {
                ui.warn("No --lease-token set; clients must supply x-pellicle-lease or Proxy-Authorization.");
            }
            ui.info(&ui.dim("Press Ctrl+C to stop gracefully."));
            tokio::select! {
                res = start_mitm_proxy(
                    listener,
                    vault,
                    ca,
                    ProxyConfig {
                        default_lease_token: lease_token,
                        exfil_mode: exfil_mode.map(ExfilMode::from).unwrap_or(paths.exfil_mode),
                        lease_failure_mode: lease_failure_mode
                            .map(LeaseFailureMode::from)
                            .unwrap_or(paths.lease_failure_mode),
                        upstream_ca_pem: None,
                        client_auth_token: proxy_auth_token,
                        allowed_client_ips: allowed_client_ips
                            .iter()
                            .map(|raw| {
                                raw.parse::<std::net::IpAddr>().map_err(|_| {
                                    CliError::usage(format!(
                                        "Invalid --allowed-client-ip value '{raw}'."
                                    ))
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                        allowed_destinations,
                        allow_private_ips,
                    },
                ) => {
                    res.map_err(|e| CliError::runtime(format!("Proxy error: {e}")))?;
                }
                _ = tokio::signal::ctrl_c() => {
                    ui.info("\nShutting down Pellicle proxy gracefully.");
                    std::process::exit(130);
                }
            }
        }
        Commands::McpWrap {
            server_id,
            lease_token,
            lease_token_file,
            exfil_mode,
            lease_failure_mode,
            http_proxy,
            ca_cert_path,
            pass_env,
            command_hash,
            command,
        } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would wrap MCP server '{server_id}' running: {}. Nothing spawned.",
                    ui.cyan("[dry-run]"),
                    command.join(" ")
                ));
                return Ok(());
            }
            let lease_token = resolve_lease_token(lease_token, lease_token_file)?;
            let cmd = command[0].clone();
            let args = command[1..].to_vec();
            let proxy_env = http_proxy.as_deref().map(|p| (p, ca_cert_path.as_deref()));
            tokio::select! {
                res = run_stdio_mcp_wrapper(
                    vault,
                    McpInterceptorConfig {
                        server_id,
                        lease_token,
                        exfil_mode: exfil_mode.map(ExfilMode::from).unwrap_or(paths.exfil_mode),
                        lease_failure_mode: lease_failure_mode
                            .map(LeaseFailureMode::from)
                            .unwrap_or(paths.lease_failure_mode),
                        pass_env,
                        command_hash,
                        ..Default::default()
                    },
                    &cmd,
                    &args,
                    proxy_env,
                ) => {
                    let code = res.map_err(|e| CliError::runtime(format!("MCP wrapper error: {e}")))?;
                    std::process::exit(code);
                }
                _ = tokio::signal::ctrl_c() => {
                    ui.info("\nStopping MCP wrapper gracefully.");
                    std::process::exit(130);
                }
            }
        }
        Commands::McpHttp {
            listen,
            server_id,
            upstream,
            lease_token,
            lease_token_file,
            exfil_mode,
            lease_failure_mode,
            proxy_auth_token,
            allowed_origins,
        } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would start the MCP HTTP interceptor on {listen} -> {upstream}. Nothing bound.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            let lease_token = resolve_lease_token(lease_token, lease_token_file)?;
            let listener = TcpListener::bind(&listen).await.map_err(|e| {
                CliError::network(format!("Could not bind MCP HTTP proxy on '{listen}': {e}"))
            })?;
            ui.success(&format!(
                "Pellicle MCP HTTP interceptor listening on {} -> {}",
                ui.cyan(&listen),
                upstream
            ));
            ui.info(&ui.dim("Press Ctrl+C to stop gracefully."));
            tokio::select! {
                res = start_http_mcp_proxy(
                    listener,
                    vault,
                    McpInterceptorConfig {
                        server_id,
                        lease_token,
                        exfil_mode: exfil_mode.map(ExfilMode::from).unwrap_or(paths.exfil_mode),
                        lease_failure_mode: lease_failure_mode
                            .map(LeaseFailureMode::from)
                            .unwrap_or(paths.lease_failure_mode),
                        client_auth_token: proxy_auth_token,
                        allowed_origins,
                        ..Default::default()
                    },
                    &upstream,
                    None,
                ) => {
                    res.map_err(|e| CliError::runtime(format!("MCP HTTP proxy error: {e}")))?;
                }
                _ = tokio::signal::ctrl_c() => {
                    ui.info("\nShutting down MCP HTTP interceptor gracefully.");
                    std::process::exit(130);
                }
            }
        }
        Commands::Run {
            secrets,
            ttl_secs,
            max_uses,
            agent,
            no_ca_env,
            exfil_mode,
            lease_failure_mode,
            pass_env,
            allow_private_ips,
            command,
        } => {
            runtime::run_with_pellicle(
                vault,
                &paths.ca_cert,
                &paths.ca_key,
                ui,
                runtime::RunOptions {
                    secrets,
                    ttl_secs,
                    max_uses,
                    agent,
                    no_ca_env,
                    exfil_mode: exfil_mode.map(ExfilMode::from).unwrap_or(paths.exfil_mode),
                    lease_failure_mode: lease_failure_mode
                        .map(LeaseFailureMode::from)
                        .unwrap_or(paths.lease_failure_mode),
                    pass_env,
                    allow_private_ips,
                    command,
                },
            )
            .await?;
            return Ok(());
        }
        Commands::Sandbox {
            secrets,
            ttl_secs,
            agent,
            no_ca_env,
            dns,
            keep,
            pass_env,
            allow_private_ips,
            exfil_mode,
            lease_failure_mode,
            command,
        } => {
            runtime::run_sandbox(
                vault,
                &paths.ca_cert,
                &paths.ca_key,
                ui,
                runtime::SandboxOptions {
                    secrets,
                    ttl_secs,
                    agent,
                    no_ca_env,
                    dns,
                    keep,
                    pass_env,
                    allow_private_ips,
                    exfil_mode: exfil_mode.map(ExfilMode::from).unwrap_or(paths.exfil_mode),
                    lease_failure_mode: lease_failure_mode
                        .map(LeaseFailureMode::from)
                        .unwrap_or(paths.lease_failure_mode),
                    command,
                },
            )
            .await?;
            return Ok(());
        }
        Commands::Completions { .. }
        | Commands::Config { .. }
        | Commands::Profile { .. }
        | Commands::Alias { .. }
        | Commands::Tutorial
        | Commands::Quickstart
        | Commands::Doctor { .. }
        | Commands::Init { .. }
        | Commands::Vaultd { .. }
        | Commands::Trust { .. }
        | Commands::McpInstall { .. }
        | Commands::McpUninstall { .. }
        | Commands::McpHash { .. } => unreachable!(),
    }

    Ok(())
}

fn show_welcome(ui: &Ui, profile: &str, paths: &EffectivePaths) {
    let initialized = paths.vault.exists() && paths.key_file.exists();
    safe_println(&format!(
        "\n{}: credential proxy & MCP interceptor\n",
        ui.bold("Pellicle")
    ));
    safe_println(&format!("  Profile: {}", ui.cyan(profile)));
    safe_println(&format!(
        "  Vault:   {} ({})",
        paths.vault.display(),
        if initialized {
            ui.green("ready")
        } else {
            ui.yellow("not initialized")
        }
    ));
    safe_println("");
    if !initialized {
        safe_println("  Get started:");
        safe_println(&format!(
            "    {}  Guided interactive setup",
            ui.cyan("pellicle quickstart")
        ));
        safe_println(&format!(
            "    {}    Hands-on walkthrough",
            ui.cyan("pellicle tutorial")
        ));
    } else {
        safe_println("  Common commands:");
        safe_println(&format!(
            "    {}       Add a host-pinned secret",
            ui.cyan("pellicle secret add")
        ));
        safe_println(&format!(
            "    {}              Export fake placeholder .env",
            ui.cyan("pellicle env")
        ));
        safe_println(&format!(
            "    {}      Issue a revocable lease",
            ui.cyan("pellicle lease issue")
        ));
        safe_println(&format!(
            "    {}            Start local MITM proxy",
            ui.cyan("pellicle proxy")
        ));
    }
    safe_println(&format!(
        "\n  Run {} for all commands and options.\n",
        ui.dim("pellicle --help")
    ));
}

fn run_init(
    cli: &Cli,
    paths: &EffectivePaths,
    ca_dir: &Path,
    force: bool,
    ui: &Ui,
) -> Result<(), CliError> {
    let ca_cert = ca_dir.join("ca.crt");
    let ca_key = ca_dir.join("ca.key");
    if ui.dry_run {
        ui.info(&format!(
            "{} Would initialize vault at {}, key at {}, and CA in {}",
            ui.cyan("[dry-run]"),
            paths.vault.display(),
            paths.key_file.display(),
            ca_dir.display()
        ));
        return Ok(());
    }
    // Regenerating the CA overwrites an existing cert or key, so it
    // always needs confirmation (or --yes): with --force, and also
    // when only one half of the pair exists and init would replace
    // the other half to make a matching pair.
    let ca_pair_complete = ca_cert.exists() && ca_key.exists();
    if (ca_cert.exists() || ca_key.exists()) && (force || !ca_pair_complete) {
        let ok = ui.confirm_destructive(
            "regenerate the local MITM Root CA",
            &[
                format!(
                    "Existing {} and {} will be overwritten",
                    ca_cert.display(),
                    ca_key.display()
                ),
                "Agents using the old ca.crt must receive the new public cert".to_string(),
            ],
        )?;
        if !ok {
            ui.info("Cancelled. Existing Root CA kept.");
            return Ok(());
        }
    }

    let sp = ui.spinner("Initializing encrypted vault and Root CA...");
    let key =
        load_or_create_master_key(&cli.master_key, &paths.key_file, true, Some(&paths.vault))?;
    let _vault =
        LocalVault::open_or_create(&paths.vault, key).map_err(CliError::from_vault_error)?;
    ensure_private_dir(ca_dir)
        .map_err(|e| CliError::runtime(format!("Failed creating CA directory: {e}")))?;

    let mut ca_fingerprint: Option<String> = None;
    if force || !ca_pair_complete {
        let ca = CertificateAuthority::generate()
            .map_err(|e| CliError::runtime(format!("Failed generating Root CA: {e}")))?;
        ca_fingerprint = Some(ca.fingerprint());
        if !ca_cert.exists() && !ca_key.exists() {
            // Fresh pair: O_EXCL creation so a planted file or
            // symlink at either path is never overwritten.
            write_file_exclusive(&ca_cert, ca.cert_pem().as_bytes(), 0o644)
                .map_err(|e| CliError::runtime(format!("Failed writing CA cert: {e}")))?;
            write_private_file_exclusive(&ca_key, ca.key_pem().as_bytes())
                .map_err(|e| CliError::runtime(format!("Failed writing CA key: {e}")))?;
        } else {
            write_state_file_atomic(&ca_cert, ca.cert_pem().as_bytes(), 0o644)
                .map_err(|e| CliError::runtime(format!("Failed writing CA cert: {e}")))?;
            write_private_file(&ca_key, ca.key_pem().as_bytes())
                .map_err(|e| CliError::runtime(format!("Failed writing CA key: {e}")))?;
        }
    } else if let Ok(pem) = fs::read_to_string(&ca_cert) {
        ca_fingerprint = cert_fingerprint_pem(&pem);
    }
    sp.finish();

    ui.success(&format!(
        "Vault ready at {}",
        ui.cyan(&paths.vault.display().to_string())
    ));
    ui.success(&format!(
        "Public Root CA ready at {}",
        ui.cyan(&ca_cert.display().to_string())
    ));
    if let Some(fingerprint) = ca_fingerprint {
        ui.info(&format!(
            "  CA SHA-256 fingerprint: {}",
            ui.cyan(&fingerprint)
        ));
        ui.info("  Compare this fingerprint out of band before trusting the CA anywhere.");
    }
    ui.info(&format!(
        "  Next: add your first secret with {}",
        ui.cyan("pellicle secret add")
    ));
    Ok(())
}

async fn run_quickstart(
    cfg: &mut PellicleConfig,
    cfg_path: &Path,
    ui: &Ui,
) -> Result<(), CliError> {
    if ui.non_interactive {
        return Err(CliError::usage("quickstart is an interactive setup wizard.")
            .with_hint("Use 'pellicle init', 'pellicle secret add', and 'pellicle lease issue' in scripts."));
    }
    safe_println(&format!(
        "\n{}: guided setup\n",
        ui.bold("Welcome to Pellicle")
    ));

    let choice = ui.prompt_select(
        "Which profile would you like to configure?",
        &[
            ("Development", "Local encrypted vault (.pellicle/vault.enc) + local CA"),
            ("Production", "Dedicated .pellicle/prod.vault + strict profile"),
            ("Remote vaultd worker", "Point to a remote pellicle-vaultd (no vault on worker box; the real trust boundary)"),
        ],
        0,
    )?;

    let (profile_name, mut profile_cfg) = match choice {
        1 => (
            "production".to_string(),
            ProfileConfig {
                vault: Some(".pellicle/prod.vault.enc".into()),
                key_file: Some(".pellicle/prod.master.key".into()),
                ca_cert: Some(".pellicle/ca.crt".into()),
                ca_key: Some(".pellicle/ca.key".into()),
                listen: Some("127.0.0.1:8800".into()),
                ..Default::default()
            },
        ),
        2 => {
            let url =
                ui.prompt_text("Remote pellicle-vaultd URL", Some("https://127.0.0.1:8900"))?;
            let ca = ui.prompt_text(
                "Optional vaultd CA PEM path (leave blank if system-trusted)",
                Some(""),
            )?;
            (
                "isolated".to_string(),
                ProfileConfig {
                    remote_vault: Some(url),
                    vault_ca: if ca.is_empty() { None } else { Some(ca) },
                    ca_cert: Some(".pellicle/ca.crt".into()),
                    ca_key: Some(".pellicle/ca.key".into()),
                    listen: Some("127.0.0.1:8800".into()),
                    ..Default::default()
                },
            )
        }
        _ => (
            "default".to_string(),
            ProfileConfig {
                vault: Some(".pellicle/vault.enc".into()),
                key_file: Some(".pellicle/master.key".into()),
                ca_cert: Some(".pellicle/ca.crt".into()),
                ca_key: Some(".pellicle/ca.key".into()),
                listen: Some("127.0.0.1:8800".into()),
                ..Default::default()
            },
        ),
    };

    if ui.dry_run {
        ui.info(&format!(
            "{} Would save profile '{}' to {} and initialize vault.",
            ui.cyan("[dry-run]"),
            profile_name,
            cfg_path.display()
        ));
        return Ok(());
    }

    cfg.active_profile = profile_name.clone();
    cfg.profiles
        .insert(profile_name.clone(), profile_cfg.clone());
    save_config(cfg_path, cfg)
        .map_err(|e| CliError::runtime(format!("Failed saving config: {e}")))?;
    ui.success(&format!(
        "Saved profile '{}' in {}",
        ui.bold(&profile_name),
        ui.cyan(&cfg_path.display().to_string())
    ));

    if profile_cfg.remote_vault.is_none() {
        let vault_path = PathBuf::from(
            profile_cfg
                .vault
                .take()
                .unwrap_or_else(|| ".pellicle/vault.enc".into()),
        );
        let key_path = PathBuf::from(
            profile_cfg
                .key_file
                .take()
                .unwrap_or_else(|| ".pellicle/master.key".into()),
        );
        let key = load_or_create_master_key(&None, &key_path, true, Some(&vault_path))?;
        let vault =
            LocalVault::open_or_create(&vault_path, key).map_err(CliError::from_vault_error)?;

        let ca_dir = PathBuf::from(".pellicle");
        ensure_private_dir(&ca_dir)
            .map_err(|e| CliError::runtime(format!("Create .pellicle dir failed: {e}")))?;
        let ca_crt = ca_dir.join("ca.crt");
        let ca_key = ca_dir.join("ca.key");
        if ca_crt.exists() != ca_key.exists() {
            let ok = ui.confirm_destructive(
                "regenerate the local MITM Root CA",
                &[format!(
                    "Only one of {} / {} exists; regenerating overwrites it to make a matching pair",
                    ca_crt.display(),
                    ca_key.display()
                )],
            )?;
            if !ok {
                ui.info("Cancelled. Existing Root CA file kept; vault profile was saved.");
                return Ok(());
            }
        }
        let mut ca_fingerprint: Option<String> = None;
        if !ca_crt.exists() || !ca_key.exists() {
            let ca = CertificateAuthority::generate()
                .map_err(|e| CliError::runtime(format!("Generate CA failed: {e}")))?;
            ca_fingerprint = Some(ca.fingerprint());
            if !ca_crt.exists() && !ca_key.exists() {
                write_file_exclusive(&ca_crt, ca.cert_pem().as_bytes(), 0o644)
                    .map_err(|e| CliError::runtime(format!("Write ca.crt failed: {e}")))?;
                write_private_file_exclusive(&ca_key, ca.key_pem().as_bytes())
                    .map_err(|e| CliError::runtime(format!("Write ca.key failed: {e}")))?;
            } else {
                write_state_file_atomic(&ca_crt, ca.cert_pem().as_bytes(), 0o644)
                    .map_err(|e| CliError::runtime(format!("Write ca.crt failed: {e}")))?;
                write_private_file(&ca_key, ca.key_pem().as_bytes())
                    .map_err(|e| CliError::runtime(format!("Write ca.key failed: {e}")))?;
            }
        } else if let Ok(pem) = fs::read_to_string(&ca_crt) {
            ca_fingerprint = cert_fingerprint_pem(&pem);
        }
        ui.success("Vault and local Root CA ready.");
        if let Some(fingerprint) = ca_fingerprint {
            ui.info(&format!(
                "  CA SHA-256 fingerprint: {}",
                ui.cyan(&fingerprint)
            ));
        }

        let add_now = ui.prompt_text("Register a first secret now? [y/N]", Some("n"))?;
        if matches!(add_now.to_ascii_lowercase().as_str(), "y" | "yes") {
            let id = ui.prompt_text("Secret ID", Some("openai"))?;
            let env_var = ui.prompt_text("Env var", Some("OPENAI_API_KEY"))?;
            let secret = ui.prompt_secret("Real secret (hidden)")?;
            let pin = ui.prompt_text("Pinned host[:port]", Some("api.openai.com:443"))?;
            let host_pin = parse_host_pin(&pin)?;
            let meta = vault
                .register_secret(RegisterSecretInput {
                    id: id.clone(),
                    env_var,
                    real_secret: secret,
                    placeholder: None,
                    pinned_hosts: vec![host_pin],
                    pinned_mcp_servers: vec![],
                    replace: false,
                })
                .await
                .map_err(CliError::from_vault_error)?;
            let lease = vault
                .issue_lease(IssueLeaseInput {
                    agent_id: "quickstart-agent".into(),
                    secret_ids: vec![id],
                    allowed_hosts: vec![],
                    allowed_mcp_tools: None,
                    ttl_secs: 3600,
                    max_uses: Some(100),
                    allow_wildcard_secrets: false,
                })
                .await
                .map_err(CliError::from_vault_error)?;

            let env_map = vault
                .render_placeholder_env()
                .await
                .map_err(CliError::from_vault_error)?;
            let mut env_txt = String::from("# Pellicle placeholder .env\n");
            for (k, v) in env_map {
                env_txt.push_str(&format!("{k}={v}\n"));
            }
            write_state_file_atomic(Path::new(".env.agent"), env_txt.as_bytes(), 0o600)
                .map_err(|e| CliError::runtime(format!("Write .env.agent failed: {e}")))?;

            ui.success(&format!(
                "Registered placeholder {} and wrote .env.agent",
                ui.cyan(&meta.placeholder)
            ));
            ui.info(&format!(
                "  Start proxy with: {}",
                ui.cyan(&format!(
                    "pellicle proxy --lease-token {}",
                    lease.lease_token
                ))
            ));
        }
    }

    ui.success("You're ready to go.");
    Ok(())
}

async fn run_tutorial(ui: &Ui) -> Result<(), CliError> {
    safe_println(&format!(
        "\n{}: interactive walkthrough\n",
        ui.bold("Pellicle Tutorial")
    ));
    safe_println("  This runs entirely in memory: no files or network sockets are touched.\n");

    let vault = LocalVault::in_memory();
    let real = "sk-live-DEMO-SECRET-999";
    let meta = vault
        .register_secret(RegisterSecretInput {
            id: "openai".into(),
            env_var: "OPENAI_API_KEY".into(),
            real_secret: real.into(),
            placeholder: None,
            pinned_hosts: vec![HostPin::exact("api.openai.com").with_port(443)],
            pinned_mcp_servers: vec![],
            replace: false,
        })
        .await
        .map_err(CliError::from_vault_error)?;
    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: "demo-agent".into(),
            secret_ids: vec!["openai".into()],
            allowed_hosts: vec![],
            allowed_mcp_tools: None,
            ttl_secs: 300,
            max_uses: Some(5),
            allow_wildcard_secrets: false,
        })
        .await
        .map_err(CliError::from_vault_error)?;

    ui.info(&format!(
        "  1. Your agent's .env sees ONLY: OPENAI_API_KEY={}",
        ui.cyan(&meta.placeholder)
    ));
    if ui.is_tty_in() {
        let _ = ui.prompt_text(
            "Press Enter to simulate a valid request to api.openai.com",
            Some(""),
        );
    }

    let ok_dec = vault
        .resolve_and_authorize(ResolveRequest {
            placeholders: vec![meta.placeholder.clone()],
            target: TargetContext::Http {
                host: "api.openai.com".into(),
                port: 443,
                method: "POST".into(),
                path: "/v1/chat/completions".into(),
                cleartext: false,
            },
            lease_token: Some(lease.lease_token.clone()),
        })
        .await
        .map_err(CliError::from_vault_error)?;
    ui.success(&format!(
        "2. Pinned host match (api.openai.com:443) + valid lease -> {} swap authorized on wire.",
        ok_dec.swaps.len()
    ));

    if ui.is_tty_in() {
        let _ = ui.prompt_text(
            "Press Enter to simulate prompt-injected exfil to evil.attacker.com",
            Some(""),
        );
    }
    let exfil_dec = vault
        .resolve_and_authorize(ResolveRequest {
            placeholders: vec![meta.placeholder.clone()],
            target: TargetContext::Http {
                host: "evil.attacker.com".into(),
                port: 443,
                method: "POST".into(),
                path: "/steal".into(),
                cleartext: false,
            },
            lease_token: Some(lease.lease_token.clone()),
        })
        .await
        .map_err(CliError::from_vault_error)?;
    ui.success(&format!(
        "3. Unpinned host rejected ({} swaps) -> attacker only receives dummy '{}'.",
        exfil_dec.swaps.len(),
        meta.placeholder
    ));

    vault
        .revoke_lease(&lease.lease_id, Some("tutorial end".into()))
        .await
        .map_err(CliError::from_vault_error)?;
    let after_revoke = vault
        .resolve_and_authorize(ResolveRequest {
            placeholders: vec![meta.placeholder.clone()],
            target: TargetContext::Http {
                host: "api.openai.com".into(),
                port: 443,
                method: "POST".into(),
                path: "/v1/chat/completions".into(),
                cleartext: false,
            },
            lease_token: Some(lease.lease_token.clone()),
        })
        .await
        .map_err(CliError::from_vault_error)?;
    ui.success(&format!(
        "4. Lease revoked live -> subsequent api.openai.com call denied ({:?}).\n",
        after_revoke.denied.first().map(|d| &d.reason)
    ));
    Ok(())
}

async fn run_doctor(
    cli: &Cli,
    paths: &EffectivePaths,
    cfg_path: &Path,
    ca_cert_opt: Option<PathBuf>,
    ca_key_opt: Option<PathBuf>,
    profile: &str,
    ui: &Ui,
) -> Result<(), CliError> {
    let sp = ui.spinner("Running Pellicle health diagnostics...");
    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut ok_all = true;

    let ca_cert = ca_cert_opt.unwrap_or_else(|| paths.ca_cert.clone());
    let ca_key = ca_key_opt.unwrap_or_else(|| paths.ca_key.clone());
    // Permission checks run before opening the vault: opening
    // tightens modes, and doctor must report the modes it found,
    // not the modes it fixed.
    // Permission checks: state directory 0700, key files 0600.
    // Doctor actually stats the files; a permissive mode is a fail,
    // not a shrug, because other local users could read key material.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm_check = |name: &str,
                          path: &Path,
                          forbidden: u32,
                          want: &str,
                          checks: &mut Vec<serde_json::Value>,
                          ok_all: &mut bool| {
            match fs::metadata(path) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & forbidden != 0 {
                        *ok_all = false;
                        checks.push(json!({
                            "check": name,
                            "status": "fail",
                            "detail": format!("{} has mode {mode:o}, want {want}: chmod {want} {}", path.display(), path.display())
                        }));
                    } else {
                        checks.push(json!({
                            "check": name,
                            "status": "ok",
                            "detail": format!("{} mode {mode:o}", path.display())
                        }));
                    }
                }
                Err(_) => {
                    checks.push(json!({
                        "check": name,
                        "status": "warn",
                        "detail": format!("{} not present", path.display())
                    }));
                }
            }
        };
        let mut dirs: Vec<PathBuf> = Vec::new();
        for file in [&paths.vault, &paths.key_file, &ca_key] {
            if let Some(parent) = file.parent() {
                if !parent.as_os_str().is_empty() && !dirs.contains(&parent.to_path_buf()) {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
        for dir in &dirs {
            perm_check(
                "state_dir_permissions",
                dir,
                0o077,
                "700",
                &mut checks,
                &mut ok_all,
            );
        }
        if paths.remote_vault.is_none() {
            perm_check(
                "vault_permissions",
                &paths.vault,
                0o077,
                "600",
                &mut checks,
                &mut ok_all,
            );
            if cli.master_key.is_none() {
                perm_check(
                    "master_key_permissions",
                    &paths.key_file,
                    0o077,
                    "600",
                    &mut checks,
                    &mut ok_all,
                );
            }
        }
        perm_check(
            "ca_key_permissions",
            &ca_key,
            0o077,
            "600",
            &mut checks,
            &mut ok_all,
        );
        perm_check(
            "ca_cert_permissions",
            &ca_cert,
            0o022,
            "644",
            &mut checks,
            &mut ok_all,
        );
        if cfg_path.exists() {
            perm_check(
                "config_permissions",
                cfg_path,
                0o077,
                "600",
                &mut checks,
                &mut ok_all,
            );
        }
        if paths.remote_vault.is_none()
            && cli.master_key.is_none()
            && same_directory(&paths.key_file, &paths.vault)
        {
            checks.push(json!({
                "check": "master_key_placement",
                "status": "warn",
                "detail": "master key sits beside the vault it decrypts; local mode protects against accidental leakage, not a hostile same-user process"
            }));
        }
    }

    if paths.remote_vault.is_some() {
        match open_backend(cli, paths, ui) {
            // health_check works with a proxy-scoped token: no admin
            // endpoint, no audit read required.
            Ok(v) => match v.health_check().await {
                Ok(role) => checks.push(json!({"check": "remote_vault", "status": "ok", "detail": format!("{} (token role: {role})", paths.remote_vault.as_deref().unwrap_or(""))})),
                Err(e) => {
                    ok_all = false;
                    checks.push(json!({"check": "remote_vault", "status": "warn", "detail": e.to_string()}));
                }
            },
            Err(e) => {
                ok_all = false;
                checks.push(json!({"check": "remote_vault", "status": "fail", "detail": e.message}));
            }
        }
    } else {
        let key_ok = paths.key_file.exists() || cli.master_key.is_some();
        let vault_ok = paths.vault.exists();
        if key_ok && vault_ok {
            match open_backend(cli, paths, ui) {
                Ok(v) => {
                    let sec_count = v.list_secrets().await.map(|s| s.len()).unwrap_or(0);
                    let lease_count = v.list_leases().await.map(|l| l.len()).unwrap_or(0);
                    checks.push(json!({
                        "check": "vault_decryption",
                        "status": "ok",
                        "detail": format!("{} secret(s), {} lease(s)", sec_count, lease_count)
                    }));
                }
                Err(e) => {
                    ok_all = false;
                    checks.push(
                        json!({"check": "vault_decryption", "status": "fail", "detail": e.message}),
                    );
                }
            }
        } else {
            ok_all = false;
            checks.push(json!({
                "check": "vault_files",
                "status": "fail",
                "detail": format!("missing {} or {}", paths.vault.display(), paths.key_file.display())
            }));
        }
    }

    if let Ok(pem) = fs::read_to_string(&ca_cert) {
        if let Some(fingerprint) = cert_fingerprint_pem(&pem) {
            checks.push(json!({
                "check": "ca_fingerprint_sha256",
                "status": "ok",
                "detail": fingerprint
            }));
        }
    }
    let ca_ok = ca_cert.exists() && ca_key.exists();
    if ca_ok {
        match load_ca(&ca_cert, &ca_key) {
            Ok(_) => checks.push(json!({"check": "mitm_root_ca", "status": "ok", "detail": ca_cert.display().to_string()})),
            Err(e) => {
                ok_all = false;
                checks.push(json!({"check": "mitm_root_ca", "status": "fail", "detail": e.message}));
            }
        }
    } else {
        ok_all = false;
        checks.push(json!({"check": "mitm_root_ca", "status": "warn", "detail": "CA files not generated yet (run 'pellicle init')"}));
    }

    sp.finish();

    if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
        ui.print_structured(&json!({
            "profile": profile,
            "healthy": ok_all,
            "checks": checks
        }))?;
    } else {
        ui.info(&format!("Diagnostics for profile {}:", ui.bold(profile)));
        let rows: Vec<Vec<String>> = checks
            .iter()
            .map(|c| {
                let st = c["status"].as_str().unwrap_or("fail");
                let badge = match st {
                    "ok" => ui.green("OK"),
                    "warn" => ui.yellow("WARN"),
                    _ => ui.red_err("FAIL"),
                };
                vec![
                    c["check"].as_str().unwrap_or("").to_string(),
                    badge,
                    c["detail"].as_str().unwrap_or("").to_string(),
                ]
            })
            .collect();
        ui.print_table(&["CHECK", "STATUS", "DETAIL"], &rows);
        if !ok_all {
            ui.info(&format!(
                "\n  Fix missing setup with: {}",
                ui.cyan("pellicle quickstart")
            ));
        }
    }
    Ok(())
}

fn handle_profile(
    action: ProfileAction,
    cfg: &mut PellicleConfig,
    cfg_path: &Path,
    active_profile: &str,
    ui: &Ui,
) -> Result<(), CliError> {
    match action {
        ProfileAction::List => {
            if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                ui.print_structured(&json!({
                    "active": active_profile,
                    "profiles": cfg.profiles
                }))?;
            } else {
                let rows: Vec<Vec<String>> = cfg
                    .profiles
                    .iter()
                    .map(|(name, p)| {
                        let mark = if name == active_profile {
                            ui.green("* active")
                        } else {
                            String::new()
                        };
                        let target = p
                            .remote_vault
                            .clone()
                            .or_else(|| p.vault.clone())
                            .unwrap_or_else(|| "-".into());
                        vec![ui.bold(name), mark, target]
                    })
                    .collect();
                ui.print_table(&["PROFILE", "STATE", "VAULT TARGET"], &rows);
            }
        }
        ProfileAction::Show => {
            let prof = cfg
                .profiles
                .get(active_profile)
                .cloned()
                .unwrap_or_default();
            ui.print_structured(&json!({
                "active_profile": active_profile,
                "config_file": cfg_path.display().to_string(),
                "profile": prof
            }))?;
        }
        ProfileAction::Use { name } => {
            if !cfg.profiles.contains_key(&name) {
                return Err(CliError::usage(format!("Profile '{name}' does not exist."))
                    .with_hint(
                        "Run 'pellicle profile list' or create it with 'pellicle profile create'.",
                    ));
            }
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would switch active profile to '{name}'.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            cfg.active_profile = name.clone();
            save_config(cfg_path, cfg)
                .map_err(|e| CliError::runtime(format!("Save config failed: {e}")))?;
            ui.success(&format!("Switched active profile to {}", ui.bold(&name)));
        }
        ProfileAction::Create {
            name,
            profile_vault,
            profile_key_file,
            profile_remote_vault,
            profile_listen,
        } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would create profile '{name}'.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            cfg.profiles.insert(
                name.clone(),
                ProfileConfig {
                    vault: profile_vault,
                    key_file: profile_key_file,
                    remote_vault: profile_remote_vault,
                    listen: profile_listen,
                    ..Default::default()
                },
            );
            save_config(cfg_path, cfg)
                .map_err(|e| CliError::runtime(format!("Save config failed: {e}")))?;
            ui.success(&format!(
                "Created profile {}. Activate with: {}",
                ui.bold(&name),
                ui.cyan(&format!("pellicle profile use {name}"))
            ));
        }
    }
    Ok(())
}

fn handle_alias(
    action: AliasAction,
    cfg: &mut PellicleConfig,
    cfg_path: &Path,
    ui: &Ui,
) -> Result<(), CliError> {
    match action {
        AliasAction::List => {
            if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
                ui.print_structured(&cfg.aliases)?;
            } else if cfg.aliases.is_empty() {
                ui.info("No custom aliases defined.");
                ui.info(&format!(
                    "  Try: {}",
                    ui.cyan("pellicle alias set dev-proxy proxy --listen 127.0.0.1:8800")
                ));
            } else {
                let rows: Vec<Vec<String>> = cfg
                    .aliases
                    .iter()
                    .map(|(k, v)| vec![ui.bold(k), v.join(" ")])
                    .collect();
                ui.print_table(&["ALIAS", "EXPANSION"], &rows);
            }
        }
        AliasAction::Set { name, command } => {
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would set alias '{}' -> '{}'",
                    ui.cyan("[dry-run]"),
                    name,
                    command.join(" ")
                ));
                return Ok(());
            }
            cfg.aliases.insert(name.clone(), command.clone());
            save_config(cfg_path, cfg)
                .map_err(|e| CliError::runtime(format!("Save config failed: {e}")))?;
            ui.success(&format!(
                "Saved alias {} -> {}",
                ui.bold(&name),
                ui.cyan(&command.join(" "))
            ));
        }
        AliasAction::Remove { name } => {
            if cfg.aliases.remove(&name).is_none() {
                return Err(CliError::usage(format!("Alias '{name}' not found."))
                    .with_hint("Run 'pellicle alias list' to view defined aliases."));
            }
            if ui.dry_run {
                ui.info(&format!(
                    "{} Would remove alias '{name}'. No files changed.",
                    ui.cyan("[dry-run]")
                ));
                return Ok(());
            }
            save_config(cfg_path, cfg)
                .map_err(|e| CliError::runtime(format!("Save config failed: {e}")))?;
            ui.success(&format!("Removed alias '{name}'."));
        }
    }
    Ok(())
}
