//! `pellicle run` and `pellicle trust`: one-shot orchestration of the
//! placeholder env, MITM proxy, scoped lease and CA trust matrix.
//! `pellicle sandbox` is egress shaping only: a network namespace
//! whose TCP egress is transparently proxied. It is not a sandbox in
//! the isolation sense; the child shares the host filesystem and,
//! after the privilege drop, runs as the invoking user.
use crate::ui::{CliError, Ui};
use pellicle_core::{
    sanitize_child_env, write_file_atomic, write_state_file_atomic, ExfilMode, IssueLeaseInput,
    LeaseFailureMode, VaultBackend,
};
#[cfg(target_os = "linux")]
use pellicle_proxy::start_transparent_proxy;
use pellicle_proxy::{start_mitm_proxy, ProxyConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

/// Env vars most language runtimes read to locate a custom CA bundle.
pub const CA_TRUST_ENV_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "DENO_CERT",
    "AWS_CA_BUNDLE",
    "npm_config_cafile",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
];

pub struct RunOptions {
    pub secrets: Vec<String>,
    pub ttl_secs: u64,
    pub max_uses: Option<u64>,
    pub agent: String,
    pub no_ca_env: bool,
    pub exfil_mode: ExfilMode,
    pub lease_failure_mode: LeaseFailureMode,
    /// Extra env var names to pass to the child. Credential shaped
    /// names are refused; see pellicle_core::sanitize_child_env.
    pub pass_env: Vec<String>,
    pub allow_private_ips: bool,
    pub command: Vec<String>,
}

/// Applies the sanitized child environment to a command: env_clear,
/// then the allowlist plus explicit pass-through names. Placeholder
/// and proxy variables are layered on afterwards by the caller, so a
/// real secret from the parent environment can never survive.
fn apply_sanitized_env(cmd: &mut tokio::process::Command, pass_env: &[String], ui: &Ui) {
    let (child_env, refused) = sanitize_child_env(pass_env);
    for name in &refused {
        ui.warn(&format!(
            "Refusing to pass credential shaped env var {name} to the child process."
        ));
    }
    cmd.env_clear();
    cmd.envs(child_env);
}

/// Waits for the child, or for SIGINT/SIGTERM. On a signal the whole
/// child process group is terminated so grandchildren do not outlive
/// the lease. Returns the exit code, or an error string on wait
/// failure. The child must be spawned in its own process group.
async fn wait_child_or_signal(child: &mut tokio::process::Child) -> Result<i32, String> {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let sigterm_fut = async {
        match sigterm.as_mut() {
            Some(sig) => {
                sig.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let sigterm_fut = std::future::pending::<()>();

    tokio::select! {
        status = child.wait() => {
            match status {
                Ok(st) => Ok(st.code().unwrap_or(1)),
                Err(e) => Err(e.to_string()),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            terminate_child_group(child).await;
            Ok(130)
        }
        _ = sigterm_fut => {
            terminate_child_group(child).await;
            Ok(143)
        }
    }
}

async fn terminate_child_group(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // Negative pid targets the process group led by the child.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
            }
            // Brief grace period, then force kill the group.
            let grace = tokio::time::sleep(std::time::Duration::from_millis(500));
            tokio::pin!(grace);
            tokio::select! {
                _ = child.wait() => return,
                _ = &mut grace => {}
            }
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Writes ca-bundle.crt next to the Pellicle CA: system roots plus the Pellicle
/// CA, so tools that replace their trust store wholesale still trust the rest.
pub fn build_ca_bundle(ca_cert: &Path) -> Result<PathBuf, CliError> {
    let ca_pem = fs::read_to_string(ca_cert)
        .map_err(|e| CliError::runtime(format!("Failed reading CA cert: {e}")))?;
    let mut bundle = String::new();
    for sys in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(roots) = fs::read_to_string(sys) {
            bundle.push_str(&roots);
            if !roots.ends_with('\n') {
                bundle.push('\n');
            }
            break;
        }
    }
    bundle.push_str(ca_pem.trim());
    bundle.push('\n');
    let out = ca_cert.with_file_name("ca-bundle.crt");
    write_state_file_atomic(&out, bundle.as_bytes(), 0o644)
        .map_err(|e| CliError::runtime(format!("Failed writing {}: {e}", out.display())))?;
    Ok(out)
}

fn certifi_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for r in [
        "/usr/lib/python3/dist-packages/certifi/cacert.pem",
        "/usr/local/lib/python3/dist-packages/certifi/cacert.pem",
    ] {
        let p = PathBuf::from(r);
        if p.exists() {
            out.push(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let base = PathBuf::from(home).join(".local/lib");
        if let Ok(entries) = fs::read_dir(&base) {
            for e in entries.flatten() {
                let p = e.path().join("site-packages/certifi/cacert.pem");
                if p.exists() {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn append_ca_to_store(path: &Path, ca_pem: &str) -> Result<(), String> {
    let cur = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if cur.contains(ca_pem.trim()) {
        return Ok(());
    }
    let mut next = cur;
    if !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(ca_pem.trim());
    next.push('\n');
    // External trust store owned by the operator: atomic replace
    // preserving its mode, fsynced, never a torn half-append.
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    write_file_atomic(path, next.as_bytes(), mode).map_err(|e| e.to_string())
}

pub fn run_trust(ca_cert: &Path, install: bool, ui: &Ui) -> Result<(), CliError> {
    if !ca_cert.exists() {
        return Err(
            CliError::not_initialized("MITM Root CA certificate not found.")
                .with_location(ca_cert.display().to_string())
                .with_hint("Run 'pellicle init' to generate a local Root CA."),
        );
    }
    let ca_pem = fs::read_to_string(ca_cert)
        .map_err(|e| CliError::runtime(format!("Failed reading CA cert: {e}")))?;

    if ui.dry_run {
        ui.info(&format!(
            "{} Would refresh the combined CA bundle and the env snippet.",
            ui.cyan("[dry-run]")
        ));
        return Ok(());
    }

    let bundle = build_ca_bundle(ca_cert)?;
    let mut rows: Vec<Vec<String>> = Vec::new();
    rows.push(vec![
        "generic / OpenSSL".to_string(),
        "SSL_CERT_FILE".to_string(),
        ui.green(&format!("ready via {}", bundle.display())),
    ]);
    for var in CA_TRUST_ENV_VARS.iter().skip(1) {
        rows.push(vec![
            "runtime env".to_string(),
            (*var).to_string(),
            ui.green("set by 'pellicle run'"),
        ]);
    }

    let certifi = certifi_candidates();
    if certifi.is_empty() {
        rows.push(vec![
            "python certifi".to_string(),
            "cacert.pem".to_string(),
            ui.yellow("not found"),
        ]);
    }
    for p in &certifi {
        let installed = fs::read_to_string(p)
            .map(|s| s.contains(ca_pem.trim()))
            .unwrap_or(false);
        if installed {
            rows.push(vec![
                "python certifi".to_string(),
                p.display().to_string(),
                ui.green("installed"),
            ]);
        } else if install {
            match append_ca_to_store(p, &ca_pem) {
                Ok(()) => rows.push(vec![
                    "python certifi".to_string(),
                    p.display().to_string(),
                    ui.green("installed now"),
                ]),
                Err(e) => rows.push(vec![
                    "python certifi".to_string(),
                    p.display().to_string(),
                    ui.red_err(&format!("install failed: {e}")),
                ]),
            }
        } else {
            rows.push(vec![
                "python certifi".to_string(),
                p.display().to_string(),
                ui.yellow("missing (use --install)"),
            ]);
        }
    }

    let sys = "/etc/ssl/certs/ca-certificates.crt";
    let sys_state = if Path::new(sys).exists() {
        let has = fs::read_to_string(sys)
            .map(|s| s.contains(ca_pem.trim()))
            .unwrap_or(false);
        if has {
            ui.green("installed")
        } else {
            ui.yellow("not installed (system-wide change left to the operator)")
        }
    } else {
        ui.yellow("not found")
    };
    rows.push(vec!["system store".to_string(), sys.to_string(), sys_state]);

    ui.print_table(&["RUNTIME", "MECHANISM", "STATUS"], &rows);

    let env_path = ca_cert.with_file_name("env.sh");
    let mut snippet = String::from("# source me: Pellicle CA trust wiring\n");
    for var in CA_TRUST_ENV_VARS {
        snippet.push_str(&format!("export {var}=\"{}\"\n", bundle.display()));
    }
    write_state_file_atomic(&env_path, snippet.as_bytes(), 0o644)
        .map_err(|e| CliError::runtime(format!("Failed writing {}: {e}", env_path.display())))?;
    ui.success(&format!(
        "Wrote env snippet {}.",
        ui.cyan(&env_path.display().to_string())
    ));
    ui.info(&format!(
        "  Use it with: {}",
        ui.cyan(&format!("source {}", env_path.display()))
    ));
    Ok(())
}

pub async fn run_with_pellicle(
    vault: Arc<dyn VaultBackend>,
    ca_cert: &Path,
    ca_key: &Path,
    ui: &Ui,
    opts: RunOptions,
) -> Result<(), CliError> {
    let secret_ids = if opts.secrets.is_empty() {
        vault
            .list_secrets()
            .await
            .map_err(CliError::from_vault_error)?
            .into_iter()
            .map(|s| s.id)
            .collect::<Vec<_>>()
    } else {
        opts.secrets.clone()
    };
    if secret_ids.is_empty() {
        return Err(CliError::usage("No secrets are registered in the vault.")
            .with_hint("Add one with 'pellicle secret add', then run again."));
    }
    let command = if opts.command.is_empty() {
        vec![std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())]
    } else {
        opts.command.clone()
    };

    if ui.dry_run {
        // Before build_ca_bundle: dry-run writes nothing, not even
        // the combined CA bundle.
        ui.info(&format!(
            "{} Would issue a lease for [{}] (ttl={}s) and run: {}",
            ui.cyan("[dry-run]"),
            secret_ids.join(", "),
            opts.ttl_secs,
            command.join(" ")
        ));
        return Ok(());
    }

    // Load CA via the CLI helper contract: caller already validated paths exist.
    let cert = fs::read_to_string(ca_cert)
        .map_err(|e| CliError::runtime(format!("Failed reading CA cert: {e}")))?;
    let key = fs::read_to_string(ca_key)
        .map_err(|e| CliError::runtime(format!("Failed reading CA key: {e}")))?;
    let ca = Arc::new(
        pellicle_proxy::CertificateAuthority::from_pem(&cert, &key)
            .map_err(|e| CliError::auth(format!("Invalid MITM CA PEM files: {e}")))?,
    );
    let ca_bundle = if opts.no_ca_env {
        None
    } else {
        Some(build_ca_bundle(ca_cert)?)
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CliError::network(format!("Could not bind local proxy: {e}")))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| CliError::network(format!("Could not read proxy address: {e}")))?;

    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: opts.agent.clone(),
            secret_ids,
            allowed_hosts: Vec::new(),
            allowed_mcp_tools: None,
            ttl_secs: opts.ttl_secs,
            max_uses: opts.max_uses,
            allow_wildcard_secrets: false,
        })
        .await
        .map_err(CliError::from_vault_error)?;

    let lease_token = lease.lease_token.clone();
    let exfil_mode = opts.exfil_mode;
    let proxy_vault = vault.clone();
    let proxy_task = tokio::spawn(async move {
        start_mitm_proxy(
            listener,
            proxy_vault,
            ca,
            ProxyConfig {
                default_lease_token: Some(lease_token),
                exfil_mode,
                lease_failure_mode: opts.lease_failure_mode,
                upstream_ca_pem: None,
                allow_private_ips: opts.allow_private_ips,
                ..Default::default()
            },
        )
        .await
    });

    let placeholder_env = vault
        .render_placeholder_env()
        .await
        .map_err(CliError::from_vault_error)?;
    let mut cmd = tokio::process::Command::new(&command[0]);
    apply_sanitized_env(&mut cmd, &opts.pass_env, ui);
    cmd.args(&command[1..]);
    #[cfg(unix)]
    cmd.process_group(0);
    for (k, v) in &placeholder_env {
        cmd.env(k, v);
    }
    let proxy_url = format!("http://{listen_addr}");
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env(key, &proxy_url);
    }
    for key in ["NO_PROXY", "no_proxy"] {
        cmd.env(key, "localhost,127.0.0.1,::1");
    }
    if let Some(bundle) = &ca_bundle {
        cmd.envs(CA_TRUST_ENV_VARS.iter().map(|k| (*k, bundle.as_os_str())));
    }

    ui.success(&format!(
        "Pellicle run: proxy {}  lease {}",
        ui.cyan(&proxy_url),
        ui.bold(&lease.lease_id)
    ));
    ui.info(&format!("  Running: {}", command.join(" ")));

    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::runtime(format!("Could not start '{}': {e}", command[0])))?;

    let exit_code = match wait_child_or_signal(&mut child).await {
        Ok(code) => {
            if code == 130 || code == 143 {
                ui.info("\nInterrupted; stopped child process group and revoking lease.");
            }
            code
        }
        Err(e) => {
            let _ = vault
                .revoke_lease(
                    &lease.lease_id,
                    Some("pellicle run wait failed".to_string()),
                )
                .await;
            proxy_task.abort();
            return Err(CliError::runtime(format!("Failed waiting for child: {e}")));
        }
    };

    let _ = vault
        .revoke_lease(&lease.lease_id, Some("pellicle run finished".to_string()))
        .await;
    proxy_task.abort();
    ui.info(&format!("Revoked lease {}.", lease.lease_id));
    std::process::exit(exit_code);
}

pub struct SandboxOptions {
    pub secrets: Vec<String>,
    pub ttl_secs: u64,
    pub agent: String,
    pub no_ca_env: bool,
    pub dns: Option<String>,
    pub keep: bool,
    pub pass_env: Vec<String>,
    pub allow_private_ips: bool,
    pub exfil_mode: ExfilMode,
    pub lease_failure_mode: LeaseFailureMode,
    pub command: Vec<String>,
}

/// The invoking user when pellicle itself runs under sudo. The
/// egress-shaped child is dropped back to this user so it does not
/// run as root just because building the namespace needed root.
#[cfg(target_os = "linux")]
struct InvokingUser {
    uid: u32,
    gid: u32,
    home: Option<String>,
    user: Option<String>,
}

#[cfg(target_os = "linux")]
fn invoking_user() -> Option<InvokingUser> {
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    if uid == 0 {
        return None;
    }
    let gid: u32 = std::env::var("SUDO_GID")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(uid);
    // Resolve home and username from /etc/passwd without extra deps.
    let mut home = None;
    let mut user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty());
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 6 && fields[2].parse::<u32>().ok() == Some(uid) {
                if user.is_none() {
                    user = Some(fields[0].to_string());
                }
                home = Some(fields[5].to_string());
                break;
            }
        }
    }
    Some(InvokingUser {
        uid,
        gid,
        home,
        user,
    })
}

#[cfg(target_os = "linux")]
fn sh(cmd: &str, args: &[&str]) -> Result<(), CliError> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| CliError::runtime(format!("Could not run {cmd}: {e}")))?;
    if !out.status.success() {
        return Err(CliError::runtime(format!(
            "{cmd} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sh_ignore(cmd: &str, args: &[&str]) {
    let _ = std::process::Command::new(cmd)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn first_nameserver() -> Option<String> {
    let raw = fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in raw.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let addr = rest.trim();
            if !addr.is_empty() && !addr.starts_with("127.") && addr != "::1" {
                return Some(addr.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn cleanup_sandbox(
    ns: &str,
    host_veth: &str,
    // The exact source the MASQUERADE rule was added with (child /32).
    // Deleting with any other CIDR silently leaves the rule behind.
    masquerade_source: &str,
    fwd_path: &str,
    fwd_prev: &str,
    keep: bool,
) {
    sh_ignore(
        "iptables",
        &[
            "-t",
            "nat",
            "-D",
            "POSTROUTING",
            "-s",
            masquerade_source,
            "-j",
            "MASQUERADE",
        ],
    );
    let _ = fs::write(fwd_path, fwd_prev);
    if keep {
        return;
    }
    sh_ignore("ip", &["link", "del", host_veth]);
    sh_ignore("ip", &["netns", "del", ns]);
    let _ = fs::remove_dir_all(PathBuf::from("/etc/netns").join(ns));
}

pub async fn run_sandbox(
    vault: Arc<dyn VaultBackend>,
    ca_cert: &Path,
    ca_key: &Path,
    ui: &Ui,
    opts: SandboxOptions,
) -> Result<(), CliError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (vault, ca_cert, ca_key, ui, opts);
        return Err(CliError::usage("pellicle sandbox requires Linux."));
    }
    #[cfg(target_os = "linux")]
    {
        run_sandbox_linux(vault, ca_cert, ca_key, ui, opts).await
    }
}

#[cfg(target_os = "linux")]
async fn run_sandbox_linux(
    vault: Arc<dyn VaultBackend>,
    ca_cert: &Path,
    ca_key: &Path,
    ui: &Ui,
    opts: SandboxOptions,
) -> Result<(), CliError> {
    if ui.dry_run {
        ui.info(&format!(
            "{} Would build a network namespace with transparent egress and run: {}",
            ui.cyan("[dry-run]"),
            opts.command.join(" ")
        ));
        return Ok(());
    }
    let uid_out = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| CliError::runtime(format!("Could not check uid: {e}")))?;
    if String::from_utf8_lossy(&uid_out.stdout).trim() != "0" {
        return Err(CliError::auth(
            "pellicle sandbox needs root (CAP_NET_ADMIN) to build the network namespace.",
        )
        .with_hint("Re-run with sudo, or use 'pellicle run' for env-only interception."));
    }
    if opts.command.is_empty() {
        return Err(
            CliError::usage("No command given.").with_hint("Usage: pellicle sandbox -- <cmd...>")
        );
    }
    let secret_ids = if opts.secrets.is_empty() {
        vault
            .list_secrets()
            .await
            .map_err(CliError::from_vault_error)?
            .into_iter()
            .map(|s| s.id)
            .collect::<Vec<_>>()
    } else {
        opts.secrets.clone()
    };
    if secret_ids.is_empty() {
        return Err(CliError::usage("No secrets are registered in the vault.")
            .with_hint("Add one with 'pellicle secret add', then run again."));
    }
    let cert = fs::read_to_string(ca_cert)
        .map_err(|e| CliError::runtime(format!("Failed reading CA cert: {e}")))?;
    let key = fs::read_to_string(ca_key)
        .map_err(|e| CliError::runtime(format!("Failed reading CA key: {e}")))?;
    let ca = Arc::new(
        pellicle_proxy::CertificateAuthority::from_pem(&cert, &key)
            .map_err(|e| CliError::auth(format!("Invalid MITM CA PEM files: {e}")))?,
    );
    let ca_bundle = if opts.no_ca_env {
        None
    } else {
        Some(build_ca_bundle(ca_cert)?)
    };

    let lease = vault
        .issue_lease(IssueLeaseInput {
            agent_id: opts.agent.clone(),
            secret_ids,
            allowed_hosts: Vec::new(),
            allowed_mcp_tools: None,
            ttl_secs: opts.ttl_secs,
            max_uses: None,
            allow_wildcard_secrets: false,
        })
        .await
        .map_err(CliError::from_vault_error)?;

    let pid = std::process::id();
    let ns = format!("pp-{pid}");
    let host_veth = format!("pph{pid}");
    let peer_veth = format!("ppp{pid}");
    let octet = (pid % 200 + 1) as u8;
    let host_ip = format!("10.213.{octet}.1");
    let child_ip = format!("10.213.{octet}.2");
    let host_cidr = format!("{host_ip}/24");
    let child_cidr = format!("{child_ip}/24");
    let child_net = format!("{child_ip}/32");
    let proxy_port: u16 = 8801;
    let proxy_addr = format!("{host_ip}:{proxy_port}");
    let dns = opts
        .dns
        .clone()
        .or_else(first_nameserver)
        .unwrap_or_else(|| "1.1.1.1".to_string());
    let fwd_path = "/proc/sys/net/ipv4/ip_forward";
    let fwd_prev = fs::read_to_string(fwd_path)
        .unwrap_or_default()
        .trim()
        .to_string();

    let setup_result: Result<(), CliError> = (|| {
        sh("ip", &["netns", "add", &ns])?;
        sh(
            "ip",
            &[
                "link", "add", &host_veth, "type", "veth", "peer", "name", &peer_veth,
            ],
        )?;
        sh("ip", &["link", "set", &peer_veth, "netns", &ns])?;
        sh("ip", &["addr", "add", &host_cidr, "dev", &host_veth])?;
        sh("ip", &["link", "set", &host_veth, "up"])?;
        sh(
            "ip",
            &["netns", "exec", &ns, "ip", "link", "set", "lo", "up"],
        )?;
        sh(
            "ip",
            &[
                "netns",
                "exec",
                &ns,
                "ip",
                "addr",
                "add",
                &child_cidr,
                "dev",
                &peer_veth,
            ],
        )?;
        sh(
            "ip",
            &["netns", "exec", &ns, "ip", "link", "set", &peer_veth, "up"],
        )?;
        sh(
            "ip",
            &[
                "netns", "exec", &ns, "ip", "route", "add", "default", "via", &host_ip,
            ],
        )?;
        let ns_dir = PathBuf::from("/etc/netns").join(&ns);
        fs::create_dir_all(&ns_dir).map_err(|e| {
            CliError::runtime(format!("Could not create {}: {e}", ns_dir.display()))
        })?;
        fs::write(ns_dir.join("resolv.conf"), format!("nameserver {dns}\n"))
            .map_err(|e| CliError::runtime(format!("Could not write resolv.conf for {ns}: {e}")))?;
        fs::write(fwd_path, "1")
            .map_err(|e| CliError::runtime(format!("Could not enable ip_forward: {e}")))?;
        sh(
            "iptables",
            &[
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-s",
                &child_net,
                "-j",
                "MASQUERADE",
            ],
        )?;
        let port = proxy_port.to_string();
        sh(
            "ip",
            &[
                "netns", "exec", &ns, "iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-d",
                &host_ip, "--dport", &port, "-j", "RETURN",
            ],
        )?;
        sh(
            "ip",
            &[
                "netns",
                "exec",
                &ns,
                "iptables",
                "-t",
                "nat",
                "-A",
                "OUTPUT",
                "-p",
                "tcp",
                "-j",
                "DNAT",
                "--to-destination",
                &proxy_addr,
            ],
        )?;
        Ok(())
    })();
    if let Err(e) = setup_result {
        cleanup_sandbox(&ns, &host_veth, &child_net, fwd_path, &fwd_prev, opts.keep);
        let _ = vault
            .revoke_lease(&lease.lease_id, Some("sandbox setup failed".to_string()))
            .await;
        return Err(e);
    }

    let listener = match TcpListener::bind((host_ip.as_str(), proxy_port)).await {
        Ok(l) => l,
        Err(e) => {
            cleanup_sandbox(&ns, &host_veth, &child_net, fwd_path, &fwd_prev, opts.keep);
            let _ = vault
                .revoke_lease(
                    &lease.lease_id,
                    Some("sandbox proxy bind failed".to_string()),
                )
                .await;
            return Err(CliError::network(format!(
                "Could not bind transparent proxy on {proxy_addr}: {e}"
            )));
        }
    };
    let lease_token = lease.lease_token.clone();
    let proxy_vault = vault.clone();
    let proxy_task = tokio::spawn(async move {
        start_transparent_proxy(
            listener,
            proxy_vault,
            ca,
            ProxyConfig {
                default_lease_token: Some(lease_token),
                exfil_mode: opts.exfil_mode,
                lease_failure_mode: opts.lease_failure_mode,
                upstream_ca_pem: None,
                // Transparent clients cannot present credentials;
                // bind to the namespace child address only.
                allowed_client_ips: vec![child_ip
                    .parse()
                    .expect("child_ip is a generated IPv4 literal")],
                allow_private_ips: opts.allow_private_ips,
                ..Default::default()
            },
        )
        .await
    });

    let placeholder_env = vault
        .render_placeholder_env()
        .await
        .map_err(CliError::from_vault_error)?;
    let invoker = invoking_user();
    let mut cmd = tokio::process::Command::new("ip");
    apply_sanitized_env(&mut cmd, &opts.pass_env, ui);
    cmd.args(["netns", "exec", ns.as_str()]);
    // Drop back to the invoking user: root was only needed to build
    // the namespace. Without SUDO_UID the child would run as root, so
    // say so loudly instead of implying isolation that is not there.
    match &invoker {
        Some(user) => {
            cmd.args([
                "setpriv".to_string(),
                format!("--reuid={}", user.uid),
                format!("--regid={}", user.gid),
                "--clear-groups".to_string(),
                "--".to_string(),
            ]);
            if let Some(home) = &user.home {
                cmd.env("HOME", home);
            }
            if let Some(name) = &user.user {
                cmd.env("USER", name);
                cmd.env("LOGNAME", name);
            }
        }
        None => {
            ui.warn(
                "No SUDO_UID found: the egress-shaped child will run as root.                  Run via sudo from your normal account to drop privileges.",
            );
        }
    }
    cmd.args(&opts.command);
    cmd.process_group(0);
    for (k, v) in &placeholder_env {
        cmd.env(k, v);
    }
    if let Some(bundle) = &ca_bundle {
        cmd.envs(CA_TRUST_ENV_VARS.iter().map(|k| (*k, bundle.as_os_str())));
    }

    ui.success(&format!(
        "Pellicle egress shaping (not a sandbox): netns {}  proxy {}",
        ui.cyan(&ns),
        ui.cyan(&proxy_addr)
    ));
    ui.info(&format!("  Running: {}", opts.command.join(" ")));

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            proxy_task.abort();
            cleanup_sandbox(&ns, &host_veth, &child_net, fwd_path, &fwd_prev, opts.keep);
            let _ = vault
                .revoke_lease(&lease.lease_id, Some("sandbox spawn failed".to_string()))
                .await;
            return Err(CliError::runtime(format!(
                "Could not start 'ip netns exec': {e}"
            )));
        }
    };

    let exit_code = match wait_child_or_signal(&mut child).await {
        Ok(code) => {
            if code == 130 || code == 143 {
                ui.info("\nInterrupted; stopped child process group, cleaning up egress shaping.");
            }
            code
        }
        Err(e) => {
            proxy_task.abort();
            cleanup_sandbox(&ns, &host_veth, &child_net, fwd_path, &fwd_prev, opts.keep);
            let _ = vault
                .revoke_lease(&lease.lease_id, Some("sandbox wait failed".to_string()))
                .await;
            return Err(CliError::runtime(format!(
                "Failed waiting for egress-shaped child: {e}"
            )));
        }
    };

    proxy_task.abort();
    cleanup_sandbox(&ns, &host_veth, &child_net, fwd_path, &fwd_prev, opts.keep);
    let _ = vault
        .revoke_lease(
            &lease.lease_id,
            Some("pellicle sandbox finished".to_string()),
        )
        .await;
    ui.info(&format!("Revoked lease {}.", lease.lease_id));
    std::process::exit(exit_code);
}
