//! Rewrites MCP host configuration files so their stdio servers run
//! through `pellicle mcp-wrap`, keeping real credentials out of the
//! host process.
//!
//! Install is plan-then-confirm: every host config is parsed and
//! patched in memory first, the plan (hosts, servers, scrubbed env
//! entries) is listed, and only then, after confirmation, are files
//! written atomically with a 0600 backup. Real keys found in host
//! config env entries are replaced with placeholders (when the secret
//! is registered) or removed. The lease token is never baked into a
//! host config: it lives in a 0600 token file and the config only
//! references the file path. `mcp-uninstall` reverses the wrapping.
use crate::ui::{CliError, OutputFormat, Ui};
use pellicle_core::{ensure_private_dir, is_sensitive_env_name, write_file_atomic};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Debug)]
enum McpConfigFormat {
    Json,
    Toml,
}

struct McpHostConfig {
    name: &'static str,
    path: PathBuf,
    format: McpConfigFormat,
}

pub struct McpInstallOptions {
    pub host: Option<String>,
    pub config: Option<PathBuf>,
    pub servers: Vec<String>,
    pub lease_token: Option<String>,
    pub lease_token_file: Option<PathBuf>,
    pub no_backup: bool,
    pub uninstall: bool,
    /// env var name -> placeholder, from the vault. Env entries in
    /// host configs matching these names get the placeholder value.
    pub placeholder_env: BTreeMap<String, String>,
    /// Why placeholder substitution may be incomplete, if the vault
    /// could not be read.
    pub placeholder_warning: Option<String>,
}

#[derive(Clone)]
struct PatchContext {
    exe: String,
    only: Vec<String>,
    uninstall: bool,
    placeholder_env: BTreeMap<String, String>,
    /// Absolute path of the lease token file to reference in env, if
    /// any. The token itself never enters the host config.
    lease_token_file: Option<PathBuf>,
}

#[derive(Default, Debug)]
struct PlanEntry {
    host: String,
    path: PathBuf,
    format: McpConfigFormat,
    /// (server, was) pairs changed.
    changes: Vec<(String, String)>,
    /// Env entry names scrubbed or substituted, as "server:NAME".
    scrubbed_env: Vec<String>,
    warnings: Vec<String>,
    new_content: Option<String>,
}

impl Default for McpConfigFormat {
    fn default() -> Self {
        McpConfigFormat::Json
    }
}

fn current_exe() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .unwrap_or_else(|| "pellicle".to_string())
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn xdg_config_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    Some(
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config")),
    )
}

fn default_lease_token_file() -> Option<PathBuf> {
    xdg_config_dir().map(|d| d.join("pellicle/mcp-lease-token"))
}

fn mcp_host_configs() -> Vec<McpHostConfig> {
    let (Some(home), Some(xdg)) = (home_dir(), xdg_config_dir()) else {
        return Vec::new();
    };
    vec![
        McpHostConfig {
            name: "claude-desktop",
            path: xdg.join("Claude/claude_desktop_config.json"),
            format: McpConfigFormat::Json,
        },
        McpHostConfig {
            name: "claude-code",
            path: home.join(".claude.json"),
            format: McpConfigFormat::Json,
        },
        McpHostConfig {
            name: "cursor",
            path: home.join(".cursor/mcp.json"),
            format: McpConfigFormat::Json,
        },
        McpHostConfig {
            name: "vscode",
            path: xdg.join("Code/User/mcp.json"),
            format: McpConfigFormat::Json,
        },
        McpHostConfig {
            name: "windsurf",
            path: home.join(".codeium/windsurf/mcp_config.json"),
            format: McpConfigFormat::Json,
        },
        McpHostConfig {
            name: "codex",
            path: home.join(".codex/config.toml"),
            format: McpConfigFormat::Toml,
        },
    ]
}

fn old_command(command: &str, args: &[String]) -> String {
    format!("{} {}", command, args.join(" ")).trim().to_string()
}

fn is_wrapped(command: &str, args: &[String]) -> bool {
    args.first().map(|a| a == "mcp-wrap").unwrap_or(false)
        || (command.contains("pellicle") && args.iter().any(|a| a == "mcp-wrap"))
}

/// What to do with one env entry. Returns the replacement value, or
/// None to remove the entry. `scrubbed` records names changed.
fn env_entry_action(
    server: &str,
    name: &str,
    value: Option<&str>,
    ctx: &PatchContext,
    scrubbed: &mut Vec<String>,
) -> Option<Option<String>> {
    // A plaintext lease token baked into the config is always removed;
    // the token file reference replaces it.
    if name == "PELLICLE_LEASE_TOKEN" {
        scrubbed.push(format!("{server}:{name} (plaintext lease token removed)"));
        return Some(None);
    }
    if name == "PELLICLE_LEASE_TOKEN_FILE" {
        // Managed by install/uninstall below.
        return None;
    }
    if let Some(placeholder) = ctx.placeholder_env.get(name) {
        if value != Some(placeholder.as_str()) {
            scrubbed.push(format!("{server}:{name} (real key replaced with placeholder)"));
            return Some(Some(placeholder.clone()));
        }
        return None;
    }
    if is_sensitive_env_name(name) {
        match value {
            Some(v)
                if v.starts_with("pl_ph_")
                    || v.starts_with("${")
                    || v.is_empty() =>
            {
                None
            }
            _ => {
                scrubbed.push(format!(
                    "{server}:{name} (credential shaped env entry removed; register the secret and re-run to substitute a placeholder)"
                ));
                Some(None)
            }
        }
    } else {
        None
    }
}

fn patch_json_entry(
    server: &str,
    entry: &mut serde_json::Value,
    ctx: &PatchContext,
    plan: &mut PlanEntry,
) -> Result<(), CliError> {
    let Some(obj) = entry.as_object_mut() else {
        return Ok(());
    };
    // Remote servers (url, or type http/sse) have no stdio command to
    // wrap; leave them alone.
    let is_remote = obj.contains_key("url")
        || obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(|t| t == "http" || t == "sse")
            .unwrap_or(false);
    if is_remote && !obj.contains_key("command") {
        return Ok(());
    }
    let Some(command_value) = obj.get("command").cloned() else {
        return Ok(());
    };
    let Some(command) = command_value.as_str().map(str::to_string) else {
        return Err(CliError::usage(format!(
            "MCP server '{server}' has a non-string command; refusing to guess. Fix the host config and re-run."
        )));
    };
    let args: Vec<String> = match obj.get("args") {
        None => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        return Err(CliError::usage(format!(
                            "MCP server '{server}' has a non-string entry in args ({item}); refusing to drop it silently. Fix the host config and re-run."
                        )));
                    }
                }
            }
            out
        }
        Some(other) => {
            return Err(CliError::usage(format!(
                "MCP server '{server}' has non-array args ({other}); refusing to guess."
            )));
        }
    };

    let mut changed = false;
    if ctx.uninstall {
        if is_wrapped(&command, &args) {
            let Some(sep) = args.iter().position(|a| a == "--") else {
                plan.warnings.push(format!(
                    "server '{server}' looks wrapped but has no '--' separator; left alone"
                ));
                return Ok(());
            };
            let Some(orig_command) = args.get(sep + 1) else {
                plan.warnings.push(format!(
                    "server '{server}' is wrapped with no original command; left alone"
                ));
                return Ok(());
            };
            let orig_args: Vec<String> = args[sep + 2..].to_vec();
            obj.insert("command".into(), json!(orig_command));
            obj.insert("args".into(), json!(orig_args));
            changed = true;
        }
    } else if !is_wrapped(&command, &args) {
        let mut new_args = vec![
            "mcp-wrap".to_string(),
            "--server-id".to_string(),
            server.to_string(),
            "--".to_string(),
            command.clone(),
        ];
        new_args.extend(args.iter().cloned());
        obj.insert("command".into(), json!(ctx.exe));
        obj.insert("args".into(), json!(new_args));
        changed = true;
    }

    // Env scrubbing and placeholder substitution, on install and on
    // already-wrapped entries alike. On uninstall, lease references
    // are removed but placeholders stay: the real keys are gone and
    // cannot be restored from the config.
    if let Some(env_value) = obj.get_mut("env") {
        let Some(env) = env_value.as_object_mut() else {
            return Err(CliError::usage(format!(
                "MCP server '{server}' has a non-object env; refusing to guess."
            )));
        };
        let names: Vec<String> = env.keys().cloned().collect();
        for name in names {
            let value = env.get(&name).and_then(|v| v.as_str()).map(str::to_string);
            if ctx.uninstall && name == "PELLICLE_LEASE_TOKEN_FILE" {
                env.remove(&name);
                changed = true;
                continue;
            }
            if let Some(action) =
                env_entry_action(server, &name, value.as_deref(), ctx, &mut plan.scrubbed_env)
            {
                match action {
                    Some(replacement) => {
                        env.insert(name, json!(replacement));
                    }
                    None => {
                        env.remove(&name);
                    }
                }
                changed = true;
            }
        }
    }
    if !ctx.uninstall {
        if let Some(token_file) = &ctx.lease_token_file {
            if !obj.contains_key("env") {
                obj.insert("env".into(), json!({}));
            }
            if let Some(env) = obj.get_mut("env").and_then(|v| v.as_object_mut()) {
                let want = token_file.display().to_string();
                if env.get("PELLICLE_LEASE_TOKEN_FILE").and_then(|v| v.as_str())
                    != Some(want.as_str())
                {
                    env.insert("PELLICLE_LEASE_TOKEN_FILE".into(), json!(want));
                    changed = true;
                }
            }
        }
    }
    if changed {
        plan.changes
            .push((server.to_string(), old_command(&command, &args)));
    }
    Ok(())
}

/// Recursively finds server maps: `mcpServers` (Claude, Cursor,
/// Windsurf) and `servers` (VS Code), including nested per-project
/// maps such as Claude Code's `projects.<path>.mcpServers`.
fn patch_json_value(
    value: &mut serde_json::Value,
    ctx: &PatchContext,
    plan: &mut PlanEntry,
) -> Result<(), CliError> {
    match value {
        serde_json::Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let is_server_map = key == "mcpServers" || key == "servers";
                if is_server_map {
                    if let Some(servers) = map.get_mut(&key).and_then(|v| v.as_object_mut()) {
                        let names: Vec<String> = servers.keys().cloned().collect();
                        for name in names {
                            if !ctx.only.is_empty() && !ctx.only.iter().any(|s| s == &name) {
                                continue;
                            }
                            if let Some(entry) = servers.get_mut(&name) {
                                // Only treat entries with a command or
                                // url as servers; a generic "servers"
                                // map elsewhere is left alone.
                                let looks_like_server = entry
                                    .as_object()
                                    .map(|o| {
                                        o.contains_key("command") || o.contains_key("url")
                                    })
                                    .unwrap_or(false);
                                if looks_like_server {
                                    patch_json_entry(&name, entry, ctx, plan)?;
                                }
                            }
                        }
                        continue;
                    }
                }
                if let Some(child) = map.get_mut(&key) {
                    patch_json_value(child, ctx, plan)?;
                }
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                patch_json_value(item, ctx, plan)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn plan_json(path: &Path, ctx: &PatchContext) -> Result<PlanEntry, CliError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliError::runtime(format!("Failed reading {}: {e}", path.display())))?;
    let mut doc: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::runtime(format!("Invalid JSON in {}: {e}", path.display())))?;
    let mut plan = PlanEntry {
        path: path.to_path_buf(),
        format: McpConfigFormat::Json,
        ..Default::default()
    };
    patch_json_value(&mut doc, ctx, &mut plan)?;
    if !plan.changes.is_empty() {
        let mut out = serde_json::to_string_pretty(&doc)
            .map_err(|e| CliError::runtime(format!("Serialize failed: {e}")))?;
        out.push('\n');
        plan.new_content = Some(out);
    }
    Ok(plan)
}

fn plan_toml(path: &Path, ctx: &PatchContext) -> Result<PlanEntry, CliError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliError::runtime(format!("Failed reading {}: {e}", path.display())))?;
    let mut doc: toml::Value = toml::from_str(&raw)
        .map_err(|e| CliError::runtime(format!("Invalid TOML in {}: {e}", path.display())))?;
    let mut plan = PlanEntry {
        path: path.to_path_buf(),
        format: McpConfigFormat::Toml,
        ..Default::default()
    };
    let Some(servers) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) else {
        return Ok(plan);
    };
    let names: Vec<String> = servers.keys().cloned().collect();
    for name in names {
        if !ctx.only.is_empty() && !ctx.only.iter().any(|s| s == &name) {
            continue;
        }
        let Some(entry) = servers.get_mut(&name) else {
            continue;
        };
        let Some(table) = entry.as_table_mut() else {
            continue;
        };
        let Some(command_value) = table.get("command").cloned() else {
            continue;
        };
        let Some(command) = command_value.as_str().map(str::to_string) else {
            return Err(CliError::usage(format!(
                "MCP server '{name}' has a non-string command; refusing to guess."
            )));
        };
        let args: Vec<String> = match table.get("args") {
            None => Vec::new(),
            Some(toml::Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    match item.as_str() {
                        Some(s) => out.push(s.to_string()),
                        None => {
                            return Err(CliError::usage(format!(
                                "MCP server '{name}' has a non-string entry in args ({item}); refusing to drop it silently."
                            )));
                        }
                    }
                }
                out
            }
            Some(other) => {
                return Err(CliError::usage(format!(
                    "MCP server '{name}' has non-array args ({other}); refusing to guess."
                )));
            }
        };
        let mut changed = false;
        if ctx.uninstall {
            if is_wrapped(&command, &args) {
                if let Some(sep) = args.iter().position(|a| a == "--") {
                    if let Some(orig_command) = args.get(sep + 1) {
                        let orig_args: Vec<String> = args[sep + 2..].to_vec();
                        table.insert(
                            "command".into(),
                            toml::Value::String(orig_command.clone()),
                        );
                        table.insert(
                            "args".into(),
                            toml::Value::Array(
                                orig_args.into_iter().map(toml::Value::String).collect(),
                            ),
                        );
                        changed = true;
                    }
                } else {
                    plan.warnings.push(format!(
                        "server '{name}' looks wrapped but has no '--' separator; left alone"
                    ));
                }
            }
        } else if !is_wrapped(&command, &args) {
            let mut new_args = vec![
                "mcp-wrap".to_string(),
                "--server-id".to_string(),
                name.clone(),
                "--".to_string(),
                command.clone(),
            ];
            new_args.extend(args.iter().cloned());
            table.insert("command".into(), toml::Value::String(ctx.exe.clone()));
            table.insert(
                "args".into(),
                toml::Value::Array(new_args.into_iter().map(toml::Value::String).collect()),
            );
            changed = true;
        }
        if let Some(env_value) = table.get_mut("env") {
            let Some(env) = env_value.as_table_mut() else {
                return Err(CliError::usage(format!(
                    "MCP server '{name}' has a non-table env; refusing to guess."
                )));
            };
            let env_names: Vec<String> = env.keys().cloned().collect();
            for env_name in env_names {
                let value = env
                    .get(&env_name)
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if ctx.uninstall && env_name == "PELLICLE_LEASE_TOKEN_FILE" {
                    env.remove(&env_name);
                    changed = true;
                    continue;
                }
                if let Some(action) = env_entry_action(
                    &name,
                    &env_name,
                    value.as_deref(),
                    ctx,
                    &mut plan.scrubbed_env,
                ) {
                    match action {
                        Some(replacement) => {
                            env.insert(env_name, toml::Value::String(replacement));
                        }
                        None => {
                            env.remove(&env_name);
                        }
                    }
                    changed = true;
                }
            }
        }
        if !ctx.uninstall {
            if let Some(token_file) = &ctx.lease_token_file {
                if !table.contains_key("env") {
                    table.insert("env".into(), toml::Value::Table(Default::default()));
                }
                if let Some(env) = table.get_mut("env").and_then(|v| v.as_table_mut()) {
                    let want = token_file.display().to_string();
                    if env.get("PELLICLE_LEASE_TOKEN_FILE").and_then(|v| v.as_str())
                        != Some(want.as_str())
                    {
                        env.insert(
                            "PELLICLE_LEASE_TOKEN_FILE".into(),
                            toml::Value::String(want),
                        );
                        changed = true;
                    }
                }
            }
        }
        if changed {
            plan.changes.push((name.clone(), old_command(&command, &args)));
        }
    }
    if !plan.changes.is_empty() {
        plan.new_content = Some(
            toml::to_string_pretty(&doc)
                .map_err(|e| CliError::runtime(format!("Serialize failed: {e}")))?,
        );
    }
    Ok(plan)
}

fn backup_path(path: &Path) -> PathBuf {
    let file = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("mcp-config");
    path.with_file_name(format!("{file}.bak"))
}

/// Writes one planned config: 0600 backup first (unless disabled),
/// then an atomic replace. The new file keeps the owner's mode bits
/// and drops group/other access, since the config may reference
/// credential placeholders and a lease token file.
fn write_plan(plan: &PlanEntry, no_backup: bool) -> Result<(), CliError> {
    let Some(content) = &plan.new_content else {
        return Ok(());
    };
    if !no_backup {
        let original = fs::read(&plan.path).map_err(|e| {
            CliError::runtime(format!("Failed reading {} for backup: {e}", plan.path.display()))
        })?;
        write_file_atomic(&backup_path(&plan.path), &original, 0o600).map_err(|e| {
            CliError::runtime(format!(
                "Failed backing up {}: {e}",
                plan.path.display()
            ))
        })?;
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        let original_mode = fs::metadata(&plan.path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        (original_mode & 0o700).max(0o600)
    };
    #[cfg(not(unix))]
    let mode = 0o600;
    write_file_atomic(&plan.path, content.as_bytes(), mode).map_err(|e| {
        CliError::runtime(format!("Failed writing {}: {e}", plan.path.display()))
    })
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

pub fn run_mcp_install(opts: McpInstallOptions, ui: &Ui) -> Result<(), CliError> {
    let targets: Vec<McpHostConfig> = match &opts.config {
        Some(path) => {
            let is_toml = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("toml"))
                .unwrap_or(false);
            vec![McpHostConfig {
                name: "custom",
                path: path.clone(),
                format: if is_toml {
                    McpConfigFormat::Toml
                } else {
                    McpConfigFormat::Json
                },
            }]
        }
        None => {
            let all = mcp_host_configs();
            if let Some(want) = &opts.host {
                let found: Vec<McpHostConfig> = all
                    .into_iter()
                    .filter(|h| h.name.eq_ignore_ascii_case(want))
                    .collect();
                if found.is_empty() {
                    return Err(CliError::usage(format!("Unknown MCP host '{want}'.")).with_hint(
                        "Known hosts: claude-desktop, claude-code, cursor, vscode, windsurf, codex.",
                    ));
                }
                found
            } else {
                all.into_iter().filter(|h| h.path.exists()).collect()
            }
        }
    };
    if targets.is_empty() {
        return Err(CliError::not_initialized(
            "No MCP host configuration found on this machine.",
        )
        .with_hint("Pass --host <name> or --config <path> once the host has written its config."));
    }

    // Lease token handling: the token goes in a 0600 file, the host
    // config only references the path. Never plaintext in the config.
    let lease_token_file: Option<PathBuf> = if opts.uninstall {
        None
    } else if let Some(file) = &opts.lease_token_file {
        Some(absolute(file))
    } else if opts.lease_token.is_some() {
        default_lease_token_file().map(|p| absolute(&p))
    } else {
        None
    };

    let ctx = PatchContext {
        exe: current_exe(),
        only: opts.servers.clone(),
        uninstall: opts.uninstall,
        placeholder_env: opts.placeholder_env.clone(),
        lease_token_file: lease_token_file.clone(),
    };

    // Plan phase: parse and patch everything in memory. Nothing is
    // written until the plan is listed and confirmed.
    let mut plans: Vec<PlanEntry> = Vec::new();
    for t in &targets {
        if !t.path.exists() {
            return Err(
                CliError::not_initialized(format!("MCP config not found for '{}'.", t.name))
                    .with_location(t.path.display().to_string())
                    .with_hint("Start the host once so it writes its config, or pass --config <path>."),
            );
        }
        let mut plan = match t.format {
            McpConfigFormat::Json => plan_json(&t.path, &ctx)?,
            McpConfigFormat::Toml => plan_toml(&t.path, &ctx)?,
        };
        plan.host = t.name.to_string();
        plans.push(plan);
    }

    let total_changes: usize = plans.iter().map(|p| p.changes.len()).sum();
    let verb = if opts.uninstall { "unwrap" } else { "wrap" };

    if let Some(warning) = &opts.placeholder_warning {
        ui.warn(warning);
    }
    for plan in &plans {
        for warning in &plan.warnings {
            ui.warn(&format!("{}: {warning}", plan.host));
        }
    }

    if total_changes == 0 {
        ui.info(&format!("No MCP server entries needed {verb}ping."));
        return Ok(());
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    for plan in &plans {
        for (server, was) in &plan.changes {
            rows.push(vec![
                plan.host.clone(),
                plan.path.display().to_string(),
                server.clone(),
                was.clone(),
            ]);
        }
    }
    if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
        ui.print_structured(&rows)?;
    } else {
        ui.print_table(&["HOST", "CONFIG", "SERVER", "WAS"], &rows);
    }
    for plan in &plans {
        for scrubbed in &plan.scrubbed_env {
            ui.warn(&format!("{} env scrubbed: {scrubbed}", plan.host));
        }
    }
    if let Some(token_file) = &lease_token_file {
        ui.warn(&format!(
            "Lease token will live in {} (mode 0600); host configs only reference that path. It is a bearer credential: anyone who can read it as your user can use the lease until it expires or is revoked.",
            token_file.display()
        ));
    }

    if ui.dry_run {
        ui.info(&format!(
            "{} Would {verb} {total_changes} MCP server(s) across {} host config(s). No files changed.",
            ui.cyan("[dry-run]"),
            plans.iter().filter(|p| !p.changes.is_empty()).count()
        ));
        return Ok(());
    }

    let impact: Vec<String> = plans
        .iter()
        .filter(|p| !p.changes.is_empty())
        .map(|p| {
            format!(
                "{} {}: {verb} {} server(s){}",
                p.host,
                p.path.display(),
                p.changes.len(),
                if opts.no_backup {
                    ""
                } else {
                    ", backup written at 0600"
                }
            )
        })
        .collect();
    let confirmed = ui.confirm_destructive(
        &format!("{verb} {total_changes} MCP server(s) in host configs"),
        &impact,
    )?;
    if !confirmed {
        ui.info("Cancelled. No files changed.");
        return Ok(());
    }

    // Write the lease token file before configs reference it.
    if let (Some(token), Some(token_file)) = (&opts.lease_token, &lease_token_file) {
        if let Some(parent) = token_file.parent() {
            ensure_private_dir(parent).map_err(|e| {
                CliError::runtime(format!("Failed creating {}: {e}", parent.display()))
            })?;
        }
        write_file_atomic(token_file, format!("{token}\n").as_bytes(), 0o600).map_err(|e| {
            CliError::runtime(format!(
                "Failed writing lease token file {}: {e}",
                token_file.display()
            ))
        })?;
    } else if let Some(token_file) = &lease_token_file {
        if !token_file.exists() {
            ui.warn(&format!(
                "Lease token file {} does not exist yet; wrapped servers fail closed until you write a lease token there (mode 0600).",
                token_file.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(token_file) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    ui.warn(&format!(
                        "Lease token file {} has mode {mode:o}; tighten it to 0600.",
                        token_file.display()
                    ));
                }
            }
        }
    }

    for plan in &plans {
        write_plan(plan, opts.no_backup)?;
    }

    if opts.uninstall {
        ui.success(&format!("Unwrapped {total_changes} MCP server(s)."));
        ui.info(
            "Placeholder env entries were left in place: real keys scrubbed at install time cannot be restored from the config. Re-add them to the host config if the server needs them directly, and revoke the lease and delete the lease token file if you are done with Pellicle here.",
        );
    } else {
        ui.success(&format!("Wrapped {total_changes} MCP server(s)."));
        if lease_token_file.is_none() {
            ui.warn(
                "No lease token file referenced: wrapped servers fail closed until PELLICLE_LEASE_TOKEN_FILE points at a 0600 file holding a lease token.",
            );
            ui.info(&format!(
                "  Issue one with: {}",
                ui.cyan("pellicle lease issue --agent mcp-host --secret <id>")
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pellicle_mcp_install_{tag}_{}",
            pellicle_core::generate_id("t")
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ctx(uninstall: bool) -> PatchContext {
        let mut placeholder_env = BTreeMap::new();
        placeholder_env.insert(
            "GITHUB_TOKEN".to_string(),
            "pl_ph_github_deadbeef".to_string(),
        );
        PatchContext {
            exe: "/usr/local/bin/pellicle".into(),
            only: Vec::new(),
            uninstall,
            placeholder_env,
            lease_token_file: Some(PathBuf::from("/home/test/.config/pellicle/mcp-lease-token")),
        }
    }

    #[test]
    fn vscode_servers_key_placeholder_substitution_and_scrubbing() {
        let dir = temp_dir("vscode");
        let path = dir.join("mcp.json");
        fs::write(
            &path,
            r#"{
  "servers": {
    "github": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "server-github"],
      "env": {
        "GITHUB_TOKEN": "ghp_realkey123",
        "OTHER_API_KEY": "sk-real-other",
        "PLAIN_SETTING": "keep-me",
        "PELLICLE_LEASE_TOKEN": "pl_lease_plaintext"
      }
    },
    "remote": { "type": "http", "url": "https://example.com/mcp" }
  }
}"#,
        )
        .unwrap();
        let plan = plan_json(&path, &ctx(false)).unwrap();
        assert_eq!(plan.changes.len(), 1);
        let content = plan.new_content.unwrap();
        assert!(!content.contains("ghp_realkey123"), "{content}");
        assert!(!content.contains("sk-real-other"), "{content}");
        assert!(!content.contains("pl_lease_plaintext"), "{content}");
        assert!(content.contains("pl_ph_github_deadbeef"), "{content}");
        assert!(content.contains("keep-me"), "{content}");
        assert!(content.contains("PELLICLE_LEASE_TOKEN_FILE"), "{content}");
        assert!(content.contains("mcp-wrap"), "{content}");
        assert_eq!(plan.scrubbed_env.len(), 3, "{:?}", plan.scrubbed_env);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_string_args_are_an_error_not_dropped() {
        let dir = temp_dir("args");
        let path = dir.join("mcp.json");
        fs::write(
            &path,
            r#"{"mcpServers":{"s":{"command":"npx","args":["-y",42]}}}"#,
        )
        .unwrap();
        let err = plan_json(&path, &ctx(false)).unwrap_err();
        assert!(err.message.contains("non-string"), "{}", err.message);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstall_unwraps_and_removes_lease_reference() {
        let dir = temp_dir("uninstall");
        let path = dir.join("mcp.json");
        fs::write(
            &path,
            r#"{"mcpServers":{"github":{"command":"/usr/local/bin/pellicle","args":["mcp-wrap","--server-id","github","--","npx","-y","server-github"],"env":{"GITHUB_TOKEN":"pl_ph_github_deadbeef","PELLICLE_LEASE_TOKEN_FILE":"/home/test/.config/pellicle/mcp-lease-token"}}}}"#,
        )
        .unwrap();
        let plan = plan_json(&path, &ctx(true)).unwrap();
        assert_eq!(plan.changes.len(), 1);
        let content = plan.new_content.unwrap();
        assert!(content.contains("\"npx\""), "{content}");
        assert!(!content.contains("mcp-wrap"), "{content}");
        assert!(!content.contains("PELLICLE_LEASE_TOKEN_FILE"), "{content}");
        // Placeholder stays: the real key cannot be restored.
        assert!(content.contains("pl_ph_github_deadbeef"), "{content}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_plan_is_atomic_with_safe_modes_and_0600_backup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("write");
        let path = dir.join("mcp.json");
        fs::write(&path, r#"{"mcpServers":{"s":{"command":"npx","args":[]}}}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let plan = plan_json(&path, &ctx(false)).unwrap();
        write_plan(&plan, false).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "group/other bits must be stripped");
        let bak_mode = fs::metadata(backup_path(&path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bak_mode, 0o600);
        assert!(fs::read_to_string(&path).unwrap().contains("mcp-wrap"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_install_and_uninstall() {
        let dir = temp_dir("toml");
        let path = dir.join("config.toml");
        fs::write(
            &path,
            "[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"-y\", \"server-github\"]\n\n[mcp_servers.github.env]\nGITHUB_TOKEN = \"ghp_realkey123\"\n",
        )
        .unwrap();
        let plan = plan_toml(&path, &ctx(false)).unwrap();
        assert_eq!(plan.changes.len(), 1);
        let content = plan.new_content.clone().unwrap();
        assert!(!content.contains("ghp_realkey123"), "{content}");
        assert!(content.contains("pl_ph_github_deadbeef"), "{content}");
        fs::write(&path, &content).unwrap();
        let plan = plan_toml(&path, &ctx(true)).unwrap();
        assert_eq!(plan.changes.len(), 1);
        let content = plan.new_content.unwrap();
        assert!(content.contains("npx"), "{content}");
        assert!(!content.contains("mcp-wrap"), "{content}");
        let _ = fs::remove_dir_all(&dir);
    }
}
