//! Rewrites MCP host configuration files so their stdio servers run through
//! `pellicle mcp-wrap`, keeping real credentials out of the host process.
use crate::ui::{CliError, OutputFormat, Ui};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

enum McpConfigFormat {
    Json,
    Toml,
}

struct McpHostConfig {
    name: &'static str,
    path: PathBuf,
    format: McpConfigFormat,
}

struct McpWrapCommand {
    exe: String,
    lease_token: Option<String>,
}

impl McpWrapCommand {
    fn new(lease_token: Option<String>) -> Self {
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
            .unwrap_or_else(|| "pellicle".to_string());
        Self { exe, lease_token }
    }

    /// The wrapped argv: pellicle mcp-wrap --server-id <name> -- <original...>
    fn wrap(&self, server: &str, command: &str, args: &[String]) -> (String, Vec<String>) {
        let mut new_args = vec![
            "mcp-wrap".to_string(),
            "--server-id".to_string(),
            server.to_string(),
            "--".to_string(),
            command.to_string(),
        ];
        new_args.extend(args.iter().cloned());
        (self.exe.clone(), new_args)
    }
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

fn backup_file(path: &Path) -> Result<(), CliError> {
    let file = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("mcp-config");
    let bak = path.with_file_name(format!("{file}.bak"));
    fs::copy(path, &bak)
        .map_err(|e| CliError::runtime(format!("Failed backing up {}: {e}", path.display())))?;
    Ok(())
}

fn old_command(command: &str, args: &[String]) -> String {
    format!("{} {}", command, args.join(" ")).trim().to_string()
}

fn patch_json(
    path: &Path,
    wrap: &McpWrapCommand,
    only: &[String],
    write: bool,
    no_backup: bool,
) -> Result<Vec<(String, String)>, CliError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliError::runtime(format!("Failed reading {}: {e}", path.display())))?;
    let mut doc: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::runtime(format!("Invalid JSON in {}: {e}", path.display())))?;
    let Some(servers) = doc.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
        return Ok(Vec::new());
    };
    let mut changed = Vec::new();
    for (name, entry) in servers.iter_mut() {
        if !only.is_empty() && !only.iter().any(|s| s == name) {
            continue;
        }
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let Some(command) = obj.get("command").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let args: Vec<String> = obj
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if args.iter().any(|a| a == "mcp-wrap") {
            continue;
        }
        let (new_cmd, new_args) = wrap.wrap(name, &command, &args);
        obj.insert("command".into(), json!(new_cmd));
        obj.insert("args".into(), json!(new_args));
        if let Some(token) = &wrap.lease_token {
            if !obj.contains_key("env") {
                obj.insert("env".into(), json!({}));
            }
            if let Some(env) = obj.get_mut("env").and_then(|v| v.as_object_mut()) {
                env.insert("PELLICLE_LEASE_TOKEN".into(), json!(token));
            }
        }
        changed.push((name.clone(), old_command(&command, &args)));
    }
    if !changed.is_empty() && write {
        if !no_backup {
            backup_file(path)?;
        }
        let mut out = serde_json::to_string_pretty(&doc)
            .map_err(|e| CliError::runtime(format!("Serialize failed: {e}")))?;
        out.push('\n');
        fs::write(path, out)
            .map_err(|e| CliError::runtime(format!("Failed writing {}: {e}", path.display())))?;
    }
    Ok(changed)
}

fn patch_toml(
    path: &Path,
    wrap: &McpWrapCommand,
    only: &[String],
    write: bool,
    no_backup: bool,
) -> Result<Vec<(String, String)>, CliError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliError::runtime(format!("Failed reading {}: {e}", path.display())))?;
    let mut doc: toml::Value = toml::from_str(&raw)
        .map_err(|e| CliError::runtime(format!("Invalid TOML in {}: {e}", path.display())))?;
    let Some(servers) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) else {
        return Ok(Vec::new());
    };
    let mut changed = Vec::new();
    for (name, entry) in servers.iter_mut() {
        if !only.is_empty() && !only.iter().any(|s| s == name) {
            continue;
        }
        let Some(table) = entry.as_table_mut() else {
            continue;
        };
        let Some(command) = table.get("command").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let args: Vec<String> = table
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if args.iter().any(|a| a == "mcp-wrap") {
            continue;
        }
        let (new_cmd, new_args) = wrap.wrap(name, &command, &args);
        table.insert("command".into(), toml::Value::String(new_cmd));
        table.insert(
            "args".into(),
            toml::Value::Array(new_args.into_iter().map(toml::Value::String).collect()),
        );
        if let Some(token) = &wrap.lease_token {
            if !table.contains_key("env") {
                table.insert("env".into(), toml::Value::Table(Default::default()));
            }
            if let Some(env) = table.get_mut("env").and_then(|v| v.as_table_mut()) {
                env.insert(
                    "PELLICLE_LEASE_TOKEN".into(),
                    toml::Value::String(token.clone()),
                );
            }
        }
        changed.push((name.clone(), old_command(&command, &args)));
    }
    if !changed.is_empty() && write {
        if !no_backup {
            backup_file(path)?;
        }
        let out = toml::to_string_pretty(&doc)
            .map_err(|e| CliError::runtime(format!("Serialize failed: {e}")))?;
        fs::write(path, out)
            .map_err(|e| CliError::runtime(format!("Failed writing {}: {e}", path.display())))?;
    }
    Ok(changed)
}

pub fn run_mcp_install(
    host: Option<String>,
    config: Option<PathBuf>,
    servers: Vec<String>,
    lease_token: Option<String>,
    no_backup: bool,
    ui: &Ui,
) -> Result<(), CliError> {
    let wrap = McpWrapCommand::new(lease_token.clone());
    let targets: Vec<McpHostConfig> = match config {
        Some(path) => {
            let is_toml = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("toml"))
                .unwrap_or(false);
            vec![McpHostConfig {
                name: "custom",
                path,
                format: if is_toml {
                    McpConfigFormat::Toml
                } else {
                    McpConfigFormat::Json
                },
            }]
        }
        None => {
            let all = mcp_host_configs();
            if let Some(want) = &host {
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

    let mut rows: Vec<Vec<String>> = Vec::new();
    for t in &targets {
        if !t.path.exists() {
            return Err(
                CliError::not_initialized(format!("MCP config not found for '{}'.", t.name))
                    .with_location(t.path.display().to_string())
                    .with_hint("Start the host once so it writes its config, or pass --config <path>."),
            );
        }
        let changed = match t.format {
            McpConfigFormat::Json => patch_json(&t.path, &wrap, &servers, !ui.dry_run, no_backup)?,
            McpConfigFormat::Toml => patch_toml(&t.path, &wrap, &servers, !ui.dry_run, no_backup)?,
        };
        for (server, old) in changed {
            rows.push(vec![
                t.name.to_string(),
                t.path.display().to_string(),
                server,
                old,
            ]);
        }
    }

    if rows.is_empty() {
        ui.info("No MCP server entries needed wrapping.");
    } else if matches!(ui.format, OutputFormat::Json | OutputFormat::Yaml) {
        ui.print_structured(&rows)?;
    } else {
        ui.print_table(&["HOST", "CONFIG", "SERVER", "WAS"], &rows);
        if ui.dry_run {
            ui.info(&format!("{} No files changed.", ui.cyan("[dry-run]")));
        } else {
            ui.success(&format!("Wrapped {} MCP server(s).", rows.len()));
        }
    }
    if lease_token.is_none() {
        ui.warn(
            "No lease token baked in: wrapped servers fail closed until PELLICLE_LEASE_TOKEN is set in their env.",
        );
        ui.info(&format!(
            "  Issue one with: {}",
            ui.cyan("pellicle lease issue --agent mcp-host --secret <id>")
        ));
    }
    Ok(())
}
