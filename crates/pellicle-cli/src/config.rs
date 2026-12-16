use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Preferences {
    #[serde(default = "default_color_pref")]
    pub color: String,
    #[serde(default = "default_output_pref")]
    pub output: String,
    #[serde(default)]
    pub quiet: bool,
    #[serde(default)]
    pub verbose: bool,
}

fn default_color_pref() -> String {
    "auto".to_string()
}

fn default_output_pref() -> String {
    "table".to_string()
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            color: default_color_pref(),
            output: default_output_pref(),
            quiet: false,
            verbose: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub vault: Option<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    #[serde(default)]
    pub ca_cert: Option<String>,
    #[serde(default)]
    pub ca_key: Option<String>,
    #[serde(default)]
    pub remote_vault: Option<String>,
    #[serde(default)]
    pub vault_ca: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub exfil_mode: Option<String>,
    #[serde(default)]
    pub lease_failure_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PellicleConfig {
    #[serde(default = "default_profile_name")]
    pub active_profile: String,
    #[serde(default)]
    pub preferences: Preferences,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub aliases: BTreeMap<String, Vec<String>>,
}

fn default_profile_name() -> String {
    "default".to_string()
}

impl Default for PellicleConfig {
    fn default() -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "default".to_string(),
            ProfileConfig {
                vault: Some(".pellicle/vault.enc".to_string()),
                key_file: Some(".pellicle/master.key".to_string()),
                ca_cert: Some(".pellicle/ca.crt".to_string()),
                ca_key: Some(".pellicle/ca.key".to_string()),
                listen: Some("127.0.0.1:8800".to_string()),
                ..Default::default()
            },
        );
        Self {
            active_profile: default_profile_name(),
            preferences: Preferences::default(),
            profiles,
            aliases: BTreeMap::new(),
        }
    }
}

pub fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_path) = std::env::var("PELLICLE_CONFIG") {
        if !env_path.trim().is_empty() {
            return PathBuf::from(env_path);
        }
    }
    let local = PathBuf::from(".pellicle/config.toml");
    if local.exists() {
        return local;
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("pellicle/config.toml");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config/pellicle/config.toml");
        }
    }
    local
}

pub fn load_config(path: &Path) -> PellicleConfig {
    if !path.exists() {
        return PellicleConfig::default();
    }
    match fs::read_to_string(path) {
        Ok(raw) => toml::from_str::<PellicleConfig>(&raw).unwrap_or_default(),
        Err(_) => PellicleConfig::default(),
    }
}

pub fn save_config(path: &Path, cfg: &PellicleConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            pellicle_core::ensure_private_dir(parent)?;
        }
    }
    let raw = toml::to_string_pretty(cfg).map_err(|e| std::io::Error::other(e.to_string()))?;
    fs::write(path, raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Expands a user-defined alias if the first non-flag command token matches `cfg.aliases`.
pub fn expand_user_alias(args: Vec<String>, cfg: &PellicleConfig) -> Vec<String> {
    if cfg.aliases.is_empty() || args.len() <= 1 {
        return args;
    }
    let flags_with_value = [
        "--vault",
        "--key-file",
        "--master-key",
        "--remote-vault",
        "--vault-token",
        "--vault-ca",
        "--profile",
        "-p",
        "--config",
        "--output",
        "-o",
        "--color",
    ];
    let mut i = 1;
    while i < args.len() {
        let tok = &args[i];
        if tok.starts_with('-') {
            if flags_with_value.contains(&tok.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(expansion) = cfg.aliases.get(tok) {
            let mut out = Vec::with_capacity(args.len() + expansion.len());
            out.extend_from_slice(&args[..i]);
            out.extend(expansion.iter().cloned());
            out.extend_from_slice(&args[i + 1..]);
            return out;
        }
        break;
    }
    args
}
