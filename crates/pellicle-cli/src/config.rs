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

impl ProfileConfig {
    /// Parses the profile exfil_mode. Unknown values are an error,
    /// not a silent default: a typo must not quietly change security
    /// behaviour.
    pub fn exfil_mode(&self) -> Result<Option<pellicle_core::ExfilMode>, String> {
        match self.exfil_mode.as_deref() {
            None => Ok(None),
            Some("passthrough_dummy") => Ok(Some(pellicle_core::ExfilMode::PassthroughDummy)),
            Some("block") => Ok(Some(pellicle_core::ExfilMode::Block)),
            Some(other) => Err(format!(
                "unknown exfil_mode '{other}' in profile (expected passthrough_dummy or block)"
            )),
        }
    }

    pub fn lease_failure_mode(
        &self,
    ) -> Result<Option<pellicle_core::LeaseFailureMode>, String> {
        match self.lease_failure_mode.as_deref() {
            None => Ok(None),
            Some("fail_closed") => Ok(Some(pellicle_core::LeaseFailureMode::FailClosed)),
            Some("passthrough_dummy") => {
                Ok(Some(pellicle_core::LeaseFailureMode::PassthroughDummy))
            }
            Some(other) => Err(format!(
                "unknown lease_failure_mode '{other}' in profile (expected fail_closed or passthrough_dummy)"
            )),
        }
    }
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

/// Where the effective config came from, and whether a repo-local
/// config was ignored for trust reasons.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub path: PathBuf,
    /// A `.pellicle/config.toml` in the working directory that exists
    /// but was not trusted, so it was ignored. The caller warns.
    pub ignored_local: Option<PathBuf>,
}

fn user_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Some(PathBuf::from(xdg).join("pellicle/config.toml"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Some(PathBuf::from(home).join(".config/pellicle/config.toml"));
        }
    }
    None
}

fn local_config_trusted() -> bool {
    matches!(
        std::env::var("PELLICLE_TRUST_LOCAL_CONFIG")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

/// Resolves the config path with a trust model: an explicit --config
/// or $PELLICLE_CONFIG is trusted because the operator named it. A
/// repo-local `.pellicle/config.toml` is NOT auto-trusted: it can
/// define aliases that expand to arbitrary commands and profiles that
/// point at attacker chosen vaults, so merely cd-ing into a repo must
/// not arm it. It is ignored (with a warning from the caller) unless
/// PELLICLE_TRUST_LOCAL_CONFIG=1. Otherwise the user config under
/// ~/.config/pellicle is used.
pub fn resolve_config(explicit: Option<&Path>) -> ResolvedConfig {
    if let Some(p) = explicit {
        return ResolvedConfig {
            path: p.to_path_buf(),
            ignored_local: None,
        };
    }
    if let Ok(env_path) = std::env::var("PELLICLE_CONFIG") {
        if !env_path.trim().is_empty() {
            return ResolvedConfig {
                path: PathBuf::from(env_path),
                ignored_local: None,
            };
        }
    }
    let local = PathBuf::from(".pellicle/config.toml");
    if local.exists() && local_config_trusted() {
        return ResolvedConfig {
            path: local,
            ignored_local: None,
        };
    }
    let ignored_local = if local.exists() {
        Some(local.clone())
    } else {
        None
    };
    match user_config_path() {
        Some(user) => ResolvedConfig {
            path: user,
            ignored_local,
        },
        None => ResolvedConfig {
            // No user config dir available. Fall back to the local
            // path for saving, but an existing untrusted local file
            // is still not loaded (load_config is only called on the
            // resolved path by main when it is trusted or user owned;
            // see main). Mark it ignored so the warning prints.
            path: local,
            ignored_local,
        },
    }
}

const TOP_LEVEL_KEYS: &[&str] = &["active_profile", "preferences", "profiles", "aliases"];
const PREFERENCE_KEYS: &[&str] = &["color", "output", "quiet", "verbose"];
const PROFILE_KEYS: &[&str] = &[
    "vault",
    "key_file",
    "ca_cert",
    "ca_key",
    "remote_vault",
    "vault_ca",
    "listen",
    "exfil_mode",
    "lease_failure_mode",
];

fn unknown_field_warnings(doc: &toml::Value) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(table) = doc.as_table() else {
        return warnings;
    };
    for key in table.keys() {
        if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
            warnings.push(format!("unknown config field '{key}' (ignored)"));
        }
    }
    if let Some(prefs) = table.get("preferences").and_then(|v| v.as_table()) {
        for key in prefs.keys() {
            if !PREFERENCE_KEYS.contains(&key.as_str()) {
                warnings.push(format!("unknown preferences field '{key}' (ignored)"));
            }
        }
    }
    if let Some(profiles) = table.get("profiles").and_then(|v| v.as_table()) {
        for (name, profile) in profiles {
            if let Some(profile) = profile.as_table() {
                for key in profile.keys() {
                    if !PROFILE_KEYS.contains(&key.as_str()) {
                        warnings.push(format!(
                            "unknown field '{key}' in profile '{name}' (ignored)"
                        ));
                    }
                }
            }
        }
    }
    warnings
}

/// Loads config. A missing file is the default config. A malformed
/// file is an error, never a silent default: quietly falling back
/// could point the CLI at a different vault than the operator wrote.
/// Unknown fields are warnings, returned for the caller to print.
/// Invalid exfil_mode or lease_failure_mode values are errors.
pub fn load_config(path: &Path) -> Result<(PellicleConfig, Vec<String>), String> {
    if !path.exists() {
        return Ok((PellicleConfig::default(), Vec::new()));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("could not read config {}: {e}", path.display()))?;
    let doc: toml::Value = toml::from_str(&raw)
        .map_err(|e| format!("malformed config {}: {e}", path.display()))?;
    let warnings = unknown_field_warnings(&doc);
    let cfg: PellicleConfig = toml::from_str(&raw)
        .map_err(|e| format!("malformed config {}: {e}", path.display()))?;
    for (name, profile) in &cfg.profiles {
        profile
            .exfil_mode()
            .map_err(|e| format!("{e} (profile '{name}', {})", path.display()))?;
        profile
            .lease_failure_mode()
            .map_err(|e| format!("{e} (profile '{name}', {})", path.display()))?;
    }
    Ok((cfg, warnings))
}

pub fn save_config(path: &Path, cfg: &PellicleConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            pellicle_core::ensure_private_dir(parent)?;
        }
    }
    let raw = toml::to_string_pretty(cfg).map_err(|e| std::io::Error::other(e.to_string()))?;
    pellicle_core::write_file_atomic(path, raw.as_bytes(), 0o600)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config(tag: &str, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pellicle_config_{tag}_{}",
            pellicle_core::generate_id("t")
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn malformed_config_is_an_error_not_a_default() {
        let path = temp_config("malformed", "this is [not toml");
        assert!(load_config(&path).is_err());
        let path = temp_config("badtype", "active_profile = 42\n");
        assert!(load_config(&path).is_err());
    }

    #[test]
    fn unknown_fields_warn_and_modes_parse() {
        let path = temp_config(
            "unknown",
            "active_profile = \"default\"\nmystery = true\n\n[preferences]\ncolor = \"auto\"\nshiny = 1\n\n[profiles.default]\nvault = \".pellicle/vault.enc\"\nexfil_mode = \"block\"\nlease_failure_mode = \"passthrough_dummy\"\nbogus = \"x\"\n",
        );
        let (cfg, warnings) = load_config(&path).unwrap();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        let profile = &cfg.profiles["default"];
        assert_eq!(
            profile.exfil_mode().unwrap(),
            Some(pellicle_core::ExfilMode::Block)
        );
        assert_eq!(
            profile.lease_failure_mode().unwrap(),
            Some(pellicle_core::LeaseFailureMode::PassthroughDummy)
        );
    }

    #[test]
    fn invalid_mode_value_is_an_error() {
        let path = temp_config(
            "badmode",
            "[profiles.default]\nexfil_mode = \"sometimes\"\n",
        );
        let err = load_config(&path).unwrap_err();
        assert!(err.contains("exfil_mode"), "{err}");
    }

    #[test]
    fn explicit_config_path_is_trusted() {
        let path = PathBuf::from(".pellicle/config.toml");
        let resolved = resolve_config(Some(&path));
        assert_eq!(resolved.path, path);
        assert!(resolved.ignored_local.is_none());
    }
}
