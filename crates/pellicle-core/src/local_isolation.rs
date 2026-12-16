//! Local isolation helpers: sanitized child environments and private
//! state files. These reduce accidental leakage to child processes and
//! other local users. They do not isolate a hostile process running as
//! the same user, which can read the same files the operator can.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Environment variables passed to children by default. Deliberately
/// excludes anything credential shaped: no API keys, no tokens, and no
/// Pellicle control variables.
pub const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    "PWD",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

/// Names that are never passed to a child, even when explicitly
/// requested with a pass-through option. These are Pellicle's own
/// control credentials.
pub const CHILD_ENV_HARD_DENY: &[&str] = &[
    "PELLICLE_MASTER_KEY",
    "PELLICLE_VAULT_TOKEN",
    "PELLICLE_LEASE_TOKEN",
    "PELLICLE_VAULTD_PROXY_TOKEN",
    "PELLICLE_VAULTD_ADMIN_TOKEN",
    "PELLICLE_PROXY_AUTH_TOKEN",
];

/// True for names that look credential shaped. Explicit pass-through of
/// such a name is refused unless it is on the allowlist, so a stray
/// `--pass-env OPENAI_API_KEY` cannot quietly hand the real secret to
/// the agent. Callers that truly need a non-secret variable with a
/// credential shaped name should rename it.
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if CHILD_ENV_HARD_DENY.contains(&upper.as_str()) {
        return true;
    }
    if upper.starts_with("PELLICLE_") {
        return true;
    }
    const MARKERS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "CREDENTIAL",
        "AUTH",
        "SESSION",
        "COOKIE",
        "BEARER",
    ];
    MARKERS.iter().any(|m| upper.contains(m))
}

fn is_allowlisted(name: &str) -> bool {
    CHILD_ENV_ALLOWLIST.contains(&name) || name.starts_with("LC_")
}

/// Builds the environment for a child process from `vars` (usually the
/// parent environment). Only allowlisted names survive, plus names the
/// operator explicitly listed in `pass_through`. Sensitive names are
/// dropped even when explicitly requested. Returns the environment and
/// the list of explicitly requested names that were refused.
pub fn sanitize_child_env_from<I>(
    vars: I,
    pass_through: &[String],
) -> (BTreeMap<String, String>, Vec<String>)
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut refused: Vec<String> = Vec::new();
    for name in pass_through {
        if is_sensitive_env_name(name) && !is_allowlisted(name) {
            refused.push(name.clone());
        }
    }
    let mut out = BTreeMap::new();
    for (name, value) in vars {
        if is_allowlisted(&name)
            || (pass_through.iter().any(|p| p == &name) && !is_sensitive_env_name(&name))
        {
            out.insert(name, value);
        }
    }
    (out, refused)
}

/// Sanitizes the current process environment for a child process.
pub fn sanitize_child_env(pass_through: &[String]) -> (BTreeMap<String, String>, Vec<String>) {
    sanitize_child_env_from(std::env::vars(), pass_through)
}

/// Fsyncs a directory so a creation or rename inside it is durable.
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn refuse_symlink(path: &Path, what: &str) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {what} through symlink {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Creates `dir` (and parents) and enforces mode 0700 on Unix. A
/// symlinked state directory is refused: state must live where the
/// operator pointed, not where a planted link redirects it. An
/// existing directory is tightened to 0700 and the mode is verified,
/// because the state directory holds the vault, master key, and CA
/// key, so a permissive mode is never intentional.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    refuse_symlink(dir, "state directory")?;
    fs::create_dir_all(dir)?;
    refuse_symlink(dir, "state directory")?;
    if !fs::metadata(dir)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("state path {} is not a directory", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let mode = fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "state directory {} has mode {mode:o}, want 700",
                    dir.display()
                ),
            ));
        }
        fsync_dir(parent_dir(dir))?;
    }
    Ok(())
}

/// Ensures the parent directory of `path` exists as a private (0700)
/// directory. No-op when `path` has no parent component.
pub fn ensure_private_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => ensure_private_dir(parent),
        _ => Ok(()),
    }
}

fn open_exclusive(path: &Path, mode: u32) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW on top of O_EXCL: a planted symlink at a key
        // path is never followed, even in a race.
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    opts.open(path)
}

/// Creates a new file with the given Unix mode using O_EXCL (and
/// O_NOFOLLOW on Unix), writes `contents`, fsyncs the file and its
/// directory. Fails if the file already exists.
pub fn write_file_exclusive(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    ensure_private_parent(path)?;
    refuse_symlink(path, "file")?;
    let mut file = open_exclusive(path, mode)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fsync_dir(parent_dir(path))
}

/// Creates a new private file (mode 0600 on Unix) with `O_EXCL`,
/// writes `contents`, and fsyncs file and directory before
/// returning. Fails if the file already exists, so an attacker
/// planted symlink or pre-created file at a key path is never
/// silently followed or overwritten.
pub fn write_private_file_exclusive(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_file_exclusive(path, contents, 0o600)
}

fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let dir = parent_dir(path);
    fs::create_dir_all(dir)?;
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let mut last_err: Option<io::Error> = None;
    for _ in 0..16 {
        // Unpredictable temp name from the OS RNG, created O_EXCL:
        // a pre-planted temp path cannot be followed or guessed.
        let mut random = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);
        let tmp = dir.join(format!(".{base}.tmp.{}", hex::encode(random)));
        let mut file = match open_exclusive(&tmp, mode) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        }
        let write_result = file.write_all(contents).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        return fsync_dir(dir);
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("could not create temp file")))
}

/// Writes a private file (mode 0600 on Unix), replacing any existing
/// contents atomically: unpredictable O_EXCL temp file, fsync,
/// rename, fsync directory. Refuses to write through a symlink, so
/// state files (keys, CA key, tokens) cannot be redirected.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    ensure_private_parent(path)?;
    refuse_symlink(path, "private file")?;
    atomic_write(path, contents, 0o600)
}

/// Atomically writes a state file with the given Unix mode,
/// refusing symlinks at the target. Use for everything Pellicle
/// owns: config, CA cert and bundle, placeholder env files, token
/// files. Temp names are unpredictable, the temp file is O_EXCL,
/// and both file and directory are fsynced.
pub fn write_state_file_atomic(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    refuse_symlink(path, "state file")?;
    atomic_write(path, contents, mode)
}

/// Atomically writes `contents` to `path` with the given Unix mode:
/// unpredictable temp file in the same directory (O_EXCL), fsync,
/// rename over the target, fsync the directory. If `path` is a
/// symlink, the link target is replaced atomically and the symlink
/// itself is preserved. This variant is only for files the operator
/// owns outside Pellicle state, such as MCP host configs in a
/// dotfiles setup; Pellicle state uses `write_state_file_atomic`.
pub fn write_file_atomic(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let target = match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    };
    atomic_write(&target, contents, mode)
}

/// True when two paths live in the same directory, comparing
/// canonicalized parents when possible. Used to warn when the master
/// key sits beside the vault it decrypts.
pub fn same_directory(a: &Path, b: &Path) -> bool {
    fn parent_key(p: &Path) -> std::path::PathBuf {
        let parent = p.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf())
    }
    parent_key(a) == parent_key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn child_env_drops_secrets_and_pellicle_control_vars() {
        let (env, refused) = sanitize_child_env_from(
            vars(&[
                ("PATH", "/usr/bin"),
                ("HOME", "/home/agent"),
                ("LANG", "en_US.UTF-8"),
                ("LC_TIME", "C"),
                ("OPENAI_API_KEY", "real"),
                ("AWS_SECRET_ACCESS_KEY", "real"),
                ("PELLICLE_MASTER_KEY", "real"),
                ("PELLICLE_VAULT_TOKEN", "real"),
                ("PELLICLE_LEASE_TOKEN", "real"),
                ("MY_FEATURE_FLAG", "on"),
            ]),
            &["MY_FEATURE_FLAG".to_string()],
        );
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/agent"));
        assert_eq!(env.get("LC_TIME").map(String::as_str), Some("C"));
        assert_eq!(env.get("MY_FEATURE_FLAG").map(String::as_str), Some("on"));
        for dropped in [
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "PELLICLE_MASTER_KEY",
            "PELLICLE_VAULT_TOKEN",
            "PELLICLE_LEASE_TOKEN",
        ] {
            assert!(!env.contains_key(dropped), "{dropped} leaked to child");
        }
        assert!(refused.is_empty());
    }

    #[test]
    fn explicit_pass_through_cannot_smuggle_credentials() {
        let (env, refused) = sanitize_child_env_from(
            vars(&[
                ("OPENAI_API_KEY", "real"),
                ("PELLICLE_MASTER_KEY", "real"),
                ("GITHUB_TOKEN", "real"),
            ]),
            &[
                "OPENAI_API_KEY".to_string(),
                "PELLICLE_MASTER_KEY".to_string(),
                "GITHUB_TOKEN".to_string(),
            ],
        );
        assert!(env.is_empty());
        assert_eq!(refused.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_and_key_file_modes_and_exclusive_create() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("pellicle_iso_{}", crate::generate_id("t")));
        let dir = base.join("state");
        ensure_private_dir(&dir).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let key = dir.join("master.key");
        write_private_file_exclusive(&key, b"deadbeef").unwrap();
        let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Second exclusive create must fail rather than overwrite.
        assert!(write_private_file_exclusive(&key, b"other").is_err());
        assert_eq!(fs::read(&key).unwrap(), b"deadbeef");

        // write_private_file tightens a pre-existing permissive file.
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&key, b"cafe").unwrap();
        let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&key).unwrap(), b"cafe");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn state_writes_refuse_symlinks_and_private_dir_is_enforced() {
        let base = std::env::temp_dir().join(format!("pellicle_sym_{}", crate::generate_id("t")));
        let dir = base.join("state");
        ensure_private_dir(&dir).unwrap();
        let outside = base.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let link = dir.join("ca.key");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(write_private_file(&link, b"secret").is_err());
        assert!(write_state_file_atomic(&link, b"secret", 0o600).is_err());
        assert!(write_private_file_exclusive(&link, b"secret").is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"original");

        // A symlinked state directory is refused, not followed.
        let dir_link = base.join("state-link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(ensure_private_dir(&dir_link).is_err());

        // Atomic state write lands with the requested mode and no
        // temp files are left behind.
        let target = dir.join("config.toml");
        write_state_file_atomic(&target, b"x = 1\n", 0o600).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn same_directory_detects_key_beside_vault() {
        assert!(same_directory(
            Path::new(".pellicle/master.key"),
            Path::new(".pellicle/vault.enc")
        ));
        assert!(!same_directory(
            Path::new("/etc/pellicle/master.key"),
            Path::new(".pellicle/vault.enc")
        ));
    }
}
