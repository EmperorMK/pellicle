use clap::ValueEnum;
use pellicle_core::VaultError;
use serde::Serialize;
use serde_json::Value;
use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
    Yaml,
    Plain,
}

#[derive(Clone)]
pub struct Ui {
    pub color_out: bool,
    pub color_err: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub non_interactive: bool,
    pub yes: bool,
    pub dry_run: bool,
    pub format: OutputFormat,
}

impl Ui {
    pub fn new(
        color: ColorMode,
        format: OutputFormat,
        quiet: bool,
        verbose: bool,
        non_interactive: bool,
        yes: bool,
        dry_run: bool,
    ) -> Self {
        let no_color_env = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
        let (color_out, color_err) = match color {
            ColorMode::Always => (true, true),
            ColorMode::Never => (false, false),
            ColorMode::Auto => {
                if no_color_env {
                    (false, false)
                } else {
                    (io::stdout().is_terminal(), io::stderr().is_terminal())
                }
            }
        };
        Self {
            color_out,
            color_err,
            quiet,
            verbose,
            non_interactive,
            yes,
            dry_run,
            format,
        }
    }

    pub fn is_tty_in(&self) -> bool {
        !self.non_interactive && io::stdin().is_terminal()
    }

    fn style(&self, code: &str, text: &str, is_err: bool) -> String {
        let enabled = if is_err {
            self.color_err
        } else {
            self.color_out
        };
        if enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn green(&self, text: &str) -> String {
        self.style("32", text, false)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.style("33", text, false)
    }

    pub fn red_err(&self, text: &str) -> String {
        self.style("31;1", text, true)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.style("36", text, false)
    }

    pub fn bold(&self, text: &str) -> String {
        self.style("1", text, false)
    }

    pub fn dim(&self, text: &str) -> String {
        self.style("2", text, false)
    }

    pub fn success(&self, msg: &str) {
        if !self.quiet {
            safe_println(&format!("{} {}", self.green("✓"), msg));
        }
    }

    pub fn warn(&self, msg: &str) {
        if !self.quiet {
            let prefix = self.style("33;1", "!", true);
            eprintln!("{prefix} {msg}");
        }
    }

    pub fn info(&self, msg: &str) {
        if !self.quiet {
            safe_println(msg);
        }
    }

    pub fn verbose(&self, msg: &str) {
        if self.verbose && !self.quiet {
            let tag = self.style("2", "[debug]", true);
            eprintln!("{tag} {msg}");
        }
    }

    pub fn spinner(&self, label: &str) -> Spinner {
        if self.quiet || !io::stderr().is_terminal() {
            return Spinner {
                stop: None,
                handle: None,
            };
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let msg = label.to_string();
        let color = self.color_err;
        let handle = thread::spawn(move || {
            let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let mut idx = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                let frame = frames[idx % frames.len()];
                if color {
                    eprint!("\r\x1b[36m{frame}\x1b[0m {msg}");
                } else {
                    eprint!("\r{frame} {msg}");
                }
                let _ = io::stderr().flush();
                idx += 1;
                thread::sleep(Duration::from_millis(80));
            }
            eprint!("\r\x1b[2K");
            let _ = io::stderr().flush();
        });
        Spinner {
            stop: Some(stop),
            handle: Some(handle),
        }
    }

    pub fn print_structured<T: Serialize>(&self, value: &T) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Json => {
                let s = serde_json::to_string_pretty(value)
                    .map_err(|e| CliError::runtime(format!("JSON serialization failed: {e}")))?;
                safe_println(&s);
            }
            OutputFormat::Yaml => {
                let v = serde_json::to_value(value)
                    .map_err(|e| CliError::runtime(format!("YAML serialization failed: {e}")))?;
                safe_print(&value_to_yaml(&v, 0));
            }
            OutputFormat::Plain | OutputFormat::Table => {
                let s = serde_json::to_string_pretty(value)
                    .map_err(|e| CliError::runtime(format!("serialization failed: {e}")))?;
                safe_println(&s);
            }
        }
        Ok(())
    }

    pub fn print_table(&self, headers: &[&str], rows: &[Vec<String>]) {
        if rows.is_empty() {
            return;
        }
        if self.format == OutputFormat::Plain {
            for row in rows {
                safe_println(&row.join("\t"));
            }
            return;
        }
        let mut widths: Vec<usize> = headers.iter().map(|h| visible_len(h)).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    widths[i] = widths[i].max(visible_len(cell));
                }
            }
        }

        let header_line: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| pad_cell(&self.bold(h), widths[i]))
            .collect();
        safe_println(&format!("  {}", header_line.join("   ")));

        let sep_line: Vec<String> = widths.iter().map(|w| self.dim(&"─".repeat(*w))).collect();
        safe_println(&format!("  {}", sep_line.join("   ")));

        for row in rows {
            let padded: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(i, cell)| pad_cell(cell, widths.get(i).copied().unwrap_or(0)))
                .collect();
            safe_println(&format!("  {}", padded.join("   ")));
        }
    }

    pub fn prompt_text(&self, label: &str, default: Option<&str>) -> Result<String, CliError> {
        if self.non_interactive {
            return if let Some(d) = default {
                Ok(d.to_string())
            } else {
                Err(
                    CliError::usage(format!("missing required value for '{label}'")).with_hint(
                        "Pass the corresponding flag explicitly or remove --non-interactive.",
                    ),
                )
            };
        }
        if let Some(d) = default {
            eprint!(
                "{} {} {}: ",
                self.cyan("?"),
                label,
                self.dim(&format!("[{d}]"))
            );
        } else {
            eprint!("{} {}: ", self.cyan("?"), label);
        }
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::runtime(format!("failed reading input: {e}")))?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            if let Some(d) = default {
                return Ok(d.to_string());
            }
        }
        Ok(trimmed)
    }

    pub fn prompt_secret(&self, label: &str) -> Result<String, CliError> {
        if self.non_interactive {
            return Err(
                CliError::usage(format!("missing secret value for '{label}'")).with_hint(
                    "Pass --secret <value> or pipe via --secret-stdin in non-interactive mode.",
                ),
            );
        }
        if io::stdin().is_terminal() {
            let prompt = format!("{} {}: ", self.cyan("?"), label);
            let val = rpassword::prompt_password(prompt)
                .map_err(|e| CliError::runtime(format!("failed reading hidden secret: {e}")))?;
            Ok(val.trim_end_matches(['\r', '\n']).to_string())
        } else {
            let mut line = String::new();
            io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| CliError::runtime(format!("failed reading secret from stdin: {e}")))?;
            Ok(line.trim_end_matches(['\r', '\n']).to_string())
        }
    }

    pub fn prompt_select(
        &self,
        label: &str,
        options: &[(&str, &str)],
        default_idx: usize,
    ) -> Result<usize, CliError> {
        if self.non_interactive || !io::stdin().is_terminal() {
            return Ok(default_idx);
        }
        eprintln!("\n{} {}", self.cyan("?"), self.bold(label));
        for (idx, (title, desc)) in options.iter().enumerate() {
            let marker = if idx == default_idx {
                self.cyan(">")
            } else {
                " ".to_string()
            };
            eprintln!(
                "  {marker} [{}] {} {}",
                idx + 1,
                title,
                self.dim(&format!(": {desc}"))
            );
        }
        eprint!(
            "  Choose [1-{}] {}: ",
            options.len(),
            self.dim(&format!("[{}]", default_idx + 1))
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::runtime(format!("failed reading choice: {e}")))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(default_idx);
        }
        match trimmed.parse::<usize>() {
            Ok(n) if n >= 1 && n <= options.len() => Ok(n - 1),
            _ => Err(CliError::usage(format!("invalid selection '{trimmed}'"))
                .with_hint(format!("Enter a number between 1 and {}.", options.len()))),
        }
    }

    pub fn confirm_destructive(
        &self,
        action_summary: &str,
        impact_lines: &[String],
    ) -> Result<bool, CliError> {
        if self.dry_run {
            self.info(&format!(
                "{} Would {}: {}",
                self.cyan("[dry-run]"),
                action_summary,
                impact_lines.join("; ")
            ));
            return Ok(false);
        }
        if self.yes {
            return Ok(true);
        }
        if self.non_interactive || !io::stdin().is_terminal() {
            return Err(CliError::usage(format!(
                "confirmation required before {action_summary}"
            ))
            .with_hint("Re-run with --yes (-y) to confirm in non-interactive mode, or --dry-run to preview."));
        }
        eprintln!(
            "\n{} About to {}:",
            self.style("33;1", "!", true),
            action_summary
        );
        for line in impact_lines {
            eprintln!("  • {line}");
        }
        eprint!("  Proceed? [y/N]: ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::runtime(format!("failed reading confirmation: {e}")))?;
        let ans = line.trim().to_ascii_lowercase();
        Ok(ans == "y" || ans == "yes")
    }

    pub fn print_error(&self, err: &CliError) {
        eprintln!("\n{} {}", self.red_err("✗ Error:"), err.message);
        if let Some(loc) = &err.location {
            eprintln!("  {} {}", self.style("1", "Where:", true), loc);
        }
        if let Some(hint) = &err.hint {
            eprintln!("  {} {}", self.style("36;1", "Try:", true), hint);
        }
        if let Some(recovery) = &err.recovery {
            eprintln!("  {} {}", self.style("33;1", "Recover:", true), recovery);
        }
        if self.verbose {
            if let Some(cause) = &err.debug_cause {
                eprintln!("  {} {}", self.style("2", "Details:", true), cause);
            }
        }
        eprintln!();
    }
}

pub fn safe_print(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

pub fn safe_println(line: &str) {
    let mut out = io::stdout().lock();
    if let Err(e) = writeln!(out, "{line}") {
        if e.kind() != io::ErrorKind::BrokenPipe {
            let _ = e;
        }
    }
}

pub struct Spinner {
    stop: Option<Arc<AtomicBool>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Spinner {
    pub fn finish(mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn visible_len(s: &str) -> usize {
    let mut len = 0;
    let mut in_escape = false;
    for ch in s.chars() {
        if in_escape {
            if ch == 'm' {
                in_escape = false;
            }
        } else if ch == '\x1b' {
            in_escape = true;
        } else {
            len += 1;
        }
    }
    len
}

fn pad_cell(s: &str, width: usize) -> String {
    let vlen = visible_len(s);
    if vlen >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - vlen))
    }
}

pub fn value_to_yaml(val: &Value, indent: usize) -> String {
    let pad = " ".repeat(indent);
    match val {
        Value::Null => "null\n".to_string(),
        Value::Bool(b) => format!("{b}\n"),
        Value::Number(n) => format!("{n}\n"),
        Value::String(s) => format!("{}\n", yaml_escape(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                return "[]\n".to_string();
            }
            let mut out = String::new();
            for item in arr {
                match item {
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{pad}-\n"));
                        out.push_str(&value_to_yaml(item, indent + 2));
                    }
                    _ => {
                        out.push_str(&format!("{pad}- {}", value_to_yaml(item, 0)));
                    }
                }
            }
            out
        }
        Value::Object(map) => {
            if map.is_empty() {
                return "{}\n".to_string();
            }
            let mut out = String::new();
            for (k, v) in map {
                match v {
                    Value::Object(m) if !m.is_empty() => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        out.push_str(&value_to_yaml(v, indent + 2));
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        out.push_str(&value_to_yaml(v, indent + 2));
                    }
                    _ => {
                        out.push_str(&format!("{pad}{k}: {}", value_to_yaml(v, 0)));
                    }
                }
            }
            out
        }
    }
}

fn yaml_escape(s: &str) -> String {
    if s.is_empty()
        || s.contains([':', '#', '\n', '"', '\'', '{', '}', '[', ']'])
        || s.starts_with([' ', '-', '?'])
        || s.ends_with(' ')
    {
        serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
    } else {
        s.to_string()
    }
}

/// Predictable exit codes for automation & shell scripts:
/// 0 = success, 1 = runtime, 2 = invalid usage/args, 3 = missing config/vault/CA,
/// 4 = auth/crypto/lease error, 5 = network/vaultd error, 130 = Ctrl+C interrupted.
#[derive(Debug)]
pub struct CliError {
    inner: Box<CliErrorInner>,
}

#[derive(Debug)]
pub struct CliErrorInner {
    pub code: i32,
    pub message: String,
    pub location: Option<String>,
    pub hint: Option<String>,
    pub recovery: Option<String>,
    pub debug_cause: Option<String>,
}

impl std::ops::Deref for CliError {
    type Target = CliErrorInner;

    fn deref(&self) -> &CliErrorInner {
        &self.inner
    }
}

impl std::ops::DerefMut for CliError {
    fn deref_mut(&mut self) -> &mut CliErrorInner {
        &mut self.inner
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}

impl CliError {
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            inner: Box::new(CliErrorInner {
                code: 1,
                message: msg.into(),
                location: None,
                hint: None,
                recovery: None,
                debug_cause: None,
            }),
        }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self {
            inner: Box::new(CliErrorInner {
                code: 2,
                message: msg.into(),
                location: None,
                hint: None,
                recovery: None,
                debug_cause: None,
            }),
        }
    }

    pub fn not_initialized(msg: impl Into<String>) -> Self {
        Self {
            inner: Box::new(CliErrorInner {
                code: 3,
                message: msg.into(),
                location: None,
                hint: None,
                recovery: None,
                debug_cause: None,
            }),
        }
    }

    pub fn auth(msg: impl Into<String>) -> Self {
        Self {
            inner: Box::new(CliErrorInner {
                code: 4,
                message: msg.into(),
                location: None,
                hint: None,
                recovery: None,
                debug_cause: None,
            }),
        }
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self {
            inner: Box::new(CliErrorInner {
                code: 5,
                message: msg.into(),
                location: None,
                hint: None,
                recovery: None,
                debug_cause: None,
            }),
        }
    }

    pub fn with_location(mut self, loc: impl Into<String>) -> Self {
        self.location = Some(loc.into());
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_recovery(mut self, rec: impl Into<String>) -> Self {
        self.recovery = Some(rec.into());
        self
    }

    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.debug_cause = Some(cause.into());
        self
    }

    pub fn from_vault_error(err: VaultError) -> Self {
        match &err {
            VaultError::SecretNotFound(id) => Self::usage(format!("No secret found with id '{id}'."))
                .with_hint("Run 'pellicle secret list' to see registered secret IDs."),
            VaultError::SecretAlreadyExists(id) => {
                Self::usage(format!("Secret '{id}' already exists."))
                    .with_hint("Use a different --id or remove the existing secret first.")
            }
            VaultError::LeaseNotFound(id) => Self::usage(format!("No capability lease found with id '{id}'."))
                .with_hint("Run 'pellicle lease list' to see active and past leases."),
            VaultError::NothingToUndo => Self::usage("Nothing to undo in this vault.")
                .with_hint("Only secret additions/removals and lease revocations can be undone."),
            VaultError::Invalid(detail) => Self::usage(detail.clone())
                .with_hint("Fix the highlighted value and re-run; nothing was written."),
            VaultError::Unauthorized => Self::auth("Remote vault rejected the bearer token.")
                .with_hint("Check --vault-token or PELLICLE_VAULT_TOKEN (admin token required for management commands)."),
            VaultError::Crypto(detail) => Self::auth("Could not decrypt the local vault.")
                .with_hint("Verify PELLICLE_KEY_FILE / PELLICLE_MASTER_KEY matches the key that created this vault.")
                .with_cause(detail.clone()),
            VaultError::Transport(detail) => Self::network("Could not reach remote pellicle-vaultd.")
                .with_hint("Check that pellicle-vaultd is running and --remote-vault / --vault-ca are valid.")
                .with_recovery("If your connection dropped mid-setup, re-run the command safely: vault writes are atomic.")
                .with_cause(detail.clone()),
            VaultError::Storage(detail) => Self::runtime("Vault storage operation failed.")
                .with_recovery("Your previous vault file was preserved via atomic rename; check file permissions and disk space.")
                .with_cause(detail.clone()),
        }
    }
}
