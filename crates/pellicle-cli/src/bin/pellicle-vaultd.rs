use anyhow::{bail, Context, Result};
use clap::Parser;
use pellicle_core::{same_directory, write_private_file_exclusive, VaultBackend};
use pellicle_vault::{
    decode_master_key_hex, generate_master_key, start_vault_server, validate_vault_server_config,
    LocalVault, VaultServerConfig,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "pellicle-vaultd",
    version,
    about = "Standalone Pellicle Vault & Capability Lease daemon; run it on a separate trusted host so it is the trust boundary"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8900")]
    listen: String,

    #[arg(
        long,
        env = "PELLICLE_VAULT_PATH",
        default_value = ".pellicle/vault.enc"
    )]
    vault: PathBuf,

    #[arg(
        long,
        env = "PELLICLE_KEY_FILE",
        default_value = ".pellicle/master.key"
    )]
    key_file: PathBuf,

    #[arg(long, env = "PELLICLE_MASTER_KEY")]
    master_key: Option<String>,

    #[arg(long, env = "PELLICLE_VAULTD_PROXY_TOKEN")]
    proxy_token: String,

    #[arg(long, env = "PELLICLE_VAULTD_ADMIN_TOKEN")]
    admin_token: String,

    #[arg(long)]
    tls_cert: Option<PathBuf>,

    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Initialize vault and master key if missing
    #[arg(long)]
    init_if_missing: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pellicle=info,warn".into()),
        )
        .init();

    let args = Args::parse();
    if same_directory(&args.key_file, &args.vault) {
        eprintln!(
            "WARNING: master key {} sits beside the vault {} it decrypts.              Anyone who can read that directory can decrypt every secret.              Keep vaultd state on a host the agent cannot read.",
            args.key_file.display(),
            args.vault.display()
        );
    }
    let key = if let Some(hex_key) = &args.master_key {
        eprintln!(
            "WARNING: master key supplied via environment or command line.              Prefer a 0600 key file outside the vault directory."
        );
        decode_master_key_hex(hex_key)?
    } else if args.key_file.exists() {
        let s = fs::read_to_string(&args.key_file)
            .with_context(|| format!("read key file {}", args.key_file.display()))?;
        decode_master_key_hex(&s)?
    } else if args.init_if_missing {
        let k = generate_master_key();
        write_private_file_exclusive(&args.key_file, hex::encode(*k).as_bytes())?;
        k
    } else {
        bail!(
            "master key not found at {} (pass --init-if-missing to create)",
            args.key_file.display()
        );
    };

    let vault: Arc<dyn VaultBackend> = Arc::new(LocalVault::open_or_create(&args.vault, key)?);
    let cert_pem = args.tls_cert.as_ref().map(fs::read).transpose()?;
    let key_pem = args.tls_key.as_ref().map(fs::read).transpose()?;
    let listener = TcpListener::bind(&args.listen).await?;
    let server_config = VaultServerConfig {
        proxy_token: args.proxy_token,
        admin_token: args.admin_token,
        tls_cert_pem: cert_pem,
        tls_key_pem: key_pem,
        ..Default::default()
    };
    validate_vault_server_config(&server_config, listener.local_addr()?)?;

    tokio::select! {
        res = start_vault_server(listener, vault, server_config) => {
            res?;
        }
        _ = tokio::signal::ctrl_c() => {
            eprintln!("\nShutting down pellicle-vaultd gracefully.");
            std::process::exit(130);
        }
    }

    Ok(())
}
