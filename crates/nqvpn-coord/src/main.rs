use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use nqvpn_coord::api;
use nqvpn_coord::config::{load_coord_config, read_bearer_token, ContextPath};
use nqvpn_coord::db::Db;
use nqvpn_coord::signer::Keyring;
use nqvpn_coord::state::{now_unix, AppState};
use nqvpn_proto::identity::TlsIdentity;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "nqvpn-coord", version, about = "NetQ VPN coordinator")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    update: nqvpn_update::UpdateArgs,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the coordinator. Networks and members are created in the UI
    /// (or the API) and kept in the database; nothing else to configure.
    Run {
        /// Path to coordinator.toml
        #[arg(long, default_value = "/etc/nqvpn/coordinator.toml")]
        config: PathBuf,
        /// Path prefix for the UI and API, e.g. /nqvpn; overrides
        /// `[listen] context`. The root is always answered as well; "/"
        /// means the root only.
        #[arg(long)]
        context: Option<ContextPath>,
    },
    /// Hash a password for `[admin] password_hash` (reads it from stdin
    /// if not given).
    HashPassword {
        #[arg(long)]
        password: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // ring is the only rustls provider built in; axum-server's TLS config
    // takes the process default, so it must be installed first.
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cli = Cli::parse();
    if let Some(done) = nqvpn_update::run_if_requested(&cli.update, "nqvpn-coord", env!("CARGO_PKG_VERSION")) {
        return done;
    }
    let Some(cmd) = cli.cmd else {
        Cli::command()
            .error(clap::error::ErrorKind::MissingSubcommand, "a subcommand is required (run, hash-password), or --self-update / --check-update")
            .exit()
    };
    match cmd {
        Cmd::Run { config, context } => run(config, context).await,
        Cmd::HashPassword { password } => {
            let pw = match password {
                Some(p) => p,
                None => {
                    eprint!("password: ");
                    let mut s = String::new();
                    std::io::stdin().read_line(&mut s)?;
                    s.trim_end_matches(['\r', '\n']).to_string()
                }
            };
            anyhow::ensure!(!pw.is_empty(), "empty password");
            println!("{}", nqvpn_coord::auth::hash_password(&pw).map_err(|e| anyhow::anyhow!(e))?);
            Ok(())
        }
    }
}

async fn run(config_path: PathBuf, context: Option<ContextPath>) -> Result<()> {
    let mut coord = load_coord_config(&config_path)?;
    if let Some(c) = context {
        coord.listen.context = c;
    }
    let ui_path = format!("{}/ui", coord.listen.context.as_str());
    nqvpn_coord::config::resolve_admin_password(&mut coord.admin)?;
    // Everything the coordinator writes is private: the database holds
    // member secrets in the clear, the state dir the signing key.
    #[cfg(unix)]
    // SAFETY: umask only swaps the process's file-creation mask.
    unsafe {
        libc::umask(0o077);
    }
    let state_dir = PathBuf::from(&coord.state.dir);
    create_private_dir(&state_dir)?;

    let keyring = Keyring::load_or_create(&state_dir.join("signing.json"), now_unix())?;
    let db_path = state_dir.join("nqvpn.db");
    let db = Arc::new(Db::open(&db_path).with_context(|| format!("opening {}", db_path.display()))?);

    let admin_token = read_bearer_token(&coord.admin)?;
    match (&coord.admin.user, &coord.admin.password_hash, &admin_token) {
        (Some(u), Some(_), _) => tracing::info!(user = %u, "UI login enabled"),
        (_, _, Some(_)) => tracing::warn!("no [admin] user/password_hash: the UI cannot log in (the API accepts the bearer token)"),
        _ => tracing::warn!("no admin login configured — the UI and admin API are disabled"),
    }

    // One identity for both the HTTPS API and the QUIC control port:
    // from [tls] if the operator has a real certificate, else generated
    // into the state dir. Members accept it by default.
    let identity = match &coord.tls {
        Some(t) => load_pem_identity(&t.cert, &t.key)?,
        None => {
            let id = TlsIdentity::load_or_create(&state_dir, "nqvpn-coordinator")
                .context("loading coordinator TLS identity")?;
            tracing::info!(
                fingerprint = %id.fingerprint(),
                "no [tls] configured: serving a self-signed certificate (members accept it by default)"
            );
            id
        }
    };

    let api_addr: SocketAddr = coord.listen.api.parse().context("parsing listen.api")?;
    let quic_addr: SocketAddr = coord.listen.quic.parse().context("parsing listen.quic")?;

    let control_port = coord.listen.public_quic_port.unwrap_or(quic_addr.port());
    let coord_tls_is_self_signed = coord.tls.is_none();
    let state = Arc::new(AppState::new(coord, admin_token, keyring, db.clone(), control_port));
    state.set_coord_cert(identity.cert_pem(), coord_tls_is_self_signed);
    let loaded = db.load_all().context("loading networks from the database")?;
    if loaded.is_empty() {
        tracing::info!(db = %db_path.display(), "no networks yet — create one in the UI at {ui_path}");
    }
    for (cfg, registry) in loaded {
        tracing::info!(
            network = %cfg.network_id,
            members = cfg.members().count(),
            joined = registry.members.len(),
            uuid = %registry.network_uuid,
            "network loaded"
        );
        state.add_network(cfg, registry);
    }

    {
        let s = state.clone();
        let id = identity.clone();
        tokio::spawn(async move {
            if let Err(e) = nqvpn_coord::control::run(s, quic_addr, id).await {
                tracing::error!("control plane stopped: {e:#}");
            }
        });
        tokio::spawn(nqvpn_coord::control::liveness_sweep(state.clone()));
    }

    let app = api::router(state);
    let tls = axum_server::tls_rustls::RustlsConfig::from_der(
        vec![identity.cert_der.clone()],
        identity.private_key().secret_der().to_vec(),
    )
    .await
    .context("building HTTPS config")?;
    tracing::info!(%api_addr, ui = %ui_path, "coordinator HTTPS API listening");
    axum_server::bind_rustls(api_addr, tls)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

/// Create the state dir 0700, or tighten an existing one that others can
/// read or enter.
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating state dir {}", dir.display()))?;
        }
        let mode = std::fs::metadata(dir).with_context(|| format!("reading {}", dir.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            tracing::warn!(dir = %dir.display(), mode = format!("{:o}", mode & 0o777), "state dir is accessible to other users; restricting it to 0700");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("restricting {}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).with_context(|| format!("creating state dir {}", dir.display()))?;
    Ok(())
}

fn load_pem_identity(cert: &str, key: &str) -> Result<TlsIdentity> {
    let cert_pem = std::fs::read(cert).with_context(|| format!("reading {cert}"))?;
    let key_pem = std::fs::read(key).with_context(|| format!("reading {key}"))?;
    use rustls::pki_types::pem::{self, PemObject};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {cert}"))?;
    let leaf = certs.first().context("no certificate in [tls].cert")?;
    let key = match PrivateKeyDer::from_pem_slice(&key_pem) {
        Ok(k) => k,
        Err(pem::Error::NoItemsFound) => anyhow::bail!("no private key in [tls].key"),
        Err(e) => return Err(e).with_context(|| format!("parsing {key}")),
    };
    TlsIdentity::from_der(leaf.to_vec(), key.secret_der().to_vec()).map_err(|e| anyhow::anyhow!("{e}"))
}
