use anyhow::{Context, Result};
use clap::Parser;
use nqvpn_proto::identity::TlsIdentity;
use nqvpn_proto::quic::server_config;
use nqvpn_proto::seal::StaticKeys;
use nqvpn_proto::transport::Mode;
use nqvpn_proto::types::Role;
use nqvpn_sync::join::MemberConfig;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nqvpn_relay::config::RelayConfig;
use nqvpn_relay::endpoint::LocalEndpoint;
use nqvpn_relay::net::{Fleet, RelayNet};

#[derive(Parser)]
#[command(name = "nqvpn-relay", version, about = "nqvpn relay: forwarding service + optional site gateway")]
struct Cli {
    #[arg(long, default_value = "/etc/nqvpn/relay.toml")]
    config: PathBuf,
    /// Print a status line every N seconds (0 = off).
    #[arg(long, default_value_t = 0)]
    status_secs: u64,
    /// Reach the coordinator at this URL instead of the one in the token,
    /// e.g. https://vpn.example.net/nqvpn. Overrides the config's
    /// coordinator_url; only for a relay with one [[networks]] entry.
    #[arg(long, value_name = "URL")]
    coordinator_url: Option<String>,
    #[command(flatten)]
    update: nqvpn_update::UpdateArgs,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(done) = nqvpn_update::run_if_requested(&cli.update, "nqvpn-relay", env!("CARGO_PKG_VERSION")) {
        return done;
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let mut cfg = RelayConfig::load(&cli.config)?;
    if let Some(url) = &cli.coordinator_url {
        cfg.override_coordinator_url(url)?;
    }
    let cfg = Arc::new(cfg);
    let workers = if cfg.limits.workers == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2)
    } else {
        cfg.limits.workers
    };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build()?;
    let code = rt.block_on(run(cfg, cli))?;
    // Guards (TUN, routes, addresses) are dropped by now; the runtime goes last.
    drop(rt);
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// After every join: the credential moves to the dialed mesh sessions.
struct Hooks {
    net: Arc<RelayNet>,
}

impl nqvpn_sync::link::MemberHooks for Hooks {
    fn joined(&self, r: &nqvpn_proto::api::JoinResponse) {
        self.net.set_credential(&r.credential);
        self.net.set_signing_keys(&r.coordinator_signing_keys);
        self.net.set_exit_designated(&r.granted_cidrs);
        self.net.set_mtu_ceiling(r.mtu);
        // Facts the operator may have changed since the last join.
        let hosts = host_prefixes(r);
        match self.net.endpoint() {
            Some(ep) => ep.set_facts(hosts, r.granted_cidrs.clone()),
            None if !hosts.is_empty() || !r.granted_cidrs.is_empty() => {
                tracing::warn!(network = %r.network_id, "this relay now has an endpoint role (an address or LAN prefixes); restart it to activate");
            }
            None => {}
        }
    }

    fn refused(&self, refused: bool) {
        self.on_refused(refused);
    }
}

impl Hooks {
    fn on_refused(&self, refused: bool) {
        if refused {
            self.net.suspend("relay refused by the coordinator (disabled, deleted, or token regenerated)");
        } else {
            tracing::info!(network = %self.net.network_id, "accepted again; serving");
        }
    }
}

fn host_prefixes(r: &nqvpn_proto::api::JoinResponse) -> Vec<ipnet::IpNet> {
    let mut hosts = Vec::new();
    if let Some(ip) = r.ip4 {
        hosts.push(ipnet::IpNet::from(ipnet::Ipv4Net::new(ip, 32).expect("/32")));
    }
    if let Some(ip) = r.ip6 {
        hosts.push(ipnet::IpNet::from(ipnet::Ipv6Net::new(ip, 128).expect("/128")));
    }
    hosts
}

async fn run(cfg: Arc<RelayConfig>, cli: Cli) -> Result<i32> {
    let identity = TlsIdentity::load_or_create(&cfg.state_dir, "nqvpn-relay").context("loading relay TLS certificate")?;
    let keys = StaticKeys::load_or_create(&cfg.state_dir).map_err(|e| anyhow::anyhow!("loading static keys: {e}"))?;
    // Each network's member loop returns only when this relay has been
    // replaced under that name. That network is retired — the others
    // keep serving — and the process exits once every network has.
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::channel::<(String, nqvpn_sync::MemberExit)>(4);

    // Bind before joining: the coordinator may probe the advertised
    // address during the join, and a port conflict should fail early.
    let listen: SocketAddr = cfg.listen.parse().context("parsing listen")?;
    let endpoint = quinn::Endpoint::server(
        server_config(&identity, 15).map_err(|e| anyhow::anyhow!("quic server config: {e}"))?,
        listen,
    )
    .with_context(|| format!("binding relay port {listen}"))?;
    tracing::info!(%listen, "relay listening (clients + mesh)");

    let mut nets: HashMap<String, Arc<RelayNet>> = HashMap::new();
    let mut guards = Vec::new();
    for (i, ncfg) in cfg.networks.iter().enumerate() {
        let token = ncfg.token()?;
        let mut member_tls = cfg.tls();
        member_tls.pinned_fps = token.fp.iter().cloned().chain(cfg.coordinator_fp.iter().cloned()).collect();
        let member = Arc::new(MemberConfig::from_token(&token, member_tls));
        let joined = nqvpn_sync::join_with_backoff_async(member.clone(), identity.clone(), keys.clone()).await;
        anyhow::ensure!(
            joined.role == Role::Relay,
            "token {i} belongs to {} ({}), a {} member, not a relay",
            joined.name,
            joined.network_id,
            joined.role
        );
        let network_id = joined.network_id.clone();
        tracing::info!(network = %network_id, name = %joined.name, node_id = joined.node_id, relay_addr = ?joined.relay_addr, relays = joined.relays.len(), "joined");
        if let Some(addr) = &joined.relay_addr {
            let advertised_port = addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
            if advertised_port.is_some() && advertised_port != Some(listen.port()) {
                tracing::warn!(advertised = %addr, %listen, "the coordinator advertises a different port than this relay listens on");
            }
        }
        if nets.contains_key(&network_id) || nets.values().any(|n| n.network_uuid == joined.network_uuid) {
            anyhow::bail!("two tokens for network {network_id}");
        }

        let cap = if cfg.limits.max_session_mbps > 0 { cfg.limits.max_session_mbps } else { joined.max_session_mbps };
        let net = RelayNet::new(
            network_id.clone(),
            joined.network_uuid.clone(),
            joined.node_id,
            identity.clone(),
            joined.credential.clone(),
            Mode::parse(&joined.transport),
            joined.lanes.max(1),
            cap,
            joined.keepalive_secs.max(1) as u64,
        );
        net.set_signing_keys(&joined.coordinator_signing_keys);
        net.set_exit_designated(&joined.granted_cidrs);
        net.set_mtu_ceiling(joined.mtu);

        // Endpoint role: an address, or a LAN to front.
        let hosts = host_prefixes(&joined);
        if !hosts.is_empty() || !joined.granted_cidrs.is_empty() {
            guards.push(nqvpn_endpoint::endpoint_guard::EndpointGuard::acquire(&network_id, &format!("relay node {}", joined.node_id))?);
            let tun: Arc<dyn nqvpn_endpoint::tun::TunDevice> = {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    nqvpn_endpoint::tun_real::RealTun::create(&hosts, joined.mtu, cfg.tun_name.as_deref())
                        .context("creating TUN (needs root/elevation)")?
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    anyhow::bail!("endpoint role needs a TUN backend; set want_vpn_ip = false and no local_cidrs")
                }
            };
            let device = tun.name();
            let routes = Arc::new(nqvpn_endpoint::routes::RouteSet::new(
                nqvpn_endpoint::routes::NetRouteProgrammer::new(device).context("opening the routing table")?,
            ));
            // The endpoint's own frames loop through the relay's tables;
            // trace notes for them come straight back to it.
            let ep = LocalEndpoint::new(
                joined.node_id,
                joined.network_uuid.clone(),
                tun,
                keys.clone(),
                hosts.clone(),
                joined.granted_cidrs.clone(),
                joined.mtu,
                joined.lanes.max(1),
                routes,
            );
            ep.bind(net.clone());
            ep.spawn_pumps();
            net.set_endpoint(ep);
            tracing::info!(network = %network_id, addresses = ?hosts, gateway_cidrs = ?joined.granted_cidrs, "endpoint role active");
        } else {
            tracing::info!(network = %network_id, "pure forwarder: no address, no gateway prefixes, no TUN");
        }

        // Refresh the internet-exit egress self-check on a slow timer; the
        // heartbeat only ever reads the cached value (see exitcheck).
        tokio::spawn({
            let net = net.clone();
            async move {
                let mut t = tokio::time::interval(Duration::from_secs(30));
                loop {
                    t.tick().await;
                    net.refresh_exit_readiness().await;
                }
            }
        });

        nqvpn_sync::spawn_reconciler(net.view.clone(), Arc::new(nqvpn_relay::net::NetReconciler(net.clone())), Duration::from_secs(20));
        tokio::spawn({
            let (exit_tx, network_id) = (exit_tx.clone(), network_id.clone());
            let member_loop = nqvpn_sync::run_member(
                member,
                identity.clone(),
                keys.clone(),
                joined,
                net.view.clone(),
                net.clone(),
                net.link.clone(),
                Arc::new(Hooks { net: net.clone() }),
            );
            async move {
                let exit = member_loop.await;
                let _ = exit_tx.send((network_id, exit)).await;
            }
        });
        nets.insert(network_id, net);
    }

    let fleet = Arc::new(Fleet { nets: nets.clone() });
    tokio::spawn(fleet.accept_loop(endpoint));

    if cli.status_secs > 0 {
        let nets = nets.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(cli.status_secs));
            loop {
                t.tick().await;
                for n in nets.values() {
                    tracing::info!("status: {}", n.status_line());
                }
            }
        });
    }
    let _guards = guards;
    let mut serving = nets.len();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            got = exit_rx.recv() => match got {
                Some((network, exit)) => {
                    // Only our own coordinator ends a member loop this way
                    // (its control link said CLOSE_REPLACED, or the view
                    // shows a newer login than ours). A peer relay's word
                    // alone never does.
                    let nqvpn_sync::MemberExit::Replaced(reason) = &exit;
                    serving -= 1;
                    if let Some(net) = nets.get(&network) {
                        net.retire("this relay was replaced in this network");
                    }
                    if serving > 0 {
                        tracing::error!(
                            %network,
                            %reason,
                            still_serving = serving,
                            "another instance joined as this relay in this network; it is no longer served here and not re-joined. If that was not you, regenerate this member's token at the coordinator."
                        );
                        continue;
                    }
                    tracing::error!(
                        %network,
                        %reason,
                        "another instance joined as this relay; exiting with code {} and not re-joining. If that was not you, regenerate this member's token at the coordinator.",
                        exit.exit_code()
                    );
                    return Ok(exit.exit_code());
                }
                None => std::future::pending().await,
            },
            _ = &mut shutdown => {
                tracing::info!("shutdown signal received; removing routes and exiting cleanly");
                return Ok(0);
            }
        }
    }
}

/// Resolves when the process is asked to stop (SIGTERM or SIGINT / Ctrl-C).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut intr = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        tokio::select! { _ = term.recv() => {}, _ = intr.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
