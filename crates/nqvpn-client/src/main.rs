//! `nqvpn-client` — join, create the TUN, attach to a relay, and keep
//! the view current. Everything interesting is in `client.rs` and the
//! shared crates; this file is the wiring.

use anyhow::{Context, Result};
use clap::Parser;
use nqvpn_client::client::{Client, ClientReconciler};
use nqvpn_client::config::{resolve_target, warn_if_exposed, ClientConfig, TokenOverride};
use nqvpn_endpoint::tun::TunDevice;
use nqvpn_proto::identity::TlsIdentity;
use nqvpn_proto::joinapi::Resolve;
use nqvpn_proto::seal::StaticKeys;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "nqvpn-client", version, about = "nqvpn client (leaf node)")]
struct Cli {
    #[arg(long, default_value = "/etc/nqvpn/client.toml")]
    config: PathBuf,
    /// Print a status line every N seconds (0 = off).
    #[arg(long, default_value_t = 30)]
    status_secs: u64,
    /// Do everything except create a TUN or touch the routing table.
    #[arg(long)]
    dry_run: bool,
    /// Tag every packet to this destination so relays report what they
    /// did with it; the notes are logged as they arrive.
    #[arg(long)]
    trace: Option<IpAddr>,
    /// The member token (overrides the config's token / token_file).
    /// Visible to every local user in the process list — prefer
    /// --token-file or the NQVPN_TOKEN environment variable.
    #[arg(long, conflicts_with = "token_file")]
    token: Option<String>,
    /// Read the member token from this file (overrides NQVPN_TOKEN and
    /// the config). Keep it mode 600.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Reach the coordinator at this URL instead of the one in the token,
    /// e.g. https://vpn.example.net/nqvpn when it has moved behind a
    /// reverse proxy. The QUIC control port is dialed at the same host.
    /// Overrides the config's coordinator_url.
    #[arg(long, value_name = "URL")]
    coordinator_url: Option<String>,
    /// Dial <TO-HOST>:<TO-PORT> whenever the coordinator or a relay is to be
    /// reached at <HOST>:<PORT>, e.g. a port forward in front of one that is
    /// blocked from here. The token and all certificate checks are
    /// unchanged; the original name is not sent (SNI). Repeat it: one for
    /// the coordinator's HTTPS port (TCP), one for its QUIC control port
    /// (UDP, 14433 by default), one per relay (UDP). Applied once, after
    /// --relay-via, so a rule can also match that forwarder. Replaces the
    /// config's resolve.
    #[arg(long, value_name = "HOST:PORT:TO-HOST:TO-PORT")]
    resolve: Vec<String>,
    /// Send ALL traffic through the tunnel (like OpenVPN's redirect-gateway):
    /// installs the 0.0.0.0/1 + 128.0.0.0/1 (and ::/1 + 8000::/1) default
    /// override and pins the coordinator/relay transport and the system
    /// resolvers to the real gateway so they are not captured. DNS is not
    /// changed. The exit is whichever ready one needs no extra hop — the
    /// relay we are attached to, if it is one — else the lowest node id.
    /// Use --route-all-via to name one instead.
    #[arg(long, conflicts_with = "route_all_via")]
    route_all: bool,
    /// Route-all, out through this exit gateway by member name (a node that
    /// fronts 0.0.0.0/0 / ::/0 and masquerades). This is the whole of
    /// --route-all plus a preference, so the two are alternatives.
    ///
    /// A preference, not a pin: if that node goes offline or stops
    /// advertising a default, another ready exit is used until it returns,
    /// and the preference is restored on its own. Only affects the exit
    /// choice; which relay carries the traffic is picked normally.
    #[arg(long, visible_alias = "via")]
    route_all_via: Option<String>,
    /// Reach the relay named <RELAY> through a forwarder (nqvpn-forward) at
    /// <HOST:PORT> instead of its published address: <RELAY>=<HOST:PORT>.
    /// The relay's certificate is still verified. Outranks the preferred
    /// relay; if the forwarder is unreachable the fleet is used until it
    /// answers again. Overrides the config's relay_via.
    #[arg(long, value_name = "RELAY=HOST:PORT")]
    relay_via: Option<String>,
    #[command(flatten)]
    update: nqvpn_update::UpdateArgs,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(done) = nqvpn_update::run_if_requested(&cli.update, "nqvpn-client", env!("CARGO_PKG_VERSION")) {
        return done;
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let code = rt.block_on(run(cli))?;
    // Guards (TUN, routes) are dropped by now; the runtime goes last.
    drop(rt);
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<i32> {
    let token = TokenOverride {
        token: cli.token.clone(),
        token_file: cli.token_file.clone(),
        env: std::env::var("NQVPN_TOKEN").ok().filter(|t| !t.trim().is_empty()),
    };
    if cli.token.is_some() {
        tracing::warn!("--token puts the member token in the process list, where every local user can read it; prefer --token-file or NQVPN_TOKEN");
    }
    let cfg = Arc::new(match ClientConfig::load(&cli.config) {
        Ok(c) => c,
        // No config file is fine when the token comes from elsewhere.
        Err(e) if token.is_set() && !cli.config.exists() => {
            tracing::debug!("no config file ({e:#}); using the token alone");
            ClientConfig::default()
        }
        Err(e) => return Err(e),
    });
    if cfg.token.is_some() {
        warn_if_exposed(&cli.config, "the config file");
    }
    let mut member = cfg.member_from(&token)?;
    if let Some(url) = cfg.coordinator_url(cli.coordinator_url.as_deref())? {
        tracing::info!(%url, token_url = %member.coordinator, "using this coordinator URL instead of the token's");
        member.coordinator = url;
    }
    member.resolve = cfg.resolve(&cli.resolve)?;
    let member = Arc::new(member);
    let (coord_host, coord_port) = nqvpn_proto::joinapi::parse_url(&member.coordinator)?;
    if !member.resolve.is_empty() && Resolve::find(&member.resolve, &coord_host, coord_port).is_none() {
        tracing::info!("no resolve rule for {coord_host}:{coord_port} (TCP): the join goes there directly");
    }
    let relay_via = cfg.relay_via(cli.relay_via.as_deref())?;
    let identity = TlsIdentity::load_or_create(&cfg.state_dir, "nqvpn-client").context("loading TLS certificate")?;
    let keys = StaticKeys::load_or_create(&cfg.state_dir).map_err(|e| anyhow::anyhow!("loading static keys: {e}"))?;

    // The routing table is opened before the join on purpose: a previous
    // run that died under --route-all left its underlay pins in the kernel
    // (they are the only routes not bound to the TUN), journaled in the
    // state dir. Opening removes them, so that if this laptop has since
    // moved networks the coordinator is not unreachable through a stale
    // host route via a gateway that no longer exists. The TUN does not
    // exist yet; the programmer is told its name once it does.
    let programmer = if cli.dry_run {
        None
    } else {
        Some(
            nqvpn_endpoint::routes::NetRouteProgrammer::open(nqvpn_endpoint::routes::PinJournal::load(cfg.state_dir.join("pins")))
                .context("opening the routing table (needs root/elevation)")?,
        )
    };

    let joined = nqvpn_sync::join_with_backoff_async(member.clone(), identity.clone(), keys.clone()).await;
    anyhow::ensure!(
        joined.role == nqvpn_proto::types::Role::Client,
        "this token belongs to {} ({}), a {} member, not a client",
        joined.name,
        joined.network_id,
        joined.role
    );
    tracing::info!(node_id = joined.node_id, name = %joined.name, ip4 = ?joined.ip4, relays = joined.relays.len(), "joined {}", joined.network_id);

    let _guard = if cli.dry_run {
        None
    } else {
        Some(nqvpn_endpoint::endpoint_guard::EndpointGuard::acquire(&joined.network_id, &format!("client node {}", joined.node_id))?)
    };

    let mut hosts = Vec::new();
    if let Some(ip) = joined.ip4 {
        hosts.push(ipnet::IpNet::from(ipnet::Ipv4Net::new(ip, 32).expect("/32")));
    }
    if let Some(ip) = joined.ip6 {
        hosts.push(ipnet::IpNet::from(ipnet::Ipv6Net::new(ip, 128).expect("/128")));
    }
    let tun: Arc<dyn TunDevice> = if cli.dry_run {
        tracing::warn!("--dry-run: using an in-memory TUN, no kernel state touched");
        nqvpn_endpoint::tun::FakeTun::new(joined.mtu)
    } else {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            nqvpn_endpoint::tun_real::RealTun::create(&hosts, joined.mtu, cfg.tun_name.as_deref())
                .context("creating TUN (needs root/elevation)")?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            anyhow::bail!("this platform has no TUN backend yet; use --dry-run")
        }
    };
    tracing::info!(device = %tun.name(), mtu = joined.mtu, transport = %joined.transport, "TUN ready");

    let routes: Arc<dyn nqvpn_client::client::RouteSink> = match programmer {
        None => Arc::new(nqvpn_endpoint::routes::RouteSet::new(nqvpn_endpoint::routes::RecordingProgrammer::default())),
        Some(p) => {
            p.set_device(&tun.name());
            Arc::new(nqvpn_endpoint::routes::RouteSet::new(p))
        }
    };

    // --via names an exit; it is meaningless without the catch-all, so it
    // turns route-all on.
    let route_all = cli.route_all || cli.route_all_via.is_some();
    let client =
        Client::new(&joined, identity.clone(), keys.clone(), tun, routes, None, route_all, cli.route_all_via.clone());
    client.set_route_policy(cfg.route_policy());
    if let Some(v) = &relay_via {
        tracing::info!(relay = %v.relay, forwarder = %v.addr, "reaching this relay through a forwarder");
    }
    let relays: Vec<(String, String)> = joined.relays.iter().map(|r| (r.name.clone(), r.addr.clone())).collect();
    for r in &member.resolve {
        match resolve_target(r, (&coord_host, [coord_port, joined.control_port]), &relays, relay_via.as_ref()) {
            Some(what) => tracing::info!(rule = %r, "dialing another address for {what}"),
            None => tracing::warn!(rule = %r, "this resolve rule matches neither the coordinator, nor a relay's current address, nor relay_via; it has no effect now"),
        }
    }
    client.set_relay_via(relay_via);
    client.set_resolve(member.resolve.clone());
    let redirected = |port| Resolve::find(&member.resolve, &coord_host, port).is_some();
    if redirected(coord_port) && !redirected(joined.control_port) {
        tracing::warn!("no resolve rule for {coord_host}:{} (UDP): the control session goes there directly", joined.control_port);
    }
    // The hosts actually dialed for the coordinator: join and control plane.
    let mut coord_hosts: Vec<&str> = [coord_port, joined.control_port]
        .iter()
        .map(|p| Resolve::find(&member.resolve, &coord_host, *p).map_or(coord_host.as_str(), |r| r.to_host.as_str()))
        .collect();
    coord_hosts.dedup();
    let mut underlay = Vec::new();
    for host in coord_hosts {
        // Async: the runtime is single-threaded, and a blocking lookup
        // would stall it for as long as the resolver takes.
        match tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, 443u16))).await {
            Ok(Ok(it)) => underlay.extend(it.map(|s| s.ip())),
            Ok(Err(e)) => tracing::warn!(%host, "cannot resolve the coordinator; it will not be protected from member routes: {e}"),
            Err(_) => tracing::warn!(%host, "resolving the coordinator timed out; it will not be protected from member routes"),
        }
    }
    client.set_underlay(underlay);
    if let Some(t) = cli.trace {
        client.engine.set_trace(Some(t));
        tracing::info!(target = %t, "tracing packets to this destination");
    }
    client.spawn_pumps();
    nqvpn_sync::spawn_reconciler(client.view.clone(), Arc::new(ClientReconciler(client.clone())), Duration::from_secs(20));
    tokio::spawn(client.clone().run_uplink());

    if cli.status_secs > 0 {
        let c = client.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(cli.status_secs));
            loop {
                t.tick().await;
                tracing::info!("status: {}", c.status_line());
                for n in c.engine.take_trace_notes() {
                    tracing::info!(trace = n.trace, hop = n.hop, relay = n.relay_id, decision = n.decision.as_str(), detail = n.detail, "trace");
                }
            }
        });
    }

    tokio::select! {
        exit = nqvpn_sync::run_member(member, identity, keys, joined, client.view.clone(), client.clone(), client.link.clone(), client.clone()) => {
            report_exit(&exit);
            Ok(exit.exit_code())
        }
        _ = shutdown_signal() => {
            tracing::info!("shutdown signal received; removing routes and exiting cleanly");
            Ok(0)
        }
        _ = client.tun_failed() => {
            // Exit non-zero so the supervisor restarts us with a new device.
            Err(anyhow::anyhow!("the TUN device failed; exiting so the service manager can restart the client"))
        }
    }
}

/// Resolves when the process is asked to stop (SIGTERM or SIGINT / Ctrl-C).
/// Returning from `run` then drops the guards — the route set removes its
/// routes, the endpoint lock is released — for a clean shutdown.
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

fn report_exit(exit: &nqvpn_sync::MemberExit) {
    let nqvpn_sync::MemberExit::Replaced(reason) = exit;
    tracing::error!(
        %reason,
        "another instance joined as this node; exiting with code {} and not re-joining. If that was not you, regenerate this member's token at the coordinator.",
        exit.exit_code()
    );
}
