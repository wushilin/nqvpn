//! Configuration. The process-level part (`coordinator.toml`: where to
//! listen, TLS, the database, the admin token) is the only file. Every
//! network — its address space, settings, members — lives in the
//! database and is edited in the UI; the structs here are its in-memory
//! shape, and `validate_network` is the one rule set every change must
//! pass before it is committed.
//!
//! A member is a **name + secret**. The secret is generated, never
//! chosen, and is all a machine ever holds (inside its token). Nothing
//! else authenticates.

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use nqvpn_proto::lpm::overlaps;
use nqvpn_proto::types::Role;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordConfig {
    pub listen: ListenCfg,
    /// A real certificate for the HTTPS API and QUIC control port. Unset
    /// means a self-signed one is generated into the state dir on first
    /// start — members verify it by the fingerprint in their token.
    #[serde(default)]
    pub tls: Option<TlsCfg>,
    pub state: StateCfg,
    #[serde(default)]
    pub admin: AdminCfg,
    #[serde(default)]
    pub limits: LimitsCfg,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenCfg {
    /// HTTPS: `/api/v1/*` and `/ui`, under `context` and at the root.
    pub api: String,
    /// The path prefix the UI and API live under, for a reverse proxy
    /// that shares its host with other things. The root keeps answering
    /// too, for tokens issued before there was a context.
    #[serde(default)]
    pub context: ContextPath,
    /// QUIC control plane. Members dial the API host on this port, so
    /// it is published in the join response; nothing else configures it.
    #[serde(default = "d_quic")]
    pub quic: String,
    /// The URL members reach this coordinator at, written into every
    /// token. Without a path, `context` is added; with one, it is used
    /// as written (a proxy that maps another path here). Unset: the host
    /// the operator's browser used for the UI, plus `context`.
    #[serde(default)]
    pub public_url: Option<String>,
    /// The UDP port members should dial for the control plane, when it
    /// differs from `quic`'s (a port-forward). Members dial the host of
    /// their token's URL on this port.
    #[serde(default)]
    pub public_quic_port: Option<u16>,
}

/// A normalized path prefix: empty (the root), or `/seg[/seg...]` with no
/// trailing slash. `nqvpn`, `/nqvpn` and `/nqvpn/` are all `/nqvpn`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ContextPath(String);

impl ContextPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ContextPath {
    fn default() -> Self {
        ContextPath("/nqvpn".into())
    }
}

impl std::str::FromStr for ContextPath {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let trimmed = s.trim();
        let inner = trimmed.strip_prefix('/').unwrap_or(trimmed);
        let inner = inner.strip_suffix('/').unwrap_or(inner);
        if inner.is_empty() {
            return Ok(ContextPath(String::new()));
        }
        for seg in inner.split('/') {
            let ok = !matches!(seg, "" | "." | "..") && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b));
            if !ok {
                return Err(format!("context {s:?}: use letters, digits and - _ . ~, with / between segments"));
            }
        }
        // These are the root's own paths.
        if matches!(inner.split('/').next(), Some("api" | "ui")) {
            return Err(format!("context {s:?} may not start with api or ui"));
        }
        Ok(ContextPath(format!("/{inner}")))
    }
}

impl TryFrom<String> for ContextPath {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, String> {
        s.parse()
    }
}

fn d_quic() -> String {
    "0.0.0.0:14433".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCfg {
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateCfg {
    /// Holds `nqvpn.db` (networks, members, secrets, registries), the
    /// credential signing key and the auto-generated certificate.
    pub dir: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminCfg {
    /// UI login. Either the argon2 hash (`nqvpn-coord hash-password`)
    /// or, for convenience, the password in the clear; the clear one is
    /// hashed in memory at startup and never used directly.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// A static token for scripts (`Authorization: Bearer ...`).
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub bearer_token_file: Option<String>,
    /// UI session lifetime.
    #[serde(default = "d_session_hours")]
    pub session_hours: u64,
}

fn d_session_hours() -> u64 {
    12
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsCfg {
    #[serde(default = "default_join_rate")]
    pub join_rate_per_min: u32,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        LimitsCfg { join_rate_per_min: default_join_rate() }
    }
}

/// Per source address (an IPv6 source by its /64). Generous because a
/// settings change makes every connected member re-join at once, and a
/// site's members often share one NAT address; a member refused here
/// retries with backoff.
fn default_join_rate() -> u32 {
    120
}

/// Upper bound for `credential_ttl_mins`: a week.
pub const MAX_CREDENTIAL_TTL_MINS: u64 = 7 * 24 * 60;

/// The shortest static bearer token accepted.
pub const MIN_BEARER_TOKEN_LEN: usize = 32;

// ---- per-network ----

#[derive(Debug, Clone)]
pub struct NetworkConfig {
    pub network_id: String,
    /// Tunnel address space: what auto-allocation draws from and what
    /// every member routes into the tunnel. Every configured and
    /// dynamically allocated member address must lie inside one of these
    /// CIDRs, so hosts need only the covering network routes.
    pub cidrs: Vec<IpNet>,
    pub settings: SettingsCfg,
    pub relays: BTreeMap<String, MemberCfg>,
    pub clients: BTreeMap<String, MemberCfg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkConfigWire {
    network_id: String,
    #[serde(default)]
    ipv4_cidr: Option<ipnet::Ipv4Net>,
    #[serde(default)]
    ipv6_cidr: Option<ipnet::Ipv6Net>,
    /// Pre-unification storage format.
    #[serde(default)]
    cidrs: Vec<IpNet>,
    /// Pre-unification allocation ranges; deliberately discarded.
    #[serde(default)]
    #[serde(rename = "pools")]
    _legacy_pools: BTreeMap<String, PoolCfg>,
    #[serde(default)]
    settings: SettingsCfg,
    #[serde(default)]
    relays: BTreeMap<String, MemberCfg>,
    #[serde(default)]
    clients: BTreeMap<String, MemberCfg>,
}

impl<'de> Deserialize<'de> for NetworkConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let wire = NetworkConfigWire::deserialize(deserializer)?;
        if (!wire.cidrs.is_empty()) && (wire.ipv4_cidr.is_some() || wire.ipv6_cidr.is_some()) {
            return Err(serde::de::Error::custom("use ipv4_cidr/ipv6_cidr or legacy cidrs, not both"));
        }
        let cidrs = if wire.ipv4_cidr.is_some() || wire.ipv6_cidr.is_some() {
            wire
                .ipv4_cidr
                .map(IpNet::V4)
                .into_iter()
                .chain(wire.ipv6_cidr.map(IpNet::V6))
                .collect()
        } else {
            wire.cidrs
        };
        Ok(NetworkConfig {
            network_id: wire.network_id,
            cidrs,
            settings: wire.settings,
            relays: wire.relays,
            clients: wire.clients,
        })
    }
}

impl Serialize for NetworkConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            network_id: &'a str,
            ipv4_cidr: ipnet::Ipv4Net,
            #[serde(skip_serializing_if = "Option::is_none")]
            ipv6_cidr: Option<ipnet::Ipv6Net>,
            settings: &'a SettingsCfg,
            relays: &'a BTreeMap<String, MemberCfg>,
            clients: &'a BTreeMap<String, MemberCfg>,
        }
        Wire {
            network_id: &self.network_id,
            ipv4_cidr: self.ipv4_cidr(),
            ipv6_cidr: self.ipv6_cidr(),
            settings: &self.settings,
            relays: &self.relays,
            clients: &self.clients,
        }
        .serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolCfg {
    cidr: IpNet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsCfg {
    #[serde(default = "d_ttl")]
    pub credential_ttl_mins: u64,
    /// Seconds between member heartbeats. Convergence after a lost push
    /// is bounded by this.
    #[serde(default = "d_heartbeat")]
    pub heartbeat_secs: u16,
    /// Missed heartbeats before a member is offline.
    #[serde(default = "d_offline_after")]
    pub offline_after: u32,
    #[serde(default = "d_hold_down")]
    pub hold_down_secs: u64,
    #[serde(default = "d_mtu")]
    pub mtu: u16,
    /// What to do when a joining relay's advertised address cannot be
    /// dialed from the coordinator (§3.2): "off" | "warn" | "deny".
    #[serde(default = "d_reach_policy")]
    pub relay_reachability: String,
    /// "datagram" or "stream".
    #[serde(default = "d_transport")]
    pub transport: String,
    #[serde(default = "d_lanes")]
    pub lanes: u8,
    /// Default per-client bandwidth cap applied by relays; 0 = none.
    #[serde(default)]
    pub max_session_mbps: u32,
    /// After a coordinator restart, hold view pushes for this long while
    /// members reconnect, then send each one snapshot of the settled
    /// view — instead of a delta per reconnection, which for a large
    /// fleet is a broadcast storm. Must exceed the reconnect window
    /// (members are back within ~5 s of the coordinator returning); the
    /// data plane keeps forwarding throughout, so a generous value is
    /// safe. It only delays visibility of *changes* made during the
    /// window.
    #[serde(default = "d_restart_grace")]
    pub restart_grace_secs: u64,
    /// Let relays advertise loopback addresses. Only for running a whole
    /// network on one machine (tests, demos); never in production.
    #[serde(default)]
    pub allow_loopback_relays: bool,
}

impl Default for SettingsCfg {
    fn default() -> Self {
        SettingsCfg {
            credential_ttl_mins: d_ttl(),
            heartbeat_secs: d_heartbeat(),
            offline_after: d_offline_after(),
            hold_down_secs: d_hold_down(),
            mtu: d_mtu(),
            relay_reachability: d_reach_policy(),
            transport: d_transport(),
            lanes: d_lanes(),
            max_session_mbps: 0,
            restart_grace_secs: d_restart_grace(),
            allow_loopback_relays: false,
        }
    }
}

impl SettingsCfg {
    /// Seconds without a heartbeat before a member is offline.
    pub fn liveness_window_secs(&self) -> u64 {
        (self.heartbeat_secs.max(1) as u64) * (self.offline_after.max(1) as u64)
    }
}

fn d_ttl() -> u64 {
    15
}
fn d_heartbeat() -> u16 {
    5
}
fn d_offline_after() -> u32 {
    3
}
fn d_hold_down() -> u64 {
    60
}

fn d_restart_grace() -> u64 {
    30
}
fn d_mtu() -> u16 {
    1350
}
fn d_reach_policy() -> String {
    "warn".to_string()
}
fn d_lanes() -> u8 {
    1
}
fn d_transport() -> String {
    "stream".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberCfg {
    /// Generated at creation, rotated on request. `None` only for a
    /// member that was imported without one; it cannot join until it
    /// is rotated.
    #[serde(default)]
    pub secret: Option<String>,
    /// Relays only: the address the fleet and clients dial, or
    /// `auto:<port>` for "wherever this relay joins from".
    #[serde(default)]
    pub relay_addr: Option<String>,
    /// Relays only: LAN prefixes this relay routes. Accepted as declared
    /// when they conflict with nothing; two relays declaring the same
    /// prefix are a failover pair.
    #[serde(default)]
    pub local_cidrs: Vec<IpNet>,
    /// Relays only: make this node an internet exit gateway. The
    /// coordinator grants it the default route (`0.0.0.0/0` + `::/0`)
    /// internally, so route-all clients can egress through it (see
    /// `--via`). The host must also have IP forwarding and a masquerade
    /// rule; the relay reports whether it does, and the UI warns if not.
    #[serde(default)]
    pub internet_gateway: Option<bool>,
    #[serde(default)]
    pub preferred_ip4: Option<Ipv4Addr>,
    #[serde(default)]
    pub preferred_ip6: Option<Ipv6Addr>,
    /// Legacy named-pool pin. Accepted while reading an old database,
    /// ignored, and omitted when the network is saved again.
    #[serde(default, skip_serializing)]
    #[serde(rename = "pool")]
    pub _legacy_pool: Option<String>,
    /// Default true; false is a headless member (relays: pure forwarder).
    #[serde(default)]
    pub want_vpn_ip: Option<bool>,
    #[serde(default)]
    pub max_session_mbps: Option<u32>,
    /// Clients only: the relay to attach to when reachable.
    #[serde(default)]
    pub preferred_relay: Option<String>,
}

impl NetworkConfig {
    pub fn ipv4_cidr(&self) -> ipnet::Ipv4Net {
        self.cidrs
            .iter()
            .find_map(|c| match c { IpNet::V4(v) => Some(*v), _ => None })
            .expect("validated networks always have an IPv4 CIDR")
    }

    pub fn ipv6_cidr(&self) -> Option<ipnet::Ipv6Net> {
        self.cidrs.iter().find_map(|c| match c { IpNet::V6(v) => Some(*v), _ => None })
    }

    pub fn member_by_name(&self, name: &str) -> Option<(&MemberCfg, Role)> {
        self.clients
            .get(name)
            .map(|m| (m, Role::Client))
            .or_else(|| self.relays.get(name).map(|m| (m, Role::Relay)))
    }

    pub fn member_by_name_mut(&mut self, name: &str) -> Option<(&mut MemberCfg, Role)> {
        if let Some(m) = self.clients.get_mut(name) {
            return Some((m, Role::Client));
        }
        self.relays.get_mut(name).map(|m| (m, Role::Relay))
    }

    /// Every member: (name, config, role), clients then relays.
    pub fn members(&self) -> impl Iterator<Item = (&String, &MemberCfg, Role)> {
        self.clients
            .iter()
            .map(|(n, m)| (n, m, Role::Client))
            .chain(self.relays.iter().map(|(n, m)| (n, m, Role::Relay)))
    }

    pub fn insert_member(&mut self, name: &str, role: Role, m: MemberCfg) {
        match role {
            Role::Client => self.clients.insert(name.to_string(), m),
            Role::Relay => self.relays.insert(name.to_string(), m),
        };
    }

    pub fn remove_member(&mut self, name: &str) -> bool {
        self.clients.remove(name).is_some() || self.relays.remove(name).is_some()
    }
}

pub fn load_coord_config(path: &Path) -> Result<CoordConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let cfg: CoordConfig = toml::from_str(&raw)
        .with_context(|| format!("parsing {}", path.display()))?;
    if let Some(t) = &cfg.tls {
        for p in [&t.cert, &t.key] {
            if !Path::new(p).exists() {
                bail!("tls file missing: {p}");
            }
        }
    }
    Ok(cfg)
}

/// Canonicalize and check a network. Validation and normalization are one
/// step so a network can never be stored un-normalized: a routed LAN given
/// as a host address (`172.26.6.59/20`) is accepted and its host bits are
/// masked off to the network address (`172.26.0.0/20`) here, before any
/// overlap check runs against it.
pub fn validate_network(cfg: &mut NetworkConfig) -> Result<()> {
    validate_network_with(cfg, &HostCache::default())
}

/// Relay hostnames resolved ahead of time, so validation under a network
/// lock does not wait on DNS. A name not in the cache is resolved on the
/// spot (the cache is a prefetch, never a substitute for the check).
#[derive(Debug, Default)]
pub struct HostCache(BTreeMap<(String, u16), Vec<IpAddr>>);

impl HostCache {
    /// Resolve every relay hostname `cfg` names. Call without any lock.
    pub fn prefetch(cfg: &NetworkConfig) -> HostCache {
        let mut cache = HostCache::default();
        for m in cfg.relays.values() {
            let Some(addr) = m.relay_addr.as_deref() else { continue };
            if let Some((host, port)) = split_host_port(addr) {
                if host.parse::<IpAddr>().is_err() {
                    let ips = resolve_host(host, port);
                    cache.0.insert((host.to_string(), port), ips);
                }
            }
        }
        cache
    }

    fn lookup(&self, host: &str, port: u16) -> Vec<IpAddr> {
        match self.0.get(&(host.to_string(), port)) {
            Some(ips) => ips.clone(),
            None => resolve_host(host, port),
        }
    }
}

fn resolve_host(host: &str, port: u16) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    match (host, port).to_socket_addrs() {
        Ok(it) => it.map(|s| s.ip()).collect(),
        // Unresolvable now is not a planning bug (DNS may be down at
        // boot); dialers will report it.
        Err(_) => Vec::new(),
    }
}

/// `host:port` / `[v6]:port`, host without brackets. `None` for
/// `auto:<port>` and anything malformed.
fn split_host_port(addr: &str) -> Option<(&str, u16)> {
    if addr.starts_with("auto:") {
        return None;
    }
    let (host, port) = addr.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    Some((host.trim_start_matches('[').trim_end_matches(']'), port))
}

/// `validate_network` with relay hostnames looked up in `hosts` first.
pub fn validate_network_with(cfg: &mut NetworkConfig, hosts: &HostCache) -> Result<()> {
    for c in &mut cfg.cidrs {
        *c = c.trunc();
    }
    for m in cfg.relays.values_mut() {
        for c in m.local_cidrs.iter_mut() {
            *c = c.trunc();
        }
    }
    let s = &cfg.settings;
    if !matches!(s.relay_reachability.as_str(), "off" | "warn" | "deny") {
        bail!(
            "network {}: relay_reachability must be \"off\", \"warn\", or \"deny\" (got {:?})",
            cfg.network_id,
            s.relay_reachability
        );
    }
    if !matches!(s.transport.as_str(), "datagram" | "stream") {
        bail!("network {}: transport must be \"datagram\" or \"stream\"", cfg.network_id);
    }
    if s.lanes == 0 || s.lanes > nqvpn_proto::transport::MAX_LANES {
        bail!(
            "network {}: lanes must be between 1 and {} (got {})",
            cfg.network_id,
            nqvpn_proto::transport::MAX_LANES,
            s.lanes
        );
    }
    if s.credential_ttl_mins == 0 || s.heartbeat_secs == 0 || s.offline_after == 0 {
        bail!("network {}: credential_ttl_mins, heartbeat_secs and offline_after must be > 0", cfg.network_id);
    }
    if s.credential_ttl_mins > MAX_CREDENTIAL_TTL_MINS {
        bail!(
            "network {}: credential_ttl_mins {} is outside 1..={MAX_CREDENTIAL_TTL_MINS} (a week)",
            cfg.network_id,
            s.credential_ttl_mins
        );
    }
    if s.mtu < 1280 || s.mtu > 9000 {
        bail!("network {}: mtu {} is outside 1280..=9000", cfg.network_id, s.mtu);
    }
    if s.restart_grace_secs > 600 {
        bail!(
            "network {}: restart_grace_secs {} is unreasonably large (max 600); it only holds view pushes after a coordinator restart while the fleet reconnects",
            cfg.network_id,
            s.restart_grace_secs
        );
    }
    let v4_count = cfg.cidrs.iter().filter(|c| matches!(c, IpNet::V4(_))).count();
    let v6_count = cfg.cidrs.iter().filter(|c| matches!(c, IpNet::V6(_))).count();
    if v4_count != 1 {
        bail!("network {}: exactly one IPv4 CIDR is required", cfg.network_id);
    }
    if v6_count > 1 {
        bail!("network {}: at most one IPv6 CIDR is allowed", cfg.network_id);
    }
    for name in cfg.clients.keys() {
        if cfg.relays.contains_key(name) {
            bail!("member {name} defined as both client and relay");
        }
    }
    let mut seen4: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    let mut seen6: BTreeMap<Ipv6Addr, String> = BTreeMap::new();
    for (name, m, is_relay) in cfg
        .clients
        .iter()
        .map(|(n, m)| (n, m, false))
        .chain(cfg.relays.iter().map(|(n, m)| (n, m, true)))
    {
        if let Some(s) = &m.secret {
            if s.trim().is_empty() {
                bail!("member {name}: secret must not be empty");
            }
            if !crate::secrets::plausible_secret(s.trim()) {
                bail!(
                    "member {name}: a secret is 1-{} characters of [A-Za-z0-9_-] (rotate to generate one)",
                    crate::secrets::MAX_SECRET_LEN
                );
            }
        }
        if !is_relay {
            if m.relay_addr.is_some() || !m.local_cidrs.is_empty() || m.max_session_mbps.is_some() || m.internet_gateway == Some(true) {
                bail!("client {name}: relay_addr/local_cidrs/max_session_mbps/internet_gateway are relay-only fields");
            }
        } else {
            if m.preferred_relay.is_some() {
                bail!("relay {name}: preferred_relay is a client-only field");
            }
            // A default route is not a routed LAN — it is the internet exit
            // designation, set with the `internet_gateway` flag (the
            // coordinator then grants the default internally). Reject it up
            // front, before the relay-addr check would (a default contains
            // every address), so the guidance points at the flag.
            if let Some(c) = m.local_cidrs.iter().find(|c| c.prefix_len() == 0) {
                bail!("relay {name}: {c} is a default route, not a LAN — set internet_gateway = true to make this relay an internet exit instead");
            }
            let addr = m
                .relay_addr
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("relay {name}: relay_addr is required"))?;
            validate_relay_addr(name, addr, cfg, hosts)?;
            for c in &m.local_cidrs {
                // Host bits were masked off above; every c is a network address now.
                for t in &cfg.cidrs {
                    if overlaps(c, t) {
                        bail!("relay {name}: local cidr {c} overlaps tunnel space {t}");
                    }
                }
                // Other members' prefixes: identical is a failover pair;
                // partial overlap would make routing ambiguous.
                for (other, om, _) in cfg.members() {
                    if other == name {
                        continue;
                    }
                    for oc in &om.local_cidrs {
                        if overlaps(c, oc) && c.trunc() != oc.trunc() {
                            bail!("relay {name}: local cidr {c} partially overlaps {oc} routed by {other}");
                        }
                    }
                    for ip in [om.preferred_ip4.map(IpAddr::V4), om.preferred_ip6.map(IpAddr::V6)].into_iter().flatten() {
                        if c.contains(&ip) {
                            bail!("relay {name}: local cidr {c} contains {other}'s address {ip}");
                        }
                    }
                }
            }
        }
        if let Some(p) = &m.preferred_relay {
            if !cfg.relays.contains_key(p) {
                bail!("member {name}: preferred relay {p:?} is not a relay of this network");
            }
        }
        // Member addresses are always part of the tunnel address space.
        // Besides making the model unsurprising, this lets endpoints
        // install one covering CIDR instead of a route per member.
        if let Some(ip) = m.preferred_ip4 {
            if unroutable(IpAddr::V4(ip)) {
                bail!("member {name}: preferred_ip4 {ip} is not a usable address");
            }
            if !cfg.cidrs.iter().any(|c| c.contains(&IpAddr::V4(ip))) {
                bail!("member {name}: preferred_ip4 {ip} is outside this network's tunnel CIDRs");
            }
            // The network and broadcast addresses of the IPv4 range are
            // not host addresses (a /31 or /32 has neither).
            let v4 = cfg.ipv4_cidr();
            if v4.prefix_len() < 31 && (ip == v4.network() || ip == v4.broadcast()) {
                bail!("member {name}: preferred_ip4 {ip} is the network or broadcast address of {v4}");
            }
            if let Some(prev) = seen4.insert(ip, name.clone()) {
                bail!("preferred_ip4 {ip} claimed by both {prev} and {name}");
            }
        }
        if let Some(ip) = m.preferred_ip6 {
            if unroutable(IpAddr::V6(ip)) {
                bail!("member {name}: preferred_ip6 {ip} is not a usable address");
            }
            if !cfg.cidrs.iter().any(|c| c.contains(&IpAddr::V6(ip))) {
                bail!("member {name}: preferred_ip6 {ip} is outside this network's tunnel CIDRs");
            }
            if let Some(prev) = seen6.insert(ip, name.clone()) {
                bail!("preferred_ip6 {ip} claimed by both {prev} and {name}");
            }
        }
    }
    Ok(())
}

fn unroutable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Endpoint validation (§3.2): reject loopback, unspecified, multicast,
/// link-local, and anything inside VPN-routed space. Hostnames are
/// resolved here as well, so a name pointing at tunnel space is caught
/// at load rather than when every dialer loops into its own TUN.
fn validate_relay_addr(name: &str, addr: &str, cfg: &NetworkConfig, hosts: &HostCache) -> Result<()> {
    if let Some(port) = addr.strip_prefix("auto:") {
        port.parse::<u16>()
            .map_err(|_| anyhow::anyhow!("relay {name}: relay_addr {addr:?} must be auto:<port>"))?;
        return Ok(());
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("relay {name}: relay_addr {addr:?} must be host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("relay {name}: bad port in relay_addr {addr:?}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => hosts.lookup(host, port),
    };
    for ip in ips {
        check_relay_ip(name, addr, ip, cfg)?;
    }
    Ok(())
}

/// One concrete relay endpoint address against the endpoint rules: also
/// applied at join time to the source address an `auto:<port>` relay
/// joins from. An IPv4-mapped IPv6 address is judged as its IPv4 address.
pub fn check_relay_ip(name: &str, addr: &str, ip: IpAddr, cfg: &NetworkConfig) -> Result<()> {
    let ip = ip.to_canonical();
    if cfg.settings.allow_loopback_relays && ip.is_loopback() {
        return Ok(());
    }
    if unroutable(ip) {
        bail!("relay {name}: relay_addr {addr:?} resolves to an unroutable address {ip}");
    }
    if cfg.cidrs.iter().any(|c| c.contains(&ip)) {
        bail!("relay {name}: relay_addr {addr:?} ({ip}) lies inside tunnel space");
    }
    let in_lan = cfg
        .relays
        .values()
        .chain(cfg.clients.values())
        .flat_map(|m| m.local_cidrs.iter())
        .any(|c| c.contains(&ip));
    if in_lan {
        bail!("relay {name}: relay_addr {addr:?} ({ip}) lies inside a routed LAN prefix");
    }
    Ok(())
}

/// Resolve a clear-text `password` into `password_hash` so the rest of
/// the coordinator only ever sees a hash. The hash wins if both exist.
pub fn resolve_admin_password(cfg: &mut AdminCfg) -> Result<()> {
    if cfg.password_hash.is_some() {
        if cfg.password.is_some() {
            tracing::warn!("[admin] has both password and password_hash; using password_hash");
        }
        return Ok(());
    }
    if let Some(pw) = cfg.password.take() {
        if pw.trim().is_empty() {
            bail!("[admin] password must not be empty");
        }
        // A hash pasted into `password` by mistake would be hashed again,
        // and no real password would ever match it. Detect the argon2 PHC
        // shape and treat it as the hash it plainly is.
        if pw.starts_with("$argon2") {
            tracing::warn!("[admin] password looks like an argon2 hash; treating it as password_hash (put it under password_hash next time)");
            cfg.password_hash = Some(pw);
            return Ok(());
        }
        tracing::warn!("[admin] password is in the clear in the config; prefer password_hash (nqvpn-coord hash-password)");
        cfg.password_hash = Some(crate::auth::hash_password(&pw).map_err(|e| anyhow::anyhow!("hashing admin password: {e}"))?);
    }
    Ok(())
}

/// The static admin bearer token, if configured. A short one is refused
/// outright: it is a full admin credential, compared on every request,
/// and an empty one would otherwise sit one blank header away from
/// matching.
pub fn read_bearer_token(cfg: &AdminCfg) -> Result<Option<String>> {
    let token = if let Some(t) = &cfg.bearer_token {
        t.trim().to_string()
    } else if let Some(f) = &cfg.bearer_token_file {
        std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?.trim().to_string()
    } else {
        return Ok(None);
    };
    if token.len() < MIN_BEARER_TOKEN_LEN {
        bail!(
            "[admin] bearer token must be at least {MIN_BEARER_TOKEN_LEN} characters (got {}); e.g. `openssl rand -base64 33`",
            token.len()
        );
    }
    Ok(Some(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        r#"
network_id = "n1"
ipv4_cidr = "10.99.0.0/16"
ipv6_cidr = "fd99::/64"
[relays.r1]
secret = "s"
relay_addr = "1.2.3.4:4444"
local_cidrs = ["192.168.1.0/24"]
preferred_ip4 = "10.99.0.1"
[clients.c1]
secret = "s"
"#
        .to_string()
    }

    fn parse(s: &str) -> NetworkConfig {
        toml::from_str(s).unwrap()
    }

    #[test]
    fn valid_config_passes_and_indexes_by_name() {
        let mut cfg = parse(&base());
        validate_network(&mut cfg).unwrap();
        assert_eq!(cfg.member_by_name("c1").unwrap().1, Role::Client);
        assert_eq!(cfg.member_by_name("r1").unwrap().1, Role::Relay);
        assert!(cfg.member_by_name("nope").is_none());
        assert_eq!(cfg.settings.liveness_window_secs(), 15);
    }

    #[test]
    fn exactly_one_ipv4_and_at_most_one_ipv6_cidr_are_allowed() {
        assert!(validate_network(&mut parse(&base().replace(
            "ipv4_cidr = \"10.99.0.0/16\"\nipv6_cidr = \"fd99::/64\"",
            "ipv6_cidr = \"fd99::/64\""
        )))
        .is_err());
        assert!(validate_network(&mut parse(&base().replace(
            "ipv4_cidr = \"10.99.0.0/16\"\nipv6_cidr = \"fd99::/64\"",
            "cidrs = [\"10.99.0.0/16\", \"10.100.0.0/16\", \"fd99::/64\"]"
        )))
        .is_err());
        assert!(validate_network(&mut parse(&base().replace(
            "ipv4_cidr = \"10.99.0.0/16\"\nipv6_cidr = \"fd99::/64\"",
            "cidrs = [\"10.99.0.0/16\", \"fd99::/64\", \"fd98::/64\"]"
        )))
        .is_err());
    }

    #[test]
    fn legacy_pools_and_member_pins_are_accepted_but_not_saved() {
        let mut s = base().replace(
            "ipv4_cidr = \"10.99.0.0/16\"\nipv6_cidr = \"fd99::/64\"",
            "cidrs = [\"10.99.0.0/16\", \"fd99::/64\"]",
        );
        s.push_str("[pools.old]\ncidr = \"10.99.1.0/24\"\n[clients.old]\npool = \"old\"\n");
        let mut cfg = parse(&s);
        validate_network(&mut cfg).unwrap();
        let saved = serde_json::to_string(&cfg).unwrap();
        assert!(!saved.contains("pools") && !saved.contains("pool"));
    }

    #[test]
    fn client_with_relay_fields_fails() {
        let mut s = base();
        s.push_str("[clients.c2]\nrelay_addr = \"1.1.1.1:1\"\n");
        assert!(validate_network(&mut parse(&s)).is_err());
    }

    #[test]
    fn relay_without_addr_fails() {
        let mut s = base();
        s.push_str("[relays.r2]\n");
        assert!(validate_network(&mut parse(&s)).is_err());
    }

    #[test]
    fn relay_addr_in_tunnel_space_or_loopback_fails() {
        assert!(validate_network(&mut parse(&base().replace("1.2.3.4:4444", "10.99.0.7:4444"))).is_err());
        assert!(validate_network(&mut parse(&base().replace("1.2.3.4:4444", "127.0.0.1:4444"))).is_err());
        assert!(validate_network(&mut parse(&base().replace("1.2.3.4:4444", "localhost:4444"))).is_err(), "names resolve too");
    }

    #[test]
    fn duplicate_preferred_ip_fails_and_node_ids_are_not_configurable() {
        let mut s = base();
        s.push_str("[clients.c9]\npreferred_ip4 = \"10.99.0.1\"\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        let mut d = base();
        d.push_str("[clients.c9]\nnode_id = 7\n");
        assert!(toml::from_str::<NetworkConfig>(&d).is_err(), "ids are assigned by the coordinator, never written in config");
    }

    #[test]
    fn local_cidr_overlapping_tunnel_fails() {
        assert!(validate_network(&mut parse(&base().replace("192.168.1.0/24", "10.99.5.0/24"))).is_err());
    }

    #[test]
    fn identical_local_cidrs_across_relays_ok_for_failover_but_partial_overlap_fails() {
        let mut s = base();
        s.push_str("[relays.r2]\nrelay_addr = \"5.6.7.8:4444\"\nlocal_cidrs = [\"192.168.1.0/24\"]\n");
        validate_network(&mut parse(&s)).unwrap();
        let mut s = base();
        s.push_str("[relays.r2]\nrelay_addr = \"5.6.7.8:4444\"\nlocal_cidrs = [\"192.168.1.128/25\"]\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        // A routed LAN given as a host address is accepted and masked to
        // its network address, not rejected.
        let mut s = base();
        s.push_str("[relays.r2]\nrelay_addr = \"5.6.7.8:4444\"\nlocal_cidrs = [\"192.168.2.1/24\"]\n");
        let mut cfg = parse(&s);
        validate_network(&mut cfg).unwrap();
        assert_eq!(cfg.relays["r2"].local_cidrs[0], "192.168.2.0/24".parse().unwrap(), "host bits masked off");
    }

    #[test]
    fn addresses_must_be_usable_unique_and_inside_the_tunnel_cidrs() {
        assert!(validate_network(&mut parse(&base().replace("10.99.0.1", "172.20.0.7"))).is_err());
        assert!(validate_network(&mut parse(&base().replace("10.99.0.1", "127.0.0.1"))).is_err());
        assert!(validate_network(&mut parse(&base().replace("10.99.0.1", "192.168.1.7"))).is_err());
        let mut s = base();
        s.push_str("[clients.c2]\npreferred_ip4 = \"10.99.0.1\"\n");
        assert!(validate_network(&mut parse(&s)).is_err(), "static addresses stay unique");
    }

    #[test]
    fn relay_addr_may_be_auto_with_a_port() {
        validate_network(&mut parse(&base().replace("1.2.3.4:4444", "auto:4444"))).unwrap();
        assert!(validate_network(&mut parse(&base().replace("1.2.3.4:4444", "auto:x"))).is_err());
    }

    #[test]
    fn a_secret_is_optional_but_not_empty() {
        let s = base().replacen("[clients.c1]\nsecret = \"s\"", "[clients.c1]", 1);
        validate_network(&mut parse(&s)).expect("an imported member may have none yet");
        assert!(validate_network(&mut parse(&base().replacen("[clients.c1]\nsecret = \"s\"", "[clients.c1]\nsecret = \"\"", 1))).is_err());
    }

    #[test]
    fn internet_gateway_is_the_way_to_make_an_exit_not_a_typed_default() {
        // The flag is accepted on a relay (no CIDR typing).
        let s = base().replace(r#"local_cidrs = ["192.168.1.0/24"]"#, "local_cidrs = [\"192.168.1.0/24\"]\ninternet_gateway = true");
        validate_network(&mut parse(&s)).expect("internet_gateway is valid on a relay");

        // Typing a default route is rejected, and the error points at the flag.
        let s = base().replace(r#"local_cidrs = ["192.168.1.0/24"]"#, r#"local_cidrs = ["0.0.0.0/0"]"#);
        let e = validate_network(&mut parse(&s)).unwrap_err().to_string();
        assert!(e.contains("internet_gateway"), "the error guides to the flag: {e}");

        // A non-default LAN that overlaps tunnel space is still rejected.
        let s = base().replace(r#"local_cidrs = ["192.168.1.0/24"]"#, r#"local_cidrs = ["10.99.0.0/24"]"#);
        assert!(validate_network(&mut parse(&s)).is_err(), "a specific overlap is still ambiguous");

        // The flag is relay-only.
        let mut s = base();
        s.push_str("[clients.c2]\nsecret = \"s\"\ninternet_gateway = true\n");
        assert!(validate_network(&mut parse(&s)).is_err(), "internet_gateway is relay-only");
    }

    #[test]
    fn preferred_relay_must_name_a_relay() {
        let mut s = base();
        s.push_str("[clients.c2]\npreferred_relay = \"r1\"\n[clients.c3]\npreferred_relay = \"nope\"\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        let mut s = base();
        s.push_str("[clients.c2]\npreferred_relay = \"r1\"\n");
        validate_network(&mut parse(&s)).unwrap();
    }

    #[test]
    fn the_shipped_sample_config_is_valid_and_round_trips_as_json() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs");
        let c = load_coord_config(&root.join("coordinator.toml")).expect("coordinator.toml");
        assert_eq!(c.admin.user.as_deref(), Some("admin"));
        assert!(c.admin.password_hash.is_some());
        let cfg = parse(&base());
        let json = serde_json::to_string(&cfg).unwrap();
        let back: NetworkConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.relays["r1"].local_cidrs, cfg.relays["r1"].local_cidrs);
        assert_eq!(back.settings.mtu, cfg.settings.mtu);
    }

    #[test]
    fn a_clear_text_admin_password_becomes_a_hash() {
        let mut a = AdminCfg { user: Some("admin".into()), password: Some("hunter2".into()), ..Default::default() };
        resolve_admin_password(&mut a).unwrap();
        assert!(a.password.is_none(), "the clear text is dropped");
        assert!(crate::auth::verify_password("hunter2", a.password_hash.as_deref().unwrap()));
        let mut e = AdminCfg { password: Some("  ".into()), ..Default::default() };
        assert!(resolve_admin_password(&mut e).is_err());
    }

    #[test]
    fn a_hash_pasted_into_the_password_field_is_used_as_the_hash_not_rehashed() {
        // The exact footgun: an argon2 hash placed under `password`. It
        // must verify the original password, not the hash string itself.
        let hash = crate::auth::hash_password("hunter2").unwrap();
        let mut a = AdminCfg { user: Some("admin".into()), password: Some(hash.clone()), ..Default::default() };
        resolve_admin_password(&mut a).unwrap();
        assert_eq!(a.password_hash.as_deref(), Some(hash.as_str()), "the hash is used verbatim");
        assert!(crate::auth::verify_password("hunter2", a.password_hash.as_deref().unwrap()));
        assert!(!crate::auth::verify_password(&hash, a.password_hash.as_deref().unwrap()), "the hash string is not the password");
    }

    #[test]
    fn settings_are_bounds_checked() {
        let mut s = base();
        s.push_str("[settings]\ncredential_ttl_mins = 0\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        let mut s = base();
        s.push_str("[settings]\nmtu = 100\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        let mut s = base();
        s.push_str(&format!("[settings]\ncredential_ttl_mins = {}\n", MAX_CREDENTIAL_TTL_MINS + 1));
        assert!(validate_network(&mut parse(&s)).is_err(), "no unbounded credential lifetime");
        let mut s = base();
        s.push_str(&format!("[settings]\ncredential_ttl_mins = {MAX_CREDENTIAL_TTL_MINS}\n"));
        validate_network(&mut parse(&s)).unwrap();
    }

    #[test]
    fn the_network_and_broadcast_addresses_are_not_member_addresses() {
        for ip in ["10.99.0.0", "10.99.255.255"] {
            let mut s = base();
            s.push_str(&format!("[clients.c2]\npreferred_ip4 = \"{ip}\"\n"));
            assert!(validate_network(&mut parse(&s)).is_err(), "{ip}");
        }
        let mut s = base();
        s.push_str("[clients.c2]\npreferred_ip4 = \"10.99.255.254\"\n");
        validate_network(&mut parse(&s)).unwrap();
    }

    #[test]
    fn a_secret_must_look_like_one() {
        let mut s = base();
        s.push_str("[clients.c2]\nsecret = \"has a space\"\n");
        assert!(validate_network(&mut parse(&s)).is_err());
        let mut s = base();
        s.push_str(&format!("[clients.c2]\nsecret = \"{}\"\n", "x".repeat(crate::secrets::MAX_SECRET_LEN + 1)));
        assert!(validate_network(&mut parse(&s)).is_err());
    }

    #[test]
    fn a_short_or_empty_bearer_token_is_refused_at_load() {
        for t in ["", "   ", "short-token"] {
            let a = AdminCfg { bearer_token: Some(t.into()), ..Default::default() };
            assert!(read_bearer_token(&a).is_err(), "{t:?}");
        }
        let long = "x".repeat(MIN_BEARER_TOKEN_LEN);
        let a = AdminCfg { bearer_token: Some(format!(" {long}\n")), ..Default::default() };
        assert_eq!(read_bearer_token(&a).unwrap().as_deref(), Some(long.as_str()));
        assert!(read_bearer_token(&AdminCfg::default()).unwrap().is_none());
    }

    #[test]
    fn a_relay_endpoint_ip_is_judged_canonically() {
        let cfg = parse(&base());
        let mapped: IpAddr = "::ffff:10.99.0.7".parse().unwrap();
        assert!(check_relay_ip("r", "auto:1", mapped, &cfg).is_err(), "a mapped tunnel address is a tunnel address");
        assert!(check_relay_ip("r", "auto:1", "::ffff:127.0.0.1".parse().unwrap(), &cfg).is_err());
        assert!(check_relay_ip("r", "auto:1", "192.168.1.9".parse().unwrap(), &cfg).is_err(), "inside a routed LAN");
        check_relay_ip("r", "auto:1", "::ffff:203.0.113.5".parse().unwrap(), &cfg).unwrap();
    }
}
