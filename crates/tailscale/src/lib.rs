//! A Tailscale node in Rust: joins a tailnet through the control server and
//! carries TCP and UDP traffic to and from peers over WireGuard (direct UDP
//! with Disco/STUN when possible, or relayed through DERP).
pub mod control;
pub mod derp;
pub mod disco;
mod http1;
pub mod key;
mod magic;
mod netstack;
mod node;
pub mod noise;
pub mod tailcfg;

pub use node::{Node, Options, PeerStatus, ServeRule, ServeStatus, Status, TailscaleDatagram};

use anyhow::Result;
use clyntis_protocol::BoxStream;
use std::net::IpAddr;

/// How the node reaches the control server and DERP relays. The proxy core
/// implements it so these connections use the physical egress (or a
/// `dialer-proxy`) and its TLS stack.
#[async_trait::async_trait]
pub trait Dialer: Send + Sync + 'static {
    /// TCP connection to `host:port`.
    async fn connect_tcp(&self, host: &str, port: u16) -> Result<BoxStream>;
    /// TLS connection (ALPN http/1.1) with certificate verification.
    async fn connect_tls(&self, host: &str, port: u16) -> Result<BoxStream>;
    /// Addresses for a destination sent through an exit node.
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
    /// An IPv4 UDP socket on the physical egress, for direct peer paths.
    async fn bind_udp(&self) -> Result<tokio::net::UdpSocket>;
    /// An optional IPv6 UDP socket on the physical egress, for IPv6 direct paths.
    async fn bind_udp_v6(&self) -> Result<tokio::net::UdpSocket> {
        anyhow::bail!("IPv6 UDP unavailable")
    }
    /// This device's LAN IPv4 address, advertised so peers on the same network
    /// connect locally.
    async fn local_ipv4(&self) -> Option<IpAddr>;
    /// This device's global IPv6 address, advertised for IPv6 direct paths.
    async fn local_ipv6(&self) -> Option<IpAddr> {
        None
    }
}
