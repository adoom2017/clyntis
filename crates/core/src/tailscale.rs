//! `type: tailscale` proxies: one userspace Tailscale node per proxy, whose
//! control and DERP connections go out like the core's own (physical egress,
//! or `dialer-proxy`).
use crate::Core;
use anyhow::{Context, Result};
use clyntis_config::{Proxy, ProxyKind};
use clyntis_protocol::{
    BoxStream, Target,
    tls::{SecureConnector, TlsConnectConfig, TlsFingerprint},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Weak},
};

/// Any public address: only used to pick the egress, never contacted.
const PROBE: &str = "1.1.1.1:3478";
const PROBE_V6: &str = "[2606:4700:4700::1111]:3478";

struct CoreDialer {
    core: Weak<Core>,
    via: Option<String>,
}

#[async_trait::async_trait]
impl clyntis_tailscale::Dialer for CoreDialer {
    async fn connect_tcp(&self, host: &str, port: u16) -> Result<BoxStream> {
        let core = self.core.upgrade().context("proxy core stopped")?;
        let target = Target::new(host, port)?;
        match &self.via {
            Some(via) => Ok(core.dial_inner(&target, Some(via), "tcp").await?.0),
            None => Ok(Box::new(core.raw_tcp(&target).await?)),
        }
    }
    async fn connect_tls(&self, host: &str, port: u16) -> Result<BoxStream> {
        let tcp = self.connect_tcp(host, port).await?;
        let clock = self
            .core
            .upgrade()
            .context("proxy core stopped")?
            .clock
            .clone();
        SecureConnector::new(clock)
            .connect(
                tcp,
                &TlsConnectConfig {
                    server_name: host.into(),
                    alpn: vec!["http/1.1".into()],
                    verify_cert: true,
                    fingerprint: TlsFingerprint::Native,
                    reality: None,
                },
            )
            .await
    }
    async fn bind_udp(&self) -> Result<tokio::net::UdpSocket> {
        if self.via.is_some() {
            anyhow::bail!("direct UDP disabled while dialer-proxy is configured");
        }
        let core = self.core.upgrade().context("proxy core stopped")?;
        // Bound like the core's own UDP: outside the TUN, on the physical exit.
        clyntis_platform::udp_bind_for("0.0.0.0:0".parse()?, Some(PROBE.parse()?), &*core.hooks)
    }
    async fn bind_udp_v6(&self) -> Result<tokio::net::UdpSocket> {
        if self.via.is_some() {
            anyhow::bail!("direct UDP disabled while dialer-proxy is configured");
        }
        let core = self.core.upgrade().context("proxy core stopped")?;
        clyntis_platform::udp_bind_for("[::]:0".parse()?, Some(PROBE_V6.parse()?), &*core.hooks)
    }
    async fn local_ipv4(&self) -> Option<IpAddr> {
        if self.via.is_some() {
            return None;
        }
        let core = self.core.upgrade()?;
        let socket = clyntis_platform::udp_bind_for(
            "0.0.0.0:0".parse().ok()?,
            PROBE.parse().ok(),
            &*core.hooks,
        )
        .ok()?;
        // Connecting a UDP socket sends nothing; it only selects the source.
        socket.connect(PROBE).await.ok()?;
        let ip = socket.local_addr().ok()?.ip();
        let tun = "198.18.0.0/15".parse::<ipnet::IpNet>().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified() && !tun.contains(&ip)).then_some(ip)
    }
    async fn local_ipv6(&self) -> Option<IpAddr> {
        if self.via.is_some() {
            return None;
        }
        let core = self.core.upgrade()?;
        let probe: std::net::SocketAddr = PROBE_V6.parse().ok()?;
        let socket =
            clyntis_platform::udp_bind_for("[::]:0".parse().ok()?, Some(probe), &*core.hooks)
                .ok()?;
        socket.connect(probe).await.ok()?;
        let ip = socket.local_addr().ok()?.ip();
        let tun6 = "fd7a:115c:a1e0::/48".parse::<ipnet::IpNet>().ok()?;
        match ip {
            IpAddr::V6(v6)
                if !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_unicast_link_local()
                    && !v6.is_multicast()
                    && !tun6.contains(&ip) =>
            {
                Some(ip)
            }
            _ => None,
        }
    }
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let core = self.core.upgrade().context("proxy core stopped")?;
        Ok(core
            .resolver
            .lookup(host, 0)
            .await?
            .into_iter()
            .map(|a| a.ip())
            .collect())
    }
}

/// `{os}` and `{device}` in a configured hostname, so one profile shared by
/// several devices gives each its own node name instead of the control
/// server numbering copies of one (`name-1`, `name-2`). `{device}` is the
/// device's host name, or the OS where it has none worth using.
fn expand_hostname(template: &str, os: &str, device: Option<&str>) -> String {
    let device = device
        .map(dns_label)
        .filter(|name| !name.is_empty() && name != "localhost")
        .unwrap_or_else(|| os.to_owned());
    let mut name = dns_label(&template.replace("{os}", os).replace("{device}", &device));
    name.truncate(63);
    name.trim_end_matches('-').to_owned()
}

/// Lowercase letters, digits and single hyphens from the first label of `name`.
fn dns_label(name: &str) -> String {
    let mut label = String::new();
    for c in name.split('.').next().unwrap_or_default().chars() {
        if c.is_ascii_alphanumeric() {
            label.push(c.to_ascii_lowercase());
        } else if !label.is_empty() && !label.ends_with('-') {
            label.push('-');
        }
    }
    label.trim_end_matches('-').to_owned()
}

fn device_name() -> Option<String> {
    #[cfg(target_vendor = "apple")]
    {
        let mut buffer = [0u8; 256];
        // SAFETY: gethostname writes at most `len` bytes into the buffer.
        let result = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
        if result != 0 {
            return None;
        }
        let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
        Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").ok()
    }
    #[cfg(not(any(target_vendor = "apple", windows)))]
    {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|name| name.trim().to_owned())
    }
}

fn os() -> &'static str {
    if cfg!(target_os = "ios") {
        "iOS"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

fn options(core: &Core, proxy: &Proxy) -> clyntis_tailscale::Options {
    let t = &proxy.tailscale;
    let folder: String = proxy
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dir = match &t.state_dir {
        Some(dir) => core.config.directory.join(dir),
        None => core.config.directory.join("tailscale").join(folder),
    };
    clyntis_tailscale::Options {
        name: proxy.name.clone(),
        auth_key: t.auth_key.clone(),
        hostname: expand_hostname(
            t.hostname.as_deref().unwrap_or("clyntis-{os}"),
            &os().to_ascii_lowercase(),
            device_name().as_deref(),
        ),
        control_url: t
            .control_url
            .clone()
            .unwrap_or_else(|| "https://controlplane.tailscale.com".into()),
        state_path: dir.join("state.json"),
        ephemeral: t.ephemeral,
        accept_routes: t.accept_routes.unwrap_or(true),
        exit_node: t.exit_node.clone(),
        os: os().into(),
        serve: t
            .serve
            .iter()
            .flatten()
            .map(|rule| clyntis_tailscale::ServeRule {
                port: rule.port,
                to: rule.to,
                allow: rule.allow.clone(),
            })
            .collect(),
        direct_udp: proxy.dialer_proxy.is_none(),
    }
}

/// Opens a UDP datagram session over the given Tailscale node, returning a
/// `clyntis_protocol::Datagram` ready to be wired into `Core::datagram_inner`.
#[allow(dead_code)]
pub(crate) async fn datagram(
    node: &clyntis_tailscale::Node,
    target: &Target,
) -> Result<Arc<dyn clyntis_protocol::Datagram>> {
    Ok(Arc::new(node.datagram(target.clone()).await?))
}

/// Starts a node for every tailscale proxy; they stop with the core.
pub(crate) fn start(core: &Arc<Core>) -> Result<HashMap<String, clyntis_tailscale::Node>> {
    let mut nodes = HashMap::new();
    if !core.config.tailscale_enable {
        let count = core
            .config
            .proxies
            .iter()
            .filter(|p| p.kind == ProxyKind::Tailscale)
            .count();
        if count > 0 {
            tracing::info!(count, "Tailscale is turned off; its proxies stay stopped");
        }
        return Ok(nodes);
    }
    for proxy in core
        .config
        .proxies
        .iter()
        .filter(|p| p.kind == ProxyKind::Tailscale)
    {
        let dialer = Arc::new(CoreDialer {
            core: Arc::downgrade(core),
            via: proxy.dialer_proxy.clone(),
        });
        let node = clyntis_tailscale::Node::start(options(core, proxy), dialer, core.stop.clone())
            .with_context(|| format!("cannot start Tailscale proxy {}", proxy.name))?;
        nodes.insert(proxy.name.clone(), node);
    }
    if !nodes.is_empty() {
        let names: Vec<clyntis_tailscale::Node> = nodes.values().cloned().collect();
        core.resolver
            .set_tailnet_names(Some(Arc::new(move |host: &str| {
                names.iter().find_map(|n| n.resolve(host))
            })));
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::expand_hostname;

    /// Turned off: no node starts (no state directory, no control traffic),
    /// the status says so and a connection routed to it fails at once.
    #[tokio::test]
    async fn turned_off_starts_no_node() {
        let dir = std::env::temp_dir().join(format!("meta-tailscale-off-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = clyntis_config::Config::parse(
            b"tailscale-enable: false\nproxies:\n  - {name: ts, type: tailscale, auth-key: tskey-auth-x}\nrules: ['MATCH,ts']\n",
        )
        .unwrap();
        config.directory = dir.clone();
        let core =
            crate::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        assert!(super::start(&core).unwrap().is_empty());
        assert!(!dir.join("tailscale").exists());
        assert_eq!(core.proxy_status()["ts"]["tailscale"]["state"], "disabled");
        let target = clyntis_protocol::Target {
            host: "pi5".into(),
            port: 22,
        };
        let error = core.dial(&target, None).await.err().unwrap();
        assert!(format!("{error:#}").contains("turned off"), "{error:#}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn accept_routes_defaults_to_true_and_respects_explicit_false() {
        let omitted = clyntis_config::Config::parse(
            b"proxies:\n  - {name: ts, type: tailscale, auth-key: tskey-auth-x}\n",
        )
        .unwrap();
        let explicit_false = clyntis_config::Config::parse(
            b"proxies:\n  - {name: ts, type: tailscale, auth-key: tskey-auth-x, accept-routes: false}\n",
        )
        .unwrap();
        let core_omitted =
            crate::Core::new(omitted, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let core_false = crate::Core::new(
            explicit_false,
            std::sync::Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        assert!(super::options(&core_omitted, &core_omitted.config.proxies[0]).accept_routes);
        assert!(!super::options(&core_false, &core_false.config.proxies[0]).accept_routes);
    }

    #[test]
    fn hostnames_differ_per_device_and_stay_dns_labels() {
        assert_eq!(expand_hostname("clyntis-{os}", "ios", None), "clyntis-ios");
        assert_eq!(
            expand_hostname("{device}-clyntis", "macos", Some("Shens-MacBook-Pro.local")),
            "shens-macbook-pro-clyntis"
        );
        // No usable device name: the OS stands in.
        assert_eq!(expand_hostname("{device}", "ios", Some("localhost")), "ios");
        assert_eq!(
            expand_hostname("{device}", "windows", Some("..")),
            "windows"
        );
        assert_eq!(expand_hostname("Home_Mac", "macos", None), "home-mac");
        let long = "a".repeat(70);
        assert_eq!(expand_hostname(&long, "linux", None).len(), 63);
    }

    #[tokio::test]
    async fn dialer_proxy_disables_direct_udp_and_local_ipv4() {
        use clyntis_tailscale::Dialer;
        let config = clyntis_config::Config::parse(
            b"proxies:\n  - {name: relay, type: vless, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: ts-direct, type: tailscale, auth-key: tskey-auth-x}\n  - {name: ts-via, type: tailscale, auth-key: tskey-auth-x, dialer-proxy: relay}\n",
        )
        .unwrap();
        let core =
            crate::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        assert!(super::options(&core, &core.config.proxies[1]).direct_udp);
        assert!(!super::options(&core, &core.config.proxies[2]).direct_udp);

        let proxied_dialer = super::CoreDialer {
            core: std::sync::Arc::downgrade(&core),
            via: Some("relay".into()),
        };
        assert!(proxied_dialer.bind_udp().await.is_err());
        assert!(proxied_dialer.bind_udp_v6().await.is_err());
        assert!(proxied_dialer.local_ipv4().await.is_none());
        assert!(proxied_dialer.local_ipv6().await.is_none());
    }
}
