//! Zero-boilerplate GeoIP/GeoSite auto-routing for node-only profiles.
//!
//! When a YAML profile defines `proxies:` (with at least one VLESS or Hysteria2
//! node) and omits `rules:`, Clyntis synthesizes a minimal `Proxy` / `Auto`
//! group, GeoIP/GeoSite rules, China-friendly Fake-IP DNS, and TLS/HTTP sniffer
//! defaults so users never have to hand-write routing rules.

use crate::{Config, Group, GroupKind, Proxy, ProxyKind, SniffProtocol};
use anyhow::Result;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Presence {
    pub log_level: Option<IgnoredAny>,
    pub rules: Option<IgnoredAny>,
    pub geodata_mode: Option<IgnoredAny>,
    pub geo_auto_update: Option<IgnoredAny>,
    pub proxy_groups: Option<IgnoredAny>,
    pub dns: Option<DnsPresence>,
    pub sniffer: Option<SnifferPresence>,
    pub tun: Option<TunPresence>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DnsPresence {
    pub enable: Option<IgnoredAny>,
    pub enhanced_mode: Option<IgnoredAny>,
    pub fake_ip_range: Option<IgnoredAny>,
    pub nameserver: Option<IgnoredAny>,
    pub default_nameserver: Option<IgnoredAny>,
    pub fake_ip_filter: Option<IgnoredAny>,
    pub ipv6: Option<IgnoredAny>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferPresence {
    pub enable: Option<IgnoredAny>,
    pub sniff: Option<IgnoredAny>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TunPresence {
    pub auto_dns: Option<IgnoredAny>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AutoRouting {
    #[default]
    Whitelist,
    Blacklist,
}

impl AutoRouting {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Whitelist => "whitelist",
            Self::Blacklist => "blacklist",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "whitelist" => Ok(Self::Whitelist),
            "blacklist" => Ok(Self::Blacklist),
            other => anyhow::bail!(
                "unsupported auto-routing mode {:?} (expected whitelist or blacklist)",
                other
            ),
        }
    }
}

pub fn is_routable(proxy: &Proxy) -> bool {
    match proxy.kind {
        ProxyKind::Vless | ProxyKind::Hysteria2 => true,
        ProxyKind::Tailscale => proxy
            .tailscale
            .exit_node
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        ProxyKind::Trojan => false,
    }
}

pub fn is_tailscale(proxy: &Proxy) -> bool {
    proxy.kind == ProxyKind::Tailscale
}

pub fn should_auto_route(map: &Mapping, proxies: &[Proxy]) -> bool {
    !map.contains_key(Value::from("rules")) && proxies.iter().any(is_routable)
}

fn pick_group_name(preferred: &str, fallback: &str, taken: &HashSet<String>) -> String {
    if !taken.contains(preferred) {
        return preferred.to_owned();
    }
    if !taken.contains(fallback) {
        return fallback.to_owned();
    }
    for idx in 2.. {
        let candidate = format!("{preferred} {idx}");
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Builds manual-only `Select` proxy groups (`Proxy` for routable nodes, plus
/// `Tailscale` when >=2 Tailscale nodes exist) and returns `(groups, internet_target, tailscale_target)`.
pub fn build_auto_groups(proxies: &[Proxy]) -> (Vec<Group>, Option<String>, Option<String>) {
    let mut taken: HashSet<String> = proxies.iter().map(|p| p.name.clone()).collect();
    taken.insert("DIRECT".into());
    taken.insert("REJECT".into());
    taken.insert("GLOBAL".into());

    let routable: Vec<String> = proxies
        .iter()
        .filter(|p| is_routable(p))
        .map(|p| p.name.clone())
        .collect();

    let mut groups = Vec::new();
    let internet_target = if !routable.is_empty() {
        let proxy_name = pick_group_name("Proxy", "AutoProxy", &taken);
        taken.insert(proxy_name.clone());
        let mut list = routable;
        list.push("DIRECT".into());
        groups.push(Group {
            name: proxy_name.clone(),
            kind: GroupKind::Select,
            proxies: list,
            url: "https://www.gstatic.com/generate_204".into(),
            interval: 300,
            tolerance: 50,
        });
        Some(proxy_name)
    } else {
        None
    };

    let ts_nodes: Vec<String> = proxies
        .iter()
        .filter(|p| is_tailscale(p))
        .map(|p| p.name.clone())
        .collect();

    let tailscale_target = match ts_nodes.len() {
        0 => None,
        1 => Some(ts_nodes[0].clone()),
        _ => {
            let ts_group = pick_group_name("Tailscale", "Tailnet", &taken);
            let mut list = ts_nodes;
            list.push("DIRECT".into());
            groups.push(Group {
                name: ts_group.clone(),
                kind: GroupKind::Select,
                proxies: list,
                url: "https://www.gstatic.com/generate_204".into(),
                interval: 300,
                tolerance: 50,
            });
            Some(ts_group)
        }
    };

    (groups, internet_target, tailscale_target)
}

/// Builds minimalist manual `Select` proxy groups (`Proxy` and optional `Tailscale`).
pub fn build_groups(proxies: &[Proxy]) -> (Vec<Group>, String) {
    let (groups, internet_target, _) = build_auto_groups(proxies);
    (groups, internet_target.unwrap_or_else(|| "DIRECT".into()))
}

pub fn build_rules_with_tailscale(
    mode: AutoRouting,
    internet_target: Option<&str>,
    tailscale_target: Option<&str>,
) -> Vec<String> {
    let mut rules = Vec::new();
    if let Some(ts) = tailscale_target {
        rules.push(format!("DOMAIN-SUFFIX,ts.net,{ts}"));
        rules.push(format!("IP-CIDR,100.64.0.0/10,{ts},no-resolve"));
        rules.push(format!("IP-CIDR6,fd7a:115c:a1e0::/48,{ts},no-resolve"));
    }
    if let Some(target) = internet_target {
        rules.push("GEOSITE,private,DIRECT".into());
        rules.push("GEOIP,private,DIRECT,no-resolve".into());
        rules.push("DOMAIN,connectivitycheck.gstatic.com,DIRECT".into());
        rules.push("AND,((DST-PORT,443),(NETWORK,UDP),(NOT,((GEOSITE,cn)))),REJECT".into());
        match mode {
            AutoRouting::Whitelist => {
                rules.push("GEOSITE,apple-cn,DIRECT".into());
                rules.push("GEOSITE,cn,DIRECT".into());
                rules.push("GEOIP,cn,DIRECT,no-resolve".into());
                rules.push(format!("MATCH,{target}"));
            }
            AutoRouting::Blacklist => {
                rules.push(format!("GEOSITE,geolocation-!cn,{target}"));
                rules.push("MATCH,DIRECT".into());
            }
        }
    } else {
        rules.push("MATCH,DIRECT".into());
    }
    rules
}

pub fn build_rules(mode: AutoRouting, target: &str) -> Vec<String> {
    build_rules_with_tailscale(mode, Some(target), None)
}

pub fn default_dns_nameservers() -> Vec<String> {
    vec!["223.5.5.5".into(), "119.29.29.29".into()]
}

pub fn default_fake_ip_filter() -> Vec<String> {
    vec![
        "localhost".into(),
        "*.local".into(),
        "*.lan".into(),
        "*.home.arpa".into(),
        "time.*.com".into(),
        "time.*.gov".into(),
        "time.*.apple.com".into(),
        "ntp.*.com".into(),
        "+.pool.ntp.org".into(),
        "connectivitycheck.gstatic.com".into(),
    ]
}

fn default_sniff_protocols() -> std::collections::BTreeMap<String, SniffProtocol> {
    let mut sniff = std::collections::BTreeMap::new();
    sniff.insert(
        "HTTP".into(),
        SniffProtocol {
            ports: vec![
                crate::PortRange::Number(80),
                crate::PortRange::Range("8080-8880".into()),
            ],
            override_destination: true,
        },
    );
    sniff.insert(
        "TLS".into(),
        SniffProtocol {
            ports: vec![
                crate::PortRange::Number(443),
                crate::PortRange::Number(8443),
            ],
            override_destination: true,
        },
    );
    sniff
}

fn ensure_submap<'a>(map: &'a mut Mapping, key: &str) -> &'a mut Mapping {
    let k = Value::from(key);
    let is_mapping = map.get(&k).is_some_and(Value::is_mapping);
    if !is_mapping {
        map.insert(k.clone(), Value::Mapping(Mapping::new()));
    }
    map.get_mut(&k)
        .and_then(Value::as_mapping_mut)
        .expect("inserted mapping")
}

fn insert_if_missing(map: &mut Mapping, key: &str, value: Value) {
    let k = Value::from(key);
    if !map.contains_key(&k) {
        map.insert(k, value);
    }
}

fn has_key(map: Option<&Mapping>, key: &str) -> bool {
    map.is_some_and(|m| m.contains_key(Value::from(key)))
}

fn pick_existing_target(cfg: &Config) -> String {
    if let Some(g) = cfg.proxy_groups.iter().find(|g| g.name == "Proxy") {
        return g.name.clone();
    }
    if let Some(g) = cfg.proxy_groups.first() {
        return g.name.clone();
    }
    cfg.proxies
        .iter()
        .find(|p| is_routable(p))
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "DIRECT".into())
}

/// Fills automatic GeoIP/GeoSite groups, rules, DNS, sniffer, and TUN defaults
/// when a profile omits `rules:` and defines at least one routable or Tailscale node.
pub fn apply_defaults(cfg: &mut Config, map: &Mapping) {
    let has_routable = cfg.proxies.iter().any(is_routable);
    let has_tailscale = cfg.proxies.iter().any(is_tailscale);
    if map.contains_key(Value::from("rules")) || (!has_routable && !has_tailscale) {
        return;
    }
    let key = |k: &str| map.contains_key(Value::from(k)).then_some(IgnoredAny);
    let dns_map = map.get(Value::from("dns")).and_then(Value::as_mapping);
    let sniffer_map = map.get(Value::from("sniffer")).and_then(Value::as_mapping);
    let tun_map = map.get(Value::from("tun")).and_then(Value::as_mapping);
    let presence = Presence {
        log_level: key("log-level"),
        rules: key("rules"),
        geodata_mode: key("geodata-mode"),
        geo_auto_update: key("geo-auto-update"),
        proxy_groups: key("proxy-groups"),
        dns: dns_map.map(|m| DnsPresence {
            enable: has_key(Some(m), "enable").then_some(IgnoredAny),
            enhanced_mode: has_key(Some(m), "enhanced-mode").then_some(IgnoredAny),
            fake_ip_range: has_key(Some(m), "fake-ip-range").then_some(IgnoredAny),
            nameserver: has_key(Some(m), "nameserver").then_some(IgnoredAny),
            default_nameserver: has_key(Some(m), "default-nameserver").then_some(IgnoredAny),
            fake_ip_filter: has_key(Some(m), "fake-ip-filter").then_some(IgnoredAny),
            ipv6: has_key(Some(m), "ipv6").then_some(IgnoredAny),
        }),
        sniffer: sniffer_map.map(|m| SnifferPresence {
            enable: has_key(Some(m), "enable").then_some(IgnoredAny),
            sniff: has_key(Some(m), "sniff").then_some(IgnoredAny),
        }),
        tun: tun_map.map(|m| TunPresence {
            auto_dns: has_key(Some(m), "auto-dns").then_some(IgnoredAny),
        }),
    };
    apply_defaults_inner(cfg, &presence);
}

/// Fills automatic GeoIP/GeoSite groups, rules, DNS, sniffer, and TUN defaults
/// from a lightweight key-presence pass without building a full YAML DOM.
pub fn apply_defaults_from_presence(cfg: &mut Config, presence: &Presence) {
    let has_routable = cfg.proxies.iter().any(is_routable);
    let has_tailscale = cfg.proxies.iter().any(is_tailscale);
    if presence.rules.is_some() || (!has_routable && !has_tailscale) {
        return;
    }
    apply_defaults_inner(cfg, presence);
}

fn apply_defaults_inner(cfg: &mut Config, presence: &Presence) {
    let has_routable = cfg.proxies.iter().any(is_routable);
    if has_routable {
        if presence.geodata_mode.is_none() {
            cfg.geodata_mode = true;
        }
        if presence.geo_auto_update.is_none() {
            cfg.geo_auto_update = true;
        }
    }

    let (internet_target, tailscale_target) = if presence.proxy_groups.is_none() {
        let (groups, internet, tailscale) = build_auto_groups(&cfg.proxies);
        cfg.proxy_groups = groups;
        (internet, tailscale)
    } else {
        let internet = has_routable.then(|| pick_existing_target(cfg));
        let tailscale = cfg
            .proxy_groups
            .iter()
            .find(|g| g.name == "Tailscale")
            .map(|g| g.name.clone())
            .or_else(|| {
                cfg.proxies
                    .iter()
                    .find(|p| is_tailscale(p))
                    .map(|p| p.name.clone())
            });
        (internet, tailscale)
    };

    cfg.rules = build_rules_with_tailscale(
        cfg.auto_routing,
        internet_target.as_deref(),
        tailscale_target.as_deref(),
    );

    let dns = presence.dns.as_ref();
    if dns.is_none_or(|d| d.enable.is_none()) {
        cfg.dns.enable = true;
    }
    if dns.is_none_or(|d| d.enhanced_mode.is_none()) {
        cfg.dns.enhanced_mode = "fake-ip".into();
    }
    if dns.is_none_or(|d| d.fake_ip_range.is_none()) {
        cfg.dns.fake_ip_range = "28.0.0.0/16".parse().unwrap();
    }
    if dns.is_none_or(|d| d.nameserver.is_none()) {
        cfg.dns.nameserver = default_dns_nameservers();
    }
    if dns.is_none_or(|d| d.default_nameserver.is_none()) {
        cfg.dns.default_nameserver = default_dns_nameservers();
    }
    if dns.is_none_or(|d| d.fake_ip_filter.is_none()) {
        cfg.dns.fake_ip_filter = default_fake_ip_filter();
    }
    if dns.is_none_or(|d| d.ipv6.is_none()) {
        cfg.dns.ipv6 = cfg.ipv6;
    }

    let sniffer = presence.sniffer.as_ref();
    if sniffer.is_none_or(|s| s.enable.is_none()) {
        cfg.sniffer.enable = true;
    }
    if sniffer.is_none_or(|s| s.sniff.is_none()) {
        cfg.sniffer.sniff = default_sniff_protocols();
    }

    let tun = presence.tun.as_ref();
    if tun.is_none_or(|t| t.auto_dns.is_none()) {
        cfg.tun.auto_dns = true;
    }
}

/// Returns auto-generated group names for a raw YAML mapping when `rules:` and
/// `proxy-groups:` are omitted, so custom rules can target `Proxy` / `Tailscale`.
pub fn auto_targets(map: &Mapping) -> Vec<String> {
    if map.contains_key(Value::from("rules")) || map.contains_key(Value::from("proxy-groups")) {
        return Vec::new();
    }
    let Some(proxies_val) = map.get(Value::from("proxies")) else {
        return Vec::new();
    };
    let Ok(proxies) = serde_yaml::from_value::<Vec<Proxy>>(proxies_val.clone()) else {
        return Vec::new();
    };
    if !proxies.iter().any(is_routable) && !proxies.iter().any(is_tailscale) {
        return Vec::new();
    }
    let (groups, _, _) = build_auto_groups(&proxies);
    groups.into_iter().map(|g| g.name).collect()
}

/// Materializes auto-generated groups, rules, and baseline settings into `map`
/// before custom rules are prepended to `map["rules"]`, so adding a custom rule
/// never disables auto-routing or drops the `MATCH` rule.
pub fn materialize_for_custom_rules(map: &mut Mapping) -> Result<()> {
    if map.contains_key(Value::from("rules")) {
        return Ok(());
    }
    let Some(proxies_val) = map.get(Value::from("proxies")) else {
        return Ok(());
    };
    let Ok(proxies) = serde_yaml::from_value::<Vec<Proxy>>(proxies_val.clone()) else {
        return Ok(());
    };
    let has_routable = proxies.iter().any(is_routable);
    let has_tailscale = proxies.iter().any(is_tailscale);
    if !has_routable && !has_tailscale {
        return Ok(());
    }

    let mode = map
        .get(Value::from("auto-routing"))
        .and_then(|v| serde_yaml::from_value::<AutoRouting>(v.clone()).ok())
        .unwrap_or_default();

    let first_routable = || {
        proxies
            .iter()
            .find(|p| is_routable(p))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "DIRECT".into())
    };
    let first_tailscale = || {
        proxies
            .iter()
            .find(|p| is_tailscale(p))
            .map(|p| p.name.clone())
    };
    let (internet_target, tailscale_target) = if !map.contains_key(Value::from("proxy-groups")) {
        let (groups, internet, tailscale) = build_auto_groups(&proxies);
        map.insert(Value::from("proxy-groups"), serde_yaml::to_value(&groups)?);
        (internet, tailscale)
    } else if let Some(groups) = map
        .get(Value::from("proxy-groups"))
        .and_then(|v| serde_yaml::from_value::<Vec<Group>>(v.clone()).ok())
    {
        let internet = has_routable.then(|| {
            groups
                .iter()
                .find(|g| g.name == "Proxy")
                .or_else(|| groups.first())
                .map(|g| g.name.clone())
                .unwrap_or_else(first_routable)
        });
        let tailscale = groups
            .iter()
            .find(|g| g.name == "Tailscale")
            .map(|g| g.name.clone())
            .or_else(first_tailscale);
        (internet, tailscale)
    } else {
        (has_routable.then(first_routable), first_tailscale())
    };

    if has_routable {
        if !map.contains_key(Value::from("geodata-mode")) {
            map.insert(Value::from("geodata-mode"), Value::from(true));
        }
        if !map.contains_key(Value::from("geo-auto-update")) {
            map.insert(Value::from("geo-auto-update"), Value::from(true));
        }
    }

    let ipv6 = map
        .get(Value::from("ipv6"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    {
        let dns_map = ensure_submap(map, "dns");
        insert_if_missing(dns_map, "enable", Value::from(true));
        insert_if_missing(dns_map, "enhanced-mode", Value::from("fake-ip"));
        insert_if_missing(dns_map, "fake-ip-range", Value::from("28.0.0.0/16"));
        insert_if_missing(
            dns_map,
            "nameserver",
            serde_yaml::to_value(default_dns_nameservers())?,
        );
        insert_if_missing(
            dns_map,
            "default-nameserver",
            serde_yaml::to_value(default_dns_nameservers())?,
        );
        insert_if_missing(
            dns_map,
            "fake-ip-filter",
            serde_yaml::to_value(default_fake_ip_filter())?,
        );
        insert_if_missing(dns_map, "ipv6", Value::from(ipv6));
    }
    {
        let sniffer_map = ensure_submap(map, "sniffer");
        insert_if_missing(sniffer_map, "enable", Value::from(true));
        insert_if_missing(
            sniffer_map,
            "sniff",
            serde_yaml::to_value(default_sniff_protocols())?,
        );
    }
    {
        let tun_map = ensure_submap(map, "tun");
        insert_if_missing(tun_map, "auto-dns", Value::from(true));
    }

    map.insert(
        Value::from("rules"),
        serde_yaml::to_value(build_rules_with_tailscale(
            mode,
            internet_target.as_deref(),
            tailscale_target.as_deref(),
        ))?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE_NODE: &str = "proxies:\n  - {name: Tokyo, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n";
    const TWO_NODES: &str = "proxies:\n  - {name: Tokyo, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: SG, type: hysteria2, server: 5.6.7.8, port: 443, password: pass}\n";

    #[test]
    fn minimal_single_node_defaults_to_whitelist_auto_routing() {
        let cfg = Config::parse(SINGLE_NODE.as_bytes()).unwrap();
        assert_eq!(cfg.auto_routing, AutoRouting::Whitelist);
        assert!(cfg.geodata_mode);
        assert!(cfg.geo_auto_update);
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.enhanced_mode, "fake-ip");
        assert_eq!(
            cfg.dns.fake_ip_range,
            "28.0.0.0/16".parse::<ipnet::Ipv4Net>().unwrap()
        );
        assert_eq!(cfg.dns.nameserver, ["223.5.5.5", "119.29.29.29"]);
        assert!(cfg.sniffer.enable);
        assert!(cfg.sniffer.sniff["TLS"].override_destination);
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert_eq!(cfg.proxy_groups[0].name, "Proxy");
        assert_eq!(cfg.proxy_groups[0].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[0].proxies, ["Tokyo", "DIRECT"]);
        assert_eq!(cfg.rules.last().map(String::as_str), Some("MATCH,Proxy"));
        assert!(cfg.rules.iter().any(|r| r == "GEOSITE,cn,DIRECT"));
        assert!(cfg.rules.iter().any(|r| r == "GEOIP,cn,DIRECT,no-resolve"));
        assert!(
            cfg.rules
                .iter()
                .filter(|r| r.starts_with("GEOIP,")
                    || r.starts_with("IP-CIDR,")
                    || r.starts_with("IP-CIDR6,"))
                .all(|r| r.ends_with(",no-resolve"))
        );
    }

    #[test]
    fn multi_node_generates_manual_select_group_only() {
        let cfg = Config::parse(TWO_NODES.as_bytes()).unwrap();
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert_eq!(cfg.proxy_groups[0].name, "Proxy");
        assert_eq!(cfg.proxy_groups[0].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[0].proxies, ["Tokyo", "SG", "DIRECT"]);
    }

    #[test]
    fn blacklist_mode_uses_geolocation_not_cn_and_match_direct() {
        let yaml = format!("auto-routing: blacklist\n{SINGLE_NODE}");
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert_eq!(cfg.auto_routing, AutoRouting::Blacklist);
        assert!(
            cfg.rules
                .iter()
                .any(|r| r == "GEOSITE,geolocation-!cn,Proxy")
        );
        assert_eq!(cfg.rules.last().map(String::as_str), Some("MATCH,DIRECT"));
    }

    #[test]
    fn proxy_named_proxy_does_not_collide_with_generated_groups() {
        let yaml = "proxies:\n  - {name: Proxy, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: SG, type: hysteria2, server: 5.6.7.8, port: 443, password: pass}\n";
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert_eq!(cfg.proxy_groups[0].name, "AutoProxy");
        assert_eq!(cfg.proxy_groups[0].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[0].proxies, ["Proxy", "SG", "DIRECT"]);
        assert_eq!(
            cfg.rules.last().map(String::as_str),
            Some("MATCH,AutoProxy")
        );
    }

    #[test]
    fn null_and_empty_sections_receive_auto_routing_defaults() {
        let presence =
            serde_yaml::from_slice::<Option<Presence>>(b"dns: null\nsniffer:\ntun: null\n")
                .unwrap()
                .unwrap_or_default();
        assert!(presence.dns.is_none());
        assert!(presence.sniffer.is_none());
        assert!(presence.tun.is_none());

        let yaml = format!("dns: {{}}\nsniffer: {{}}\ntun: {{}}\n{SINGLE_NODE}");
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.enhanced_mode, "fake-ip");
        assert!(cfg.sniffer.enable);
        assert_eq!(cfg.sniffer.sniff.len(), 2);
        assert!(cfg.tun.auto_dns);
    }

    #[test]
    fn explicit_rules_preserve_legacy_profile_behavior() {
        let yaml = format!("{SINGLE_NODE}rules:\n  - MATCH,Tokyo\n");
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert!(!cfg.geodata_mode);
        assert!(!cfg.dns.enable);
        assert!(cfg.proxy_groups.is_empty());
        assert_eq!(cfg.rules, ["MATCH,Tokyo"]);
    }

    #[test]
    fn tailscale_only_without_exit_node_routes_tailnet_and_match_direct() {
        let yaml = "proxies:\n  - {name: ts, type: tailscale}\n";
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert!(cfg.proxy_groups.is_empty());
        assert!(!cfg.geodata_mode);
        assert!(!cfg.geo_auto_update);
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.enhanced_mode, "fake-ip");
        assert!(cfg.sniffer.enable);
        assert!(cfg.tun.auto_dns);
        assert_eq!(
            cfg.rules,
            [
                "DOMAIN-SUFFIX,ts.net,ts",
                "IP-CIDR,100.64.0.0/10,ts,no-resolve",
                "IP-CIDR6,fd7a:115c:a1e0::/48,ts,no-resolve",
                "MATCH,DIRECT",
            ]
        );
    }

    #[test]
    fn tailscale_with_exit_node_creates_proxy_group_and_geo_rules() {
        let yaml = "proxies:\n  - {name: ts, type: tailscale, exit-node: us-exit}\n";
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert!(cfg.geodata_mode);
        assert!(cfg.geo_auto_update);
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert_eq!(cfg.proxy_groups[0].name, "Proxy");
        assert_eq!(cfg.proxy_groups[0].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[0].proxies, ["ts", "DIRECT"]);
        assert_eq!(cfg.rules[0], "DOMAIN-SUFFIX,ts.net,ts");
        assert_eq!(cfg.rules[1], "IP-CIDR,100.64.0.0/10,ts,no-resolve");
        assert_eq!(cfg.rules[2], "IP-CIDR6,fd7a:115c:a1e0::/48,ts,no-resolve");
        assert_eq!(cfg.rules[3], "GEOSITE,private,DIRECT");
        assert_eq!(cfg.rules.last().map(String::as_str), Some("MATCH,Proxy"));
    }

    #[test]
    fn mixed_vless_and_tailscale_generate_select_groups() {
        let yaml = "proxies:\n  - {name: Tokyo, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: ts1, type: tailscale}\n  - {name: ts2, type: tailscale, exit-node: us-exit}\n";
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert!(cfg.geodata_mode);
        assert_eq!(cfg.proxy_groups.len(), 2);
        assert_eq!(cfg.proxy_groups[0].name, "Proxy");
        assert_eq!(cfg.proxy_groups[0].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[0].proxies, ["Tokyo", "ts2", "DIRECT"]);
        assert_eq!(cfg.proxy_groups[1].name, "Tailscale");
        assert_eq!(cfg.proxy_groups[1].kind, GroupKind::Select);
        assert_eq!(cfg.proxy_groups[1].proxies, ["ts1", "ts2", "DIRECT"]);
        assert_eq!(cfg.rules[0], "DOMAIN-SUFFIX,ts.net,Tailscale");
        assert_eq!(cfg.rules[1], "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve");
        assert_eq!(
            cfg.rules[2],
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve"
        );
        assert_eq!(cfg.rules.last().map(String::as_str), Some("MATCH,Proxy"));
    }

    #[test]
    fn overrides_do_not_suppress_auto_dns_defaults() {
        let overridden = crate::overrides::Overrides {
            ipv6: Some(false),
            ..Default::default()
        }
        .apply(SINGLE_NODE)
        .unwrap();
        let cfg = Config::parse(overridden.as_bytes()).unwrap();
        assert!(!cfg.ipv6);
        assert!(!cfg.dns.ipv6);
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.enhanced_mode, "fake-ip");
        assert_eq!(cfg.dns.nameserver, ["223.5.5.5", "119.29.29.29"]);
    }
}
