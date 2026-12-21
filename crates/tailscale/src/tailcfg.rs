//! The subset of Tailscale's control protocol types (tailcfg) this node uses.
//! Unknown fields are ignored, so newer servers stay compatible.
use crate::key::{NodeKey, Public};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn null_map_values_as_default<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Default + Deserialize<'de>,
{
    let map = Option::<BTreeMap<String, Option<V>>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(map
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

/// Capability version this client claims: HomeDERP (111), nil AllowedIPs
/// meaning Addresses (112) and DERPRegion.NoMeasureNoHome (115). Later
/// versions promise features (seamless key renewal, peer relays) we lack.
pub const CAPABILITY_VERSION: u16 = 115;

#[derive(Deserialize)]
pub struct OverTlsPublicKey {
    #[serde(rename = "publicKey")]
    pub public_key: Public,
}

#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Hostinfo {
    #[serde(rename = "IPNVersion")]
    pub ipn_version: String,
    #[serde(rename = "OS")]
    pub os: String,
    pub hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_info: Option<NetInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
}

#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct NetInfo {
    #[serde(rename = "PreferredDERP")]
    pub preferred_derp: u32,
    #[serde(rename = "DERPLatency", skip_serializing_if = "BTreeMap::is_empty")]
    pub derp_latency: BTreeMap<String, f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterRequest {
    pub version: u16,
    pub node_key: NodeKey,
    pub old_node_key: NodeKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterAuth>,
    pub hostinfo: Hostinfo,
    pub ephemeral: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterAuth {
    pub auth_key: String,
}

#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct RegisterResponse {
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    pub error: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapRequest {
    pub version: u16,
    pub compress: &'static str,
    pub keep_alive: bool,
    pub node_key: NodeKey,
    pub disco_key: String,
    pub stream: bool,
    pub hostinfo: Hostinfo,
    pub omit_peers: bool,
    /// Our UDP candidates ("ip:port") for direct paths, with their kinds.
    pub endpoints: Vec<String>,
    pub endpoint_types: Vec<u8>,
}

/// tailcfg.EndpointType values for the candidates we report.
pub const ENDPOINT_LOCAL: u8 = 1;
pub const ENDPOINT_STUN: u8 = 2;

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct Node {
    #[serde(rename = "ID")]
    pub id: i64,
    pub name: String,
    pub key: Public,
    pub disco_key: Public,
    #[serde(deserialize_with = "null_as_default")]
    pub addresses: Vec<ipnet::IpNet>,
    /// `None` means the same as `addresses` (capability version 112).
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Option<Vec<ipnet::IpNet>>,
    #[serde(deserialize_with = "null_as_default")]
    pub primary_routes: Vec<ipnet::IpNet>,
    /// UDP candidates for direct paths.
    #[serde(deserialize_with = "null_as_default")]
    pub endpoints: Vec<String>,
    #[serde(rename = "HomeDERP")]
    pub home_derp: u32,
    /// Legacy home DERP as "127.3.3.40:<region>".
    #[serde(rename = "DERP")]
    pub legacy_derp: String,
    pub online: Option<bool>,
    pub expired: bool,
    pub machine_authorized: bool,
    pub computed_name: String,
    pub hostinfo: Option<serde_json::Value>,
}
impl Node {
    pub fn derp_region(&self) -> u32 {
        if self.home_derp != 0 {
            return self.home_derp;
        }
        self.legacy_derp
            .strip_prefix("127.3.3.40:")
            .and_then(|port| port.parse().ok())
            .unwrap_or(0)
    }
    pub fn allowed(&self) -> &[ipnet::IpNet] {
        self.allowed_ips.as_deref().unwrap_or(&self.addresses)
    }
    /// Subnet routes advertised in `Hostinfo.RoutableIPs` (including unapproved ones).
    pub fn advertised_routable_ips(&self) -> Vec<ipnet::IpNet> {
        self.hostinfo
            .as_ref()
            .and_then(|h| h.get("RoutableIPs"))
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str()?.parse().ok())
            .collect()
    }
    /// The MagicDNS name without the trailing dot, for example
    /// `laptop.tail1234.ts.net`.
    pub fn fqdn(&self) -> &str {
        self.name.trim_end_matches('.')
    }
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct PeerChange {
    #[serde(rename = "NodeID")]
    pub node_id: i64,
    #[serde(rename = "DERPRegion")]
    pub derp_region: u32,
    pub key: Option<Public>,
    pub disco_key: Option<Public>,
    pub online: Option<bool>,
    pub endpoints: Option<Vec<String>>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpMap {
    #[serde(deserialize_with = "null_as_default")]
    pub regions: BTreeMap<String, DerpRegion>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: u32,
    pub region_code: String,
    pub avoid: bool,
    pub no_measure_no_home: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub nodes: Vec<DerpNode>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpNode {
    pub name: String,
    pub host_name: String,
    #[serde(rename = "IPv4")]
    pub ipv4: String,
    #[serde(rename = "IPv6")]
    pub ipv6: String,
    #[serde(rename = "DERPPort")]
    pub derp_port: u16,
    /// 0 means 3478; negative disables STUN on this node.
    #[serde(rename = "STUNPort")]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly")]
    pub stun_only: bool,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct DnsResolver {
    pub addr: String,
    #[serde(deserialize_with = "null_as_default")]
    pub bootstrap_resolution: Vec<IpAddr>,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct DnsRecord {
    pub name: String,
    #[serde(rename = "Type")]
    pub record_type: String,
    pub value: String,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct DnsConfig {
    #[serde(deserialize_with = "null_as_default")]
    pub resolvers: Vec<DnsResolver>,
    #[serde(deserialize_with = "null_as_default")]
    pub fallback_resolvers: Vec<DnsResolver>,
    #[serde(deserialize_with = "null_map_values_as_default")]
    pub routes: BTreeMap<String, Vec<DnsResolver>>,
    #[serde(deserialize_with = "null_as_default")]
    pub domains: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub nameservers: Vec<IpAddr>,
    #[serde(deserialize_with = "null_as_default")]
    pub extra_records: Vec<DnsRecord>,
    pub proxied: bool,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct PingRequest {
    #[serde(rename = "URL")]
    pub url: String,
    pub types: String,
    #[serde(rename = "IP")]
    pub ip: String,
    pub log: bool,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct NetPortRange {
    #[serde(rename = "IP")]
    pub ip: String,
    pub bits: Option<u8>,
    pub ports: PortRange,
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct FilterRule {
    #[serde(rename = "SrcIPs", deserialize_with = "null_as_default")]
    pub src_ips: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub src_bits: Vec<u8>,
    #[serde(deserialize_with = "null_as_default")]
    pub dst_ports: Vec<NetPortRange>,
    #[serde(rename = "IPProto", deserialize_with = "null_as_default")]
    pub ip_proto: Vec<i32>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct MapResponse {
    pub keep_alive: bool,
    pub node: Option<Node>,
    #[serde(rename = "DERPMap")]
    pub derp_map: Option<DerpMap>,
    pub peers: Option<Vec<Node>>,
    #[serde(deserialize_with = "null_as_default")]
    pub peers_changed: Vec<Node>,
    #[serde(deserialize_with = "null_as_default")]
    pub peers_removed: Vec<i64>,
    #[serde(deserialize_with = "null_as_default")]
    pub peers_changed_patch: Vec<PeerChange>,
    #[serde(deserialize_with = "null_as_default")]
    pub online_change: BTreeMap<String, bool>,
    pub domain: String,
    #[serde(rename = "DNSConfig")]
    pub dns_config: Option<DnsConfig>,
    pub ping_request: Option<PingRequest>,
    /// Full packet filter ("base" chunk); `None` means unchanged, `Some([])` denies all.
    #[serde(alias = "PacketFilterRules")]
    pub packet_filter: Option<Vec<FilterRule>>,
    /// Incremental named packet filter chunks; `None` deletes a chunk, `"*": null` clears all.
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRule>>>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_map_response_and_reads_legacy_derp() {
        let json = r#"{"Node":{"ID":1,"Name":"me.tail.ts.net.","Key":"nodekey:0101010101010101010101010101010101010101010101010101010101010101","Addresses":["100.64.0.1/32"]},
            "Peers":[{"ID":2,"Name":"pc.tail.ts.net.","Key":"nodekey:0202020202020202020202020202020202020202020202020202020202020202","DiscoKey":"discokey:0303030303030303030303030303030303030303030303030303030303030303","Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"AllowedIPs":["100.64.0.2/32","0.0.0.0/0"],"DERP":"127.3.3.40:9","Unknown":1}],
            "DERPMap":{"Regions":{"9":{"RegionID":9,"RegionCode":"dfw","Nodes":[{"Name":"9a","HostName":"derp9.tailscale.com","IPv4":"1.2.3.4"}]}}},
            "PeersRemoved":[3],"OnlineChange":{"2":true},"Domain":"tail.ts.net"}"#;
        let map: MapResponse = serde_json::from_str(json).unwrap();
        let peer = &map.peers.unwrap()[0];
        assert_eq!(peer.derp_region(), 9);
        assert_eq!(peer.fqdn(), "pc.tail.ts.net");
        assert_eq!(peer.allowed().len(), 2);
        assert_eq!(map.node.unwrap().allowed().len(), 1);
        assert_eq!(
            map.derp_map.unwrap().regions["9"].nodes[0].host_name,
            "derp9.tailscale.com"
        );
        assert_eq!(map.peers_removed, [3]);
    }

    #[test]
    fn deserializes_null_route_and_endpoint_lists_as_empty() {
        let json = r#"{
            "Peers":[{
                "ID":2,
                "Name":"router.tail.ts.net.",
                "Key":"nodekey:0202020202020202020202020202020202020202020202020202020202020202",
                "Addresses":["100.64.0.2/32"],
                "AllowedIPs":null,
                "PrimaryRoutes":null,
                "Endpoints":null,
                "Hostinfo":{"RoutableIPs":["192.168.2.0/24","bad-cidr"]}
            }],
            "PeersChanged":null,
            "PeersRemoved":null,
            "PeersChangedPatch":null,
            "OnlineChange":null
        }"#;
        let map: MapResponse = serde_json::from_str(json).unwrap();
        let peer = &map.peers.unwrap()[0];
        assert!(peer.primary_routes.is_empty());
        assert!(peer.endpoints.is_empty());
        assert_eq!(peer.allowed().len(), 1);
        assert_eq!(
            peer.advertised_routable_ips(),
            vec!["192.168.2.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
        assert!(map.peers_changed.is_empty());
        assert!(map.peers_removed.is_empty());
        assert!(map.peers_changed_patch.is_empty());
        assert!(map.online_change.is_empty());
    }

    #[test]
    fn parses_packet_filter_and_incremental_packet_filters() {
        let json = r#"{
            "PacketFilter": [
                {
                    "SrcIPs": ["100.64.0.2", "100.64.1.0/24", "100.64.2.1-100.64.2.10"],
                    "DstPorts": [{"IP": "100.64.0.1", "Ports": {"First": 443, "Last": 443}}],
                    "IPProto": [6]
                }
            ],
            "PacketFilters": {
                "*": null,
                "extra": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 80, "Last": 8080}}]}]
            }
        }"#;
        let map: MapResponse = serde_json::from_str(json).unwrap();
        let pf = map.packet_filter.unwrap();
        assert_eq!(pf.len(), 1);
        assert_eq!(pf[0].src_ips.len(), 3);
        assert_eq!(pf[0].dst_ports[0].ip, "100.64.0.1");
        assert_eq!(
            pf[0].dst_ports[0].ports,
            PortRange {
                first: 443,
                last: 443
            }
        );
        assert_eq!(pf[0].ip_proto, vec![6]);
        let pfs = map.packet_filters.unwrap();
        assert_eq!(pfs.get("*"), Some(&None));
        assert_eq!(pfs.get("extra").unwrap().as_ref().unwrap().len(), 1);
    }

    #[test]
    fn parses_dns_config_ping_request_and_derp_ipv6() {
        let json = r#"{
            "DNSConfig": {
                "Resolvers": [{"Addr": "10.0.0.53", "BootstrapResolution": ["10.0.0.53"]}],
                "FallbackResolvers": [{"Addr": "1.1.1.1:53"}],
                "Routes": {
                    "corp.internal": [{"Addr": "10.1.2.3"}],
                    "empty.internal": null
                },
                "Domains": ["tail123.ts.net", "corp.internal"],
                "Nameservers": ["100.100.100.100"],
                "ExtraRecords": [
                    {"Name": "app.internal.", "Type": "A", "Value": "100.64.0.9"},
                    {"Name": "app.internal.", "Type": "AAAA", "Value": "fd7a:115c:a1e0::9"}
                ],
                "Proxied": true
            },
            "PingRequest": {
                "URL": "https://control.example.com:8443/ping?id=1",
                "Types": "disco",
                "IP": "100.64.0.2",
                "Log": true
            },
            "DERPMap": {
                "Regions": {
                    "1": {
                        "RegionID": 1,
                        "RegionCode": "nyc",
                        "Nodes": [{"Name": "1a", "HostName": "derp1.test", "IPv4": "198.51.100.1", "IPv6": "2001:db8::1"}]
                    }
                }
            }
        }"#;
        let map: MapResponse = serde_json::from_str(json).unwrap();
        let dns = map.dns_config.unwrap();
        assert_eq!(dns.resolvers.len(), 1);
        assert_eq!(dns.resolvers[0].addr, "10.0.0.53");
        assert_eq!(dns.fallback_resolvers[0].addr, "1.1.1.1:53");
        assert_eq!(dns.routes["corp.internal"][0].addr, "10.1.2.3");
        assert!(dns.routes["empty.internal"].is_empty());
        assert_eq!(dns.domains, vec!["tail123.ts.net", "corp.internal"]);
        assert_eq!(dns.extra_records.len(), 2);
        assert!(dns.proxied);

        let ping = map.ping_request.unwrap();
        assert_eq!(ping.url, "https://control.example.com:8443/ping?id=1");
        assert_eq!(ping.types, "disco");
        assert!(ping.log);

        assert_eq!(
            map.derp_map.unwrap().regions["1"].nodes[0].ipv6,
            "2001:db8::1"
        );
    }
}
