//! Settings the user picks in the app. Each one replaces the profile's own
//! value on every platform; `None` keeps whatever the profile says.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

pub const LOG_LEVELS: [&str; 5] = ["debug", "info", "warning", "error", "silent"];
pub const TUN_STACKS: [&str; 3] = ["mixed", "system", "gvisor"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Overrides {
    /// debug, info, warning, error or silent.
    pub log_level: Option<String>,
    /// `tun.stack`: mixed, system, or gvisor.
    pub tun_stack: Option<String>,
    /// Top-level `ipv6` and `dns.ipv6` together, so AAAA answers and IPv6
    /// routing agree.
    pub ipv6: Option<bool>,
    /// `sniffer.enable`. Turning it on for a profile without sniff rules adds
    /// mihomo's usual HTTP and TLS ports.
    pub sniffing: Option<bool>,
    /// Ad blocking from the app's settings; replaces the profile's `adblock`.
    pub adblock: Option<crate::adblock::Settings>,
    /// `tailscale-enable`: whether the profile's Tailscale proxies run.
    pub tailscale: Option<bool>,
    /// HTTPS decryption; replaces the profile's `mitm`. The running core
    /// takes changes without a restart.
    pub mitm: Option<MitmSettings>,
    /// Rewrite modules; replaces the profile's `rewrite`.
    pub rewrite: Option<crate::rewrite::Settings>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct MitmSettings {
    pub enable: bool,
    pub hostnames: Vec<String>,
    /// The CA certificate and private key (PEM), made once by the app.
    pub ca_cert: String,
    pub ca_key: String,
    /// See `Mitm::lenient_upstream`.
    pub lenient_upstream: bool,
    /// See `Mitm::quic_fallback`.
    pub quic_fallback: bool,
}

impl MitmSettings {
    pub fn to_config(&self) -> crate::mitm::Mitm {
        crate::mitm::Mitm {
            enable: self.enable,
            hostname: self
                .hostnames
                .iter()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
                .collect(),
            ca_cert: self.ca_cert.clone(),
            ca_key: self.ca_key.clone(),
            lenient_upstream: self.lenient_upstream,
            quic_fallback: self.quic_fallback,
        }
    }
}

impl Overrides {
    pub fn validate(&self) -> Result<()> {
        if let Some(level) = &self.log_level {
            ensure!(
                LOG_LEVELS.contains(&level.as_str()),
                "invalid log level \"{level}\""
            );
        }
        if let Some(stack) = &self.tun_stack {
            ensure!(
                TUN_STACKS.contains(&stack.as_str()),
                "invalid TUN stack \"{stack}\""
            );
        }
        if let Some(adblock) = &self.adblock {
            adblock.to_config()?;
        }
        if let Some(rewrite) = &self.rewrite {
            rewrite.to_config()?;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Writes the chosen values into a parsed profile.
    pub fn apply_to(&self, map: &mut Mapping) -> Result<()> {
        self.validate()?;
        if let Some(adblock) = &self.adblock {
            map.insert(
                Value::from("adblock"),
                serde_yaml::to_value(adblock.to_config()?)?,
            );
        }
        if let Some(rewrite) = &self.rewrite {
            map.insert(
                Value::from("rewrite"),
                serde_yaml::to_value(rewrite.to_config()?)?,
            );
        }
        if let Some(level) = &self.log_level {
            // The top-level key wins over `log.log-level` when both exist.
            map.insert(Value::from("log-level"), Value::from(level.as_str()));
        }
        if let Some(stack) = &self.tun_stack {
            nested(map, "tun")?.insert(Value::from("stack"), Value::from(stack.as_str()));
        }
        if let Some(ipv6) = self.ipv6 {
            map.insert(Value::from("ipv6"), Value::from(ipv6));
            nested(map, "dns")?.insert(Value::from("ipv6"), Value::from(ipv6));
        }
        if let Some(mitm) = &self.mitm {
            let mitm = mitm.to_config();
            let mut value = Mapping::new();
            value.insert(Value::from("enable"), Value::from(mitm.enable));
            value.insert(
                Value::from("hostname"),
                serde_yaml::to_value(&mitm.hostname)?,
            );
            value.insert(Value::from("ca-cert"), Value::from(mitm.ca_cert));
            value.insert(
                Value::from("lenient-upstream"),
                Value::from(mitm.lenient_upstream),
            );
            value.insert(
                Value::from("quic-fallback"),
                Value::from(mitm.quic_fallback),
            );
            // `Mitm` never serializes its key, so it is written here.
            value.insert(Value::from("ca-key"), Value::from(mitm.ca_key));
            map.insert(Value::from("mitm"), Value::Mapping(value));
        }
        if let Some(tailscale) = self.tailscale {
            map.insert(Value::from("tailscale-enable"), Value::from(tailscale));
        }
        if let Some(sniffing) = self.sniffing {
            let sniffer = nested(map, "sniffer")?;
            sniffer.insert(Value::from("enable"), Value::from(sniffing));
            let empty = sniffer
                .get("sniff")
                .and_then(Value::as_mapping)
                .is_none_or(Mapping::is_empty);
            if sniffing && empty {
                sniffer.insert(
                    Value::from("sniff"),
                    serde_yaml::from_str(
                        "HTTP: {ports: [80, 8080-8880], override-destination: true}\n\
                         TLS: {ports: [443, 8443], override-destination: true}\n",
                    )?,
                );
            }
        }
        Ok(())
    }

    /// The profile YAML with the chosen values applied.
    pub fn apply(&self, yaml: &str) -> Result<String> {
        if self.is_empty() {
            return Ok(yaml.to_owned());
        }
        let mut document: Value =
            serde_yaml::from_str(yaml).context("the profile is not valid YAML")?;
        self.apply_to(
            document
                .as_mapping_mut()
                .context("the profile must be a YAML mapping")?,
        )?;
        Ok(serde_yaml::to_string(&document)?)
    }
}

fn nested<'a>(map: &'a mut Mapping, key: &str) -> Result<&'a mut Mapping> {
    map.entry(Value::from(key))
        .or_insert(Value::Mapping(Mapping::new()))
        .as_mapping_mut()
        .with_context(|| format!("setting {key} must be a mapping"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "log-level: debug\nipv6: false\ndns:\n  enable: true\n  ipv6: false\nsniffer:\n  enable: false\n  sniff:\n    TLS: {ports: [443]}\n";

    #[test]
    fn unset_values_keep_the_profile() {
        assert_eq!(Overrides::default().apply(PROFILE).unwrap(), PROFILE);
        let config = crate::Config::parse(PROFILE.as_bytes()).unwrap();
        assert_eq!(config.log.log_level, "debug");
    }

    #[test]
    fn chosen_values_replace_the_profile() {
        let overrides = Overrides {
            log_level: Some("warning".into()),
            tun_stack: None,
            ipv6: Some(true),
            sniffing: Some(true),
            adblock: Some(crate::adblock::Settings {
                enabled: true,
                custom: vec![crate::adblock::List {
                    name: "Custom".into(),
                    url: "https://example.com/list.txt".into(),
                    format: "clash".into(),
                }],
                allow: vec!["ok.test".into()],
                ..Default::default()
            }),
            tailscale: Some(false),
            mitm: Some(MitmSettings {
                enable: true,
                hostnames: vec![" *.ads.test ".into(), "".into()],
                ca_cert: "CERT".into(),
                ca_key: "KEY".into(),
                lenient_upstream: true,
                quic_fallback: true,
            }),
            rewrite: Some(crate::rewrite::Settings {
                enabled: true,
                modules: vec![crate::rewrite::ModuleSetting {
                    name: "ads".into(),
                    url: "https://a.test/ads.sgmodule".into(),
                    enabled: true,
                }],
                custom: "^https://a\\.test/ad reject".into(),
            }),
        };
        let config = crate::Config::parse(overrides.apply(PROFILE).unwrap().as_bytes()).unwrap();
        assert!(!config.tailscale_enable);
        assert!(config.rewrite.enable);
        assert_eq!(config.rewrite.modules[0].name, "ads");
        assert_eq!(config.rewrite.custom, "^https://a\\.test/ad reject");
        assert!(config.mitm.enable);
        assert_eq!(config.mitm.hostname, ["*.ads.test"]);
        assert!(config.mitm.lenient_upstream);
        assert!(config.mitm.quic_fallback);
        assert_eq!(
            (config.mitm.ca_cert.as_str(), config.mitm.ca_key.as_str()),
            ("CERT", "KEY")
        );
        assert_eq!(config.log.log_level, "warning");
        assert!(config.ipv6 && config.dns.ipv6);
        assert!(config.sniffer.enable);
        assert!(config.adblock.enable);
        assert_eq!(config.adblock.lists[0].name, "Custom");
        assert_eq!(config.adblock.allow, ["ok.test"]);
        // The profile's own sniff rules are kept, and omitted override-destination defaults to true.
        assert_eq!(config.sniffer.sniff.keys().collect::<Vec<_>>(), ["TLS"]);
        assert!(config.sniffer.sniff["TLS"].override_destination);
        // Nested `log.log-level` cannot win over the chosen level.
        let nested = "log:\n  log-level: debug\n";
        let config = crate::Config::parse(overrides.apply(nested).unwrap().as_bytes()).unwrap();
        assert_eq!(config.log.log_level, "warning");
    }

    #[test]
    fn sniffing_without_rules_gets_default_ports() {
        let overrides = Overrides {
            sniffing: Some(true),
            ..Overrides::default()
        };
        let config =
            crate::Config::parse(overrides.apply("mode: rule\n").unwrap().as_bytes()).unwrap();
        assert!(config.sniffer.enable);
        assert_eq!(
            config.sniffer.sniff.keys().collect::<Vec<_>>(),
            ["HTTP", "TLS"]
        );
        assert!(config.sniffer.sniff["HTTP"].override_destination);
        assert!(config.sniffer.sniff["TLS"].override_destination);

        let explicit_false = "sniffer:\n  enable: true\n  sniff:\n    TLS: {ports: [443], override-destination: false}\n";
        let config = crate::Config::parse(explicit_false.as_bytes()).unwrap();
        assert!(!config.sniffer.sniff["TLS"].override_destination);
    }

    #[test]
    fn tailscale_runs_unless_turned_off() {
        assert!(
            crate::Config::parse(PROFILE.as_bytes())
                .unwrap()
                .tailscale_enable
        );
        let off = "tailscale-enable: false\n";
        let on = Overrides {
            tailscale: Some(true),
            ..Overrides::default()
        };
        let config = crate::Config::parse(on.apply(off).unwrap().as_bytes()).unwrap();
        assert!(config.tailscale_enable);
    }

    #[test]
    fn rejects_unknown_log_levels() {
        let overrides = Overrides {
            log_level: Some("verbose".into()),
            ..Overrides::default()
        };
        assert!(overrides.apply(PROFILE).is_err());
        assert!(serde_json::from_str::<Overrides>(r#"{"logLevel":"info","extra":1}"#).is_err());
    }

    #[test]
    fn tun_stack_override_replaces_profile_and_validates() {
        let overrides = Overrides {
            tun_stack: Some("mixed".into()),
            ..Overrides::default()
        };
        let profile = "tun:\n  enable: true\n  stack: gvisor\n";
        let config = crate::Config::parse(overrides.apply(profile).unwrap().as_bytes()).unwrap();
        assert_eq!(config.tun.stack, "mixed");

        let invalid = Overrides {
            tun_stack: Some("unknown".into()),
            ..Overrides::default()
        };
        assert!(invalid.apply(profile).is_err());
    }
}
