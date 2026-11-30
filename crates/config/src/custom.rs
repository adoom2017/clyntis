//! Rules the user adds outside any profile. They are matched before the
//! profile's own rules, so they take priority over it on every platform.
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_yaml::Value;
use std::collections::HashSet;

/// At most this many custom rules; each is a single rule line.
pub const MAX_RULES: usize = 1000;

/// A custom rule left out of a profile because it cannot apply there.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Skipped {
    pub rule: String,
    pub reason: String,
}

/// Profile YAML with the applicable custom rules first.
#[derive(Clone, Debug)]
pub struct Applied {
    pub yaml: String,
    pub skipped: Vec<Skipped>,
}

/// Checks the syntax of one custom rule (`TYPE,VALUE,TARGET[,no-resolve]`).
/// Whether the target exists depends on the profile and is checked by `apply`.
pub fn validate(rule: &str) -> Result<()> {
    ensure!(
        !rule.trim().is_empty() && rule.len() <= 4096,
        "a rule must be 1–4096 bytes"
    );
    ensure!(!rule.contains(['\n', '\r']), "a rule must fit on one line");
    let parsed = crate::rule::Rule::parse(rule.trim())?;
    if matches!(parsed.matcher, crate::rule::Matcher::All) {
        bail!("MATCH would override every rule in the profile; it cannot be a custom rule");
    }
    Ok(())
}

/// Rule targets a profile offers, in display order: DIRECT, REJECT, then its
/// proxy groups and proxies.
pub fn targets(yaml: &str) -> Result<Vec<String>> {
    let document: Value = serde_yaml::from_str(yaml).context("the profile is not valid YAML")?;
    let map = document
        .as_mapping()
        .context("the profile must be a YAML mapping")?;
    let mut names = vec!["DIRECT".to_owned(), "REJECT".to_owned()];
    for name in crate::auto::auto_targets(map) {
        if !names.iter().any(|n| n == &name) {
            names.push(name);
        }
    }
    for key in ["proxy-groups", "proxies"] {
        for item in map
            .get(key)
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = item.get("name").and_then(Value::as_str)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.to_owned());
            }
        }
    }
    Ok(names)
}

/// Prepends the custom rules that can apply to this profile. A rule whose
/// target or rule provider the profile lacks is skipped with a reason, so a
/// rule written for one profile never prevents another from starting.
pub fn apply(yaml: &str, rules: &[String]) -> Result<Applied> {
    ensure!(
        rules.len() <= MAX_RULES,
        "no more than {MAX_RULES} custom rules"
    );
    let mut document: Value =
        serde_yaml::from_str(yaml).context("the profile is not valid YAML")?;
    let names: HashSet<String> = targets(yaml)?
        .into_iter()
        .chain(["GLOBAL".into()])
        .collect();
    let map = document
        .as_mapping_mut()
        .context("the profile must be a YAML mapping")?;
    let providers: HashSet<String> = map
        .get("rule-providers")
        .and_then(Value::as_mapping)
        .map(|providers| {
            providers
                .keys()
                .filter_map(|k| k.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut kept = Vec::new();
    let mut skipped = Vec::new();
    for raw in rules {
        let rule = raw.trim();
        let skip = |reason: String| Skipped {
            rule: rule.to_owned(),
            reason,
        };
        if let Err(error) = validate(rule) {
            skipped.push(skip(format!("{error:#}")));
            continue;
        }
        let parsed = crate::rule::Rule::parse(rule)?;
        if !names.contains(&parsed.target) {
            skipped.push(skip(format!(
                "the profile has no proxy or group \"{}\"",
                parsed.target
            )));
            continue;
        }
        let mut refs = vec![];
        parsed.matcher.references(&mut refs);
        if let Some((_, name)) = refs
            .iter()
            .find(|(kind, name)| kind == "rule-set" && !providers.contains(name))
        {
            skipped.push(skip(format!("the profile has no rule provider \"{name}\"")));
            continue;
        }
        kept.push(Value::from(rule));
    }
    if !kept.is_empty() {
        crate::auto::materialize_for_custom_rules(map)?;
        let existing = map
            .remove(Value::from("rules"))
            .and_then(|v| match v {
                Value::Sequence(items) => Some(items),
                _ => None,
            })
            .unwrap_or_default();
        kept.extend(existing);
        map.insert(Value::from("rules"), Value::Sequence(kept));
    }
    Ok(Applied {
        yaml: serde_yaml::to_string(&document)?,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "proxies:\n  - {name: node, type: vless, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, network: tcp}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [node, DIRECT]}\nrule-providers:\n  ads: {type: inline, behavior: domain, payload: ['+.ads.test']}\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - MATCH,Proxy\n";

    #[test]
    fn validates_syntax_and_refuses_match() {
        assert!(validate("DOMAIN-SUFFIX,example.com,Proxy").is_ok());
        assert!(validate("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").is_ok());
        assert!(validate("MATCH,DIRECT").is_err());
        assert!(validate("NOT-A-RULE,x,DIRECT").is_err());
        assert!(validate("DOMAIN,a.test,DIRECT\nMATCH,REJECT").is_err());
        assert!(validate("  ").is_err());
    }

    #[test]
    fn lists_targets_in_display_order() {
        assert_eq!(
            targets(PROFILE).unwrap(),
            ["DIRECT", "REJECT", "Proxy", "node"]
        );
    }

    #[test]
    fn prepends_applicable_rules_and_skips_the_rest() {
        let rules = [
            "DOMAIN,example.com,REJECT".to_owned(),
            "DOMAIN-SUFFIX,video.test,Missing".to_owned(),
            "RULE-SET,ads,REJECT".to_owned(),
            "RULE-SET,absent,REJECT".to_owned(),
            "MATCH,DIRECT".to_owned(),
        ];
        let applied = apply(PROFILE, &rules).unwrap();
        let config = crate::Config::parse(applied.yaml.as_bytes()).unwrap();
        assert_eq!(
            config.rules,
            [
                "DOMAIN,example.com,REJECT",
                "RULE-SET,ads,REJECT",
                "DOMAIN-SUFFIX,example.com,DIRECT",
                "MATCH,Proxy"
            ]
        );
        let reasons: Vec<_> = applied.skipped.iter().map(|s| s.rule.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "DOMAIN-SUFFIX,video.test,Missing",
                "RULE-SET,absent,REJECT",
                "MATCH,DIRECT"
            ]
        );
        // Credentials survive the YAML round trip.
        assert!(
            applied
                .yaml
                .contains("11111111-1111-4111-8111-111111111111")
        );
        // No custom rules: the profile is unchanged in meaning.
        let untouched = apply(PROFILE, &[]).unwrap();
        assert_eq!(
            crate::Config::parse(untouched.yaml.as_bytes())
                .unwrap()
                .rules
                .len(),
            2
        );
    }

    #[test]
    fn custom_rules_preserve_auto_routing_and_targets() {
        let minimal = "proxies:\n  - {name: Tokyo, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: SG, type: hysteria2, server: 5.6.7.8, port: 443, password: pass}\n";
        assert_eq!(
            targets(minimal).unwrap(),
            ["DIRECT", "REJECT", "Proxy", "Tokyo", "SG"]
        );
        let applied = apply(minimal, &["DOMAIN-SUFFIX,example.com,Proxy".into()]).unwrap();
        assert!(applied.skipped.is_empty());
        let cfg = crate::Config::parse(applied.yaml.as_bytes()).unwrap();
        assert_eq!(cfg.rules[0], "DOMAIN-SUFFIX,example.com,Proxy");
        assert_eq!(cfg.rules.last().map(String::as_str), Some("MATCH,Proxy"));
        assert_eq!(cfg.proxy_groups.len(), 1);
        assert!(cfg.geodata_mode);
        assert!(cfg.geo_auto_update);
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.enhanced_mode, "fake-ip");
        assert_eq!(cfg.dns.nameserver, ["223.5.5.5", "119.29.29.29"]);
        assert_eq!(cfg.dns.fake_ip_range, "28.0.0.0/16".parse().unwrap());
        assert!(cfg.sniffer.enable);
        assert!(cfg.sniffer.sniff.contains_key("TLS"));
        assert!(cfg.tun.auto_dns);

        let empty_groups = "proxy-groups: []\nproxies:\n  - {name: Tokyo, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n";
        let applied_empty =
            apply(empty_groups, &["DOMAIN-SUFFIX,example.com,Tokyo".into()]).unwrap();
        let cfg_empty = crate::Config::parse(applied_empty.yaml.as_bytes()).unwrap();
        assert_eq!(
            cfg_empty.rules.last().map(String::as_str),
            Some("MATCH,Tokyo")
        );

        let ts_only = "proxies:\n  - {name: ts, type: tailscale}\n";
        assert_eq!(targets(ts_only).unwrap(), ["DIRECT", "REJECT", "ts"]);
        let applied_ts = apply(ts_only, &["DOMAIN-SUFFIX,corp.test,ts".into()]).unwrap();
        assert!(applied_ts.skipped.is_empty());
        let cfg_ts = crate::Config::parse(applied_ts.yaml.as_bytes()).unwrap();
        assert_eq!(cfg_ts.rules[0], "DOMAIN-SUFFIX,corp.test,ts");
        assert_eq!(cfg_ts.rules[1], "DOMAIN-SUFFIX,ts.net,ts");
        assert_eq!(
            cfg_ts.rules.last().map(String::as_str),
            Some("MATCH,DIRECT")
        );
        assert!(!cfg_ts.geodata_mode);
        assert!(cfg_ts.dns.enable);
        assert!(cfg_ts.sniffer.enable);
        assert!(cfg_ts.tun.auto_dns);
    }
}
