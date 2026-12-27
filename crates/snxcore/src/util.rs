use std::{
    borrow::Cow,
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs},
};

use anyhow::Context;
use cached::cached;
use ipnet::{Ipv4Net, Ipv4Subnets};
use ipsec_ike::ikev2::{model::TrafficSelectorType, payload::TrafficSelector};
use uuid::Uuid;

use crate::{
    model::proto::NetworkRange,
    platform::{Platform, PlatformAccess},
};

const TRANSLATE_TABLE: &[u8] = b"ModifiedFwPropertySheetWithOKTheSheetIDS_LDAP_AU_PROPERTIESNULL0FW_WP_OBJECTS";

#[inline]
fn translate_byte(i: usize, c: u8) -> u8 {
    match (c % 255) ^ (TRANSLATE_TABLE[i % TRANSLATE_TABLE.len()] - 32) {
        0 => 255,
        v => v,
    }
}

fn translate<P: AsRef<[u8]>>(data: P) -> Vec<u8> {
    data.as_ref()
        .iter()
        .enumerate()
        .rev()
        .map(|(i, c)| translate_byte(i, *c))
        .collect::<Vec<u8>>()
}

/// Obfuscate secret string
pub fn snx_obfuscate<P: AsRef<[u8]>>(data: P) -> String {
    hex::encode(translate(data))
}

/// Deobfuscate secret string
pub fn snx_deobfuscate<S: AsRef<str>>(data: S) -> anyhow::Result<Vec<u8>> {
    let mut unhexed = hex::decode(data.as_ref().as_bytes())?;
    unhexed.reverse();

    let mut decoded = translate(unhexed);
    decoded.reverse();

    Ok(decoded)
}

pub fn block_on<F, O>(f: F) -> O
where
    F: Future<Output = O>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(f)
}

pub fn ranges_to_subnets(ranges: &[NetworkRange]) -> impl Iterator<Item = Ipv4Net> + '_ {
    ranges
        .iter()
        // skip default route
        .filter(|r| r.from != Ipv4Addr::new(0, 0, 0, 1))
        .flat_map(|r| Ipv4Subnets::new(r.from, r.to, 0))
}

pub fn traffic_selectors_to_subnets(selectors: &[TrafficSelector]) -> impl Iterator<Item = Ipv4Net> + '_ {
    selectors
        .iter()
        .filter(|s| s.ts_type == TrafficSelectorType::Ipv4AddrRange)
        .filter_map(|s| {
            let from = <[u8; 4]>::try_from(s.start_address.as_ref()).ok()?;
            let to = <[u8; 4]>::try_from(s.end_address.as_ref()).ok()?;
            Some((Ipv4Addr::from(from), Ipv4Addr::from(to)))
        })
        // skip default route
        .filter(|(from, to)| !(from.is_unspecified() && to.is_broadcast()))
        .flat_map(|(from, to)| Ipv4Subnets::new(from, to, 0))
}

#[cached]
pub fn get_device_id() -> String {
    let machine_uuid = Platform::get().get_machine_uuid().unwrap_or_else(|_| Uuid::new_v4());
    Uuid::new_v5(&Uuid::NAMESPACE_OID, machine_uuid.as_bytes())
        .braced()
        .encode_upper(&mut Uuid::encode_buffer())
        .to_owned()
}

pub fn parse_config<S: AsRef<str>>(config: S) -> anyhow::Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();

    for line in config.as_ref().lines() {
        if line.trim().starts_with('#') {
            continue;
        }

        let parts = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim_matches(|c: char| c == '"' || c.is_whitespace())))
            .and_then(|(k, v)| if v.is_empty() { None } else { Some((k, v)) });

        if let Some((k, v)) = parts {
            result.insert(k.to_owned(), v.to_owned());
        };
    }

    Ok(result)
}

pub fn parse_ipv4_or_subnet(s: &str) -> anyhow::Result<Ipv4Net> {
    if let Ok(ip) = s.parse::<Ipv4Net>() {
        Ok(ip)
    } else {
        Ok(Ipv4Net::new(s.parse::<Ipv4Addr>()?, 32)?)
    }
}

pub fn ipv4net_to_string(ip: Ipv4Net) -> String {
    if ip.prefix_len() == 32 {
        ip.addr().to_string()
    } else {
        ip.to_string()
    }
}

pub fn server_host(server_name: &str) -> &str {
    server_name.split_once(':').map_or(server_name, |(host, _)| host)
}

pub fn server_name_with_port(server_name: &str, port: u16) -> Cow<'_, str> {
    if server_name.contains(':') {
        Cow::Borrowed(server_name)
    } else {
        Cow::Owned(format!("{}:{}", server_name, port))
    }
}

pub fn server_name_to_ipv4(server_name: &str, port: u16) -> anyhow::Result<Ipv4Addr> {
    let address = server_name_with_port(server_name, port)
        .to_socket_addrs()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .context(format!("Cannot resolve {}", server_name))?;

    Ok(address)
}

pub fn format_values(values: &[(&'static str, String)]) -> String {
    let label_width = values
        .iter()
        .map(|(label, _)| i18n::translate(label).chars().count())
        .max()
        .unwrap_or_default();
    let mut result = String::new();
    for (index, (key, value)) in values.iter().enumerate() {
        result.push_str(&format!("{:>label_width$}: {}", i18n::translate(key), value));
        if index < values.len() - 1 {
            result.push('\n');
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_selectors_to_subnets() {
        let selector = |from: [u8; 4], to: [u8; 4]| TrafficSelector {
            start_address: bytes::Bytes::copy_from_slice(&from),
            end_address: bytes::Bytes::copy_from_slice(&to),
            ..TrafficSelector::any_ipv4()
        };
        let selectors = [
            TrafficSelector::any_ipv4(),
            selector([10, 0, 0, 0], [10, 0, 1, 255]),
            selector([192, 168, 1, 10], [192, 168, 1, 10]),
        ];

        let subnets = traffic_selectors_to_subnets(&selectors).collect::<Vec<_>>();

        assert_eq!(
            subnets,
            ["10.0.0.0/23".parse().unwrap(), "192.168.1.10/32".parse().unwrap()]
        );
    }

    #[test]
    fn test_obfuscation() {
        let username = "testuser";
        let secret = snx_obfuscate(username.as_bytes());
        assert_eq!(secret, "36203a333d372a59");

        let decoded = snx_deobfuscate(secret).unwrap();
        assert_eq!(decoded, b"testuser");
    }

    #[test]
    fn test_parse_config() {
        let config = "# comment 1\nfoo = bar\nnoparam\npar1 = val1";
        let parsed = parse_config(config).unwrap();
        assert_eq!(
            parsed,
            BTreeMap::from([
                ("foo".to_owned(), "bar".to_owned()),
                ("par1".to_owned(), "val1".to_owned())
            ])
        );
    }

    #[test]
    fn test_parse_range() {
        let ipaddr = "10.0.10.10".parse::<Ipv4Addr>().unwrap();
        let range = NetworkRange {
            from: "10.0.0.0".parse().unwrap(),
            to: "10.255.255.255".parse().unwrap(),
        };

        let subnets = Ipv4Subnets::new(range.from, range.to, 0);
        assert!(subnets.clone().any(|s| s.contains(&ipaddr)));

        for subnet in subnets {
            assert_eq!(subnet.to_string(), "10.0.0.0/8");
        }
    }

    #[test]
    fn test_parse_ipv4_or_subnet() {
        assert_eq!(
            parse_ipv4_or_subnet("10.0.0.1/8").unwrap(),
            Ipv4Net::new([10, 0, 0, 1].into(), 8).unwrap()
        );
        assert_eq!(
            parse_ipv4_or_subnet("10.0.0.2").unwrap(),
            Ipv4Net::new([10, 0, 0, 2].into(), 32).unwrap()
        );
    }

    #[test]
    fn test_ipv4net_to_string() {
        assert_eq!(
            ipv4net_to_string(Ipv4Net::new([10, 0, 0, 1].into(), 8).unwrap()),
            "10.0.0.1/8"
        );
        assert_eq!(
            ipv4net_to_string(Ipv4Net::new([10, 0, 0, 2].into(), 32).unwrap()),
            "10.0.0.2"
        );
    }
}
