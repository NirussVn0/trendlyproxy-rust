//! Explicit, import-only WireGuard endpoint pins. This module performs no
//! name resolution, never changes the source file, and does not store pins
//! separately from the normalized private profile.
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, SocketAddr},
};

const MAX_PINS: usize = 128;

#[derive(Default, PartialEq, Eq)]
pub(crate) struct EndpointPins(BTreeMap<String, IpAddr>);

#[derive(Debug)]
pub(crate) enum EndpointPinError {
    Invalid,
    Duplicate,
    Missing,
    Unused,
}

impl fmt::Display for EndpointPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid endpoint pin; use --endpoint-ip HOST=IP",
            Self::Duplicate => "duplicate endpoint pin hostname",
            Self::Missing => {
                "WireGuard Endpoint must be an IP literal or have an explicit --endpoint-ip HOST=IP"
            }
            Self::Unused => "endpoint pin does not match a hostname peer endpoint in this batch",
        })
    }
}

impl std::error::Error for EndpointPinError {}

fn canonical_hostname(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    (host.len() <= 253
        && host.contains('.')
        && host.bytes().any(|byte| byte.is_ascii_alphabetic())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then(|| host.to_ascii_lowercase())
}

impl EndpointPins {
    pub(crate) fn parse(args: &[String]) -> Result<Self> {
        ensure!(args.len() <= MAX_PINS, EndpointPinError::Invalid);
        let mut pins = BTreeMap::new();
        for arg in args {
            // An FQDN, separator and IPv6 literal fit in 300 bytes. Do not
            // reflect malformed user-supplied values in IPC/CLI diagnostics.
            ensure!(arg.len() <= 300, EndpointPinError::Invalid);
            let (host, ip) = arg.split_once('=').ok_or(EndpointPinError::Invalid)?;
            let host = canonical_hostname(host).ok_or(EndpointPinError::Invalid)?;
            let ip = ip
                .parse::<IpAddr>()
                .map_err(|_| EndpointPinError::Invalid)?
                .to_canonical();
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
                    && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()),
                EndpointPinError::Invalid
            );
            ensure!(pins.insert(host, ip).is_none(), EndpointPinError::Duplicate);
        }
        Ok(Self(pins))
    }

    /// Substitute only hostname Endpoint values in Peer sections, retaining
    /// all other bytes (including whitespace, CRLF and a missing final LF).
    /// The ordinary profile validator still parses the result from scratch.
    pub(super) fn normalize(
        &self,
        text: &str,
        used: &mut BTreeSet<String>,
    ) -> Result<Option<String>> {
        let mut in_peer = false;
        let mut offset = 0;
        let mut emitted = 0;
        let mut out = String::new();
        for line in text.split_inclusive('\n') {
            let start = offset;
            offset += line.len();
            let field = line.trim();
            if field.starts_with('[') {
                in_peer = field
                    .strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'))
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("peer"));
                continue;
            }
            if !in_peer {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if !key.trim().eq_ignore_ascii_case("endpoint") {
                continue;
            }
            let input = value.trim();
            if input.parse::<SocketAddr>().is_ok() {
                continue; // Preserve literal endpoints; the validator checks ports.
            }
            let Some((host, port)) = input.split_once(':') else {
                continue; // Leave malformed endpoint diagnostics to the validator.
            };
            let Some(host) = canonical_hostname(host) else {
                continue;
            };
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(port) = port.parse::<std::num::NonZeroU16>() else {
                continue;
            };
            let ip = *self.0.get(&host).ok_or(EndpointPinError::Missing)?;
            used.insert(host);
            let value_start = start + key.len() + 1 + value.len() - value.trim_start().len();
            out.push_str(&text[emitted..value_start]);
            out.push_str(&SocketAddr::new(ip, port.get()).to_string());
            emitted = value_start + input.len();
        }
        if emitted == 0 {
            return Ok(None);
        }
        out.push_str(&text[emitted..]);
        Ok(Some(out))
    }

    pub(super) fn verify_used(&self, used: &BTreeSet<String>) -> Result<()> {
        ensure!(used.len() == self.0.len(), EndpointPinError::Unused);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizer_preserves_other_sections_literals_and_line_endings() {
        let pins = EndpointPins::parse(&["vpn.example.invalid=192.0.2.42".into()]).unwrap();
        let text = "[Interface]\r\n# Endpoint = vpn.example.invalid:1\r\n[Peer]\r\n  ENDPOINT = VPN.Example.Invalid.:51821  \r\n[Peer]\nEndpoint = [2001:db8::1]:51820";
        let mut used = BTreeSet::new();
        let normalized = pins.normalize(text, &mut used).unwrap().unwrap();
        assert_eq!(
            normalized,
            text.replace("VPN.Example.Invalid.:51821", "192.0.2.42:51821")
        );
        pins.verify_used(&used).unwrap();
        assert!(
            pins.normalize(
                "[Peer]\nEndpoint = vpn.example.invalid:0",
                &mut BTreeSet::new()
            )
            .unwrap()
            .is_none()
        );
    }
}
