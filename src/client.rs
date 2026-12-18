//! Who the client is: the address a carrier is attributed to.
//!
//! That address is the relay's only identity. A session token is bound to it
//! (`session::Sessions::attach`) and every per-address limit counts it, so a
//! deployment where it is the proxy's address has no per-client identity at all —
//! it has one bucket for the whole world.
//!
//! Behind a TLS-terminating proxy the TCP peer is the proxy. What the proxy
//! forwards was measured on the live deployment on 2026-12-18
//! (`relay.oliverbigbee.hackclub.app`, captured at the relay's own port): every
//! internet client arrives from peer `10.60.1.2`, and the handshake carries
//!
//! ```text
//! x-forwarded-for: 72.178.41.103
//! x-forwarded-host: relay.oliverbigbee.hackclub.app
//! x-forwarded-proto: http
//! ```
//!
//! as a **single entry, not a chain** — Caddy sets the header to the address it
//! saw and discards what the client sent. Two other headers arrive only because
//! the client sent them and were copied verbatim (`cf-connecting-ip`,
//! `x-real-ip`), so they are attacker-chosen text and this module never reads
//! them.
//!
//! The rule is therefore the peer set, not a header name: a header is read only
//! when the immediate peer is one this deployment named as its proxy, and a
//! chain that cannot name a client is refused in favour of the peer rather than
//! guessed at.

use std::fmt;
use std::net::IpAddr;

/// The header a trusted peer's client address is read from. Only ever read from
/// a peer in the trust list; never `cf-connecting-ip` or `x-real-ip`, which the
/// measurement above shows are passed through untouched by anyone.
pub const FORWARDED: &str = "x-forwarded-for";

/// One trusted peer: an address, or a block written as `addr/prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

impl Net {
    /// `10.60.1.2` is `10.60.1.2/32`; `fd00::/8` is that block. Anything else is
    /// a refusal naming what was wrong, because a trust list read loosely is a
    /// trust list that trusts more than the operator wrote.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("{text:?}: not an address or an address/prefix"))?;
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match prefix {
            None => width,
            Some(prefix) => {
                let bits: u8 = prefix
                    .parse()
                    .map_err(|_| format!("{text:?}: the prefix is not a number"))?;
                if bits > width {
                    return Err(format!("{text:?}: /{bits} is longer than {width} bits"));
                }
                bits
            }
        };
        Ok(Self { addr, bits })
    }

    /// Whether `ip` is inside this net. An IPv4 address with an IPv6 spelling
    /// (`::ffff:10.60.1.2`, which is how a dual-stack listener reports an IPv4
    /// peer) is the IPv4 address it carries.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (unmapped(self.addr), unmapped(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.bits as u32).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.bits as u32).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// `::ffff:a.b.c.d` is IPv4 in an IPv6 spelling, and it is what a listener bound
/// to `[::]` reports for an IPv4 peer. Comparing it as IPv6 would put every
/// IPv4 peer outside a `/32` trust entry — the one mistake that makes a
/// configured trust list silently empty.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Where a carrier's identity came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAddress {
    /// The immediate peer: no trusted proxy, or a header from a peer that is
    /// not one. The header was not read.
    Peer(IpAddr),
    /// An address a trusted peer forwarded.
    Forwarded(IpAddr),
    /// A trusted peer whose forwarded chain cannot name a client — absent,
    /// empty, unparseable, or nothing but trusted hops. The peer's own address
    /// is used and the occurrence is counted, because a silent fallback is a
    /// deployment that believes it has per-client identity and does not.
    Fallback(IpAddr),
}

impl ClientAddress {
    /// The address the session is bound to and every per-address limit counts.
    pub fn ip(self) -> IpAddr {
        match self {
            Self::Peer(ip) | Self::Forwarded(ip) | Self::Fallback(ip) => ip,
        }
    }

    /// Whether this address was derived rather than observed. A caller that
    /// needs to publish or log the distinction asks here instead of re-reading
    /// the headers.
    pub fn forwarded(self) -> bool {
        matches!(self, Self::Forwarded(_))
    }
}

/// The client address of a handshake that arrived from `peer`, with the
/// `x-forwarded-for` values it carried in the order they appeared
/// (`None` when a value could not be read as text, which is malformed rather
/// than absent).
///
/// A header from a peer outside `trusted` is not read at all: a client that can
/// choose its own address can choose its own quota bucket. When the peer is
/// trusted, the rightmost entry that is not itself a trusted hop is the client —
/// in this deployment's shape, where the proxy replaces the header, that is the
/// only entry. Every entry that is a trusted hop is skipped, so a chain of
/// proxies still resolves to the furthest address the first of them was told
/// about.
pub fn resolve(peer: IpAddr, forwarded: Option<&[&str]>, trusted: &[Net]) -> ClientAddress {
    let peer = unmapped(peer);
    if !trusted.iter().any(|net| net.contains(peer)) {
        return ClientAddress::Peer(peer);
    }
    let Some(values) = forwarded else {
        return ClientAddress::Fallback(peer);
    };
    let entries: Vec<&str> = values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    if entries.is_empty() {
        return ClientAddress::Fallback(peer);
    }
    for entry in entries.iter().rev() {
        let Ok(ip) = entry.parse::<IpAddr>() else {
            return ClientAddress::Fallback(peer);
        };
        let ip = unmapped(ip);
        if !trusted.iter().any(|net| net.contains(ip)) {
            return ClientAddress::Forwarded(ip);
        }
    }
    ClientAddress::Fallback(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(text: &str) -> Vec<Net> {
        text.split(',')
            .map(|entry| Net::parse(entry).expect("a trust entry"))
            .collect()
    }

    #[test]
    fn a_net_reads_a_bare_address_as_a_single_host() {
        assert_eq!(Net::parse("10.60.1.2").unwrap().to_string(), "10.60.1.2/32");
        assert_eq!(Net::parse("fd00::1").unwrap().to_string(), "fd00::1/128");
        assert_eq!(
            Net::parse(" 10.60.0.0/16 ").unwrap().to_string(),
            "10.60.0.0/16"
        );
    }

    #[test]
    fn a_net_refuses_a_prefix_it_cannot_mean() {
        assert!(Net::parse("10.60.1.2/33").is_err(), "a /33 of IPv4");
        assert!(Net::parse("10.60.1.2/8/8").is_err(), "two prefixes");
        assert!(Net::parse("10.60.1").is_err(), "a truncated address");
        assert!(
            Net::parse("proxy.local").is_err(),
            "a name is not an address"
        );
        assert!(
            Net::parse("10.60.1.2/x").is_err(),
            "a prefix that is not a number"
        );
    }

    #[test]
    fn a_block_contains_its_own_addresses_and_nothing_outside_it() {
        let net = Net::parse("10.60.0.0/16").unwrap();
        assert!(net.contains("10.60.1.2".parse().unwrap()));
        assert!(net.contains("10.60.255.255".parse().unwrap()));
        assert!(!net.contains("10.61.0.1".parse().unwrap()));
        assert!(net.contains("::ffff:10.60.1.2".parse::<IpAddr>().unwrap()));
        let all = Net::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert!(
            !all.contains("2001:db8::1".parse().unwrap()),
            "a /0 of v4 is not v6"
        );
    }

    #[test]
    fn an_ipv4_peer_reported_as_ipv6_is_the_ipv4_address() {
        // A listener bound to `[::]` reports an IPv4 peer as `::ffff:a.b.c.d`.
        let peer: IpAddr = "::ffff:10.60.1.2".parse().unwrap();
        let trusted = nets("10.60.1.2/32");
        assert!(
            trusted[0].contains(peer),
            "the trust entry matches the mapped peer"
        );
        assert_eq!(
            resolve(peer, Some(&["72.178.41.103"]), &trusted),
            ClientAddress::Forwarded("72.178.41.103".parse().unwrap())
        );
    }

    #[test]
    fn a_trusted_peer_forwards_the_client_address() {
        let trusted = nets("10.60.1.2/32");
        let peer: IpAddr = "10.60.1.2".parse().unwrap();
        // The measured shape: one entry, not a chain.
        assert_eq!(
            resolve(peer, Some(&["72.178.41.103"]), &trusted),
            ClientAddress::Forwarded("72.178.41.103".parse().unwrap())
        );
        // A chain: the rightmost address that is not itself a trusted hop.
        assert_eq!(
            resolve(peer, Some(&["203.0.113.9, 72.178.41.103"]), &trusted),
            ClientAddress::Forwarded("72.178.41.103".parse().unwrap())
        );
        // Stacked trusted hops are skipped, not taken as the client.
        assert_eq!(
            resolve(peer, Some(&["72.178.41.103", "10.60.1.2"]), &trusted),
            ClientAddress::Forwarded("72.178.41.103".parse().unwrap())
        );
        // Two header lines are one chain, in order.
        assert_eq!(
            resolve(peer, Some(&["203.0.113.9", "72.178.41.103"]), &trusted),
            ClientAddress::Forwarded("72.178.41.103".parse().unwrap())
        );
    }

    #[test]
    fn an_untrusted_peer_chooses_nothing() {
        let trusted = nets("10.60.1.2/32");
        let peer: IpAddr = "72.178.41.103".parse().unwrap();
        for forwarded in [
            Some(&["203.0.113.9"][..]),
            Some(&["203.0.113.9, 203.0.113.10"][..]),
            Some(&[""][..]),
            None,
        ] {
            assert_eq!(
                resolve(peer, forwarded, &trusted),
                ClientAddress::Peer(peer),
                "a header from outside the trust list is not read"
            );
            assert!(!resolve(peer, forwarded, &trusted).forwarded());
        }
        // No trust list at all is the same relay it was before: the peer.
        assert_eq!(
            resolve(peer, Some(&["203.0.113.9"]), &[]),
            ClientAddress::Peer(peer)
        );
    }

    #[test]
    fn a_chain_that_cannot_name_a_client_falls_back_to_the_peer() {
        let trusted = nets("10.60.1.2/32");
        let peer: IpAddr = "10.60.1.2".parse().unwrap();
        for forwarded in [
            None,
            Some(&[][..]),
            Some(&[""][..]),
            Some(&["   "][..]),
            Some(&["unknown"][..]),
            Some(&["72.178.41.103, unknown"][..]),
            Some(&["72.178.41.103:443"][..]),
            Some(&["10.60.1.2"][..]),
            Some(&["10.60.1.2/32"][..]),
            Some(&["::ffff:10.60.1.2"][..]),
        ] {
            let address = resolve(peer, forwarded, &trusted);
            assert_eq!(
                address,
                ClientAddress::Fallback(peer),
                "{forwarded:?} is not a client address"
            );
            assert_eq!(address.ip(), peer, "the fallback is the peer's own address");
        }
    }
}
