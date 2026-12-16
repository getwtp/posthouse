//! Destination policy for the `CONNECT` gate, ported from `relay/src/address.mjs`
//! so the two relays judge the same destination the same way.
//!
//! The judgement is made on canonical bytes, never on the spelling of an
//! address. An IPv6 form that embeds an IPv4 address is judged as the IPv4
//! address it carries, which is what the peer will reach.

/// Canonical bytes of an address: 4 for IPv4, 16 for IPv6.
pub type Bytes = Vec<u8>;

struct Block {
    prefix: &'static [u8],
    bits: u16,
    reason: &'static str,
}

const V4_BLOCKED: &[Block] = &[
    Block {
        prefix: &[0, 0, 0, 0],
        bits: 8,
        reason: "this network",
    },
    Block {
        prefix: &[10, 0, 0, 0],
        bits: 8,
        reason: "private",
    },
    Block {
        prefix: &[100, 64, 0, 0],
        bits: 10,
        reason: "shared",
    },
    Block {
        prefix: &[127, 0, 0, 0],
        bits: 8,
        reason: "loopback",
    },
    Block {
        prefix: &[169, 254, 0, 0],
        bits: 16,
        reason: "link-local",
    },
    Block {
        prefix: &[172, 16, 0, 0],
        bits: 12,
        reason: "private",
    },
    Block {
        prefix: &[192, 0, 0, 0],
        bits: 24,
        reason: "protocol assignments",
    },
    Block {
        prefix: &[192, 0, 2, 0],
        bits: 24,
        reason: "documentation",
    },
    Block {
        prefix: &[192, 88, 99, 0],
        bits: 24,
        reason: "6to4 relay anycast",
    },
    Block {
        prefix: &[192, 168, 0, 0],
        bits: 16,
        reason: "private",
    },
    Block {
        prefix: &[198, 18, 0, 0],
        bits: 15,
        reason: "benchmark",
    },
    Block {
        prefix: &[198, 51, 100, 0],
        bits: 24,
        reason: "documentation",
    },
    Block {
        prefix: &[203, 0, 113, 0],
        bits: 24,
        reason: "documentation",
    },
    Block {
        prefix: &[224, 0, 0, 0],
        bits: 4,
        reason: "multicast",
    },
    Block {
        prefix: &[240, 0, 0, 0],
        bits: 4,
        reason: "reserved",
    },
];

/// IPv6 global unicast, then the special-purpose blocks inside it. Everything
/// outside `2000::/3` is already refused, which covers `::`, `::1`, `100::/64`,
/// `64:ff9b::/96` (NAT64), `fc00::/7`, `fe80::/10` and `ff00::/8`.
const V6_GLOBAL_UNICAST: Block = Block {
    prefix: &[0x20, 0, 0, 0],
    bits: 3,
    reason: "",
};

const V6_BLOCKED: &[Block] = &[
    Block {
        prefix: &[0x20, 0x01, 0x0d, 0xb8],
        bits: 32,
        reason: "documentation",
    },
    Block {
        prefix: &[0x20, 0x01, 0x00, 0x02, 0x00, 0x00],
        bits: 48,
        reason: "benchmark",
    },
    Block {
        prefix: &[0x20, 0x02],
        bits: 16,
        reason: "6to4",
    },
    Block {
        prefix: &[0x3f, 0xff, 0x00],
        bits: 20,
        reason: "documentation",
    },
];

/// The bytes of a dotted quad. Leading zeros are refused rather than read as
/// octal, so `010.0.0.1` cannot mean 8.0.0.1 here and 10.0.0.1 to a resolver.
fn parse_v4(text: &str) -> Option<Bytes> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut bytes = Vec::with_capacity(4);
    for part in parts {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if !(part == "0" || (!part.starts_with('0') && part.bytes().all(|b| b.is_ascii_digit()))) {
            return None;
        }
        let octet: u16 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        bytes.push(octet as u8);
    }
    Some(bytes)
}

fn parse_v6_groups(text: &str) -> Option<Vec<u16>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = text.split(':').collect();
    let mut groups = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        if i == parts.len() - 1 && part.contains('.') {
            let v4 = parse_v4(part)?;
            groups.push(((v4[0] as u16) << 8) | v4[1] as u16);
            groups.push(((v4[2] as u16) << 8) | v4[3] as u16);
            continue;
        }
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        groups.push(u16::from_str_radix(part, 16).ok()?);
    }
    Some(groups)
}

fn parse_v6(text: &str) -> Option<Bytes> {
    let body = match text.find('%') {
        Some(zone) => &text[..zone],
        None => text,
    };
    let halves: Vec<&str> = body.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let head = parse_v6_groups(halves[0])?;
    let tail = if halves.len() == 2 {
        parse_v6_groups(halves[1])?
    } else {
        Vec::new()
    };
    if halves.len() == 2 {
        if head.len() + tail.len() > 7 {
            return None;
        }
    } else if head.len() != 8 {
        return None;
    }
    let mut groups = head;
    groups.resize(8 - tail.len(), 0);
    groups.extend(tail);
    let mut bytes = Vec::with_capacity(16);
    for group in groups {
        bytes.push((group >> 8) as u8);
        bytes.push(group as u8);
    }
    Some(bytes)
}

/// The canonical bytes of an address with its family, or `None` when the text
/// is not one.
pub fn canonicalize(addr: &str) -> Option<(u8, Bytes)> {
    if addr.contains(':') {
        parse_v6(addr).map(|bytes| (6, bytes))
    } else {
        parse_v4(addr).map(|bytes| (4, bytes))
    }
}

fn in_prefix(bytes: &[u8], block: &Block) -> bool {
    let whole = (block.bits >> 3) as usize;
    if bytes.len() < whole + 1 && (block.bits & 7) != 0 {
        return false;
    }
    if bytes[..whole] != block.prefix[..whole] {
        return false;
    }
    let rest = block.bits & 7;
    if rest == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rest);
    (bytes[whole] & mask) == (block.prefix[whole] & mask)
}

fn blocked_v4(bytes: &[u8]) -> Option<&'static str> {
    V4_BLOCKED
        .iter()
        .find(|b| in_prefix(bytes, b))
        .map(|b| b.reason)
}

fn zeroes(bytes: &[u8], from: usize, to: usize) -> bool {
    bytes[from..to].iter().all(|b| *b == 0)
}

fn blocked_v6(bytes: &[u8]) -> &'static str {
    if zeroes(bytes, 0, 16) {
        return "unspecified";
    }
    if zeroes(bytes, 0, 15) && bytes[15] == 1 {
        return "loopback";
    }
    // `::ffff:a.b.c.d` is an IPv4 address with an IPv6 spelling, and `::a.b.c.d`
    // is its deprecated form. Both are judged as the IPv4 address they carry.
    if zeroes(bytes, 0, 10) && bytes[10] == 0xff && bytes[11] == 0xff {
        return blocked_v4(&bytes[12..]).unwrap_or("unknown");
    }
    if zeroes(bytes, 0, 12) {
        return blocked_v4(&bytes[12..]).unwrap_or("deprecated IPv4-compatible");
    }
    if !in_prefix(bytes, &V6_GLOBAL_UNICAST) {
        return "not global unicast";
    }
    V6_BLOCKED
        .iter()
        .find(|b| in_prefix(bytes, b))
        .map(|b| b.reason)
        .unwrap_or("unknown")
}

/// Why the relay must refuse this destination, or `None` when it may dial it.
/// Unparseable input is refused: a literal this module cannot read is one whose
/// meaning is not ours to guess.
pub fn block_reason(addr: &str) -> Option<&'static str> {
    match canonicalize(addr) {
        None => Some("unparseable address"),
        Some((4, bytes)) => blocked_v4(&bytes),
        Some((_, bytes)) => match blocked_v6(&bytes) {
            "unknown" => None,
            reason => Some(reason),
        },
    }
}

/// `std::net::IpAddr` to the same canonical bytes the policy reads.
pub fn from_ip(ip: std::net::IpAddr) -> Bytes {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The policy applied to an already-parsed address.
pub fn block_reason_ip(ip: std::net::IpAddr) -> Option<&'static str> {
    let bytes = from_ip(ip);
    match bytes.len() {
        4 => blocked_v4(&bytes),
        _ => match blocked_v6(&bytes) {
            "unknown" => None,
            reason => Some(reason),
        },
    }
}

/// The address a `CONNECT` `ip` option names, in full: 4 bytes or 16.
pub fn ip_from_option(value: &[u8]) -> Option<std::net::IpAddr> {
    match value.len() {
        4 => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            value[0], value[1], value[2], value[3],
        ))),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(value);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}
