//! Version selection and capability agreement, draft 02 §2 and §3.
//!
//! Pure decisions, the same ones `relay/src/negotiate.mjs` makes: which version
//! settles, what a caps list means once its encoding is known, whether a
//! required capability is fatal, and whether a carrier's session-scoped caps
//! agree with the session's.

use wtp::wire::caps::{self, Cap, Encoding};
use wtp::wire::VERSION_V2;
use wtp::{code, Error, Result, VERSION};

/// §2.2: the server replies with the highest version it supports that is at most
/// the client's. A client offering 3 gets 2; a client offering 1 gets 1 and from
/// then on the relay is a v1 peer in every respect.
pub fn select_version(client_version: u16, max_version: u16) -> Result<u16> {
    let top = max_version.min(VERSION_V2);
    if client_version < VERSION || top < VERSION {
        return Err(Error::new(
            code::UNSUPPORTED_VERSION,
            "supported versions: 1, 2",
        ));
    }
    Ok(client_version.min(top))
}

/// §3.4: the caps encoding is keyed on the version the frame settles, which a
/// carrier learns from the token it presents — a token from a version-2 `HELLO`
/// means the session is version 2.
pub fn offer_encoding(version: u16, session_empty: bool) -> Encoding {
    if !session_empty && version >= VERSION_V2 {
        Encoding::V2
    } else {
        Encoding::V1
    }
}

/// What this relay advertises, and about which carrier.
///
/// `webtransport` and `datagrams` are the two carriers this relay serves beyond
/// `ws`, and they are advertised from every v2 carrier because `carrier` is
/// session-scoped: a client reads the list to decide what to attach next (§3.5.2).
/// `datagram_channel` is different — `datagram-reliability` describes *this*
/// carrier, so it is only ever set on a carrier that really carries `DATAGRAM`
/// frames (§3.5, §5.3).
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    pub version: u16,
    /// `priority = 1`: this relay schedules by `weight` and `parent`.
    pub priority: bool,
    /// Carrier value 3, when a WebTransport endpoint is listening.
    pub webtransport: bool,
    /// Carrier value 4: that endpoint's unreliable datagram channel.
    pub datagrams: bool,
    /// This carrier carries datagrams itself.
    pub datagram_channel: bool,
    /// `session-resume`: this relay keeps a session across its carriers (§8.4).
    pub session_resume: bool,
    /// `stream-resume`: this relay keeps a stream's offsets and the bytes it may
    /// have to send again, so §7's handshake is available (§3.5.2).
    pub stream_resume: bool,
}

/// §3.5's registry as this relay answers it. `carrier` and `resolve` are what a
/// v1 client already sees. `session-resume` is advertised only where the relay
/// really keeps a session across its carriers (§8.4) — a capability is a promise,
/// and an old session the relay has already forgotten is not one it can keep.
/// `stream-resume` is deliberately absent: `RESUME`/`RESUMED` are not
/// implemented, so advertising it would promise a stream survives a carrier
/// change and then drop it.
pub fn server_caps(caps: Caps) -> Vec<Cap> {
    let v2 = caps.version >= VERSION_V2;
    let mut out = vec![
        Cap::new(caps::CARRIER, false, &[caps::CARRIER_WS]),
        Cap::new(caps::RESOLVE, false, &[]),
    ];
    if caps.webtransport && v2 {
        out.push(Cap::new(
            caps::CARRIER,
            false,
            &[caps::CARRIER_WEBTRANSPORT],
        ));
    }
    if caps.datagrams && v2 {
        out.push(Cap::new(
            caps::CARRIER,
            false,
            &[caps::CARRIER_WEBTRANSPORT_DATAGRAM],
        ));
    }
    if caps.datagram_channel && v2 {
        // §3.5.2: value 0 is best effort — may be lost, duplicated or reordered,
        // and no error on loss. That is the only class v2 defines.
        out.push(Cap::new(caps::DATAGRAM_RELIABILITY, false, &[0]));
    }
    // §3.5: `priority = 1` means `weight` and `parent` are scheduled by, so only
    // a relay that has a scheduler advertises it.
    if caps.priority {
        out.push(Cap::new(caps::PRIORITY, false, &[1]));
    }
    if v2 && caps.session_resume {
        out.push(Cap::new(caps::SESSION_RESUME, false, &[]));
        // §3.5.2: `stream-resume` requires `session-resume` on the same side, so
        // it is only ever offered with it.
        if caps.stream_resume {
            out.push(Cap::new(caps::STREAM_RESUME, false, &[]));
        }
    }
    out
}

/// §3.5's registry: is this id known *and* is its value one this relay
/// understands? A known id with an unreadable value is unknown for §3.3's
/// purposes.
fn value_known(id: u8, value: &[u8]) -> bool {
    match id {
        caps::CARRIER => value.len() == 1 && matches!(value[0], 1..=4),
        caps::DATAGRAM_RELIABILITY => value == [0u8],
        caps::PRIORITY => value.len() == 1 && value[0] <= 1,
        caps::RESOLVE | caps::SESSION_RESUME | caps::STREAM_RESUME => value.is_empty(),
        caps::QUOTA => value.len() == 6,
        _ => false,
    }
}

/// §3.3: an unknown capability marked `required` is fatal, and so is a known id
/// whose value this relay cannot read. An optional unknown one is skipped by its
/// length and nothing happens.
pub fn check_caps(entries: &[Cap]) -> Result<()> {
    for entry in entries {
        if !value_known(entry.id, &entry.value) && entry.required {
            return Err(Error::new(
                code::NO_COMMON_CAPABILITY,
                "unknown capability 0x00",
            ));
        }
    }
    Ok(())
}

/// The transports the peer says it will attach or serve (§3.5.1).
pub fn advertised_carriers(entries: &[Cap]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.id == caps::CARRIER && entry.value.len() == 1 && !out.contains(&entry.value[0]) {
            out.push(entry.value[0]);
        }
    }
    out.sort_unstable();
    out
}

/// The session-scoped part of a caps list, in a form two carriers' lists can be
/// compared with. `carrier` repeats for a union and is required if any repeat
/// says so (§3.5).
pub fn session_caps_key(entries: &[Cap]) -> String {
    let mut carriers = Vec::new();
    let mut carrier_required = false;
    let mut others: Vec<(u8, u8, String)> = Vec::new();
    for entry in entries {
        if caps::CARRIER_SCOPED.contains(&entry.id) {
            continue;
        }
        if entry.id == caps::CARRIER {
            if entry.value.len() == 1 && !carriers.contains(&entry.value[0]) {
                carriers.push(entry.value[0]);
            }
            carrier_required |= entry.required;
            continue;
        }
        if !caps::KNOWN.contains(&entry.id) {
            continue;
        }
        let hex: String = entry.value.iter().map(|b| format!("{b:02x}")).collect();
        others.push((entry.id, u8::from(entry.required), hex));
    }
    carriers.sort_unstable();
    others.sort();
    let carriers: Vec<String> = carriers.iter().map(|c| c.to_string()).collect();
    let others: Vec<String> = others
        .iter()
        .map(|(id, req, hex)| format!("{id}:{req}:{hex}"))
        .collect();
    format!(
        "carriers={};required={};others={}",
        carriers.join(","),
        u8::from(carrier_required),
        others.join(",")
    )
}
