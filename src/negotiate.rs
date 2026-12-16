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

/// What this relay advertises. `carrier` and `resolve` are what a v1 client
/// already sees; `session-resume` is the one v2 feature this build serves,
/// because a session survives the carriers it is attached through (§8.4).
/// `stream-resume` is deliberately absent: `RESUME`/`RESUMED` are not
/// implemented, so advertising it would promise a stream survives a carrier
/// change and then drop it.
///
/// `webtransport` repeats `carrier` with value 3 and only when this build is
/// serving one and the selected version has carriers at all (§3.5.1): a v1 peer
/// sees no WebTransport, and a relay without the endpoint never claims it.
/// Value 4 is never advertised, because `DATAGRAM` needs A3's UDP associations.
pub fn server_caps(version: u16, priority: bool, webtransport: bool) -> Vec<Cap> {
    let mut out = vec![
        Cap::new(caps::CARRIER, false, &[caps::CARRIER_WS]),
        Cap::new(caps::RESOLVE, false, &[]),
    ];
    if webtransport && version >= VERSION_V2 {
        out.push(Cap::new(
            caps::CARRIER,
            false,
            &[caps::CARRIER_WEBTRANSPORT],
        ));
    }
    // §3.5: `priority = 1` means `weight` and `parent` are scheduled by, so only
    // a relay that has a scheduler advertises it.
    if priority {
        out.push(Cap::new(caps::PRIORITY, false, &[1]));
    }
    if version >= VERSION_V2 {
        out.push(Cap::new(caps::SESSION_RESUME, false, &[]));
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
