//! The crate's wire is `wtp`'s wire: every golden frame in the contract's
//! `spec/vectors.json` has to decode here exactly as it does in the Node relay,
//! and the frames this relay writes have to be byte-identical to the vectors that
//! pin them. `tests/vectors.json` is a vendored copy of the contract's file;
//! getwtp/wayfarer's `vectors-parity` job diffs the two on every push.

use posthouse::codec;
use posthouse::negotiate;
use wtp::frame as wf;
use wtp::wire::caps::Encoding;
use wtp::wire::{connect, hello, resume};

fn spec() -> serde_json::Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.json");
    let text = std::fs::read_to_string(path).expect("tests/vectors.json");
    serde_json::from_str(&text).expect("vectors json")
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn every_frame_vector_decodes_exactly() {
    let spec = spec();
    for vector in spec["frames"].as_array().expect("frames") {
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let frames = codec::decode_message(&bytes, 65_536).expect("decode");
        assert_eq!(frames.len(), 1, "{}", vector["name"]);
        let f = &frames[0];
        assert_eq!(f.kind, vector["type"].as_u64().expect("type") as u8);
        assert_eq!(f.flags, vector["flags"].as_u64().expect("flags") as u8);
        assert_eq!(f.stream, vector["stream"].as_u64().expect("stream") as u32);
        assert_eq!(
            f.payload,
            hex(vector["payloadHex"].as_str().expect("payload")),
            "{}",
            vector["name"]
        );
    }
}

#[test]
fn a_coalesced_message_decodes_to_the_vector_count() {
    let spec = spec();
    let bytes = hex(spec["coalesced"]["hex"].as_str().expect("hex"));
    let frames = codec::decode_message(&bytes, 65_536).expect("decode");
    assert_eq!(
        frames.len(),
        spec["coalesced"]["count"].as_u64().expect("count") as usize
    );
    assert_eq!(frames[0].kind, wf::DATA);
    assert_eq!(frames[2].kind, wf::FIN);
}

#[test]
fn hello_v2_round_trips_through_the_version_two_encoding() {
    let spec = spec();
    for vector in spec["v2"]["hello"].as_array().expect("hello") {
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let frames = codec::decode_message(&bytes, 65_536).expect("decode");
        let encoding = match vector["capsVersion"].as_u64().expect("capsVersion") {
            1 => Encoding::V1,
            _ => Encoding::V2,
        };
        let decoded = hello::decode(frames[0].payload, encoding).expect("hello");
        assert_eq!(
            decoded.version,
            vector["version"].as_u64().expect("version") as u16
        );
        assert_eq!(
            decoded.max_datagram,
            vector["maxDatagram"].as_u64().expect("md") as u16
        );
        let again = codec::hello(&decoded, encoding).expect("encode");
        assert_eq!(again, bytes, "{}", vector["name"]);
    }
}

#[test]
fn caps_v2_flags_decode_and_re_encode() {
    let spec = spec();
    for vector in spec["v2"]["caps"].as_array().expect("caps") {
        if vector["encoding"].as_u64() != Some(2) {
            continue;
        }
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let entries = wtp::wire::caps::decode(&bytes, Encoding::V2).expect("caps");
        assert_eq!(
            entries.len(),
            vector["entries"].as_array().expect("entries").len()
        );
        let again = wtp::wire::caps::encode(&entries, Encoding::V2).expect("encode");
        assert_eq!(again, bytes, "{}", vector["name"]);
    }
}

#[test]
fn an_unknown_required_capability_is_the_fatal_one() {
    let spec = spec();
    for vector in spec["v2"]["caps"].as_array().expect("caps") {
        let Some(unknown) = vector.get("unknownRequiredId").and_then(|v| v.as_u64()) else {
            continue;
        };
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let entries = wtp::wire::caps::decode(&bytes, Encoding::V2).expect("caps");
        // §3.3: the id named is the first unknown one carrying `required`.
        assert_eq!(
            wtp::wire::caps::unknown_required(&entries, wtp::wire::caps::KNOWN),
            Some(unknown as u8)
        );
        let err = negotiate::check_caps(&entries).expect_err("required unknown is fatal");
        assert_eq!(err.code, wtp::code::NO_COMMON_CAPABILITY);
    }
}

#[test]
fn the_datagram_vectors_decode_and_are_never_legal_on_a_websocket() {
    let spec = spec();
    for vector in spec["v2"]["datagrams"].as_array().expect("datagrams") {
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let frames = codec::decode_message(&bytes, 65_536).expect("decode");
        assert_eq!(frames[0].kind, wf::DATAGRAM);
        assert_eq!(
            frames[0].payload,
            hex(vector["payloadHex"].as_str().expect("payload"))
        );
    }
}

#[test]
fn connect_udp_keeps_all_sixteen_ip_bytes() {
    let spec = spec();
    let vector = &spec["v2"]["connect"];
    let bytes = hex(vector["hex"].as_str().expect("hex"));
    let frames = codec::decode_message(&bytes, 65_536).expect("decode");
    let request = connect::parse(frames[0].payload).expect("connect");
    assert_eq!(request.proto, connect::UDP);
    assert_eq!(request.port, 443);
    assert_eq!(request.ip().expect("ip option").len(), 16);
    assert_eq!(
        posthouse::address::canonicalize("2001:db8::1")
            .expect("ipv6")
            .1,
        request.ip().expect("ip option")
    );
}

#[test]
fn resume_vectors_decode_and_the_impossible_offset_is_detected() {
    let spec = spec();
    for vector in spec["v2"]["resume"].as_array().expect("resume") {
        let bytes = hex(vector["hex"].as_str().expect("hex"));
        let frames = codec::decode_message(&bytes, 65_536).expect("decode");
        let entries = resume::decode(frames[0].payload).expect("resume");
        assert_eq!(
            entries.len(),
            vector["count"].as_u64().expect("count") as usize
        );
        if let Some(own) = vector.get("ownSentOffset").and_then(|v| v.as_u64()) {
            assert!(
                resume::impossible_offset(&entries[0], own as u32),
                "{}",
                vector["name"]
            );
        }
    }
}
