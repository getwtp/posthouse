//! Policy parity with the Node relay: every destination in the shared table must
//! get the same answer from both implementations. The table is the contract's
//! (`getwtp/wayfarer`'s `relay/test/address-table.json`); `tests/address-table.json`
//! is a vendored copy and wayfarer's `vectors-parity` job diffs the two, so a
//! change to either implementation breaks a test on one side or both.

use posthouse::address::block_reason;

fn table() -> Vec<(String, Option<String>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/address-table.json");
    let text = std::fs::read_to_string(path).expect("address table");
    let spec: serde_json::Value = serde_json::from_str(&text).expect("table json");
    spec["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|case| {
            (
                case["address"].as_str().expect("address").to_string(),
                case["blocked"].as_str().map(str::to_string),
            )
        })
        .collect()
}

#[test]
fn every_destination_gets_the_node_relays_answer() {
    let cases = table();
    assert!(cases.len() >= 40, "the table should cover every range");
    for (address, expected) in cases {
        let got = block_reason(&address).map(str::to_string);
        assert_eq!(got, expected, "destination {address:?}");
    }
}

#[test]
fn a_literal_is_judged_by_the_address_it_carries() {
    // The IPv4-mapped and deprecated forms are judged as the IPv4 address behind
    // them, which is what the peer would actually reach.
    assert_eq!(block_reason("::ffff:127.0.0.1"), Some("loopback"));
    assert_eq!(block_reason("::ffff:8.8.8.8"), None);
    assert_eq!(
        block_reason("::8.8.8.8"),
        Some("deprecated IPv4-compatible")
    );
}

#[test]
fn a_parsed_address_gets_the_same_answer_as_its_text() {
    for text in [
        "93.184.216.34",
        "127.0.0.1",
        "2606:4700::1111",
        "2001:db8::1",
    ] {
        let (_, bytes) = posthouse::address::canonicalize(text).expect("address");
        let ip = posthouse::address::ip_from_option(&bytes).expect("ip");
        assert_eq!(
            posthouse::address::block_reason_ip(ip).map(str::to_string),
            block_reason(text).map(str::to_string),
            "{text}"
        );
    }
}

#[test]
fn the_connect_ip_option_keeps_sixteen_bytes() {
    let sixteen = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ip = posthouse::address::ip_from_option(&sixteen).expect("ipv6");
    assert_eq!(ip.to_string(), "2001:db8::1");
    assert!(posthouse::address::ip_from_option(&[1, 2, 3]).is_none());
}
