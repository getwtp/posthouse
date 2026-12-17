//! Frame helpers over the `wtp` codec: build the frames a relay sends, and turn
//! a carrier message into whole frames.
//!
//! Every byte layout here comes from `wtp::frame` and `wtp::wire`; this module
//! only decides which frame carries what, which is the relay's business.

use wtp::frame::{self, Frame as WireFrame};
use wtp::wire::caps::Encoding;
use wtp::wire::hello::Hello;
use wtp::Result as WtpResult;
use wtp::{Error, Result};

/// The fixed 8-byte preface, first bytes of the stream inside the first binary
/// message (draft 01 §2.3, unchanged in v2 §2.1).
pub const PREFACE: &[u8; 8] = frame::PREFACE;

/// §12 bounds a reason at 128 bytes; cut, and never mid-character.
const MAX_REASON: usize = 128;

/// One frame borrowed out of the message it arrived in: a payload is copied
/// once, by whoever needs to own it, and never here.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: &'a [u8],
}

/// Decodes every whole frame in one carrier message. A frame split across two
/// messages is not something the relay accepts: `www` clients coalesce, never
/// fragment, and `parse_frame` reports truncation either way.
pub fn decode_message(buf: &[u8], max_frame: u32) -> Result<Vec<Frame<'_>>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let (f, used) = frame::parse_frame(&buf[offset..], max_frame as usize)?
            .ok_or_else(|| Error::protocol("truncated frame"))?;
        out.push(Frame {
            kind: f.kind,
            flags: f.flags,
            stream: f.stream,
            payload: f.payload,
        });
        offset += used;
    }
    Ok(out)
}

fn reason_bytes(reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(MAX_REASON);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.as_bytes()[..end].to_vec()
}

fn put_string(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

/// Encodes one `DATA` frame into a buffer the caller owns and recycles, so a
/// stream pays one copy per frame and no allocation.
pub fn data_into(out: &mut Vec<u8>, stream: u32, payload: &[u8], fin: bool) {
    out.clear();
    frame::put_frame(
        out,
        frame::DATA,
        if fin { frame::FIN_FLAG } else { 0 },
        stream,
        payload,
    );
}

pub fn window(stream: u32, increment: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let mut payload = Vec::with_capacity(4);
    frame::put_u32(&mut payload, increment);
    frame::put_frame(&mut out, frame::WINDOW, 0, stream, &payload);
    out
}

pub fn fin(stream: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    frame::put_frame(&mut out, frame::FIN, 0, stream, &[]);
    out
}

/// Bytes a varint spends on `value`: seven bits a byte, little-endian groups.
pub fn varint_len(mut value: u32) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// §11.1: the encoded header of a `DATAGRAM` frame carrying `payload` bytes on
/// `stream` — type and flags, the stream id varint, the length varint. What a
/// carrier's real payload limit has to pay for before any datagram fits.
pub fn datagram_overhead(stream: u32, payload: usize) -> usize {
    2 + varint_len(stream) + varint_len(payload as u32)
}

/// One whole `DATAGRAM` frame (§5.1). A zero-length payload is a real zero-length
/// datagram and is encoded, not skipped (§5.1).
pub fn datagram(stream: u32, payload: &[u8]) -> WtpResult<Vec<u8>> {
    let mut out = Vec::with_capacity(payload.len() + datagram_overhead(stream, payload.len()));
    wtp::wire::datagram::put(&mut out, stream, payload)?;
    Ok(out)
}

pub fn reset(stream: u32, code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code);
    put_string(
        &mut payload,
        &String::from_utf8_lossy(&reason_bytes(reason)),
    );
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::RESET, 0, stream, &payload);
    out
}

pub fn pong(token: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::PONG, 0, 0, token);
    out
}

pub fn error(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code);
    put_string(
        &mut payload,
        &String::from_utf8_lossy(&reason_bytes(reason)),
    );
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::ERROR, 0, 0, &payload);
    out
}

pub fn goaway(last_stream: u32, code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_varint(&mut payload, last_stream);
    frame::put_u16(&mut payload, code);
    put_string(
        &mut payload,
        &String::from_utf8_lossy(&reason_bytes(reason)),
    );
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::GOAWAY, 0, 0, &payload);
    out
}

/// §7.2: one side's half of the reattach handshake. `RESUME` and `RESUMED` share
/// a payload layout (§7.3), so they share this builder and differ only in type.
pub fn resume(entries: &[wtp::wire::resume::StreamState]) -> Result<Vec<u8>> {
    handshake(frame::RESUME, entries)
}

pub fn resumed(entries: &[wtp::wire::resume::StreamState]) -> Result<Vec<u8>> {
    handshake(frame::RESUMED, entries)
}

/// The entries of a peer's `RESUME`, once the count it names has been checked
/// against the bytes that actually arrived.
///
/// The count is the peer's to write and an entry is at least six bytes — three
/// varints, a flags byte and a `u16` code — so a count past what the payload can
/// hold is a frame that is not a table at all. It is refused here, before the
/// decoder reserves anything: a reservation sized by a wire count is an
/// allocation the peer chose, and a nine-byte frame asked for 68,719,476,720 of
/// them (posthouse#27). `wtp` bounds the same count since v1.10.1; this check is
/// the relay's own, so the relay's availability does not depend on a dependency
/// release and a future regression in the codec is a refusal here instead.
pub fn resume_entries(payload: &[u8]) -> Result<Vec<wtp::wire::resume::StreamState>> {
    /// Entry fields in their shortest encodings, plus the flags byte and the code.
    const MIN_ENTRY: usize = 6;
    let (count, used) = frame::get_varint(payload)?;
    let entries_at_most = payload.len().saturating_sub(used) / MIN_ENTRY;
    if count as usize > entries_at_most {
        return Err(Error::protocol("resume count exceeds payload"));
    }
    wtp::wire::resume::decode(payload)
}

fn handshake(kind: u8, entries: &[wtp::wire::resume::StreamState]) -> Result<Vec<u8>> {
    let payload = wtp::wire::resume::encode(entries)?;
    let mut out = Vec::new();
    frame::put_frame(&mut out, kind, 0, 0, &payload);
    Ok(out)
}

pub fn hello(h: &Hello, encoding: Encoding) -> Result<Vec<u8>> {
    let payload = wtp::wire::hello::encode(h, encoding)?;
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::HELLO, 0, 0, &payload);
    Ok(out)
}

/// The `RESET` payload a client sent, as `(code, reason)`, for the log and for
/// the stream's end state.
pub fn decode_reset(payload: &[u8]) -> (u16, String) {
    let code = u16::from_le_bytes([
        payload.first().copied().unwrap_or(0),
        payload.get(1).copied().unwrap_or(0),
    ]);
    let reason = payload
        .get(2..)
        .and_then(|rest| rest.split_first())
        .map(|(len, bytes)| {
            let len = (*len as usize).min(bytes.len());
            String::from_utf8_lossy(&bytes[..len]).into_owned()
        })
        .unwrap_or_default();
    (code, reason)
}

pub fn decode_window(payload: &[u8]) -> Result<u32> {
    let mut offset = 0usize;
    frame::get_u32(payload, &mut offset)
}

/// `RESOLVE`'s payload: a request id, a flags byte, and the name.
pub fn decode_resolve(payload: &[u8]) -> Result<(u32, String)> {
    let mut offset = 0usize;
    let id = frame::get_u32(payload, &mut offset)?;
    if offset >= payload.len() {
        return Err(Error::protocol("short resolve"));
    }
    offset += 1;
    let host = frame::get_string(payload, &mut offset)?;
    Ok((id, host))
}

/// `RESOLVED` with a status and up to eight addresses.
pub fn resolved(id: u32, status: u8, addrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u32(&mut payload, id);
    payload.push(status);
    payload.push(addrs.len().min(8) as u8);
    for (family, bytes) in addrs.iter().take(8) {
        payload.push(*family);
        frame::put_u32(&mut payload, 60);
        payload.extend_from_slice(bytes);
    }
    let mut out = Vec::new();
    frame::put_frame(&mut out, frame::RESOLVED, 0, 0, &payload);
    out
}

/// One decoded frame, for the tests that read what the relay wrote.
pub fn frames(bytes: &[u8], max_frame: u32) -> Result<Vec<WireFrame<'_>>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let (f, used) = frame::parse_frame(&bytes[offset..], max_frame as usize)?
            .ok_or_else(|| Error::protocol("truncated frame"))?;
        out.push(f);
        offset += used;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_encoded_into_a_reused_buffer_is_the_same_frame() {
        let payload = [7u8; 300];
        let mut reused = Vec::with_capacity(1024);
        data_into(&mut reused, 5, &payload, false);
        let fresh = {
            let mut out = Vec::with_capacity(payload.len() + 8);
            frame::put_frame(&mut out, frame::DATA, 0, 5, &payload);
            out
        };
        assert_eq!(
            reused, fresh,
            "the recycled buffer must hold the same frame"
        );

        // Encoding a second, shorter frame into the same buffer replaces it
        // completely rather than appending.
        data_into(&mut reused, 5, &payload[..10], true);
        let mut expected = Vec::new();
        frame::put_frame(
            &mut expected,
            frame::DATA,
            frame::FIN_FLAG,
            5,
            &payload[..10],
        );
        assert_eq!(reused, expected);
    }

    #[test]
    fn frames_decode_borrowing_the_message_they_arrived_in() {
        let mut message = Vec::new();
        frame::put_frame(&mut message, frame::DATA, 0, 1, &[1, 2, 3]);
        frame::put_frame(&mut message, frame::FIN, 0, 1, &[]);
        let frames = decode_message(&message, 65536).expect("decode");
        assert_eq!(frames.len(), 2);
        let first = &frames[0];
        let start = message.as_ptr() as usize;
        let borrowed = first.payload.as_ptr() as usize;
        assert!(
            (start..start + message.len()).contains(&borrowed),
            "a payload must be a slice of the message, not a copy"
        );
        assert_eq!(first.payload, &[1, 2, 3]);
        assert_eq!(frames[1].kind, frame::FIN);
    }
}
