//! Frame helpers over the `wtp` codec: build the frames a relay sends, and turn
//! a carrier message into whole frames.
//!
//! Every byte layout here comes from `wtp::frame` and `wtp::wire`; this module
//! only decides which frame carries what, which is the relay's business.

use wtp::frame::{self, Frame as WireFrame};
use wtp::wire::caps::Encoding;
use wtp::wire::hello::Hello;
use wtp::{Error, Result};

/// The fixed 8-byte preface, first bytes of the stream inside the first binary
/// message (draft 01 §2.3, unchanged in v2 §2.1).
pub const PREFACE: &[u8; 8] = frame::PREFACE;

/// §12 bounds a reason at 128 bytes; cut, and never mid-character.
const MAX_REASON: usize = 128;

pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

/// Decodes every whole frame in one carrier message. A frame split across two
/// messages is not something the relay accepts: `www` clients coalesce, never
/// fragment, and `parse_frame` reports truncation either way.
pub fn decode_message(buf: &[u8], max_frame: u32) -> Result<Vec<Frame>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let (f, used) = frame::parse_frame(&buf[offset..], max_frame as usize)?
            .ok_or_else(|| Error::protocol("truncated frame"))?;
        out.push(Frame {
            kind: f.kind,
            flags: f.flags,
            stream: f.stream,
            payload: f.payload.to_vec(),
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

pub fn data(stream: u32, payload: &[u8], fin: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    frame::put_frame(
        &mut out,
        frame::DATA,
        if fin { frame::FIN_FLAG } else { 0 },
        stream,
        payload,
    );
    out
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
