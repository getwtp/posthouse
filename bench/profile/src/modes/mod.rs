//! The four questions the brief asks: what a connection costs, what a byte
//! costs, what a session costs while it is idle, and what a small request waits
//! for behind bulk traffic.

pub mod bulk;
pub mod handshake;
pub mod hold;
pub mod probe;

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use wtp::StreamId;

use crate::conn::Conn;
use crate::origin::{self, CHUNK};
use crate::procs;

pub fn pattern() -> &'static [u8] {
    static PATTERN: OnceLock<Vec<u8>> = OnceLock::new();
    PATTERN.get_or_init(|| origin::pattern(CHUNK))
}

fn matches(payload: &[u8], at: u64) -> bool {
    let mut read = 0;
    let mut pos = (at % CHUNK as u64) as usize;
    while read < payload.len() {
        let take = (CHUNK - pos).min(payload.len() - read);
        if payload[read..read + take] != pattern()[pos..pos + take] {
            return false;
        }
        read += take;
        pos = 0;
    }
    true
}

/// The cost being charged: the relay, and the two processes the harness spends
/// on its own account. Every number the relay reports travels with these beside
/// it, because a generator that is also the bottleneck is what made the wall
/// numbers untrustworthy in the first place.
pub struct Meter {
    pub clk_tck: u64,
    pub relay: Option<u32>,
    pub origin: Option<u32>,
}

pub struct Cost {
    relay_ticks: Option<u64>,
    self_ticks: Option<u64>,
    origin_ticks: Option<u64>,
}

impl Meter {
    pub fn sample(&self) -> Cost {
        Cost {
            relay_ticks: self.relay.and_then(procs::cpu_ticks),
            self_ticks: procs::cpu_ticks(std::process::id()),
            origin_ticks: self.origin.and_then(procs::cpu_ticks),
        }
    }

    pub fn since(&self, before: &Cost) -> Delta {
        let us = |after: Option<u64>, before: Option<u64>| {
            after
                .zip(before)
                .map(|(a, b)| procs::ticks_to_us(a.saturating_sub(b), self.clk_tck))
        };
        let after = self.sample();
        Delta {
            relay_us: us(after.relay_ticks, before.relay_ticks),
            generator_us: us(after.self_ticks, before.self_ticks),
            origin_us: us(after.origin_ticks, before.origin_ticks),
        }
    }

    pub fn relay_rss(&self) -> Option<u64> {
        self.relay.and_then(procs::rss_bytes)
    }
}

pub struct Delta {
    pub relay_us: Option<u64>,
    pub generator_us: Option<u64>,
    pub origin_us: Option<u64>,
}

impl Delta {
    /// One SUMMARY line: `k=v` in a fixed order, so a driver can append the
    /// host, the thread count and the CPU pinning without rewriting a table.
    pub fn line(&self, fields: &[(&str, String)]) -> String {
        let mut out = String::from("SUMMARY");
        for (key, value) in fields {
            let value = value.replace(' ', "_");
            out.push_str(&format!(" {key}={value}"));
        }
        let or_na = |v: Option<u64>| v.map(|v| v.to_string()).unwrap_or_else(|| "na".into());
        out.push_str(&format!(
            " relay_cpu_us={} generator_cpu_us={} origin_cpu_us={}",
            or_na(self.relay_us),
            or_na(self.generator_us),
            or_na(self.origin_us)
        ));
        out
    }
}

/// What one session moves in a bulk or tail run.
pub struct Plan {
    pub streams: usize,
    pub bytes: u64,
    /// Streams that read this many bytes and then stop reading for good: the
    /// neighbour the coupling question is about.
    pub stall: usize,
    pub stall_bytes: u64,
    pub host: String,
    pub port: u16,
    pub check: bool,
    pub timeout: Duration,
}

pub struct SessionStat {
    pub bytes: u64,
    pub elapsed_us: u64,
}

struct StreamState {
    target: u64,
    got: u64,
}

/// Opens the session's streams, reads every one of them to its target and
/// checks what arrived. A stream that reaches a `stall_bytes` target simply
/// stops being read; its window fills, its writer parks, and everything else
/// must keep going.
pub async fn run_session(conn: &mut Conn, plan: &Plan) -> Result<SessionStat, String> {
    let started = Instant::now();
    let deadline = started + plan.timeout;
    let mut ids: Vec<StreamId> = Vec::new();
    for _ in 0..plan.streams {
        ids.push(conn.open(&plan.host, plan.port).await?);
    }
    let mut stalled: Vec<StreamId> = Vec::new();
    for _ in 0..plan.stall {
        stalled.push(conn.open(&plan.host, plan.port).await?);
    }
    let mut state: HashMap<StreamId, StreamState> = HashMap::new();
    for id in ids {
        state.insert(
            id,
            StreamState {
                target: plan.bytes,
                got: 0,
            },
        );
    }
    for id in stalled {
        state.insert(
            id,
            StreamState {
                target: plan.stall_bytes,
                got: 0,
            },
        );
    }
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    while state.values().any(|entry| entry.got < entry.target) {
        if Instant::now() > deadline {
            return Err(format!("session timed out with {} bytes read", total));
        }
        conn.service(Duration::from_millis(100)).await?;
        for id in conn.client().take_readable(64) {
            let Some(entry) = state.get_mut(&id) else {
                continue;
            };
            if entry.got >= entry.target {
                continue;
            }
            loop {
                match conn.client().read(id, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if plan.check && !matches(&buf[..n], entry.got) {
                            let bad = (0..n)
                                .find(|i| {
                                    let at = (entry.got + *i as u64) % CHUNK as u64;
                                    buf[*i] != pattern()[at as usize]
                                })
                                .unwrap_or(0);
                            let from = bad.saturating_sub(4);
                            let hex: String = buf[from..(bad + 12).min(n)]
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            return Err(format!(
                                "stream {id}: bytes differ at {} (n={n} around={hex})",
                                entry.got + bad as u64
                            ));
                        }
                        let take = ((entry.target - entry.got) as usize).min(n);
                        entry.got += take as u64;
                        total += take as u64;
                        if take < n || entry.got >= entry.target {
                            break;
                        }
                    }
                    Err(err) if err.code == 0 => break,
                    Err(err) => return Err(format!("read {id}: {err}")),
                }
            }
        }
    }
    Ok(SessionStat {
        bytes: total,
        elapsed_us: started.elapsed().as_micros() as u64,
    })
}
