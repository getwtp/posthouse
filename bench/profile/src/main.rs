//! `posthouse-loadgen`: the load generator the relay's per-user numbers are
//! measured with.
//!
//! It is a WTP peer built on the same pinned codec as the relay, so what it
//! measures is the relay and not a protocol reimplementation. Every run prints
//! one `SUMMARY` line with the relay's own CPU beside the generator's and the
//! origin's, because the earlier wall numbers in this tree were limited by the
//! harness and nobody could tell.
//!
//! ```sh
//! posthouse-loadgen --mode=handshake --carrier=ws --port=8081 --relay-pid=1234 \
//!     --connections=1000 --concurrency=32
//! posthouse-loadgen --mode=hold --sessions=1000 --streams=2 --seconds=5 \
//!     --port=8081 --relay-pid=1234 --origin-port=9000
//! posthouse-loadgen --mode=bulk --bytes=268435456 --streams=1 --port=8081 \
//!     --relay-pid=1234 --origin-port=9000
//! posthouse-loadgen --mode=tail --sessions=16 --streams=4 --bytes=67108864 \
//!     --probes=20 --small-port=9001 --port=8081 --relay-pid=1234
//! posthouse-loadgen --mode=origin --port=9000 --bytes=268435456
//! ```

mod args;
mod conn;
mod modes;
mod origin;
mod procs;
mod stats;
mod ws;
mod wt;

use std::time::Duration;

use args::Args;
use conn::{Carrier, Factory};
use modes::Meter;

fn main() {
    let args = Args::new();
    let mode = args.or("mode", "");
    let threads: usize = args.num("threads", 0);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if threads > 0 {
        builder.worker_threads(threads);
    }
    let runtime = builder.build().expect("runtime");
    runtime.block_on(async move {
        match mode.as_str() {
            "origin" => {
                let port: u16 = args.num("port", 0);
                let mode = if args.has("hold") {
                    origin::Mode::Hold
                } else {
                    let bytes: usize = args.num("bytes", 64 * 1024 * 1024);
                    if args.has("small") {
                        origin::Mode::Small { bytes }
                    } else {
                        origin::Mode::Stream { bytes }
                    }
                };
                origin::serve(port, mode).await;
            }
            "handshake" | "hold" | "bulk" | "probe" => {
                let factory = match factory(&args) {
                    Ok(factory) => factory,
                    Err(err) => {
                        eprintln!("{err}");
                        std::process::exit(2);
                    }
                };
                let meter = Meter {
                    clk_tck: args.num("clk-tck", procs::CLK_TCK),
                    relay: args.num::<u32>("relay-pid", 0).into_option(),
                    origin: args.num::<u32>("origin-pid", 0).into_option(),
                };
                println!(
                    "loadgen mode={mode} carrier={} pid={} relay_pid={}",
                    factory.carrier.name(),
                    std::process::id(),
                    meter
                        .relay
                        .map(|pid| pid.to_string())
                        .unwrap_or_else(|| "na".into())
                );
                let result = match mode.as_str() {
                    "handshake" => modes::handshake::run(&args, &meter, &factory).await,
                    "hold" => modes::hold::run(&args, &meter, &factory).await,
                    "bulk" => modes::bulk::run(&args, &meter, &factory).await,
                    _ => modes::probe::run(&args, &meter, &factory).await,
                };
                if let Err(err) = result {
                    eprintln!("{mode} failed: {err}");
                    std::process::exit(1);
                }
                // The runtime's workers must not outlive the summary: a pending
                // carrier teardown would otherwise count as someone else's CPU.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => {
                eprintln!("unknown --mode={other}; one of origin, handshake, hold, bulk, probe");
                std::process::exit(2);
            }
        }
        if mode != "origin" {
            std::process::exit(0);
        }
    });
}

fn factory(args: &Args) -> Result<Factory, String> {
    let carrier = match args.or("carrier", "ws").as_str() {
        "ws" | "websocket" => Carrier::Ws,
        "wt" | "webtransport" => Carrier::Wt,
        other => return Err(format!("unknown --carrier={other}; ws or wt")),
    };
    let port: u16 = args.num("port", 8081);
    let ws_url = args.or("ws-url", &format!("ws://127.0.0.1:{port}"));
    let wt_port: u16 = args.num("wt-port", 4433);
    let wt_url = args.or("wt-url", &format!("https://127.0.0.1:{wt_port}"));
    let digest_text = args.get("cert-hash");
    let digest = match carrier {
        Carrier::Ws => None,
        Carrier::Wt => {
            let text = digest_text.ok_or("--cert-hash=… is required for --carrier=wt")?;
            Some(
                wtransport::tls::Sha256Digest::from_str_fmt(
                    &text,
                    wtransport::tls::Sha256DigestFmt::DottedHex,
                )
                .map_err(|err| format!("--cert-hash: {err:?}"))?,
            )
        }
    };
    let endpoint = match digest.clone() {
        Some(digest) => Some(std::sync::Arc::new(wt::endpoint(digest)?)),
        None => None,
    };
    Ok(Factory {
        carrier,
        ws_url,
        wt_url,
        endpoint,
    })
}

trait IntoOption {
    fn into_option(self) -> Option<u32>;
}

impl IntoOption for u32 {
    fn into_option(self) -> Option<u32> {
        if self == 0 {
            None
        } else {
            Some(self)
        }
    }
}
