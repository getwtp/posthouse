//! The number that decides whether "many users" is real: while the relay is
//! saturated, what does a fresh user's small request wait?
//!
//! The probe is a new carrier, a `HELLO` and one 1 KiB response, which is what a
//! page that has not opened a connection yet actually costs. Setup and transfer
//! are recorded separately so a tail caused by admitting a session can be told
//! from one caused by the scheduler. The saturation itself comes from separate
//! bulk processes (`run.mjs` starts them), so the probe is not queued behind its
//! own generator: a generator that measures its own backlog is the harness
//! problem this harness exists to avoid.

use std::time::{Duration, Instant};

use crate::args::Args;
use crate::conn::Factory;
use crate::modes::{Delta, Meter};
use crate::stats::Dist;

pub async fn run(args: &Args, meter: &Meter, factory: &Factory) -> Result<(), String> {
    let probes: usize = args.num("probes", 20);
    let interval = Duration::from_millis(args.num("probe-interval-ms", 100));
    let probe_bytes: u64 = args.num("probe-bytes", 1024);
    let timeout = Duration::from_secs(args.num("timeout-secs", 120));
    let open_delay = Duration::from_millis(args.num("open-delay-ms", 0));
    let host = args.or("origin-host", "127.0.0.1");
    let small_port: u16 = args.num("small-port", 9001);

    let before = meter.sample();
    let wall = Instant::now();
    let mut total = Dist::new();
    let mut setup = Dist::new();
    let mut transfer = Dist::new();
    let mut probe_failures = 0usize;
    for _ in 0..probes {
        let started = Instant::now();
        let probe = async {
            let mut conn = factory.open().await?;
            conn.handshake(timeout).await?;
            let ready = started.elapsed().as_micros() as u64;
            conn.delay_streams(open_delay);
            conn.open(&host, small_port).await?;
            let end = Instant::now() + timeout;
            let mut got = 0u64;
            let mut buf = vec![0u8; 16 * 1024];
            while got < probe_bytes {
                if Instant::now() > end {
                    return Err("probe timed out".to_string());
                }
                conn.service(Duration::from_millis(100)).await?;
                for id in conn.client().take_readable(8) {
                    loop {
                        match conn.client().read(id, &mut buf) {
                            Ok(0) => break,
                            Ok(n) => got += n as u64,
                            Err(err) if err.code == 0 => break,
                            Err(err) => return Err(format!("probe read: {err}")),
                        }
                    }
                }
            }
            let done = started.elapsed().as_micros() as u64;
            conn.close().await;
            Ok::<(u64, u64, u64), String>((ready, done - ready, done))
        }
        .await;
        match probe {
            Ok((ready, moved, done)) => {
                setup.push(ready);
                transfer.push(moved);
                total.push(done);
            }
            Err(err) => {
                probe_failures += 1;
                if probe_failures <= 5 {
                    eprintln!("probe failed: {err}");
                }
            }
        }
        tokio::time::sleep(interval).await;
    }

    let elapsed_us = wall.elapsed().as_micros().max(1) as u64;
    let delta: Delta = meter.since(&before);
    let utilization = delta
        .relay_us
        .map(|us| format!("{:.3}", us as f64 / elapsed_us as f64))
        .unwrap_or_else(|| "na".into());

    println!(
        "{} {} setup_{} transfer_{}",
        delta.line(&[
            ("mode", "probe".into()),
            ("carrier", factory.carrier.name().into()),
            ("probes", probes.to_string()),
            ("probe_failed", probe_failures.to_string()),
            ("window_us", elapsed_us.to_string()),
            ("relay_utilization", utilization),
        ]),
        total.line("us"),
        setup.line("us"),
        transfer.line("us")
    );
    Ok(())
}
