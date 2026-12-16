//! What one accepted connection costs: the transport handshake, the WTP
//! `HELLO` exchange, and the idle time in between if it is held open.
//!
//! `--no-hello` stops after the transport, which is how the split between
//! "accept a socket" and "admit a session" is obtained without guessing.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::args::Args;
use crate::conn::Factory;
use crate::modes::{Delta, Meter};
use crate::stats::Dist;

pub async fn run(args: &Args, meter: &Meter, factory: &Factory) -> Result<(), String> {
    let connections: usize = args.num("connections", 100);
    let concurrency: usize = args.num("concurrency", 16).max(1);
    let hold_ms: u64 = args.num("hold-ms", 0);
    let hello = !args.has("no-hello");
    let timeout = Duration::from_secs(args.num("timeout-secs", 60));

    let before = meter.sample();
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let factory = factory.clone();
    let mut tasks = Vec::new();
    for _ in 0..connections {
        let semaphore = Arc::clone(&semaphore);
        let factory = factory.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await.map_err(|err| err.to_string())?;
            let started = Instant::now();
            let mut conn = factory.open().await?;
            if hello {
                conn.handshake(timeout).await?;
            }
            let admitted = started.elapsed().as_micros() as u64;
            if hold_ms > 0 {
                tokio::time::sleep(Duration::from_millis(hold_ms)).await;
            }
            conn.close().await;
            Ok::<u64, String>(admitted)
        }));
    }

    let mut dist = Dist::new();
    let mut failures = 0usize;
    for task in tasks {
        match task.await {
            Ok(Ok(us)) => dist.push(us),
            Ok(Err(err)) => {
                failures += 1;
                if failures <= 5 {
                    eprintln!("connection failed: {err}");
                }
            }
            Err(err) => {
                failures += 1;
                if failures <= 5 {
                    eprintln!("task failed: {err}");
                }
            }
        }
    }
    // Let closed carriers leave the relay's tables before its CPU is read, so a
    // teardown is charged to the connection that caused it rather than to the
    // next run.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let delta: Delta = meter.since(&before);

    let per_conn = |total: Option<u64>| {
        total
            .map(|us| format!("{:.1}", us as f64 / dist.len().max(1) as f64))
            .unwrap_or_else(|| "na".into())
    };
    let line = delta.line(&[
        ("mode", "handshake".into()),
        ("carrier", factory.carrier.name().into()),
        ("connections", connections.to_string()),
        ("ok", dist.len().to_string()),
        ("failed", failures.to_string()),
        ("concurrency", concurrency.to_string()),
        ("hello", if hello { "1".into() } else { "0".into() }),
        ("hold_ms", hold_ms.to_string()),
        ("relay_cpu_us_per_conn", per_conn(delta.relay_us)),
        ("generator_cpu_us_per_conn", per_conn(delta.generator_us)),
        ("origin_cpu_us_per_conn", per_conn(delta.origin_us)),
    ]);
    println!("{} {}", line, dist.line("us"));
    Ok(())
}
