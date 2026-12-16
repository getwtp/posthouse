//! Steady state: what one KiB through the relay costs, in relay CPU and in
//! generator CPU, per carrier and at a chosen concurrency.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::args::Args;
use crate::conn::Factory;
use crate::modes::{run_session, Delta, Meter, Plan, SessionStat};
use crate::stats::Dist;

pub async fn run(args: &Args, meter: &Meter, factory: &Factory) -> Result<(), String> {
    let sessions: usize = args.num("sessions", 1).max(1);
    let streams: usize = args.num("streams", 1).max(1);
    let bytes: u64 = args.num("bytes", 64 * 1024 * 1024);
    let concurrency: usize = args.num("concurrency", 8).max(1);
    let stall: usize = args.num("stall", 0);
    let stall_bytes: u64 = args.num("stall-bytes", 8192);
    let check = !args.has("no-check");
    let timeout = Duration::from_secs(args.num("timeout-secs", 600));

    let plan = Arc::new(Plan {
        streams,
        bytes,
        stall,
        stall_bytes,
        host: args.or("origin-host", "127.0.0.1"),
        port: args.num("origin-port", 9000),
        check,
        timeout,
    });

    let before = meter.sample();
    let wall = Instant::now();
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let factory = factory.clone();
    let mut tasks = Vec::new();
    for _ in 0..sessions {
        let semaphore = Arc::clone(&semaphore);
        let factory = factory.clone();
        let plan = Arc::clone(&plan);
        tasks.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await.map_err(|err| err.to_string())?;
            let mut conn = factory.open().await?;
            conn.handshake(plan.timeout).await?;
            run_session(&mut conn, &plan).await
        }));
    }

    let mut dist = Dist::new();
    let mut total = 0u64;
    let mut failures = 0usize;
    for task in tasks {
        match task.await {
            Ok(Ok(SessionStat { bytes, elapsed_us })) => {
                dist.push(elapsed_us);
                total += bytes;
            }
            Ok(Err(err)) => {
                failures += 1;
                if failures <= 5 {
                    eprintln!("session failed: {err}");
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
    let elapsed_us = wall.elapsed().as_micros().max(1) as u64;
    let delta: Delta = meter.since(&before);

    let kib = total as f64 / 1024.0;
    let per_kib = |total_us: Option<u64>| {
        total_us
            .map(|us| format!("{:.3}", us as f64 / kib.max(1.0)))
            .unwrap_or_else(|| "na".into())
    };
    // MiB per relay-CPU-second, the same unit the published throughput table
    // uses, so the two can be compared without a conversion in the head.
    let per_cpu_second = delta
        .relay_us
        .filter(|us| *us > 0)
        .map(|us| format!("{:.1}", total as f64 / 1048576.0 / (us as f64 / 1e6)))
        .unwrap_or_else(|| "na".into());
    let mib_s = total as f64 / (1024.0 * 1024.0) / (elapsed_us as f64 / 1e6);

    println!(
        "{} {}",
        delta.line(&[
            ("mode", "bulk".into()),
            ("carrier", factory.carrier.name().into()),
            ("sessions", sessions.to_string()),
            ("ok", dist.len().to_string()),
            ("failed", failures.to_string()),
            ("streams_per_session", streams.to_string()),
            ("stall", stall.to_string()),
            ("bytes", total.to_string()),
            ("wall_us", elapsed_us.to_string()),
            ("mib_s", format!("{mib_s:.1}")),
            ("mib_per_relay_cpu_s", per_cpu_second),
            ("relay_cpu_us_per_kib", per_kib(delta.relay_us)),
            ("generator_cpu_us_per_kib", per_kib(delta.generator_us)),
            ("origin_cpu_us_per_kib", per_kib(delta.origin_us)),
        ]),
        dist.line("us")
    );
    Ok(())
}
