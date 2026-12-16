//! What a connected-but-idle session costs in memory, and what it costs per
//! second to keep. This is the number a public endpoint multiplies by its user
//! count, so it is measured at 100, 1000 and 5000 sessions rather than read off
//! a config constant.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::args::Args;
use crate::conn::{Conn, Factory};
use crate::modes::Meter;

pub async fn run(args: &Args, meter: &Meter, factory: &Factory) -> Result<(), String> {
    let sessions: usize = args.num("sessions", 100);
    let streams: usize = args.num("streams", 1);
    let seconds: u64 = args.num("seconds", 5);
    let concurrency: usize = args.num("concurrency", 64).max(1);
    let host = args.or("origin-host", "127.0.0.1");
    let port: u16 = args.num("origin-port", 9000);
    let timeout = Duration::from_secs(args.num("timeout-secs", 60));

    // Let the relay reach its own steady state before its baseline is read:
    // thread stacks and the first arenas are not per-user cost.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let baseline_rss = meter.relay_rss();
    let before_open = meter.sample();

    let semaphore = Arc::new(Semaphore::new(concurrency));
    let factory = factory.clone();
    let host = host.clone();
    let mut tasks = Vec::new();
    for _ in 0..sessions {
        let semaphore = Arc::clone(&semaphore);
        let factory = factory.clone();
        let host = host.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await.map_err(|err| err.to_string())?;
            let mut conn = factory.open().await?;
            conn.handshake(timeout).await?;
            for _ in 0..streams {
                conn.open(&host, port).await?;
            }
            // Flush every CONNECT so the relay holds the stream, not the frame.
            for _ in 0..4 {
                conn.service(Duration::from_millis(10)).await?;
            }
            Ok::<Conn, String>(conn)
        }));
    }

    let mut live: Vec<Conn> = Vec::new();
    let mut failures = 0usize;
    for task in tasks {
        match task.await {
            Ok(Ok(conn)) => live.push(conn),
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
    tokio::time::sleep(Duration::from_millis(500)).await;
    let opened_rss = meter.relay_rss();
    let open_cost = meter.since(&before_open);

    let hold_before = meter.sample();
    let started = Instant::now();
    let mut peak_rss = opened_rss;
    while started.elapsed() < Duration::from_secs(seconds) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Some(rss) = meter.relay_rss() {
            peak_rss = Some(peak_rss.map_or(rss, |peak| peak.max(rss)));
        }
    }
    let hold_cost = meter.since(&hold_before);

    // What the relay gives back when every session closes: freed memory that
    // the allocator keeps is still memory a public endpoint has to buy, so it is
    // reported rather than assumed away.
    let opened = live.len();
    drop(live);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let rss_after_close = meter.relay_rss();

    let per = |total: Option<u64>, count: usize, base: Option<u64>| match (total, base) {
        (Some(total), Some(base)) if count > 0 => {
            format!("{:.0}", total.saturating_sub(base) as f64 / count as f64)
        }
        _ => "na".into(),
    };
    let per_session = per(opened_rss, opened, baseline_rss);
    // The marginal cost of one stream is the difference between a session with
    // no streams and one with `streams`, so measure both when the driver asks.
    let per_stream = if streams > 1 {
        per(opened_rss, opened * (streams - 1), baseline_rss)
    } else {
        "na".into()
    };
    let idle_per_session_sec = hold_cost
        .relay_us
        .map(|us| {
            format!(
                "{:.2}",
                us as f64 / opened.max(1) as f64 / seconds.max(1) as f64
            )
        })
        .unwrap_or_else(|| "na".into());

    println!(
        "{}",
        hold_cost.line(&[
            ("mode", "hold".into()),
            ("carrier", factory.carrier.name().into()),
            ("sessions", sessions.to_string()),
            ("live", opened.to_string()),
            ("failed", failures.to_string()),
            ("streams_per_session", streams.to_string()),
            ("seconds", seconds.to_string()),
            (
                "rss_baseline_bytes",
                baseline_rss
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "na".into())
            ),
            (
                "rss_opened_bytes",
                opened_rss
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "na".into())
            ),
            (
                "rss_peak_bytes",
                peak_rss
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "na".into())
            ),
            (
                "rss_after_close_bytes",
                rss_after_close
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "na".into())
            ),
            ("rss_per_session_bytes", per_session),
            ("rss_per_stream_bytes", per_stream),
            (
                "open_relay_cpu_us_per_session",
                open_cost
                    .relay_us
                    .map(|us| format!("{:.1}", us as f64 / opened.max(1) as f64))
                    .unwrap_or_else(|| "na".into())
            ),
            ("idle_relay_cpu_us_per_session_sec", idle_per_session_sec),
        ])
    );
    Ok(())
}
