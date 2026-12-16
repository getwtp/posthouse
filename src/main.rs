//! `relayd [--port=N] [--host=ADDR] [--allow-private] [--ports=443,80|any] …`
//!
//! The listener prints the address it bound, so a harness can start it on port 0
//! and read the real number back.

use std::net::SocketAddr;
use std::time::Duration;

use relayd::{Config, Server};
use tokio::net::TcpListener;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| -> Option<String> {
        args.iter()
            .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
    };
    let has = |name: &str| args.iter().any(|a| a == &format!("--{name}"));

    let mut cfg = Config::default();
    if has("allow-private") {
        cfg.allow_private = true;
    }
    if let Some(ports) = flag("ports") {
        cfg.allow_ports = if ports == "any" {
            None
        } else {
            Some(ports.split(',').filter_map(|p| p.parse().ok()).collect())
        };
    }
    if let Some(value) = flag("max-streams").and_then(|v| v.parse().ok()) {
        cfg.max_streams = value;
    }
    if let Some(value) = flag("idle-ms").and_then(|v| v.parse().ok()) {
        cfg.idle_timeout = Duration::from_millis(value);
    }
    if let Some(value) = flag("grace-ms").and_then(|v| v.parse().ok()) {
        cfg.session_grace = Duration::from_millis(value);
    }
    if let Some(value) = flag("max-conn-per-ip").and_then(|v| v.parse().ok()) {
        cfg.max_connections_per_ip = value;
    }
    let port: u16 = flag("port").and_then(|v| v.parse().ok()).unwrap_or(8081);
    let host = flag("host").unwrap_or_else(|| "127.0.0.1".to_string());
    let threads: usize = flag("threads").and_then(|v| v.parse().ok()).unwrap_or(0);

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if threads > 0 {
        builder.worker_threads(threads);
    }
    let runtime = builder.build().expect("runtime");

    runtime.block_on(async move {
        let addr: SocketAddr = format!("{host}:{port}").parse().expect("address");
        let listener = TcpListener::bind(addr).await.expect("bind");
        let bound = listener.local_addr().expect("local address");
        println!("relayd listening on {bound}");
        println!(
            "relayd policy ports={} private={} max_streams={} idle_ms={}",
            match &cfg.allow_ports {
                None => "any".to_string(),
                Some(ports) => ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            },
            cfg.allow_private,
            cfg.max_streams,
            cfg.idle_timeout.as_millis()
        );
        use std::io::Write;
        std::io::stdout().flush().ok();
        Server::new(cfg).serve(listener).await;
    });
}
