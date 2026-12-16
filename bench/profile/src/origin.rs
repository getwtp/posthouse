//! The origin the relay dials: the cheapest possible TCP server, so the number
//! the relay is charged for is the relay's.
//!
//! It runs as its own process. An origin inside the load generator would share
//! one CPU budget with the client, and a busy client is exactly what a single
//! big transfer looks like; the driver samples this process separately and
//! prints its cost next to the relay's.

pub const CHUNK: usize = 64 * 1024;

/// § the payload the benches already use: 64 KiB that repeats, so a reader can
/// check any offset without holding the transfer.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(131).wrapping_add(7) & 0xff) as u8)
        .collect()
}

#[derive(Clone, Copy)]
pub enum Mode {
    /// Send `bytes` then close: the steady-state bulk path.
    Stream { bytes: usize },
    /// Send `bytes` and close: the small request a probe measures.
    Small { bytes: usize },
    /// Accept and never close: a session that holds a stream open and is idle.
    Hold,
}

/// One origin, one process. Prints the port it bound so a driver can use port 0.
pub async fn serve(port: u16, mode: Mode) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("origin bind");
    let bound = listener.local_addr().expect("origin address").port();
    println!("origin listening on 127.0.0.1:{bound}");
    let payload = pattern(CHUNK);
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            continue;
        };
        let payload = payload.clone();
        tokio::spawn(async move {
            // The relay sets TCP_NODELAY on the socket it accepts; without the
            // same here every small response would pay Nagle plus a delayed
            // acknowledgement, which is a property of the kernel and not of the
            // relay.
            let _ = socket.set_nodelay(true);
            match mode {
                Mode::Stream { bytes } | Mode::Small { bytes } => {
                    use tokio::io::AsyncWriteExt;
                    let mut socket = socket;
                    let mut sent = 0;
                    while sent < bytes {
                        let take = (bytes - sent).min(CHUNK);
                        if socket.write_all(&payload[..take]).await.is_err() {
                            return;
                        }
                        sent += take;
                    }
                    let _ = socket.shutdown().await;
                }
                Mode::Hold => {
                    use tokio::io::AsyncReadExt;
                    let mut socket = socket;
                    let mut buf = [0u8; 4096];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                }
            }
        });
    }
}
