//! IPv4-only apps on grund's IPv6 private network (grund-docs
//! design/network.md §6.6): many images listen on `0.0.0.0` only (nginx's
//! default, among others), which an IPv6 address never reaches. For such a
//! replica the agent listens on `[replica address]:port` inside the
//! replica's own network namespace and relays each connection to
//! `127.0.0.1:port` there, so the app is reachable by name and address, as
//! one listening on `[::]` is.
//!
//! A port is forwarded only when nothing holds it on IPv6: binding the
//! replica's own address fails while the app listens on `[::]`, and then
//! the app answers for itself. Binding a specific IPv6 address never
//! collides with an IPv4 listener. The app sees its clients as `127.0.0.1`,
//! as behind any proxy. The forward lives as long as the replica's network
//! (`apps` detaches it with the replica).

use std::{
    net::{Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use tokio::task::JoinHandle;

/// How long the relay's connection to the app inside the namespace may
/// take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the forward waits after a refused accept, such as one the
/// process's descriptor limit refused, before it accepts again.
pub const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// One forwarded port of one replica; dropping it stops listening and
/// closes every connection it relays, both sides.
#[derive(Debug)]
pub struct Forward {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for Forward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Why a port was not forwarded.
#[derive(Debug, PartialEq, Eq)]
pub enum NotForwarded {
    /// Something already listens on the port over IPv6: the app itself.
    Taken,
    /// The namespace or the socket refused, with why.
    Failed(String),
}

/// Listens on `[address]:port` inside the namespace at `netns` and relays
/// each connection to `127.0.0.1:port` there.
pub async fn start(netns: PathBuf, address: Ipv6Addr, port: u16) -> Result<Forward, NotForwarded> {
    let bind_in = netns.clone();
    let listener = tokio::task::spawn_blocking(move || {
        std::thread::scope(|scope| {
            scope
                .spawn(move || -> std::io::Result<std::net::TcpListener> {
                    grund_net::netns::enter(&bind_in)?;
                    let listener = std::net::TcpListener::bind(SocketAddr::from((address, port)))?;
                    listener.set_nonblocking(true)?;
                    Ok(listener)
                })
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("the bind thread panicked")))
        })
    })
    .await
    .map_err(|e| NotForwarded::Failed(e.to_string()))?
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => NotForwarded::Taken,
        _ => NotForwarded::Failed(e.to_string()),
    })?;
    let listener = tokio::net::TcpListener::from_std(listener)
        .map_err(|e| NotForwarded::Failed(e.to_string()))?;
    let task = tokio::spawn(relay(listener, move || {
        crate::probe::connect(netns.clone(), port, CONNECT_TIMEOUT)
    }));
    Ok(Forward { port, task })
}

async fn relay<C, F>(listener: tokio::net::TcpListener, connect: C)
where
    C: Fn() -> F,
    F: Future<Output = std::io::Result<tokio::net::TcpStream>> + Send + 'static,
{
    let mut relays = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((mut client, _)) = accepted else {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                };
                let app = connect();
                relays.spawn(async move {
                    let Ok(mut app) = app.await else {
                        return;
                    };
                    let _ = client.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut app).await;
                });
            }
            Some(_) = relays.join_next(), if !relays.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn open_sockets(tuples: &[(u16, u16)]) -> usize {
        let open: HashSet<String> = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .map(|link| link.to_string_lossy().into_owned())
            .collect();
        let port =
            |field: &str| u16::from_str_radix(field.rsplit(':').next().unwrap(), 16).unwrap();
        std::fs::read_to_string("/proc/self/net/tcp")
            .unwrap()
            .lines()
            .skip(1)
            .filter(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                tuples.contains(&(port(fields[1]), port(fields[2])))
                    && open.contains(&format!("socket:[{}]", fields[9]))
            })
            .count()
    }

    #[tokio::test]
    async fn dropping_a_forward_closes_the_connections_it_relays_even_when_peers_stay_open() {
        let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_address = app.local_addr().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forward_address = listener.local_addr().unwrap();
        let forward = Forward {
            port: forward_address.port(),
            task: tokio::spawn(relay(listener, move || {
                tokio::net::TcpStream::connect(app_address)
            })),
        };
        let mut peers = Vec::new();
        let mut relayed = Vec::new();
        for _ in 0..32 {
            let mut client = tokio::net::TcpStream::connect(forward_address)
                .await
                .unwrap();
            client.write_all(b"x").await.unwrap();
            let (mut served, relay_side) = app.accept().await.unwrap();
            let mut byte = [0; 1];
            served.read_exact(&mut byte).await.unwrap();
            relayed.push((forward_address.port(), client.local_addr().unwrap().port()));
            relayed.push((relay_side.port(), app_address.port()));
            peers.push((client, served));
        }
        assert_eq!(open_sockets(&relayed), relayed.len());
        drop(forward);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while open_sockets(&relayed) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            open_sockets(&relayed),
            0,
            "relayed sockets outlived the forward"
        );
        assert_eq!(peers.len(), 32);
    }
}
