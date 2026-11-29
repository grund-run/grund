//! A replica's way to the internet (grund-docs design/network.md §6.1): its
//! IPv4 traffic, and IPv6 outside the private network, ends in a userspace
//! TCP/UDP stack in the agent (smoltcp, through [netstack_smoltcp]), and each
//! flow is carried on an ordinary socket the agent opens on the host.
//!
//! Nothing is routed or translated by the host kernel: the host's packets
//! are its own, sent from the agent, so they leave through the OUTPUT hook
//! and never FORWARD. A firewall that drops forwarded traffic, as Docker's
//! `FORWARD` chain does with policy drop, does not touch them, and the host
//! needs no `ip_forward`, masquerade or nftables of grund's.
//!
//! What is carried: TCP and UDP. ICMP is not (a replica cannot ping the
//! internet), nor other protocols. A replica never reaches the host's
//! loopback, link-local addresses (a cloud host's metadata service), or
//! multicast and broadcast through it ([`allowed`]); its private network
//! traffic never comes here, the mesh carries it.
//!
//! [`Egress`] is the seam: a kernel fast path, where the host's firewall
//! forwards, can take a replica's packets instead of [`Userspace`].

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::{io::AsyncWriteExt, sync::mpsc, task::JoinHandle};

use crate::tun::{MTU, Tun};

/// How long a flow's host socket may take to connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a UDP flow lives without a datagram either way.
pub const UDP_IDLE: Duration = Duration::from_secs(60);

/// Packets from a replica waiting for the stack; past it, the newest are
/// dropped, as a full queue drops.
pub const QUEUE: usize = 1024;

/// Takes a replica's packets bound outside the private network.
pub trait Egress: Send + Sync + fmt::Debug {
    /// One packet the replica sent, IPv4 or IPv6, whole.
    fn send(&self, packet: &[u8]);
    /// What it has carried so far.
    fn counters(&self) -> EgressCounters;
}

/// What an [`Egress`] has done since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct EgressCounters {
    pub tcp_flows: u64,
    pub udp_flows: u64,
    pub refused: u64,
    pub failed: u64,
    pub dropped: u64,
}

#[derive(Debug, Default)]
struct Counts {
    tcp_flows: AtomicU64,
    udp_flows: AtomicU64,
    refused: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
}

/// Whether a replica may reach `addr` on the internet: not loopback,
/// unspecified, link-local, multicast or broadcast, nor an address of the
/// private network (`fd00::/8` is grund's, the mesh carries it).
pub fn allowed(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.octets()[0] == 0)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return allowed(IpAddr::V4(v4));
            }
            let first = a.segments()[0];
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (first & 0xffc0) == 0xfe80
                || (first & 0xff00) == 0xfd00)
        }
    }
}

/// The userspace stack: smoltcp terminates the replica's TCP flows, its UDP
/// datagrams are matched to flows here, and each flow gets a host socket.
pub struct Userspace {
    packets: mpsc::Sender<Vec<u8>>,
    counts: Arc<Counts>,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for Userspace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Userspace").finish_non_exhaustive()
    }
}

impl Drop for Userspace {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Bytes each direction of a TCP flow may have buffered in the stack; with
/// smoltcp's window scaling this is the flow's receive window.
pub const TCP_BUFFER: u32 = 512 * 1024;

type UdpMessage = (Vec<u8>, SocketAddr, SocketAddr);

type TcpFlow = (SocketAddr, SocketAddr);
type TcpHosts = Arc<Mutex<HashMap<TcpFlow, tokio::net::TcpStream>>>;

fn initial_syn(packet: &[u8]) -> Option<TcpFlow> {
    use netstack_smoltcp::smoltcp::wire::{
        IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket,
    };
    let (source, destination, payload) = match IpVersion::of_packet(packet).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddr::V4(ip.src_addr()),
                IpAddr::V4(ip.dst_addr()),
                &packet[usize::from(ip.header_len())..usize::from(ip.total_len())],
            )
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddr::V6(ip.src_addr()),
                IpAddr::V6(ip.dst_addr()),
                &packet[40..40 + usize::from(ip.payload_len())],
            )
        }
    };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    (tcp.syn() && !tcp.ack()).then(|| {
        (
            SocketAddr::new(source, tcp.src_port()),
            SocketAddr::new(destination, tcp.dst_port()),
        )
    })
}

async fn feed_stack(
    mut packets: mpsc::Receiver<Vec<u8>>,
    mut stack: impl futures::Sink<Vec<u8>, Error = std::io::Error> + Unpin,
    hosts: TcpHosts,
    mut finished: mpsc::Receiver<TcpFlow>,
    counts: Arc<Counts>,
) {
    use futures::SinkExt;
    let mut active = HashSet::new();
    let mut connecting = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            packet = packets.recv() => {
                let Some(packet) = packet else { return };
                if let Some(flow) = initial_syn(&packet) {
                    if !allowed(flow.1.ip()) {
                        counts.refused.fetch_add(1, Relaxed);
                        continue;
                    }
                    if active.contains(&flow) {
                        continue;
                    }
                    if connecting.len() >= QUEUE {
                        counts.dropped.fetch_add(1, Relaxed);
                        continue;
                    }
                    active.insert(flow);
                    connecting.spawn(async move {
                        let host = tokio::time::timeout(
                            CONNECT_TIMEOUT,
                            tokio::net::TcpStream::connect(flow.1),
                        ).await;
                        (flow, packet, host)
                    });
                } else if stack.send(packet).await.is_err() {
                    return;
                }
            }
            Some(Ok((flow, packet, host))) = connecting.join_next(), if !connecting.is_empty() => {
                match host {
                    Ok(Ok(host)) => {
                        hosts.lock().expect("TCP hosts lock").insert(flow, host);
                        if stack.send(packet).await.is_err() {
                            return;
                        }
                    }
                    _ => {
                        active.remove(&flow);
                        counts.failed.fetch_add(1, Relaxed);
                    }
                }
            }
            Some(flow) = finished.recv() => {
                active.remove(&flow);
            }
        }
    }
}

impl Userspace {
    /// Starts a stack whose packets back to the replica are written to
    /// `tun`, the replica's own device.
    pub fn start(tun: Arc<Tun>) -> Self {
        use futures::{SinkExt, StreamExt};
        let (packets, from_replica) = mpsc::channel::<Vec<u8>>(QUEUE);
        let counts = Arc::new(Counts::default());
        let built = netstack_smoltcp::StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .enable_icmp(false)
            .mtu(usize::from(MTU))
            .stack_buffer_size(QUEUE)
            .tcp_buffer_size(QUEUE)
            .udp_buffer_size(QUEUE)
            .tcp_recv_buffer_size(TCP_BUFFER)
            .tcp_send_buffer_size(TCP_BUFFER)
            .build();
        let mut tasks = Vec::new();
        let (stack, runner, udp, listener) = match built {
            Ok(built) => built,
            Err(error) => {
                tracing::error!(%error, "egress: the userspace stack did not start");
                return Self {
                    packets,
                    counts,
                    tasks,
                };
            }
        };
        if let Some(runner) = runner {
            tasks.push(tokio::spawn(async move {
                let _ = runner.await;
            }));
        }
        let (into_stack, mut out_of_stack) = stack.split();
        let hosts = TcpHosts::default();
        let (finished_tx, finished_rx) = mpsc::channel(QUEUE);
        tasks.push(tokio::spawn(feed_stack(
            from_replica,
            into_stack,
            hosts.clone(),
            finished_rx,
            counts.clone(),
        )));
        tasks.push(tokio::spawn(async move {
            while let Some(packet) = out_of_stack.next().await {
                if let Ok(packet) = packet {
                    let _ = tun.write(&packet).await;
                }
            }
        }));
        if let Some(mut listener) = listener {
            let flows = counts.clone();
            tasks.push(tokio::spawn(async move {
                let mut carried = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        next = listener.next() => {
                            let Some((stream, replica, destination)) = next else {
                                break;
                            };
                            let flow = (replica, destination);
                            let host = hosts.lock().expect("TCP hosts lock").remove(&flow);
                            if let Some(host) = host {
                                let flows = flows.clone();
                                let finished = finished_tx.clone();
                                carried.spawn(async move {
                                    carry_tcp(stream, host, flows).await;
                                    let _ = finished.send(flow).await;
                                });
                            }
                        }
                        Some(_) = carried.join_next(), if !carried.is_empty() => {}
                    }
                }
                while carried.join_next().await.is_some() {}
            }));
        }
        if let Some(udp) = udp {
            let (mut datagrams, mut replies) = udp.split();
            let (reply_tx, mut reply_rx) = mpsc::channel::<UdpMessage>(QUEUE);
            tasks.push(tokio::spawn(async move {
                while let Some(message) = reply_rx.recv().await {
                    if replies.send(message).await.is_err() {
                        return;
                    }
                }
            }));
            let flows = counts.clone();
            tasks.push(tokio::spawn(async move {
                let mut open: std::collections::HashMap<
                    (SocketAddr, SocketAddr),
                    mpsc::Sender<Vec<u8>>,
                > = Default::default();
                let mut carried = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        next = datagrams.next() => {
                            let Some((payload, replica, destination)) = next else {
                                break;
                            };
                            open.retain(|_, flow| !flow.is_closed());
                            if let Some(flow) = open.get(&(replica, destination)) {
                                let _ = flow.try_send(payload);
                                continue;
                            }
                            if !allowed(destination.ip()) {
                                flows.refused.fetch_add(1, Relaxed);
                                continue;
                            }
                            let (flow_tx, flow_rx) = mpsc::channel(QUEUE);
                            let _ = flow_tx.try_send(payload);
                            open.insert((replica, destination), flow_tx);
                            carried.spawn(carry_udp(
                                flow_rx,
                                replica,
                                destination,
                                reply_tx.clone(),
                                flows.clone(),
                            ));
                        }
                        Some(_) = carried.join_next(), if !carried.is_empty() => {}
                    }
                }
                while carried.join_next().await.is_some() {}
            }));
        }
        Self {
            packets,
            counts,
            tasks,
        }
    }
}

impl Egress for Userspace {
    fn send(&self, packet: &[u8]) {
        if self.packets.try_send(packet.to_vec()).is_err() {
            self.counts.dropped.fetch_add(1, Relaxed);
        }
    }

    fn counters(&self) -> EgressCounters {
        let c = &self.counts;
        EgressCounters {
            tcp_flows: c.tcp_flows.load(Relaxed),
            udp_flows: c.udp_flows.load(Relaxed),
            refused: c.refused.load(Relaxed),
            failed: c.failed.load(Relaxed),
            dropped: c.dropped.load(Relaxed),
        }
    }
}

async fn carry_tcp(
    mut stream: netstack_smoltcp::TcpStream,
    mut host: tokio::net::TcpStream,
    counts: Arc<Counts>,
) {
    counts.tcp_flows.fetch_add(1, Relaxed);
    let _ = host.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut host).await;
    let _ = host.shutdown().await;
    let _ = stream.shutdown().await;
}

async fn carry_udp(
    mut from_replica: mpsc::Receiver<Vec<u8>>,
    replica: SocketAddr,
    destination: SocketAddr,
    replies: mpsc::Sender<UdpMessage>,
    counts: Arc<Counts>,
) {
    counts.udp_flows.fetch_add(1, Relaxed);
    let bind: SocketAddr = if destination.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else {
        counts.failed.fetch_add(1, Relaxed);
        return;
    };
    if socket.connect(destination).await.is_err() {
        counts.failed.fetch_add(1, Relaxed);
        return;
    }
    let mut from_host = vec![0u8; 65_536];
    loop {
        tokio::select! {
            datagram = tokio::time::timeout(UDP_IDLE, from_replica.recv()) => match datagram {
                Ok(Some(datagram)) => {
                    let _ = socket.send(&datagram).await;
                }
                _ => return,
            },
            received = socket.recv(&mut from_host) => match received {
                Ok(n) => {
                    if replies.send((from_host[..n].to_vec(), destination, replica)).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn(destination: SocketAddr, source_port: u16) -> Vec<u8> {
        segment(destination, source_port, 1, None)
    }

    fn segment(
        destination: SocketAddr,
        source_port: u16,
        sequence: u32,
        acknowledge: Option<u32>,
    ) -> Vec<u8> {
        use netstack_smoltcp::smoltcp::wire::{
            IpAddress, IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber,
        };
        let IpAddr::V4(destination_ip) = destination.ip() else {
            panic!("IPv4 test endpoint")
        };
        let source_ip = crate::tun::REPLICA_IPV4;
        let mut bytes = vec![0u8; 40];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..20]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(source_ip);
        ip.set_dst_addr(destination_ip);
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[20..]);
        tcp.set_src_port(source_port);
        tcp.set_dst_port(destination.port());
        tcp.set_seq_number(TcpSeqNumber(sequence as i32));
        tcp.set_header_len(20);
        match acknowledge {
            None => tcp.set_syn(true),
            Some(number) => {
                tcp.set_ack(true);
                tcp.set_ack_number(TcpSeqNumber(number as i32));
            }
        }
        tcp.set_window_len(65535);
        tcp.fill_checksum(
            &IpAddress::Ipv4(source_ip),
            &IpAddress::Ipv4(destination_ip),
        );
        bytes
    }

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
    async fn stopping_a_replicas_stack_closes_the_host_sockets_of_its_open_flows() {
        use std::os::fd::OwnedFd;

        use netstack_smoltcp::smoltcp::wire::{Ipv4Packet, TcpPacket};
        let route = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        route.connect("192.0.2.1:9").unwrap();
        let local_ip = route.local_addr().unwrap().ip();
        let upstream = tokio::net::TcpListener::bind((local_ip, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let replica = tokio::net::UnixDatagram::from_std(theirs).unwrap();
        let tun = Arc::new(Tun::from_file(OwnedFd::from(ours).into()).unwrap());
        let egress = Userspace::start(tun);
        let mut served = Vec::new();
        let mut hosts = Vec::new();
        for port in 41000..41008 {
            egress.send(&syn(upstream_address, port));
            let (upstream_side, host) =
                tokio::time::timeout(Duration::from_secs(2), upstream.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let sequence = loop {
                let mut reply = [0u8; 2048];
                let n = tokio::time::timeout(Duration::from_secs(2), replica.recv(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                let ip = Ipv4Packet::new_checked(&reply[..n]).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                if tcp.syn() && tcp.ack() && tcp.dst_port() == port {
                    break tcp.seq_number().0 as u32;
                }
            };
            egress.send(&segment(
                upstream_address,
                port,
                2,
                Some(sequence.wrapping_add(1)),
            ));
            hosts.push((host.port(), upstream_address.port()));
            served.push(upstream_side);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while egress.counters().tcp_flows < 8 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(open_sockets(&hosts), 8);
        drop(egress);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while open_sockets(&hosts) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            open_sockets(&hosts),
            0,
            "host sockets outlived the replica's stack"
        );
        assert_eq!(served.len(), 8);
    }

    #[tokio::test]
    async fn an_unreachable_upstream_cannot_win_the_copys_connection_race() {
        use futures::StreamExt;
        let route = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        route.connect("192.0.2.1:9").unwrap();
        let local_ip = route.local_addr().unwrap().ip();
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("0.0.0.0:0".parse().unwrap()).unwrap();
        let refused_address = SocketAddr::new(local_ip, refused.local_addr().unwrap().port());
        let listening = tokio::net::TcpListener::bind((local_ip, 0)).await.unwrap();
        let listening_address = listening.local_addr().unwrap();
        let (stack, runner, _, listener) = netstack_smoltcp::StackBuilder::default()
            .enable_tcp(true)
            .build()
            .unwrap();
        let runner = tokio::spawn(runner.unwrap());
        let (sink, mut replies) = stack.split();
        let (packets, receiver) = mpsc::channel(16);
        let (_finished, finished_rx) = mpsc::channel(16);
        let counts = Arc::new(Counts::default());
        let feeder = tokio::spawn(feed_stack(
            receiver,
            sink,
            TcpHosts::default(),
            finished_rx,
            counts.clone(),
        ));
        packets.send(syn(refused_address, 40000)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while counts.failed.load(Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), replies.next())
                .await
                .is_err(),
            "an unsuccessful upstream must not acknowledge the copy's SYN"
        );
        packets.send(syn(listening_address, 40001)).await.unwrap();
        let _upstream = tokio::time::timeout(Duration::from_secs(2), listening.accept())
            .await
            .unwrap()
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), replies.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ip =
            netstack_smoltcp::smoltcp::wire::Ipv4Packet::new_checked(reply.as_slice()).unwrap();
        let tcp = netstack_smoltcp::smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(
            tcp.syn() && tcp.ack(),
            "only the reachable upstream may acknowledge the copy's SYN"
        );
        let _stream = listener.unwrap().next().await.unwrap();
        packets.send(syn(listening_address, 40001)).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listening.accept())
                .await
                .is_err(),
            "a retransmitted SYN must not open another upstream connection"
        );
        feeder.abort();
        runner.abort();
    }

    #[test]
    fn a_replica_reaches_the_internet_but_not_the_hosts_loopback_link_local_or_grunds_network() {
        for ok in ["1.1.1.1", "192.168.1.10", "10.0.0.5", "2606:4700::1111"] {
            assert!(allowed(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "127.0.0.1",
            "127.0.0.53",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "fd12:3456:789a:1::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(!allowed(no.parse().unwrap()), "{no}");
        }
    }
}
