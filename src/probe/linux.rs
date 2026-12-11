//! Linux raw-socket prober.
//!
//! One task owns the sockets. Trace tasks only send commands, so hop-limit
//! changes and the packet rate limit cannot race, and replies are matched
//! against the register map on the same task that reads the sockets.
//!
//! Sending and receiving use different sockets. ICMP errors come back on the
//! ICMP socket even when the probe was UDP or TCP; TCP SYN-ACKs and RSTs come
//! back on the TCP socket. Send sockets shut their read half down so their
//! receive buffers do not fill with copies of those replies.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::packet::{self, MatchKey, ParsedReply, ProbeSpec};
use super::ProbeError;
use crate::model::{now_ms, Protocol, RawHop, RawTrace};

#[derive(Clone, Copy, Debug)]
struct RecvHop {
    from: IpAddr,
    reached: bool,
}

enum Cmd {
    Register {
        key: MatchKey,
        tx: oneshot::Sender<RecvHop>,
    },
    Unregister(MatchKey),
    Send(ProbeSpec),
}

struct Pending {
    by_key: HashMap<MatchKey, oneshot::Sender<RecvHop>>,
    /// Latest key for a flow, used when a reply does not carry a nonce
    /// (some TCP RSTs). One probe per flow is in flight, so this is unambiguous.
    by_flow: HashMap<(Protocol, u16, u16), MatchKey>,
}

impl Pending {
    fn new() -> Self {
        Self {
            by_key: HashMap::new(),
            by_flow: HashMap::new(),
        }
    }

    fn register(&mut self, key: MatchKey, tx: oneshot::Sender<RecvHop>) {
        self.by_flow
            .insert((key.proto, key.src_port, key.dst_port), key);
        self.by_key.insert(key, tx);
    }

    fn unregister(&mut self, key: MatchKey) {
        self.by_key.remove(&key);
        self.by_flow
            .remove(&(key.proto, key.src_port, key.dst_port));
    }

    fn take(&mut self, parsed: &ParsedReply) -> Option<oneshot::Sender<RecvHop>> {
        let key = if parsed.nonce_reliable {
            parsed.key
        } else {
            *self
                .by_flow
                .get(&(parsed.key.proto, parsed.key.src_port, parsed.key.dst_port))?
        };
        let tx = self.by_key.remove(&key)?;
        if self.by_flow.get(&(key.proto, key.src_port, key.dst_port)) == Some(&key) {
            self.by_flow
                .remove(&(key.proto, key.src_port, key.dst_port));
        }
        Some(tx)
    }
}

struct SendSocks {
    v4_udp: Option<Socket>,
    v4_tcp: Option<Socket>,
    v4_icmp: Option<Socket>,
    v6_udp: Option<Socket>,
    v6_tcp: Option<Socket>,
    v6_icmp: Option<Socket>,
}

/// Cloneable handle. Dropping the last [`ProberGuard`] aborts the socket task.
#[derive(Clone)]
pub struct RealProber {
    tx: mpsc::UnboundedSender<Cmd>,
    nonces: Arc<AtomicU16>,
}

pub struct ProberGuard {
    pub prober: RealProber,
    task: JoinHandle<()>,
}

impl Drop for ProberGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RealProber {
    pub async fn trace(&self, job: &super::TraceJob) -> Result<Vec<RawTrace>, ProbeError> {
        self.trace_with(job, |_trace: &RawTrace| {}).await
    }

    /// Like [`trace`](Self::trace), but calls `on_hop` after every TTL with the
    /// hops collected so far. The scheduler ingests that prefix so the
    /// dashboard can draw the path before the round finishes. Flows still run
    /// concurrently; each callback is one flow's own prefix.
    pub async fn trace_with<F>(
        &self,
        job: &super::TraceJob,
        on_hop: F,
    ) -> Result<Vec<RawTrace>, ProbeError>
    where
        F: Fn(&RawTrace) + Send + Sync + 'static,
    {
        let on_hop = Arc::new(on_hop);
        let src = local_addr_for(job.dst)?;
        let mut joins = tokio::task::JoinSet::new();
        let flows = job.flows.max(1);
        for index in 0..flows {
            let (src_port, dst_port) =
                super::flow_ports(job.proto, index, job.udp_port, job.tcp_port);
            let prober = self.clone();
            let job = job.clone();
            let on_hop = Arc::clone(&on_hop);
            joins.spawn(async move {
                prober
                    .trace_flow(&job, src, src_port, dst_port, on_hop)
                    .await
            });
        }
        let mut traces = Vec::with_capacity(usize::from(flows));
        while let Some(joined) = joins.join_next().await {
            match joined {
                Ok(Ok(trace)) => traces.push(trace),
                Ok(Err(err)) => return Err(err),
                Err(err) => return Err(ProbeError::Msg(format!("probe task failed: {err}"))),
            }
        }
        Ok(traces)
    }

    async fn trace_flow(
        &self,
        job: &super::TraceJob,
        src: IpAddr,
        src_port: u16,
        dst_port: u16,
        on_hop: Arc<dyn Fn(&RawTrace) + Send + Sync>,
    ) -> Result<RawTrace, ProbeError> {
        let mut hops = Vec::new();
        let mut reached = false;
        let mut consecutive_timeouts: u8 = 0;
        let mut saw_reply = false;
        let max_ttl = job.max_ttl.max(1);
        let probed_at_ms = now_ms();
        for ttl in 1..=max_ttl {
            let nonce = self.alloc_nonce();
            let spec = ProbeSpec {
                src,
                dst: job.dst,
                ttl,
                proto: job.proto,
                src_port,
                dst_port,
                nonce,
            };
            // The UDP match nonce is the checksum, which `build` computes.
            // Register that key, not the payload counter.
            let encoded = packet::build(&spec)
                .ok_or_else(|| ProbeError::Msg(format!("cannot build {spec:?} probe")))?;
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(Cmd::Register {
                    key: encoded.key,
                    tx: reply_tx,
                })
                .map_err(|_| ProbeError::Stopped)?;
            self.tx
                .send(Cmd::Send(spec))
                .map_err(|_| ProbeError::Stopped)?;
            let started = Instant::now();
            let reply = tokio::time::timeout(job.timeout, reply_rx).await;
            let _ = self.tx.send(Cmd::Unregister(encoded.key));
            let mut stop = false;
            match reply {
                Ok(Ok(hop)) => {
                    let rtt_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    hops.push(RawHop {
                        ttl,
                        addr: Some(hop.from),
                        rtt_us: Some(rtt_us),
                        responded: true,
                    });
                    consecutive_timeouts = 0;
                    saw_reply = true;
                    if hop.reached || hop.from == job.dst {
                        reached = true;
                        stop = true;
                    }
                }
                _ => {
                    hops.push(RawHop {
                        ttl,
                        addr: None,
                        rtt_us: None,
                        responded: false,
                    });
                    consecutive_timeouts = consecutive_timeouts.saturating_add(1);
                    // A host that has gone silent does not get a private star
                    // for every remaining TTL. Three misses after a reply (or
                    // five if nothing has answered yet) is enough.
                    let limit = if saw_reply { 3 } else { 5 };
                    if consecutive_timeouts >= limit {
                        stop = true;
                    }
                }
            }
            on_hop(&partial_trace(
                job,
                src_port,
                dst_port,
                &hops,
                reached,
                probed_at_ms,
            ));
            if stop {
                break;
            }
        }
        Ok(partial_trace(
            job,
            src_port,
            dst_port,
            &hops,
            reached,
            probed_at_ms,
        ))
    }

    fn alloc_nonce(&self) -> u16 {
        // 0 is reserved so an unreliable parse (nonce 0) cannot collide with a real probe.
        loop {
            let n = self.nonces.fetch_add(1, Ordering::Relaxed);
            if n != 0 {
                return n;
            }
        }
    }
}

fn partial_trace(
    job: &super::TraceJob,
    src_port: u16,
    dst_port: u16,
    hops: &[RawHop],
    reached: bool,
    probed_at_ms: i64,
) -> RawTrace {
    RawTrace {
        target_host: job.target_host.clone(),
        target_id: job.target_id,
        dst: job.dst,
        proto: job.proto,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        hops: hops.to_vec(),
        reached,
        probed_at_ms,
    }
}

/// Open the sockets this configuration needs and spawn the IO task.
pub fn spawn(protocols: &[Protocol], versions: &[u8], pps: u32) -> Result<ProberGuard, ProbeError> {
    let want_v4 = versions.is_empty() || versions.contains(&4);
    let want_v6 = versions.is_empty() || versions.contains(&6);
    let want = |p: Protocol| protocols.is_empty() || protocols.contains(&p);
    let udp = want(Protocol::Udp);
    let tcp = want(Protocol::Tcp);
    let icmp = want(Protocol::Icmp);

    let mut send = SendSocks {
        v4_udp: None,
        v4_tcp: None,
        v4_icmp: None,
        v6_udp: None,
        v6_tcp: None,
        v6_icmp: None,
    };
    let mut recv_v4_icmp = None;
    let mut recv_v4_tcp = None;
    let mut recv_v6_icmp = None;
    let mut recv_v6_tcp = None;

    if want_v4 && (udp || tcp || icmp) {
        recv_v4_icmp = Some(register_fd(raw_v4(libc::IPPROTO_ICMP, false)?)?);
        if udp {
            send.v4_udp = Some(raw_v4(libc::IPPROTO_UDP, true)?);
        }
        if tcp {
            send.v4_tcp = Some(raw_v4(libc::IPPROTO_TCP, true)?);
            recv_v4_tcp = Some(register_fd(raw_v4(libc::IPPROTO_TCP, false)?)?);
        }
        if icmp {
            send.v4_icmp = Some(raw_v4(libc::IPPROTO_ICMP, true)?);
        }
    }
    if want_v6 && (udp || tcp || icmp) {
        match raw_v6(libc::IPPROTO_ICMPV6, false) {
            Ok(sock) => recv_v6_icmp = Some(register_fd(sock)?),
            Err(ProbeError::Io(err)) if err.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                tracing::warn!("IPv6 is disabled on this host; IPv6 probes will be skipped");
            }
            Err(err) => return Err(err),
        }
        if recv_v6_icmp.is_some() {
            if udp {
                send.v6_udp = Some(raw_v6(libc::IPPROTO_UDP, true)?);
            }
            if tcp {
                send.v6_tcp = Some(raw_v6(libc::IPPROTO_TCP, true)?);
                recv_v6_tcp = Some(register_fd(raw_v6(libc::IPPROTO_TCP, false)?)?);
            }
            if icmp {
                send.v6_icmp = Some(raw_v6(libc::IPPROTO_ICMPV6, true)?);
            }
        }
    }

    if send.v4_udp.is_none()
        && send.v4_tcp.is_none()
        && send.v4_icmp.is_none()
        && send.v6_udp.is_none()
        && send.v6_tcp.is_none()
        && send.v6_icmp.is_none()
    {
        return Err(ProbeError::Msg(
            "no probe sockets opened; check ip_versions and protocols".into(),
        ));
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let interval = Duration::from_secs_f64(1.0 / f64::from(pps.max(1)));
    let task = tokio::spawn(io_loop(
        rx,
        send,
        recv_v4_icmp,
        recv_v4_tcp,
        recv_v6_icmp,
        recv_v6_tcp,
        interval,
    ));
    Ok(ProberGuard {
        prober: RealProber {
            tx,
            nonces: Arc::new(AtomicU16::new(1)),
        },
        task,
    })
}

fn raw_v4(proto: i32, send: bool) -> Result<Socket, ProbeError> {
    let sock =
        Socket::new(Domain::IPV4, Type::RAW, Some(SockProto::from(proto))).map_err(map_io)?;
    if send {
        sock.set_header_included(true).map_err(map_io)?;
        // Send sockets still get a copy of incoming ICMP. Drop those reads so
        // the buffer cannot fill and stall `sendto`.
        let _ = sock.shutdown(std::net::Shutdown::Read);
    }
    sock.set_nonblocking(true).map_err(map_io)?;
    Ok(sock)
}

fn raw_v6(proto: i32, send: bool) -> Result<Socket, ProbeError> {
    let sock =
        Socket::new(Domain::IPV6, Type::RAW, Some(SockProto::from(proto))).map_err(map_io)?;
    if send {
        let _ = sock.shutdown(std::net::Shutdown::Read);
    }
    sock.set_nonblocking(true).map_err(map_io)?;
    Ok(sock)
}

fn register_fd(sock: Socket) -> Result<AsyncFd<Socket>, ProbeError> {
    // SAFETY: `sock` was just created in this process and is moved into the
    // AsyncFd, which is the only owner. socket2::Socket's raw fd does not
    // change for the lifetime of the socket.
    unsafe { AsyncFd::register(sock) }.map_err(|err| ProbeError::Msg(err.to_string()))
}

fn map_io(err: io::Error) -> ProbeError {
    match err.raw_os_error() {
        Some(code) if code == libc::EPERM || code == libc::EACCES => ProbeError::NeedCapNetRaw {
            detail: err.to_string(),
        },
        _ => ProbeError::Io(err),
    }
}

fn local_addr_for(dst: IpAddr) -> Result<IpAddr, ProbeError> {
    let bind = match dst {
        IpAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    let sock = std::net::UdpSocket::bind(bind)?;
    sock.connect(SocketAddr::new(dst, 443))?;
    Ok(sock.local_addr()?.ip())
}

#[allow(clippy::too_many_arguments)]
async fn io_loop(
    mut cmds: mpsc::UnboundedReceiver<Cmd>,
    mut send: SendSocks,
    recv_v4_icmp: Option<AsyncFd<Socket>>,
    recv_v4_tcp: Option<AsyncFd<Socket>>,
    recv_v6_icmp: Option<AsyncFd<Socket>>,
    recv_v6_tcp: Option<AsyncFd<Socket>>,
    interval: Duration,
) {
    let mut pending = Pending::new();
    let mut queue: VecDeque<ProbeSpec> = VecDeque::new();
    let mut next_send = Instant::now();

    loop {
        let wait = if queue.is_empty() {
            Duration::from_millis(250)
        } else {
            next_send.saturating_duration_since(Instant::now())
        };
        tokio::select! {
            biased;
            packet = recv_ready(recv_v4_icmp.as_ref()), if recv_v4_icmp.is_some() => {
                if let Some((buf, _addr)) = packet {
                    dispatch_v4(&mut pending, &buf);
                }
            }
            packet = recv_ready(recv_v4_tcp.as_ref()), if recv_v4_tcp.is_some() => {
                if let Some((buf, _addr)) = packet {
                    dispatch_v4(&mut pending, &buf);
                }
            }
            packet = recv_ready(recv_v6_icmp.as_ref()), if recv_v6_icmp.is_some() => {
                if let Some((buf, addr)) = packet {
                    if let Some(from) = addr.as_socket().map(|s| s.ip()) {
                        if let Some(parsed) = packet::parse_ipv6_icmp(&buf, from) {
                            deliver(&mut pending, &parsed);
                        }
                    }
                }
            }
            packet = recv_ready(recv_v6_tcp.as_ref()), if recv_v6_tcp.is_some() => {
                if let Some((buf, addr)) = packet {
                    if let Some(from) = addr.as_socket().map(|s| s.ip()) {
                        if let Some(parsed) = packet::parse_tcp_segment(from, &buf) {
                            deliver(&mut pending, &parsed);
                        }
                    }
                }
            }
            cmd = cmds.recv() => {
                match cmd {
                    Some(Cmd::Register { key, tx }) => pending.register(key, tx),
                    Some(Cmd::Unregister(key)) => pending.unregister(key),
                    Some(Cmd::Send(spec)) => queue.push_back(spec),
                    None => break,
                }
            }
            _ = tokio::time::sleep(wait) => {
                if !queue.is_empty() && Instant::now() >= next_send {
                    if let Some(spec) = queue.pop_front() {
                        if let Err(err) = do_send(&mut send, &spec) {
                            tracing::warn!(%err, "sending probe failed");
                        }
                        next_send = Instant::now() + interval;
                    }
                }
            }
        }
    }
}

fn dispatch_v4(pending: &mut Pending, buf: &[u8]) {
    if let Some(parsed) = packet::parse_ipv4(buf) {
        deliver(pending, &parsed);
    }
}

fn deliver(pending: &mut Pending, parsed: &ParsedReply) {
    if let Some(tx) = pending.take(parsed) {
        let _ = tx.send(RecvHop {
            from: parsed.from,
            reached: parsed.reached,
        });
    }
}

async fn recv_ready(sock: Option<&AsyncFd<Socket>>) -> Option<(Vec<u8>, socket2::SockAddr)> {
    let sock = sock?;
    loop {
        let mut guard = match sock.readable().await {
            Ok(guard) => guard,
            Err(_) => return None,
        };
        let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
        let attempted = guard.try_io(|inner| inner.get_ref().recv_from(&mut buf));
        match attempted {
            Ok(Ok((n, addr))) => {
                // SAFETY: recv_from initialized the first `n` bytes on success.
                let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
                return Some((bytes.to_vec(), addr));
            }
            Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Ok(Err(_)) => return None,
            Err(_would_block) => continue,
        }
    }
}

fn do_send(socks: &mut SendSocks, spec: &ProbeSpec) -> Result<(), ProbeError> {
    let encoded = packet::build(spec).ok_or_else(|| ProbeError::Msg("bad probe".into()))?;
    match encoded.packet {
        packet::BuiltPacket::V4(bytes) => {
            let sock = match spec.proto {
                Protocol::Udp => socks.v4_udp.as_ref(),
                Protocol::Tcp => socks.v4_tcp.as_ref(),
                Protocol::Icmp => socks.v4_icmp.as_ref(),
            }
            .ok_or_else(|| ProbeError::Msg("IPv4 socket not open for this protocol".into()))?;
            let dst = socket2::SockAddr::from(SocketAddr::new(spec.dst, 0));
            sock.send_to(&bytes, &dst).map_err(map_io)?;
        }
        packet::BuiltPacket::V6 { bytes, .. } => {
            let sock = match spec.proto {
                Protocol::Udp => socks.v6_udp.as_mut(),
                Protocol::Tcp => socks.v6_tcp.as_mut(),
                Protocol::Icmp => socks.v6_icmp.as_mut(),
            }
            .ok_or_else(|| ProbeError::Msg("IPv6 socket not open for this protocol".into()))?;
            sock.set_unicast_hops_v6(u32::from(spec.ttl))
                .map_err(map_io)?;
            let dst = socket2::SockAddr::from(SocketAddr::new(spec.dst, 0));
            sock.send_to(&bytes, &dst).map_err(map_io)?;
        }
    }
    Ok(())
}
