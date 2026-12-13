//! Loopback-only, bounded DNS gateway. No credentials, external sockets, or local cache.
use crate::{
    dns_guard::{Decision, DnsGuard, Evidence, Mode},
    dns_wire as wire,
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
const LIMIT: usize = 16;
const SLICE: Duration = Duration::from_millis(50);
const DEADLINE: Duration = Duration::from_millis(800);
struct Shared {
    stop: AtomicBool,
    policy: RwLock<DnsGuard>,
    workers: AtomicUsize,
    verified: AtomicU64,
    rejected: AtomicU64,
    failures: AtomicU64,
    system_probes: Mutex<std::collections::VecDeque<(String, u64)>>,
}
pub struct Gateway {
    address: SocketAddr,
    shared: Arc<Shared>,
    dispatch: Vec<JoinHandle<()>>,
    jobs: Arc<Mutex<Vec<JoinHandle<()>>>>,
}
fn failure() -> io::Error {
    io::Error::other("DNS operation cancelled, invalid, or timed out")
}
fn alive(s: &Shared, end: Instant) -> io::Result<()> {
    if s.stop.load(Ordering::SeqCst) || Instant::now() >= end {
        Err(failure())
    } else {
        Ok(())
    }
}
fn read_exact(s: &Shared, stream: &mut TcpStream, bytes: &mut [u8], end: Instant) -> io::Result<()> {
    let mut done = 0;
    while done < bytes.len() {
        alive(s, end)?;
        match stream.read(&mut bytes[done..]) {
            Ok(0) => return Err(failure()),
            Ok(n) => done += n,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn tcp_exchange(s: &Shared, address: SocketAddr, request: &[u8], end: Instant) -> io::Result<Vec<u8>> {
    alive(s, end)?;
    let mut stream = TcpStream::connect_timeout(&address, SLICE)?;
    stream.set_read_timeout(Some(SLICE))?;
    stream.set_write_timeout(Some(SLICE))?;
    stream.write_all(&(request.len() as u16).to_be_bytes())?;
    stream.write_all(request)?;
    let mut size = [0; 2];
    read_exact(s, &mut stream, &mut size, end)?;
    let len = usize::from(u16::from_be_bytes(size));
    if !(12..=wire::MAX_MESSAGE).contains(&len) {
        return Err(failure());
    }
    let mut reply = vec![0; len];
    read_exact(s, &mut stream, &mut reply, end)?;
    Ok(reply)
}
fn exchange(s: &Shared, address: SocketAddr, request: &[u8], q: &wire::Question) -> io::Result<Vec<u8>> {
    let end = Instant::now() + DEADLINE;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(SLICE))?;
    socket.send(request)?;
    let mut bytes = vec![0u8; wire::MAX_MESSAGE + 1];
    loop {
        alive(s, end)?;
        match socket.recv(&mut bytes) {
            Ok(n) => {
                if !(12..=wire::MAX_MESSAGE).contains(&n) {
                    return Err(failure());
                }
                bytes.truncate(n);
                if wire::word(&bytes, 0).ok() != Some(q.id) {
                    return Err(failure());
                }
                if wire::word(&bytes, 2).unwrap_or(0) & 0x0200 != 0 {
                    return tcp_exchange(s, address, request, end);
                }
                return Ok(bytes);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e),
        }
    }
}
fn handle(s: &Shared, address: SocketAddr, request: &[u8], q: &wire::Question) -> (Vec<u8>, u64) {
    let Ok(p) = s.policy.read() else {
        return (wire::error(request, q, 2, false), 0);
    };
    let generation = p.generation();
    let decision = p.query(&q.name, q.kind);
    drop(p);
    let response = match decision {
        Decision::NxDomain { .. } => {
            if q.name.split('.').next().is_some_and(|label| {
                label
                    .strip_prefix("guard-system-check-")
                    .is_some_and(|token| token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()))
            }) && let Ok(mut probes) = s.system_probes.lock()
            {
                if probes.len() >= 16 {
                    probes.pop_front();
                }
                probes.push_back((q.name.clone(), generation));
            }
            s.rejected.fetch_add(1, Ordering::Relaxed);
            return (wire::error(request, q, 3, false), generation);
        }
        Decision::ServFail => Err(failure()),
        Decision::Forward => exchange(s, address, request, q),
    };
    let Ok(reply) = response else {
        s.failures.fetch_add(1, Ordering::Relaxed);
        return (wire::error(request, q, 2, false), generation);
    };
    let Ok(names) = wire::response(&reply, q) else {
        s.failures.fetch_add(1, Ordering::Relaxed);
        return (wire::error(request, q, 2, false), generation);
    };
    let decision = s.policy.read().map_or(Decision::ServFail, |p| {
        p.answer(
            generation,
            &q.name,
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    });
    (
        match decision {
            Decision::Forward => reply,
            Decision::NxDomain { .. } => {
                s.rejected.fetch_add(1, Ordering::Relaxed);
                wire::error(request, q, 3, false)
            }
            Decision::ServFail => wire::error(request, q, 2, false),
        },
        generation,
    )
}
struct Slot(Arc<Shared>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.workers.fetch_sub(1, Ordering::SeqCst);
    }
}
fn slot(s: &Arc<Shared>) -> Option<Slot> {
    s.workers
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            if n < LIMIT { Some(n + 1) } else { None }
        })
        .ok()
        .map(|_| Slot(s.clone()))
}
fn keep(jobs: &Mutex<Vec<JoinHandle<()>>>, job: JoinHandle<()>) {
    if let Ok(mut jobs) = jobs.lock() {
        let mut i = 0;
        while i < jobs.len() {
            if jobs[i].is_finished() {
                let _ = jobs.swap_remove(i).join();
            } else {
                i += 1
            }
        }
        jobs.push(job);
    }
}
impl Gateway {
    pub fn start(address: SocketAddr, upstream: SocketAddr) -> io::Result<Self> {
        if address.ip() != std::net::Ipv4Addr::LOCALHOST
            || upstream.ip() != std::net::Ipv4Addr::LOCALHOST
            || upstream.port() == 0
        {
            return Err(failure());
        }
        let tcp = TcpListener::bind(address)?;
        let address = tcp.local_addr()?;
        if address == upstream {
            return Err(failure());
        }
        let udp = UdpSocket::bind(address)?;
        tcp.set_nonblocking(true)?;
        udp.set_read_timeout(Some(SLICE))?;
        let mut policy = DnsGuard::default();
        let generation = policy.begin(Mode::Block).ok_or_else(failure)?;
        policy.acknowledge(generation, true);
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            policy: RwLock::new(policy),
            workers: AtomicUsize::new(0),
            verified: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            system_probes: Mutex::new(std::collections::VecDeque::new()),
        });
        let jobs = Arc::new(Mutex::new(Vec::new()));
        let mut dispatch = Vec::new();
        let s = shared.clone();
        let j = jobs.clone();
        dispatch.push(thread::spawn(move || {
            let udp = Arc::new(udp);
            let mut bytes = [0u8; wire::MAX_QUERY + 1];
            while !s.stop.load(Ordering::SeqCst) {
                match udp.recv_from(&mut bytes) {
                    Ok((n, peer)) => {
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        let request = bytes[..n].to_vec();
                        let Ok(q) = wire::query(&request) else { continue };
                        let Some(slot) = slot(&s) else {
                            let _ = udp.send_to(&wire::error(&request, &q, 2, false), peer);
                            continue;
                        };
                        let socket = udp.clone();
                        let s = s.clone();
                        keep(
                            &j,
                            thread::spawn(move || {
                                let _slot = slot;
                                let (mut reply, generation) = handle(&s, upstream, &request, &q);
                                let Ok(p) = s.policy.read() else { return };
                                if s.stop.load(Ordering::SeqCst) {
                                    return;
                                }
                                if p.generation() != generation {
                                    reply = wire::error(&request, &q, 2, false)
                                }
                                if reply.len() > q.udp_size {
                                    reply = wire::error(&request, &q, 0, true)
                                }
                                let _ = socket.send_to(&reply, peer);
                            }),
                        );
                    }
                    Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
                    Err(_) => break,
                }
            }
        }));
        let s = shared.clone();
        let j = jobs.clone();
        dispatch.push(thread::spawn(move || {
            while !s.stop.load(Ordering::SeqCst) {
                match tcp.accept() {
                    Ok((mut stream, peer)) => {
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        let Some(slot) = slot(&s) else { continue };
                        let s = s.clone();
                        keep(
                            &j,
                            thread::spawn(move || {
                                let _slot = slot;
                                let _ = stream.set_read_timeout(Some(SLICE));
                                let _ = stream.set_write_timeout(Some(SLICE));
                                let end = Instant::now() + DEADLINE;
                                let mut size = [0u8; 2];
                                if read_exact(&s, &mut stream, &mut size, end).is_err() {
                                    return;
                                }
                                let n = usize::from(u16::from_be_bytes(size));
                                if !(12..=wire::MAX_QUERY).contains(&n) {
                                    return;
                                }
                                let mut request = vec![0; n];
                                if read_exact(&s, &mut stream, &mut request, end).is_err() {
                                    return;
                                }
                                let Ok(q) = wire::query(&request) else { return };
                                let (mut reply, generation) = handle(&s, upstream, &request, &q);
                                let Ok(p) = s.policy.read() else { return };
                                if s.stop.load(Ordering::SeqCst) {
                                    return;
                                }
                                if p.generation() != generation {
                                    reply = wire::error(&request, &q, 2, false)
                                }
                                let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                                let _ = stream.write_all(&reply);
                            }),
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
        }));
        let service = Self {
            address,
            shared,
            dispatch,
            jobs,
        };
        service.verify_blocked()?;
        Ok(service)
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn set_mode(&self, mode: Mode) {
        if let Ok(mut p) = self.shared.policy.write() {
            let wanted = if mode == Mode::Block {
                Evidence::Blocked
            } else {
                Evidence::Allowed
            };
            if p.evidence() != wanted {
                self.shared.verified.store(0, Ordering::SeqCst);
                if let Some(g) = p.begin(mode) {
                    p.acknowledge(g, true)
                }
            }
        }
    }
    pub fn verify_blocked(&self) -> io::Result<()> {
        let g = self.shared.policy.read().map_err(|_| failure())?.generation();
        for (i, domain) in ["claude.ai", "downloads.claude.ai", "anthropic.com"].iter().enumerate() {
            for kind in [1, 28] {
                let query = wire::request(domain, kind, (i as u16) + kind);
                let q = wire::query(&query).map_err(|_| failure())?;
                for tcp in [false, true] {
                    let reply = if tcp {
                        tcp_exchange(&self.shared, self.address, &query, Instant::now() + DEADLINE)?
                    } else {
                        exchange(&self.shared, self.address, &query, &q)?
                    };
                    if wire::word(&reply, 2).map_err(|_| failure())? & 15 != 3
                        || !wire::response(&reply, &q).map_err(|_| failure())?.is_empty()
                    {
                        return Err(failure());
                    }
                }
            }
        }
        let p = self.shared.policy.read().map_err(|_| failure())?;
        if p.generation() != g || p.evidence() != Evidence::Blocked {
            return Err(failure());
        }
        self.shared.verified.store(g, Ordering::SeqCst);
        Ok(())
    }
    pub fn evidence(&self) -> Evidence {
        if self.shared.stop.load(Ordering::SeqCst) || self.dispatch.iter().any(JoinHandle::is_finished) {
            return Evidence::Unconfirmed;
        }
        self.shared
            .policy
            .read()
            .map_or(Evidence::Unconfirmed, |p| match p.evidence() {
                Evidence::Blocked if self.shared.verified.load(Ordering::SeqCst) != p.generation() => {
                    Evidence::Unconfirmed
                }
                other => other,
            })
    }
    pub fn saw_system_probe(&self, name: &str) -> bool {
        if self.evidence() != Evidence::Blocked {
            return false;
        }
        let Ok(policy) = self.shared.policy.read() else {
            return false;
        };
        self.shared.system_probes.lock().is_ok_and(|probes| {
            probes
                .iter()
                .any(|(seen, generation)| seen == name && *generation == policy.generation())
        })
    }
    pub fn counters(&self) -> (u64, u64) {
        (
            self.shared.rejected.load(Ordering::Relaxed),
            self.shared.failures.load(Ordering::Relaxed),
        )
    }
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for thread in self.dispatch.drain(..) {
            let _ = thread.join();
        }
        if let Ok(mut jobs) = self.jobs.lock() {
            for job in jobs.drain(..) {
                let _ = job.join();
            }
        }
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop();
    }
}
