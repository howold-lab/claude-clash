use clash_verge_ai_guard::{
    dns_gateway::Gateway,
    dns_guard::{Evidence, Mode},
    dns_wire as w,
};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
fn dns_name(name: &str) -> Vec<u8> {
    let q = w::request(name, 1, 0);
    q[12..q.len() - 4].to_vec()
}
fn record(owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut b = owner.to_vec();
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&ttl.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}
fn reply(query: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let q = w::query(query).ok()?;
    if q.name == "timeout.example" {
        return None;
    }
    if q.name == "slow.example" {
        thread::sleep(Duration::from_millis(250));
    }
    let mut b = w::error(query, &q, 0, false);
    if q.name == "tc.example" && !tcp {
        return Some(w::error(query, &q, 0, true));
    }
    if q.name == "badid.example" {
        b[0] ^= 1;
        return Some(b);
    }
    if q.name == "malformed.example" {
        b[7] = 1;
        b.extend_from_slice(&[0xc0, 0xff]);
        return Some(b);
    }
    if q.name == "chain.example" || q.name == "loop.example" {
        b[7] = 2;
        b.extend(record(&[0xc0, 12], 5, 120, &dns_name("mid.example")));
        b.extend(record(
            &dns_name("mid.example"),
            5,
            120,
            &dns_name(if q.name == "chain.example" {
                "downloads.claude.ai"
            } else {
                "loop.example"
            }),
        ));
        return Some(b);
    }
    if q.name == "alias.example" || q.name == "ordinary-alias.example" {
        let target = if q.name == "alias.example" {
            "api.anthropic.com"
        } else {
            "cdn.example.com"
        };
        b[7] = 2;
        b.extend(record(&[0xc0, 12], 5, 120, &dns_name(target)));
        b.extend(record(&dns_name(target), 1, 120, &[203, 0, 113, 7]));
    } else if q.name == "large.example" {
        b[7] = 4;
        for _ in 0..4 {
            let mut txt = vec![200];
            txt.extend(vec![b'x'; 200]);
            b.extend(record(&[0xc0, 12], 16, 120, &txt));
        }
    } else if q.kind == 28 {
        b[7] = 1;
        b.extend(record(
            &[0xc0, 12],
            28,
            120,
            &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
    } else {
        b[7] = 1;
        b.extend(record(
            &[0xc0, 12],
            1,
            120,
            if q.name == "fake.example" {
                &[198, 18, 0, 7]
            } else {
                &[203, 0, 113, 7]
            },
        ));
    }
    Some(b)
}
struct Mock {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    threads: Vec<JoinHandle<()>>,
}
impl Mock {
    fn start() -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).unwrap();
        tcp.set_nonblocking(true).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let s = stop.clone();
        let h = hits.clone();
        let u = thread::spawn(move || {
            let mut b = [0u8; 4096];
            while !s.load(Ordering::SeqCst) {
                if let Ok((n, peer)) = udp.recv_from(&mut b) {
                    h.fetch_add(1, Ordering::SeqCst);
                    if let Some(reply) = reply(&b[..n], false) {
                        let _ = udp.send_to(&reply, peer);
                    }
                }
            }
        });
        let s = stop.clone();
        let h = hits.clone();
        let t = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                if let Ok((mut stream, _)) = tcp.accept() {
                    stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                    let mut size = [0; 2];
                    if stream.read_exact(&mut size).is_ok() {
                        let n = usize::from(u16::from_be_bytes(size));
                        if n <= 4096 {
                            let mut b = vec![0; n];
                            if stream.read_exact(&mut b).is_ok() {
                                h.fetch_add(1, Ordering::SeqCst);
                                if let Some(reply) = reply(&b, true) {
                                    let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                                    let _ = stream.write_all(&reply);
                                }
                            }
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Self {
            address,
            stop,
            hits,
            threads: vec![u, t],
        }
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            t.join().unwrap();
        }
    }
}
fn ask(address: SocketAddr, name: &str, kind: u16, tcp: bool) -> Vec<u8> {
    let b = w::request(name, kind, 0x1234);
    if tcp {
        let mut s = TcpStream::connect(address).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&(b.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&b).unwrap();
        let mut n = [0; 2];
        s.read_exact(&mut n).unwrap();
        let mut out = vec![0; usize::from(u16::from_be_bytes(n))];
        s.read_exact(&mut out).unwrap();
        out
    } else {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.send_to(&b, address).unwrap();
        let mut out = [0u8; 16384];
        let (n, _) = s.recv_from(&mut out).unwrap();
        out[..n].to_vec()
    }
}
fn rcode(b: &[u8]) -> u16 {
    w::word(b, 2).unwrap() & 15
}
fn setup() -> (Mock, Gateway) {
    let m = Mock::start();
    let g = Gateway::start("127.0.0.1:0".parse().unwrap(), m.address).unwrap();
    (m, g)
}
#[test]
fn blocked_a_aaaa_cname_and_downloads_never_reach_upstream() {
    let (m, g) = setup();
    assert_eq!(g.evidence(), Evidence::Blocked);
    for n in ["claude.ai", "DOWNLOADS.CLAUDE.AI.", "api.anthropic.com", "notclaude.ai", "claude.ai.example.com", "metrics.anthropic-edge.example"] {
        for kind in [1, 28, 5, 65] {
            for tcp in [false, true] {
                let b = ask(g.address(), n, kind, tcp);
                assert_eq!(rcode(&b), 3);
                assert_eq!(w::word(&b, 6).unwrap(), 0);
                assert_eq!(w::word(&b, 8).unwrap(), 0);
            }
        }
    }
    assert_eq!(m.hits.load(Ordering::SeqCst), 0);
}
#[test]
fn non_targets_and_boundary_names_preserve_answers_and_ttl() {
    let (_m, g) = setup();
    for n in ["example.com", "notclau.de", "anthro.pic.example", "api.openai.com", "chatgpt.com"] {
        for kind in [1, 28] {
            let b = ask(g.address(), n, kind, false);
            assert_eq!(rcode(&b), 0);
            let q = w::query(&w::request(n, kind, 0x1234)).unwrap();
            assert!(w::response(&b, &q).is_ok());
            let at = q.end + 6;
            assert_eq!(&b[at..at + 4], &120u32.to_be_bytes());
        }
    }
}
#[test]
fn cname_chain_is_checked_and_unrelated_aliases_work() {
    let (_m, g) = setup();
    for tcp in [false, true] {
        assert_eq!(rcode(&ask(g.address(), "alias.example", 1, tcp)), 3);
        assert_eq!(rcode(&ask(g.address(), "ordinary-alias.example", 1, tcp)), 0);
    }
}
#[test]
fn fakeip_malformed_and_mismatched_upstream_fail_closed() {
    let (_m, g) = setup();
    for n in ["fake.example", "malformed.example", "badid.example"] {
        assert_eq!(rcode(&ask(g.address(), n, 1, false)), 2);
    }
}
#[test]
fn upstream_truncation_uses_tcp_and_client_size_limit_uses_tc() {
    let (m, g) = setup();
    assert_eq!(rcode(&ask(g.address(), "tc.example", 1, false)), 0);
    assert_eq!(m.hits.load(Ordering::SeqCst), 2);
    let b = ask(g.address(), "large.example", 16, false);
    assert_ne!(w::word(&b, 2).unwrap() & 0x200, 0);
    let b = ask(g.address(), "large.example", 16, true);
    assert_eq!(rcode(&b), 0);
    assert!(b.len() > 512);
}
#[test]
fn timeout_is_bounded_and_non_target_can_recover() {
    let (_m, g) = setup();
    let t = Instant::now();
    assert_eq!(rcode(&ask(g.address(), "timeout.example", 1, false)), 2);
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(rcode(&ask(g.address(), "example.com", 1, false)), 0);
}
#[test]
fn allowing_and_reblocking_does_not_reuse_old_response() {
    let (m, g) = setup();
    g.set_mode(Mode::Allow);
    assert_eq!(g.evidence(), Evidence::Allowed);
    assert_eq!(rcode(&ask(g.address(), "claude.ai", 1, false)), 0);
    g.set_mode(Mode::Block);
    assert_eq!(g.evidence(), Evidence::Unconfirmed);
    g.verify_blocked().unwrap();
    let hits = m.hits.load(Ordering::SeqCst);
    assert_eq!(rcode(&ask(g.address(), "claude.ai", 1, false)), 3);
    assert_eq!(m.hits.load(Ordering::SeqCst), hits);
}
#[test]
fn concurrent_requests_are_bounded_and_cancellation_discards_old_generation() {
    let (m, g) = setup();
    g.set_mode(Mode::Allow);
    let a = g.address();
    let t = thread::spawn(move || ask(a, "slow.example", 1, false));
    while m.hits.load(Ordering::SeqCst) == 0 {
        thread::sleep(Duration::from_millis(2));
    }
    g.set_mode(Mode::Block);
    assert_eq!(rcode(&t.join().unwrap()), 2);
    let mut jobs = vec![];
    for _ in 0..24 {
        jobs.push(thread::spawn(move || ask(a, "claude.ai", 1, false)));
    }
    for j in jobs {
        assert!([2, 3].contains(&rcode(&j.join().unwrap())));
    }
}
#[test]
fn close_releases_both_ports_and_partial_bind_rolls_back() {
    let (_m, mut g) = setup();
    let address = g.address();
    g.stop();
    assert_eq!(g.evidence(), Evidence::Unconfirmed);
    let t = TcpListener::bind(address).unwrap();
    let u = UdpSocket::bind(address).unwrap();
    drop(t);
    assert!(Gateway::start(address, "127.0.0.1:9".parse().unwrap()).is_err());
    let _t = TcpListener::bind(address).unwrap();
    drop(u);
}
#[test]
fn external_listeners_and_upstreams_are_refused() {
    assert!(Gateway::start("0.0.0.0:0".parse().unwrap(), "127.0.0.1:9".parse().unwrap()).is_err());
    assert!(Gateway::start("127.0.0.1:0".parse().unwrap(), "1.1.1.1:53".parse().unwrap()).is_err());
}
#[test]
fn malformed_wire_parser_is_bounded() {
    for n in 0..600 {
        let b = vec![0xff; n];
        assert!(w::query(&b).is_err());
    }
    let mut b = w::request("example.com", 1, 7);
    b[12] = 0xc0;
    b[13] = 12;
    assert!(w::query(&b).is_err());
    let b = w::request("downloads.claude.ai", 1, 7);
    let q = w::query(&b).unwrap();
    let mut response = w::error(&b, &q, 0, false);
    response[7] = 1;
    response.extend_from_slice(&[0xc0, 0xff]);
    assert!(w::response(&response, &q).is_err());
}

#[test]
fn shutdown_cancels_stalled_tcp_clients_and_inflight_upstream() {
    let (m, mut g) = setup();
    let address = g.address();
    let mut stalled = TcpStream::connect(address).unwrap();
    stalled.write_all(&[0]).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.send_to(&w::request("timeout.example", 1, 7), address).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while m.hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(2));
    }
    let before = Instant::now();
    g.stop();
    assert!(before.elapsed() < Duration::from_millis(400));
    assert!(TcpListener::bind(address).is_ok());
    assert!(UdpSocket::bind(address).is_ok());
}

#[test]
fn multi_hop_alias_and_cycle_are_handled() {
    let (_m, g) = setup();
    assert_eq!(rcode(&ask(g.address(), "chain.example", 1, false)), 3);
    assert_eq!(rcode(&ask(g.address(), "loop.example", 1, false)), 2);
}

#[test]
fn system_probe_evidence_is_exact_and_invalidated_by_mode_change() {
    let (_m, g) = setup();
    let name = "guard-system-check-0123456789abcdef0123456789abcdef.claude.ai";
    assert!(!g.saw_system_probe(name));
    assert_eq!(rcode(&ask(g.address(), name, 1, false)), 3);
    assert!(g.saw_system_probe(name));
    assert!(!g.saw_system_probe("guard-system-check-fedcba9876543210fedcba9876543210.claude.ai"));
    g.set_mode(Mode::Allow);
    assert!(!g.saw_system_probe(name));
    g.set_mode(Mode::Block);
    g.verify_blocked().unwrap();
    assert!(!g.saw_system_probe(name));
}
