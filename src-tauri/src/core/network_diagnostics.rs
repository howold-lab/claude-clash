use serde::Serialize;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpStream,
};

static CHECK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[allow(clippy::expect_used)]
static TLS_CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("Failed to set TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
});

#[derive(Serialize)]
pub(crate) struct Probe {
    state: &'static str,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
}

#[derive(Default, Serialize)]
pub(crate) struct Route {
    interface: Option<String>,
    gateway: Option<String>,
    hops: Vec<String>,
    repeated_gateway: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Report {
    address: SocketAddr,
    checked_at_ms: u64,
    direct: Probe,
    proxy: Probe,
    route: Route,
}

const fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

pub(crate) async fn check(host: &str, port: u16) -> Result<Report, String> {
    let _permit = CHECK.try_acquire().map_err(|_| "内网诊断正在进行，请稍后再试")?;
    let host = host.trim();
    if port == 0
        || host.is_empty()
        || host.len() > 253
        || (host.parse::<IpAddr>().is_err()
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return Err("请输入内网 IP 或主机名，以及 1–65535 端口".into());
    }
    let addresses: Vec<_> = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| "解析内网地址超时")?
        .map_err(|_| "无法解析内网地址")?
        .collect();
    let address = addresses.first().copied().ok_or("未解析到内网地址")?;
    if !addresses.iter().all(|address| internal(address.ip())) {
        return Err("仅支持内网地址，避免诊断绕过住宅保护".into());
    }
    let proxy = async {
        let port = tauri::async_runtime::spawn_blocking(super::ai_residential::verified_mixed_port).await;
        match port {
            Ok(Ok(port)) => probe(address, host, Some(port)).await,
            _ => Probe {
                state: "listener_unconfirmed",
                elapsed_ms: 0,
                http_status: None,
            },
        }
    };
    let (direct, proxy, route) = tokio::join!(probe(address, host, None), proxy, route(address.ip()));
    Ok(Report {
        address,
        checked_at_ms: super::ai_evidence::now_ms(),
        direct,
        proxy,
        route,
    })
}

async fn read_http_status(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<u16>> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") && header.len() < 4096 {
        header.push(stream.read_u8().await?);
    }
    if !header.ends_with(b"\r\n\r\n") {
        return Ok(None);
    }
    let line = header.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let mut status = std::str::from_utf8(line).unwrap_or_default().split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Ok(None);
    }
    Ok(status.next().filter(|code| code.len() == 3).and_then(|code| code.parse().ok()).filter(|code| (100..600).contains(code)))
}

async fn http_probe(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    host: &str,
) -> std::io::Result<(&'static str, Option<u16>)> {
    let authority = match host.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => host.to_owned(),
    };
    stream
        .write_all(format!("HEAD / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    Ok(match read_http_status(stream).await? {
        Some(status) if status >= 400 => ("http_error", Some(status)),
        Some(status) => ("responded", Some(status)),
        None => ("invalid_response", None),
    })
}

async fn probe(address: SocketAddr, host: &str, proxy: Option<u16>) -> Probe {
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(4), async {
        let endpoint = proxy.map_or(address, |port| SocketAddr::from(([127, 0, 0, 1], port)));
        let mut stream = TcpStream::connect(endpoint).await?;
        if proxy.is_some() {
            stream
                .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
                .await?;
            if read_http_status(&mut stream).await? != Some(200) {
                return Ok::<_, std::io::Error>(("proxy_rejected", None));
            }
        }
        let connected = if proxy.is_some() { "proxy_accepted" } else { "connected" };
        if address.port() == 443 {
            let Ok(server_name) = rustls::pki_types::ServerName::try_from(host.to_owned()) else {
                return Ok(("tls_failed", None));
            };
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&TLS_CONFIG));
            let Ok(mut stream) = connector.connect(server_name, stream).await else {
                return Ok(("tls_failed", None));
            };
            return http_probe(&mut stream, host).await;
        }
        if address.port() == 80 {
            return http_probe(&mut stream, host).await;
        }
        if address.port() == 22 {
            let mut buffer = [0; 256];
            if let Ok(Ok(count)) = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buffer)).await
                && buffer[..count].starts_with(b"SSH-") {
                return Ok(("responded", None));
            }
        }
        Ok((connected, None))
    })
    .await;
    let (state, http_status) = match result {
        Ok(Ok(result)) => result,
        Err(_) => ("timeout", None),
        Ok(Err(error)) => (match error.kind() {
            std::io::ErrorKind::ConnectionRefused => "refused",
            std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable => "unreachable",
            std::io::ErrorKind::TimedOut => "timeout",
            _ => "connection_failed",
        }, None),
    };
    Probe {
        state,
        elapsed_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        http_status,
    }
}

#[cfg(target_os = "macos")]
async fn route(ip: IpAddr) -> Route {
    async fn read(command: &str, args: &[&str], seconds: u64) -> String {
        match tokio::time::timeout(
            Duration::from_secs(seconds),
            tokio::process::Command::new(command)
                .args(args)
                .env("LC_ALL", "C")
                .kill_on_drop(true)
                .output(),
        )
        .await
        {
            Ok(Ok(output)) if output.status.success() => String::from_utf8_lossy(&output.stdout).into_owned(),
            _ => String::new(),
        }
    }
    let address = ip.to_string();
    let route_args = ["-n", "get", &address];
    let table = read("/sbin/route", &route_args, 2);
    let trace = async {
        if ip.is_ipv4() {
            read(
                "/usr/sbin/traceroute",
                &["-n", "-m", "8", "-q", "1", "-w", "1", &address],
                10,
            )
            .await
        } else {
            String::new()
        }
    };
    let (table, trace) = tokio::join!(table, trace);
    parse_route(ip, &table, &trace)
}

#[cfg(not(target_os = "macos"))]
async fn route(_: IpAddr) -> Route {
    Route::default()
}

#[cfg(any(target_os = "macos", test))]
fn parse_route(target: IpAddr, table: &str, trace: &str) -> Route {
    let field = |key| {
        table
            .lines()
            .find_map(|line| line.trim().strip_prefix(key).map(|value| value.trim().to_owned()))
    };
    let hops: Vec<_> = trace
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|value| value.parse::<u8>().is_ok())
        })
        .take(8)
        .map(|line| line.chars().take(200).collect::<String>())
        .collect();
    let mut counts = std::collections::HashMap::new();
    for hop in &hops {
        if let Some(ip) = hop.split_whitespace().find_map(|word| word.parse::<IpAddr>().ok())
            && ip != target
        {
            *counts.entry(ip).or_insert(0) += 1;
        }
    }
    Route {
        interface: field("interface:"),
        gateway: field("gateway:"),
        hops,
        repeated_gateway: counts
            .into_iter()
            .find_map(|(ip, count)| (count >= 3).then(|| ip.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxy_acceptance_without_a_target_response_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            stream.read(&mut request).await.unwrap();
            stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
        });
        let result = probe("172.19.79.15:22".parse().unwrap(), "172.19.79.15", Some(port)).await;
        assert_eq!(result.state, "proxy_accepted");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_checks_preserve_the_hostname_and_report_service_errors_without_redirects() {
        for (status, state) in [(200, "responded"), (302, "responded"), (401, "http_error"), (503, "http_error")] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let response = tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(server.read_u8().await.unwrap());
                }
                assert_eq!(request, b"HEAD / HTTP/1.1\r\nHost: service.example.test\r\nConnection: close\r\n\r\n");
                server.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: https://public.example/\r\n\r\n").as_bytes()).await.unwrap();
            });
            assert_eq!(http_probe(&mut client, "service.example.test").await.unwrap(), (state, Some(status)));
            response.await.unwrap();
        }
    }

    #[tokio::test]
    async fn https_proxy_acceptance_requires_tls_for_the_original_hostname() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert_eq!(request, b"CONNECT 10.20.30.40:443 HTTP/1.1\r\nHost: 10.20.30.40:443\r\n\r\n");
            stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            let mut record = [0; 5];
            stream.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 22);
            let mut hello = vec![0; u16::from_be_bytes([record[3], record[4]]) as usize];
            stream.read_exact(&mut hello).await.unwrap();
            assert!(hello.windows(b"service.example.test".len()).any(|part| part == b"service.example.test"));
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });
        let result = probe("10.20.30.40:443".parse().unwrap(), "service.example.test", Some(port)).await;
        assert_eq!(result.state, "tls_failed");
        assert_eq!(result.http_status, None);
        server.await.unwrap();
    }

    #[test]
    fn internal_diagnostics_cannot_probe_public_or_loopback_targets() {
        for ip in ["172.19.79.15", "192.168.1.110", "10.0.0.1", "fd00::1"] {
            assert!(internal(ip.parse().unwrap()));
        }
        for ip in ["63.88.218.9", "127.0.0.1", "::1", "::ffff:172.19.79.15", "169.254.1.1"] {
            assert!(!internal(ip.parse().unwrap()));
        }
    }

    #[test]
    fn repeated_vpn_gateway_is_reported_separately_from_port_availability() {
        let route = parse_route(
            "172.19.79.15".parse().unwrap(),
            "gateway: 172.30.99.133\ninterface: utun6\n",
            " 1 *\n 2 192.168.66.1 1 ms\n 3 *\n 4 192.168.66.1 2 ms\n 5 *\n 6 192.168.66.1 3 ms\n",
        );
        assert_eq!(route.interface.as_deref(), Some("utun6"));
        assert_eq!(route.repeated_gateway.as_deref(), Some("192.168.66.1"));
        assert_eq!(route.hops.len(), 6);
    }
}
