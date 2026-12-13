use crate::config::MixedPort;
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose};
use reqwest::{
    Client, Proxy, StatusCode,
    header::{HeaderMap, HeaderValue, USER_AGENT},
};
use smartstring::alias::String;
use std::{error::Error as _, sync::Arc, time::Duration};
use sysproxy::Sysproxy;
use tauri::Url;

#[derive(Debug)]
pub struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl HttpResponse {
    const fn new(status: StatusCode, headers: HeaderMap, body: String) -> Self {
        Self { status, headers, body }
    }

    pub const fn status(&self) -> StatusCode {
        self.status
    }

    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn text(&self) -> &str {
        &self.body
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ProxyType {
    None,
    Localhost,
    System,
}

#[derive(Debug, Clone, Copy)]
enum TlsRootMode {
    PlatformVerifier,
    Subscription,
    StaticWebpkiRoots,
}

pub struct NetworkManager;

impl NetworkManager {
    pub const fn new() -> Self {
        Self
    }

    fn build_client(
        &self,
        proxy_url: Option<std::string::String>,
        default_headers: HeaderMap,
        accept_invalid_certs: bool,
        timeout_secs: Option<u64>,
        tls_root_mode: TlsRootMode,
    ) -> Result<Client> {
        let mut builder = Client::builder()
            .tls_backend_rustls()
            .redirect(if matches!(tls_root_mode, TlsRootMode::Subscription) {
                reqwest::redirect::Policy::none()
            } else {
                reqwest::redirect::Policy::limited(10)
            })
            .tcp_keepalive(Duration::from_secs(60))
            .pool_max_idle_per_host(0)
            .pool_idle_timeout(None);

        if matches!(tls_root_mode, TlsRootMode::StaticWebpkiRoots) {
            builder = builder.tls_backend_preconfigured(Self::build_static_webpki_tls_config()?);
        }

        // 设置代理
        if let Some(proxy_str) = proxy_url {
            let proxy = Proxy::all(proxy_str)?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }

        builder = builder.default_headers(default_headers);

        // SSL/TLS
        if accept_invalid_certs {
            builder = builder
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true);
        }

        // 超时设置
        if let Some(secs) = timeout_secs {
            builder = builder
                .timeout(Duration::from_secs(secs))
                .connect_timeout(Duration::from_secs(secs.min(30)));
        }

        Ok(builder.build()?)
    }

    fn build_static_webpki_tls_config() -> Result<rustls::ClientConfig> {
        let root_store = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(root_store)
                .with_no_client_auth();

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(config)
    }

    fn should_retry_with_static_webpki_roots(err: &anyhow::Error) -> bool {
        if err.chain().any(Self::is_legacy_tls_protocol_error) {
            return false;
        }

        err.chain().any(|e| {
            let msg = e.to_string().to_ascii_lowercase();
            [
                "certificate",
                "cert",
                "tls",
                "ssl",
                "rustls",
                "webpki",
                "revocation",
                "ocsp",
                "crl",
                "issuer",
                "unknownissuer",
            ]
            .iter()
            .any(|kw| msg.contains(kw))
        })
    }

    fn context_reqwest_error(err: reqwest::Error, context: &'static str) -> anyhow::Error {
        let legacy_tls = Self::is_legacy_tls_protocol_error(&err);
        let err = anyhow::Error::new(err).context(context);

        if legacy_tls {
            err.context("Subscription server uses legacy TLS; only TLS 1.2/1.3 is supported. TLS 1.0/1.1 is insecure")
        } else {
            err
        }
    }

    fn is_legacy_tls_protocol_error(err: &(dyn std::error::Error + 'static)) -> bool {
        let detail = format!("{err:#?}").to_ascii_lowercase();
        detail.contains("protocolversion") || detail.contains("protocol version")
    }

    async fn get_with_tls_mode(
        &self,
        url: &str,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        user_agent: Option<String>,
        accept_invalid_certs: bool,
        tls_root_mode: TlsRootMode,
    ) -> Result<HttpResponse> {
        let mut parsed = Url::parse(url)?;
        let mut extra_headers = HeaderMap::new();

        if !parsed.username().is_empty() {
            let username = percent_encoding::percent_decode_str(parsed.username())
                .decode_utf8_lossy()
                .into_owned();
            let password = percent_encoding::percent_decode_str(parsed.password().unwrap_or_default())
                .decode_utf8_lossy()
                .into_owned();
            let auth_str = format!("{}:{}", username, password);
            let encoded = general_purpose::STANDARD.encode(auth_str);
            extra_headers.insert("Authorization", HeaderValue::from_str(&format!("Basic {}", encoded))?);
        }

        parsed.set_username("").ok();
        parsed.set_password(None).ok();

        // 创建请求
        let client = self
            .create_request_with_tls_mode(
                proxy_type,
                timeout_secs,
                user_agent,
                accept_invalid_certs,
                tls_root_mode,
            )
            .await?;

        let mut request_builder = client.get(parsed);

        for (key, value) in extra_headers.iter() {
            request_builder = request_builder.header(key, value);
        }

        let response = match request_builder.send().await {
            Ok(resp) => resp,
            Err(e) => {
                return Err(Self::context_reqwest_error(e, "Request failed"));
            }
        };

        let status = response.status();
        let headers = response.headers().to_owned();
        let body = match response.text().await {
            Ok(text) => text.into(),
            Err(e) => {
                return Err(Self::context_reqwest_error(e, "Failed to read response body"));
            }
        };

        Ok(HttpResponse::new(status, headers, body))
    }

    async fn create_request_with_tls_mode(
        &self,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        user_agent: Option<String>,
        accept_invalid_certs: bool,
        tls_root_mode: TlsRootMode,
    ) -> Result<Client> {
        let proxy_url: Option<std::string::String> = match proxy_type {
            ProxyType::None => None,
            ProxyType::Localhost => {
                let port = if crate::core::ai_isolation::ENABLED {
                    crate::core::ai_residential::verified_mixed_port()?
                } else {
                    MixedPort::desired().await
                };
                Some(format!("http://127.0.0.1:{port}"))
            }
            ProxyType::System => {
                if let Ok(p @ Sysproxy { enable: true, .. }) = Sysproxy::get_system_proxy() {
                    Some(format!("http://{}:{}", p.host, p.port))
                } else {
                    None
                }
            }
        };

        let mut headers = HeaderMap::new();

        // 设置 User-Agent
        if let Some(ua) = user_agent {
            headers.insert(USER_AGENT, HeaderValue::from_str(ua.as_str())?);
        } else {
            headers.insert(
                USER_AGENT,
                HeaderValue::from_str(&format!("clash-verge/v{}", env!("CARGO_PKG_VERSION")))?,
            );
        }

        self.build_client(proxy_url, headers, accept_invalid_certs, timeout_secs, tls_root_mode)
    }

    /// Isolated subscriptions: platform trust only, no fallback/retry, bounded same-origin redirects.
    pub async fn get_subscription(
        &self,
        url: &str,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        user_agent: Option<String>,
        accept_invalid_certs: bool,
    ) -> Result<HttpResponse> {
        anyhow::ensure!(
            !accept_invalid_certs,
            "Subscription certificate verification must remain enabled"
        );
        let client = self
            .create_request_with_tls_mode(proxy_type, timeout_secs, user_agent, false, TlsRootMode::Subscription)
            .await
            .map_err(|_| anyhow::anyhow!("Subscription transport initialization failed"))?;
        bounded_subscription(&client, url).await
    }

    pub async fn get(
        &self,
        url: &str,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        user_agent: Option<String>,
        accept_invalid_certs: bool,
    ) -> Result<HttpResponse> {
        let platform_result = self
            .get_with_tls_mode(
                url,
                proxy_type,
                timeout_secs,
                user_agent.clone(),
                accept_invalid_certs,
                TlsRootMode::PlatformVerifier,
            )
            .await;

        match platform_result {
            Ok(response) => Ok(response),
            Err(err) if !accept_invalid_certs && Self::should_retry_with_static_webpki_roots(&err) => self
                .get_with_tls_mode(
                    url,
                    proxy_type,
                    timeout_secs,
                    user_agent,
                    accept_invalid_certs,
                    TlsRootMode::StaticWebpkiRoots,
                )
                .await
                .map_err(|fallback_err| {
                    fallback_err.context("static webpki roots fallback failed after platform TLS verifier failed")
                }),
            Err(err) => Err(err),
        }
    }

    async fn get_bytes_with_tls_mode(
        &self,
        url: &str,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        max_bytes: usize,
        tls_root_mode: TlsRootMode,
    ) -> Result<Vec<u8>> {
        let client = self
            .create_request_with_tls_mode(proxy_type, timeout_secs, None, false, tls_root_mode)
            .await?;

        let mut response = client
            .get(url)
            .send()
            .await
            .map_err(|e| Self::context_reqwest_error(e, "Request failed"))?;

        let status = response.status();
        if !status.is_success() {
            anyhow::bail!("request failed with status {status}");
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| Self::context_reqwest_error(e, "Failed to read response body"))?
        {
            if body.len() + chunk.len() > max_bytes {
                anyhow::bail!("response exceeded the {max_bytes} byte limit");
            }
            body.extend_from_slice(&chunk);
        }

        Ok(body)
    }

    /// Downloads a binary body, mirroring the TLS fallback of [`Self::get`].
    pub async fn get_bytes(
        &self,
        url: &str,
        proxy_type: ProxyType,
        timeout_secs: Option<u64>,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let platform_result = self
            .get_bytes_with_tls_mode(url, proxy_type, timeout_secs, max_bytes, TlsRootMode::PlatformVerifier)
            .await;

        match platform_result {
            Ok(body) => Ok(body),
            Err(err) if Self::should_retry_with_static_webpki_roots(&err) => self
                .get_bytes_with_tls_mode(url, proxy_type, timeout_secs, max_bytes, TlsRootMode::StaticWebpkiRoots)
                .await
                .map_err(|fallback_err| {
                    fallback_err.context("static webpki roots fallback failed after platform TLS verifier failed")
                }),
            Err(err) => Err(err),
        }
    }
}

/// Logging is origin-only: opaque query strings and short path tokens are secrets too.
pub fn subscription_log_target(raw: &str) -> std::string::String {
    Url::parse(raw)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .map_or_else(
            || "[invalid subscription URL]".to_owned(),
            |u| u.origin().ascii_serialization(),
        )
}

const SUBSCRIPTION_REDIRECT_LIMIT: usize = 3;
fn subscription_redirect(current: &Url, origin: &Url, location: &str) -> Result<Url> {
    let next = current
        .join(location)
        .map_err(|_| anyhow::anyhow!("Invalid subscription redirect"))?;
    anyhow::ensure!(
        next.scheme() == origin.scheme()
            && next.host_str() == origin.host_str()
            && next.port_or_known_default() == origin.port_or_known_default(),
        "Cross-origin subscription redirect refused"
    );
    anyhow::ensure!(
        next.username().is_empty() && next.password().is_none(),
        "Subscription redirect credentials refused"
    );
    Ok(next)
}
fn subscription_request_error(error: &reqwest::Error) -> anyhow::Error {
    // Never retain the reqwest error chain: its URL can contain the subscription token.
    if error.is_timeout() {
        return anyhow::anyhow!("Subscription request timed out; not retried");
    }
    if NetworkManager::is_legacy_tls_protocol_error(error) {
        return anyhow::anyhow!("Subscription server uses legacy TLS; only TLS 1.2/1.3 is supported");
    }
    let mut source = error.source();
    while let Some(cause) = source {
        let message = cause.to_string().to_ascii_lowercase();
        if ["tls handshake eof", "unexpected eof", "connection reset", "connection closed"]
            .iter()
            .any(|closed| message.contains(closed))
        {
            return anyhow::anyhow!("Subscription connection closed; check the selected download route");
        }
        if let Some(tls) = cause.downcast_ref::<rustls::Error>() {
            return match tls {
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
                    anyhow::anyhow!("Subscription certificate verification failed; not retried")
                }
                _ => anyhow::anyhow!("Subscription TLS handshake failed; not retried"),
            };
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::ConnectionRefused => {
                    return anyhow::anyhow!("Subscription connection refused; check the selected download route");
                }
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof => {
                    return anyhow::anyhow!("Subscription connection closed; check the selected download route");
                }
                _ => {}
            }
        }
        source = cause.source();
    }
    if error.is_connect() {
        anyhow::anyhow!("Subscription connection or TLS verification failed; check the selected download route")
    } else if error.is_body() {
        anyhow::anyhow!("Subscription response was interrupted; not retried")
    } else {
        anyhow::anyhow!("Subscription request failed; not retried")
    }
}
async fn bounded_subscription(client: &Client, url: &str) -> Result<HttpResponse> {
    let mut current = Url::parse(url).map_err(|_| anyhow::anyhow!("Invalid subscription URL"))?;
    anyhow::ensure!(
        matches!(current.scheme(), "http" | "https") && current.host_str().is_some(),
        "Unsupported subscription URL scheme"
    );
    let auth = if !current.username().is_empty() {
        let user = percent_encoding::percent_decode_str(current.username()).decode_utf8_lossy();
        let password = percent_encoding::percent_decode_str(current.password().unwrap_or_default()).decode_utf8_lossy();
        Some(format!(
            "Basic {}",
            general_purpose::STANDARD.encode(format!("{user}:{password}"))
        ))
    } else {
        None
    };
    let _ = current.set_username("");
    let _ = current.set_password(None);
    current.set_fragment(None);
    let origin = current.clone();
    for hop in 0..=SUBSCRIPTION_REDIRECT_LIMIT {
        let mut request = client.get(current.clone());
        if let Some(value) = &auth {
            request = request.header("Authorization", value);
        }
        let mut response = request.send().await.map_err(|e| subscription_request_error(&e))?;
        if response.status().is_redirection() {
            anyhow::ensure!(
                hop < SUBSCRIPTION_REDIRECT_LIMIT,
                "Subscription redirect limit exceeded"
            );
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("Subscription redirect has no valid location"))?;
            current = subscription_redirect(&current, &origin, location)?;
            continue;
        }
        let status = response.status();
        anyhow::ensure!(status.is_success(), "Subscription HTTP status {status}");
        let headers = response.headers().clone();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| subscription_request_error(&e))? {
            anyhow::ensure!(
                body.len().saturating_add(chunk.len()) <= 16 * 1024 * 1024,
                "Subscription response exceeds size limit"
            );
            body.extend_from_slice(&chunk);
        }
        let text =
            std::string::String::from_utf8(body).map_err(|_| anyhow::anyhow!("Subscription response is not UTF-8"))?;
        return Ok(HttpResponse::new(status, headers, text.into()));
    }
    anyhow::bail!("Subscription redirect limit exceeded")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "Isolated fixture assertions")]
mod subscription_boundary_tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    fn fixture(reply: &'static str) -> (std::string::String, std::thread::JoinHandle<std::string::String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = [0u8; 8192];
            let count = socket.read(&mut buf).unwrap();
            socket.write_all(reply.as_bytes()).unwrap();
            std::string::String::from_utf8_lossy(&buf[..count]).into_owned()
        });
        (url, thread)
    }
    fn client() -> Client {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }
    #[test]
    fn logs_never_include_userinfo_path_or_bare_query_tokens() {
        assert_eq!(
            subscription_log_target("https://user:password@example.org/shortkey?bare-secret#private"),
            "https://example.org"
        );
        assert_eq!(
            subscription_log_target("https://example.org:8443/token?token=secret"),
            "https://example.org:8443"
        );
        assert_eq!(
            subscription_log_target("not a URL secret"),
            "[invalid subscription URL]"
        );
    }
    #[test]
    fn only_exact_origin_and_no_redirect_credentials_are_allowed() {
        let origin = Url::parse("https://subscription.example/a?private-token").unwrap();
        assert!(subscription_redirect(&origin, &origin, "/next?new-token").is_ok());
        assert!(subscription_redirect(&origin, &origin, "https://subscription.example:443/next").is_ok());
        for location in [
            "http://subscription.example/x",
            "https://subscription.example:444/x",
            "//foreign.example/x?private-token",
            "https://user:password@subscription.example/x",
        ] {
            let error = subscription_redirect(&origin, &origin, location).unwrap_err();
            assert!(!format!("{error:#}").contains("private-token"));
            assert!(!format!("{error:#}").contains("password"));
        }
    }
    #[tokio::test]
    async fn foreign_redirect_is_not_followed_and_token_is_not_in_error() {
        let (url, server) = fixture(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/leak?secret-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let error = bounded_subscription(&client(), &format!("{url}/profile?secret-token"))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Cross-origin subscription redirect refused");
        assert!(server.join().unwrap().starts_with("GET /profile?secret-token HTTP/1.1"));
    }
    #[tokio::test]
    async fn http_failure_is_sanitized_and_never_retried() {
        let (url, server) = fixture("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let error = bounded_subscription(&client(), &format!("{url}/private?secret-token"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("503"));
        assert!(!format!("{error:#}").contains("secret-token"));
        assert!(server.join().is_ok());
    }
    #[tokio::test]
    async fn same_origin_redirect_keeps_auth_local_and_stops_after_three_hops() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..4 {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                requests.push(std::string::String::from_utf8_lossy(&buf[..n]).to_lowercase());
                s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
            requests
        });
        let error = bounded_subscription(&client(), &format!("http://user:password@{address}/start?token"))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Subscription redirect limit exceeded");
        let requests = server.join().unwrap();
        assert!(
            requests
                .iter()
                .all(|r| r.contains("authorization: basic ") && !r.contains("user:password@"))
        );
    }
    #[tokio::test]
    async fn successful_response_preserves_subscription_body() {
        let (url, server) =
            fixture("HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nproxies: []\n\n");
        let response = bounded_subscription(&client(), &url).await.unwrap();
        assert_eq!(response.text(), "proxies: []\n\n");
        assert!(server.join().is_ok());
    }
    #[tokio::test]
    async fn certificate_bypass_option_is_rejected_before_network() {
        let error = NetworkManager::new()
            .get_subscription(
                "https://unused.invalid/private?token",
                ProxyType::None,
                Some(1),
                None,
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Subscription certificate verification must remain enabled"
        );
    }

    #[tokio::test]
    async fn closed_tls_connection_reports_route_failure_without_retaining_the_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut hello = [0u8; 4096];
            assert!(socket.read(&mut hello).unwrap() > 0);
        });
        let error = bounded_subscription(&client(), &format!("https://{address}/shortkey?secret-token"))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Subscription connection closed; check the selected download route"
        );
        assert!(!format!("{error:#}").contains("secret-token"));
        assert!(!format!("{error:#}").contains("shortkey"));
        server.join().unwrap();
    }
}
