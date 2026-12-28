// Copyright 2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// DNS, TCP, TLS, and QUIC connection setup.

#[cfg(feature = "doh")]
use super::dns_msg::{encode_query, parse_records, QTYPE_A, QTYPE_AAAA};
use super::error::{Error, Result};
use super::happy::{self, race_tcp_inner};
use super::http_request::ConnectTo;
use super::proxy::ProxyConfig;
#[cfg(feature = "doh")]
use super::request::{OriginIo, TrackedBody};
use super::skip_verifier::CapturingVerifier;
use super::stats::{format_time, Certificate, HttpStat, ALPN_HTTP2, ALPN_HTTP3};
use super::tcp_info::TcpInfoProbe;
use super::HttpRequest;
use super::SkipVerifier;
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolverConfig, CLOUDFLARE, GOOGLE, QUAD9,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;
#[cfg(feature = "doh")]
use http_body_util::BodyExt;
#[cfg(feature = "doh")]
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "doh")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::{Resumption, WebPkiServerVerifier};
use tokio_rustls::rustls::{ClientConfig, HandshakeKind, RootCertStore};
use tokio_rustls::TlsConnector;

pub(crate) fn crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<tokio_rustls::rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[allow(deprecated)]
            let provider = tokio_rustls::rustls::crypto::ring::default_provider();
            let _ = provider.clone().install_default();
            Arc::new(provider)
        })
        .clone()
}

pub(crate) fn ensure_crypto_provider() {
    let _ = crypto_provider();
}

/// Addresses to try, plus the names the rest of the stack needs.
///
/// `host` is the TLS SNI / HTTP host (the original URI host). `cache_host`
/// is the name that was looked up, after `--connect-to`.
pub(crate) struct Resolved {
    pub addrs: Vec<SocketAddr>,
    pub host: String,
    pub cache_host: String,
    pub cache_port: u16,
}

/// A DNS-over-HTTPS or DNS-over-TLS resolver.
#[cfg(feature = "doh")]
#[derive(Debug, PartialEq)]
struct SecureDns {
    /// Name (or IP) on the resolver's certificate: TLS SNI and DoH `Host`.
    host: String,
    /// Address to dial. The presets pin one; a custom resolver is looked up
    /// by `host` through the system resolver.
    ip: Option<IpAddr>,
    port: u16,
    /// DoH request target.
    path: String,
    dot: bool,
}

#[cfg(feature = "doh")]
const DOH_PATH: &str = "/dns-query";

#[cfg(feature = "doh")]
impl SecureDns {
    fn preset(host: &str, ip: [u8; 4], dot: bool) -> Self {
        Self {
            host: host.to_string(),
            ip: Some(IpAddr::from(ip)),
            port: if dot { 853 } else { 443 },
            path: DOH_PATH.to_string(),
            dot,
        }
    }

    /// A preset name, a DoH URL (`https://host[:port][/path]`) or a DoT
    /// address (`tls://host[:port]`).
    fn parse(server: &str) -> Option<Self> {
        let (provider, dot) = match server.rsplit_once('-') {
            Some((provider, "doh")) => (provider, false),
            Some((provider, "dot")) => (provider, true),
            _ => return Self::parse_url(server),
        };
        match provider {
            "google" => Some(Self::preset("dns.google", [8, 8, 8, 8], dot)),
            "cloudflare" => Some(Self::preset("cloudflare-dns.com", [1, 1, 1, 1], dot)),
            "quad9" => Some(Self::preset("dns.quad9.net", [9, 9, 9, 9], dot)),
            _ => Self::parse_url(server),
        }
    }

    fn parse_url(server: &str) -> Option<Self> {
        let dot = Self::is_url(server)?;
        let uri = server.parse::<http::Uri>().ok()?;
        // `Uri::host` keeps the brackets of an IPv6 literal.
        let host = uri.host()?.trim_matches(['[', ']']);
        if host.is_empty() {
            return None;
        }
        let path = match uri.path_and_query().map(|p| p.as_str()) {
            Some(path) if !dot && path != "/" && !path.is_empty() => path,
            _ => DOH_PATH,
        };
        Some(Self {
            host: host.to_string(),
            ip: host.parse().ok(),
            port: uri.port_u16().unwrap_or(if dot { 853 } else { 443 }),
            path: path.to_string(),
            dot,
        })
    }

    /// `Some(dot)` when `server` is written as a DoH or DoT URL.
    fn is_url(server: &str) -> Option<bool> {
        if server.starts_with("https://") {
            Some(false)
        } else if server.starts_with("tls://") {
            Some(true)
        } else {
            None
        }
    }

    /// `Host` header value for DoH.
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

// Format TLS protocol version for display
fn format_tls_protocol(protocol: &str) -> String {
    match protocol {
        "TLSv1_3" => "tls v1.3".to_string(),
        "TLSv1_2" => "tls v1.2".to_string(),
        "TLSv1_1" => "tls v1.1".to_string(),
        _ => protocol.to_string(),
    }
}

fn cache_servers(req: &HttpRequest) -> String {
    req.dns_servers
        .as_ref()
        .map(|s| s.join(","))
        .unwrap_or_default()
}

fn finish_lookup(
    req: &HttpRequest,
    stat: &mut HttpStat,
    host: String,
    cache_host: String,
    cache_port: u16,
    ips: Vec<IpAddr>,
    valid_until: Instant,
) -> Result<Resolved> {
    if ips.is_empty() {
        // No address means the lookup did not complete: leaving the phase
        // unset is what makes `exit_code()` report a DNS failure.
        stat.dns_lookup = None;
        return Err(Error::Common {
            category: "http".to_string(),
            message: "dns lookup failed".to_string(),
        });
    }
    let addrs: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, cache_port))
        .collect();
    let addrs = happy::interleave(addrs);
    let floor = Instant::now() + Duration::from_secs(1);
    if let Some(cache) = &req.dns_cache {
        cache.put(
            &cache_host,
            cache_port,
            &cache_servers(req),
            req.ip_version.unwrap_or(0),
            addrs.clone(),
            valid_until.max(floor),
        );
    }
    if addrs.len() > 1 {
        stat.candidates = addrs.iter().map(|a| a.to_string()).collect();
    }
    stat.addr = addrs.first().map(|a| a.to_string());
    Ok(Resolved {
        addrs,
        host,
        cache_host,
        cache_port,
    })
}

fn literal_resolved(
    addr: SocketAddr,
    host: String,
    cache_host: String,
    cache_port: u16,
    stat: &mut HttpStat,
) -> Resolved {
    stat.addr = Some(addr.to_string());
    stat.dns_attempted = false;
    Resolved {
        addrs: vec![addr],
        host,
        cache_host,
        cache_port,
    }
}

// Parse X.509 certificates and populate stat fields
pub(crate) fn parse_certificates(certs: &[impl AsRef<[u8]>], stat: &mut HttpStat) {
    let mut certificates = vec![];
    for (index, cert_data) in certs.iter().enumerate() {
        if let Ok((_, cert)) = x509_parser::parse_x509_certificate(cert_data.as_ref()) {
            let subject = cert.subject().to_string();
            let issuer = cert.issuer().to_string();
            let not_before = format_time(cert.validity().not_before.timestamp());
            let not_after_ts = cert.validity().not_after.timestamp();
            let not_after = format_time(not_after_ts);
            if index == 0 {
                stat.subject = Some(subject);
                stat.cert_not_before = Some(not_before);
                stat.cert_not_after = Some(not_after);
                stat.cert_not_after_unix = Some(not_after_ts);
                stat.issuer = Some(issuer);
                if let Ok(Some(sans)) = cert.subject_alternative_name() {
                    let mut domains = vec![];
                    for san in sans.value.general_names.iter() {
                        if let x509_parser::extensions::GeneralName::DNSName(domain) = san {
                            domains.push(domain.to_string());
                        }
                    }
                    stat.cert_domains = Some(domains);
                };
                continue;
            }
            certificates.push(Certificate {
                subject,
                issuer,
                not_before,
                not_after,
            });
        }
    }
    if !certificates.is_empty() {
        stat.certificates = Some(certificates);
    }
}

/// Copy QUIC peer certificates onto `stat` when the handshake has produced
/// them. 0-RTT can return before the certificate is available.
pub(crate) fn capture_quic_certs(conn: &quinn::Connection, stat: &mut HttpStat) {
    if stat.subject.is_some() {
        return;
    }
    if let Some(peer_identity) = conn.peer_identity() {
        if let Ok(certs) = peer_identity.downcast::<Vec<CertificateDer<'static>>>() {
            parse_certificates(&certs, stat);
        }
    }
}

struct ParsedDnsServers {
    plain: Option<ResolverConfig>,
    #[cfg(feature = "doh")]
    secure: Option<SecureDns>,
}

fn parse_dns_servers(dns_servers: Option<&[String]>) -> Result<ParsedDnsServers> {
    let mut server_config: Option<ResolverConfig> = None;
    let mut plain_ips: Vec<IpAddr> = vec![];
    if let Some(dns_servers) = dns_servers {
        for server in dns_servers {
            match server.as_str() {
                "google" => {
                    server_config = Some(ResolverConfig::udp_and_tcp(&GOOGLE));
                    plain_ips.clear();
                    break;
                }
                "cloudflare" => {
                    server_config = Some(ResolverConfig::udp_and_tcp(&CLOUDFLARE));
                    plain_ips.clear();
                    break;
                }
                "quad9" => {
                    server_config = Some(ResolverConfig::udp_and_tcp(&QUAD9));
                    plain_ips.clear();
                    break;
                }
                _ => {
                    #[cfg(feature = "doh")]
                    {
                        if let Some(dns) = SecureDns::parse(server) {
                            return Ok(ParsedDnsServers {
                                plain: None,
                                secure: Some(dns),
                            });
                        }
                        // Written as a DoH/DoT URL but not usable as one:
                        // do not fall back to another resolver silently.
                        if SecureDns::is_url(server).is_some() {
                            return Err(Error::Common {
                                category: "dns".to_string(),
                                message: format!("invalid dns server {server}"),
                            });
                        }
                    }
                    if let Ok(addr) = server.parse::<IpAddr>() {
                        plain_ips.push(addr);
                    }
                }
            }
        }
        if !plain_ips.is_empty() && server_config.is_none() {
            let servers: Vec<NameServerConfig> = plain_ips
                .into_iter()
                .map(NameServerConfig::udp_and_tcp)
                .collect();
            server_config = Some(ResolverConfig::from_parts(None, vec![], servers));
        }
    }
    Ok(ParsedDnsServers {
        plain: server_config,
        #[cfg(feature = "doh")]
        secure: None,
    })
}

fn build_tokio_resolver(
    server_config: Option<ResolverConfig>,
    ip_version: Option<i32>,
) -> Result<TokioResolver> {
    let provider = TokioRuntimeProvider::default();
    let mut builder = if let Some(config) = server_config {
        TokioResolver::builder_with_config(config, provider)
    } else {
        TokioResolver::builder(provider).map_err(|e| Error::Resolve { source: e })?
    };

    if let Some(ip_version) = ip_version {
        match ip_version {
            4 => builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only,
            6 => builder.options_mut().ip_strategy = LookupIpStrategy::Ipv6Only,
            _ => {}
        }
    }

    builder.build().map_err(|e| Error::Resolve { source: e })
}

// Perform DNS resolution
pub(crate) async fn dns_resolve(req: &HttpRequest, stat: &mut HttpStat) -> Result<Resolved> {
    let host = req
        .uri
        .host()
        .ok_or(Error::Common {
            category: "http".to_string(),
            message: "host is required".to_string(),
        })?
        .to_string();
    let port = req.get_port();

    // Apply --connect-to override: redirect target host:port to another host:port.
    // TLS SNI and the HTTP Host header keep using the original `host`.
    let (lookup_host, port) = req
        .connect_to
        .iter()
        .filter_map(|s| ConnectTo::parse(s))
        .find(|ct| ct.matches(&host, port))
        .map(|ct| {
            let h = if ct.dst_host.is_empty() {
                host.clone()
            } else {
                ct.dst_host.clone()
            };
            let p = ct.dst_port.unwrap_or(port);
            (h, p)
        })
        .unwrap_or_else(|| (host.clone(), port));

    if let Ok(addr) = lookup_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(addr, port);
        return Ok(literal_resolved(addr, host, lookup_host, port, stat));
    }

    if let Some(resolve) = &req.resolve {
        let addr = SocketAddr::new(*resolve, port);
        return Ok(literal_resolved(addr, host, lookup_host, port, stat));
    }

    let servers = cache_servers(req);
    if let Some(cache) = &req.dns_cache {
        if let Some(addrs) = cache.get(&lookup_host, port, &servers, req.ip_version.unwrap_or(0)) {
            stat.dns_cached = true;
            stat.dns_lookup = Some(Duration::ZERO);
            stat.dns_attempted = false;
            let winner = addrs[0];
            stat.addr = Some(winner.to_string());
            return Ok(Resolved {
                addrs: vec![winner],
                host,
                cache_host: lookup_host,
                cache_port: port,
            });
        }
    }

    // A real resolver runs from here on.
    stat.dns_attempted = true;

    let dns_timeout = req.dns_limit();
    let parsed = parse_dns_servers(req.dns_servers.as_deref())?;
    #[cfg(feature = "doh")]
    if let Some(dns) = parsed.secure {
        return resolve_secure(req, stat, host, lookup_host, port, dns, dns_timeout).await;
    }

    let resolver = build_tokio_resolver(parsed.plain, req.ip_version)?;
    let (ips, until) = resolve_with_tokio(&resolver, &lookup_host, dns_timeout, stat).await?;
    finish_lookup(req, stat, host, lookup_host, port, ips, until)
}

fn filter_proxy_addrs(
    addrs: Vec<SocketAddr>,
    bind_addr: Option<IpAddr>,
) -> Result<Vec<SocketAddr>> {
    let filtered = filter_bind(addrs, bind_addr);
    if filtered.is_empty() {
        Err(Error::Common {
            category: "tcp".to_string(),
            message: "no address matches --bind".to_string(),
        })
    } else {
        Ok(filtered)
    }
}

/// Resolve a proxy host without touching `stat.dns_attempted` or
/// `stat.dns_lookup` (those belong strictly to origin resolution).
pub(crate) async fn resolve_proxy(
    req: &HttpRequest,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return filter_proxy_addrs(vec![SocketAddr::new(ip, port)], req.bind_addr);
    }

    let servers = cache_servers(req);
    let ip_version = req.ip_version.unwrap_or(0);
    if let Some(cache) = &req.dns_cache {
        if let Some(addrs) = cache.get(host, port, &servers, ip_version) {
            return filter_proxy_addrs(addrs, req.bind_addr);
        }
    }

    let parsed = parse_dns_servers(req.dns_servers.as_deref())?;
    let resolver = build_tokio_resolver(parsed.plain, req.ip_version)?;
    resolve_proxy_with_resolver(req, host, port, &resolver).await
}

async fn resolve_proxy_with_resolver(
    req: &HttpRequest,
    host: &str,
    port: u16,
    resolver: &TokioResolver,
) -> Result<Vec<SocketAddr>> {
    let (ips, valid_until) = lookup_with_tokio(resolver, host, req.dns_limit()).await?;
    if ips.is_empty() {
        return Err(Error::Common {
            category: "tcp".to_string(),
            message: "proxy dns lookup failed".to_string(),
        });
    }
    let addrs: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    let addrs = happy::interleave(addrs);
    if let Some(cache) = &req.dns_cache {
        let floor = Instant::now() + Duration::from_secs(1);
        cache.put(
            host,
            port,
            &cache_servers(req),
            req.ip_version.unwrap_or(0),
            addrs.clone(),
            valid_until.max(floor),
        );
    }
    filter_proxy_addrs(addrs, req.bind_addr)
}

async fn lookup_with_tokio(
    resolver: &TokioResolver,
    lookup_host: &str,
    dns_timeout: Duration,
) -> Result<(Vec<IpAddr>, Instant)> {
    let lookup = timeout(dns_timeout, resolver.lookup_ip(lookup_host))
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Resolve { source: e })?;
    let until = lookup.valid_until();
    let ips: Vec<IpAddr> = lookup.iter().collect();
    Ok((ips, until))
}

async fn resolve_with_tokio(
    resolver: &TokioResolver,
    lookup_host: &str,
    dns_timeout: Duration,
    stat: &mut HttpStat,
) -> Result<(Vec<IpAddr>, Instant)> {
    let dns_start = Instant::now();
    let result = lookup_with_tokio(resolver, lookup_host, dns_timeout).await?;
    stat.dns_lookup = Some(dns_start.elapsed());
    Ok(result)
}

#[cfg(feature = "doh")]
async fn resolve_secure(
    req: &HttpRequest,
    stat: &mut HttpStat,
    host: String,
    lookup_host: String,
    port: u16,
    dns: SecureDns,
    dns_timeout: Duration,
) -> Result<Resolved> {
    // Evaluate `--connect-to` pinning, TLS connector, ServerName, and DNS wire
    // queries before starting the resolver timer.
    // `--connect-to` naming the resolver pins the address to dial, as it
    // does for the origin: the certificate is still checked against
    // `dns.host`.
    let pinned = req
        .connect_to
        .iter()
        .filter_map(|s| ConnectTo::parse(s))
        .find(|ct| ct.names(&dns.host, dns.port));
    enum DialTarget<'a> {
        Host(&'a str, u16),
        Ip(IpAddr, u16),
    }
    let dial_target = match (&pinned, dns.ip) {
        (Some(ct), _) => {
            let host = if ct.dst_host.is_empty() {
                dns.host.as_str()
            } else {
                ct.dst_host.as_str()
            };
            DialTarget::Host(host, ct.dst_port.unwrap_or(dns.port))
        }
        (None, Some(ip)) => DialTarget::Ip(ip, dns.port),
        (None, None) => DialTarget::Host(dns.host.as_str(), dns.port),
    };
    let alpn = if dns.dot {
        vec![b"dot".to_vec()]
    } else {
        // RFC 8484 recommends HTTP/2, and some resolvers speak nothing
        // else.
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    let (connector, server_name) = build_tls_connector(&dns.host, alpn, req.skip_verify)?;
    let authority = dns.authority();
    let qtypes: Vec<u16> = match req.ip_version {
        Some(4) => vec![QTYPE_A],
        Some(6) => vec![QTYPE_AAAA],
        _ => vec![QTYPE_A, QTYPE_AAAA],
    };
    let queries: Vec<Vec<u8>> = qtypes
        .into_iter()
        .enumerate()
        .map(|(i, qtype)| encode_query((i as u16) + 1, &lookup_host, qtype))
        .collect();

    let dns_start = Instant::now();
    let work = async {
        let tcp = match dial_target {
            DialTarget::Host(host, port) => TcpStream::connect((host, port)).await,
            DialTarget::Ip(ip, port) => TcpStream::connect((ip, port)).await,
        }
        .map_err(|e| Error::Io { source: e })?;
        let tls = tls_connect_with(connector, server_name, tcp, None).await?;
        let connect_at = dns_start.elapsed();
        let mut transport = if dns.dot {
            SecureTransport::Dot(Box::new(tls))
        } else if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            let io: OriginIo = Box::new(tls);
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
                    .await
                    .map_err(|e| Error::Hyper { source: e })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            SecureTransport::Doh2(sender)
        } else {
            let io: OriginIo = Box::new(tls);
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
                .await
                .map_err(|e| Error::Hyper { source: e })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            SecureTransport::Doh1(sender)
        };
        let mut answers = Vec::with_capacity(queries.len());
        match &mut transport {
            // HTTP/2 multiplexes, so every record type is asked for at once
            // and the lookup costs one round trip.
            SecureTransport::Doh2(sender) => {
                let exchanges = queries.iter().map(|query| {
                    let mut sender = sender.clone();
                    let (authority, path) = (&authority, &dns.path);
                    async move { doh2_exchange(&mut sender, authority, path, query).await }
                });
                answers = futures::future::join_all(exchanges).await;
            }
            SecureTransport::Doh1(sender) => {
                for query in &queries {
                    answers.push(doh1_exchange(sender, &authority, &dns.path, query).await);
                }
            }
            SecureTransport::Dot(tls) => {
                for query in &queries {
                    answers.push(dot_exchange(&mut **tls, query).await);
                }
            }
        }
        let mut records = Vec::new();
        let mut any_ok = false;
        let mut last_err: Option<Error> = None;
        for result in answers {
            match result {
                Ok(msg) => match parse_records(&msg) {
                    Ok(recs) => {
                        any_ok = true;
                        records.extend(recs);
                    }
                    Err(e) => {
                        last_err = Some(Error::Common {
                            category: "dns".to_string(),
                            message: e,
                        });
                    }
                },
                Err(e) => last_err = Some(e),
            }
        }
        if !any_ok {
            return Err(last_err.unwrap_or(Error::Common {
                category: "dns".to_string(),
                message: "dns lookup failed".to_string(),
            }));
        }
        Ok((connect_at, records))
    };

    let (connect_at, records) = timeout(dns_timeout, work)
        .await
        .map_err(|e| Error::Timeout { source: e })??;
    stat.dns_connect = Some(connect_at);
    stat.dns_lookup = Some(dns_start.elapsed());
    let min_ttl = records.iter().map(|r| r.ttl).min().unwrap_or(1).max(1);
    let ips = records.into_iter().map(|r| r.addr).collect();
    let until = Instant::now() + Duration::from_secs(min_ttl as u64);
    finish_lookup(req, stat, host, lookup_host, port, ips, until)
}

/// The connection to a DoH/DoT resolver once TLS is up.
#[cfg(feature = "doh")]
enum SecureTransport {
    Dot(Box<TlsStream<TcpStream>>),
    /// DoH over HTTP/1.1, for a resolver that does not negotiate `h2`.
    Doh1(hyper::client::conn::http1::SendRequest<TrackedBody>),
    Doh2(hyper::client::conn::http2::SendRequest<TrackedBody>),
}

#[cfg(feature = "doh")]
fn build_doh_request(
    uri: String,
    host_header: Option<&str>,
    query: &[u8],
) -> Result<http::Request<TrackedBody>> {
    let (body, _) = TrackedBody::new(bytes::Bytes::copy_from_slice(query));
    let mut builder = http::Request::post(uri)
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message");
    if let Some(host) = host_header {
        builder = builder.header(http::header::HOST, host);
    }
    builder.body(body).map_err(|e| Error::Http { source: e })
}

#[cfg(feature = "doh")]
async fn read_doh_response(response: http::Response<hyper::body::Incoming>) -> Result<Vec<u8>> {
    if response.status() != http::StatusCode::OK {
        return Err(Error::Common {
            category: "dns".to_string(),
            message: format!("doh status {}", response.status().as_u16()),
        });
    }
    let mut body = response.into_body();
    let mut message = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| Error::Hyper { source: e })?;
        if let Ok(data) = frame.into_data() {
            message.extend_from_slice(&data);
            // A DNS message is at most 65535 bytes.
            if message.len() > usize::from(u16::MAX) {
                return Err(Error::Common {
                    category: "dns".to_string(),
                    message: "doh response too large".to_string(),
                });
            }
        }
    }
    Ok(message)
}

/// One DoH query over HTTP/1.1.
#[cfg(feature = "doh")]
async fn doh1_exchange(
    sender: &mut hyper::client::conn::http1::SendRequest<TrackedBody>,
    authority: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>> {
    let request = build_doh_request(path.to_string(), Some(authority), query)?;
    sender
        .ready()
        .await
        .map_err(|e| Error::Hyper { source: e })?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| Error::Hyper { source: e })?;
    read_doh_response(response).await
}

/// One DoH query over HTTP/2.
#[cfg(feature = "doh")]
async fn doh2_exchange(
    sender: &mut hyper::client::conn::http2::SendRequest<TrackedBody>,
    authority: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>> {
    let request = build_doh_request(format!("https://{authority}{path}"), None, query)?;
    sender
        .ready()
        .await
        .map_err(|e| Error::Hyper { source: e })?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| Error::Hyper { source: e })?;
    read_doh_response(response).await
}

#[cfg(feature = "doh")]
async fn dot_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if query.len() > u16::MAX as usize {
        return Err(Error::Common {
            category: "dns".to_string(),
            message: "dot query too large".to_string(),
        });
    }
    let len = (query.len() as u16).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| Error::Io { source: e })?;
    stream
        .write_all(query)
        .await
        .map_err(|e| Error::Io { source: e })?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::Io { source: e })?;
    let n = u16::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; n];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| Error::Io { source: e })?;
    Ok(body)
}

fn filter_bind(mut addrs: Vec<SocketAddr>, bind_addr: Option<IpAddr>) -> Vec<SocketAddr> {
    if let Some(bind) = bind_addr {
        addrs.retain(|a| a.is_ipv6() == bind.is_ipv6());
    }
    addrs
}

// Establish TCP connection. Multiple addresses are raced (RFC 8305).
//
// Returns the live `TcpStream`, an optional [`TcpInfoProbe`], and the address
// that won. `stat.tcp_connect` is the wall time of the race.
pub(crate) async fn tcp_connect(
    addrs: Vec<SocketAddr>,
    tcp_timeout: Duration,
    bind_addr: Option<IpAddr>,
    stat: &mut HttpStat,
) -> Result<(TcpStream, Option<TcpInfoProbe>, SocketAddr)> {
    let addrs = filter_bind(addrs, bind_addr);
    if addrs.is_empty() {
        return Err(Error::Common {
            category: "tcp".to_string(),
            message: "no address matches --bind".to_string(),
        });
    }
    let tcp_start = Instant::now();
    // One outer timeout. Per-attempt timers would be shorter than the 250 ms
    // stagger and would retire a candidate before the next one starts.
    let (winner, tcp_stream) = timeout(tcp_timeout, race_tcp_inner(addrs, bind_addr))
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Io { source: e })?;
    stat.tcp_connect = Some(tcp_start.elapsed());
    stat.addr = Some(winner.to_string());
    let (baseline, probe) = TcpInfoProbe::capture(&tcp_stream);
    stat.tcp_info_post_connect = baseline;
    Ok((tcp_stream, probe, winner))
}

static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

/// The platform trust store, read once per process. Reading it is slow
/// (about 80 ms on macOS), so callers fetch it before they start a phase
/// timer.
fn root_store() -> Arc<RootCertStore> {
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            Arc::new(roots)
        })
        .clone()
}

/// Whether `req` opens a TLS or QUIC session: to the origin, to an
/// `https://` proxy, or to a DoH/DoT resolver.
fn uses_tls(req: &HttpRequest) -> bool {
    #[cfg(feature = "doh")]
    let secure_dns = req
        .dns_servers
        .iter()
        .flatten()
        .any(|s| SecureDns::parse(s).is_some());
    #[cfg(not(feature = "doh"))]
    let secure_dns = false;
    matches!(req.uri.scheme_str(), Some("https" | "grpcs"))
        || req.alpn_protocols.iter().any(|p| p == ALPN_HTTP3)
        || req
            .proxy
            .as_deref()
            .and_then(ProxyConfig::parse)
            .is_some_and(|p| p.tls)
        || secure_dns
}

/// Read the trust store ahead of a request that needs it, so the cost stays
/// out of `total` as well as out of the individual phases.
pub(crate) fn preload_roots(req: &HttpRequest) {
    if uses_tls(req) {
        root_store();
    }
}

fn client_auth(
    builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
    cert_pem: Option<&[u8]>,
    key_pem: Option<&[u8]>,
) -> Result<ClientConfig> {
    if let (Some(cert_pem), Some(key_pem)) = (cert_pem, key_pem) {
        let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Common {
                category: "cert".to_string(),
                message: e.to_string(),
            })?;
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| Error::Common {
            category: "key".to_string(),
            message: e.to_string(),
        })?;
        builder
            .with_client_auth_cert(cert_chain, key)
            .map_err(|e| Error::Rustls { source: e })
    } else {
        Ok(builder.with_no_client_auth())
    }
}

fn build_tls_connector(
    host: &str,
    alpn: Vec<Vec<u8>>,
    skip_verify: bool,
) -> Result<(TlsConnector, ServerName<'static>)> {
    let builder = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Rustls { source: e })?
        .with_root_certificates(root_store());
    let mut config = builder.with_no_client_auth();
    if skip_verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(SkipVerifier));
    }
    config.alpn_protocols = alpn;
    let connector = TlsConnector::from(Arc::new(config));
    let name = host
        .to_string()
        .try_into()
        .map_err(|e| Error::InvalidDnsName { source: e })?;
    Ok((connector, name))
}

async fn tls_connect_with<S>(
    connector: TlsConnector,
    name: ServerName<'static>,
    stream: S,
    tls_timeout: Option<Duration>,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake = connector.connect(name, stream);
    let tls = if let Some(limit) = tls_timeout {
        timeout(limit, handshake)
            .await
            .map_err(|e| Error::Timeout { source: e })?
    } else {
        handshake.await
    }
    .map_err(|e| Error::Io { source: e })?;
    Ok(tls)
}

/// TLS to a proxy or a DoH/DoT server. Does not write origin certificate
/// fields into `stat`.
pub(crate) async fn tls_connect_stream<S>(
    host: &str,
    stream: S,
    alpn: Vec<Vec<u8>>,
    skip_verify: bool,
    tls_timeout: Option<Duration>,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (connector, name) = build_tls_connector(host, alpn, skip_verify)?;
    tls_connect_with(connector, name, stream, tls_timeout).await
}

// Perform TLS handshake
pub(crate) async fn tls_handshake<S>(
    host: String,
    tcp_stream: S,
    http_req: &HttpRequest,
    stat: &mut HttpStat,
) -> Result<(TlsStream<S>, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Fetched and built before the clock starts: loading roots, parsing mTLS
    // PEMs, constructing the verifier/connector, and validating the SNI name
    // are not part of the network handshake.
    let roots = root_store();
    let builder = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Rustls { source: e })?
        .with_root_certificates(roots.clone());
    let mut config = client_auth(
        builder,
        http_req.client_cert.as_deref(),
        http_req.client_key.as_deref(),
    )?;

    let ocsp_handle: Option<Arc<std::sync::OnceLock<bool>>> = if http_req.skip_verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(SkipVerifier));
        None
    } else {
        let inner = WebPkiServerVerifier::builder_with_provider(roots, crypto_provider())
            .build()
            .map_err(|e| Error::Common {
                category: "tls".to_string(),
                message: e.to_string(),
            })?;
        let (capturing, handle) = CapturingVerifier::new(inner);
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(capturing));
        Some(handle)
    };

    config.enable_early_data = true;
    if let Some(store) = &http_req.tls_session_store {
        config.resumption = Resumption::store(store.clone());
    }

    config.alpn_protocols = http_req
        .alpn_protocols
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();

    let connector = TlsConnector::from(Arc::new(config));
    let server_name: ServerName<'_> = host
        .try_into()
        .map_err(|e| Error::InvalidDnsName { source: e })?;
    let tls_limit = http_req.tls_limit();
    let tls_start = Instant::now();
    let tls_stream = timeout(tls_limit, connector.connect(server_name, tcp_stream))
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Io { source: e })?;
    stat.tls_handshake = Some(tls_start.elapsed());

    let (_, session) = tls_stream.get_ref();

    stat.tls = session
        .protocol_version()
        .map(|v| format_tls_protocol(v.as_str().unwrap_or_default()));

    stat.tls_resumed = session
        .handshake_kind()
        .map(|k| matches!(k, HandshakeKind::Resumed));
    if matches!(stat.tls_resumed, Some(true)) {
        stat.tls_early_data_accepted = Some(session.is_early_data_accepted());
    }
    if let Some(handle) = &ocsp_handle {
        stat.tls_ocsp_stapled = handle.get().copied();
    }

    if let Some(certs) = session.peer_certificates() {
        parse_certificates(certs, stat);
    }

    if let Some(cipher) = session.negotiated_cipher_suite() {
        let cipher = format!("{cipher:?}");
        if let Some((_, cipher)) = cipher.split_once("_") {
            stat.cert_cipher = Some(cipher.to_string());
        } else {
            stat.cert_cipher = Some(cipher);
        }
    }

    let mut is_http2 = false;
    if let Some(protocol) = session.alpn_protocol() {
        let alpn = String::from_utf8_lossy(protocol).to_string();
        is_http2 = alpn == ALPN_HTTP2;
        stat.alpn = Some(alpn);
    }
    Ok((tls_stream, is_http2))
}

/// A QUIC connection plus the endpoint that owns its socket.
///
/// `early` is set only for the single-address 0-RTT path. Await it after
/// `stat.total` is recorded; `Ok` from `into_0rtt` is not a completed handshake.
pub(crate) struct QuicConnect {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub early: Option<quinn::ZeroRttAccepted>,
}

fn quic_client_config(
    http_req: &HttpRequest,
    roots: Arc<RootCertStore>,
) -> Result<quinn::ClientConfig> {
    let builder = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Rustls { source: e })?
        .with_root_certificates(roots);
    let mut config = client_auth(
        builder,
        http_req.client_cert.as_deref(),
        http_req.client_key.as_deref(),
    )?;
    config.enable_early_data = true;
    if let Some(store) = &http_req.tls_session_store {
        config.resumption = Resumption::store(store.clone());
    }
    config.alpn_protocols = vec![ALPN_HTTP3.as_bytes().to_vec()];
    if http_req.skip_verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(SkipVerifier));
    }
    let h3_config =
        quinn::crypto::rustls::QuicClientConfig::try_from(config).map_err(|e| Error::Common {
            category: "quic".to_string(),
            message: e.to_string(),
        })?;
    Ok(quinn::ClientConfig::new(Arc::new(h3_config)))
}

fn bind_endpoint(
    v6: bool,
    bind: Option<IpAddr>,
    config: quinn::ClientConfig,
) -> Result<quinn::Endpoint> {
    let addr: SocketAddr = match bind {
        Some(ip) => SocketAddr::new(ip, 0),
        None if v6 => "[::]:0".parse().unwrap(),
        None => "0.0.0.0:0".parse().unwrap(),
    };
    let mut endpoint = quinn::Endpoint::client(addr).map_err(|e| Error::Io { source: e })?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

fn start_quic(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    host: &str,
) -> Result<quinn::Connecting> {
    endpoint
        .connect(addr, host)
        .map_err(|e| Error::QuicConnect { source: e })
}

fn family_endpoint<'a>(
    addr: SocketAddr,
    ep4: &'a Option<quinn::Endpoint>,
    ep6: &'a Option<quinn::Endpoint>,
) -> &'a quinn::Endpoint {
    if addr.is_ipv6() {
        ep6.as_ref().expect("v6 endpoint")
    } else {
        ep4.as_ref().expect("v4 endpoint")
    }
}

async fn finish_quic(
    addr: SocketAddr,
    connecting: quinn::Connecting,
) -> Result<(SocketAddr, quinn::Connection)> {
    let conn = connecting
        .await
        .map_err(|e| Error::QuicConnection { source: e })?;
    Ok((addr, conn))
}

fn bind_quic_endpoints(
    addrs: &[SocketAddr],
    bind: Option<IpAddr>,
    config: quinn::ClientConfig,
) -> Result<(Option<quinn::Endpoint>, Option<quinn::Endpoint>)> {
    let need_v4 = addrs.iter().any(|a| a.is_ipv4());
    let need_v6 = addrs.iter().any(|a| a.is_ipv6());
    match (need_v4, need_v6) {
        (true, true) => Ok((
            Some(bind_endpoint(false, bind, config.clone())?),
            Some(bind_endpoint(true, bind, config)?),
        )),
        (true, false) => Ok((Some(bind_endpoint(false, bind, config)?), None)),
        (false, true) => Ok((None, Some(bind_endpoint(true, bind, config)?))),
        (false, false) => Ok((None, None)),
    }
}

async fn race_quic(
    host: &str,
    addrs: Vec<SocketAddr>,
    ep4: Option<quinn::Endpoint>,
    ep6: Option<quinn::Endpoint>,
) -> Result<(quinn::Endpoint, quinn::Connection, SocketAddr)> {
    let mut pending: VecDeque<SocketAddr> = addrs.into();
    let mut inflight = FuturesUnordered::new();
    let first = pending.pop_front().ok_or(Error::Common {
        category: "quic".to_string(),
        message: "dns lookup returned no address".to_string(),
    })?;
    let connecting = start_quic(family_endpoint(first, &ep4, &ep6), first, host)?;
    inflight.push(finish_quic(first, connecting));

    let mut stagger = Box::pin(tokio::time::sleep(Duration::from_millis(250)));
    let mut last_err = Error::Common {
        category: "quic".to_string(),
        message: "quic connect failed".to_string(),
    };
    let (winner, conn) = loop {
        tokio::select! {
            _ = &mut stagger, if !pending.is_empty() => {
                if let Some(addr) = pending.pop_front() {
                    match start_quic(family_endpoint(addr, &ep4, &ep6), addr, host) {
                        Ok(connecting) => {
                            inflight.push(finish_quic(addr, connecting));
                        }
                        Err(e) => {
                            last_err = e;
                            if inflight.is_empty() && pending.is_empty() {
                                return Err(last_err);
                            }
                        }
                    }
                }
                stagger = Box::pin(tokio::time::sleep(Duration::from_millis(250)));
            }
            done = inflight.next(), if !inflight.is_empty() => {
                match done {
                    Some(Ok(pair)) => break pair,
                    Some(Err(err)) => {
                        last_err = err;
                        if inflight.is_empty() && pending.is_empty() {
                            return Err(last_err);
                        }
                    }
                    None => return Err(last_err),
                }
            }
        }
    };

    let endpoint = if winner.is_ipv6() {
        drop(ep4);
        ep6.expect("v6 endpoint")
    } else {
        drop(ep6);
        ep4.expect("v4 endpoint")
    };
    Ok((endpoint, conn, winner))
}

// Establish a QUIC connection. Full handshakes are raced across addresses.
// 0-RTT is used only when a single address remains: `into_0rtt` succeeds
// locally and would otherwise win the race against a blackholed path.
pub(crate) async fn quic_connect(
    host: String,
    addrs: Vec<SocketAddr>,
    http_req: &HttpRequest,
    stat: &mut HttpStat,
) -> Result<QuicConnect> {
    // Fetched and prepared before the clock starts: reading the trust store,
    // building the QUIC config, and binding local UDP sockets are not part
    // of the QUIC packet handshake.
    let roots = root_store();
    let overall = http_req.quic_limit();
    let addrs = filter_bind(addrs, http_req.bind_addr);
    if addrs.is_empty() {
        return Err(Error::Common {
            category: "quic".to_string(),
            message: "no address matches --bind".to_string(),
        });
    }
    let config = quic_client_config(http_req, roots)?;
    let addrs = happy::interleave(addrs);
    let (ep4, ep6) = bind_quic_endpoints(&addrs, http_req.bind_addr, config)?;
    // QUIC is always TLS 1.3. Same spelling as a TCP connection reports.
    stat.tls = Some(format_tls_protocol("TLSv1_3"));
    stat.alpn = Some(ALPN_HTTP3.to_string());

    let quic_start = Instant::now();
    let connected = if addrs.len() == 1 {
        let addr = addrs[0];
        let endpoint = if addr.is_ipv6() {
            ep6.expect("v6 endpoint")
        } else {
            ep4.expect("v4 endpoint")
        };
        let connecting = start_quic(&endpoint, addr, &host)?;
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => {
                stat.tls_resumed = Some(true);
                stat.quic_connect = Some(quic_start.elapsed());
                stat.addr = Some(addr.to_string());
                capture_quic_certs(&conn, stat);
                return Ok(QuicConnect {
                    endpoint,
                    conn,
                    early: Some(accepted),
                });
            }
            Err(connecting) => {
                let conn = timeout(overall, connecting)
                    .await
                    .map_err(|e| Error::Timeout { source: e })?
                    .map_err(|e| Error::QuicConnection { source: e })?;
                (endpoint, conn, addr, false)
            }
        }
    } else {
        let (endpoint, conn, addr) = timeout(overall, race_quic(&host, addrs, ep4, ep6))
            .await
            .map_err(|e| Error::Timeout { source: e })??;
        (endpoint, conn, addr, false)
    };

    let (endpoint, conn, addr, _resumed) = connected;
    stat.tls_resumed = Some(false);
    stat.quic_connect = Some(quic_start.elapsed());
    stat.addr = Some(addr.to_string());
    capture_quic_certs(&conn, stat);
    Ok(QuicConnect {
        endpoint,
        conn,
        early: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(url: &str) -> HttpRequest {
        HttpRequest::try_from(url).unwrap()
    }

    #[test]
    fn root_store_is_read_once() {
        assert!(Arc::ptr_eq(&root_store(), &root_store()));
    }

    #[test]
    fn uses_tls_follows_the_origin_scheme() {
        assert!(uses_tls(&req("https://example.com/")));
        assert!(uses_tls(&req("grpcs://example.com/")));
        assert!(!uses_tls(&req("http://example.com/")));
        assert!(!uses_tls(&req("grpc://example.com/")));
    }

    #[test]
    fn uses_tls_for_http3() {
        let mut http3 = req("http://example.com/");
        http3.alpn_protocols = vec![ALPN_HTTP3.to_string()];
        assert!(uses_tls(&http3));
    }

    #[test]
    fn uses_tls_for_an_https_proxy_only() {
        let mut proxied = req("http://example.com/");
        proxied.proxy = Some("https://proxy.local:8443".to_string());
        assert!(uses_tls(&proxied));
        for plain in ["http://proxy.local:8080", "socks5://proxy.local:1080"] {
            proxied.proxy = Some(plain.to_string());
            assert!(!uses_tls(&proxied), "{plain}");
        }
    }

    #[test]
    fn uses_tls_for_secure_dns_presets() {
        let mut dns = req("http://example.com/");
        dns.dns_servers = Some(vec!["1.1.1.1".to_string(), "cloudflare".to_string()]);
        assert!(!uses_tls(&dns));
        for secure in [
            "cloudflare-doh",
            "quad9-dot",
            "https://dns.example.com/dns-query",
            "tls://dns.example.com",
        ] {
            dns.dns_servers = Some(vec![secure.to_string()]);
            assert_eq!(uses_tls(&dns), cfg!(feature = "doh"), "{secure}");
        }
    }

    #[cfg(feature = "doh")]
    #[test]
    fn secure_dns_presets_pin_an_address() {
        let doh = SecureDns::parse("google-doh").unwrap();
        assert_eq!(
            doh,
            SecureDns {
                host: "dns.google".to_string(),
                ip: Some(IpAddr::from([8, 8, 8, 8])),
                port: 443,
                path: "/dns-query".to_string(),
                dot: false,
            }
        );
        let dot = SecureDns::parse("quad9-dot").unwrap();
        assert_eq!(
            (dot.host.as_str(), dot.ip, dot.port, dot.dot),
            ("dns.quad9.net", Some(IpAddr::from([9, 9, 9, 9])), 853, true)
        );
        for name in [
            "cloudflare-doh",
            "cloudflare-dot",
            "quad9-doh",
            "google-dot",
        ] {
            assert!(SecureDns::parse(name).is_some(), "{name}");
        }
    }

    #[cfg(feature = "doh")]
    #[test]
    fn secure_dns_parses_doh_urls() {
        let dns = SecureDns::parse("https://dns.example.com").unwrap();
        assert_eq!(
            (
                dns.host.as_str(),
                dns.ip,
                dns.port,
                dns.path.as_str(),
                dns.dot
            ),
            ("dns.example.com", None, 443, "/dns-query", false)
        );
        assert_eq!(dns.authority(), "dns.example.com");

        let dns = SecureDns::parse("https://my-doh.example.com:8443/custom/abc?x=1").unwrap();
        assert_eq!(
            (dns.host.as_str(), dns.port, dns.path.as_str()),
            ("my-doh.example.com", 8443, "/custom/abc?x=1")
        );
        assert_eq!(dns.authority(), "my-doh.example.com:8443");

        // An IP literal is dialed directly, with no lookup of its own.
        let dns = SecureDns::parse("https://1.1.1.1/dns-query").unwrap();
        assert_eq!(dns.ip, Some(IpAddr::from([1, 1, 1, 1])));
        let dns = SecureDns::parse("https://[2606:4700:4700::1111]/dns-query").unwrap();
        assert_eq!(dns.host, "2606:4700:4700::1111");
        assert!(dns.ip.is_some_and(|ip| ip.is_ipv6()));
        assert_eq!(dns.authority(), "[2606:4700:4700::1111]");
    }

    #[cfg(feature = "doh")]
    #[test]
    fn secure_dns_parses_dot_addresses() {
        let dns = SecureDns::parse("tls://dns.example.com").unwrap();
        assert_eq!(
            (dns.host.as_str(), dns.ip, dns.port, dns.dot),
            ("dns.example.com", None, 853, true)
        );
        let dns = SecureDns::parse("tls://9.9.9.9:8853").unwrap();
        assert_eq!(
            (dns.ip, dns.port, dns.dot),
            (Some(IpAddr::from([9, 9, 9, 9])), 8853, true)
        );
    }

    #[cfg(feature = "doh")]
    #[test]
    fn secure_dns_ignores_everything_else() {
        for server in [
            "google",
            "1.1.1.1",
            "unknown-doh",
            "http://dns.example.com/dns-query",
            "https://",
            "tls://",
            "",
        ] {
            assert_eq!(SecureDns::parse(server), None, "{server}");
        }
    }

    fn test_cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
        let key = rcgen::KeyPair::generate().expect("test key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("test cert params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let cert = params.self_signed(&key).expect("self-signed test cert");
        let key_pem = key.serialize_pem();
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).expect("test key der");
        (vec![cert.der().clone()], key_der, key_pem)
    }

    fn test_tls_server_config(alpn: &[&str]) -> (Arc<tokio_rustls::rustls::ServerConfig>, String) {
        let (chain, key, key_pem) = test_cert();
        let mut config =
            tokio_rustls::rustls::ServerConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .expect("test server config");
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        (Arc::new(config), key_pem)
    }

    fn dns_answer_for_test(query: &[u8]) -> Vec<u8> {
        let mut end = 12;
        let mut name = String::new();
        while let Some(&len) = query.get(end) {
            end += 1;
            if len == 0 {
                break;
            }
            let label = query.get(end..end + len as usize).unwrap_or_default();
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            name.push('.');
            end += len as usize;
        }
        let qtype = u16::from_be_bytes([
            query.get(end).copied().unwrap_or_default(),
            query.get(end + 1).copied().unwrap_or_default(),
        ]);
        end += 4;
        let known = name.ends_with("origin.test.");
        let answers = u16::from(known && qtype == 1);
        let flags: u16 = if known { 0x8180 } else { 0x8183 };
        let mut message = query.get(..2).unwrap_or(&[0, 0]).to_vec();
        message.extend_from_slice(&flags.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&answers.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0]);
        message.extend_from_slice(query.get(12..end).unwrap_or_default());
        if answers == 1 {
            message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        }
        message
    }

    #[tokio::test]
    async fn resolve_with_tokio_records_lookup_and_preserves_dns_exit_code() {
        use hickory_resolver::config::ConnectionConfig;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp dns");
        let udp_addr = socket.local_addr().expect("udp dns addr");
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let answer = dns_answer_for_test(&buf[..len]);
                let _ = socket.send_to(&answer, peer).await;
            }
        });

        let mut conn = ConnectionConfig::udp();
        conn.port = udp_addr.port();
        let ns = NameServerConfig::new(udp_addr.ip(), true, vec![conn]);
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
        let resolver = builder.build().expect("build test resolver");

        let mut stat = HttpStat {
            dns_attempted: true,
            ..Default::default()
        };
        let (ips, until) = resolve_with_tokio(
            &resolver,
            "www.origin.test",
            Duration::from_secs(2),
            &mut stat,
        )
        .await
        .expect("udp lookup");
        assert_eq!(ips, vec![IpAddr::from([127, 0, 0, 1])]);
        assert!(stat.dns_lookup.is_some());
        let resolved = finish_lookup(
            &req("http://www.origin.test/"),
            &mut stat,
            "www.origin.test".to_string(),
            "www.origin.test".to_string(),
            80,
            ips,
            until,
        )
        .expect("finish lookup");
        assert_eq!(
            resolved.addrs,
            vec![SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 80)]
        );

        let mut fail_stat = HttpStat {
            dns_attempted: true,
            ..Default::default()
        };
        let err = resolve_with_tokio(
            &resolver,
            "missing.invalid",
            Duration::from_secs(2),
            &mut fail_stat,
        )
        .await
        .unwrap_err();
        assert!(fail_stat.dns_lookup.is_none());
        fail_stat.error = Some(err.to_string());
        assert_eq!(fail_stat.exit_code(), 2);

        server.abort();
    }

    #[cfg(feature = "doh")]
    #[tokio::test]
    async fn resolve_secure_records_timing_and_preserves_dns_exit_code() {
        let (server_cfg, _) = test_tls_server_config(&["dot"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dot listener");
        let dot_addr = listener.local_addr().expect("dot addr");
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    loop {
                        let mut len_buf = [0u8; 2];
                        if tls.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let mut query = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                        if tls.read_exact(&mut query).await.is_err() {
                            break;
                        }
                        let answer = dns_answer_for_test(&query);
                        if tls
                            .write_all(&(answer.len() as u16).to_be_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if tls.write_all(&answer).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut ok_req = req("http://www.origin.test/");
        ok_req.dns_servers = Some(vec!["tls://localhost:1".to_string()]);
        ok_req.connect_to = vec![format!("localhost:1:127.0.0.1:{}", dot_addr.port())];
        ok_req.skip_verify = true;
        let mut ok_stat = HttpStat::default();
        let resolved = dns_resolve(&ok_req, &mut ok_stat)
            .await
            .expect("dot resolve");
        assert_eq!(
            resolved.addrs,
            vec![SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 80)]
        );
        assert!(ok_stat.dns_connect.is_some());
        assert!(ok_stat.dns_lookup.is_some());
        assert!(ok_stat.dns_lookup >= ok_stat.dns_connect);
        assert!(ok_stat.dns_query().is_some());

        let mut nx_req = req("http://missing.invalid/");
        nx_req.dns_servers = ok_req.dns_servers.clone();
        nx_req.connect_to = ok_req.connect_to.clone();
        nx_req.skip_verify = true;
        let mut nx_stat = HttpStat::default();
        let err = dns_resolve(&nx_req, &mut nx_stat).await.err().unwrap();
        assert!(nx_stat.dns_attempted);
        assert!(nx_stat.dns_lookup.is_none());
        nx_stat.error = Some(err.to_string());
        assert_eq!(nx_stat.exit_code(), 2);

        let mut bad_name_req = req("http://www.origin.test/");
        bad_name_req.dns_servers = Some(vec!["tls://a..b:1".to_string()]);
        let mut bad_name_stat = HttpStat::default();
        let err = dns_resolve(&bad_name_req, &mut bad_name_stat)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::InvalidDnsName { .. }));
        assert!(bad_name_stat.dns_attempted);
        assert!(bad_name_stat.dns_lookup.is_none());
        bad_name_stat.error = Some(err.to_string());
        assert_eq!(bad_name_stat.exit_code(), 2);

        let mut refused_req = req("http://www.origin.test/");
        refused_req.dns_servers = Some(vec!["tls://127.0.0.1:1".to_string()]);
        let mut refused_stat = HttpStat::default();
        let err = dns_resolve(&refused_req, &mut refused_stat)
            .await
            .err()
            .unwrap();
        assert!(refused_stat.dns_attempted);
        assert!(refused_stat.dns_lookup.is_none());
        refused_stat.error = Some(err.to_string());
        assert_eq!(refused_stat.exit_code(), 2);

        server.abort();
    }

    #[tokio::test]
    async fn tls_handshake_records_timing_and_preserves_exit_code_4() {
        let (server_cfg, key_pem) = test_tls_server_config(&["h2", "http/1.1"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tls listener");
        let addr = listener.local_addr().expect("tls listener addr");
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        let mut ok_req = req(&format!("https://localhost:{}/", addr.port()));
        ok_req.skip_verify = true;
        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut ok_stat = HttpStat {
            tcp_connect: Some(Duration::from_millis(1)),
            ..Default::default()
        };
        let (_, is_h2) = tls_handshake("localhost".to_string(), stream, &ok_req, &mut ok_stat)
            .await
            .expect("tls handshake");
        assert!(is_h2);
        assert!(ok_stat.tls_handshake.is_some());
        assert_eq!(ok_stat.tls.as_deref(), Some("tls v1.3"));
        assert_eq!(ok_stat.alpn.as_deref(), Some("h2"));

        let untrusted_req = req(&format!("https://localhost:{}/", addr.port()));
        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut untrusted_stat = HttpStat {
            tcp_connect: Some(Duration::from_millis(1)),
            ..Default::default()
        };
        let err = tls_handshake(
            "localhost".to_string(),
            stream,
            &untrusted_req,
            &mut untrusted_stat,
        )
        .await
        .err()
        .unwrap();
        assert!(untrusted_stat.tls_handshake.is_none());
        untrusted_stat.error = Some(err.to_string());
        assert_eq!(untrusted_stat.exit_code(), 4);

        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut bad_name_stat = HttpStat {
            tcp_connect: Some(Duration::from_millis(1)),
            ..Default::default()
        };
        let err = tls_handshake("a..b".to_string(), stream, &ok_req, &mut bad_name_stat)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::InvalidDnsName { .. }));
        assert!(bad_name_stat.tls_handshake.is_none());
        bad_name_stat.error = Some(err.to_string());
        assert_eq!(bad_name_stat.exit_code(), 4);

        let mut bad_cert_req = ok_req.clone();
        bad_cert_req.client_cert = Some(Vec::new());
        bad_cert_req.client_key = Some(key_pem.into_bytes());
        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut bad_cert_stat = HttpStat {
            tcp_connect: Some(Duration::from_millis(1)),
            ..Default::default()
        };
        let err = tls_handshake(
            "localhost".to_string(),
            stream,
            &bad_cert_req,
            &mut bad_cert_stat,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, Error::Rustls { .. }));
        assert!(bad_cert_stat.tls_handshake.is_none());
        bad_cert_stat.error = Some(err.to_string());
        assert_eq!(bad_cert_stat.exit_code(), 4);

        server.abort();
    }

    #[tokio::test]
    async fn quic_connect_single_and_race_record_timing() {
        let (server_cfg, key_pem) = test_tls_server_config(&[ALPN_HTTP3]);
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from((*server_cfg).clone())
            .expect("quic server crypto");
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .expect("quic server endpoint");
        let quic_addr = endpoint.local_addr().expect("quic server addr");
        let server_ep = endpoint.clone();
        let server = tokio::spawn(async move {
            while let Some(incoming) = server_ep.accept().await {
                tokio::spawn(async move {
                    let _ = incoming.await;
                });
            }
        });

        let mut ok_req = req(&format!("https://localhost:{}/", quic_addr.port()));
        ok_req.skip_verify = true;
        ok_req.alpn_protocols = vec![ALPN_HTTP3.to_string()];

        let mut single_stat = HttpStat::default();
        let qc = quic_connect(
            "localhost".to_string(),
            vec![quic_addr],
            &ok_req,
            &mut single_stat,
        )
        .await
        .expect("single quic connect");
        assert!(single_stat.quic_connect.is_some());
        assert_eq!(single_stat.tls.as_deref(), Some("tls v1.3"));
        assert_eq!(single_stat.alpn.as_deref(), Some(ALPN_HTTP3));
        assert_eq!(
            single_stat.addr.as_deref(),
            Some(quic_addr.to_string().as_str())
        );
        qc.conn.close(0u32.into(), b"done");
        qc.endpoint.close(0u32.into(), b"done");

        let mut race_stat = HttpStat::default();
        let dead_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let qc = quic_connect(
            "localhost".to_string(),
            vec![dead_addr, quic_addr],
            &ok_req,
            &mut race_stat,
        )
        .await
        .expect("raced quic connect");
        assert!(race_stat.quic_connect.is_some());
        assert_eq!(qc.conn.remote_address(), quic_addr);
        qc.conn.close(0u32.into(), b"done");
        qc.endpoint.close(0u32.into(), b"done");

        let mut bind_req = ok_req.clone();
        bind_req.bind_addr = Some("::1".parse().unwrap());
        let mut bind_stat = HttpStat::default();
        assert!(quic_connect(
            "localhost".to_string(),
            vec![quic_addr],
            &bind_req,
            &mut bind_stat,
        )
        .await
        .is_err());
        assert!(bind_stat.quic_connect.is_none());

        let mut bad_cert_req = ok_req.clone();
        bad_cert_req.client_cert = Some(Vec::new());
        bad_cert_req.client_key = Some(key_pem.into_bytes());
        let mut bad_cert_stat = HttpStat::default();
        let err = quic_connect(
            "localhost".to_string(),
            vec![quic_addr],
            &bad_cert_req,
            &mut bad_cert_stat,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, Error::Rustls { .. }));
        assert!(bad_cert_stat.quic_connect.is_none());

        server.abort();
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn resolve_proxy_handles_ip_literals_cache_and_bind_filter() {
        let base = req("http://example.com/");
        let addrs = resolve_proxy(&base, "127.0.0.1", 8080)
            .await
            .expect("ipv4 proxy");
        assert_eq!(addrs, vec!["127.0.0.1:8080".parse().unwrap()]);

        let mut v4_bind = req("http://example.com/");
        v4_bind.bind_addr = Some(IpAddr::from([127, 0, 0, 1]));
        assert_eq!(
            resolve_proxy(&v4_bind, "127.0.0.1", 8080).await.unwrap(),
            vec!["127.0.0.1:8080".parse().unwrap()]
        );

        let mut v6_bind = req("http://example.com/");
        v6_bind.bind_addr = Some("::1".parse().unwrap());
        let err = resolve_proxy(&v6_bind, "127.0.0.1", 8080)
            .await
            .unwrap_err();
        let stat = HttpStat {
            error: Some(err.to_string()),
            ..Default::default()
        };
        assert_eq!(stat.exit_code(), 3);

        let cache = Arc::new(crate::DnsCache::new());
        let v4_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v6_addr: SocketAddr = "[::1]:8080".parse().unwrap();
        cache.put(
            "proxy.test",
            8080,
            "",
            0,
            vec![v4_addr, v6_addr],
            Instant::now() + Duration::from_secs(30),
        );
        v4_bind.dns_cache = Some(cache.clone());
        assert_eq!(
            resolve_proxy(&v4_bind, "proxy.test", 8080).await.unwrap(),
            vec![v4_addr]
        );
        v6_bind.dns_cache = Some(cache);
        assert_eq!(
            resolve_proxy(&v6_bind, "proxy.test", 8080).await.unwrap(),
            vec![v6_addr]
        );
    }

    #[tokio::test]
    async fn resolve_proxy_hostname_lookup_populates_cache_and_maps_errors() {
        use hickory_resolver::config::ConnectionConfig;

        for servers in [
            vec!["google".to_string()],
            vec!["cloudflare".to_string()],
            vec!["quad9".to_string()],
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        ] {
            let parsed = parse_dns_servers(Some(&servers)).expect("parse dns servers");
            assert!(parsed.plain.is_some());
            assert!(build_tokio_resolver(parsed.plain, Some(4)).is_ok());
        }

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp dns");
        let udp_addr = socket.local_addr().expect("udp dns addr");
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let answer = dns_answer_for_test(&buf[..len]);
                let _ = socket.send_to(&answer, peer).await;
            }
        });

        let mut conn = ConnectionConfig::udp();
        conn.port = udp_addr.port();
        let ns = NameServerConfig::new(udp_addr.ip(), true, vec![conn]);
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        let resolver = build_tokio_resolver(Some(config), Some(4)).expect("build proxy resolver");

        let cache = Arc::new(crate::DnsCache::new());
        let mut r = req("https://example.com/");
        r.dns_servers = Some(vec!["1.1.1.1".to_string()]);
        r.dns_cache = Some(cache.clone());
        let stat = HttpStat::default();

        let addrs = resolve_proxy_with_resolver(&r, "proxy.origin.test", 8080, &resolver)
            .await
            .expect("proxy hostname lookup");
        assert_eq!(addrs, vec!["127.0.0.1:8080".parse().unwrap()]);
        assert!(!stat.dns_attempted);
        assert!(stat.dns_lookup.is_none());

        // The lookup populated `dns_cache`, so `resolve_proxy` serves from
        // cache even after the upstream UDP DNS socket stops.
        server.abort();
        assert_eq!(
            resolve_proxy(&r, "proxy.origin.test", 8080)
                .await
                .expect("cached proxy lookup"),
            vec!["127.0.0.1:8080".parse().unwrap()]
        );

        let mut v6_bind = r.clone();
        v6_bind.bind_addr = Some("::1".parse().unwrap());
        let bind_err = resolve_proxy_with_resolver(&v6_bind, "proxy.origin.test", 8080, &resolver)
            .await
            .unwrap_err();
        assert_eq!(
            HttpStat {
                error: Some(bind_err.to_string()),
                ..Default::default()
            }
            .exit_code(),
            3
        );

        // Unresolvable proxy hostname exits with code 3 (not DNS code 2) when
        // `stat.dns_attempted` is false.
        let silent_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent udp dns");
        let silent_addr = silent_socket.local_addr().expect("silent udp dns addr");
        let nx_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind nx udp dns");
        let nx_addr = nx_socket.local_addr().expect("nx udp dns addr");
        let nx_server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = nx_socket.recv_from(&mut buf).await {
                let answer = dns_answer_for_test(&buf[..len]);
                let _ = nx_socket.send_to(&answer, peer).await;
            }
        });
        let mut nx_conn = ConnectionConfig::udp();
        nx_conn.port = nx_addr.port();
        let nx_resolver = build_tokio_resolver(
            Some(ResolverConfig::from_parts(
                None,
                vec![],
                vec![NameServerConfig::new(nx_addr.ip(), true, vec![nx_conn])],
            )),
            Some(4),
        )
        .expect("build nx resolver");
        let nx_err = resolve_proxy_with_resolver(&r, "missing.test", 8080, &nx_resolver)
            .await
            .unwrap_err();
        assert_eq!(
            HttpStat {
                error: Some(nx_err.to_string()),
                ..Default::default()
            }
            .exit_code(),
            3
        );
        nx_server.abort();

        // Proxy DNS timeout exits with code 5.
        let mut silent_conn = ConnectionConfig::udp();
        silent_conn.port = silent_addr.port();
        let silent_resolver = build_tokio_resolver(
            Some(ResolverConfig::from_parts(
                None,
                vec![],
                vec![NameServerConfig::new(
                    silent_addr.ip(),
                    true,
                    vec![silent_conn],
                )],
            )),
            Some(4),
        )
        .expect("build silent resolver");
        let mut timed_req = r;
        timed_req.dns_timeout = Some(Duration::from_millis(100));
        let timeout_err =
            resolve_proxy_with_resolver(&timed_req, "slow.test", 8080, &silent_resolver)
                .await
                .unwrap_err();
        drop(silent_socket);
        assert_eq!(
            HttpStat {
                error: Some(timeout_err.to_string()),
                ..Default::default()
            }
            .exit_code(),
            5,
            "unexpected err: {timeout_err}"
        );
    }

    #[cfg(feature = "doh")]
    #[tokio::test]
    async fn doh1_exchange_handles_chunked_and_oversize_responses() {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            // Request 1: chunked 200 response across two chunks.
            let _ = server.read(&mut req_buf).await.unwrap();
            let answer = dns_answer_for_test(&encode_query(1, "www.origin.test", QTYPE_A));
            let mid = answer.len() / 2;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                mid
            );
            server.write_all(resp1.as_bytes()).await.unwrap();
            server.write_all(&answer[..mid]).await.unwrap();
            let resp1_tail = format!("\r\n{:x}\r\n", answer.len() - mid);
            server.write_all(resp1_tail.as_bytes()).await.unwrap();
            server.write_all(&answer[mid..]).await.unwrap();
            server.write_all(b"\r\n0\r\n\r\n").await.unwrap();

            // Request 2 (keep-alive reuse): oversized response (> u16::MAX).
            let _ = server.read(&mut req_buf).await.unwrap();
            let oversize = usize::from(u16::MAX) + 1;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {oversize}\r\n\r\n"
            );
            server.write_all(resp2.as_bytes()).await.unwrap();
            let big = vec![0u8; oversize];
            let _ = server.write_all(&big).await;
        });

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .expect("doh1 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let q1 = encode_query(1, "www.origin.test", QTYPE_A);
        let msg = doh1_exchange(&mut sender, "dns.test", "/chunked-dns", &q1)
            .await
            .expect("chunked doh1 response");
        let records = parse_records(&msg).expect("parse chunked dns answer");
        assert_eq!(records[0].addr, IpAddr::from([127, 0, 0, 1]));

        let q2 = encode_query(2, "www.origin.test", QTYPE_AAAA);
        let err = doh1_exchange(&mut sender, "dns.test", "/chunked-dns", &q2)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("doh response too large"), "{err}");

        server_task.abort();
    }
}
