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

// HTTP/1.1, HTTP/2, and HTTP/3 request execution.

use super::body_io::{BodyPump, DrainedBody};
use super::decompress::decompress_capped;
use super::error::{Error, Result};
use super::finish_with_error;
use super::grpc::{self, grpc_request};
use super::net::{
    capture_quic_certs, dns_resolve, preload_roots, quic_connect, resolve_proxy, tcp_connect,
    tls_connect_stream, tls_handshake, QuicConnect,
};
use super::proxy::{basic_auth_header, http_connect, socks5_connect, ProxyConfig, ProxyKind};
use super::quic_info::QuicInfo;
use super::stats::{parse_alt_svc, parse_hsts, parse_server_timing, HttpStat, ALPN_HTTP3};
use super::HttpRequest;
use bytes::{Buf, Bytes};
use http::Request;
use http::Response;
use http::Version;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

/// Returned when `--http3` is combined with a proxy that was not bypassed.
pub(crate) const H3_PROXY_REFUSAL: &str =
    "HTTP/3 does not support proxies; refusing to bypass --proxy";

type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Direct TCP, or a TLS session to an HTTPS proxy after CONNECT.
/// One type so the origin handshake can wrap either path.
enum BoxedIo {
    Plain(TcpStream),
    ProxyTls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for BoxedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            BoxedIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            BoxedIo::ProxyTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BoxedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            BoxedIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            BoxedIo::ProxyTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            BoxedIo::Plain(s) => Pin::new(s).poll_flush(cx),
            BoxedIo::ProxyTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            BoxedIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            BoxedIo::ProxyTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The stream hyper drives: cleartext, TLS to the origin, or TLS to a DoH
/// resolver. Erased to one type so the HTTP/1.1 and HTTP/2 client stacks
/// are compiled once rather than once per transport.
pub(crate) type OriginIo = Box<dyn Io>;

/// When a request was last written to the transport.
///
/// HTTP/1.1 only. hyper stops polling a body of known length as soon as it
/// has every byte, so [`TrackedBody`] never sees an upload end there; and
/// nothing but the request is written while the response is awaited, so the
/// last write is the end of the request. HTTP/2 also writes SETTINGS and
/// WINDOW_UPDATE frames in that window, which is why it keeps using the body.
#[derive(Default)]
struct WriteClockInner {
    last: std::sync::Mutex<Option<Instant>>,
    enabled: AtomicBool,
}

#[derive(Clone, Default)]
struct WriteClock(Arc<WriteClockInner>);

impl WriteClock {
    /// Wrap `io` so that its writes can be timed once armed.
    fn track(io: OriginIo) -> (OriginIo, Self) {
        let written = Self::default();
        let io = ClockedIo {
            io,
            written: written.clone(),
        };
        (Box::new(io), written)
    }

    fn arm(&self) {
        self.0.enabled.store(false, Ordering::Release);
        if let Ok(mut last) = self.0.last.lock() {
            *last = None;
        }
        self.0.enabled.store(true, Ordering::Release);
    }

    fn mark(&self) {
        if let Ok(mut last) = self.0.last.lock() {
            *last = Some(Instant::now());
        }
    }

    fn last(&self) -> Option<Instant> {
        self.0.last.lock().ok().and_then(|last| *last)
    }
}

struct ClockedIo {
    io: OriginIo,
    written: WriteClock,
}

impl AsyncRead for ClockedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClockedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0)
            && this.written.0.enabled.load(Ordering::Acquire)
        {
            this.written.mark();
        }
        written
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0)
            && this.written.0.enabled.load(Ordering::Acquire)
        {
            this.written.mark();
        }
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    // Not marked: hyper flushes on every turn of its loop, written or not.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// Request body that records the `Instant` at which hyper finished consuming it.
pub(crate) struct TrackedBody {
    data: Bytes,
    done: Arc<OnceLock<Instant>>,
}

impl TrackedBody {
    pub(crate) fn new(data: Bytes) -> (Self, Arc<OnceLock<Instant>>) {
        let done = Arc::new(OnceLock::new());
        (
            Self {
                data,
                done: done.clone(),
            },
            done,
        )
    }
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        const CHUNK_SIZE: usize = 16 * 1024;
        let this = self.get_mut();
        if this.data.is_empty() {
            let _ = this.done.set(Instant::now());
            return Poll::Ready(None);
        }
        let chunk = this.data.split_to(this.data.len().min(CHUNK_SIZE));
        if this.data.is_empty() {
            let _ = this.done.set(Instant::now());
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        if self.data.is_empty() {
            let _ = self.done.set(Instant::now());
            true
        } else {
            false
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.data.len() as u64)
    }
}

fn build_tracked_request(
    req: &HttpRequest,
    is_http1: bool,
) -> Result<(Request<TrackedBody>, Arc<OnceLock<Instant>>)> {
    let body = req.body.clone().unwrap_or_default();
    let (tracked, done) = TrackedBody::new(body);
    let request = req
        .builder(is_http1)
        .body(tracked)
        .map_err(|e| Error::Http { source: e })?;
    Ok((request, done))
}

/// Split the wait for the response headers into Request Send and Server
/// Processing at `sent_at`, when the request had left.
fn record_send_split(
    stat: &mut HttpStat,
    send_start: Instant,
    response_at: Instant,
    sent_at: Option<Instant>,
) {
    match sent_at {
        Some(done_at) if done_at >= send_start && done_at <= response_at => {
            stat.request_send = Some(done_at.duration_since(send_start));
            stat.server_processing = Some(response_at.duration_since(done_at));
        }
        _ => {
            stat.server_processing = Some(response_at.duration_since(send_start));
        }
    }
}

fn capture_server_timing(stat: &mut HttpStat, headers: &http::HeaderMap) {
    let values: Vec<&str> = headers
        .get_all("server-timing")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !values.is_empty() {
        stat.server_timing = parse_server_timing(values.iter().copied());
    }
}

fn capture_protocol_advertisements(stat: &mut HttpStat, headers: &http::HeaderMap) {
    let alt_svc_values: Vec<&str> = headers
        .get_all("alt-svc")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !alt_svc_values.is_empty() {
        stat.alt_svc = parse_alt_svc(alt_svc_values.iter().copied());
    }
    if let Some(v) = headers
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
    {
        stat.hsts = parse_hsts(v);
    }
}

fn content_encoding(headers: &http::HeaderMap) -> String {
    headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn pump_for(
    req: &HttpRequest,
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> std::result::Result<BodyPump, String> {
    let is_followed_redirect = req.skip_redirect_output
        && matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
        && headers
            .get(http::header::LOCATION)
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .map(str::trim)
            .is_some_and(|loc| !loc.is_empty() && !loc.starts_with('#'));
    if is_followed_redirect {
        return BodyPump::new(req.max_body_size, None, true, "");
    }
    // Decode inside the pump only for the streaming `-o` path. Memory and
    // discard keep the wire bytes; in-memory decode is timed after `total`.
    let encoding = if req.output_path.is_some() {
        content_encoding(headers)
    } else {
        String::new()
    };
    BodyPump::new(
        req.max_body_size,
        req.output_path.as_ref(),
        req.discard_body,
        &encoding,
    )
}

async fn drain_incoming(
    mut body: Incoming,
    mut pump: BodyPump,
    started: Instant,
) -> std::result::Result<(DrainedBody, Option<http::HeaderMap>), String> {
    let mut trailers = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| format!("Failed to read response body: {e}"))?;
        let frame = match frame.into_data() {
            Ok(data) => {
                pump.push(&data, started)?;
                continue;
            }
            Err(frame) => frame,
        };
        if let Ok(t) = frame.into_trailers() {
            trailers = Some(t);
        }
    }
    Ok((pump.finish()?, trailers))
}

/// In-memory decode runs after `total` is recorded. Streaming decode already
/// stored its CPU time on `drained` and is not subtracted from
/// `content_transfer`.
fn finalize_body(
    stat: &mut HttpStat,
    drained: DrainedBody,
    encoding: &str,
    max_body_size: Option<usize>,
) {
    stat.wire_body_size = Some(drained.wire_len);
    stat.time_to_first_100k = drained.first_100k;
    if stat.output_saved.is_none() {
        stat.output_saved = drained.saved_to.clone();
    }
    if let Some(d) = drained.decompress {
        stat.decompress = Some(d);
    }
    match drained.bytes {
        Some(bytes) => {
            let enc = encoding.split(',').next().unwrap_or("").trim();
            let enc = if enc.eq_ignore_ascii_case("x-gzip") {
                "gzip"
            } else {
                enc
            };
            if enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
                stat.body_size = Some(bytes.len());
                stat.body = Some(bytes);
            } else {
                let t0 = Instant::now();
                match decompress_capped(enc, &bytes, max_body_size) {
                    Ok(data) => {
                        stat.decompress = Some(t0.elapsed());
                        stat.body_size = Some(data.len());
                        stat.body = Some(data);
                    }
                    Err(e) => {
                        if stat.error.is_none() {
                            stat.error = Some(e.to_string());
                        }
                        stat.body_size = Some(drained.wire_len);
                        stat.body = Some(bytes);
                    }
                }
            }
        }
        None if drained.saved_to.is_some() => {
            stat.body = None;
            stat.body_size = Some(drained.decoded_len);
        }
        None => {
            stat.body = None;
            stat.body_size = Some(drained.wire_len);
        }
    }
}

fn phase_timeout(req: &HttpRequest) -> Duration {
    req.request_limit()
}

static INIT: Once = Once::new();

fn ensure_crypto_provider() {
    INIT.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

async fn send_http1_request(
    req: Request<TrackedBody>,
    stream: OriginIo,
    written: &WriteClock,
    request_timeout: Duration,
    tx: oneshot::Sender<String>,
    stat: &mut HttpStat,
) -> Result<Response<Incoming>> {
    let (mut sender, conn) = timeout(
        request_timeout,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|e| Error::Timeout { source: e })?
    .map_err(|e| Error::Hyper { source: e })?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            let _ = tx.send(e.to_string());
        }
    });

    written.arm();
    let send_start = Instant::now();
    let resp = timeout(request_timeout, sender.send_request(req))
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Hyper { source: e })?;
    record_send_split(stat, send_start, Instant::now(), written.last());
    Ok(resp)
}

async fn send_http2_request(
    req: Request<TrackedBody>,
    done: Arc<OnceLock<Instant>>,
    stream: OriginIo,
    request_timeout: Duration,
    tx: oneshot::Sender<String>,
    stat: &mut HttpStat,
) -> Result<Response<Incoming>> {
    let (mut sender, conn) = timeout(
        request_timeout,
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
    )
    .await
    .map_err(|e| Error::Timeout { source: e })?
    .map_err(|e| Error::Hyper { source: e })?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            let _ = tx.send(e.to_string());
        }
    });

    let mut req = req;
    *req.version_mut() = Version::HTTP_2;
    req.headers_mut().remove("Host");

    let send_start = Instant::now();
    let resp = timeout(request_timeout, sender.send_request(req))
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Hyper { source: e })?;
    record_send_split(stat, send_start, Instant::now(), done.get().copied());
    Ok(resp)
}

async fn wait_udp_flush(conn: &quinn::Connection, before: u64) {
    // `finish` only queues FIN. Yield until the driver writes UDP, capped so
    // a peer that never ACKs cannot hold `request_send` open.
    let deadline = Instant::now() + Duration::from_millis(200);
    while conn.stats().udp_tx.bytes <= before && Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
}

async fn settle_early(
    early: Option<quinn::ZeroRttAccepted>,
    conn: &quinn::Connection,
    stat: &mut HttpStat,
) {
    let Some(early) = early else {
        return;
    };
    let accepted = timeout(Duration::from_millis(50), early).await;
    stat.tls_early_data_accepted = Some(matches!(accepted, Ok(true)));
    capture_quic_certs(conn, stat);
}

async fn h3_exchange(
    send: &mut H3Send,
    conn: &quinn::Connection,
    http_req: &HttpRequest,
    stat: &mut HttpStat,
) -> std::result::Result<DrainedBody, String> {
    let mut req = http_req
        .builder(false)
        .body(())
        .map_err(|e| e.to_string())?;
    *req.version_mut() = Version::HTTP_3;
    stat.request_headers = req.headers().clone();
    let body = http_req.body.clone().unwrap_or_default();
    let before = conn.stats().udp_tx.bytes;
    let send_start = Instant::now();
    let mut stream = send.send_request(req).await.map_err(|e| e.to_string())?;
    stream.send_data(body).await.map_err(|e| e.to_string())?;
    stream.finish().await.map_err(|e| e.to_string())?;
    wait_udp_flush(conn, before).await;
    stat.request_send = Some(send_start.elapsed());

    let server_start = Instant::now();
    let resp = stream.recv_response().await.map_err(|e| {
        if e.is_h3_no_error() {
            "h3 stream closed".to_string()
        } else {
            e.to_string()
        }
    })?;
    stat.server_processing = Some(server_start.elapsed());
    stat.status = Some(resp.status());
    stat.headers = Some(resp.headers().clone());
    stat.version = Some(format!("{:?}", resp.version()));
    capture_server_timing(stat, resp.headers());
    capture_protocol_advertisements(stat, resp.headers());

    let pump = pump_for(http_req, resp.status(), resp.headers())?;
    let ct = Instant::now();
    let mut pump = pump;
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                if let Err(e) = pump.push(&bytes, ct) {
                    stat.error = Some(e);
                    break;
                }
            }
            Ok(None) => break,
            Err(e) if e.is_h3_no_error() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    match stream.recv_trailers().await {
        Ok(t) => stat.trailers = t,
        Err(e) if e.is_h3_no_error() || stat.error.is_some() => {}
        Err(e) => return Err(e.to_string()),
    }
    stat.content_transfer = Some(ct.elapsed());
    pump.finish()
}

struct TcpReady {
    io: BoxedIo,
    host: String,
    is_http_forward: bool,
    probe: Option<crate::tcp_info::TcpInfoProbe>,
}

async fn tcp_via_proxy(http_req: &HttpRequest, stat: &mut HttpStat) -> Result<TcpReady> {
    let uri = &http_req.uri;
    let is_https = uri.scheme() == Some(&http::uri::Scheme::HTTPS);
    let target_host = uri.host().unwrap_or_default().to_string();
    let target_port = http_req.get_port();

    if let Some(proxy) = http_req.proxy.as_deref().and_then(ProxyConfig::parse) {
        let proxy_addrs = resolve_proxy(http_req, &proxy.host, proxy.port).await?;
        let tcp_start = Instant::now();
        let (winner, proxy_stream) = timeout(
            http_req.tcp_limit(),
            crate::happy::race_tcp_inner(proxy_addrs, http_req.bind_addr),
        )
        .await
        .map_err(|e| Error::Timeout { source: e })?
        .map_err(|e| Error::Io { source: e })?;
        stat.proxy_connect = Some(tcp_start.elapsed());
        http_req.note_dns_winner(&proxy.host, proxy.port, winner);
        stat.addr = Some(winner.to_string());
        let (baseline, probe) = crate::tcp_info::TcpInfoProbe::capture(&proxy_stream);
        stat.tcp_info_post_connect = baseline;

        let auth = proxy
            .username
            .as_deref()
            .map(|user| basic_auth_header(user, proxy.password.as_deref().unwrap_or("")));
        let user = proxy.username.as_deref();
        let pass = proxy.password.as_deref();
        let handshake_start = Instant::now();
        // `https://` proxy is TLS to the proxy, then CONNECT. Plain HTTP to
        // an `http://` proxy stays a forward request (absolute URI, no tunnel).
        // Cleartext HTTP/2 (gRPC over `grpc://`) cannot be forwarded by an
        // HTTP/1.1 proxy, so it is tunneled with CONNECT like HTTPS.
        let is_http_forward = !proxy.tls
            && !is_https
            && !http_req.h2_prior_knowledge
            && matches!(proxy.kind, ProxyKind::Http);
        let io: BoxedIo = if proxy.tls {
            let tls = tls_connect_stream(
                &proxy.host,
                proxy_stream,
                vec![b"http/1.1".to_vec()],
                http_req.skip_verify,
                Some(http_req.tls_limit()),
            )
            .await?;
            let tunneled = timeout(
                http_req.tcp_limit(),
                http_connect(tls, &target_host, target_port, auth.as_deref()),
            )
            .await
            .map_err(|e| Error::Timeout { source: e })??;
            stat.proxy_handshake = Some(handshake_start.elapsed());
            BoxedIo::ProxyTls(Box::new(tunneled))
        } else if is_http_forward {
            BoxedIo::Plain(proxy_stream)
        } else {
            match proxy.kind {
                ProxyKind::Socks5 => {
                    let tunneled = timeout(
                        http_req.tcp_limit(),
                        socks5_connect(proxy_stream, &target_host, target_port, user, pass),
                    )
                    .await
                    .map_err(|e| Error::Timeout { source: e })??;
                    stat.proxy_handshake = Some(handshake_start.elapsed());
                    BoxedIo::Plain(tunneled)
                }
                ProxyKind::Http => {
                    let tunneled = timeout(
                        http_req.tcp_limit(),
                        http_connect(proxy_stream, &target_host, target_port, auth.as_deref()),
                    )
                    .await
                    .map_err(|e| Error::Timeout { source: e })??;
                    stat.proxy_handshake = Some(handshake_start.elapsed());
                    BoxedIo::Plain(tunneled)
                }
            }
        };
        stat.tcp_connect =
            Some(stat.proxy_connect.unwrap_or_default() + stat.proxy_handshake.unwrap_or_default());
        Ok(TcpReady {
            io,
            host: target_host,
            is_http_forward,
            probe,
        })
    } else {
        let resolved = dns_resolve(http_req, stat).await?;
        let (stream, probe, winner) = tcp_connect(
            resolved.addrs,
            http_req.tcp_limit(),
            http_req.bind_addr,
            stat,
        )
        .await?;
        http_req.note_dns_winner(&resolved.cache_host, resolved.cache_port, winner);
        Ok(TcpReady {
            io: BoxedIo::Plain(stream),
            host: resolved.host,
            is_http_forward: false,
            probe,
        })
    }
}

async fn consume_response(
    resp: Response<Incoming>,
    http_req: &HttpRequest,
    mut stat: HttpStat,
    start: Instant,
    probe: Option<&crate::tcp_info::TcpInfoProbe>,
) -> HttpStat {
    stat.status = Some(resp.status());
    let encoding = content_encoding(resp.headers());
    stat.headers = Some(resp.headers().clone());
    stat.version = Some(format!("{:?}", resp.version()));
    capture_server_timing(&mut stat, resp.headers());
    capture_protocol_advertisements(&mut stat, resp.headers());
    let pump = match pump_for(http_req, resp.status(), resp.headers()) {
        Ok(p) => p,
        Err(e) => return finish_with_error(stat, e, start),
    };
    let ct = Instant::now();
    let drained = timeout(
        phase_timeout(http_req),
        drain_incoming(resp.into_body(), pump, ct),
    )
    .await;
    let (drained, trailers) = match drained {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return finish_with_error(stat, e, start),
        Err(e) => return finish_with_error(stat, Error::Timeout { source: e }, start),
    };
    stat.content_transfer = Some(ct.elapsed());
    stat.trailers = trailers;
    if let Some(probe) = probe {
        stat.tcp_info_final = probe.sample();
    }
    stat.total = Some(start.elapsed());
    finalize_body(&mut stat, drained, &encoding, http_req.max_body_size);
    stat
}

async fn http3_request(http_req: HttpRequest) -> HttpStat {
    let start = Instant::now();
    let mut stat = HttpStat {
        alpn: Some(ALPN_HTTP3.to_string()),
        ..Default::default()
    };
    if http_req.proxy.is_some() {
        return finish_with_error(stat, H3_PROXY_REFUSAL, start);
    }

    let resolved = match dns_resolve(&http_req, &mut stat).await {
        Ok(v) => v,
        Err(e) => return finish_with_error(stat, e, start),
    };
    let QuicConnect {
        endpoint,
        conn,
        early,
    } = match quic_connect(resolved.host, resolved.addrs, &http_req, &mut stat).await {
        Ok(v) => v,
        Err(e) => return finish_with_error(stat, e, start),
    };
    http_req.note_dns_winner(
        &resolved.cache_host,
        resolved.cache_port,
        conn.remote_address(),
    );
    stat.quic_info_post_connect = Some(QuicInfo::from_conn(&conn));
    let conn_stats = conn.clone();

    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_request) =
        match timeout(phase_timeout(&http_req), h3::client::new(h3_conn)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return finish_with_error(stat, e, start),
            Err(e) => return finish_with_error(stat, e, start),
        };

    let req_for_exchange = http_req.clone();
    let request = async move {
        let mut sub = HttpStat::default();
        let drained =
            h3_exchange(&mut send_request, &conn_stats, &req_for_exchange, &mut sub).await?;
        sub.quic_info_final = Some(QuicInfo::from_conn(&conn_stats));
        Ok::<_, String>((sub, drained, conn_stats))
    };
    let drive = async move { driver.wait_idle().await };
    let (req_res, drive_res) = tokio::join!(timeout(phase_timeout(&http_req), request), drive);

    match req_res {
        Ok(Ok((sub, drained, conn_stats))) => {
            stat.request_headers = sub.request_headers;
            stat.request_send = sub.request_send;
            stat.server_processing = sub.server_processing;
            stat.content_transfer = sub.content_transfer;
            stat.status = sub.status;
            stat.headers = sub.headers;
            stat.version = sub.version;
            stat.server_timing = sub.server_timing;
            stat.alt_svc = sub.alt_svc;
            stat.hsts = sub.hsts;
            stat.trailers = sub.trailers;
            stat.error = sub.error;
            stat.quic_info_final = sub.quic_info_final;
            stat.total = Some(start.elapsed());
            settle_early(early, &conn_stats, &mut stat).await;
            let encoding = stat
                .headers
                .as_ref()
                .map(content_encoding)
                .unwrap_or_default();
            finalize_body(&mut stat, drained, &encoding, http_req.max_body_size);
        }
        Ok(Err(err)) => {
            stat.error = Some(err);
            stat.total = Some(start.elapsed());
        }
        Err(e) => {
            stat.error = Some(format!("request timeout: {e}"));
            stat.total = Some(start.elapsed());
        }
    }
    if stat.status.is_none() && stat.error.is_none() && !drive_res.is_h3_no_error() {
        stat.error = Some(drive_res.to_string());
    }
    endpoint.close(0u32.into(), b"done");
    stat
}

async fn http1_2_request(mut http_req: HttpRequest) -> HttpStat {
    let start = Instant::now();
    let mut stat = HttpStat::default();
    let is_https = http_req.uri.scheme() == Some(&http::uri::Scheme::HTTPS);

    let ready = match tcp_via_proxy(&http_req, &mut stat).await {
        Ok(r) => r,
        Err(e) => return finish_with_error(stat, e, start),
    };
    if ready.is_http_forward {
        http_req.use_absolute_uri = true;
    }
    let (tx, mut rx) = oneshot::channel();
    // Wrap the raw transport below TLS so HTTP/1.1 times ciphertext writes to
    // the socket; HTTP/2 leaves the clock disabled for zero overhead.
    let (stream, written) = WriteClock::track(Box::new(ready.io));
    let resp = if is_https {
        let (tls_stream, is_http2) =
            match tls_handshake(ready.host, stream, &http_req, &mut stat).await {
                Ok(v) => v,
                Err(e) => return finish_with_error(stat, e, start),
            };
        if is_http2 {
            let (req, done) = match build_tracked_request(&http_req, false) {
                Ok(r) => r,
                Err(e) => return finish_with_error(stat, e, start),
            };
            stat.request_headers = req.headers().clone();
            match send_http2_request(
                req,
                done,
                Box::new(tls_stream),
                phase_timeout(&http_req),
                tx,
                &mut stat,
            )
            .await
            {
                Ok(resp) => resp,
                Err(e) => return finish_with_error(stat, e, start),
            }
        } else {
            let (req, _) = match build_tracked_request(&http_req, true) {
                Ok(r) => r,
                Err(e) => return finish_with_error(stat, e, start),
            };
            stat.request_headers = req.headers().clone();
            match send_http1_request(
                req,
                Box::new(tls_stream),
                &written,
                phase_timeout(&http_req),
                tx,
                &mut stat,
            )
            .await
            {
                Ok(resp) => resp,
                Err(e) => return finish_with_error(stat, e, start),
            }
        }
    } else if http_req.h2_prior_knowledge {
        let (req, done) = match build_tracked_request(&http_req, false) {
            Ok(r) => r,
            Err(e) => return finish_with_error(stat, e, start),
        };
        stat.request_headers = req.headers().clone();
        match send_http2_request(req, done, stream, phase_timeout(&http_req), tx, &mut stat).await {
            Ok(resp) => resp,
            Err(e) => return finish_with_error(stat, e, start),
        }
    } else {
        let (req, _) = match build_tracked_request(&http_req, true) {
            Ok(r) => r,
            Err(e) => return finish_with_error(stat, e, start),
        };
        stat.request_headers = req.headers().clone();
        match send_http1_request(
            req,
            stream,
            &written,
            phase_timeout(&http_req),
            tx,
            &mut stat,
        )
        .await
        {
            Ok(resp) => resp,
            Err(e) => return finish_with_error(stat, e, start),
        }
    };

    if let Ok(error) = rx.try_recv() {
        stat.error = Some(error);
    }
    consume_response(resp, &http_req, stat, start, ready.probe.as_ref()).await
}

/// Performs an HTTP request and returns detailed statistics about the request lifecycle.
pub async fn request(http_req: HttpRequest) -> HttpStat {
    ensure_crypto_provider();
    preload_roots(&http_req);
    if grpc::is_grpc(&http_req) {
        grpc_request(http_req).await
    } else if http_req.alpn_protocols.iter().any(|p| p == ALPN_HTTP3) {
        http3_request(http_req).await
    } else {
        http1_2_request(http_req).await
    }
}

enum ConnectionSender {
    Http1 {
        sender: hyper::client::conn::http1::SendRequest<TrackedBody>,
        written: WriteClock,
    },
    Http2(hyper::client::conn::http2::SendRequest<TrackedBody>),
    Http3 {
        conn: quinn::Connection,
        send: H3Send,
    },
}

enum WorkerKind {
    Http2(hyper::client::conn::http2::SendRequest<TrackedBody>),
    Http3 {
        conn: quinn::Connection,
        send: H3Send,
    },
}

/// Cloned sender for one in-flight request on a multiplexed connection.
pub struct HttpWorker {
    kind: WorkerKind,
}

/// A reusable HTTP connection. `endpoint` is last so it drops after the
/// QUIC connection: dropping a `quinn::Endpoint` aborts every connection it owns.
pub struct HttpConnection {
    sender: ConnectionSender,
    tcp_probe: Option<crate::tcp_info::TcpInfoProbe>,
    last_tcp_info: Option<crate::TcpInfo>,
    last_quic: Option<QuicInfo>,
    /// Kept so the endpoint drops after the QUIC connection. Dropping an
    /// endpoint aborts every connection it owns.
    #[allow(dead_code)]
    endpoint: Option<quinn::Endpoint>,
}

impl HttpConnection {
    /// HTTP/2 and HTTP/3 can have several requests in flight. HTTP/1.1 cannot.
    pub fn multiplexes(&self) -> bool {
        matches!(
            self.sender,
            ConnectionSender::Http2(_) | ConnectionSender::Http3 { .. }
        )
    }

    /// Clone a sender for a concurrent request. `None` for HTTP/1.1.
    /// The parent keeps its own sender so the last drop does not close HTTP/3.
    pub fn worker(&self) -> Option<HttpWorker> {
        match &self.sender {
            ConnectionSender::Http2(send) => Some(HttpWorker {
                kind: WorkerKind::Http2(send.clone()),
            }),
            ConnectionSender::Http3 { conn, send } => Some(HttpWorker {
                kind: WorkerKind::Http3 {
                    conn: conn.clone(),
                    send: send.clone(),
                },
            }),
            ConnectionSender::Http1 { .. } => None,
        }
    }
}

async fn establish_http1(
    stream: OriginIo,
    written: WriteClock,
    handshake_timeout: Duration,
    mut stat: HttpStat,
    tcp_probe: Option<crate::tcp_info::TcpInfoProbe>,
    start: Instant,
) -> (HttpStat, Option<HttpConnection>) {
    match timeout(
        handshake_timeout,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    {
        Ok(Ok((sender, conn))) => {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            stat.total = Some(start.elapsed());
            let last_tcp_info = stat.tcp_info_post_connect.clone();
            (
                stat,
                Some(HttpConnection {
                    sender: ConnectionSender::Http1 { sender, written },
                    tcp_probe,
                    last_tcp_info,
                    last_quic: None,
                    endpoint: None,
                }),
            )
        }
        Ok(Err(e)) => (
            finish_with_error(stat, Error::Hyper { source: e }, start),
            None,
        ),
        Err(e) => (
            finish_with_error(stat, Error::Timeout { source: e }, start),
            None,
        ),
    }
}

async fn establish_http2(
    stream: OriginIo,
    handshake_timeout: Duration,
    mut stat: HttpStat,
    tcp_probe: Option<crate::tcp_info::TcpInfoProbe>,
    start: Instant,
) -> (HttpStat, Option<HttpConnection>) {
    match timeout(
        handshake_timeout,
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
    )
    .await
    {
        Ok(Ok((sender, conn))) => {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            stat.total = Some(start.elapsed());
            let last_tcp_info = stat.tcp_info_post_connect.clone();
            (
                stat,
                Some(HttpConnection {
                    sender: ConnectionSender::Http2(sender),
                    tcp_probe,
                    last_tcp_info,
                    last_quic: None,
                    endpoint: None,
                }),
            )
        }
        Ok(Err(e)) => (
            finish_with_error(stat, Error::Hyper { source: e }, start),
            None,
        ),
        Err(e) => (
            finish_with_error(stat, Error::Timeout { source: e }, start),
            None,
        ),
    }
}

async fn connect_h3(http_req: &HttpRequest) -> (HttpStat, Option<HttpConnection>) {
    let start = Instant::now();
    let mut stat = HttpStat {
        alpn: Some(ALPN_HTTP3.to_string()),
        ..Default::default()
    };
    if http_req.proxy.is_some() {
        return (finish_with_error(stat, H3_PROXY_REFUSAL, start), None);
    }
    let resolved = match dns_resolve(http_req, &mut stat).await {
        Ok(v) => v,
        Err(e) => return (finish_with_error(stat, e, start), None),
    };
    let QuicConnect {
        endpoint,
        conn,
        early,
    } = match quic_connect(resolved.host, resolved.addrs, http_req, &mut stat).await {
        Ok(v) => v,
        Err(e) => return (finish_with_error(stat, e, start), None),
    };
    http_req.note_dns_winner(
        &resolved.cache_host,
        resolved.cache_port,
        conn.remote_address(),
    );
    stat.quic_info_post_connect = Some(QuicInfo::from_conn(&conn));
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, send) = match timeout(phase_timeout(http_req), h3::client::new(h3_conn)).await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return (finish_with_error(stat, e, start), None),
        Err(e) => return (finish_with_error(stat, e, start), None),
    };
    // The driver must outlive every cloned sender. It finishes when the last
    // SendRequest is dropped. Spawn it; joining would wait for that drop.
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    stat.total = Some(start.elapsed());
    settle_early(early, &conn, &mut stat).await;
    let last_quic = stat.quic_info_post_connect.clone();
    (
        stat,
        Some(HttpConnection {
            sender: ConnectionSender::Http3 { conn, send },
            tcp_probe: None,
            last_tcp_info: None,
            last_quic,
            endpoint: Some(endpoint),
        }),
    )
}

/// Establish a connection and return a reusable handle.
///
/// HTTP/3 keeps the `quinn::Endpoint` alive for the handle's lifetime.
pub async fn connect(http_req: &HttpRequest) -> (HttpStat, Option<HttpConnection>) {
    ensure_crypto_provider();
    preload_roots(http_req);
    if grpc::is_grpc(http_req) {
        // gRPC runs over HTTP/2: connect for the request that carries it.
        // Boxed so the grpc:// → connect() cycle stays a finite future.
        let (http_req, _) = grpc::prepare(http_req.clone());
        return Box::pin(connect(&http_req)).await;
    }
    if http_req.alpn_protocols.iter().any(|p| p == ALPN_HTTP3) {
        return connect_h3(http_req).await;
    }
    let start = Instant::now();
    let mut stat = HttpStat::default();
    let is_https = http_req.uri.scheme() == Some(&http::uri::Scheme::HTTPS);
    let ready = match tcp_via_proxy(http_req, &mut stat).await {
        Ok(r) => r,
        Err(e) => return (finish_with_error(stat, e, start), None),
    };
    let handshake_timeout = phase_timeout(http_req);
    let (stream, written) = WriteClock::track(Box::new(ready.io));
    if is_https {
        let (tls_stream, is_h2) = match tls_handshake(ready.host, stream, http_req, &mut stat).await
        {
            Ok(r) => r,
            Err(e) => return (finish_with_error(stat, e, start), None),
        };
        if is_h2 {
            establish_http2(
                Box::new(tls_stream),
                handshake_timeout,
                stat,
                ready.probe,
                start,
            )
            .await
        } else {
            establish_http1(
                Box::new(tls_stream),
                written,
                handshake_timeout,
                stat,
                ready.probe,
                start,
            )
            .await
        }
    } else if http_req.h2_prior_knowledge {
        establish_http2(stream, handshake_timeout, stat, ready.probe, start).await
    } else {
        establish_http1(stream, written, handshake_timeout, stat, ready.probe, start).await
    }
}

async fn exchange_h2(
    sender: &mut hyper::client::conn::http2::SendRequest<TrackedBody>,
    http_req: &HttpRequest,
    mut stat: HttpStat,
    start: Instant,
    probe: Option<&crate::tcp_info::TcpInfoProbe>,
) -> HttpStat {
    if let Err(e) = sender.ready().await {
        return finish_with_error(stat, Error::Hyper { source: e }, start);
    }
    let (req, done) = match build_tracked_request(http_req, false) {
        Ok(r) => r,
        Err(e) => return finish_with_error(stat, e, start),
    };
    stat.request_headers = req.headers().clone();
    let mut req = req;
    *req.version_mut() = Version::HTTP_2;
    req.headers_mut().remove("Host");
    let send_start = Instant::now();
    let resp = timeout(phase_timeout(http_req), sender.send_request(req)).await;
    let resp = match resp {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => return finish_with_error(stat, Error::Hyper { source: e }, start),
        Err(e) => return finish_with_error(stat, Error::Timeout { source: e }, start),
    };
    record_send_split(&mut stat, send_start, Instant::now(), done.get().copied());
    consume_response(resp, http_req, stat, start, probe).await
}

async fn exchange_h1(
    sender: &mut hyper::client::conn::http1::SendRequest<TrackedBody>,
    written: &WriteClock,
    http_req: &HttpRequest,
    mut stat: HttpStat,
    start: Instant,
    probe: Option<&crate::tcp_info::TcpInfoProbe>,
) -> HttpStat {
    if let Err(e) = sender.ready().await {
        return finish_with_error(stat, Error::Hyper { source: e }, start);
    }
    let (req, _) = match build_tracked_request(http_req, true) {
        Ok(r) => r,
        Err(e) => return finish_with_error(stat, e, start),
    };
    stat.request_headers = req.headers().clone();
    written.arm();
    let send_start = Instant::now();
    let resp = timeout(phase_timeout(http_req), sender.send_request(req)).await;
    let resp = match resp {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => return finish_with_error(stat, Error::Hyper { source: e }, start),
        Err(e) => return finish_with_error(stat, Error::Timeout { source: e }, start),
    };
    record_send_split(&mut stat, send_start, Instant::now(), written.last());
    consume_response(resp, http_req, stat, start, probe).await
}

async fn exchange_h3(
    send: &mut H3Send,
    conn: &quinn::Connection,
    http_req: &HttpRequest,
    mut stat: HttpStat,
    start: Instant,
    sample_quic: bool,
    quic_baseline: Option<QuicInfo>,
) -> HttpStat {
    if sample_quic {
        stat.quic_info_post_connect = quic_baseline;
    }
    let drained = match timeout(
        phase_timeout(http_req),
        h3_exchange(send, conn, http_req, &mut stat),
    )
    .await
    {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => return finish_with_error(stat, e, start),
        Err(e) => return finish_with_error(stat, Error::Timeout { source: e }, start),
    };
    if sample_quic {
        stat.quic_info_final = Some(QuicInfo::from_conn(conn));
    }
    stat.total = Some(start.elapsed());
    let encoding = stat
        .headers
        .as_ref()
        .map(content_encoding)
        .unwrap_or_default();
    finalize_body(&mut stat, drained, &encoding, http_req.max_body_size);
    stat
}

impl HttpConnection {
    /// Send a request on the existing connection.
    pub async fn send(&mut self, http_req: &HttpRequest) -> HttpStat {
        if grpc::is_grpc(http_req) {
            let (http_req, call) = grpc::prepare(http_req.clone());
            let max = http_req.max_body_size;
            return grpc::finish(self.exchange(&http_req).await, &call, max);
        }
        self.exchange(http_req).await
    }

    async fn exchange(&mut self, http_req: &HttpRequest) -> HttpStat {
        let start = Instant::now();
        let stat = HttpStat {
            tcp_info_post_connect: self.last_tcp_info.clone(),
            ..HttpStat::default()
        };
        let baseline_quic = self.last_quic.clone();
        // Take the probe so the sender can be borrowed for the duration of the
        // request. The duplicate fd stays valid across that await.
        let probe = self.tcp_probe.take();
        let stat = match &mut self.sender {
            ConnectionSender::Http1 { sender, written } => {
                exchange_h1(sender, written, http_req, stat, start, probe.as_ref()).await
            }
            ConnectionSender::Http2(sender) => {
                exchange_h2(sender, http_req, stat, start, probe.as_ref()).await
            }
            ConnectionSender::Http3 { conn, send } => {
                exchange_h3(send, conn, http_req, stat, start, true, baseline_quic).await
            }
        };
        self.tcp_probe = probe;
        if stat.tcp_info_final.is_some() {
            self.last_tcp_info = stat.tcp_info_final.clone();
        }
        if stat.quic_info_final.is_some() {
            self.last_quic = stat.quic_info_final.clone();
        }
        stat
    }
}

impl HttpWorker {
    /// One request on a cloned sender. Skips TCP/QUIC path deltas: those
    /// counters are connection-wide and race when several workers send.
    pub async fn send(self, http_req: &HttpRequest) -> HttpStat {
        if grpc::is_grpc(http_req) {
            let (http_req, call) = grpc::prepare(http_req.clone());
            let max = http_req.max_body_size;
            return grpc::finish(self.exchange(&http_req).await, &call, max);
        }
        self.exchange(http_req).await
    }

    async fn exchange(mut self, http_req: &HttpRequest) -> HttpStat {
        let start = Instant::now();
        let stat = HttpStat::default();
        match &mut self.kind {
            WorkerKind::Http2(sender) => exchange_h2(sender, http_req, stat, start, None).await,
            WorkerKind::Http3 { conn, send } => {
                exchange_h3(send, conn, http_req, stat, start, false, None).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn tracked_body_empty_marks_end_stream_and_sets_done() {
        let (body, done) = TrackedBody::new(Bytes::new());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(done.get().is_none());
        assert!(body.is_end_stream());
        assert!(done.get().is_some());

        let (mut body2, done2) = TrackedBody::new(Bytes::new());
        let frame = poll_fn(|cx| Pin::new(&mut body2).poll_frame(cx)).await;
        assert!(frame.is_none());
        assert!(done2.get().is_some());
    }

    #[tokio::test]
    async fn tracked_body_chunks_large_payload_and_sets_done_on_final_chunk() {
        const CHUNK: usize = 16 * 1024;
        let payload = Bytes::from(vec![b'x'; CHUNK * 2 + 321]);
        let (mut body, done) = TrackedBody::new(payload);
        assert!(!body.is_end_stream());
        assert!(done.get().is_none());
        assert_eq!(body.size_hint().exact(), Some((CHUNK * 2 + 321) as u64));

        let f1 = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f1.into_data().unwrap().len(), CHUNK);
        assert!(done.get().is_none());
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some((CHUNK + 321) as u64));

        let f2 = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f2.into_data().unwrap().len(), CHUNK);
        assert!(done.get().is_none());
        assert_eq!(body.size_hint().exact(), Some(321));

        let f3 = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f3.into_data().unwrap().len(), 321);
        assert!(done.get().is_some());
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));

        assert!(poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .is_none());
    }

    #[tokio::test]
    async fn write_clock_ignores_disabled_and_clears_on_arm() {
        let (client, mut server) = tokio::io::duplex(256);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut server, &mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });

        let (mut io, clock) = WriteClock::track(Box::new(client));
        io.write_all(b"handshake").await.unwrap();
        assert!(clock.last().is_none());

        clock.arm();
        io.flush().await.unwrap();
        assert!(clock.last().is_none());
        assert_eq!(io.write(&[]).await.unwrap(), 0);
        assert!(clock.last().is_none());

        io.write_all(b"request1").await.unwrap();
        let t1 = clock.last().expect("write recorded when armed");

        tokio::time::sleep(Duration::from_millis(5)).await;
        let written = io
            .write_vectored(&[io::IoSlice::new(b"tail")])
            .await
            .unwrap();
        assert_eq!(written, 4);
        let t2 = clock.last().expect("vectored write recorded when armed");
        assert!(t2 >= t1);

        clock.arm();
        assert!(clock.last().is_none());

        reader.abort();
    }

    #[test]
    fn pump_for_skips_output_on_followed_redirects() {
        let dir = std::env::temp_dir();
        let out = dir.join(format!("httpstat-pump-skip-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&out);

        let mut req = HttpRequest::try_from("http://example.com/").unwrap();
        req.output_path = Some(out.clone());
        req.skip_redirect_output = true;

        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::LOCATION, "/next".parse().unwrap());
        let mut pump = pump_for(&req, http::StatusCode::FOUND, &headers).unwrap();
        pump.push(b"redirect body", Instant::now()).unwrap();
        let drained = pump.finish().unwrap();
        assert!(drained.bytes.is_none());
        assert!(drained.saved_to.is_none());
        assert!(!out.exists());

        // Fragment-only Location does not follow, so output_path is still written.
        headers.insert(http::header::LOCATION, "#section".parse().unwrap());
        let mut pump = pump_for(&req, http::StatusCode::FOUND, &headers).unwrap();
        pump.push(b"keep me", Instant::now()).unwrap();
        let drained = pump.finish().unwrap();
        assert!(drained.saved_to.is_some());
        assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
        let _ = std::fs::remove_file(&out);
    }
}
