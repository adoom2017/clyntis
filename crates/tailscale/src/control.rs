//! Control-plane client: the ts2021 Noise transport upgraded from HTTP, then
//! HTTP/2 requests for registration and the streaming network map.
use crate::{
    Dialer, http1,
    key::{Private, Public},
    noise,
    tailcfg::{self, MapRequest, MapResponse, RegisterRequest, RegisterResponse},
};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use bytes::Bytes;
use clyntis_protocol::BoxStream;
use std::{io::Read, sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

const MAX_MAP_JSON: u64 = 64 << 20;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ERROR_LEN: usize = 512;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Typed HTTP error returned by control-plane RPCs so callers can distinguish
/// explicit auth/registration rejections (401/403) from transient errors (429,
/// 400, 408, 5xx).
#[derive(Debug)]
pub struct HttpStatusError {
    pub operation: &'static str,
    pub status: http::StatusCode,
    pub body: String,
}
impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.body.is_empty() {
            write!(
                f,
                "Tailscale {} failed: HTTP {}",
                self.operation, self.status
            )
        } else {
            write!(
                f,
                "Tailscale {} failed: HTTP {} {}",
                self.operation, self.status, self.body
            )
        }
    }
}
impl std::error::Error for HttpStatusError {}

/// Where the control server lives (`control-url`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Optional URL path prefix (without trailing slash; empty for root).
    pub path_prefix: String,
}
impl ServerUrl {
    pub fn parse(url: &str) -> Result<Self> {
        Self::parse_insecure(url, true)
    }

    pub fn parse_insecure(url: &str, allow_insecure_http: bool) -> Result<Self> {
        let uri: http::Uri = url.parse().context("invalid control-url")?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") if allow_insecure_http => false,
            Some("http") => bail!("control-url must use https://"),
            _ => bail!("control-url must be https:// or http://"),
        };
        let host = uri.host().context("control-url needs a host")?.to_owned();
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let raw_path = uri.path().trim_end_matches('/');
        let path_prefix = if raw_path.is_empty() || raw_path == "/" {
            String::new()
        } else if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };
        Ok(Self {
            tls,
            host,
            port,
            path_prefix,
        })
    }

    /// HTTP `Host` / `:authority` header value, preserving non-default `:port`.
    pub fn host_header(&self) -> String {
        let default_port = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }

    /// Prepends any configured URL path prefix to `endpoint` (which starts with `/`).
    pub fn full_path(&self, endpoint: &str) -> String {
        format!("{}{}", self.path_prefix, endpoint)
    }
}

async fn open(dialer: &dyn Dialer, server: &ServerUrl) -> Result<BoxStream> {
    let connect_host = server
        .host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&server.host);
    if server.tls {
        dialer.connect_tls(connect_host, server.port).await
    } else {
        dialer.connect_tcp(connect_host, server.port).await
    }
}

/// The control server's Noise public key (`GET /key`).
async fn server_key(dialer: &dyn Dialer, server: &ServerUrl) -> Result<Public> {
    let mut stream = open(dialer, server).await?;
    let host_header = server.host_header();
    let path = server.full_path(&format!("/key?v={}", tailcfg::CAPABILITY_VERSION));
    let response = http1::request(
        &mut stream,
        "GET",
        &host_header,
        &path,
        &[("Connection", "close")],
    )
    .await?;
    let status = response.status;
    let body = http1::body(&mut stream, response, 64 * 1024).await?;
    ensure!(status == 200, "control key request failed: HTTP {status}");
    let key: tailcfg::OverTlsPublicKey =
        serde_json::from_slice(&body).context("invalid control key response")?;
    ensure!(!key.public_key.is_zero(), "control server has no Noise key");
    Ok(key.public_key)
}

/// Cancels the HTTP/2 connection and keepalive ping tasks once both `Control`
/// and every `MapStream` using it are dropped.
struct ConnGuard(CancellationToken);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub struct Control {
    scheme: &'static str,
    authority: String,
    send: h2::client::SendRequest<Bytes>,
    guard: Arc<ConnGuard>,
}

fn spawn_h2_with_keepalive<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
) -> Arc<ConnGuard>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ping_pong = connection.ping_pong();
    let stop = CancellationToken::new();
    let conn_stop = stop.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = conn_stop.cancelled() => {}
            result = connection => {
                if let Err(error) = result {
                    tracing::debug!(%error, "Tailscale control HTTP/2 connection ended");
                }
            }
        }
        conn_stop.cancel();
    });
    if let Some(mut ping_pong) = ping_pong {
        let ping_stop = stop.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(keepalive_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = ping_stop.cancelled() => return,
                    _ = interval.tick() => {}
                }
                match tokio::time::timeout(keepalive_timeout, ping_pong.ping(h2::Ping::opaque()))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "Tailscale control HTTP/2 ping failed");
                        ping_stop.cancel();
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("Tailscale control HTTP/2 keepalive timed out");
                        ping_stop.cancel();
                        return;
                    }
                }
            }
        });
    }
    Arc::new(ConnGuard(stop))
}

impl Control {
    pub async fn connect(
        dialer: Arc<dyn Dialer>,
        server: &ServerUrl,
        machine: &Private,
    ) -> Result<Self> {
        let control_key = tokio::time::timeout(HANDSHAKE_TIMEOUT, server_key(&*dialer, server))
            .await
            .context("control key request timed out")??;
        let (init, pending) = noise::initiate(machine, &control_key, tailcfg::CAPABILITY_VERSION)?;
        let handshake = base64::engine::general_purpose::STANDARD.encode(&init);
        let host_header = server.host_header();
        let ts2021_path = server.full_path("/ts2021");
        let (pipe, _early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut stream = open(&*dialer, server).await?;
            let response = http1::request(
                &mut stream,
                "POST",
                &host_header,
                &ts2021_path,
                &[
                    ("Upgrade", "tailscale-control-protocol"),
                    ("Connection", "upgrade"),
                    ("X-Tailscale-Handshake", &handshake),
                    ("Content-Length", "0"),
                ],
            )
            .await?;
            if response.status != 101 {
                let status = response.status;
                let body = http1::body(&mut stream, response, 16 * 1024)
                    .await
                    .unwrap_or_default();
                bail!(
                    "control upgrade failed: HTTP {status} {}",
                    String::from_utf8_lossy(&body).trim()
                );
            }
            let mut data = response.rest;
            let mut buf = [0u8; 1024];
            // An error message is a 3-byte header plus text; a response is 51 bytes.
            loop {
                let want = if data.len() >= 3 && data[0] == 3 {
                    3 + (u16::from_be_bytes([data[1], data[2]]) as usize).min(MAX_ERROR_LEN)
                } else {
                    noise::RESPONSE_LEN
                };
                if data.len() >= want {
                    break;
                }
                let n = stream.read(&mut buf).await?;
                ensure!(n > 0, "control server closed during the handshake");
                data.extend_from_slice(&buf[..n]);
            }
            let leftover = if data.first() == Some(&3) {
                Vec::new()
            } else {
                data.split_off(noise::RESPONSE_LEN.min(data.len()))
            };
            let ciphers = pending.finish(&data)?;
            noise::transport(stream, leftover, ciphers).await
        })
        .await
        .context("control Noise handshake timed out")??;
        let (send, connection) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            h2::client::Builder::new()
                .initial_window_size(4 << 20)
                .initial_connection_window_size(8 << 20)
                .handshake(pipe),
        )
        .await
        .context("control HTTP/2 handshake timed out")?
        .context("control HTTP/2 handshake")?;
        let guard =
            spawn_h2_with_keepalive(connection, H2_KEEPALIVE_INTERVAL, H2_KEEPALIVE_TIMEOUT);
        Ok(Self {
            scheme: server.scheme(),
            authority: host_header,
            send,
            guard,
        })
    }

    async fn post(
        &mut self,
        path: &str,
        node_key: &Public,
        body: Vec<u8>,
    ) -> Result<http::Response<h2::RecvStream>> {
        let scheme = self.scheme;
        let authority = self.authority.clone();
        let node = node_key.node();
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let send = self.send.clone().ready().await?;
            self.send = send;
            let request = http::Request::builder()
                .method("POST")
                .uri(format!("{scheme}://{authority}{path}"))
                .header("Ts-Lb", node)
                .header("Content-Type", "application/json")
                .body(())?;
            let (response, mut stream) = self.send.send_request(request, false)?;
            stream.send_data(Bytes::from(body), true)?;
            Ok(response.await?)
        })
        .await
        .with_context(|| format!("Tailscale control {path} request timed out"))?
    }

    pub async fn register(&mut self, request: &RegisterRequest) -> Result<RegisterResponse> {
        let response = self
            .post(
                "/machine/register",
                &request.node_key.0,
                serde_json::to_vec(request)?,
            )
            .await?;
        let status = response.status();
        let body = tokio::time::timeout(REQUEST_TIMEOUT, read_all(response.into_body(), 1 << 20))
            .await
            .context("Tailscale register body timed out")??;
        if !status.is_success() {
            return Err(HttpStatusError {
                operation: "register",
                status,
                body: String::from_utf8_lossy(&body).trim().to_owned(),
            }
            .into());
        }
        serde_json::from_slice(&body).context("invalid register response")
    }

    /// Starts the long-poll; with `stream: false` the server applies the
    /// request (for example a new home DERP) and answers once.
    pub async fn map(&mut self, request: &MapRequest) -> Result<MapStream> {
        let response = self
            .post(
                "/machine/map",
                &request.node_key.0,
                serde_json::to_vec(request)?,
            )
            .await?;
        let status = response.status();
        let body = response.into_body();
        if !status.is_success() {
            let text = tokio::time::timeout(REQUEST_TIMEOUT, read_all(body, 64 * 1024))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            return Err(HttpStatusError {
                operation: "map request",
                status,
                body: String::from_utf8_lossy(&text).trim().to_owned(),
            }
            .into());
        }
        Ok(MapStream {
            body,
            buf: Vec::new(),
            _guard: self.guard.clone(),
        })
    }
}

async fn read_all(mut body: h2::RecvStream, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        ensure!(out.len() <= limit, "control response too large");
    }
    Ok(out)
}

fn decode_map_json(payload: &[u8], limit: u64) -> Result<Vec<u8>> {
    if payload.starts_with(&ZSTD_MAGIC) {
        let mut decoder = zstd::stream::Decoder::new(payload)
            .context("invalid compressed network map")?
            .take(limit + 1);
        let mut json = Vec::new();
        decoder
            .read_to_end(&mut json)
            .context("invalid compressed network map")?;
        ensure!(
            json.len() <= limit as usize,
            "decompressed network map too large"
        );
        Ok(json)
    } else {
        ensure!(payload.len() <= limit as usize, "network map too large");
        Ok(payload.to_vec())
    }
}

/// Network-map messages: 4-byte little-endian size, then zstd-compressed JSON.
pub struct MapStream {
    body: h2::RecvStream,
    buf: Vec<u8>,
    _guard: Arc<ConnGuard>,
}
impl MapStream {
    pub async fn next(&mut self) -> Result<Option<MapResponse>> {
        loop {
            if self.buf.len() >= 4 {
                let size = u32::from_le_bytes(self.buf[..4].try_into().unwrap()) as usize;
                ensure!(
                    size <= MAX_MAP_JSON as usize,
                    "network map message too large"
                );
                if self.buf.len() >= 4 + size {
                    let compressed: Vec<u8> = self.buf.drain(..4 + size).skip(4).collect();
                    let json = decode_map_json(&compressed, MAX_MAP_JSON)?;
                    return Ok(Some(
                        serde_json::from_slice(&json).context("invalid network map")?,
                    ));
                }
            }
            match self.body.data().await {
                Some(chunk) => {
                    let chunk = chunk?;
                    let _ = self.body.flow_control().release_capacity(chunk.len());
                    self.buf.extend_from_slice(&chunk);
                }
                None => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_control_urls() {
        let url = ServerUrl::parse("https://controlplane.tailscale.com").unwrap();
        assert!(url.tls && url.port == 443 && url.host == "controlplane.tailscale.com");
        assert_eq!(url.path_prefix, "");
        assert_eq!(url.host_header(), "controlplane.tailscale.com");
        assert_eq!(url.full_path("/ts2021"), "/ts2021");

        // Plain http:// Headscale with custom :port and path prefix.
        let url = ServerUrl::parse("http://headscale.lan:8080/hs/").unwrap();
        assert!(!url.tls && url.port == 8080 && url.host == "headscale.lan");
        assert_eq!(url.path_prefix, "/hs");
        assert_eq!(url.host_header(), "headscale.lan:8080");
        assert_eq!(url.full_path("/key?v=115"), "/hs/key?v=115");
        assert_eq!(url.full_path("/ts2021"), "/hs/ts2021");

        // Custom HTTPS port + nested path prefix.
        let url = ServerUrl::parse("https://hs.example.com:8443/sub/path").unwrap();
        assert!(url.tls && url.port == 8443);
        assert_eq!(url.host_header(), "hs.example.com:8443");
        assert_eq!(url.path_prefix, "/sub/path");

        // Explicit insecure-disallowed mode still rejects http://.
        assert!(ServerUrl::parse_insecure("http://headscale.lan:8080", false).is_err());
        assert!(ServerUrl::parse("ftp://x").is_err());
    }

    #[test]
    fn decodes_both_zstd_and_plain_json_map_frames() {
        let plain = br#"{"KeepAlive":true,"Domain":"hs.local"}"#;
        let decoded_plain = decode_map_json(plain, MAX_MAP_JSON).unwrap();
        assert_eq!(decoded_plain, plain);

        let compressed = zstd::stream::encode_all(&plain[..], 3).unwrap();
        assert!(compressed.starts_with(&ZSTD_MAGIC));
        let decoded_zstd = decode_map_json(&compressed, MAX_MAP_JSON).unwrap();
        assert_eq!(decoded_zstd, plain);
    }

    #[tokio::test]
    async fn map_stream_accepts_plain_json_and_zstd_frames_and_preserves_port_authority() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = h2_server.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().authority().unwrap().as_str(), "hs.lan:8080");
            assert_eq!(req.uri().scheme_str(), Some("http"));
            let mut send_stream = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            // Frame 1: plain uncompressed JSON (as some Headscale setups send).
            let plain = br#"{"Domain":"plain.ts.net"}"#;
            let mut frame1 = (plain.len() as u32).to_le_bytes().to_vec();
            frame1.extend_from_slice(plain);
            send_stream.send_data(Bytes::from(frame1), false).unwrap();

            // Frame 2: zstd-compressed JSON.
            let zstd_src = br#"{"Domain":"zstd.ts.net"}"#;
            let zstd_body = zstd::stream::encode_all(&zstd_src[..], 3).unwrap();
            let mut frame2 = (zstd_body.len() as u32).to_le_bytes().to_vec();
            frame2.extend_from_slice(&zstd_body);
            send_stream.send_data(Bytes::from(frame2), true).unwrap();
            let _ = h2_server.accept().await;
        });

        let (send, connection) = h2::client::Builder::new()
            .handshake(client_io)
            .await
            .unwrap();
        let guard =
            spawn_h2_with_keepalive(connection, H2_KEEPALIVE_INTERVAL, H2_KEEPALIVE_TIMEOUT);
        let mut control = Control {
            scheme: "http",
            authority: "hs.lan:8080".into(),
            send,
            guard,
        };
        let mut stream = control
            .map(&MapRequest {
                version: tailcfg::CAPABILITY_VERSION,
                compress: "zstd",
                keep_alive: true,
                node_key: crate::key::NodeKey(Public([1; 32])),
                disco_key: Public([2; 32]).disco(),
                stream: true,
                hostinfo: tailcfg::Hostinfo::default(),
                omit_peers: false,
                endpoints: vec![],
                endpoint_types: vec![],
            })
            .await
            .unwrap();
        let m1 = stream.next().await.unwrap().unwrap();
        assert_eq!(m1.domain, "plain.ts.net");
        let m2 = stream.next().await.unwrap().unwrap();
        assert_eq!(m2.domain, "zstd.ts.net");
        assert!(stream.next().await.unwrap().is_none());
        server_task.abort();
    }

    #[test]
    fn rejects_oversized_zstd_network_map() {
        let small = vec![b' '; 1024];
        let compressed_small = zstd::stream::encode_all(&small[..], 3).unwrap();
        assert_eq!(
            decode_map_json(&compressed_small, 1024).unwrap().len(),
            1024
        );

        let too_big = vec![0u8; (MAX_MAP_JSON as usize) + 1];
        let compressed_big = zstd::stream::encode_all(&too_big[..], 1).unwrap();
        assert!(compressed_big.len() < (MAX_MAP_JSON as usize));
        assert!(decode_map_json(&compressed_big, MAX_MAP_JSON).is_err());
    }

    #[tokio::test]
    async fn h2_keepalive_tears_down_stalled_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = h2_server.accept().await.unwrap().unwrap();
            let _send_stream = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            // Drive the server until the client confirms it received the
            // response headers, then stop polling `h2_server` so subsequent
            // HTTP/2 PING frames are never ACKed (simulating a blackholed path).
            tokio::select! {
                _ = opened_rx => {}
                _ = h2_server.accept() => {}
            }
            std::future::pending::<()>().await;
        });
        let (send, connection) = h2::client::Builder::new()
            .handshake(client_io)
            .await
            .unwrap();
        let guard = spawn_h2_with_keepalive(
            connection,
            Duration::from_millis(80),
            Duration::from_millis(120),
        );
        let mut control = Control {
            scheme: "https",
            authority: "control.test".into(),
            send,
            guard,
        };
        let mut stream = control
            .map(&MapRequest {
                version: tailcfg::CAPABILITY_VERSION,
                compress: "zstd",
                keep_alive: true,
                node_key: crate::key::NodeKey(Public([1; 32])),
                disco_key: Public([2; 32]).disco(),
                stream: true,
                hostinfo: tailcfg::Hostinfo::default(),
                omit_peers: false,
                endpoints: vec![],
                endpoint_types: vec![],
            })
            .await
            .unwrap();
        let _ = opened_tx.send(());
        // Because the server stops answering PING frames, keepalive cancels the
        // connection and `stream.next()` errors promptly instead of hanging.
        let result = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("MapStream hung instead of failing on HTTP/2 keepalive timeout");
        assert!(result.is_err() || matches!(result, Ok(None)));
        server_task.abort();
    }
}
