//! VLESS v0 wire encoding, owned by this repository.
use crate::{BoxStream, Datagram, Target};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use std::{
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: S,
    proxy: &clyntis_config::Proxy,
    target: &Target,
    command: u8,
) -> Result<BoxStream> {
    connect_with_options(
        socket,
        proxy,
        target,
        command,
        "chrome",
        std::sync::Arc::new(crate::tls::Clock::default()),
    )
    .await
}

pub async fn connect_lazy<F, Fut>(
    proxy: &clyntis_config::Proxy,
    target: &Target,
    command: u8,
    dial: F,
) -> Result<BoxStream>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream>>,
{
    connect_lazy_with_options(
        proxy,
        target,
        command,
        "chrome",
        std::sync::Arc::new(crate::tls::Clock::default()),
        dial,
    )
    .await
}
fn is_vision_flow(flow: &str) -> bool {
    matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
}

fn wire_flow(flow: &str) -> &str {
    if flow == "xtls-rprx-vision-udp443" {
        "xtls-rprx-vision"
    } else {
        flow
    }
}

fn is_tcp_network(network: &str) -> bool {
    matches!(network, "tcp" | "raw")
}

fn ws_default_host(proxy: &clyntis_config::Proxy, secure: bool) -> Result<String> {
    let host = proxy
        .servername
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            proxy
                .sni
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(proxy.server.as_str());
    let target = Target::new(host, proxy.port)?;
    let default_port = if secure { 443 } else { 80 };
    if target.port == default_port {
        if target.host.contains(':') {
            Ok(format!("[{}]", target.host))
        } else {
            Ok(target.host)
        }
    } else {
        Ok(target.to_string())
    }
}

pub async fn connect_with_options<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: S,
    proxy: &clyntis_config::Proxy,
    target: &Target,
    command: u8,
    default_profile: &str,
    clock: std::sync::Arc<crate::tls::Clock>,
) -> Result<BoxStream> {
    let socket: BoxStream = Box::new(socket);
    connect_lazy_with_options(
        proxy,
        target,
        command,
        default_profile,
        clock,
        move || async move { Ok(socket) },
    )
    .await
}

pub async fn connect_lazy_with_options<F, Fut>(
    proxy: &clyntis_config::Proxy,
    target: &Target,
    command: u8,
    default_profile: &str,
    clock: std::sync::Arc<crate::tls::Clock>,
    dial: F,
) -> Result<BoxStream>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<BoxStream>>,
{
    use anyhow::Context as _;
    use sha2::{Digest as _, Sha256};
    ensure!(
        proxy.kind == clyntis_config::ProxyKind::Vless,
        "expected VLESS proxy"
    );
    ensure!(
        proxy.flow.is_empty() || is_vision_flow(&proxy.flow),
        "unsupported VLESS flow"
    );
    ensure!(
        proxy.flow.is_empty() || command != 2,
        "Vision UDP requires XUDP command 3"
    );
    let id = proxy.uuid.context("VLESS uuid missing")?;
    let header = request(id, target, command, wire_flow(&proxy.flow))?;
    let encryption = proxy
        .encryption
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
    let secure = proxy.tls || proxy.reality_opts.is_some();
    let name = proxy
        .servername
        .as_deref()
        .or(proxy.sni.as_deref())
        .unwrap_or(&proxy.server)
        .to_owned();
    let fingerprint = crate::tls::TlsFingerprint::parse(
        proxy
            .client_fingerprint
            .as_deref()
            .unwrap_or(default_profile),
    )?;
    let alpn = match proxy.network.as_str() {
        "ws" => vec!["http/1.1".into()],
        "grpc" => vec!["h2".into()],
        _ => proxy.alpn.clone(),
    };
    let tls = crate::tls::TlsConnectConfig {
        server_name: name,
        alpn,
        verify_cert: !proxy.skip_cert_verify,
        fingerprint,
        reality: proxy.reality_opts.clone(),
    };
    let tls_extras = crate::tls::TlsExtras::from_proxy(proxy)?;
    tracing::debug!(
        transport = proxy.network,
        flow = proxy.flow,
        tls = proxy.tls,
        reality = proxy.reality_opts.is_some(),
        encryption = encryption.is_some(),
        skip_cert_verify = proxy.skip_cert_verify,
        "connecting VLESS transport"
    );
    if is_vision_flow(&proxy.flow) {
        if let Some(enc) = encryption {
            ensure!(
                is_tcp_network(&proxy.network),
                "Vision requires TCP transport"
            );
            let client = crate::vless_encryption::client_for_proxy(&proxy.server, proxy.port, enc)?;
            let socket = dial().await?;
            let transport: BoxStream = if secure {
                let tls_stream = crate::tls::SecureConnector::new(clock)
                    .connect_xtls_with_extras(socket, &tls, &tls_extras)
                    .await?;
                ensure!(tls_stream.tls13(), "Vision requires outer TLS 1.3");
                Box::new(tls_stream)
            } else {
                socket
            };
            let encrypted = client.handshake(transport).await?;
            let allow_direct_splice = !secure && encrypted.xor_mode() < 2;
            return Ok(Box::new(EncryptedVisionStream::new(
                encrypted,
                id,
                header,
                allow_direct_splice,
            )));
        }
        ensure!(
            is_tcp_network(&proxy.network) && secure,
            "Vision requires TCP with TLS 1.3"
        );
        let socket = dial().await?;
        let stream = crate::tls::SecureConnector::new(clock)
            .connect_xtls_with_extras(socket, &tls, &tls_extras)
            .await?;
        ensure!(stream.tls13(), "Vision requires outer TLS 1.3");
        return Ok(Box::new(crate::vision::VisionStream::new_with_header(
            stream, id, header,
        )?));
    }
    let connector = crate::tls::SecureConnector::new(clock);
    if proxy.network == "grpc" {
        let endpoint = Target::new(&proxy.server, proxy.port)?.to_string();
        let http_authority = proxy
            .grpc_opts
            .authority
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(proxy.servername.as_deref())
            .or(proxy.sni.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| endpoint.clone());
        let ca_hash = tls_extras
            .custom_ca_pem
            .as_deref()
            .map(|b| <[u8; 32]>::from(Sha256::digest(b)));
        let ech_hash = tls_extras
            .ech_config_list
            .as_deref()
            .map(|b| <[u8; 32]>::from(Sha256::digest(b)));
        let transport_identity = format!(
            "{}|{}|{:?}|{}|{}|{:?}|{}|{:?}|{:?}|{:?}|{:?}",
            proxy.name,
            secure,
            proxy.dialer_proxy,
            tls.server_name,
            tls.verify_cert,
            tls.fingerprint,
            tls.alpn.join(","),
            tls.reality,
            tls_extras.pin_sha256,
            ca_hash,
            ech_hash
        );
        let tls_transport = secure.then(|| (tls.clone(), tls_extras.clone(), connector.clock()));
        let grpc_stream = crate::grpc::connect_lazy_with_extras(
            &endpoint,
            &http_authority,
            &proxy.grpc_opts,
            tls_transport,
            &transport_identity,
            dial,
        )
        .await?;
        let mut stream: BoxStream = Box::new(grpc_stream);
        if let Some(enc) = encryption {
            let client = crate::vless_encryption::client_for_proxy(&proxy.server, proxy.port, enc)?;
            stream = Box::new(client.handshake(stream).await?);
        }
        stream.write_all(&header).await?;
        stream.flush().await?;
        return Ok(Box::new(ResponseStream::new(stream)));
    }
    ensure!(
        matches!(proxy.network.as_str(), "tcp" | "raw" | "ws"),
        "unsupported VLESS network: {}",
        proxy.network
    );
    let socket = dial().await?;
    let mut stream = if secure {
        connector
            .connect_with_extras(socket, &tls, &tls_extras)
            .await?
    } else {
        socket
    };
    let mut consumed = 0;
    match proxy.network.as_str() {
        "tcp" | "raw" => {}
        "ws" => {
            let authority = ws_default_host(proxy, secure)?;
            let early = if encryption.is_some() {
                &[][..]
            } else {
                &header[..]
            };
            let connected =
                crate::websocket::connect(stream, &authority, &proxy.ws_opts, early).await?;
            stream = connected.0;
            consumed = connected.1;
        }
        "grpc" => unreachable!("gRPC is connected before generic TLS"),
        _ => anyhow::bail!("unsupported VLESS network: {}", proxy.network),
    }
    if let Some(enc) = encryption {
        let client = crate::vless_encryption::client_for_proxy(&proxy.server, proxy.port, enc)?;
        stream = Box::new(client.handshake(stream).await?);
    }
    if consumed < header.len() {
        stream.write_all(&header[consumed..]).await?;
        stream.flush().await?;
    }
    Ok(Box::new(ResponseStream::new(stream)))
}

pub fn request(id: uuid::Uuid, target: &Target, command: u8, flow: &str) -> Result<Vec<u8>> {
    ensure!([1, 2, 3].contains(&command), "invalid VLESS command");
    let mut out = vec![0];
    out.extend_from_slice(id.as_bytes());
    if flow.is_empty() {
        out.push(0);
    } else {
        ensure!(flow.len() <= 125, "VLESS flow too long");
        out.extend_from_slice(&[(flow.len() + 2) as u8, 0x0a, flow.len() as u8]);
        out.extend_from_slice(flow.as_bytes());
    }
    out.push(command);
    if command != 3 {
        encode_address(target, &mut out)?;
    }
    Ok(out)
}

pub(crate) fn encode_address(target: &Target, out: &mut Vec<u8>) -> Result<()> {
    ensure!(
        !target.host.is_empty()
            && target.host.len() <= 253
            && target.port != 0
            && !target
                .host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "invalid target"
    );
    let ip = target.ip();
    if ip.is_none() {
        ensure!(
            !target
                .host
                .chars()
                .any(|c| matches!(c, ':' | '[' | ']' | '/' | '?' | '#' | '@')),
            "invalid target host"
        );
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    match ip {
        Some(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        None => {
            out.extend_from_slice(&[2, target.host.len() as u8]);
            out.extend_from_slice(target.host.as_bytes());
        }
    }
    Ok(())
}

pub(crate) fn decode_address(bytes: &[u8]) -> Result<(Target, usize)> {
    ensure!(bytes.len() >= 3, "truncated VLESS address");
    let port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let (host, end) = match bytes[2] {
        1 => {
            ensure!(bytes.len() >= 7, "truncated IPv4 address");
            (
                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[3..7])?).to_string(),
                7,
            )
        }
        3 => {
            ensure!(bytes.len() >= 19, "truncated IPv6 address");
            (
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[3..19])?).to_string(),
                19,
            )
        }
        2 => {
            ensure!(bytes.len() >= 4, "truncated domain length");
            let end = 4 + bytes[3] as usize;
            ensure!(bytes.len() >= end, "truncated domain");
            (std::str::from_utf8(&bytes[4..end])?.to_owned(), end)
        }
        _ => anyhow::bail!("invalid VLESS address type"),
    };
    Ok((Target::new(host, port)?, end))
}

/// Lazily read the response: a server may wait for application data before replying.
pub struct ResponseStream<S> {
    inner: S,
    header: [u8; 2],
    header_read: usize,
    discard: usize,
    ready: bool,
    failed: bool,
}
impl<S> ResponseStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            header: [0; 2],
            header_read: 0,
            discard: 0,
            ready: false,
            failed: false,
        }
    }
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ResponseStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(std::io::Error::other("invalid VLESS response")));
        }
        while this.header_read < 2 {
            let mut b = ReadBuf::new(&mut this.header[this.header_read..]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut b))?;
            if b.filled().is_empty() {
                return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
            }
            this.header_read += b.filled().len();
            if this.header_read == 2 {
                if this.header[0] != 0 {
                    this.failed = true;
                    return Poll::Ready(Err(std::io::Error::other(
                        "unsupported VLESS response version",
                    )));
                }
                this.discard = this.header[1] as usize;
            }
        }
        while !this.ready && this.discard != 0 {
            let mut scratch = [0; 255];
            let mut b = ReadBuf::new(&mut scratch[..this.discard]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut b))?;
            if b.filled().is_empty() {
                return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
            }
            this.discard -= b.filled().len();
        }
        this.ready = true;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ResponseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Vision framing adapter for streams wrapped in VLESS `mlkem768x25519plus`
/// encryption. Sends `commandPaddingEnd` (1) on the initial padded frame so
/// upload stays encrypted inside `CommonStream`, and unpads server Vision
/// frames (switching `CommonStream` to direct mode on `commandPaddingDirect`
/// only when `allow_direct_splice` is enabled).
struct EncryptedVisionStream<S> {
    inner: ResponseStream<crate::vless_encryption::CommonStream<S>>,
    id: [u8; 16],
    initial_header: Vec<u8>,
    header_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    allow_direct_splice: bool,
    read_header: Vec<u8>,
    read_first: bool,
    content: usize,
    padding: usize,
    command: u8,
    read_plain: bool,
    write_plain: bool,
    pending: Vec<u8>,
    written: usize,
    failed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptedVisionStream<S> {
    fn new(
        inner: crate::vless_encryption::CommonStream<S>,
        id: uuid::Uuid,
        initial_header: Vec<u8>,
        allow_direct_splice: bool,
    ) -> Self {
        Self {
            inner: ResponseStream::new(inner),
            id: *id.as_bytes(),
            initial_header,
            header_timer: None,
            allow_direct_splice,
            read_header: Vec::new(),
            read_first: true,
            content: 0,
            padding: 0,
            command: 0,
            read_plain: false,
            write_plain: false,
            pending: Vec::new(),
            written: 0,
            failed: false,
        }
    }

    fn queue_initial_frame(&mut self, content: &[u8]) {
        use rand::Rng as _;
        self.header_timer = None;
        if !self.initial_header.is_empty() {
            self.pending.extend_from_slice(&self.initial_header);
            self.initial_header.clear();
        }
        let max_padding = (8192usize - 21).saturating_sub(content.len());
        let padding = if content.len() < 900 {
            (900 - content.len() + rand::thread_rng().gen_range(0..500)).min(max_padding)
        } else {
            rand::thread_rng().gen_range(0..256).min(max_padding)
        };
        self.pending.extend_from_slice(&self.id);
        self.pending.push(1); // commandPaddingEnd
        self.pending
            .extend_from_slice(&(content.len() as u16).to_be_bytes());
        self.pending
            .extend_from_slice(&(padding as u16).to_be_bytes());
        self.pending.extend_from_slice(content);
        self.pending.resize(self.pending.len() + padding, 0);
        self.write_plain = true;
    }

    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.written < self.pending.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.written..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        if !self.pending.is_empty() {
            std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.pending.clear();
            self.written = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EncryptedVisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(std::io::Error::other("invalid Vision frame")));
        }
        if !this.initial_header.is_empty() {
            let timer = this.header_timer.get_or_insert_with(|| {
                Box::pin(tokio::time::sleep(std::time::Duration::from_millis(500)))
            });
            if timer.as_mut().poll(cx).is_ready() {
                this.queue_initial_frame(&[]);
            }
        }
        if !this.pending.is_empty() {
            let _ = this.flush_pending(cx)?;
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.read_header.is_empty() && this.read_plain {
                let n = this.read_header.len().min(buf.remaining());
                buf.put_slice(&this.read_header[..n]);
                this.read_header.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if this.read_plain {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.content > 0 {
                let limit = this.content.min(buf.remaining());
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(limit));
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                let n = sub.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                }
                this.content -= n;
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            while this.padding > 0 {
                let mut discard = [0u8; 512];
                let limit = this.padding.min(discard.len());
                let mut sub = ReadBuf::new(&mut discard[..limit]);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                let n = sub.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                }
                this.padding -= n;
            }
            if this.command != 0 {
                if this.command == 2 && this.allow_direct_splice {
                    this.inner.inner_mut().read_direct();
                }
                this.read_plain = true;
                this.read_header.clear();
                continue;
            }
            let need = if this.read_first { 21 } else { 5 };
            while this.read_header.len() < need {
                let start = this.read_header.len();
                this.read_header.resize(need, 0);
                let mut sub = ReadBuf::new(&mut this.read_header[start..]);
                let res = Pin::new(&mut this.inner).poll_read(cx, &mut sub);
                let n = sub.filled().len();
                this.read_header.truncate(start + n);
                std::task::ready!(res)?;
                if n == 0 {
                    return Poll::Ready(if start == 0 {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::UnexpectedEof.into())
                    });
                }
            }
            let offset = if this.read_first {
                this.read_first = false;
                if this.read_header[..16] != this.id {
                    this.read_plain = true;
                    let n = this.read_header.len().min(buf.remaining());
                    buf.put_slice(&this.read_header[..n]);
                    this.read_header.drain(..n);
                    return Poll::Ready(Ok(()));
                }
                16
            } else {
                0
            };
            let h = &this.read_header[offset..];
            this.command = h[0];
            if this.command > 2 {
                this.failed = true;
                return Poll::Ready(Err(std::io::Error::other("invalid Vision command")));
            }
            this.content = u16::from_be_bytes([h[1], h[2]]) as usize;
            this.padding = u16::from_be_bytes([h[3], h[4]]) as usize;
            this.read_header.clear();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EncryptedVisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.flush_pending(cx))?;
        if this.write_plain {
            return Pin::new(&mut this.inner).poll_write(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &bytes[..bytes.len().min(8192 - 21)];
        this.queue_initial_frame(chunk);
        let _ = this.flush_pending(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.initial_header.is_empty() {
            this.queue_initial_frame(&[]);
        }
        std::task::ready!(this.flush_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.initial_header.is_empty() {
            this.queue_initial_frame(&[]);
        }
        std::task::ready!(this.flush_pending(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub struct UdpSession {
    target: Target,
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxStream>, bool)>,
    writer: tokio::sync::Mutex<(tokio::io::WriteHalf<BoxStream>, bool)>,
}
impl UdpSession {
    pub fn new(stream: BoxStream, target: Target) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            target,
            reader: (reader, true).into(),
            writer: (writer, true).into(),
        }
    }
}
#[async_trait]
impl Datagram for UdpSession {
    async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
        ensure!(target == &self.target, "VLESS UDP session target changed");
        ensure!(bytes.len() <= 65507, "UDP payload exceeds limit");
        let mut writer = self.writer.lock().await;
        ensure!(writer.1, "VLESS UDP writer interrupted or closed");
        writer.1 = false;
        let w = &mut writer.0;
        let len_bytes = (bytes.len() as u16).to_be_bytes();
        let total = 2 + bytes.len();
        if total <= 2048 {
            let mut buf = [0u8; 2048];
            buf[..2].copy_from_slice(&len_bytes);
            buf[2..total].copy_from_slice(bytes);
            w.write_all(&buf[..total]).await?;
        } else {
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(&len_bytes);
            buf.extend_from_slice(bytes);
            w.write_all(&buf).await?;
        }
        w.flush().await?;
        writer.1 = true;
        Ok(())
    }
    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let mut reader = self.reader.lock().await;
        ensure!(reader.1, "VLESS UDP reader interrupted or closed");
        reader.1 = false;
        let r = &mut reader.0;
        let n = r.read_u16().await? as usize;
        ensure!(n <= 65507, "UDP payload exceeds limit");
        let mut b = vec![0; n];
        r.read_exact(&mut b).await?;
        reader.1 = true;
        Ok((self.target.clone(), b))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use bytes::{Buf, Bytes};
    #[test]
    fn golden_request() {
        let req = request(
            uuid::Uuid::nil(),
            &Target::new("1.2.3.4", 443).unwrap(),
            1,
            "",
        )
        .unwrap();
        assert_eq!(&req[17..], &[0, 1, 1, 187, 1, 1, 2, 3, 4]);
    }
    #[tokio::test]
    async fn fragmented_response_and_eof() {
        let (mut tx, rx) = tokio::io::duplex(1);
        let task = tokio::spawn(async move {
            tx.write_all(&[0, 2, 9, 9, 42]).await.unwrap();
        });
        let mut stream = ResponseStream::new(rx);
        assert_eq!(stream.read_u8().await.unwrap(), 42);
        task.await.unwrap();
    }
    #[test]
    fn address_roundtrips_and_truncated_input() {
        for host in ["1.2.3.4", "2001:db8::1", "example.com"] {
            let target = Target::new(host, 443).unwrap();
            let mut encoded = vec![];
            encode_address(&target, &mut encoded).unwrap();
            assert_eq!(decode_address(&encoded).unwrap(), (target, encoded.len()));
            for end in 0..encoded.len() {
                assert!(decode_address(&encoded[..end]).is_err());
            }
        }
        for bytes in [
            vec![0, 0, 1, 1, 2, 3, 4],
            vec![0, 53, 9],
            vec![0, 53, 2, 0],
            vec![0, 53, 2, 1, 255],
        ] {
            assert!(decode_address(&bytes).is_err());
        }
        let request = request(
            uuid::Uuid::nil(),
            &Target::new("example.com", 53).unwrap(),
            3,
            "xtls-rprx-vision",
        )
        .unwrap();
        assert_eq!(&request[17..], b"\x12\x0a\x10xtls-rprx-vision\x03");
        for bad in [
            Target {
                host: String::new(),
                port: 80,
            },
            Target {
                host: "example.com".into(),
                port: 0,
            },
            Target {
                host: "bad/host".into(),
                port: 80,
            },
            Target {
                host: "bad host".into(),
                port: 80,
            },
            Target {
                host: "a".repeat(254),
                port: 80,
            },
        ] {
            let mut out = vec![0xaa];
            assert!(encode_address(&bad, &mut out).is_err(), "{bad:?}");
            assert_eq!(out, [0xaa]);
        }
    }
    #[tokio::test]
    async fn malformed_response_cannot_be_retried_as_payload() {
        for bytes in [vec![], vec![0], vec![0, 2, 9], vec![1, 0, 42]] {
            let mut stream = ResponseStream::new(bytes.as_slice());
            assert!(stream.read_u8().await.is_err());
            assert!(stream.read_u8().await.is_err());
        }
    }

    #[tokio::test]
    async fn grpc_transport_uses_sni_authority_and_vless_framing() -> Result<()> {
        let mut proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: grpc-e2e\n  type: vless\n  server: 192.0.2.1\n  port: 443\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  network: grpc\n  servername: front.example\n  grpc-opts:\n    grpc-service-name: custom\n",
        )?
        .proxies
        .remove(0);
        proxy.tls = false;
        let target = Target::new("example.com", 80)?;
        let expected = request(proxy.uuid.unwrap(), &target, 1, "")?;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await?;
            let (request, mut respond) = connection.accept().await.context("missing request")??;
            ensure!(
                request
                    .uri()
                    .authority()
                    .is_some_and(|v| v == "front.example")
            );
            ensure!(request.uri().path() == "/custom/Tun");
            let handler = tokio::spawn(async move {
                let mut body = request.into_body();
                let response = http::Response::builder().status(200).body(())?;
                let mut send = respond.send_response(response, false)?;
                let mut encoded = Vec::new();
                loop {
                    let mut chunk = body.data().await.context("gRPC request ended")??;
                    let size = chunk.remaining();
                    encoded.extend_from_slice(chunk.chunk());
                    chunk.advance(size);
                    body.flow_control().release_capacity(size)?;
                    if encoded.len() >= 5 {
                        let size = u32::from_be_bytes(encoded[1..5].try_into().unwrap()) as usize;
                        if encoded.len() >= 5 + size {
                            break;
                        }
                    }
                }
                ensure!(encoded[0] == 0 && encoded[5] == 0x0a);
                let payload_len = encoded[6] as usize;
                ensure!(&encoded[7..7 + payload_len] == expected);
                let reply = [0u8, 0, b'o', b'k'];
                let mut proto = vec![0x0a, reply.len() as u8];
                proto.extend_from_slice(&reply);
                let mut frame = vec![0];
                frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
                frame.extend_from_slice(&proto);
                send.send_data(Bytes::from(frame), true)?;
                Ok::<_, anyhow::Error>(())
            });
            tokio::pin!(handler);
            let mut handler_done = false;
            loop {
                tokio::select! {
                    result = &mut handler, if !handler_done => { result??; handler_done = true; }
                    _ = &mut done_rx, if handler_done => break,
                    incoming = connection.accept() => ensure!(incoming.is_none(), "unexpected second request"),
                }
            }
            Ok::<_, anyhow::Error>(())
        });
        let mut stream = connect(client, &proxy, &target, 1).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        ensure!(&reply == b"ok");
        let _ = done_tx.send(());
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn websocket_transport_carries_vless_binary_stream() -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use sha1::{Digest as _, Sha1};
        let proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: ws-e2e\n  type: vless\n  server: origin.example\n  port: 80\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  network: ws\n  ws-opts:\n    path: /transport\n    headers:\n      Host: front.example\n",
        )?
        .proxies
        .remove(0);
        let target = Target::new("example.com", 80)?;
        let expected = request(proxy.uuid.unwrap(), &target, 1, "")?;
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut headers = Vec::new();
            while !headers.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                headers.push(server.read_u8().await?);
            }
            let headers = String::from_utf8(headers)?;
            ensure!(headers.starts_with("GET /transport HTTP/1.1\r\n"));
            ensure!(headers.contains("\r\nHost: front.example\r\n"));
            let key = headers
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .context("missing WebSocket key")?;
            let accept = STANDARD.encode(Sha1::digest(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            server
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            ensure!(server.read_u8().await? == 0x82);
            let marker = server.read_u8().await?;
            ensure!(marker & 0x80 != 0);
            let length = match marker & 0x7f {
                value @ 0..=125 => usize::from(value),
                126 => usize::from(server.read_u16().await?),
                _ => server.read_u64().await? as usize,
            };
            let mut mask = [0; 4];
            server.read_exact(&mut mask).await?;
            let mut payload = vec![0; length];
            server.read_exact(&mut payload).await?;
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
            ensure!(payload == expected);
            server.write_all(&[0x82, 4, 0, 0, b'o', b'k']).await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut stream = connect(client, &proxy, &target, 1).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        ensure!(&reply == b"ok");
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn udp_session_send_flushes_underlying_stream() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct FlushCounter {
            flushes: Arc<AtomicUsize>,
        }
        impl AsyncRead for FlushCounter {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for FlushCounter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let flushes = Arc::new(AtomicUsize::new(0));
        let target = Target::new("1.2.3.4", 53)?;
        let session = UdpSession::new(
            Box::new(FlushCounter {
                flushes: Arc::clone(&flushes),
            }),
            target.clone(),
        );
        session.send(&target, b"dns-query").await?;
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn grpc_lazy_reuses_pool_with_single_dial_and_honors_multi_mode_and_authority()
    -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let unique = format!("vless-grpc-lazy-{}", rand::random::<u64>());
        let yaml = format!(
            concat!(
                "proxies:\n",
                "- name: {unique}\n",
                "  type: vless\n",
                "  server: 192.0.2.55\n",
                "  port: 443\n",
                "  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n",
                "  network: grpc\n",
                "  servername: sni.example\n",
                "  grpc-opts:\n",
                "    grpc-service-name: custom\n",
                "    multi-mode: true\n",
                "    authority: custom-auth.example\n",
            ),
            unique = unique
        );
        let mut proxy = clyntis_config::Config::parse(yaml.as_bytes())?
            .proxies
            .remove(0);
        proxy.tls = false;
        let target = Target::new("example.com", 80)?;
        let expected = request(proxy.uuid.unwrap(), &target, 1, "")?;

        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await?;
            let mut accepted = 0usize;
            while let Some(incoming) = connection.accept().await {
                let (req, mut respond) = incoming?;
                accepted += 1;
                ensure!(
                    req.uri()
                        .authority()
                        .is_some_and(|v| v == "custom-auth.example"),
                    "unexpected authority: {:?}",
                    req.uri().authority()
                );
                ensure!(
                    req.uri().path() == "/custom/TunMulti",
                    "unexpected path: {}",
                    req.uri().path()
                );
                let expected = expected.clone();
                let tag = if accepted == 1 { b"s1" } else { b"s2" };
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let mut encoded = Vec::new();
                    while encoded.len() < 7 + expected.len() {
                        let Some(Ok(mut chunk)) = body.data().await else {
                            break;
                        };
                        let size = chunk.remaining();
                        encoded.extend_from_slice(chunk.chunk());
                        chunk.advance(size);
                        let _ = body.flow_control().release_capacity(size);
                    }
                    assert_eq!(&encoded[7..7 + expected.len()], expected.as_slice());
                    // Reply using MultiHunk framing: two repeated 0x0a fields ([0,0] + tag).
                    let proto = [0x0a, 2, 0, 0, 0x0a, 2, tag[0], tag[1]];
                    let mut frame = vec![0u8];
                    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&proto);
                    send.send_data(Bytes::from(frame), true).unwrap();
                });
                if accepted == 2 {
                    break;
                }
            }
            while connection.accept().await.is_some() {}
            Ok::<_, anyhow::Error>(())
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let d1 = Arc::clone(&dials);
        let mut s1 = connect_lazy(&proxy, &target, 1, move || async move {
            d1.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(client) as BoxStream)
        })
        .await?;
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        let d2 = Arc::clone(&dials);
        let mut s2 = connect_lazy(&proxy, &target, 1, move || async move {
            d2.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("dial closure must not be called on gRPC pool hit")
        })
        .await?;
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        let mut r1 = [0u8; 2];
        let mut r2 = [0u8; 2];
        s1.read_exact(&mut r1).await?;
        s2.read_exact(&mut r2).await?;
        assert_eq!(&r1, b"s1");
        assert_eq!(&r2, b"s2");
        drop(s1);
        drop(s2);
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn tls_extras_custom_ca_and_pin_sha256_enforced_for_vless() -> Result<()> {
        use boring::{
            pkey::PKey,
            ssl::{SslAcceptor, SslMethod, SslVersion},
            x509::X509,
        };
        use sha2::{Digest as _, Sha256};

        let mut ca_params = rcgen::CertificateParams::default();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut leaf_params = rcgen::CertificateParams::new(vec!["vless-pinned.example".into()])?;
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "vless-pinned.example");
        let leaf_key = rcgen::KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
        let leaf_der = leaf_cert.der().as_ref();
        let leaf_pin: [u8; 32] = Sha256::digest(leaf_der).into();
        let pin_hex: String = leaf_pin.iter().map(|b| format!("{b:02x}")).collect();
        let mut wrong_pin = leaf_pin;
        wrong_pin[0] ^= 0xff;
        let wrong_hex: String = wrong_pin.iter().map(|b| format!("{b:02x}")).collect();
        let ca_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, ca_cert.der())?;

        let x509 = X509::from_der(leaf_der)?;
        let pkey = PKey::private_key_from_pkcs8(&leaf_key.serialize_der())?;
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        acceptor.set_certificate(&x509)?;
        acceptor.set_private_key(&pkey)?;
        acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        let acceptor = acceptor.build();

        let target = Target::new("example.com", 80)?;

        // 1. Custom CA + matching SHA-256 pin succeeds end-to-end.
        let mut proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: vless-ca-pin\n  type: vless\n  server: 192.0.2.9\n  port: 443\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  tls: true\n  servername: vless-pinned.example\n",
        )?
        .proxies
        .remove(0);
        proxy.ca_str = Some(ca_pem.clone());
        proxy.fingerprint = Some(pin_hex.clone());
        let expected = request(proxy.uuid.unwrap(), &target, 1, "")?;

        let (client, server) = tokio::io::duplex(64 * 1024);
        let acc = acceptor.clone();
        let srv = tokio::spawn(async move {
            let mut tls = tokio_boring::accept(&acc, server).await?;
            let mut hdr = vec![0u8; expected.len()];
            tls.read_exact(&mut hdr).await?;
            ensure!(hdr == expected);
            tls.write_all(&[0, 0, b'o', b'k']).await?;
            tls.flush().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut stream = connect(client, &proxy, &target, 1).await?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        srv.await??;

        // 2. Wrong SHA-256 pin fails even when skip_cert_verify is true.
        proxy.skip_cert_verify = true;
        proxy.ca_str = None;
        proxy.fingerprint = Some(wrong_hex);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let acc = acceptor.clone();
        let srv = tokio::spawn(async move { tokio_boring::accept(&acc, server).await });
        assert!(
            connect(client, &proxy, &target, 1).await.is_err(),
            "VLESS must reject wrong SHA-256 pin even with skip_cert_verify: true"
        );
        let _ = srv.await;

        // 3. gRPC + TLS with custom CA & matching pin also honors TlsExtras.
        let mut grpc_proxy = clyntis_config::Config::parse(
            format!(
                "proxies:\n- name: vless-grpc-pin-{}\n  type: vless\n  server: 192.0.2.10\n  port: 443\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  tls: true\n  network: grpc\n  servername: vless-pinned.example\n",
                rand::random::<u64>()
            )
            .as_bytes(),
        )?
        .proxies
        .remove(0);
        grpc_proxy.ca_str = Some(ca_pem);
        grpc_proxy.fingerprint = Some(pin_hex);
        let expected_grpc = request(grpc_proxy.uuid.unwrap(), &target, 1, "")?;
        let (scheme_tx, scheme_rx) = tokio::sync::oneshot::channel();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let acc = acceptor;
        let srv = tokio::spawn(async move {
            let tls = tokio_boring::accept(&acc, server).await?;
            let mut h2_conn = h2::server::handshake(tls).await?;
            let (req, mut respond) = h2_conn.accept().await.context("missing h2 req")??;
            let _ = scheme_tx.send(req.uri().scheme_str().map(str::to_owned));
            let handler = tokio::spawn(async move {
                let mut body = req.into_body();
                let resp = http::Response::builder().status(200).body(())?;
                let mut send = respond.send_response(resp, false)?;
                let mut encoded = Vec::new();
                while encoded.len() < 7 + expected_grpc.len() {
                    let mut chunk = body.data().await.context("gRPC body ended")??;
                    let n = chunk.remaining();
                    encoded.extend_from_slice(chunk.chunk());
                    chunk.advance(n);
                    body.flow_control().release_capacity(n)?;
                }
                ensure!(&encoded[7..7 + expected_grpc.len()] == expected_grpc.as_slice());
                let proto = [0x0a, 4, 0, 0, b'o', b'k'];
                let mut frame = vec![0u8];
                frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
                frame.extend_from_slice(&proto);
                send.send_data(Bytes::from(frame), true)?;
                Ok::<_, anyhow::Error>(())
            });
            while h2_conn.accept().await.is_some() {}
            handler.await??;
            Ok::<_, anyhow::Error>(())
        });
        let mut grpc_stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_lazy(&grpc_proxy, &target, 1, move || async move {
                Ok(Box::new(client) as BoxStream)
            }),
        )
        .await
        .context("gRPC TLS connect_lazy timed out")??;
        let mut reply = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            grpc_stream.read_exact(&mut reply),
        )
        .await
        .context("gRPC TLS read timed out")??;
        assert_eq!(&reply, b"ok");
        assert_eq!(
            scheme_rx.await.context("missing gRPC scheme")?,
            Some("https".to_owned()),
            "VLESS+gRPC+TLS with TlsExtras must send :scheme: https"
        );
        srv.abort();
        Ok(())
    }

    #[test]
    fn ws_default_host_uses_sni_strips_default_port_and_preserves_non_default_and_ipv6()
    -> Result<()> {
        let mut proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: ws-host\n  type: vless\n  server: 192.0.2.10\n  port: 443\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  network: ws\n  tls: true\n  servername: cdn.example\n",
        )?
        .proxies
        .remove(0);

        // TLS + default 443 -> strips :443, uses servername.
        assert_eq!(ws_default_host(&proxy, true)?, "cdn.example");
        // TLS + non-default port -> keeps :8443.
        proxy.port = 8443;
        assert_eq!(ws_default_host(&proxy, true)?, "cdn.example:8443");
        // Fallback from empty servername to sni.
        proxy.servername = Some("  ".into());
        proxy.sni = Some("sni.example".into());
        proxy.port = 443;
        assert_eq!(ws_default_host(&proxy, true)?, "sni.example");
        // Plain TCP + default 80 -> strips :80, falls back to server.
        proxy.servername = None;
        proxy.sni = None;
        proxy.server = "origin.example".into();
        proxy.port = 80;
        assert_eq!(ws_default_host(&proxy, false)?, "origin.example");
        // Plain TCP + non-default port -> keeps :8080.
        proxy.port = 8080;
        assert_eq!(ws_default_host(&proxy, false)?, "origin.example:8080");
        // IPv6 literal keeps brackets with both default and non-default ports.
        proxy.server = "2001:db8::1".into();
        proxy.port = 443;
        assert_eq!(ws_default_host(&proxy, true)?, "[2001:db8::1]");
        proxy.port = 8443;
        assert_eq!(ws_default_host(&proxy, true)?, "[2001:db8::1]:8443");
        Ok(())
    }

    #[tokio::test]
    async fn websocket_omitted_host_header_defaults_to_servername_without_default_port()
    -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use sha1::{Digest as _, Sha1};
        let mut proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: ws-default-host\n  type: vless\n  server: 192.0.2.20\n  port: 80\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  network: ws\n  servername: front.example\n  ws-opts:\n    path: /ws\n",
        )?
        .proxies
        .remove(0);
        proxy.tls = false;
        let target = Target::new("example.com", 80)?;
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut headers = Vec::new();
            while !headers.windows(4).any(|b| b == b"\r\n\r\n") {
                headers.push(server.read_u8().await?);
            }
            let headers = String::from_utf8(headers)?;
            ensure!(
                headers.contains("\r\nHost: front.example\r\n"),
                "expected stripped default-port servername Host header, got:\n{headers}"
            );
            let key = headers
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .context("missing WebSocket key")?;
            let accept = STANDARD.encode(Sha1::digest(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            server
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            // Drain client's VLESS header binary WebSocket frame before closing.
            ensure!(server.read_u8().await? == 0x82);
            let marker = server.read_u8().await?;
            let length = match marker & 0x7f {
                v @ 0..=125 => usize::from(v),
                126 => usize::from(server.read_u16().await?),
                _ => server.read_u64().await? as usize,
            };
            let mut mask = [0u8; 4];
            server.read_exact(&mut mask).await?;
            let mut payload = vec![0u8; length];
            server.read_exact(&mut payload).await?;
            server.write_all(&[0x82, 4, 0, 0, b'o', b'k']).await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut stream = connect(client, &proxy, &target, 1).await?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn websocket_deferred_0rtt_packs_vless_header_and_first_app_payload() -> Result<()> {
        use base64::{
            Engine as _,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        use sha1::{Digest as _, Sha1};

        let proxy = clyntis_config::Config::parse(
            b"proxies:\n- name: ws-0rtt\n  type: vless\n  server: 192.0.2.21\n  port: 80\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  tls: false\n  network: ws\n  ws-opts:\n    path: /ws\n    max-early-data: 2048\n    early-data-header-name: Sec-WebSocket-Protocol\n",
        )?
        .proxies
        .remove(0);
        let target = Target::new("example.com", 443)?;
        let expected_vless_header = request(proxy.uuid.unwrap(), &target, 1, "")?;
        let first_app_payload = b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n";

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut stream = connect(client, &proxy, &target, 1).await?;

        // Before any application write, the WS Upgrade MUST remain deferred (0 bytes sent).
        let mut probe = [0u8; 16];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(40),
                server.read(&mut probe),
            )
            .await
            .is_err(),
            "vless::connect must not prematurely flush deferred 0-RTT WebSocket Upgrade"
        );

        let expected_combined = [expected_vless_header.as_slice(), first_app_payload].concat();
        let server_task = tokio::spawn(async move {
            let mut headers = Vec::new();
            while !headers.windows(4).any(|b| b == b"\r\n\r\n") {
                headers.push(server.read_u8().await?);
            }
            let headers = String::from_utf8(headers)?;
            let proto_val = headers
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Protocol: "))
                .context("missing Sec-WebSocket-Protocol early-data header")?;
            let decoded = URL_SAFE_NO_PAD
                .decode(proto_val.trim())
                .context("invalid base64url early data")?;
            ensure!(
                decoded == expected_combined,
                "expected VLESS header + first app payload ({} bytes) in 0-RTT header, got {} bytes",
                expected_combined.len(),
                decoded.len()
            );
            let key = headers
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .context("missing WebSocket key")?;
            let accept = STANDARD.encode(Sha1::digest(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            server
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            // Send VLESS response header [0, 0] + "ok".
            server.write_all(&[0x82, 4, 0, 0, b'o', b'k']).await?;
            Ok::<_, anyhow::Error>(())
        });

        stream.write_all(first_app_payload).await?;
        stream.flush().await?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        server_task.await??;
        Ok(())
    }
}
