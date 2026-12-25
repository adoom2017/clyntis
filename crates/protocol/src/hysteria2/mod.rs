//! Hysteria2 client: one QUIC connection per server, authenticated with an
//! HTTP/3 request, carrying TCP on bidirectional streams and UDP in QUIC
//! datagrams. See https://v2.hysteria.network/docs/developers/Protocol/.

pub mod brutal;
pub mod socket;

use crate::{
    BoxStream, Datagram, Target, quic,
    tls::{Clock, TlsFingerprint},
};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use clyntis_config::Proxy;
use rand::{Rng, distributions::Alphanumeric};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinHandle,
};

pub use socket::Binder;

const TCP_REQUEST: u64 = 0x401;
const AUTH_OK: u16 = 233;
/// Queued UDP packets per session before new ones are dropped.
const SESSION_QUEUE: usize = 64;
/// Maximum QUIC UDP payload size accepted by quinn (RFC 9000 / IPv4 UDP limit).
const MAX_QUIC_UDP_MTU: u16 = 65527;
/// Per-address QUIC + HTTP/3 handshake timeout so a blackholed first IP fails
/// over cleanly within `Core::dial`'s 20 s outer timeout.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Everything needed to reach one Hysteria2 server.
#[derive(Clone)]
pub struct Options {
    /// Resolved server addresses, tried in order.
    pub addresses: Vec<IpAddr>,
    /// The first is quinn's notion of the server port; more mean port hopping.
    pub ports: Vec<u16>,
    pub hop_interval: Duration,
    pub server_name: String,
    pub password: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    /// Our upload limit, bytes per second; with the server's limit it picks
    /// Brutal over BBR.
    pub up: Option<u64>,
    /// Our download limit, bytes per second, told to the server.
    pub down: Option<u64>,
    pub obfs: Option<String>,
    pub mtu_discovery: bool,
    /// The browser whose QUIC ClientHello the handshake resembles.
    pub fingerprint: TlsFingerprint,
    /// Optional SHA-256 certificate pin (checked even when `insecure` is true).
    pub pin_sha256: Option<[u8; 32]>,
    /// Optional custom CA certificate bundle in PEM format.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Optional raw TLS ECHConfigList bytes.
    pub ech_config_list: Option<Vec<u8>>,
    /// Smaller QUIC windows for hosts with a tight memory limit (the iOS
    /// packet tunnel is killed above ~50 MiB).
    pub compact: bool,
    /// Return TCP streams immediately after writing `TCPRequest` and lazily
    /// validate `TCPResponse` on the first `poll_read`.
    pub fast_open: bool,
    /// Optional per-stream QUIC receive window in bytes.
    pub stream_receive_window: Option<u64>,
    /// Optional connection-level QUIC receive window in bytes.
    pub connection_receive_window: Option<u64>,
    /// Optional initial congestion window in packets.
    pub cwnd: Option<u64>,
    /// Optional QUIC UDP MTU in bytes (clamped to `1200..=65527`).
    pub udp_mtu: Option<u16>,
    /// Disable Brutal loss compensation (`ackRate = 1.0`, matching Xray-core
    /// `BrutalDisableLossCompensation`).
    pub disable_loss_compensation: bool,
    /// Congestion mode override (`"brutal"`, `"bbr"`, `"force-brutal"`).
    pub congestion: Option<String>,
    /// Per-address handshake timeout in the multi-IP failover loop.
    pub handshake_timeout: Duration,
}
impl Options {
    /// `fingerprint` is the profile's `global-client-fingerprint`, which the
    /// proxy's `client-fingerprint` overrides.
    pub fn from_proxy(proxy: &Proxy, addresses: Vec<IpAddr>, fingerprint: &str) -> Result<Self> {
        let mut ports = clyntis_config::port_list(proxy)?;
        if ports.is_empty() || ports[0] == 0 {
            let effective = proxy.effective_port();
            ensure!(effective > 0, "port must be 1..65535");
            ports = vec![effective];
        }
        let server_name = proxy
            .sni
            .clone()
            .or_else(|| proxy.servername.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| proxy.server.clone());
        let password = if proxy.password.is_empty() {
            proxy.auth_str.clone()
        } else {
            proxy.password.clone()
        };
        let tls_extras = crate::tls::TlsExtras::from_proxy(proxy)?;
        let legacy_recv_window = proxy
            .recv_window
            .as_ref()
            .map(parse_window_value)
            .transpose()?
            .flatten();
        let legacy_recv_window_conn = proxy
            .recv_window_conn
            .as_ref()
            .map(parse_window_value)
            .transpose()?
            .flatten();
        let stream_receive_window = proxy
            .max_stream_receive_window
            .or(proxy.initial_stream_receive_window)
            .or(legacy_recv_window);
        let connection_receive_window = proxy
            .max_connection_receive_window
            .or(proxy.initial_connection_receive_window)
            .or(legacy_recv_window_conn);
        Ok(Self {
            addresses,
            ports,
            hop_interval: Duration::from_secs(clyntis_config::duration_seconds(
                &proxy.hop_interval,
            )?),
            server_name,
            password,
            insecure: proxy.skip_cert_verify,
            alpn: proxy.alpn.clone(),
            up: proxy
                .up
                .as_deref()
                .map(clyntis_config::bandwidth)
                .transpose()?,
            down: proxy
                .down
                .as_deref()
                .map(clyntis_config::bandwidth)
                .transpose()?,
            obfs: proxy
                .obfs
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("salamander"))
                .then(|| proxy.obfs_password.clone()),
            mtu_discovery: !proxy.disable_mtu_discovery && !cfg!(target_os = "ios"),
            fingerprint: TlsFingerprint::parse(
                proxy.client_fingerprint.as_deref().unwrap_or(fingerprint),
            )?,
            pin_sha256: tls_extras.pin_sha256,
            custom_ca_pem: tls_extras.custom_ca_pem,
            ech_config_list: tls_extras.ech_config_list,
            compact: false,
            fast_open: proxy.fast_open,
            stream_receive_window,
            connection_receive_window,
            cwnd: proxy.cwnd,
            udp_mtu: proxy.udp_mtu,
            disable_loss_compensation: proxy.disable_loss_compensation,
            congestion: proxy.congestion.clone(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        })
    }
}

fn parse_window_str(raw: &str) -> Result<Option<u64>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if let Ok(v) = s.parse::<u64>() {
        return Ok((v > 0).then_some(v));
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .context("invalid QUIC receive window value")?;
    let num: u64 = s[..split]
        .parse()
        .context("invalid QUIC receive window value")?;
    let mult: u64 = match s[split..].trim().to_ascii_lowercase().as_str() {
        "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        other => bail!("unsupported QUIC receive window unit: {other}"),
    };
    let bytes = num
        .checked_mul(mult)
        .context("QUIC receive window overflow")?;
    Ok((bytes > 0).then_some(bytes))
}

fn parse_window_value<V: serde::Serialize>(value: &V) -> Result<Option<u64>> {
    #[derive(Debug)]
    struct WindowSerError(String);
    impl std::fmt::Display for WindowSerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for WindowSerError {}
    impl serde::ser::Error for WindowSerError {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct WindowSerializer;
    impl serde::Serializer for WindowSerializer {
        type Ok = Option<u64>;
        type Error = WindowSerError;
        type SerializeSeq = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeTuple = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeTupleStruct = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeTupleVariant = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeMap = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeStruct = serde::ser::Impossible<Option<u64>, WindowSerError>;
        type SerializeStructVariant = serde::ser::Impossible<Option<u64>, WindowSerError>;

        fn serialize_bool(self, _: bool) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_i8(self, v: i8) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_i64(i64::from(v))
        }
        fn serialize_i16(self, v: i16) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_i64(i64::from(v))
        }
        fn serialize_i32(self, v: i32) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_i64(i64::from(v))
        }
        fn serialize_i64(self, v: i64) -> std::result::Result<Option<u64>, WindowSerError> {
            if v < 0 {
                return Err(WindowSerError("receive window must not be negative".into()));
            }
            Ok((v > 0).then_some(v as u64))
        }
        fn serialize_u8(self, v: u8) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_u64(u64::from(v))
        }
        fn serialize_u16(self, v: u16) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_u64(u64::from(v))
        }
        fn serialize_u32(self, v: u32) -> std::result::Result<Option<u64>, WindowSerError> {
            self.serialize_u64(u64::from(v))
        }
        fn serialize_u64(self, v: u64) -> std::result::Result<Option<u64>, WindowSerError> {
            Ok((v > 0).then_some(v))
        }
        fn serialize_f32(self, _: f32) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_f64(self, _: f64) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_char(self, _: char) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_str(self, v: &str) -> std::result::Result<Option<u64>, WindowSerError> {
            parse_window_str(v).map_err(|e| WindowSerError(e.to_string()))
        }
        fn serialize_bytes(self, _: &[u8]) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_none(self) -> std::result::Result<Option<u64>, WindowSerError> {
            Ok(None)
        }
        fn serialize_some<T: ?Sized + serde::Serialize>(
            self,
            value: &T,
        ) -> std::result::Result<Option<u64>, WindowSerError> {
            value.serialize(self)
        }
        fn serialize_unit(self) -> std::result::Result<Option<u64>, WindowSerError> {
            Ok(None)
        }
        fn serialize_unit_struct(
            self,
            _: &'static str,
        ) -> std::result::Result<Option<u64>, WindowSerError> {
            Ok(None)
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
            self,
            _: &'static str,
            value: &T,
        ) -> std::result::Result<Option<u64>, WindowSerError> {
            value.serialize(self)
        }
        fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> std::result::Result<Option<u64>, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_seq(
            self,
            _: Option<usize>,
        ) -> std::result::Result<Self::SerializeSeq, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_tuple(
            self,
            _: usize,
        ) -> std::result::Result<Self::SerializeTuple, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeTupleStruct, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeTupleVariant, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_map(
            self,
            _: Option<usize>,
        ) -> std::result::Result<Self::SerializeMap, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeStruct, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> std::result::Result<Self::SerializeStructVariant, WindowSerError> {
            Err(WindowSerError(
                "expected integer or string receive window".into(),
            ))
        }
    }

    value
        .serialize(WindowSerializer)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// An authenticated connection to a Hysteria2 server.
pub struct Client {
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    /// Dropping the last request handle closes the HTTP/3 (and so QUIC)
    /// connection, so it lives as long as the client.
    _requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    tasks: Vec<JoinHandle<()>>,
    udp: Option<Arc<Sessions>>,
    fast_open: bool,
    pub remote: SocketAddr,
}
impl Drop for Client {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Ensures the QUIC endpoint, connection, and helper tasks created during
/// `connect_to` are torn down on any error return or future cancellation.
struct ConnectGuard {
    endpoint: Option<quinn::Endpoint>,
    connection: Option<quinn::Connection>,
    tasks: Vec<JoinHandle<()>>,
}
impl Drop for ConnectGuard {
    fn drop(&mut self) {
        if let Some(connection) = &self.connection {
            connection.close(0u32.into(), b"");
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"");
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Client {
    pub async fn connect(options: &Options, bind: Binder, clock: Arc<Clock>) -> Result<Self> {
        ensure!(!options.addresses.is_empty(), "no server address");
        ensure!(
            !options.ports.is_empty() && options.ports[0] != 0,
            "no server port"
        );
        let per_addr_timeout = if options.handshake_timeout.is_zero() {
            DEFAULT_HANDSHAKE_TIMEOUT
        } else {
            options.handshake_timeout
        };
        let mut last = anyhow::anyhow!("no server address");
        for ip in options.addresses.iter().take(4) {
            let remote = SocketAddr::new(*ip, options.ports[0]);
            match tokio::time::timeout(
                per_addr_timeout,
                Self::connect_to(options, remote, bind.clone(), clock.clone()),
            )
            .await
            {
                Ok(Ok(client)) => return Ok(client),
                Ok(Err(error)) => {
                    tracing::debug!(%remote, "Hysteria2 connection failed: {error:#}");
                    last = error;
                }
                Err(_) => {
                    tracing::debug!(
                        %remote,
                        ?per_addr_timeout,
                        "Hysteria2 handshake timed out"
                    );
                    last = anyhow::anyhow!(
                        "Hysteria2 handshake to {remote} timed out after {per_addr_timeout:?}"
                    );
                }
            }
        }
        Err(last)
    }

    async fn connect_to(
        options: &Options,
        remote: SocketAddr,
        bind: Binder,
        clock: Arc<Clock>,
    ) -> Result<Self> {
        let transport = socket::Transport::new(
            remote,
            options.ports.clone(),
            options.hop_interval,
            options.obfs.as_deref().map(socket::Salamander::new),
            bind,
        )?;
        let mut endpoint_config = quinn::EndpointConfig::new(Arc::new(quic::ResetKey::random()));
        endpoint_config.cid_generator(|| Box::new(ZeroLenCidGenerator));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            Arc::new(transport),
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut guard = ConnectGuard {
            endpoint: Some(endpoint),
            connection: None,
            tasks: Vec::new(),
        };
        let rate = brutal::Rate::default();
        guard
            .endpoint
            .as_mut()
            .unwrap()
            .set_default_client_config(client_config(options, clock, rate.clone())?);
        let connection = guard
            .endpoint
            .as_ref()
            .unwrap()
            .connect(remote, &options.server_name)?
            .await
            .context("QUIC handshake")?;
        guard.connection = Some(connection.clone());
        let (mut driver, mut requests) = h3::client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .context("HTTP/3 setup")?;
        guard.tasks.push(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        let request = http::Request::post("https://hysteria/auth")
            .header("Hysteria-Auth", &options.password)
            .header("Hysteria-CC-RX", options.down.unwrap_or(0).to_string())
            .header("Hysteria-Padding", padding(256..2048))
            .body(())?;
        let mut stream = requests.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await.context("authentication")?;
        if response.status().as_u16() != AUTH_OK {
            bail!(
                "authentication failed (HTTP {})",
                response.status().as_u16()
            );
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        let udp = header("Hysteria-UDP").eq_ignore_ascii_case("true");
        let server_rx = header("Hysteria-CC-RX");
        rate.set(negotiate_brutal_rate(options, &server_rx));
        let udp = udp.then(|| {
            let sessions = Arc::new(Sessions::default());
            guard.tasks.push(tokio::spawn(Sessions::receive(
                sessions.clone(),
                connection.clone(),
            )));
            sessions
        });
        let connection = guard.connection.take().unwrap();
        let endpoint = guard.endpoint.take().unwrap();
        let tasks = std::mem::take(&mut guard.tasks);
        Ok(Self {
            connection,
            endpoint,
            _requests: requests,
            tasks,
            udp,
            fast_open: options.fast_open,
            remote,
        })
    }

    pub fn is_alive(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    pub fn supports_udp(&self) -> bool {
        self.udp.is_some()
    }

    /// A TCP connection to `target` through the server.
    pub async fn tcp(&self, target: &Target) -> Result<BoxStream> {
        let (mut send, mut recv) = self.connection.open_bi().await?;
        let address = target.to_string();
        let padding = padding(64..512);
        let mut request = Vec::with_capacity(16 + address.len() + padding.len());
        put_varint(&mut request, TCP_REQUEST);
        put_varint(&mut request, address.len() as u64);
        request.extend_from_slice(address.as_bytes());
        put_varint(&mut request, padding.len() as u64);
        request.extend_from_slice(padding.as_bytes());
        send.write_all(&request).await?;
        if self.fast_open {
            return Ok(Box::new(FastOpenTcpStream::new(recv, send, address)));
        }
        let status = recv.read_u8().await?;
        let message = read_bytes(&mut recv, 2048).await?;
        read_bytes(&mut recv, 4096).await?;
        if status != 0 {
            bail!(
                "server refused {target}: {}",
                String::from_utf8_lossy(&message)
            );
        }
        Ok(Box::new(tokio::io::join(recv, send)))
    }

    /// A UDP session; each sends to and receives from any target.
    pub fn udp(&self) -> Result<UdpSession> {
        let sessions = self.udp.clone().context("server disabled UDP")?;
        let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
        let id = sessions.open(sender);
        let initial_packet = rand::thread_rng().gen_range(1..=u16::MAX);
        Ok(UdpSession {
            connection: self.connection.clone(),
            sessions,
            id,
            packet: AtomicU16::new(initial_packet),
            receiver: tokio::sync::Mutex::new(receiver),
        })
    }

    pub fn close(&self) {
        self.connection.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

fn padding(range: std::ops::Range<usize>) -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(range);
    rng.sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// Incremental `TCPResponse` reader for Hysteria2 `fast-open: true` streams.
/// Writes go straight to the QUIC send stream; the first `poll_read` parses
/// and validates `TCPResponse` (status + message + padding) without over-reading
/// into application payload bytes.
enum FastOpenReadState {
    ReadStatus,
    ReadMsgLen {
        status: u8,
        buf: [u8; 8],
        filled: usize,
        expected: usize,
    },
    ReadMsg {
        status: u8,
        msg: Vec<u8>,
        filled: usize,
    },
    ReadPadLen {
        status: u8,
        msg: Vec<u8>,
        buf: [u8; 8],
        filled: usize,
        expected: usize,
    },
    ReadPad {
        status: u8,
        msg: Vec<u8>,
        remaining: usize,
    },
    Ready,
    Failed,
}

struct FastOpenTcpStream<R, W> {
    recv: R,
    send: W,
    target: String,
    state: FastOpenReadState,
}

impl<R, W> FastOpenTcpStream<R, W> {
    fn new(recv: R, send: W, target: String) -> Self {
        Self {
            recv,
            send,
            target,
            state: FastOpenReadState::ReadStatus,
        }
    }
}

fn poll_read_varint_step<R: AsyncRead + Unpin>(
    recv: &mut R,
    cx: &mut TaskContext<'_>,
    buf: &mut [u8; 8],
    filled: &mut usize,
    expected: &mut usize,
) -> Poll<io::Result<u64>> {
    if *filled == 0 {
        let mut single = ReadBuf::new(&mut buf[..1]);
        ready!(Pin::new(&mut *recv).poll_read(cx, &mut single))?;
        if single.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *filled = 1;
        *expected = 1 << (buf[0] >> 6);
    }
    while *filled < *expected {
        let mut tail = ReadBuf::new(&mut buf[*filled..*expected]);
        ready!(Pin::new(&mut *recv).poll_read(cx, &mut tail))?;
        if tail.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *filled += tail.filled().len();
    }
    let (value, _) = parse_varint(&buf[..*expected])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid Hysteria2 varint"))?;
    Poll::Ready(Ok(value))
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for FastOpenTcpStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.state {
                FastOpenReadState::Ready => {
                    return Pin::new(&mut this.recv).poll_read(cx, out);
                }
                FastOpenReadState::Failed => {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "server refused {}",
                        this.target
                    ))));
                }
                FastOpenReadState::ReadStatus => {
                    let mut byte = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut byte);
                    ready!(Pin::new(&mut this.recv).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    this.state = FastOpenReadState::ReadMsgLen {
                        status: byte[0],
                        buf: [0; 8],
                        filled: 0,
                        expected: 1,
                    };
                }
                FastOpenReadState::ReadMsgLen {
                    status,
                    buf,
                    filled,
                    expected,
                } => {
                    let status = *status;
                    let len = ready!(poll_read_varint_step(
                        &mut this.recv,
                        cx,
                        buf,
                        filled,
                        expected
                    ))?;
                    if len > 2048 {
                        this.state = FastOpenReadState::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Hysteria2 field too long",
                        )));
                    }
                    this.state = FastOpenReadState::ReadMsg {
                        status,
                        msg: vec![0u8; len as usize],
                        filled: 0,
                    };
                }
                FastOpenReadState::ReadMsg {
                    status,
                    msg,
                    filled,
                } => {
                    while *filled < msg.len() {
                        let mut rb = ReadBuf::new(&mut msg[*filled..]);
                        ready!(Pin::new(&mut this.recv).poll_read(cx, &mut rb))?;
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *filled += rb.filled().len();
                    }
                    let status = *status;
                    let msg = std::mem::take(msg);
                    this.state = FastOpenReadState::ReadPadLen {
                        status,
                        msg,
                        buf: [0; 8],
                        filled: 0,
                        expected: 1,
                    };
                }
                FastOpenReadState::ReadPadLen {
                    status,
                    msg,
                    buf,
                    filled,
                    expected,
                } => {
                    let len = ready!(poll_read_varint_step(
                        &mut this.recv,
                        cx,
                        buf,
                        filled,
                        expected
                    ))?;
                    if len > 4096 {
                        this.state = FastOpenReadState::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Hysteria2 field too long",
                        )));
                    }
                    let status = *status;
                    let msg = std::mem::take(msg);
                    this.state = FastOpenReadState::ReadPad {
                        status,
                        msg,
                        remaining: len as usize,
                    };
                }
                FastOpenReadState::ReadPad {
                    status,
                    msg,
                    remaining,
                } => {
                    let mut scratch = [0u8; 512];
                    while *remaining > 0 {
                        let take = (*remaining).min(scratch.len());
                        let mut rb = ReadBuf::new(&mut scratch[..take]);
                        ready!(Pin::new(&mut this.recv).poll_read(cx, &mut rb))?;
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *remaining -= rb.filled().len();
                    }
                    let status = *status;
                    let msg = std::mem::take(msg);
                    if status != 0 {
                        this.state = FastOpenReadState::Failed;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "server refused {}: {}",
                            this.target,
                            String::from_utf8_lossy(&msg)
                        ))));
                    }
                    this.state = FastOpenReadState::Ready;
                }
            }
        }
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for FastOpenTcpStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn client_config(
    options: &Options,
    clock: Arc<Clock>,
    rate: brutal::Rate,
) -> Result<quinn::ClientConfig> {
    let alpn = if options.alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        options.alpn.clone()
    };
    let mut config = quinn::ClientConfig::new(Arc::new(quic::ClientConfig {
        alpn,
        verify: !options.insecure,
        fingerprint: options.fingerprint,
        clock,
        pin_sha256: options.pin_sha256,
        custom_ca_pem: options.custom_ca_pem.clone(),
        ech_config_list: options.ech_config_list.clone(),
    }));
    // Hysteria's client defaults; a fraction of them when memory is tight.
    let (default_stream, default_conn, datagrams) = if options.compact {
        (512u64 << 10, 4u64 << 20, 1usize << 20)
    } else {
        (8u64 << 20, 20u64 << 20, 4usize << 20)
    };
    let stream = options.stream_receive_window.unwrap_or(default_stream);
    let connection = options
        .connection_receive_window
        .unwrap_or_else(|| default_conn.max(stream));
    let max_varint = quinn::VarInt::MAX.into_inner();
    let stream_varint = quinn::VarInt::from_u64(stream.min(max_varint))
        .expect("clamped stream receive window fits in VarInt");
    let conn_varint = quinn::VarInt::from_u64(connection.min(max_varint))
        .expect("clamped connection receive window fits in VarInt");
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(stream_varint)
        .receive_window(conn_varint)
        .send_window(connection)
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024))
        .datagram_receive_buffer_size(Some(datagrams))
        .datagram_send_buffer_size(datagrams)
        .congestion_controller_factory(Arc::new(brutal::Factory {
            rate,
            initial_cwnd: options.cwnd,
            disable_loss_compensation: options.disable_loss_compensation,
        }));
    const SALAMANDER_SALT_OVERHEAD: u16 = 8;
    let salamander_overhead = if options.obfs.is_some() {
        SALAMANDER_SALT_OVERHEAD
    } else {
        0
    };
    if let Some(raw_mtu) = options.udp_mtu {
        let mtu = raw_mtu.clamp(1200, MAX_QUIC_UDP_MTU);
        let bounded = mtu.saturating_sub(salamander_overhead).max(1200);
        transport.initial_mtu(bounded);
        if options.mtu_discovery {
            let mut discovery = quinn::MtuDiscoveryConfig::default();
            discovery.upper_bound(bounded);
            transport.mtu_discovery_config(Some(discovery));
        } else {
            transport.mtu_discovery_config(None);
        }
    } else if !options.mtu_discovery {
        transport.mtu_discovery_config(None);
    } else if salamander_overhead > 0 {
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(1452 - salamander_overhead);
        transport.mtu_discovery_config(Some(discovery));
    }
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Zero-length client ConnectionIdGenerator matching Chrome's QUIC behavior
/// (Xray-core `quic.ZeroLengthConnectionIDGenerator`).
struct ZeroLenCidGenerator;
impl quinn::ConnectionIdGenerator for ZeroLenCidGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }
    fn cid_len(&self) -> usize {
        0
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn negotiate_brutal_rate(options: &Options, server_rx: &str) -> u64 {
    let mode = options
        .congestion
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    let max_tx = options.up.unwrap_or(0);
    match mode.as_str() {
        "bbr" => 0,
        "force-brutal" => max_tx,
        _ => {
            if server_rx.eq_ignore_ascii_case("auto") {
                0
            } else {
                let mut tx = server_rx.parse::<u64>().unwrap_or(0);
                if tx == 0 || tx > max_tx {
                    tx = max_tx;
                }
                tx
            }
        }
    }
}

/// QUIC variable-length integer (RFC 9000 §16).
fn varint_len(value: u64) -> usize {
    match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}
fn put_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..0x40 => out.push(value as u8),
        0x40..0x4000 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}
fn parse_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1 << (first >> 6);
    let bytes = input.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = value << 8 | u64::from(*byte);
    }
    Some((value, len))
}
async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..len {
        value = value << 8 | u64::from(reader.read_u8().await?);
    }
    Ok(value)
}
async fn read_bytes<R: AsyncRead + Unpin>(reader: &mut R, limit: u64) -> Result<Vec<u8>> {
    let len = read_varint(reader).await?;
    ensure!(len <= limit, "Hysteria2 field too long");
    let mut bytes = vec![0; len as usize];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// One UDP message: a whole packet, or one fragment of it.
#[derive(Debug, PartialEq)]
struct Message {
    session: u32,
    packet: u16,
    fragment: u8,
    fragments: u8,
    address: String,
    payload: Bytes,
}
impl Message {
    fn header_len(address: &str) -> usize {
        8 + varint_len(address.len() as u64) + address.len()
    }
    fn encode_parts(
        session: u32,
        packet: u16,
        fragment: u8,
        fragments: u8,
        address: &str,
        payload: &[u8],
    ) -> Bytes {
        let mut out = Vec::with_capacity(Self::header_len(address) + payload.len());
        out.extend_from_slice(&session.to_be_bytes());
        out.extend_from_slice(&packet.to_be_bytes());
        out.push(fragment);
        out.push(fragments);
        put_varint(&mut out, address.len() as u64);
        out.extend_from_slice(address.as_bytes());
        out.extend_from_slice(payload);
        out.into()
    }
    fn encode(&self) -> Bytes {
        Self::encode_parts(
            self.session,
            self.packet,
            self.fragment,
            self.fragments,
            &self.address,
            &self.payload,
        )
    }
    fn decode_raw(datagram: Bytes) -> Option<(u32, u16, u8, u8, Bytes, Bytes)> {
        let header = datagram.get(..8)?;
        let (len, size) = parse_varint(&datagram[8..])?;
        let start = 8 + size;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        if end > datagram.len() {
            return None;
        }
        let session = u32::from_be_bytes(header[..4].try_into().ok()?);
        let packet = u16::from_be_bytes(header[4..6].try_into().ok()?);
        let fragment = header[6];
        let fragments = header[7];
        (fragments > 0 && fragment < fragments).then(|| {
            (
                session,
                packet,
                fragment,
                fragments,
                datagram.slice(start..end),
                datagram.slice(end..),
            )
        })
    }
    #[cfg(test)]
    fn decode(datagram: Bytes) -> Option<Self> {
        let (session, packet, fragment, fragments, addr_bytes, payload) =
            Self::decode_raw(datagram)?;
        let address = std::str::from_utf8(&addr_bytes).ok()?.to_owned();
        Some(Self {
            session,
            packet,
            fragment,
            fragments,
            address,
            payload,
        })
    }
    /// Splits a packet into messages that each fit in `max` bytes.
    fn split(
        session: u32,
        packet: u16,
        address: String,
        payload: &[u8],
        max: usize,
    ) -> Result<Vec<Self>> {
        let room = max
            .checked_sub(Self::header_len(&address))
            .filter(|&room| room > 0)
            .context("UDP address too long for a datagram")?;
        let count = payload.len().div_ceil(room).max(1);
        ensure!(count <= 255, "UDP packet too large");
        Ok((0..count)
            .map(|i| Self {
                session,
                packet,
                fragment: i as u8,
                fragments: count as u8,
                address: address.clone(),
                payload: Bytes::copy_from_slice(
                    &payload[(i * room).min(payload.len())..((i + 1) * room).min(payload.len())],
                ),
            })
            .collect())
    }
}

const MAX_REASSEMBLED_UDP: usize = 65535;

/// Reassembles one fragmented packet at a time per session, as Hysteria does:
/// a fragment of a newer packet discards the unfinished older one.
#[derive(Default)]
struct Defragger {
    packet: u16,
    parts: Vec<Option<Bytes>>,
    received: usize,
    total_bytes: usize,
}
impl Defragger {
    fn feed(
        &mut self,
        packet: u16,
        fragment: u8,
        fragments: u8,
        addr_bytes: Bytes,
        payload: Bytes,
    ) -> Option<(Bytes, Bytes)> {
        if fragments == 1 {
            return (payload.len() <= MAX_REASSEMBLED_UDP).then_some((addr_bytes, payload));
        }
        if packet != self.packet || self.parts.len() != usize::from(fragments) {
            self.packet = packet;
            self.parts = vec![None; usize::from(fragments)];
            self.received = 0;
            self.total_bytes = 0;
        }
        let slot = &mut self.parts[usize::from(fragment)];
        if slot.is_none() {
            let next_total = self.total_bytes.saturating_add(payload.len());
            if next_total > MAX_REASSEMBLED_UDP {
                self.parts.clear();
                self.received = 0;
                self.total_bytes = 0;
                return None;
            }
            *slot = Some(payload);
            self.received += 1;
            self.total_bytes = next_total;
        }
        if self.received < self.parts.len() {
            return None;
        }
        let mut whole = Vec::with_capacity(self.total_bytes);
        for part in self.parts.drain(..).flatten() {
            whole.extend_from_slice(&part);
        }
        self.received = 0;
        self.total_bytes = 0;
        Some((addr_bytes, whole.into()))
    }
}

type Inbox = mpsc::Sender<(Target, Bytes)>;

struct Sessions {
    next: AtomicU32,
    open: Mutex<HashMap<u32, (Inbox, Defragger)>>,
}
impl Default for Sessions {
    fn default() -> Self {
        Self {
            next: AtomicU32::new(1),
            open: Mutex::new(HashMap::new()),
        }
    }
}
fn resolve_cached_target(
    addr_bytes: &[u8],
    last_addr: &mut Vec<u8>,
    last_target: &mut Option<Target>,
) -> Option<Target> {
    if last_addr.as_slice() == addr_bytes
        && let Some(target) = last_target
    {
        return Some(target.clone());
    }
    let address = std::str::from_utf8(addr_bytes).ok()?;
    let target = Target::parse(address).ok()?;
    last_addr.clear();
    last_addr.extend_from_slice(addr_bytes);
    *last_target = Some(target.clone());
    Some(target)
}
impl Sessions {
    fn open(&self, inbox: Inbox) -> u32 {
        let mut open = self.open.lock().unwrap();
        loop {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            if id == 0 {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = open.entry(id) {
                e.insert((inbox, Defragger::default()));
                return id;
            }
        }
    }
    /// Hands each datagram to its session until the connection ends; then
    /// every session's receiver sees the end.
    async fn receive(sessions: Arc<Self>, connection: quinn::Connection) {
        let mut last_addr: Vec<u8> = Vec::new();
        let mut last_target: Option<Target> = None;
        while let Ok(datagram) = connection.read_datagram().await {
            let Some((session, packet, fragment, fragments, addr_bytes, payload)) =
                Message::decode_raw(datagram)
            else {
                continue;
            };
            let mut open = sessions.open.lock().unwrap();
            let Some((inbox, defragger)) = open.get_mut(&session) else {
                continue;
            };
            let Some((addr_bytes, payload)) =
                defragger.feed(packet, fragment, fragments, addr_bytes, payload)
            else {
                continue;
            };
            let Some(source) = resolve_cached_target(&addr_bytes, &mut last_addr, &mut last_target)
            else {
                continue;
            };
            // A full queue drops the packet, as a congested link would.
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) =
                inbox.try_send((source, payload))
            {
                crate::drops::HYSTERIA2_INBOX_FULL
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        sessions.open.lock().unwrap().clear();
    }
}

pub struct UdpSession {
    connection: quinn::Connection,
    sessions: Arc<Sessions>,
    id: u32,
    packet: AtomicU16,
    receiver: tokio::sync::Mutex<mpsc::Receiver<(Target, Bytes)>>,
}
impl Drop for UdpSession {
    fn drop(&mut self) {
        self.sessions.open.lock().unwrap().remove(&self.id);
    }
}
fn format_target<'a>(target: &Target, buf: &'a mut [u8; 264]) -> Option<&'a str> {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    write!(cursor, "{target}").ok()?;
    let len = cursor.position() as usize;
    std::str::from_utf8(&buf[..len]).ok()
}

#[async_trait]
impl Datagram for UdpSession {
    async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
        let max = self
            .connection
            .max_datagram_size()
            .context("server does not accept datagrams")?;
        let packet = loop {
            let p = self.packet.fetch_add(1, Ordering::Relaxed);
            if p != 0 {
                break p;
            }
        };
        let mut addr_buf = [0u8; 264];
        let owned;
        let address = match format_target(target, &mut addr_buf) {
            Some(s) => s,
            None => {
                owned = target.to_string();
                owned.as_str()
            }
        };
        let room = max
            .checked_sub(Message::header_len(address))
            .filter(|&room| room > 0)
            .context("UDP address too long for a datagram")?;
        if bytes.len() <= room {
            let datagram = Message::encode_parts(self.id, packet, 0, 1, address, bytes);
            self.connection.send_datagram(datagram)?;
            return Ok(());
        }
        for message in Message::split(self.id, packet, address.to_owned(), bytes, max)? {
            self.connection.send_datagram(message.encode())?;
        }
        Ok(())
    }
    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let (target, payload) = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .context("Hysteria2 connection closed")?;
        Ok((target, payload.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_use_the_shortest_quic_encoding() {
        for (value, len) in [
            (0, 1),
            (63, 1),
            (64, 2),
            (0x401, 2),
            (16383, 2),
            (16384, 4),
            ((1 << 30) - 1, 4),
            (1 << 30, 8),
        ] {
            let mut out = Vec::new();
            put_varint(&mut out, value);
            assert_eq!(varint_len(value), len, "{value}");
            assert_eq!(out.len(), len, "{value}");
            assert_eq!(parse_varint(&out), Some((value, len)));
        }
        // The TCP request type, as on the wire.
        let mut out = Vec::new();
        put_varint(&mut out, TCP_REQUEST);
        assert_eq!(out, [0x44, 0x01]);
        assert_eq!(parse_varint(&[0x44]), None);
    }

    fn feed_test_msg(defragger: &mut Defragger, msg: Message) -> Option<(String, Bytes)> {
        defragger
            .feed(
                msg.packet,
                msg.fragment,
                msg.fragments,
                Bytes::from(msg.address.into_bytes()),
                msg.payload,
            )
            .map(|(addr, payload)| (String::from_utf8(addr.to_vec()).unwrap(), payload))
    }

    #[test]
    fn udp_messages_round_trip_and_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..=255).cycle().take(3000).collect();
        let parts = Message::split(7, 9, "[::1]:53".into(), &payload, 1200).unwrap();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|m| m.encode().len() <= 1200));
        let mut decoded: Vec<_> = parts
            .iter()
            .map(|m| Message::decode(m.encode()).unwrap())
            .collect();
        assert_eq!(decoded[0], parts[0]);
        let mut defragger = Defragger::default();
        let last = decoded.remove(2);
        assert_eq!(feed_test_msg(&mut defragger, last), None);
        // A repeated fragment changes nothing.
        assert_eq!(
            feed_test_msg(&mut defragger, Message::decode(parts[2].encode()).unwrap()),
            None
        );
        assert_eq!(feed_test_msg(&mut defragger, decoded.remove(1)), None);
        let (address, whole) = feed_test_msg(&mut defragger, decoded.remove(0)).unwrap();
        assert_eq!(address, "[::1]:53");
        assert_eq!(&whole[..], &payload[..]);

        // A small packet is one message; an empty one still is.
        for (host, payload) in [
            ("1.2.3.4", b"x".as_slice()),
            ("2001:db8::1", b"hello".as_slice()),
            ("example.com", b"".as_slice()),
        ] {
            let target = Target::new(host, 53).unwrap();
            let mut addr_buf = [0u8; 264];
            let address = format_target(&target, &mut addr_buf).unwrap();
            assert_eq!(address, target.to_string());
            let parts = Message::split(1, 2, address.to_owned(), payload, 1200).unwrap();
            assert_eq!(parts.len(), 1);
            assert_eq!(
                Message::encode_parts(1, 2, 0, 1, address, payload),
                parts[0].encode()
            );
        }
        // Malformed datagrams are rejected rather than misread.
        assert_eq!(Message::decode(Bytes::from_static(&[0; 7])), None);
        assert_eq!(
            Message::decode(Bytes::from_static(&[0, 0, 0, 1, 0, 0, 2, 1, 0])),
            None
        );
        assert_eq!(
            Message::decode(Bytes::from_static(&[0, 0, 0, 1, 0, 0, 0, 1, 5, b'a'])),
            None
        );
    }

    #[test]
    fn a_newer_packet_replaces_an_unfinished_one() {
        let mut defragger = Defragger::default();
        let old = Message::split(1, 1, "a:1".into(), &[1; 300], 120).unwrap();
        let new = Message::split(1, 2, "a:1".into(), &[2; 300], 120).unwrap();
        assert_eq!(new.len(), old.len());
        assert_eq!(
            feed_test_msg(&mut defragger, Message::decode(old[0].encode()).unwrap()),
            None
        );
        for (i, part) in new.iter().enumerate() {
            let result = feed_test_msg(&mut defragger, Message::decode(part.encode()).unwrap());
            assert_eq!(result.is_some(), i == new.len() - 1);
            if let Some((_, whole)) = result {
                assert_eq!(&whole[..], &[2; 300][..]);
            }
        }
    }

    #[test]
    fn from_proxy_enables_salamander_only_for_salamander_and_parses_tls_extras() {
        let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "hy2",
            "type": "hysteria2",
            "server": "example.com",
            "port": 443,
            "password": "pw",
            "obfs": "none",
            "obfs-password": "secret",
            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "ca-str": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
            "ech-opts": {
                "enable": true,
                "config": "AQID"
            }
        }))
        .unwrap();
        let opts =
            Options::from_proxy(&proxy, vec!["127.0.0.1".parse().unwrap()], "chrome").unwrap();
        assert_eq!(opts.obfs, None, "obfs: none must not enable Salamander");
        assert!(opts.pin_sha256.is_some());
        assert!(opts.custom_ca_pem.is_some());
        assert_eq!(opts.ech_config_list.as_deref(), Some(&[1u8, 2, 3][..]));

        proxy.obfs = Some("Salamander".into());
        let opts =
            Options::from_proxy(&proxy, vec!["127.0.0.1".parse().unwrap()], "chrome").unwrap();
        assert_eq!(opts.obfs.as_deref(), Some("secret"));
    }

    #[test]
    fn from_proxy_wires_effective_port_and_quic_tuning_fields() {
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "hy2-tuned",
            "type": "hysteria2",
            "server": "hy2.example",
            "port": 0,
            "ports": "20000-20002",
            "password": "pw",
            "fast-open": true,
            "cwnd": 64,
            "udp-mtu": 65535,
            "initial-stream-receive-window": 1_048_576,
            "max-stream-receive-window": 4_194_304,
            "initial-connection-receive-window": 2_097_152,
            "max-connection-receive-window": 16_777_216
        }))
        .unwrap();
        let opts =
            Options::from_proxy(&proxy, vec!["127.0.0.1".parse().unwrap()], "chrome").unwrap();
        assert_eq!(opts.ports, vec![20000, 20001, 20002]);
        assert!(opts.fast_open);
        assert_eq!(opts.cwnd, Some(64));
        assert_eq!(opts.udp_mtu, Some(65535));
        assert_eq!(opts.stream_receive_window, Some(4_194_304));
        assert_eq!(opts.connection_receive_window, Some(16_777_216));
        // Building quinn::ClientConfig must succeed (clamping udp_mtu to 65527).
        client_config(&opts, Arc::new(Clock::default()), brutal::Rate::default()).unwrap();

        // Legacy recv-window / recv-window-conn fallback works for both integers and strings.
        let legacy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "hy2-legacy",
            "type": "hysteria2",
            "server": "hy2.example",
            "port": 443,
            "password": "pw",
            "recv-window": 2_000_000,
            "recv-window-conn": "12mb"
        }))
        .unwrap();
        let legacy_opts =
            Options::from_proxy(&legacy, vec!["127.0.0.1".parse().unwrap()], "chrome").unwrap();
        assert_eq!(legacy_opts.stream_receive_window, Some(2_000_000));
        assert_eq!(
            legacy_opts.connection_receive_window,
            Some(12 * 1024 * 1024)
        );

        // Brutal factory applies initial cwnd (in packets * MTU) to BBR's initial window.
        use quinn::congestion::ControllerFactory as _;
        let factory = Arc::new(brutal::Factory {
            rate: brutal::Rate::default(),
            initial_cwnd: Some(64),
            disable_loss_compensation: true,
        });
        let ctrl = factory.build(std::time::Instant::now(), 1350);
        assert_eq!(ctrl.initial_window(), 64 * 1350);
    }

    fn test_binder() -> Binder {
        Arc::new(|server: SocketAddr| {
            let bind_addr = if server.is_ipv4() {
                "127.0.0.1:0"
            } else {
                "[::1]:0"
            };
            let socket = std::net::UdpSocket::bind(bind_addr)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
    }

    fn test_options(addresses: Vec<IpAddr>, port: u16, ca_pem: String, fast_open: bool) -> Options {
        Options {
            addresses,
            ports: vec![port],
            hop_interval: Duration::from_secs(30),
            server_name: "localhost".into(),
            password: "pw".into(),
            insecure: false,
            alpn: vec!["h3".into()],
            up: None,
            down: None,
            obfs: None,
            mtu_discovery: true,
            fingerprint: TlsFingerprint::Chrome,
            pin_sha256: None,
            custom_ca_pem: Some(ca_pem.into_bytes()),
            ech_config_list: None,
            compact: false,
            fast_open,
            stream_receive_window: None,
            connection_receive_window: None,
            cwnd: None,
            udp_mtu: None,
            disable_loss_compensation: false,
            congestion: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    async fn accept_hy2_auth(
        conn: &quinn::Connection,
    ) -> Result<h3::server::Connection<h3_quinn::Connection, Bytes>> {
        let mut h3_conn: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .context("mock hy2 h3")?;
        if let Some(resolver) = h3_conn.accept().await? {
            let (req, mut stream) = resolver.resolve_request().await?;
            ensure!(req.uri().path() == "/auth");
            let resp = http::Response::builder()
                .status(AUTH_OK)
                .header("Hysteria-UDP", "false")
                .header("Hysteria-CC-RX", "auto")
                .body(())?;
            stream.send_response(resp).await?;
            stream.finish().await?;
        }
        Ok(h3_conn)
    }

    fn encode_tcp_response(status: u8, msg: &str, pad: &str) -> Vec<u8> {
        let mut out = vec![status];
        put_varint(&mut out, msg.len() as u64);
        out.extend_from_slice(msg.as_bytes());
        put_varint(&mut out, pad.len() as u64);
        out.extend_from_slice(pad.as_bytes());
        out
    }

    #[tokio::test]
    async fn fast_open_returns_immediately_and_validates_tcp_response_on_first_read() -> Result<()>
    {
        use tokio::io::AsyncWriteExt as _;

        let (server_ep, addr, ca_pem, _) = crate::quic::test_quic_server("localhost", b"h3")?;
        let server_ep_task = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let incoming = server_ep_task.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let _h3_conn = accept_hy2_auth(&conn).await.unwrap();

            // Stream 1: do NOT send TCPResponse until client writes application data
            // right behind TCPRequest (proving fast-open did not block for TCPResponse).
            let (mut send1, mut recv1) = conn.accept_bi().await.unwrap();
            assert_eq!(read_varint(&mut recv1).await.unwrap(), TCP_REQUEST);
            let target1 = String::from_utf8(read_bytes(&mut recv1, 2048).await.unwrap()).unwrap();
            assert_eq!(target1, "ok.example:443");
            let _pad1 = read_bytes(&mut recv1, 4096).await.unwrap();
            let mut app_payload = [0u8; 10];
            recv1.read_exact(&mut app_payload).await.unwrap();
            assert_eq!(&app_payload, b"0rtt-hello");
            // Now reply with TCPResponse(status=0) + application payload.
            let mut reply1 = encode_tcp_response(0, "", "padding");
            reply1.extend_from_slice(b"world");
            send1.write_all(&reply1).await.unwrap();
            send1.finish().unwrap();

            // Stream 2: server refuses target with non-zero status.
            let (mut send2, mut recv2) = conn.accept_bi().await.unwrap();
            assert_eq!(read_varint(&mut recv2).await.unwrap(), TCP_REQUEST);
            let _target2 = read_bytes(&mut recv2, 2048).await.unwrap();
            let _pad2 = read_bytes(&mut recv2, 4096).await.unwrap();
            let reply2 = encode_tcp_response(1, "blocked by policy", "pad");
            send2.write_all(&reply2).await.unwrap();
            send2.finish().unwrap();

            let _ = conn.closed().await;
        });

        let opts = test_options(vec![addr.ip()], addr.port(), ca_pem, true);
        let client = Client::connect(&opts, test_binder(), Arc::new(Clock::default())).await?;

        // Stream 1: tcp() returns immediately even though server waits for "0rtt-hello".
        let mut s1 = tokio::time::timeout(
            Duration::from_secs(2),
            client.tcp(&Target::new("ok.example", 443)?),
        )
        .await
        .expect("fast-open tcp() must not block waiting for TCPResponse")?;
        s1.write_all(b"0rtt-hello").await?;
        s1.flush().await?;
        let mut buf = [0u8; 5];
        s1.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"world");

        // Stream 2: tcp() returns immediately, and first read surfaces non-zero status error.
        let mut s2 = client.tcp(&Target::new("denied.example", 443)?).await?;
        let err = s2.read(&mut [0u8; 8]).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("server refused") && msg.contains("blocked by policy"),
            "unexpected refusal error: {msg}"
        );

        client.close();
        server_ep.close(0u32.into(), b"");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        Ok(())
    }

    #[tokio::test]
    async fn blackholed_first_ip_fails_over_to_working_second_ip() -> Result<()> {
        // Bind a working Hy2 server on 127.0.0.1:<port> and a silent blackhole UDP
        // socket on [::1]:<port> sharing the same port so the first IP truly drops UDP.
        let mut setup = None;
        for _ in 0..16 {
            let (server_ep, addr, ca_pem, _) = crate::quic::test_quic_server("localhost", b"h3")?;
            let v6_blackhole =
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port());
            if let Ok(blackhole) = std::net::UdpSocket::bind(v6_blackhole) {
                setup = Some((server_ep, addr, ca_pem, blackhole));
                break;
            }
            server_ep.close(0u32.into(), b"");
        }
        let Some((server_ep, addr, ca_pem, _blackhole)) = setup else {
            // Skip if IPv6 loopback is unavailable in the environment.
            return Ok(());
        };
        let server_ep_task = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let incoming = server_ep_task.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let _h3_conn = accept_hy2_auth(&conn).await.unwrap();
            let _ = conn.closed().await;
        });

        let mut opts = test_options(
            vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.ip()],
            addr.port(),
            ca_pem,
            false,
        );
        opts.handshake_timeout = Duration::from_millis(300);

        let started = std::time::Instant::now();
        let client = Client::connect(&opts, test_binder(), Arc::new(Clock::default())).await?;
        let elapsed = started.elapsed();
        assert_eq!(client.remote, addr);
        assert!(
            elapsed >= Duration::from_millis(250),
            "expected first IP to hit per-address timeout, elapsed={elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "failover took too long: {elapsed:?}"
        );

        client.close();
        server_ep.close(0u32.into(), b"");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        Ok(())
    }

    #[test]
    fn zero_len_cid_sessions_start_at_one_congestion_and_cached_target() {
        use quinn::ConnectionIdGenerator as _;

        // 1. Zero-length client CID generator
        let mut cid_gen = ZeroLenCidGenerator;
        assert_eq!(cid_gen.cid_len(), 0);
        assert!(cid_gen.generate_cid().is_empty());
        assert!(cid_gen.cid_lifetime().is_none());

        // 2. Sessions::open starts at 1 and skips 0 on wraparound
        let sessions = Sessions::default();
        let (tx, _rx) = mpsc::channel(1);
        assert_eq!(sessions.open(tx.clone()), 1);
        sessions.next.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(sessions.open(tx.clone()), u32::MAX);
        assert_eq!(sessions.open(tx), 1 + 1); // wrapped past 0, skipped already-open 1 -> 2

        // 3. Congestion mode negotiation
        let mut opts = test_options(
            vec!["127.0.0.1".parse().unwrap()],
            443,
            String::new(),
            false,
        );
        opts.up = Some(10_000_000);
        assert_eq!(negotiate_brutal_rate(&opts, "auto"), 0);
        assert_eq!(negotiate_brutal_rate(&opts, "5000000"), 5_000_000);
        opts.congestion = Some("bbr".into());
        assert_eq!(negotiate_brutal_rate(&opts, "5000000"), 0);
        opts.congestion = Some("force-brutal".into());
        assert_eq!(negotiate_brutal_rate(&opts, "auto"), 10_000_000);

        // 4. Cached UDP target resolution
        let mut last_addr = Vec::new();
        let mut last_target = None;
        let t1 = resolve_cached_target(b"1.1.1.1:53", &mut last_addr, &mut last_target).unwrap();
        let t2 = resolve_cached_target(b"1.1.1.1:53", &mut last_addr, &mut last_target).unwrap();
        assert_eq!(t1, t2);
        let t3 = resolve_cached_target(b"8.8.8.8:53", &mut last_addr, &mut last_target).unwrap();
        assert_ne!(t1, t3);
    }
}
