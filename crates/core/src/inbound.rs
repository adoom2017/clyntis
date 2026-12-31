use crate::Core;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clyntis_protocol::Target;
use hickory_proto::op::Message;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 32 * 1024;
const HTTP_FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SOCKS_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(20);
const SOCKS_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(20);
const SOCKS_UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const SOCKS_UDP_MAX_FLOWS: usize = 256;
const SOCKS_UDP_FLOW_QUEUE: usize = 64;
const MAX_SOCKS4_FIELD_BYTES: usize = 512;
const MIN_DNS_UDP_PAYLOAD: usize = 512;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub enum Kind {
    Http,
    Socks,
    Mixed,
}
/// Local connections open at once, over all proxy listeners.
pub(crate) const CONNECTION_SLOTS: usize = 4096;

/// At most one warning per period, so a condition that persists (descriptors
/// used up, every slot taken) cannot flood the log.
pub(crate) struct Throttle(Option<tokio::time::Instant>);
impl Throttle {
    const PERIOD: Duration = Duration::from_secs(10);
    pub(crate) fn new() -> Self {
        Self(None)
    }
    pub(crate) fn ready(&mut self) -> bool {
        let now = tokio::time::Instant::now();
        if self.0.is_some_and(|last| now < last + Self::PERIOD) {
            return false;
        }
        self.0 = Some(now);
        true
    }
}

/// Accept errors concern one connection or a moment (`EMFILE`, a peer that
/// reset before accept, `WSAECONNRESET`); the listener stays usable. Leaving
/// the loop instead closed the port for good while the core kept running.
async fn accept_failed(warned: &mut Throttle, listener: &str, error: &std::io::Error) {
    if warned.ready() {
        tracing::warn!(listener, %error, "cannot accept a local connection; listener keeps running");
    } else {
        tracing::debug!(listener, %error, "cannot accept a local connection");
    }
    // Descriptor exhaustion fails every accept until a connection closes.
    tokio::time::sleep(Duration::from_millis(100)).await;
}

pub async fn serve(core: Arc<Core>, listener: TcpListener, kind: Kind) {
    let mut tasks = JoinSet::new();
    let (mut warned, mut warned_full, mut refused) = (Throttle::new(), Throttle::new(), 0u64);
    loop {
        tokio::select! {
            _=core.stop.cancelled()=>break,
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept()=>{
                let (stream,peer)=match accepted {
                    Ok(accepted)=>accepted,
                    Err(error)=>{accept_failed(&mut warned,"proxy",&error).await;continue;}
                };
                let Ok(permit)=core.slots.clone().try_acquire_owned()else{
                    refused+=1;
                    if warned_full.ready(){tracing::warn!(%peer,refused,"local connection refused: {CONNECTION_SLOTS} connections already open");refused=0;}
                    continue;
                };let core=core.clone();
                tasks.spawn(async move {let _permit=permit;let result=handle(core.clone(),stream,peer,kind).await;if let Err(err)=result {tracing::debug!(error=%err,"local connection ended");}});
            }
        }
    }
}
async fn handle(core: Arc<Core>, stream: TcpStream, peer: SocketAddr, kind: Kind) -> Result<()> {
    let mut first = [0];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut first)).await??;
    if n == 0 {
        return Ok(());
    }
    match kind {
        Kind::Socks if first[0] == 4 => socks4_connection(core, stream, peer).await,
        Kind::Socks => socks_connection(core, stream, peer).await,
        Kind::Mixed if first[0] == 4 => socks4_connection(core, stream, peer).await,
        Kind::Mixed if first[0] == 5 => socks_connection(core, stream, peer).await,
        Kind::Mixed | Kind::Http => http_connection(core, stream, peer).await,
    }
}

async fn read_null_terminated<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_len: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            return Ok(out);
        }
        ensure!(out.len() < max_len, "SOCKS4 field exceeds maximum length");
        out.push(b);
    }
}

async fn socks4_connection(core: Arc<Core>, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let handshake = async {
        ensure!(stream.read_u8().await? == 4, "SOCKS4 version");
        let cmd = stream.read_u8().await?;
        let port = stream.read_u16().await?;
        let mut dstip = [0u8; 4];
        stream.read_exact(&mut dstip).await?;
        let userid = read_null_terminated(&mut stream, MAX_SOCKS4_FIELD_BYTES).await?;
        let is_socks4a = dstip[0] == 0 && dstip[1] == 0 && dstip[2] == 0 && dstip[3] != 0;
        let host = if is_socks4a {
            let raw = read_null_terminated(&mut stream, MAX_SOCKS4_FIELD_BYTES).await?;
            ensure!(!raw.is_empty(), "empty SOCKS4a domain");
            String::from_utf8(raw).context("invalid UTF-8 in SOCKS4a domain")?
        } else {
            Ipv4Addr::from(dstip).to_string()
        };
        Ok::<_, anyhow::Error>((cmd, port, dstip, userid, host))
    };
    let (cmd, port, dstip, userid, host) =
        match tokio::time::timeout(Duration::from_secs(10), handshake).await {
            Ok(Ok(v)) => v,
            Ok(Err(err)) => {
                let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                return Err(err);
            }
            Err(elapsed) => {
                let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                return Err(elapsed.into());
            }
        };
    let reply = |code: u8| {
        let p = port.to_be_bytes();
        [
            0x00, code, p[0], p[1], dstip[0], dstip[1], dstip[2], dstip[3],
        ]
    };
    if !core.config.authentication.is_empty() {
        let valid = core.config.authentication.iter().any(|auth| {
            auth.split_once(':')
                .is_some_and(|(u, p)| u.as_bytes() == userid.as_slice() && p.is_empty())
        });
        if !valid {
            let _ = stream.write_all(&reply(0x5B)).await;
            anyhow::bail!("SOCKS4 authentication rejected");
        }
    }
    if cmd != 1 {
        let _ = stream.write_all(&reply(0x5B)).await;
        anyhow::bail!("SOCKS4 command unsupported: {cmd}");
    }
    let target = match Target::new(host, port) {
        Ok(target) => target,
        Err(err) => {
            let _ = stream.write_all(&reply(0x5B)).await;
            return Err(err);
        }
    };
    if core.inspects(&target) {
        stream.write_all(&reply(0x5A)).await?;
        return core.inspect_tcp(stream, target, peer.to_string()).await;
    }
    if core.wants_sniff(&core.restore_target(&target)) {
        stream.write_all(&reply(0x5A)).await?;
        let (route, destination, prefix) = core.sniff_target(&mut stream, &target).await?;
        let (mut outbound, name) = core
            .dial_sniffed(&route, &destination, &target, &peer.to_string())
            .await?;
        outbound.write_all(&prefix).await?;
        return core.relay(Box::new(stream), route, outbound, name).await;
    }
    match core.dial_logged(&target, None, &peer.to_string()).await {
        Ok((outbound, name)) => {
            stream.write_all(&reply(0x5A)).await?;
            core.relay(Box::new(stream), target, outbound, name).await
        }
        Err(e) => {
            let _ = stream.write_all(&reply(0x5B)).await;
            Err(e)
        }
    }
}
#[derive(Debug)]
struct UnsupportedSocksAtyp(u8);

impl std::fmt::Display for UnsupportedSocksAtyp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsupported SOCKS address type: {}", self.0)
    }
}

impl std::error::Error for UnsupportedSocksAtyp {}

async fn socks_target<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    allow_zero: bool,
) -> Result<Target> {
    let host = match stream.read_u8().await? {
        1 => {
            let mut b = [0; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = stream.read_u8().await? as usize;
            ensure!(n > 0, "empty SOCKS domain");
            let mut b = vec![0; n];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        atyp => return Err(UnsupportedSocksAtyp(atyp).into()),
    };
    let port = stream.read_u16().await?;
    if allow_zero && port == 0 {
        Ok(Target { host, port })
    } else {
        Target::new(host, port)
    }
}
fn socks_address(target: &Target) -> Vec<u8> {
    let mut b = vec![];
    match target.ip() {
        Some(IpAddr::V4(ip)) => {
            b.push(1);
            b.extend(ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            b.push(4);
            b.extend(ip.octets());
        }
        None => {
            b.extend([3, target.host.len() as u8]);
            b.extend(target.host.as_bytes());
        }
    }
    b.extend(target.port.to_be_bytes());
    b
}
async fn socks_connection(core: Arc<Core>, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let handshake = async {
        ensure!(stream.read_u8().await? == 5, "SOCKS version");
        let n = stream.read_u8().await?;
        let mut methods = vec![0; n as usize];
        stream.read_exact(&mut methods).await?;
        let method = if core.config.authentication.is_empty() {
            0
        } else {
            2
        };
        if !methods.contains(&method) {
            stream.write_all(&[5, 255]).await?;
            anyhow::bail!("SOCKS authentication method unavailable");
        }
        stream.write_all(&[5, method]).await?;
        if method == 2 {
            ensure!(stream.read_u8().await? == 1, "SOCKS auth version");
            let n = stream.read_u8().await?;
            let mut user = vec![0; n as usize];
            stream.read_exact(&mut user).await?;
            let n = stream.read_u8().await?;
            let mut password = vec![0; n as usize];
            stream.read_exact(&mut password).await?;
            let valid = core.config.authentication.iter().any(|auth| {
                auth.split_once(':')
                    .is_some_and(|(u, p)| u.as_bytes() == user && p.as_bytes() == password)
            });
            stream.write_all(&[1, if valid { 0 } else { 1 }]).await?;
            ensure!(valid, "SOCKS authentication rejected");
        }
        ensure!(stream.read_u8().await? == 5, "SOCKS request version");
        let cmd = stream.read_u8().await?;
        ensure!(stream.read_u8().await? == 0, "SOCKS reserved byte");
        let target = socks_target(&mut stream, cmd == 3).await?;
        Ok::<_, anyhow::Error>((cmd, target))
    };
    let (cmd, target) = match tokio::time::timeout(Duration::from_secs(10), handshake).await? {
        Ok(v) => v,
        Err(err) => {
            if err.downcast_ref::<UnsupportedSocksAtyp>().is_some() {
                let _ = stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let _ = stream.shutdown().await;
                let mut drain = [0u8; 64];
                let _ = tokio::time::timeout(Duration::from_millis(200), async {
                    while let Ok(n) = stream.read(&mut drain).await {
                        if n == 0 {
                            break;
                        }
                    }
                })
                .await;
            }
            return Err(err);
        }
    };
    if cmd == 1 && core.inspects(&target) {
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return core.inspect_tcp(stream, target, peer.to_string()).await;
    }
    if cmd == 1 && core.wants_sniff(&core.restore_target(&target)) {
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let (route, destination, prefix) = core.sniff_target(&mut stream, &target).await?;
        let (mut outbound, name) = core
            .dial_sniffed(&route, &destination, &target, &peer.to_string())
            .await?;
        outbound.write_all(&prefix).await?;
        return core.relay(Box::new(stream), route, outbound, name).await;
    }
    match cmd {
        1 => match core.dial_logged(&target, None, &peer.to_string()).await {
            Ok((outbound, name)) => {
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                core.relay(Box::new(stream), target, outbound, name).await
            }
            Err(e) => {
                stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                Err(e)
            }
        },
        3 => {
            let bind = SocketAddr::new(stream.local_addr()?.ip(), 0);
            let udp = Arc::new(UdpSocket::bind(bind).await?);
            let mut reply = vec![5, 0, 0];
            let addr = udp.local_addr()?;
            reply.extend(socks_address(&Target {
                host: addr.ip().to_string(),
                port: addr.port(),
            }));
            stream.write_all(&reply).await?;
            socks_udp(core, stream, peer, target, udp).await
        }
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            anyhow::bail!("SOCKS command unsupported")
        }
    }
}
async fn socks_udp(
    core: Arc<Core>,
    mut control: TcpStream,
    peer: SocketAddr,
    requested: Target,
    socket: Arc<UdpSocket>,
) -> Result<()> {
    let mut client = if requested.port > 0 {
        Some(SocketAddr::new(peer.ip(), requested.port))
    } else {
        None
    };
    let mut sessions: HashMap<Target, SocksUdpFlowHandle> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut packet = vec![0; 65535];
    let mut control_byte = [0; 64];
    let mut recv_warned = Throttle::new();
    loop {
        tokio::select! {
            _ = core.stop.cancelled() => break,
            read = control.read(&mut control_byte) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            },
            finished = tasks.join_next_with_id(), if !tasks.is_empty() => {
                if let Some(finished) = finished {
                    let id = match finished {
                        Ok((id, ())) => id,
                        Err(error) => error.id(),
                    };
                    sessions.retain(|_, flow| flow.task_id != id);
                }
            },
            received = socket.recv_from(&mut packet) => {
                let (n, source) = match received {
                    Ok(v) => v,
                    Err(error) => {
                        if recv_warned.ready() {
                            tracing::warn!(%peer, %error, "SOCKS5 UDP recv_from failed; association keeps running");
                        } else {
                            tracing::debug!(%peer, %error, "SOCKS5 UDP recv_from failed");
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if source.ip() != peer.ip() || client.is_some_and(|c| c != source) {
                    continue;
                }
                if n < 4 || packet[..3] != [0, 0, 0] {
                    continue;
                }
                let mut input = &packet[3..n];
                let Ok(target) = socks_target(&mut input, false).await else {
                    continue;
                };
                client = Some(source);
                let payload = input.to_vec();

                if let Some(flow) = sessions.get(&target) {
                    match flow.tx.try_send(payload) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(returned)) => {
                            sessions.remove(&target);
                            if sessions.len() >= SOCKS_UDP_MAX_FLOWS {
                                continue;
                            }
                            let handle = spawn_socks_udp_flow(
                                &mut tasks,
                                core.clone(),
                                socket.clone(),
                                target.clone(),
                                source,
                                returned,
                            );
                            sessions.insert(target, handle);
                            continue;
                        }
                    }
                }
                if sessions.len() >= SOCKS_UDP_MAX_FLOWS {
                    continue;
                }
                let handle = spawn_socks_udp_flow(
                    &mut tasks,
                    core.clone(),
                    socket.clone(),
                    target.clone(),
                    source,
                    payload,
                );
                sessions.insert(target, handle);
            }
        }
    }
    Ok(())
}

struct SocksUdpFlowHandle {
    tx: mpsc::Sender<Vec<u8>>,
    task_id: tokio::task::Id,
}

fn spawn_socks_udp_flow(
    tasks: &mut JoinSet<()>,
    core: Arc<Core>,
    socket: Arc<UdpSocket>,
    target: Target,
    source: SocketAddr,
    first_payload: Vec<u8>,
) -> SocksUdpFlowHandle {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(SOCKS_UDP_FLOW_QUEUE);
    let abort_handle = tasks.spawn(async move {
        let restored = core.restore_target(&target);
        let session = match tokio::time::timeout(
            SOCKS_UDP_DIAL_TIMEOUT,
            core.datagram_for_source_with_initial(
                &target,
                &format!("socks:{source}"),
                &first_payload,
            ),
        )
        .await
        {
            Ok(Ok(session)) => session,
            Ok(Err(error)) => {
                tracing::debug!(%target, %source, %error, "SOCKS5 UDP flow dial failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%target, %source, "SOCKS5 UDP flow dial timed out");
                return;
            }
        };
        if !matches!(
            tokio::time::timeout(
                SOCKS_UDP_SEND_TIMEOUT,
                session.send(&restored, &first_payload),
            )
            .await,
            Ok(Ok(()))
        ) {
            return;
        }
        let idle = tokio::time::sleep(SOCKS_UDP_FLOW_IDLE_TIMEOUT);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                _ = &mut idle => break,
                outgoing = rx.recv() => {
                    let Some(pkt) = outgoing else { break; };
                    idle.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_FLOW_IDLE_TIMEOUT);
                    if !matches!(
                        tokio::time::timeout(SOCKS_UDP_SEND_TIMEOUT, session.send(&restored, &pkt)).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                incoming = session.recv() => {
                    let Ok((from, bytes)) = incoming else { break; };
                    idle.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_FLOW_IDLE_TIMEOUT);
                    let from = if from == restored { target.clone() } else { from };
                    let mut message = vec![0, 0, 0];
                    message.extend(socks_address(&from));
                    message.extend(bytes);
                    if socket.send_to(&message, source).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    SocksUdpFlowHandle {
        tx,
        task_id: abort_handle.id(),
    }
}

enum HttpHeadError {
    TooLarge,
    UnexpectedEof,
    Io(std::io::Error),
}

async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::result::Result<Option<Vec<u8>>, HttpHeadError> {
    let mut head = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(HttpHeadError::Io)?;
        if buf.is_empty() {
            if head.is_empty() {
                return Ok(None);
            }
            return Err(HttpHeadError::UnexpectedEof);
        }
        let mut found_consume = None;
        for overlap in (1..=3).rev() {
            let need = 4 - overlap;
            if head.len() >= overlap
                && buf.len() >= need
                && head[head.len() - overlap..] == b"\r\n\r\n"[..overlap]
                && buf[..need] == b"\r\n\r\n"[overlap..]
            {
                found_consume = Some(need);
                break;
            }
        }
        if found_consume.is_none()
            && let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            found_consume = Some(idx + 4);
        }
        if let Some(consume) = found_consume {
            if head.len() + consume > max_bytes {
                return Err(HttpHeadError::TooLarge);
            }
            head.extend_from_slice(&buf[..consume]);
            reader.consume(consume);
            return Ok(Some(head));
        }
        if head.len() + buf.len() > max_bytes {
            return Err(HttpHeadError::TooLarge);
        }
        head.extend_from_slice(buf);
        let n = buf.len();
        reader.consume(n);
    }
}

async fn read_crlf_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        ensure!(!buf.is_empty(), "unexpected EOF in chunked stream");
        let found = if line.last() == Some(&b'\r') && buf.first() == Some(&b'\n') {
            Some(1)
        } else {
            buf.windows(2).position(|w| w == b"\r\n").map(|idx| idx + 2)
        };
        if let Some(consume) = found {
            ensure!(
                line.len() + consume <= max_len,
                "chunked line exceeds maximum length"
            );
            line.extend_from_slice(&buf[..consume]);
            reader.consume(consume);
            return Ok(line);
        }
        ensure!(
            line.len() + buf.len() <= max_len,
            "chunked line exceeds maximum length"
        );
        line.extend_from_slice(buf);
        let n = buf.len();
        reader.consume(n);
    }
}

async fn copy_chunked<R, W>(reader: &mut R, writer: &mut W, flush_chunks: bool) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_crlf_line(reader, MAX_CHUNK_LINE_BYTES).await?;
        let trimmed = line
            .strip_suffix(b"\r\n")
            .context("chunk size line missing CRLF")?;
        let size_bytes = trimmed.split(|&b| b == b';').next().unwrap_or_default();
        let size_str = std::str::from_utf8(size_bytes)
            .context("invalid chunk size encoding")?
            .trim_matches([' ', '\t']);
        ensure!(
            !size_str.is_empty() && size_str.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid chunk size"
        );
        let chunk_size = u64::from_str_radix(size_str, 16).context("chunk size overflow")?;
        writer.write_all(&line).await?;
        if chunk_size == 0 {
            let mut trailer_total = 0usize;
            loop {
                let remaining = MAX_TRAILER_BYTES.saturating_sub(trailer_total);
                ensure!(remaining >= 2, "chunked trailers too large");
                let trailer = read_crlf_line(reader, remaining).await?;
                trailer_total += trailer.len();
                writer.write_all(&trailer).await?;
                if trailer == b"\r\n" {
                    break;
                }
            }
            if flush_chunks {
                writer.flush().await?;
            }
            return Ok(());
        }
        let copied = tokio::io::copy(&mut (&mut *reader).take(chunk_size), writer).await?;
        ensure!(copied == chunk_size, "unexpected EOF in chunk body");
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        ensure!(&crlf == b"\r\n", "missing CRLF after chunk body");
        writer.write_all(&crlf).await?;
        if flush_chunks {
            writer.flush().await?;
        }
    }
}

async fn write_http_status<W: AsyncWrite + Unpin>(writer: &mut W, response: &[u8]) {
    let _ = writer.write_all(response).await;
    let _ = writer.flush().await;
}

fn check_proxy_auth(headers: &[httparse::Header<'_>], allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .any(|val| {
            let trimmed = val.trim_matches([' ', '\t']);
            let Some((scheme, rest)) = trimmed.split_once([' ', '\t']) else {
                return false;
            };
            if !scheme.eq_ignore_ascii_case("basic") {
                return false;
            }
            let token = rest.trim_matches([' ', '\t']);
            STANDARD
                .decode(token)
                .ok()
                .is_some_and(|decoded| allowed.iter().any(|a| a.as_bytes() == decoded))
        })
}

fn header_tokens(headers: &[httparse::Header<'_>], header_name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for h in headers {
        if !h.name.eq_ignore_ascii_case(header_name) {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(h.value) {
            for part in s.split(',') {
                let token = part.trim_matches([' ', '\t']);
                if !token.is_empty() {
                    tokens.push(token.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
}

fn parse_content_length(headers: &[httparse::Header<'_>]) -> std::result::Result<Option<u64>, ()> {
    let mut parsed: Option<u64> = None;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let s = std::str::from_utf8(h.value).map_err(|_| ())?;
        let mut saw_part = false;
        for part in s.split(',') {
            let trimmed = part.trim_matches([' ', '\t']);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let val = trimmed.parse::<u64>().map_err(|_| ())?;
            if let Some(prev) = parsed
                && prev != val
            {
                return Err(());
            }
            parsed = Some(val);
            saw_part = true;
        }
        if !saw_part {
            return Err(());
        }
    }
    Ok(parsed)
}

fn parse_transfer_encoding(
    headers: &[httparse::Header<'_>],
) -> std::result::Result<Option<Vec<String>>, ()> {
    let mut has_te = false;
    let mut tokens = Vec::new();
    for h in headers {
        if !h.name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        has_te = true;
        let s = std::str::from_utf8(h.value).map_err(|_| ())?;
        for part in s.split(',') {
            let token = part.trim_matches(|c| c == ' ' || c == '\t');
            if !token.is_empty() {
                tokens.push(token.to_ascii_lowercase());
            }
        }
    }
    if !has_te {
        return Ok(None);
    }
    if tokens.is_empty() {
        return Err(());
    }
    Ok(Some(tokens))
}

fn is_hop_by_hop(
    name: &str,
    conn_tokens: &[String],
    keep_upgrade: bool,
    keep_transfer_encoding: bool,
    keep_content_length: bool,
) -> bool {
    if keep_transfer_encoding && name.eq_ignore_ascii_case("transfer-encoding") {
        return false;
    }
    if keep_content_length && name.eq_ignore_ascii_case("content-length") {
        return false;
    }
    if keep_upgrade && name.eq_ignore_ascii_case("upgrade") {
        return false;
    }
    if !keep_transfer_encoding && name.eq_ignore_ascii_case("trailer") {
        return true;
    }
    if [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailers",
        "upgrade",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
    {
        return true;
    }
    conn_tokens.iter().any(|t| name.eq_ignore_ascii_case(t))
}

fn format_host_header(target: &Target) -> String {
    let is_v6 = target.host.contains(':');
    match (is_v6, target.port) {
        (true, 80) => format!("[{}]", target.host),
        (true, port) => format!("[{}]:{port}", target.host),
        (false, 80) => target.host.clone(),
        (false, port) => format!("{}:{port}", target.host),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReqBody {
    Empty,
    Fixed(u64),
    Chunked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RespBody {
    Empty,
    Fixed(u64),
    Chunked,
    CloseDelimited,
}

async fn http_connection<S>(core: Arc<Core>, stream: S, peer: SocketAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + crate::PeerReset + Unpin + Send,
{
    let mut client = BufReader::with_capacity(8192, stream);
    let mut first_request = true;

    loop {
        let idle_timeout = if first_request {
            HTTP_FIRST_REQUEST_TIMEOUT
        } else {
            HTTP_KEEPALIVE_IDLE_TIMEOUT
        };
        let head = tokio::select! {
            _ = core.stop.cancelled() => return Ok(()),
            res = tokio::time::timeout(idle_timeout, read_http_head(&mut client, MAX_HTTP_HEADER_BYTES)) => {
                match res {
                    Ok(Ok(Some(bytes))) => bytes,
                    Ok(Ok(None)) => return Ok(()),
                    Ok(Err(HttpHeadError::TooLarge)) => {
                        write_http_status(
                            &mut client,
                            b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                        return Ok(());
                    }
                    Ok(Err(HttpHeadError::UnexpectedEof)) => {
                        write_http_status(
                            &mut client,
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                        return Ok(());
                    }
                    Ok(Err(HttpHeadError::Io(err))) => return Err(err.into()),
                    Err(_) => {
                        if first_request {
                            anyhow::bail!("HTTP request header timed out");
                        }
                        return Ok(());
                    }
                }
            }
        };
        first_request = false;

        let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&head) {
            Ok(status) if status.is_complete() => {}
            Err(httparse::Error::TooManyHeaders) => {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
            _ => {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        }

        if !check_proxy_auth(request.headers, &core.config.authentication) {
            write_http_status(
                &mut client,
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"clyntis\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        }

        let Some(method) = request.method else {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        };
        let Some(path) = request.path else {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        };
        let version = request.version.unwrap_or(1);

        if method == "CONNECT" {
            let Ok(target) = Target::parse(path) else {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            };
            if core.inspects(&target) {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                return core.inspect_tcp(client, target, peer.to_string()).await;
            }
            if core.wants_sniff(&core.restore_target(&target)) {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                let (route, destination, prefix) = core.sniff_target(&mut client, &target).await?;
                let (mut outbound, node) = core
                    .dial_sniffed(&route, &destination, &target, &peer.to_string())
                    .await?;
                outbound.write_all(&prefix).await?;
                return core.relay_io(client, route, outbound, node).await;
            }
            let (outbound, node) = match core.dial_logged(&target, None, &peer.to_string()).await {
                Ok(v) => v,
                Err(e) => {
                    write_http_status(
                        &mut client,
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                    return Err(e);
                }
            };
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            client.flush().await?;
            return core.relay_io(client, target, outbound, node).await;
        }

        let Ok(uri) = path.parse::<http::Uri>() else {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        };
        let Some(scheme) = uri.scheme_str() else {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        };
        if !scheme.eq_ignore_ascii_case("http") {
            write_http_status(
                &mut client,
                b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        }
        let Ok(target) = Target::from_uri(&uri, 80) else {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        };

        let te_tokens = match parse_transfer_encoding(request.headers) {
            Ok(v) => v,
            Err(()) => {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        };
        let content_length = match parse_content_length(request.headers) {
            Ok(v) => v,
            Err(()) => {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        };
        if te_tokens.is_some() && content_length.is_some() {
            write_http_status(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        }
        let req_body = if let Some(ref codings) = te_tokens {
            if codings.len() == 1 && codings[0] == "chunked" {
                ReqBody::Chunked
            } else {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        } else if let Some(len) = content_length {
            ReqBody::Fixed(len)
        } else {
            ReqBody::Empty
        };

        let conn_tokens = header_tokens(request.headers, "connection");
        let proxy_conn_tokens = header_tokens(request.headers, "proxy-connection");
        let is_upgrade = conn_tokens.iter().any(|t| t == "upgrade")
            && request
                .headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("upgrade"));

        let mut client_keep_alive = if version >= 1 {
            !conn_tokens.iter().any(|t| t == "close")
                && !proxy_conn_tokens.iter().any(|t| t == "close")
        } else {
            conn_tokens.iter().any(|t| t == "keep-alive")
                || proxy_conn_tokens.iter().any(|t| t == "keep-alive")
        };

        // Build forwarded request head (preserving original Host and obs-text bytes).
        let mut req_out = Vec::with_capacity(head.len() + 64);
        req_out.extend_from_slice(method.as_bytes());
        req_out.push(b' ');
        req_out.extend_from_slice(
            uri.path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/")
                .as_bytes(),
        );
        req_out.extend_from_slice(b" HTTP/1.1\r\n");

        let mut has_host = false;
        let keep_req_te = req_body == ReqBody::Chunked;
        let keep_req_cl = matches!(req_body, ReqBody::Fixed(_));
        for h in request.headers.iter() {
            if h.name.eq_ignore_ascii_case("host") {
                has_host = true;
                req_out.extend_from_slice(h.name.as_bytes());
                req_out.extend_from_slice(b": ");
                req_out.extend_from_slice(h.value);
                req_out.extend_from_slice(b"\r\n");
                continue;
            }
            if is_hop_by_hop(h.name, &conn_tokens, is_upgrade, keep_req_te, keep_req_cl) {
                continue;
            }
            req_out.extend_from_slice(h.name.as_bytes());
            req_out.extend_from_slice(b": ");
            req_out.extend_from_slice(h.value);
            req_out.extend_from_slice(b"\r\n");
        }
        if !has_host {
            req_out.extend_from_slice(b"Host: ");
            req_out.extend_from_slice(format_host_header(&target).as_bytes());
            req_out.extend_from_slice(b"\r\n");
        }
        if is_upgrade {
            req_out.extend_from_slice(b"Connection: upgrade\r\n\r\n");
        } else {
            req_out.extend_from_slice(b"Connection: close\r\n\r\n");
        }

        let (outbound_raw, node) = match core.dial_logged(&target, None, &peer.to_string()).await {
            Ok(v) => v,
            Err(e) => {
                write_http_status(
                    &mut client,
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Err(e);
            }
        };
        let tracker =
            crate::traffic::Tracker::new(core.clone(), core.restore_target(&target), node, "tcp")?;
        let cancel = tracker.cancel();
        let mut outbound = BufReader::with_capacity(
            8192,
            crate::traffic::Stream {
                inner: outbound_raw,
                tracker,
            },
        );

        // Send request head and body to origin.
        let send_res = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = async {
                outbound.write_all(&req_out).await?;
                match req_body {
                    ReqBody::Empty => {}
                    ReqBody::Fixed(len) => {
                        let copied = tokio::io::copy(&mut (&mut client).take(len), &mut outbound).await?;
                        ensure!(copied == len, "unexpected EOF in HTTP request body");
                    }
                    ReqBody::Chunked => {
                        copy_chunked(&mut client, &mut outbound, false).await?;
                    }
                }
                outbound.flush().await?;
                Ok::<_, anyhow::Error>(())
            } => res,
        };
        if let Err(err) = send_res {
            write_http_status(
                &mut client,
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Err(err);
        }

        // Read response head(s) and forward response body to client.
        let mut wrote_to_client = false;
        loop {
            let resp_head = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = read_http_head(&mut outbound, MAX_HTTP_HEADER_BYTES) => match res {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(_) => {
                        if !wrote_to_client {
                            write_http_status(
                                &mut client,
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        }
                        anyhow::bail!("upstream closed or sent malformed HTTP response head");
                    }
                }
            };

            let mut resp_headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
            let mut resp = httparse::Response::new(&mut resp_headers);
            let parsed_ok = matches!(resp.parse(&resp_head), Ok(s) if s.is_complete());
            if !parsed_ok {
                if !wrote_to_client {
                    write_http_status(
                        &mut client,
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                }
                anyhow::bail!("malformed upstream HTTP response");
            }
            let status = resp.code.unwrap_or(0);
            let reason = resp.reason.unwrap_or("");
            let resp_conn_tokens = header_tokens(resp.headers, "connection");

            if status == 101 && is_upgrade {
                let mut out = Vec::with_capacity(resp_head.len() + 32);
                out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
                for h in resp.headers.iter() {
                    if is_hop_by_hop(h.name, &resp_conn_tokens, true, false, false) {
                        continue;
                    }
                    out.extend_from_slice(h.name.as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(h.value);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"Connection: upgrade\r\n\r\n");
                client.write_all(&out).await?;
                client.flush().await?;
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    res = tokio::io::copy_bidirectional(&mut client, &mut outbound) => {
                        res?;
                        return Ok(());
                    }
                }
            }

            if (100..200).contains(&status) {
                let mut out = Vec::with_capacity(resp_head.len());
                out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
                for h in resp.headers.iter() {
                    if is_hop_by_hop(h.name, &resp_conn_tokens, false, false, false) {
                        continue;
                    }
                    out.extend_from_slice(h.name.as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(h.value);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"\r\n");
                client.write_all(&out).await?;
                client.flush().await?;
                wrote_to_client = true;
                continue;
            }

            let resp_body = if method == "HEAD" || status == 204 || status == 304 {
                RespBody::Empty
            } else if let Ok(Some(codings)) = parse_transfer_encoding(resp.headers) {
                if codings.last().is_some_and(|c| c == "chunked") {
                    RespBody::Chunked
                } else {
                    RespBody::CloseDelimited
                }
            } else {
                match parse_content_length(resp.headers) {
                    Ok(Some(len)) => RespBody::Fixed(len),
                    Ok(None) => RespBody::CloseDelimited,
                    Err(()) => {
                        if !wrote_to_client {
                            write_http_status(
                                &mut client,
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        }
                        anyhow::bail!("invalid upstream Content-Length");
                    }
                }
            };

            if resp_body == RespBody::CloseDelimited || core.stop.is_cancelled() {
                client_keep_alive = false;
            }

            let keep_resp_te = resp_body == RespBody::Chunked;
            let keep_resp_cl = matches!(resp_body, RespBody::Fixed(_))
                || (resp_body == RespBody::Empty && method == "HEAD");

            let mut out = Vec::with_capacity(resp_head.len() + 32);
            out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
            for h in resp.headers.iter() {
                if keep_resp_te && h.name.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                if is_hop_by_hop(h.name, &resp_conn_tokens, false, keep_resp_te, keep_resp_cl) {
                    continue;
                }
                out.extend_from_slice(h.name.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(h.value);
                out.extend_from_slice(b"\r\n");
            }
            if client_keep_alive {
                out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
            } else {
                out.extend_from_slice(b"Connection: close\r\n\r\n");
            }

            let forward_res = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = async {
                    client.write_all(&out).await?;
                    match resp_body {
                        RespBody::Empty => {}
                        RespBody::Fixed(len) => {
                            let copied = tokio::io::copy(&mut (&mut outbound).take(len), &mut client).await?;
                            ensure!(copied == len, "unexpected EOF in HTTP response body");
                        }
                        RespBody::Chunked => {
                            copy_chunked(&mut outbound, &mut client, true).await?;
                        }
                        RespBody::CloseDelimited => {
                            tokio::io::copy(&mut outbound, &mut client).await?;
                        }
                    }
                    client.flush().await?;
                    Ok::<_, anyhow::Error>(())
                } => res,
            };
            forward_res?;
            break;
        }

        if !client_keep_alive {
            return Ok(());
        }
    }
}

fn dns_udp_max_payload(request: &[u8]) -> usize {
    let Ok(msg) = Message::from_vec(request) else {
        return MIN_DNS_UDP_PAYLOAD;
    };
    msg.extensions()
        .as_ref()
        .map(|edns| usize::from(edns.max_payload()).max(MIN_DNS_UDP_PAYLOAD))
        .unwrap_or(MIN_DNS_UDP_PAYLOAD)
}

fn enforce_dns_udp_limit(request: &[u8], reply: Vec<u8>) -> Vec<u8> {
    let limit = dns_udp_max_payload(request);
    if reply.len() <= limit {
        return reply;
    }
    if let Ok(mut msg) = Message::from_vec(&reply) {
        msg.set_truncated(true);
        msg.answers_mut().clear();
        msg.name_servers_mut().clear();
        msg.additionals_mut().clear();
        if let Ok(truncated) = msg.to_vec() {
            if truncated.len() <= limit {
                return truncated;
            }
            msg.extensions_mut().take();
            if let Ok(truncated) = msg.to_vec()
                && truncated.len() <= limit
            {
                return truncated;
            }
        }
    }
    let mut out = reply;
    out.truncate(limit);
    if out.len() >= 12 {
        out[2] |= 0x02;
        out[6..12].fill(0);
    }
    out
}

pub async fn dns_udp(core: Arc<Core>, socket: UdpSocket) {
    dns_udp_inner(core, socket, None).await;
}
pub async fn dns_udp_local(core: Arc<Core>, socket: UdpSocket, local_ip: std::net::IpAddr) {
    dns_udp_inner(core, socket, Some(local_ip)).await;
}
async fn dns_udp_inner(core: Arc<Core>, socket: UdpSocket, local_ip: Option<std::net::IpAddr>) {
    let socket = Arc::new(socket);
    let mut bytes = vec![0; 65535];
    let mut tasks = JoinSet::new();
    let mut warned = Throttle::new();
    loop {
        tokio::select! {
            _ = core.stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            received = socket.recv_from(&mut bytes) => {
                let (n, peer) = match received {
                    Ok(v) => v,
                    Err(error) => {
                        if warned.ready() {
                            tracing::warn!(%error, "DNS UDP recv_from failed; listener keeps running");
                        } else {
                            tracing::debug!(%error, "DNS UDP recv_from failed");
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if local_ip.is_some_and(|ip| !peer.ip().is_loopback() && peer.ip() != ip) { continue; }
                if tasks.len() >= 256 { continue; }
                let request = bytes[..n].to_vec();
                let socket = socket.clone();
                let core = core.clone();
                tasks.spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(10), core.resolver.answer(&request)).await {
                        Ok(Ok(reply)) => {
                            let reply = enforce_dns_udp_limit(&request, reply);
                            tracing::debug!(%peer, request_bytes = request.len(), response_bytes = reply.len(), "DNS UDP query answered");
                            if let Err(error) = socket.send_to(&reply, peer).await {
                                tracing::debug!(%peer, %error, "DNS UDP response send failed");
                            }
                        }
                        Ok(Err(error)) => tracing::debug!(%peer, %error, "DNS UDP query failed"),
                        Err(_) => tracing::debug!(%peer, "DNS UDP query timed out"),
                    }
                });
            }
        }
    }
}
pub async fn dns_tcp(core: Arc<Core>, listener: TcpListener) {
    dns_tcp_inner(core, listener, None).await;
}
pub async fn dns_tcp_local(core: Arc<Core>, listener: TcpListener, local_ip: std::net::IpAddr) {
    dns_tcp_inner(core, listener, Some(local_ip)).await;
}
fn dns_tcp_frame_len(reply: &[u8]) -> Result<u16> {
    u16::try_from(reply.len()).context("DNS TCP response exceeds 65535-byte wire framing limit")
}

async fn serve_dns_tcp_stream(
    core: Arc<Core>,
    mut stream: TcpStream,
    peer: SocketAddr,
    idle_timeout: Duration,
) {
    for _ in 0..100 {
        let query_step = async {
            let n = match stream.read_u16().await {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok::<_, anyhow::Error>(false);
                }
                Err(err) => return Err(err.into()),
            };
            let mut bytes = vec![0; n as usize];
            stream.read_exact(&mut bytes).await?;
            let reply = core.resolver.answer(&bytes).await?;
            let frame_len = dns_tcp_frame_len(&reply)?;
            tracing::debug!(
                %peer,
                request_bytes = bytes.len(),
                response_bytes = reply.len(),
                "DNS TCP query answered"
            );
            stream.write_u16(frame_len).await?;
            stream.write_all(&reply).await?;
            Ok(true)
        };
        let step = tokio::select! {
            _ = core.stop.cancelled() => break,
            res = tokio::time::timeout(idle_timeout, query_step) => res,
        };
        match step {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => break,
            Ok(Err(error)) => {
                tracing::debug!(%peer, %error, "DNS TCP query failed");
                break;
            }
            Err(_) => {
                tracing::debug!(%peer, "DNS TCP connection timed out");
                break;
            }
        }
    }
}

async fn dns_tcp_inner(core: Arc<Core>, listener: TcpListener, local_ip: Option<std::net::IpAddr>) {
    let mut tasks = JoinSet::new();
    let mut warned = Throttle::new();
    loop {
        tokio::select! {
            _ = core.stop.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => { accept_failed(&mut warned, "DNS TCP", &error).await; continue; }
                };
                if local_ip.is_some_and(|ip| !peer.ip().is_loopback() && peer.ip() != ip) { continue; }
                if tasks.len() >= 256 { continue; }
                let core = core.clone();
                tasks.spawn(async move {
                    serve_dns_tcp_stream(core, stream, peer, DNS_TCP_IDLE_TIMEOUT).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Edns, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    };
    use std::str::FromStr;

    fn direct_core(yaml: &str) -> Arc<Core> {
        let cfg = clyntis_config::Config::parse(yaml.as_bytes()).unwrap();
        Core::new(cfg, Arc::new(clyntis_platform::DefaultHooks)).unwrap()
    }

    async fn read_http_response(
        reader: &mut BufReader<TcpStream>,
    ) -> (u16, Vec<(String, Vec<u8>)>, Vec<u8>) {
        let head = read_http_head(reader, MAX_HTTP_HEADER_BYTES)
            .await
            .ok()
            .flatten()
            .expect("expected HTTP response head");
        let mut hdrs = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
        let mut resp = httparse::Response::new(&mut hdrs);
        assert!(resp.parse(&head).unwrap().is_complete());
        let code = resp.code.unwrap();
        let headers: Vec<(String, Vec<u8>)> = resp
            .headers
            .iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value.to_vec()))
            .collect();
        let is_chunked = headers.iter().any(|(k, v)| {
            k == "transfer-encoding"
                && std::str::from_utf8(v)
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("chunked")
        });
        let content_len = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<usize>().ok());
        let body = if is_chunked {
            let mut raw = Vec::new();
            copy_chunked(reader, &mut raw, false).await.unwrap();
            raw
        } else if let Some(len) = content_len {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await.unwrap();
            buf
        } else {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).await.unwrap();
            buf
        };
        (code, headers, body)
    }

    async fn spawn_http_proxy(core: Arc<Core>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            serve(core, listener, Kind::Http).await;
        });
        addr
    }

    #[test]
    fn host_header_synthesis_omits_default_port_80() {
        assert_eq!(
            format_host_header(&Target::new("example.test", 80).unwrap()),
            "example.test"
        );
        assert_eq!(
            format_host_header(&Target::new("example.test", 8080).unwrap()),
            "example.test:8080"
        );
        assert_eq!(
            format_host_header(&Target::new("::1", 80).unwrap()),
            "[::1]"
        );
        assert_eq!(
            format_host_header(&Target::new("::1", 8080).unwrap()),
            "[::1]:8080"
        );
    }

    #[tokio::test]
    async fn http_proxy_preserves_custom_host_and_strips_hop_by_hop_headers() {
        let core = direct_core("rules:\n- MATCH,DIRECT\n");
        let proxy_addr = spawn_http_proxy(core.clone()).await;

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (stream, _) = origin.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let req = read_http_head(&mut reader, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            reader
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: X-Resp-Hop\r\nX-Resp-Hop: secret\r\nX-Keep: yes\r\n\r\nok",
                )
                .await
                .unwrap();
            reader.flush().await.unwrap();
            req
        });

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut client = BufReader::new(stream);
        let req = format!(
            "GET http://{origin_addr}/path?x=1 HTTP/1.1\r\n\
             Host: custom.vhost.test\r\n\
             Connection: keep-alive, X-Hop-One, X-Hop-Two\r\n\
             X-Hop-One: secret1\r\n\
             X-Hop-Two: secret2\r\n\
             Keep-Alive: timeout=5\r\n\
             Proxy-Connection: keep-alive\r\n\
             TE: trailers\r\n\
             Trailers: X-Foo\r\n\
             Upgrade: h2c\r\n\
             X-End-To-End: kept\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let (code, resp_headers, body) = read_http_response(&mut client).await;
        assert_eq!(code, 200);
        assert_eq!(body, b"ok");
        assert!(
            resp_headers
                .iter()
                .any(|(k, v)| k == "x-keep" && v == b"yes")
        );
        assert!(!resp_headers.iter().any(|(k, _)| k == "x-resp-hop"));

        let received = String::from_utf8(origin_task.await.unwrap()).unwrap();
        assert!(
            received.starts_with("GET /path?x=1 HTTP/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("Host: custom.vhost.test\r\n"),
            "{received}"
        );
        assert!(received.contains("X-End-To-End: kept\r\n"), "{received}");
        for forbidden in [
            "X-Hop-One",
            "X-Hop-Two",
            "Keep-Alive:",
            "Proxy-Connection:",
            "TE:",
            "Trailers:",
            "Upgrade:",
        ] {
            assert!(
                !received.contains(forbidden),
                "unexpected {forbidden} in:\n{received}"
            );
        }
        core.stop.cancel();
    }

    #[tokio::test]
    async fn http_proxy_keep_alive_routes_multiple_requests_to_different_targets() {
        let core = direct_core("rules:\n- MATCH,DIRECT\n");
        let proxy_addr = spawn_http_proxy(core.clone()).await;

        let origin1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = origin1.local_addr().unwrap();
        let t1 = tokio::spawn(async move {
            // Request 1: GET /one
            let (s, _) = origin1.accept().await.unwrap();
            let mut r = BufReader::new(s);
            let h1 = read_http_head(&mut r, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            assert!(String::from_utf8_lossy(&h1).starts_with("GET /one HTTP/1.1"));
            r.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\none!")
                .await
                .unwrap();
            r.flush().await.unwrap();

            // Request 3: chunked POST /three
            let (s, _) = origin1.accept().await.unwrap();
            let mut r = BufReader::new(s);
            let h3 = read_http_head(&mut r, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            assert!(String::from_utf8_lossy(&h3).starts_with("POST /three HTTP/1.1"));
            let mut chunked_body = Vec::new();
            copy_chunked(&mut r, &mut chunked_body, false)
                .await
                .unwrap();
            assert_eq!(chunked_body, b"5\r\nhello\r\n4\r\n-end\r\n0\r\n\r\n");
            r.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nthree!")
                .await
                .unwrap();
            r.flush().await.unwrap();
        });

        let origin2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = origin2.local_addr().unwrap();
        let t2 = tokio::spawn(async move {
            // Request 2: Content-Length POST /two with chunked response
            let (s, _) = origin2.accept().await.unwrap();
            let mut r = BufReader::new(s);
            let h2 = read_http_head(&mut r, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            assert!(String::from_utf8_lossy(&h2).starts_with("POST /two HTTP/1.1"));
            let mut req_body = [0u8; 7];
            r.read_exact(&mut req_body).await.unwrap();
            assert_eq!(&req_body, b"payload");
            r.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntwo!\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            r.flush().await.unwrap();
        });

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut client = BufReader::new(stream);

        // 1) GET to origin1
        client
            .write_all(
                format!("GET http://{addr1}/one HTTP/1.1\r\nHost: origin1.test\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let (c1, _, b1) = read_http_response(&mut client).await;
        assert_eq!((c1, b1), (200, b"one!".to_vec()));

        // 2) POST with Content-Length to origin2 on SAME connection
        client
            .write_all(
                format!(
                    "POST http://{addr2}/two HTTP/1.1\r\nHost: origin2.test\r\nContent-Length: 7\r\n\r\npayload"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let (c2, _, b2) = read_http_response(&mut client).await;
        assert_eq!((c2, b2), (200, b"4\r\ntwo!\r\n0\r\n\r\n".to_vec()));

        // 3) POST with chunked body back to origin1 on SAME connection
        client
            .write_all(
                format!(
                    "POST http://{addr1}/three HTTP/1.1\r\nHost: origin1.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n4\r\n-end\r\n0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let (c3, _, b3) = read_http_response(&mut client).await;
        assert_eq!((c3, b3), (200, b"three!".to_vec()));

        t1.await.unwrap();
        t2.await.unwrap();
        core.stop.cancel();
    }

    #[tokio::test]
    async fn http_proxy_case_insensitive_basic_auth_and_scheme() {
        let core = direct_core("authentication:\n- alice:secret\nrules:\n- MATCH,DIRECT\n");
        let proxy_addr = spawn_http_proxy(core.clone()).await;

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (s, _) = origin.accept().await.unwrap();
            let mut r = BufReader::new(s);
            let req = read_http_head(&mut r, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            r.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nauth")
                .await
                .unwrap();
            r.flush().await.unwrap();
            req
        });

        // Missing auth -> 407
        let mut unauth = BufReader::new(TcpStream::connect(proxy_addr).await.unwrap());
        unauth
            .write_all(format!("GET http://{origin_addr}/ HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        unauth.flush().await.unwrap();
        let (code, _, _) = read_http_response(&mut unauth).await;
        assert_eq!(code, 407);

        // Lowercase `basic` scheme + uppercase `HTTP` URI scheme -> 200 OK
        let creds = STANDARD.encode("alice:secret");
        let mut authed = BufReader::new(TcpStream::connect(proxy_addr).await.unwrap());
        authed
            .write_all(
                format!(
                    "GET HTTP://{origin_addr}/ok HTTP/1.1\r\nProxy-Authorization: basic {creds}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        authed.flush().await.unwrap();
        let (code, _, body) = read_http_response(&mut authed).await;
        assert_eq!(code, 200);
        assert_eq!(body, b"auth");

        let received = String::from_utf8(origin_task.await.unwrap()).unwrap();
        assert!(
            !received
                .to_ascii_lowercase()
                .contains("proxy-authorization")
        );
        core.stop.cancel();
    }

    #[tokio::test]
    async fn http_proxy_returns_400_431_501_status_codes() {
        let core = direct_core("rules:\n- MATCH,DIRECT\n");
        let proxy_addr = spawn_http_proxy(core.clone()).await;

        let cases: &[(&str, Vec<u8>, u16)] = &[
            ("malformed request", b"NOT_HTTP\r\n\r\n".to_vec(), 400),
            (
                "relative uri",
                b"GET /relative HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
                400,
            ),
            (
                "conflicting content-length",
                b"POST http://127.0.0.1:80/ HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"
                    .to_vec(),
                400,
            ),
            (
                "unsupported ftp scheme",
                b"GET ftp://example.test/file HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
                501,
            ),
            (
                "unsupported transfer-encoding",
                b"POST http://127.0.0.1:80/ HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
                501,
            ),
            (
                "oversized headers",
                format!(
                    "GET http://127.0.0.1:80/ HTTP/1.1\r\nX-Big: {}\r\n\r\n",
                    "a".repeat(MAX_HTTP_HEADER_BYTES + 128)
                )
                .into_bytes(),
                431,
            ),
        ];

        for (label, raw, expected) in cases {
            let mut client = BufReader::new(TcpStream::connect(proxy_addr).await.unwrap());
            client.write_all(raw).await.unwrap();
            client.flush().await.unwrap();
            let (code, _, _) = read_http_response(&mut client).await;
            assert_eq!(code, *expected, "case: {label}");
        }
        core.stop.cancel();
    }

    #[tokio::test]
    async fn http_proxy_preserves_obs_text_in_non_routing_headers() {
        let core = direct_core("rules:\n- MATCH,DIRECT\n");
        let proxy_addr = spawn_http_proxy(core.clone()).await;

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (s, _) = origin.accept().await.unwrap();
            let mut r = BufReader::new(s);
            let req = read_http_head(&mut r, MAX_HTTP_HEADER_BYTES)
                .await
                .ok()
                .flatten()
                .unwrap();
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Resp-Obs: na".to_vec();
            resp.push(0xef);
            resp.extend_from_slice(b"ve\r\n\r\nok");
            r.write_all(&resp).await.unwrap();
            r.flush().await.unwrap();
            req
        });

        let mut client = BufReader::new(TcpStream::connect(proxy_addr).await.unwrap());
        let mut req =
            format!("GET http://{origin_addr}/obs HTTP/1.1\r\nHost: obs.test\r\nX-Obs: caf")
                .into_bytes();
        req.push(0xe9); // valid RFC 9110 obs-text, invalid UTF-8
        req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
        client.write_all(&req).await.unwrap();
        client.flush().await.unwrap();

        let (code, resp_headers, body) = read_http_response(&mut client).await;
        assert_eq!(code, 200);
        assert_eq!(body, b"ok");
        assert!(
            resp_headers
                .iter()
                .any(|(k, v)| k == "x-resp-obs" && v.as_slice() == b"na\xefve")
        );

        let received = origin_task.await.unwrap();
        assert!(
            received
                .windows(b"X-Obs: caf\xe9\r\n".len())
                .any(|w| w == b"X-Obs: caf\xe9\r\n")
        );
        core.stop.cancel();
    }

    #[tokio::test]
    async fn socks5_unsupported_atyp_replies_with_rep_0x08() {
        let core = direct_core("rules:\n- MATCH,DIRECT\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_core = core.clone();
        tokio::spawn(async move {
            serve(server_core, listener, Kind::Socks).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);

        // Send ATYP = 0x09 (unsupported)
        client
            .write_all(&[5, 1, 0, 0x09, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
        core.stop.cancel();
    }

    #[tokio::test]
    async fn socks5_udp_slow_flow_dial_does_not_block_other_flows_and_passes_initial_payload() {
        // Hanging TCP server that accepts SOCKS5 proxy connections and stalls forever
        // so the slow flow's dial stays blocked until its 20s timeout.
        let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall.local_addr().unwrap();
        let _stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stall.accept().await {
                held.push(s);
            }
        });

        // Local UDP echo server for the healthy flow.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        let yaml = format!(
            concat!(
                "proxies:\n",
                "- name: slow\n",
                "  type: vless\n",
                "  server: 127.0.0.1\n",
                "  port: {}\n",
                "  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n",
                "  tls: true\n",
                "  servername: slow.example.test\n",
                "sniffer:\n",
                "  enable: true\n",
                "  sniff:\n",
                "    QUIC: {{ports: [443]}}\n",
                "rules:\n",
                "- DOMAIN,blocked-quic.example.test,REJECT\n",
                "- IP-CIDR,203.0.113.0/24,slow,no-resolve\n",
                "- MATCH,DIRECT\n",
            ),
            stall_addr.port()
        );
        let core = direct_core(&yaml);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = listener.local_addr().unwrap();
        let server_core = core.clone();
        tokio::spawn(async move {
            serve(server_core, listener, Kind::Socks).await;
        });

        let mut control = TcpStream::connect(socks_addr).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        control.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        let relay = SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));

        // Stray non-EOF byte on control socket must NOT tear down the UDP association.
        control.write_all(&[0x42]).await.unwrap();

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1) Send a packet to the stalling proxy target (203.0.113.10:9999)
        let mut slow_pkt = vec![0, 0, 0, 1, 203, 0, 113, 10];
        slow_pkt.extend_from_slice(&9999u16.to_be_bytes());
        slow_pkt.extend_from_slice(b"slow-target");
        udp.send_to(&slow_pkt, relay).await.unwrap();

        // 2) Immediately send a packet to the local echo server on the SAME association;
        //    must succeed well under 2 seconds despite the 20s hanging dial above.
        let mut fast_pkt = vec![0, 0, 0, 1, 127, 0, 0, 1];
        fast_pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        fast_pkt.extend_from_slice(b"fast-ok");
        udp.send_to(&fast_pkt, relay).await.unwrap();

        let mut buf = [0u8; 256];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .expect("healthy flow must not be blocked by stalling flow")
            .unwrap();
        assert_eq!(from, relay);
        assert_eq!(&buf[..n], fast_pkt.as_slice());

        // 3) Send a QUIC Initial packet to 198.51.100.7:443 carrying SNI
        //    `blocked-quic.example.test` so Core's QUIC SNI sniffer sees initial_payload
        //    and logs a REJECT decision for that domain.
        let quic_initial = build_test_quic_initial("blocked-quic.example.test");
        let mut quic_pkt = vec![0, 0, 0, 1, 198, 51, 100, 7];
        quic_pkt.extend_from_slice(&443u16.to_be_bytes());
        quic_pkt.extend_from_slice(&quic_initial);
        udp.send_to(&quic_pkt, relay).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_rejected_sni = false;
        while tokio::time::Instant::now() < deadline {
            let (entries, _) = core.requests.list(0, 100);
            if entries.iter().any(|entry| {
                entry.host == "blocked-quic.example.test"
                    && entry.chain == "REJECT"
                    && entry.status == "rejected"
            }) {
                saw_rejected_sni = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            saw_rejected_sni,
            "expected SOCKS5 UDP to pass initial_payload for QUIC SNI sniffing"
        );

        drop(control);
        core.stop.cancel();
    }

    fn build_test_quic_initial(host: &str) -> Vec<u8> {
        use hmac::Mac;
        let record = crate::sniff::tests::client_hello_with_alpn(host, &[b"h3"]);
        let handshake = &record[5..];
        let mut frames = vec![0x06, 0x00];
        let hlen = handshake.len();
        frames.push(0x40 | ((hlen >> 8) as u8));
        frames.push((hlen & 0xff) as u8);
        frames.extend_from_slice(handshake);
        while frames.len() < 64 {
            frames.push(0x00);
        }
        let salt: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        let hkdf_extract = |s: &[u8], ikm: &[u8]| -> [u8; 32] {
            let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(s).unwrap();
            m.update(ikm);
            m.finalize().into_bytes().into()
        };
        let hkdf_expand = |sec: &[u8; 32], label: &[u8], len: usize| -> Vec<u8> {
            let mut info = Vec::new();
            info.extend_from_slice(&(len as u16).to_be_bytes());
            info.push((6 + label.len()) as u8);
            info.extend_from_slice(b"tls13 ");
            info.extend_from_slice(label);
            info.push(0);
            info.push(1);
            let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(sec).unwrap();
            m.update(&info);
            m.finalize().into_bytes()[..len].to_vec()
        };
        let initial = hkdf_extract(&salt, dcid);
        let client_secret: [u8; 32] = hkdf_expand(&initial, b"client in", 32).try_into().unwrap();
        let key = hkdf_expand(&client_secret, b"quic key", 16);
        let iv = hkdf_expand(&client_secret, b"quic iv", 12);
        let hp = hkdf_expand(&client_secret, b"quic hp", 16);

        let pn: u32 = 1;
        let pn_len = 2usize;
        let payload_len = pn_len + frames.len() + 16;
        let mut header = vec![0xc0 | ((pn_len as u8) - 1)];
        header.extend_from_slice(&1u32.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        header.push(0); // token len
        header.push(0x40 | ((payload_len >> 8) as u8));
        header.push((payload_len & 0xff) as u8);
        let pn_offset = header.len();
        header.extend_from_slice(&pn.to_be_bytes()[4 - pn_len..]);

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        for (i, b) in (pn as u64).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= *b;
        }
        let mut tag = [0u8; 16];
        let ct = boring::symm::encrypt_aead(
            boring::symm::Cipher::aes_128_gcm(),
            &key,
            Some(&nonce),
            &header,
            &frames,
            &mut tag,
        )
        .unwrap();
        let mut pkt = header;
        pkt.extend_from_slice(&ct);
        pkt.extend_from_slice(&tag);

        let mut crypter = boring::symm::Crypter::new(
            boring::symm::Cipher::aes_128_ecb(),
            boring::symm::Mode::Encrypt,
            &hp,
            None,
        )
        .unwrap();
        crypter.pad(false);
        let mut mask = [0u8; 32];
        let n = crypter
            .update(&pkt[pn_offset + 4..pn_offset + 20], &mut mask)
            .unwrap();
        let _ = crypter.finalize(&mut mask[n..]).unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    fn build_dns_query(name: &str, edns_max_payload: Option<u16>) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x1234)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::TXT));
        if let Some(size) = edns_max_payload {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            msg.set_edns(edns);
        }
        msg.to_vec().unwrap()
    }

    fn build_large_dns_reply(query: &[u8], txt_records: usize, include_opt: bool) -> Vec<u8> {
        let req = Message::from_vec(query).unwrap();
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        for q in req.queries() {
            resp.add_query(q.clone());
        }
        let qname = req.queries()[0].name().clone();
        for i in 0..txt_records {
            let text = format!("record-{i:02}-{}", "x".repeat(80));
            resp.add_answer(Record::from_rdata(
                qname.clone(),
                60,
                RData::TXT(TXT::new(vec![text])),
            ));
        }
        if include_opt {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            resp.set_edns(edns);
        }
        resp.to_vec().unwrap()
    }

    #[test]
    fn dns_udp_limit_truncates_with_tc_respecting_512b_and_edns0() {
        let plain_q = build_dns_query("big.example.test.", None);
        let reply_900 = build_large_dns_reply(&plain_q, 9, false);
        assert!(reply_900.len() > 512 && reply_900.len() < 1200);

        // No EDNS0 -> 512B limit -> truncated with TC=1 and cleared answers.
        let truncated = enforce_dns_udp_limit(&plain_q, reply_900.clone());
        assert!(truncated.len() <= 512, "len={}", truncated.len());
        let parsed = Message::from_vec(&truncated).unwrap();
        assert!(parsed.truncated());
        assert!(parsed.answers().is_empty());
        assert!(parsed.name_servers().is_empty());
        assert!(parsed.additionals().is_empty());
        assert_eq!(parsed.queries().len(), 1);

        // EDNS0 1232B -> 900B reply passes untouched without TC.
        let edns_q = build_dns_query("big.example.test.", Some(1232));
        let edns_reply_900 = build_large_dns_reply(&edns_q, 9, true);
        assert!(edns_reply_900.len() > 512 && edns_reply_900.len() <= 1232);
        let untouched = enforce_dns_udp_limit(&edns_q, edns_reply_900.clone());
        assert_eq!(untouched, edns_reply_900);
        let parsed_ok = Message::from_vec(&untouched).unwrap();
        assert!(!parsed_ok.truncated());
        assert_eq!(parsed_ok.answers().len(), 9);

        // EDNS0 1232B -> 1500B reply is truncated with TC=1 while preserving OPT.
        let edns_reply_1500 = build_large_dns_reply(&edns_q, 16, true);
        assert!(edns_reply_1500.len() > 1232);
        let truncated_edns = enforce_dns_udp_limit(&edns_q, edns_reply_1500);
        assert!(truncated_edns.len() <= 1232);
        let parsed_edns = Message::from_vec(&truncated_edns).unwrap();
        assert!(parsed_edns.truncated());
        assert!(parsed_edns.answers().is_empty());
        assert!(parsed_edns.extensions().is_some());
    }

    #[tokio::test]
    async fn dns_udp_listener_truncates_oversized_response_end_to_end() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let req = &buf[..n];
                let has_edns = Message::from_vec(req)
                    .ok()
                    .is_some_and(|m| m.extensions().is_some());
                let reply = build_large_dns_reply(req, 9, has_edns);
                let _ = upstream.send_to(&reply, from).await;
            }
        });

        let yaml = format!(
            "dns:\n  enable: true\n  nameserver:\n  - {}\n",
            upstream_addr
        );
        let core = direct_core(&yaml);
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let server_core = core.clone();
        tokio::spawn(async move {
            dns_udp(server_core, dns_sock).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 4096];

        // 1) Plain UDP query (512B cap) -> TC=1 truncated response
        let plain_q = build_dns_query("oversized.example.test.", None);
        client.send_to(&plain_q, dns_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n <= 512);
        let msg = Message::from_vec(&buf[..n]).unwrap();
        assert!(msg.truncated());
        assert!(msg.answers().is_empty());

        // 2) EDNS0 1232B query -> full ~900B response without TC
        let edns_q = build_dns_query("oversized.example.test.", Some(1232));
        client.send_to(&edns_q, dns_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 512 && n <= 1232);
        let msg = Message::from_vec(&buf[..n]).unwrap();
        assert!(!msg.truncated());
        assert_eq!(msg.answers().len(), 9);

        core.stop.cancel();
    }

    #[tokio::test]
    async fn mixed_port_supports_socks4_ipv4_and_socks4a_domain() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let core = direct_core("hosts:\n  socks4a.local: 127.0.0.1\nrules:\n- MATCH,DIRECT\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = listener.local_addr().unwrap();
        let server_core = core.clone();
        tokio::spawn(async move {
            serve(server_core, listener, Kind::Mixed).await;
        });

        // 1. SOCKS4 (IPv4 127.0.0.1)
        let mut c4 = TcpStream::connect(mixed_addr).await.unwrap();
        let mut req4 = vec![0x04, 0x01];
        req4.extend_from_slice(&echo_addr.port().to_be_bytes());
        req4.extend_from_slice(&[127, 0, 0, 1]);
        req4.extend_from_slice(b"alice\0");
        c4.write_all(&req4).await.unwrap();
        let mut resp4 = [0u8; 8];
        c4.read_exact(&mut resp4).await.unwrap();
        assert_eq!(resp4[0], 0x00);
        assert_eq!(resp4[1], 0x5A);
        assert_eq!(&resp4[2..4], &echo_addr.port().to_be_bytes());
        assert_eq!(&resp4[4..8], &[127, 0, 0, 1]);
        c4.write_all(b"ping-v4").await.unwrap();
        let mut echoed = [0u8; 7];
        c4.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-v4");
        drop(c4);

        // 2. SOCKS4a (IP 0.0.0.1 + null-terminated domain `socks4a.local`)
        let mut c4a = TcpStream::connect(mixed_addr).await.unwrap();
        let mut req4a = vec![0x04, 0x01];
        req4a.extend_from_slice(&echo_addr.port().to_be_bytes());
        req4a.extend_from_slice(&[0, 0, 0, 1]);
        req4a.extend_from_slice(b"\0"); // empty userid
        req4a.extend_from_slice(b"socks4a.local\0");
        c4a.write_all(&req4a).await.unwrap();
        let mut resp4a = [0u8; 8];
        c4a.read_exact(&mut resp4a).await.unwrap();
        assert_eq!(resp4a[0], 0x00);
        assert_eq!(resp4a[1], 0x5A);
        c4a.write_all(b"ping-4a").await.unwrap();
        let mut echoed4a = [0u8; 7];
        c4a.read_exact(&mut echoed4a).await.unwrap();
        assert_eq!(&echoed4a, b"ping-4a");
        drop(c4a);

        // 3. Unsupported command (BIND = 0x02) -> 0x00 0x5B rejected
        let mut bad = TcpStream::connect(mixed_addr).await.unwrap();
        let mut req_bad = vec![0x04, 0x02];
        req_bad.extend_from_slice(&echo_addr.port().to_be_bytes());
        req_bad.extend_from_slice(&[127, 0, 0, 1]);
        req_bad.push(0);
        bad.write_all(&req_bad).await.unwrap();
        let mut resp_bad = [0u8; 8];
        bad.read_exact(&mut resp_bad).await.unwrap();
        assert_eq!(resp_bad[0], 0x00);
        assert_eq!(resp_bad[1], 0x5B);

        core.stop.cancel();
    }

    #[tokio::test]
    async fn dns_tcp_idle_timeout_resets_per_query_and_guards_reply_length() {
        // 1. Frame length guard rejects responses exceeding u16::MAX instead of truncating.
        assert_eq!(
            dns_tcp_frame_len(&vec![0u8; u16::MAX as usize]).unwrap(),
            u16::MAX
        );
        assert!(dns_tcp_frame_len(&vec![0u8; u16::MAX as usize + 1]).is_err());

        // 2. Per-query idle timeout resets between queries on a persistent DNS-over-TCP connection.
        let core = direct_core("hosts:\n  keep.test: 192.0.2.55\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let idle = Duration::from_millis(120);
        let server_core = core.clone();
        let srv = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            serve_dns_tcp_stream(server_core, stream, peer, idle).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut msg = Message::new();
        msg.set_id(0x1234)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_str("keep.test.").unwrap(),
            RecordType::A,
        ));
        let q = msg.to_vec().unwrap();
        // Send 3 queries spaced 60ms apart (~180ms total > 120ms idle timeout): all must succeed.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            client.write_u16(q.len() as u16).await.unwrap();
            client.write_all(&q).await.unwrap();
            let resp_len = client.read_u16().await.unwrap() as usize;
            let mut resp = vec![0u8; resp_len];
            client.read_exact(&mut resp).await.unwrap();
            let parsed = Message::from_vec(&resp).unwrap();
            assert_eq!(parsed.id(), 0x1234);
        }

        // Now go idle past 120ms: server must close the connection cleanly.
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("idle DNS TCP connection should time out")
            .unwrap();
        core.stop.cancel();
    }
}
