//! DERP relay client: an HTTP-upgraded TLS connection carrying packets
//! addressed by node public key.
use crate::{
    Dialer, http1,
    key::{Private, Public},
    tailcfg::DerpNode,
};
use anyhow::{Context, Result, bail, ensure};
use crypto_box::{
    SalsaBox,
    aead::{Aead, AeadCore},
};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

const MAGIC: &[u8] = "DERP🔑".as_bytes();
const SERVER_KEY: u8 = 0x01;
const CLIENT_INFO: u8 = 0x02;
const SERVER_INFO: u8 = 0x03;
const SEND_PACKET: u8 = 0x04;
const RECV_PACKET: u8 = 0x05;
const KEEP_ALIVE: u8 = 0x06;
const NOTE_PREFERRED: u8 = 0x07;
const PEER_GONE: u8 = 0x08;
const PING: u8 = 0x12;
const PONG: u8 = 0x13;
const HEALTH: u8 = 0x14;
const RESTARTING: u8 = 0x15;
const MAX_PACKET: usize = 64 << 10;
/// Servers send a keepalive every 60 s; silence well past that is a dead link.
const READ_TIMEOUT: Duration = Duration::from_secs(130);

/// A packet relayed from `source`.
pub type Inbound = mpsc::Sender<(Public, Vec<u8>)>;

/// Sends through an established DERP connection; dropping it closes the link.
#[derive(Clone)]
pub struct Link {
    tx: mpsc::Sender<Frame>,
}
enum Frame {
    Send(Public, Vec<u8>),
    Pong([u8; 8]),
    NotePreferred(bool),
}
impl Link {
    /// Queues a packet; drops it when the connection is congested or gone,
    /// as a network would. WireGuard retransmits.
    pub fn send(&self, to: Public, packet: Vec<u8>) -> bool {
        self.tx.try_send(Frame::Send(to, packet)).is_ok()
    }
    /// Tells the DERP server whether this region is currently our home region.
    pub fn note_preferred(&self, preferred: bool) -> bool {
        self.tx.try_send(Frame::NotePreferred(preferred)).is_ok()
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
    pub async fn closed(&self) {
        self.tx.closed().await;
    }
}

/// NaCl box (curve25519-xsalsa20-poly1305): nonce || tag || ciphertext.
pub fn seal(ours: &Private, theirs: &Public, message: &[u8]) -> Vec<u8> {
    let secret = crypto_box::SecretKey::from(ours.0.to_bytes());
    let public = crypto_box::PublicKey::from(theirs.0);
    let sealed = SalsaBox::new(&public, &secret);
    let nonce = SalsaBox::generate_nonce(&mut rand::rngs::OsRng);
    let mut out = nonce.to_vec();
    out.extend(sealed.encrypt(&nonce, message).expect("naclbox seal"));
    out
}
pub fn open(ours: &Private, theirs: &Public, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 24 + 16 {
        return None;
    }
    let secret = crypto_box::SecretKey::from(ours.0.to_bytes());
    let public = crypto_box::PublicKey::from(theirs.0);
    SalsaBox::new(&public, &secret)
        .decrypt(sealed[..24].into(), &sealed[24..])
        .ok()
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    pending: &mut Vec<u8>,
) -> Result<(u8, Vec<u8>)> {
    loop {
        if pending.len() >= 5 {
            let len = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
            ensure!(len <= MAX_PACKET + 1024, "DERP frame too large");
            if pending.len() >= 5 + len {
                let kind = pending[0];
                let payload = pending[5..5 + len].to_vec();
                pending.drain(..5 + len);
                return Ok((kind, payload));
            }
        }
        let mut buf = [0u8; 16 * 1024];
        let n = tokio::time::timeout(READ_TIMEOUT, reader.read(&mut buf))
            .await
            .context("DERP connection idle")??;
        ensure!(n > 0, "DERP connection closed");
        pending.extend_from_slice(&buf[..n]);
    }
}

/// Connects to `node`, logs in with `key` and relays packets addressed to us
/// into `inbound` until the connection fails. `home` tells the server this is
/// the region peers use to reach us.
pub async fn connect(
    dialer: &dyn Dialer,
    node: &DerpNode,
    key: &Private,
    home: bool,
    inbound: Inbound,
) -> Result<Link> {
    let port = if node.derp_port == 0 {
        443
    } else {
        node.derp_port
    };
    let host_header = if port == 443 {
        node.host_name.clone()
    } else if node.host_name.contains(':') && !node.host_name.starts_with('[') {
        format!("[{}]:{port}", node.host_name)
    } else {
        format!("{}:{port}", node.host_name)
    };
    let mut stream = dialer.connect_tls(&node.host_name, port).await?;
    let response = http1::request(
        &mut stream,
        "GET",
        &host_header,
        "/derp",
        &[("Upgrade", "DERP"), ("Connection", "Upgrade")],
    )
    .await?;
    if response.status != 101 {
        bail!(
            "DERP {} refused the upgrade: HTTP {}",
            node.host_name,
            response.status
        );
    }
    let mut pending = response.rest;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (kind, payload) = read_frame(&mut reader, &mut pending).await?;
    ensure!(
        kind == SERVER_KEY && payload.len() >= 40 && payload.starts_with(MAGIC),
        "invalid DERP server greeting"
    );
    let server = Public(payload[8..40].try_into().unwrap());
    let info = serde_json::json!({"version": 2, "CanAckPings": true});
    let mut hello = key.public().0.to_vec();
    hello.extend(seal(key, &server, info.to_string().as_bytes()));
    writer.write_all(&frame(CLIENT_INFO, &hello)).await?;
    let (kind, payload) = read_frame(&mut reader, &mut pending).await?;
    ensure!(kind == SERVER_INFO, "DERP login failed (frame {kind:#x})");
    ensure!(
        open(key, &server, &payload).is_some(),
        "DERP server info not authentic"
    );
    if home {
        writer.write_all(&frame(NOTE_PREFERRED, &[1])).await?;
    }
    writer.flush().await?;
    let (tx, mut rx) = mpsc::channel::<Frame>(512);
    let name = node.host_name.clone();
    // Weak: a strong sender here would keep the writer waiting after the
    // router dropped the Link, so neither task (nor the connection) ended.
    let pong = tx.downgrade();
    let closed = CancellationToken::new();
    let reader_closed = closed.clone();
    let reader_task = tokio::spawn(async move {
        let result: Result<()> = async {
            loop {
                let (kind, payload) = read_frame(&mut reader, &mut pending).await?;
                match kind {
                    RECV_PACKET if payload.len() >= 32 => {
                        let source = Public(payload[..32].try_into().unwrap());
                        if inbound
                            .send((source, payload[32..].to_vec()))
                            .await
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                    PING if payload.len() == 8 => {
                        let Some(pong) = pong.upgrade() else {
                            return Ok(());
                        };
                        let _ = pong.try_send(Frame::Pong(payload[..8].try_into().unwrap()));
                    }
                    RESTARTING => bail!("DERP server restarting"),
                    KEEP_ALIVE | PEER_GONE | PONG | HEALTH => {}
                    _ => {}
                }
            }
        }
        .await;
        if let Err(error) = result {
            tracing::debug!(server = %name, error = %format!("{error:#}"), "DERP read ended");
        }
        reader_closed.cancel();
    });
    let name = node.host_name.clone();
    tokio::spawn(async move {
        let encode = |item: Frame| match item {
            Frame::Send(to, packet) => {
                let mut payload = to.0.to_vec();
                payload.extend_from_slice(&packet);
                frame(SEND_PACKET, &payload)
            }
            Frame::Pong(data) => frame(PONG, &data),
            Frame::NotePreferred(preferred) => frame(NOTE_PREFERRED, &[u8::from(preferred)]),
        };
        let result: Result<()> = async {
            loop {
                let item = tokio::select! {
                    biased;
                    _ = closed.cancelled() => break,
                    item = rx.recv() => match item {
                        Some(item) => item,
                        None => break,
                    },
                };
                writer.write_all(&encode(item)).await?;
                // Batch whatever is already queued into one TLS write,
                // preserving both Send and Pong frames.
                while let Ok(item) = rx.try_recv() {
                    writer.write_all(&encode(item)).await?;
                }
                writer.flush().await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::debug!(server = %name, error = %format!("{error:#}"), "DERP write ended");
        }
        drop(rx);
        reader_task.abort();
    });
    Ok(Link { tx })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clyntis_protocol::BoxStream;
    use std::sync::Mutex;

    /// Hands out one end of an in-memory stream as the "TLS" connection.
    struct Pipe(Mutex<Option<tokio::io::DuplexStream>>);
    #[async_trait::async_trait]
    impl Dialer for Pipe {
        async fn connect_tcp(&self, _: &str, _: u16) -> Result<BoxStream> {
            bail!("unused")
        }
        async fn connect_tls(&self, _: &str, _: u16) -> Result<BoxStream> {
            Ok(Box::new(
                self.0.lock().unwrap().take().context("one connection")?,
            ))
        }
        async fn resolve(&self, _: &str) -> Result<Vec<std::net::IpAddr>> {
            Ok(vec![])
        }
        async fn bind_udp(&self) -> Result<tokio::net::UdpSocket> {
            bail!("unused")
        }
        async fn local_ipv4(&self) -> Option<std::net::IpAddr> {
            None
        }
    }

    /// Dropping the last `Link` must close the connection: the iOS tunnel
    /// replaces its DERP links on every network change (several a minute
    /// while the path flaps), and each one left open leaked its TLS
    /// connection and tasks, since the server's keepalives kept it alive.
    #[tokio::test]
    async fn dropping_the_link_closes_the_connection() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let dialer = Pipe(Mutex::new(Some(client)));
        let server_key = Private::generate();
        let serve = async {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
                .await
                .unwrap();
            let mut greeting = MAGIC.to_vec();
            greeting.extend_from_slice(&server_key.public().0);
            server
                .write_all(&frame(SERVER_KEY, &greeting))
                .await
                .unwrap();
            let mut pending = Vec::new();
            let (kind, hello) = read_frame(&mut server, &mut pending).await.unwrap();
            assert_eq!(kind, CLIENT_INFO);
            let client = Public(hello[..32].try_into().unwrap());
            let info = seal(&server_key, &client, b"{}");
            server.write_all(&frame(SERVER_INFO, &info)).await.unwrap();
            pending
        };
        let (inbound, _inbound_rx) = mpsc::channel(8);
        let node = DerpNode {
            host_name: "derp.test".into(),
            ..Default::default()
        };
        let client_key = Private::generate();
        let (link, mut pending) =
            tokio::join!(connect(&dialer, &node, &client_key, true, inbound), serve);
        let link = link.unwrap();
        // The reader answers pings through the writer.
        server.write_all(&frame(PING, b"12345678")).await.unwrap();
        let (kind, payload) = loop {
            let (kind, payload) = read_frame(&mut server, &mut pending).await.unwrap();
            if kind != NOTE_PREFERRED {
                break (kind, payload);
            }
        };
        assert_eq!((kind, payload.as_slice()), (PONG, &b"12345678"[..]));
        drop(link);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), server.read_to_end(&mut rest))
            .await
            .expect("the DERP connection stayed open after its Link was dropped")
            .unwrap();
    }

    #[test]
    fn naclbox_round_trips_and_rejects_other_keys() {
        let a = Private::generate();
        let b = Private::generate();
        let sealed = seal(&a, &b.public(), b"hello");
        assert_eq!(sealed.len(), 24 + 16 + 5);
        assert_eq!(open(&b, &a.public(), &sealed).unwrap(), b"hello");
        assert!(open(&b, &Private::generate().public(), &sealed).is_none());
    }

    #[test]
    fn frames_have_a_big_endian_length() {
        assert_eq!(frame(SEND_PACKET, b"ab"), [4, 0, 0, 0, 2, b'a', b'b']);
    }

    async fn mock_handshake(
        mut server: tokio::io::DuplexStream,
    ) -> (tokio::io::DuplexStream, Vec<u8>) {
        let server_key = Private::generate();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            server.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        server
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
        let mut greeting = MAGIC.to_vec();
        greeting.extend_from_slice(&server_key.public().0);
        server
            .write_all(&frame(SERVER_KEY, &greeting))
            .await
            .unwrap();
        let mut pending = Vec::new();
        let (kind, hello) = read_frame(&mut server, &mut pending).await.unwrap();
        assert_eq!(kind, CLIENT_INFO);
        let client = Public(hello[..32].try_into().unwrap());
        let info = seal(&server_key, &client, b"{}");
        server.write_all(&frame(SERVER_INFO, &info)).await.unwrap();
        (server, pending)
    }

    #[tokio::test]
    async fn reader_exit_on_restarting_or_eof_closes_link() {
        for send_restarting in [true, false] {
            let (client, server) = tokio::io::duplex(1 << 20);
            let dialer = Pipe(Mutex::new(Some(client)));
            let (inbound, _inbound_rx) = mpsc::channel(8);
            let node = DerpNode {
                host_name: "derp.test".into(),
                ..Default::default()
            };
            let client_key = Private::generate();
            let (link, (mut server, _pending)) = tokio::join!(
                connect(&dialer, &node, &client_key, true, inbound),
                mock_handshake(server)
            );
            let link = link.unwrap();
            assert!(!link.is_closed());
            if send_restarting {
                server
                    .write_all(&frame(RESTARTING, &[0, 0, 0, 100, 0, 0, 0, 200]))
                    .await
                    .unwrap();
            } else {
                drop(server);
            }
            tokio::time::timeout(Duration::from_secs(2), link.closed())
                .await
                .expect("Link stayed open (zombie) after reader_task exited");
            assert!(link.is_closed());
            assert!(!link.send(Public([1; 32]), b"after".to_vec()));
        }
    }

    #[tokio::test]
    async fn writer_batching_preserves_pong_frames() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let dialer = Pipe(Mutex::new(Some(client)));
        let (inbound, _inbound_rx) = mpsc::channel(8);
        let node = DerpNode {
            host_name: "derp.test".into(),
            ..Default::default()
        };
        let client_key = Private::generate();
        let (link, (mut server, mut pending)) = tokio::join!(
            connect(&dialer, &node, &client_key, false, inbound),
            mock_handshake(server)
        );
        let link = link.unwrap();
        // Queue a burst of Send frames and interleave server PINGs so the
        // writer's `try_recv` batching loop pulls both Send and Pong items.
        let peer = Public([7; 32]);
        for i in 0..16u8 {
            assert!(link.send(peer, vec![i; 64]));
        }
        server.write_all(&frame(PING, b"pong-001")).await.unwrap();
        for i in 16..32u8 {
            assert!(link.send(peer, vec![i; 64]));
        }
        server.write_all(&frame(PING, b"pong-002")).await.unwrap();
        for i in 32..48u8 {
            assert!(link.send(peer, vec![i; 64]));
        }

        let mut pongs = Vec::new();
        let mut sends = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while pongs.len() < 2 || sends < 48 {
            let (kind, payload) =
                tokio::time::timeout_at(deadline, read_frame(&mut server, &mut pending))
                    .await
                    .expect("timed out waiting for batched Send + Pong frames")
                    .unwrap();
            match kind {
                PONG => pongs.push(payload),
                SEND_PACKET => sends += 1,
                _ => {}
            }
        }
        assert_eq!(sends, 48);
        assert_eq!(pongs, vec![b"pong-001".to_vec(), b"pong-002".to_vec()]);
        drop(link);
    }

    #[tokio::test]
    async fn preserves_non_default_port_in_host_header_and_sends_note_preferred_zero() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let dialer = Pipe(Mutex::new(Some(client)));
        let (inbound, _inbound_rx) = mpsc::channel(8);
        let node = DerpNode {
            host_name: "derp.headscale.test".into(),
            derp_port: 8443,
            ..Default::default()
        };
        let client_key = Private::generate();

        let serve = async {
            let server_key = Private::generate();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            assert!(
                text.contains("Host: derp.headscale.test:8443\r\n"),
                "expected non-default port in Host header, got: {text}"
            );
            server
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            let mut greeting = MAGIC.to_vec();
            greeting.extend_from_slice(&server_key.public().0);
            server
                .write_all(&frame(SERVER_KEY, &greeting))
                .await
                .unwrap();
            let mut pending = Vec::new();
            let (kind, hello) = read_frame(&mut server, &mut pending).await.unwrap();
            assert_eq!(kind, CLIENT_INFO);
            let client = Public(hello[..32].try_into().unwrap());
            let info = seal(&server_key, &client, b"{}");
            server.write_all(&frame(SERVER_INFO, &info)).await.unwrap();
            (server, pending)
        };

        let (link, (mut server, mut pending)) =
            tokio::join!(connect(&dialer, &node, &client_key, true, inbound), serve);
        let link = link.unwrap();
        let (kind, payload) = read_frame(&mut server, &mut pending).await.unwrap();
        assert_eq!((kind, payload), (NOTE_PREFERRED, vec![1]));

        assert!(link.note_preferred(false));
        let (kind, payload) = read_frame(&mut server, &mut pending).await.unwrap();
        assert_eq!((kind, payload), (NOTE_PREFERRED, vec![0]));
        drop(link);
    }
}
