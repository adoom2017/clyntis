//! Tailscale's control transport ("controlbase"): Noise_IK_25519_ChaChaPoly_BLAKE2s
//! with the machine key as the client static key, then length-prefixed records.
//! Unlike the Noise spec, transport nonces are big-endian.
use crate::key::{Private, Public};
use anyhow::{Context, Result, bail, ensure};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use clyntis_protocol::BoxStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::oneshot,
};

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_RECORD: u8 = 4;
const MAX_MESSAGE: usize = 4096;
const TAG: usize = 16;
const MAX_PLAINTEXT: usize = MAX_MESSAGE - 3 - TAG;
const MAX_ERROR_TEXT: usize = 512;
pub const RESPONSE_LEN: usize = 51;
/// Prefix of the optional JSON message the server sends before HTTP/2.
const EARLY_PAYLOAD_MAGIC: &[u8] = b"\xff\xff\xffTS";

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, non-null mutable reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct ZeroizingKey([u8; 32]);
impl std::ops::Deref for ZeroizingKey {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ZeroizingBuf(Vec<u8>);
impl std::ops::Deref for ZeroizingBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ZeroizingBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct Symmetric {
    h: [u8; 32],
    ck: [u8; 32],
}
impl Drop for Symmetric {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.h);
        zeroize_bytes(&mut self.ck);
    }
}
impl Symmetric {
    fn new() -> Self {
        let h: [u8; 32] = Blake2s256::digest(PROTOCOL_NAME).into();
        Self { h, ck: h }
    }
    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Blake2s256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }
    /// HKDF(ck, DH) -> (ck, k), as in Noise's MixKey.
    fn mix_dh(&mut self, private: &Private, public: &Public) -> Result<ZeroizingKey> {
        let mut shared = private.dh(public)?;
        let (_, hkdf) = hkdf::SimpleHkdf::<Blake2s256>::extract(Some(&self.ck), &shared);
        zeroize_bytes(&mut shared);
        let mut out = [0u8; 64];
        let expanded = hkdf
            .expand(&[], &mut out)
            .map_err(|_| anyhow::anyhow!("HKDF"));
        if let Err(err) = expanded {
            zeroize_bytes(&mut out);
            return Err(err);
        }
        self.ck.copy_from_slice(&out[..32]);
        let key: [u8; 32] = out[32..].try_into().unwrap();
        zeroize_bytes(&mut out);
        Ok(ZeroizingKey(key))
    }
    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(key.into());
        let out = cipher
            .encrypt(
                &[0u8; 12].into(),
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .expect("ChaCha20Poly1305 seal");
        self.mix_hash(&out);
        out
    }
    fn decrypt_and_hash(&mut self, key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(key.into());
        let out = cipher
            .decrypt(
                &[0u8; 12].into(),
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|_| anyhow::anyhow!("control handshake authentication failed"))?;
        self.mix_hash(ciphertext);
        Ok(out)
    }
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let (_, hkdf) = hkdf::SimpleHkdf::<Blake2s256>::extract(Some(&self.ck), &[]);
        let mut out = [0u8; 64];
        hkdf.expand(&[], &mut out).expect("HKDF length");
        let tx = out[..32].try_into().unwrap();
        let rx = out[32..].try_into().unwrap();
        zeroize_bytes(&mut out);
        (tx, rx)
    }
}

fn prologue(version: u16) -> Vec<u8> {
    format!("Tailscale Control Protocol v{version}").into_bytes()
}

/// The client half of a handshake whose initiation has been sent.
pub struct Pending {
    state: Symmetric,
    machine: Private,
    ephemeral: Private,
}

/// Builds the 101-byte initiation (sent in the `X-Tailscale-Handshake` header).
pub fn initiate(machine: &Private, control: &Public, version: u16) -> Result<(Vec<u8>, Pending)> {
    let mut state = Symmetric::new();
    state.mix_hash(&prologue(version));
    state.mix_hash(&control.0);
    let ephemeral = Private::generate();
    let ephemeral_public = ephemeral.public();
    let mut message = Vec::with_capacity(101);
    message.extend_from_slice(&version.to_be_bytes());
    message.push(MSG_INITIATION);
    message.extend_from_slice(&96u16.to_be_bytes());
    message.extend_from_slice(&ephemeral_public.0);
    state.mix_hash(&ephemeral_public.0);
    let key = state.mix_dh(&ephemeral, control)?;
    let sealed_static = state.encrypt_and_hash(&key, &machine.public().0);
    message.extend_from_slice(&sealed_static);
    let key = state.mix_dh(machine, control)?;
    message.extend_from_slice(&state.encrypt_and_hash(&key, &[]));
    debug_assert_eq!(message.len(), 101);
    Ok((
        message,
        Pending {
            state,
            machine: machine.clone(),
            ephemeral,
        },
    ))
}

/// Transport keys after a completed handshake.
pub struct Ciphers {
    tx: [u8; 32],
    rx: [u8; 32],
}
impl Drop for Ciphers {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tx);
        zeroize_bytes(&mut self.rx);
    }
}

impl Pending {
    /// Completes the handshake with the server's response message.
    pub fn finish(mut self, response: &[u8]) -> Result<Ciphers> {
        ensure!(response.len() >= 3, "short control handshake response");
        if response[0] == MSG_ERROR {
            let len = u16::from_be_bytes([response[1], response[2]]) as usize;
            let end = (3 + len.min(MAX_ERROR_TEXT)).min(response.len());
            let text = String::from_utf8_lossy(&response[3..end]);
            bail!("control server refused the handshake: {text}");
        }
        ensure!(
            response.len() == RESPONSE_LEN
                && response[0] == MSG_RESPONSE
                && u16::from_be_bytes([response[1], response[2]]) == 48,
            "invalid control handshake response"
        );
        let server_ephemeral = Public(response[3..35].try_into().unwrap());
        self.state.mix_hash(&server_ephemeral.0);
        self.state.mix_dh(&self.ephemeral, &server_ephemeral)?;
        let key = self.state.mix_dh(&self.machine, &server_ephemeral)?;
        self.state.decrypt_and_hash(&key, &response[35..])?;
        let (tx, rx) = self.state.split();
        Ok(Ciphers { tx, rx })
    }
}

struct Nonce(u64);
impl Nonce {
    fn next(&mut self) -> Result<[u8; 12]> {
        ensure!(self.0 != u64::MAX, "control transport nonces exhausted");
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.0.to_be_bytes());
        self.0 += 1;
        Ok(nonce)
    }
}

/// Runs the record layer over `stream` (with `leftover` bytes already read
/// after the handshake) and returns a plaintext pipe immediately (without
/// blocking for server bytes, so RFC 9113 client-first HTTP/2 servers never
/// deadlock), plus a oneshot for the optional early JSON payload.
pub async fn transport(
    stream: BoxStream,
    leftover: Vec<u8>,
    ciphers: Ciphers,
) -> Result<(DuplexStream, oneshot::Receiver<Option<serde_json::Value>>)> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let rx = ChaCha20Poly1305::new((&ciphers.rx).into());
    let tx = ChaCha20Poly1305::new((&ciphers.tx).into());
    drop(ciphers);
    let (early_tx, early_rx) = oneshot::channel();
    let (local, remote) = tokio::io::duplex(256 * 1024);
    let (mut pipe_read, mut pipe_write) = tokio::io::split(remote);
    tokio::spawn(async move {
        let mut rx_nonce = Nonce(0);
        let mut pending = leftover;
        let mut early_tx = Some(early_tx);
        async fn record(
            reader: &mut (impl AsyncReadExt + Unpin),
            pending: &mut Vec<u8>,
            rx: &ChaCha20Poly1305,
            nonce: &mut Nonce,
        ) -> Result<Option<Vec<u8>>> {
            loop {
                if pending.len() >= 3 {
                    ensure!(
                        pending[0] == MSG_RECORD,
                        "unexpected control record type {}",
                        pending[0]
                    );
                    let len = u16::from_be_bytes([pending[1], pending[2]]) as usize;
                    ensure!(3 + len <= MAX_MESSAGE, "control record too large");
                    if pending.len() >= 3 + len {
                        let plain = rx
                            .decrypt(&nonce.next()?.into(), &pending[3..3 + len])
                            .map_err(|_| anyhow::anyhow!("control record authentication failed"))?;
                        pending.drain(..3 + len);
                        return Ok(Some(plain));
                    }
                }
                let mut buf = [0u8; MAX_MESSAGE];
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    return Ok(None);
                }
                pending.extend_from_slice(&buf[..n]);
            }
        }
        let result: Result<()> = async {
            // Inspect the leading plaintext bytes for Tailscale's optional
            // early payload header (`\xff\xff\xffTS` + 4-byte length). Because
            // this runs in the background task after returning `local`, the
            // client's HTTP/2 preface is sent immediately and never deadlocks
            // against RFC 9113 client-first HTTP/2 servers.
            let mut plain = Vec::new();
            let mut header_checked = false;
            while !header_checked {
                let Some(data) = record(&mut reader, &mut pending, &rx, &mut rx_nonce).await?
                else {
                    if let Some(tx) = early_tx.take() {
                        let _ = tx.send(None);
                    }
                    return Ok(());
                };
                plain.extend_from_slice(&data);
                let prefix_len = plain.len().min(EARLY_PAYLOAD_MAGIC.len());
                if plain[..prefix_len] != EARLY_PAYLOAD_MAGIC[..prefix_len] {
                    if let Some(tx) = early_tx.take() {
                        let _ = tx.send(None);
                    }
                    header_checked = true;
                } else if plain.len() >= 9 {
                    let len = u32::from_be_bytes(plain[5..9].try_into().unwrap()) as usize;
                    ensure!(len <= 10 << 20, "invalid early payload length");
                    while plain.len() < 9 + len {
                        let data = record(&mut reader, &mut pending, &rx, &mut rx_nonce)
                            .await?
                            .context("control connection closed in the early payload")?;
                        plain.extend_from_slice(&data);
                    }
                    let early = serde_json::from_slice(&plain[9..9 + len])?;
                    if let Some(tx) = early_tx.take() {
                        let _ = tx.send(Some(early));
                    }
                    plain.drain(..9 + len);
                    header_checked = true;
                }
            }
            if !plain.is_empty() {
                pipe_write.write_all(&plain).await?;
            }
            while let Some(data) = record(&mut reader, &mut pending, &rx, &mut rx_nonce).await? {
                pipe_write.write_all(&data).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::debug!(error = %format!("{error:#}"), "Tailscale control read ended");
        }
        let _ = pipe_write.shutdown().await;
    });
    tokio::spawn(async move {
        let mut tx_nonce = Nonce(0);
        let mut buf = ZeroizingBuf(vec![0u8; MAX_PLAINTEXT]);
        let result: Result<()> = async {
            loop {
                let n = pipe_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let sealed = tx
                    .encrypt(&tx_nonce.next()?.into(), &buf[..n])
                    .map_err(|_| anyhow::anyhow!("control record seal"))?;
                let mut out = Vec::with_capacity(3 + sealed.len());
                out.push(MSG_RECORD);
                out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                out.extend_from_slice(&sealed);
                writer.write_all(&out).await?;
                writer.flush().await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::debug!(error = %format!("{error:#}"), "Tailscale control write ended");
        }
        let _ = writer.shutdown().await;
    });
    Ok((local, early_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server side of the handshake, mirroring controlbase.Server.
    fn respond(control: &Private, init: &[u8], version: u16) -> (Vec<u8>, Ciphers, Public) {
        let mut state = Symmetric::new();
        assert_eq!(u16::from_be_bytes([init[0], init[1]]), version);
        state.mix_hash(&prologue(version));
        state.mix_hash(&control.public().0);
        let ephemeral = Public(init[5..37].try_into().unwrap());
        state.mix_hash(&ephemeral.0);
        let key = state.mix_dh(control, &ephemeral).unwrap();
        let machine = Public(
            state
                .decrypt_and_hash(&key, &init[37..85])
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let key = state.mix_dh(control, &machine).unwrap();
        state.decrypt_and_hash(&key, &init[85..]).unwrap();
        let server_ephemeral = Private::generate();
        let mut out = vec![MSG_RESPONSE, 0, 48];
        out.extend_from_slice(&server_ephemeral.public().0);
        state.mix_hash(&server_ephemeral.public().0);
        state.mix_dh(&server_ephemeral, &ephemeral).unwrap();
        let key = state.mix_dh(&server_ephemeral, &machine).unwrap();
        out.extend_from_slice(&state.encrypt_and_hash(&key, &[]));
        let (c1, c2) = state.split();
        (out, Ciphers { tx: c2, rx: c1 }, machine)
    }

    #[test]
    fn handshake_agrees_on_keys_and_authenticates_the_machine() {
        let control = Private::generate();
        let machine = Private::generate();
        let (init, pending) = initiate(&machine, &control.public(), 115).unwrap();
        assert_eq!(init.len(), 101);
        assert_eq!(&init[2..5], &[1, 0, 96]);
        let (response, server, seen) = respond(&control, &init, 115);
        assert_eq!(seen, machine.public());
        let client = pending.finish(&response).unwrap();
        assert_eq!(client.tx, server.rx);
        assert_eq!(client.rx, server.tx);
        // A different control key cannot complete the handshake.
        let (init, pending) = initiate(&machine, &Private::generate().public(), 115).unwrap();
        let _ = init;
        assert!(pending.finish(&response).is_err());
    }

    #[test]
    fn big_endian_nonces() {
        let mut nonce = Nonce(1);
        assert_eq!(nonce.next().unwrap(), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(nonce.next().unwrap()[11], 2);
    }

    /// Runs a Noise record-layer bridge on the server side of a duplex pipe.
    fn spawn_server_noise(
        stream: tokio::io::DuplexStream,
        ciphers: Ciphers,
        early_prefix: Option<Vec<u8>>,
    ) -> tokio::io::DuplexStream {
        let (local, remote) = tokio::io::duplex(256 * 1024);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (mut pipe_read, mut pipe_write) = tokio::io::split(remote);
        let rx = ChaCha20Poly1305::new((&ciphers.rx).into());
        let tx = ChaCha20Poly1305::new((&ciphers.tx).into());
        tokio::spawn(async move {
            let mut rx_nonce = Nonce(0);
            let mut pending = Vec::new();
            let mut buf = [0u8; MAX_MESSAGE];
            loop {
                while pending.len() >= 3 {
                    let len = u16::from_be_bytes([pending[1], pending[2]]) as usize;
                    if pending.len() < 3 + len {
                        break;
                    }
                    let plain = rx
                        .decrypt(&rx_nonce.next().unwrap().into(), &pending[3..3 + len])
                        .unwrap();
                    pending.drain(..3 + len);
                    if pipe_write.write_all(&plain).await.is_err() {
                        return;
                    }
                }
                let Ok(n) = reader.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                pending.extend_from_slice(&buf[..n]);
            }
        });
        tokio::spawn(async move {
            let mut tx_nonce = Nonce(0);
            if let Some(early) = early_prefix {
                let sealed = tx
                    .encrypt(&tx_nonce.next().unwrap().into(), early.as_slice())
                    .unwrap();
                let mut out = vec![MSG_RECORD];
                out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                out.extend_from_slice(&sealed);
                let _ = writer.write_all(&out).await;
                let _ = writer.flush().await;
            }
            let mut buf = vec![0u8; MAX_PLAINTEXT];
            loop {
                let Ok(n) = pipe_read.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let sealed = tx
                    .encrypt(&tx_nonce.next().unwrap().into(), &buf[..n])
                    .unwrap();
                let mut out = vec![MSG_RECORD];
                out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                out.extend_from_slice(&sealed);
                if writer.write_all(&out).await.is_err() {
                    return;
                }
                let _ = writer.flush().await;
            }
        });
        local
    }

    #[tokio::test]
    async fn client_first_h2_over_noise_does_not_deadlock() {
        let control = Private::generate();
        let machine = Private::generate();
        let (init, pending) = initiate(&machine, &control.public(), 115).unwrap();
        let (response, server_ciphers, _) = respond(&control, &init, 115);
        let client_ciphers = pending.finish(&response).unwrap();

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server_plain = spawn_server_noise(server_io, server_ciphers, None);

        // RFC 9113 client-first server: waits to read the client's 24-byte
        // HTTP/2 preface BEFORE sending any server bytes at all.
        let server_task = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_plain).await.unwrap();
            let (req, mut respond) = h2_server.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/ping");
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            let _ = h2_server.accept().await;
        });

        let (pipe, early_rx) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            transport(Box::new(client_io), Vec::new(), client_ciphers),
        )
        .await
        .expect("transport() deadlocked waiting for server bytes")
        .unwrap();

        let (mut send, conn) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            h2::client::Builder::new().handshake::<_, bytes::Bytes>(pipe),
        )
        .await
        .expect("H2 handshake deadlocked against client-first server")
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .uri("http://headscale.test:8080/ping")
            .body(())
            .unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(2), resp)
            .await
            .expect("H2 response timed out")
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(early_rx.await.unwrap(), None);
        server_task.abort();
    }

    #[tokio::test]
    async fn strips_early_payload_before_h2_stream() {
        let control = Private::generate();
        let machine = Private::generate();
        let (init, pending) = initiate(&machine, &control.public(), 115).unwrap();
        let (response, server_ciphers, _) = respond(&control, &init, 115);
        let client_ciphers = pending.finish(&response).unwrap();

        let early_json = br#"{"Node":{"ID":42}}"#;
        let mut early = EARLY_PAYLOAD_MAGIC.to_vec();
        early.extend_from_slice(&(early_json.len() as u32).to_be_bytes());
        early.extend_from_slice(early_json);

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server_plain = spawn_server_noise(server_io, server_ciphers, Some(early));
        let server_task = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_plain).await.unwrap();
            let (_req, mut respond) = h2_server.accept().await.unwrap().unwrap();
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            let _ = h2_server.accept().await;
        });

        let (pipe, early_rx) = transport(Box::new(client_io), Vec::new(), client_ciphers)
            .await
            .unwrap();
        let (mut send, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(pipe)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .uri("https://control.test/ok")
            .body(())
            .unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);
        let early_val = early_rx.await.unwrap().unwrap();
        assert_eq!(early_val["Node"]["ID"], 42);
        server_task.abort();
    }
}
