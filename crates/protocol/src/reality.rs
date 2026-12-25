//! Xray-compatible REALITY authentication for the BoringSSL transport.
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, ensure};
use foreign_types_shared::ForeignTypeRef;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Sha256, Sha512};
use std::{
    ffi::c_void,
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const SESSION_OFFSET: usize = 39;
const SESSION_LEN: usize = 32;
/// Client version embedded into the encrypted REALITY SessionId payload.
/// Matches modern Xray-core (`26.12.22`) so servers with `minClientVer` accept connections.
const REALITY_CLIENT_VERSION: [u8; 3] = [26, 12, 22];
/// RFC 8446 §4.1.3 HelloRetryRequest random sentinel.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealityAuth {
    Verified,
    NotReality,
}

struct State {
    public: [u8; 32],
    short_id: [u8; 8],
    now: u32,
    mldsa65_verify: Option<Vec<u8>>,
    spider_x: String,
    session_id: Mutex<Option<[u8; SESSION_LEN]>>,
    auth_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    client_hello_raw: Mutex<Option<Vec<u8>>>,
    server_hello_raw: Mutex<Option<Vec<u8>>>,
    succeeded: AtomicBool,
    failed: AtomicBool,
}

fn state_index() -> boring::ex_data::Index<boring::ssl::Ssl, Arc<State>> {
    static INDEX: OnceLock<boring::ex_data::Index<boring::ssl::Ssl, Arc<State>>> = OnceLock::new();
    *INDEX.get_or_init(|| boring::ssl::Ssl::new_ex_index().expect("REALITY Ssl ex_data index"))
}

/// Keeps the per-connection callback state accessible for post-handshake verification.
pub struct RealityGuard {
    state: Arc<State>,
}

impl RealityGuard {
    pub fn succeeded(&self) -> bool {
        self.state.succeeded.load(Ordering::Acquire) && !self.state.failed.load(Ordering::Acquire)
    }

    pub fn spider_x(&self) -> &str {
        &self.state.spider_x
    }

    pub fn verify_peer(&self, ssl: &boring::ssl::SslRef) -> Result<RealityAuth> {
        ensure!(
            self.succeeded(),
            "REALITY ClientHello authentication failed"
        );
        let der = ssl
            .peer_certificate()
            .context("REALITY peer certificate missing")?
            .to_der()?;
        use x509_parser::prelude::FromDer;
        let (rest, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
            .map_err(|_| anyhow::anyhow!("invalid REALITY certificate"))?;
        ensure!(rest.is_empty(), "invalid REALITY certificate encoding");
        if cert.public_key().algorithm.algorithm.to_id_string() != "1.3.101.112"
            || cert.public_key().subject_public_key.data.len() != 32
        {
            return Ok(RealityAuth::NotReality);
        }
        let key = self
            .state
            .auth_key
            .lock()
            .map_err(|_| anyhow::anyhow!("REALITY authentication state poisoned"))?;
        let key = key.as_ref().context("REALITY handshake key missing")?;
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key.as_ref())?;
        mac.update(cert.public_key().subject_public_key.data.as_ref());
        let mut mldsa_mac = mac.clone();
        if mac
            .verify_slice(cert.signature_value.data.as_ref())
            .is_err()
        {
            return Ok(RealityAuth::NotReality);
        }
        if let Some(mldsa_pub) = self.state.mldsa65_verify.as_deref() {
            let client_hello = self
                .state
                .client_hello_raw
                .lock()
                .map_err(|_| anyhow::anyhow!("REALITY ClientHello state poisoned"))?;
            let server_hello = self
                .state
                .server_hello_raw
                .lock()
                .map_err(|_| anyhow::anyhow!("REALITY ServerHello state poisoned"))?;
            let (Some(ch), Some(sh), Some(ext)) = (
                client_hello.as_deref(),
                server_hello.as_deref(),
                cert.extensions().first(),
            ) else {
                return Ok(RealityAuth::NotReality);
            };
            mldsa_mac.update(ch);
            mldsa_mac.update(sh);
            let digest = mldsa_mac.finalize().into_bytes();
            if verify_mldsa65(mldsa_pub, &digest, ext.value).is_err() {
                return Ok(RealityAuth::NotReality);
            }
        }
        Ok(RealityAuth::Verified)
    }
}

fn verify_mldsa65(pub_bytes: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    ensure!(
        pub_bytes.len() == boring_sys::MLDSA65_PUBLIC_KEY_BYTES as usize,
        "invalid ML-DSA-65 public key length"
    );
    ensure!(
        sig.len() == boring_sys::MLDSA65_SIGNATURE_BYTES as usize,
        "invalid ML-DSA-65 signature length"
    );
    let mut cbs = boring_sys::cbs_init(pub_bytes);
    let mut pub_key = Box::new(std::mem::MaybeUninit::<boring_sys::MLDSA65_public_key>::uninit());
    // SAFETY: `cbs` borrows `pub_bytes` for the call, and `MLDSA65_parse_public_key`
    // and `MLDSA65_verify` operate on valid bounded byte slices.
    unsafe {
        ensure!(
            boring_sys::MLDSA65_parse_public_key(pub_key.as_mut_ptr(), &mut cbs) == 1,
            "invalid ML-DSA-65 public key"
        );
        let ok = boring_sys::MLDSA65_verify(
            pub_key.as_ptr(),
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            std::ptr::null(),
            0,
        );
        ensure!(ok == 1, "ML-DSA-65 signature verification failed");
    }
    Ok(())
}

extern "C" fn msg_callback(
    write_p: i32,
    _version: i32,
    content_type: i32,
    buf: *const c_void,
    len: usize,
    ssl: *mut boring_sys::SSL,
    _arg: *mut c_void,
) {
    if write_p != 0 || content_type != 22 || buf.is_null() || len < 38 || ssl.is_null() {
        return;
    }
    // SAFETY: BoringSSL passes a valid live `SSL*` and `buf[..len]` during the callback.
    let ssl_ref = unsafe { boring::ssl::SslRef::from_ptr(ssl) };
    let Some(state) = ssl_ref.ex_data(state_index()) else {
        return;
    };
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `buf` is non-null and valid for `len` bytes during this callback.
        let bytes = unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), len) };
        if bytes[0] == 2
            && bytes[6..38] != HRR_RANDOM
            && let Ok(mut slot) = state.server_hello_raw.lock()
        {
            *slot = Some(bytes.to_vec());
        }
    }));
}

fn process_client_hello(
    state: &State,
    hello: &mut [u8],
    get_private_key: impl FnOnce() -> Option<Zeroizing<[u8; 32]>>,
) -> bool {
    if hello.len() < SESSION_OFFSET + SESSION_LEN {
        return false;
    }
    if hello[0] != 1 || hello[38] != SESSION_LEN as u8 {
        return false;
    }
    // RFC 8446 §4.1.2: On HelloRetryRequest (ClientHello2), echo the exact
    // encrypted legacy_session_id from ClientHello1 without re-encrypting or
    // overwriting the CH1-bound auth_key / client_hello_raw.
    if state.succeeded.load(Ordering::Acquire) {
        if let Ok(slot) = state.session_id.lock()
            && let Some(saved) = *slot
        {
            hello[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN].copy_from_slice(&saved);
            return true;
        }
        return false;
    }
    let Some(private) = get_private_key() else {
        return false;
    };
    let shared = StaticSecret::from(*private).diffie_hellman(&PublicKey::from(state.public));
    if !shared.was_contributory() {
        return false;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    if hkdf::Hkdf::<Sha256>::new(Some(&hello[6..26]), shared.as_bytes())
        .expand(b"REALITY", key.as_mut())
        .is_err()
    {
        return false;
    }
    let mut plain = [0u8; 16];
    plain[..3].copy_from_slice(&REALITY_CLIENT_VERSION);
    plain[4..8].copy_from_slice(&state.now.to_be_bytes());
    plain[8..].copy_from_slice(&state.short_id);
    let mut stack = [0u8; 2048];
    let mut heap;
    let aad: &mut [u8] = if hello.len() <= stack.len() {
        let buf = &mut stack[..hello.len()];
        buf.copy_from_slice(hello);
        buf
    } else {
        heap = hello.to_vec();
        &mut heap
    };
    aad[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN].fill(0);
    let cipher = match Aes256Gcm::new_from_slice(key.as_ref()) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sealed = match cipher.encrypt((&hello[26..38]).into(), Payload { msg: &plain, aad }) {
        Ok(v) if v.len() == SESSION_LEN => v,
        _ => return false,
    };
    let saved_sid: [u8; SESSION_LEN] = match sealed.as_slice().try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    hello[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN].copy_from_slice(&saved_sid);
    if let Ok(mut sid_slot) = state.session_id.lock() {
        *sid_slot = Some(saved_sid);
    } else {
        return false;
    }
    if state.mldsa65_verify.is_some() {
        if let Ok(mut ch_slot) = state.client_hello_raw.lock() {
            *ch_slot = Some(hello.to_vec());
        } else {
            return false;
        }
    }
    if let Ok(mut slot) = state.auth_key.lock() {
        *slot = Some(key);
    } else {
        return false;
    }
    state.succeeded.store(true, Ordering::Release);
    true
}

extern "C" fn callback(
    ssl: *mut boring_sys::SSL,
    msg: *mut u8,
    msg_len: usize,
    _arg: *mut c_void,
) -> i32 {
    if ssl.is_null() {
        return 0;
    }
    // SAFETY: BoringSSL passes a valid live `SSL*` pointer for the duration of this callback.
    let ssl_ref = unsafe { boring::ssl::SslRef::from_ptr(ssl) };
    let Some(state) = ssl_ref.ex_data(state_index()) else {
        return 0;
    };
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if msg.is_null() || msg_len < SESSION_OFFSET + SESSION_LEN {
            return false;
        }
        // SAFETY: BoringSSL provides a mutable ClientHello buffer for this callback.
        let hello = unsafe { std::slice::from_raw_parts_mut(msg, msg_len) };
        process_client_hello(state, hello, || {
            let mut private = Zeroizing::new([0u8; 32]);
            // SAFETY: valid during this callback by the patched BoringSSL contract.
            if unsafe {
                boring_sys::SSL_handshake_get_x25519_private_key(ssl, private.as_mut_ptr())
            } == 1
            {
                Some(private)
            } else {
                None
            }
        })
    }));
    if !matches!(result, Ok(true)) {
        state.failed.store(true, Ordering::Release);
        0
    } else {
        1
    }
}

/// Installs the shared REALITY ClientHello callback onto an `SslContextRef`
/// before publication into the connector cache; per-connection state is read
/// from `SSL` `ex_data`.
pub(crate) fn configure_context(ctx: &boring::ssl::SslContextRef) {
    // SAFETY: `ctx` is a valid BoringSSL `SSL_CTX*`; `callback` retrieves per-handshake
    // state from the `SSL` object's `ex_data` and ignores `arg`.
    unsafe {
        boring_sys::SSL_CTX_set_client_hello_cb(ctx.as_ptr(), Some(callback), std::ptr::null_mut());
    }
}

pub(crate) fn install(
    ssl: &mut boring::ssl::Ssl,
    options: &clyntis_config::Reality,
    clock: &Arc<crate::tls::Clock>,
) -> Result<RealityGuard> {
    let public: [u8; 32] = clyntis_config::decode_reality_base64(&options.public_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid REALITY public key"))?;
    let mldsa65_verify = options
        .mldsa65_verify
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let decoded = clyntis_config::decode_reality_base64(raw)?;
            ensure!(
                decoded.len() == boring_sys::MLDSA65_PUBLIC_KEY_BYTES as usize,
                "invalid REALITY mldsa65-verify key length"
            );
            Ok::<_, anyhow::Error>(decoded)
        })
        .transpose()?;
    ensure!(
        options.short_id.len() <= 16 && options.short_id.len().is_multiple_of(2),
        "invalid REALITY short id"
    );
    let mut short_id = [0u8; 8];
    for (index, chunk) in options.short_id.as_bytes().chunks(2).enumerate() {
        short_id[index] = u8::from_str_radix(std::str::from_utf8(chunk)?, 16)?;
    }
    let now = clock
        .unix_seconds()
        .and_then(|secs| u32::try_from(secs).ok())
        .context("invalid REALITY clock")?;
    let spider_x = options
        .spider_x
        .as_deref()
        .filter(|s| s.starts_with('/'))
        .unwrap_or("/")
        .to_owned();
    let has_mldsa = mldsa65_verify.is_some();
    let state = Arc::new(State {
        public,
        short_id,
        now,
        mldsa65_verify,
        spider_x,
        session_id: Mutex::new(None),
        auth_key: Mutex::new(None),
        client_hello_raw: Mutex::new(None),
        server_hello_raw: Mutex::new(None),
        succeeded: AtomicBool::new(false),
        failed: AtomicBool::new(false),
    });
    ssl.set_ex_data(state_index(), Arc::clone(&state));
    if has_mldsa {
        // SAFETY: `ssl` is a valid BoringSSL `SSL*` with `state` attached in `ex_data`.
        unsafe {
            boring_sys::SSL_set_msg_callback(ssl.as_ptr(), Some(msg_callback));
        }
    }
    Ok(RealityGuard { state })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpiderProfileHeaders {
    user_agent: &'static str,
    accept: &'static str,
    accept_language: &'static str,
    sec_fetch_user: Option<&'static str>,
}

fn spider_headers(profile: crate::tls::TlsFingerprint) -> SpiderProfileHeaders {
    use crate::tls::TlsFingerprint;
    match profile {
        TlsFingerprint::Firefox => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:151.0) Gecko/20100101 Firefox/151.0",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            accept_language: "en-US,en;q=0.5",
            sec_fetch_user: Some("?1"),
        },
        TlsFingerprint::Safari => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            accept_language: "en-US,en;q=0.9",
            sec_fetch_user: None,
        },
        TlsFingerprint::Ios => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Mobile/15E148 Safari/604.1",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            accept_language: "en-US,en;q=0.9",
            sec_fetch_user: None,
        },
        TlsFingerprint::Android => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            accept_language: "en-US,en;q=0.9",
            sec_fetch_user: Some("?1"),
        },
        TlsFingerprint::Edge => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            accept_language: "en-US,en;q=0.9",
            sec_fetch_user: Some("?1"),
        },
        TlsFingerprint::Chrome
        | TlsFingerprint::_360
        | TlsFingerprint::Qq
        | TlsFingerprint::Random
        | TlsFingerprint::Randomized
        | TlsFingerprint::Native => SpiderProfileHeaders {
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            accept_language: "en-US,en;q=0.9",
            sec_fetch_user: Some("?1"),
        },
    }
}

fn extract_spider_paths(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut paths = Vec::new();
    let mut rest = text.as_ref();
    while let Some(pos) = rest.find("href=\"") {
        rest = &rest[pos + 6..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let href = &rest[..end];
        rest = &rest[end + 1..];
        if href.starts_with('/')
            && !href.starts_with("//")
            && !href.contains('.')
            && !href.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            let clean = href.to_owned();
            if !paths.contains(&clean) {
                paths.push(clean);
                if paths.len() >= 2 {
                    break;
                }
            }
        }
    }
    paths
}

fn spider_padding_cookie() -> String {
    let len = rand::thread_rng().gen_range(100..500);
    format!("padding={}", "0".repeat(len))
}

fn build_h1_request(
    path: &str,
    server_name: &str,
    headers: SpiderProfileHeaders,
    referer: Option<&str>,
    connection: &str,
) -> String {
    let cookie = spider_padding_cookie();
    let sec_fetch_site = if referer.is_some() {
        "same-origin"
    } else {
        "none"
    };
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {server_name}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Language: {}\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: {sec_fetch_site}\r\n",
        headers.user_agent, headers.accept, headers.accept_language
    );
    if let Some(user) = headers.sec_fetch_user {
        req.push_str(&format!("Sec-Fetch-User: {user}\r\n"));
    }
    if let Some(ref_url) = referer {
        req.push_str(&format!("Referer: {ref_url}\r\n"));
    }
    req.push_str(&format!(
        "Cookie: {cookie}\r\nConnection: {connection}\r\n\r\n"
    ));
    req
}

async fn read_http1_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body: usize,
) -> Result<(Vec<u8>, bool)> {
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    let mut raw = Vec::new();
    let mut scratch = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            anyhow::bail!("HTTP/1.1 response headers exceed limit");
        }
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            return Ok((Vec::new(), false));
        }
        raw.extend_from_slice(&scratch[..n]);
    };
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut server_close = false;
    for line in header_str.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if let Ok(len) = value.parse::<usize>() {
                content_length = Some(len);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        } else if name.eq_ignore_ascii_case("connection")
            && value.to_ascii_lowercase().contains("close")
        {
            server_close = true;
        }
    }

    let mut leftover = raw.split_off(header_end);
    if chunked {
        let mut body = Vec::new();
        let mut consumed_cleanly = false;
        loop {
            let line_end = loop {
                if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                if leftover.len() > 1024 {
                    return Ok((body, false));
                }
                let n = stream.read(&mut scratch).await?;
                if n == 0 {
                    return Ok((body, false));
                }
                leftover.extend_from_slice(&scratch[..n]);
            };
            let size_line = String::from_utf8_lossy(&leftover[..line_end]);
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
                return Ok((body, false));
            };
            leftover.drain(..line_end + 2);
            if chunk_size == 0 {
                // Consume terminating CRLF (and any optional trailers).
                loop {
                    if leftover.starts_with(b"\r\n")
                        || leftover.windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        consumed_cleanly = true;
                        break;
                    }
                    if leftover.len() > 4096 {
                        break;
                    }
                    let n = stream.read(&mut scratch).await?;
                    if n == 0 {
                        break;
                    }
                    leftover.extend_from_slice(&scratch[..n]);
                }
                break;
            }
            if chunk_size > max_body {
                return Ok((body, false));
            }
            while leftover.len() < chunk_size + 2 {
                let n = stream.read(&mut scratch).await?;
                if n == 0 {
                    return Ok((body, false));
                }
                leftover.extend_from_slice(&scratch[..n]);
            }
            let take = chunk_size.min(max_body.saturating_sub(body.len()));
            body.extend_from_slice(&leftover[..take]);
            leftover.drain(..chunk_size + 2);
            if body.len() >= max_body {
                return Ok((body, false));
            }
        }
        return Ok((body, consumed_cleanly && !server_close));
    }

    if let Some(len) = content_length {
        if len > max_body {
            let mut body = Vec::with_capacity(max_body);
            let take = leftover.len().min(max_body);
            body.extend_from_slice(&leftover[..take]);
            while body.len() < max_body {
                let want = (max_body - body.len()).min(scratch.len());
                let n = stream.read(&mut scratch[..want]).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&scratch[..n]);
            }
            return Ok((body, false));
        }
        while leftover.len() < len {
            let want = (len - leftover.len()).min(scratch.len());
            let n = stream.read(&mut scratch[..want]).await?;
            if n == 0 {
                return Ok((leftover, false));
            }
            leftover.extend_from_slice(&scratch[..n]);
        }
        leftover.truncate(len);
        return Ok((leftover, !server_close));
    }

    let mut body = Vec::new();
    let take = leftover.len().min(max_body);
    body.extend_from_slice(&leftover[..take]);
    while body.len() < max_body {
        let want = (max_body - body.len()).min(scratch.len());
        match stream.read(&mut scratch[..want]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&scratch[..n]),
        }
    }
    Ok((body, false))
}

/// Mimics Xray-core's decoy browser fetch when a REALITY handshake receives a
/// genuine TLS certificate from the target or a MITM, avoiding immediate
/// connection teardown fingerprinting.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn spider_fallback<S>(
    tls: tokio_boring::SslStream<S>,
    server_name: String,
    spider_x: String,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spider_fallback_with_profile(
        tls,
        server_name,
        spider_x,
        crate::tls::TlsFingerprint::Chrome,
    )
    .await;
}

/// Profile-aware REALITY decoy browser crawl matching `User-Agent`, `Accept`,
/// and `Sec-Fetch-*` headers to the active TLS fingerprint across both HTTP/2
/// and HTTP/1.1.
pub async fn spider_fallback_with_profile<S>(
    mut tls: tokio_boring::SslStream<S>,
    server_name: String,
    spider_x: String,
    profile: crate::tls::TlsFingerprint,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let initial_path = if spider_x.starts_with('/') {
        spider_x
    } else {
        "/".to_owned()
    };
    let headers = spider_headers(profile);
    let first_uri = format!("https://{server_name}{initial_path}");
    let is_h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    let _ = tokio::time::timeout(Duration::from_secs(10), async move {
        if is_h2 {
            // Align H2 SETTINGS with Chromium's HTTP/2 client profile (Xray-core #7674).
            let mut h2_builder = h2::client::Builder::new();
            h2_builder
                .header_table_size(65_536)
                .enable_push(false)
                .initial_window_size(6_291_456)
                .initial_connection_window_size(15_663_105)
                .max_header_list_size(262_144);
            let (mut send_req, conn) = h2_builder.handshake::<_, bytes::Bytes>(tls).await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut builder = http::Request::builder()
                .method("GET")
                .uri(&first_uri)
                .header("user-agent", headers.user_agent)
                .header("accept", headers.accept)
                .header("accept-language", headers.accept_language)
                .header("sec-fetch-dest", "document")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-site", "none")
                .header("cookie", spider_padding_cookie());
            if let Some(user) = headers.sec_fetch_user {
                builder = builder.header("sec-fetch-user", user);
            }
            let req = builder.body(())?;
            let (resp_fut, _) = send_req.send_request(req, true)?;
            let mut body_bytes = Vec::new();
            if let Ok(resp) = resp_fut.await {
                let mut body = resp.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    let take = chunk.len().min(256 * 1024 - body_bytes.len());
                    body_bytes.extend_from_slice(&chunk[..take]);
                    if body_bytes.len() >= 256 * 1024 {
                        break;
                    }
                }
            }
            for follow in extract_spider_paths(&body_bytes) {
                let delay_ms = rand::thread_rng().gen_range(50..=150);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let uri = format!("https://{server_name}{follow}");
                let mut follow_builder = http::Request::builder()
                    .method("GET")
                    .uri(&uri)
                    .header("user-agent", headers.user_agent)
                    .header("accept", headers.accept)
                    .header("accept-language", headers.accept_language)
                    .header("referer", &first_uri)
                    .header("sec-fetch-dest", "document")
                    .header("sec-fetch-mode", "navigate")
                    .header("sec-fetch-site", "same-origin")
                    .header("cookie", spider_padding_cookie());
                if let Some(user) = headers.sec_fetch_user {
                    follow_builder = follow_builder.header("sec-fetch-user", user);
                }
                if let Ok(req) = follow_builder.body(())
                    && let Ok((resp_fut, _)) = send_req.send_request(req, true)
                    && let Ok(resp) = resp_fut.await
                {
                    let mut body = resp.into_body();
                    let mut drained = 0usize;
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        drained += chunk.len();
                        if drained >= 64 * 1024 {
                            break;
                        }
                    }
                }
            }
            conn_task.abort();
        } else {
            let req = build_h1_request(&initial_path, &server_name, headers, None, "keep-alive");
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            let (body_bytes, can_keep_alive) = read_http1_response(&mut tls, 256 * 1024).await?;
            if can_keep_alive {
                let paths = extract_spider_paths(&body_bytes);
                for (idx, follow) in paths.iter().enumerate() {
                    let delay_ms = rand::thread_rng().gen_range(50..=150);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let conn_hdr = if idx + 1 == paths.len() {
                        "close"
                    } else {
                        "keep-alive"
                    };
                    let follow_req =
                        build_h1_request(follow, &server_name, headers, Some(&first_uri), conn_hdr);
                    if tls.write_all(follow_req.as_bytes()).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        break;
                    }
                    match read_http1_response(&mut tls, 64 * 1024).await {
                        Ok((_, true)) => {}
                        _ => break,
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn hrr_client_hello2_echoes_session_id_and_preserves_ch1_state() {
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_public = PublicKey::from(&server_secret).to_bytes();
        let state = State {
            public: server_public,
            short_id: [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0],
            now: 1_750_000_000,
            mldsa65_verify: Some(vec![0u8; boring_sys::MLDSA65_PUBLIC_KEY_BYTES as usize]),
            spider_x: "/".into(),
            session_id: Mutex::new(None),
            auth_key: Mutex::new(None),
            client_hello_raw: Mutex::new(None),
            server_hello_raw: Mutex::new(None),
            succeeded: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        };

        // Construct synthetic ClientHello1 (handshake type 1, 32-byte legacy_session_id).
        let mut ch1 = vec![0u8; 128];
        ch1[0] = 1;
        for (i, b) in ch1[6..38].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        ch1[38] = SESSION_LEN as u8;
        ch1[71..].fill(0x55);

        assert!(process_client_hello(&state, &mut ch1, || {
            Some(Zeroizing::new([0x22u8; 32]))
        }));
        assert!(state.succeeded.load(Ordering::Acquire));

        let ch1_sid: [u8; SESSION_LEN] = ch1[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN]
            .try_into()
            .unwrap();
        let ch1_auth_key = **state.auth_key.lock().unwrap().as_ref().unwrap();
        let ch1_raw = state.client_hello_raw.lock().unwrap().clone().unwrap();
        assert_eq!(ch1_raw, ch1);

        // Simulate HRR ClientHello2 with modified extensions and unencrypted session_id placeholder.
        let mut ch2 = vec![0u8; 144];
        ch2[0] = 1;
        ch2[6..38].copy_from_slice(&ch1[6..38]);
        ch2[38] = SESSION_LEN as u8;
        ch2[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN].fill(0xee);
        ch2[71..].fill(0x99);

        assert!(process_client_hello(&state, &mut ch2, || {
            panic!("CH2 must not fetch X25519 private key or re-encrypt");
        }));

        assert_eq!(
            &ch2[SESSION_OFFSET..SESSION_OFFSET + SESSION_LEN],
            &ch1_sid,
            "CH2 must echo exact CH1 legacy_session_id"
        );
        assert_eq!(
            **state.auth_key.lock().unwrap().as_ref().unwrap(),
            ch1_auth_key,
            "CH2 must preserve CH1 auth_key"
        );
        assert_eq!(
            state.client_hello_raw.lock().unwrap().as_deref(),
            Some(ch1_raw.as_slice()),
            "CH2 must preserve CH1 client_hello_raw for ML-DSA-65 verification"
        );
    }

    #[test]
    fn verify_mldsa65_accepts_valid_and_rejects_tampered_inputs() {
        let mut pub_bytes = [0u8; boring_sys::MLDSA65_PUBLIC_KEY_BYTES as usize];
        let mut seed = [0u8; boring_sys::MLDSA_SEED_BYTES as usize];
        let mut priv_key =
            Box::new(std::mem::MaybeUninit::<boring_sys::MLDSA65_private_key>::uninit());
        let mut sig = [0u8; boring_sys::MLDSA65_SIGNATURE_BYTES as usize];
        let msg = b"reality-mldsa65-test-digest";
        unsafe {
            assert_eq!(
                boring_sys::MLDSA65_generate_key(
                    pub_bytes.as_mut_ptr(),
                    seed.as_mut_ptr(),
                    priv_key.as_mut_ptr()
                ),
                1
            );
            assert_eq!(
                boring_sys::MLDSA65_sign(
                    sig.as_mut_ptr(),
                    priv_key.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0
                ),
                1
            );
        }
        verify_mldsa65(&pub_bytes, msg, &sig).expect("valid ML-DSA-65 signature");

        let mut bad_msg = *msg;
        bad_msg[0] ^= 1;
        assert!(verify_mldsa65(&pub_bytes, &bad_msg, &sig).is_err());

        let mut bad_sig = sig;
        bad_sig[10] ^= 1;
        assert!(verify_mldsa65(&pub_bytes, msg, &bad_sig).is_err());

        let mut bad_pub = pub_bytes;
        bad_pub[10] ^= 1;
        assert!(verify_mldsa65(&bad_pub, msg, &sig).is_err());
    }

    #[test]
    fn tolerant_base64_decodes_padded_and_standard_keys() {
        let raw = [0xabu8; 32];
        let url_padded = base64::engine::general_purpose::URL_SAFE.encode(raw);
        let std_padded = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(
            clyntis_config::decode_reality_base64(&url_padded).unwrap(),
            raw
        );
        assert_eq!(
            clyntis_config::decode_reality_base64(&std_padded).unwrap(),
            raw
        );
    }

    #[tokio::test]
    async fn spider_fallback_sends_http_request_with_padding_cookie() {
        use boring::{
            pkey::PKey,
            ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion},
            x509::X509,
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let x509 = X509::from_der(cert.cert.der().as_ref()).unwrap();
        let pkey = PKey::private_key_from_pkcs8(&cert.signing_key.serialize_der()).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&x509).unwrap();
        acceptor.set_private_key(&pkey).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let acceptor = acceptor.build();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut srv = tokio_boring::accept(&acceptor, server_io).await.unwrap();
            let mut req = vec![0u8; 1024];
            let n = srv.read(&mut req).await.unwrap();
            let text = String::from_utf8_lossy(&req[..n]).into_owned();
            let _ = srv
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = srv.flush().await;
            text
        });

        let mut connector = boring::ssl::SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let mut cfg = connector.build().configure().unwrap();
        cfg.set_verify_hostname(false);
        let ssl = cfg.into_ssl("localhost").unwrap();
        let tls = tokio_boring::SslStreamBuilder::new(ssl, client_io)
            .connect()
            .await
            .unwrap();

        spider_fallback(tls, "localhost".into(), "/custom-spider".into()).await;
        let received = server_task.await.unwrap();
        assert!(received.starts_with("GET /custom-spider HTTP/1.1\r\n"));
        assert!(received.contains("Cookie: padding="));
    }

    #[test]
    fn spider_headers_match_browser_profiles() {
        use crate::tls::TlsFingerprint;
        assert!(
            spider_headers(TlsFingerprint::Chrome)
                .user_agent
                .contains("Chrome/149")
        );
        assert!(
            spider_headers(TlsFingerprint::Firefox)
                .user_agent
                .contains("Firefox/151")
        );
        assert!(
            spider_headers(TlsFingerprint::Safari)
                .user_agent
                .contains("Version/26.4 Safari")
        );
        assert!(
            spider_headers(TlsFingerprint::Ios)
                .user_agent
                .contains("iPhone")
        );
        assert!(
            spider_headers(TlsFingerprint::Edge)
                .user_agent
                .contains("Edg/148")
        );
        assert!(
            spider_headers(TlsFingerprint::Android)
                .user_agent
                .contains("Android")
        );
    }

    #[tokio::test]
    async fn spider_fallback_with_profile_crawls_http1_links_with_profile_ua() {
        use boring::{
            pkey::PKey,
            ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion},
            x509::X509,
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let x509 = X509::from_der(cert.cert.der().as_ref()).unwrap();
        let pkey = PKey::private_key_from_pkcs8(&cert.signing_key.serialize_der()).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&x509).unwrap();
        acceptor.set_private_key(&pkey).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let acceptor = acceptor.build();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut srv = tokio_boring::accept(&acceptor, server_io).await.unwrap();
            let mut requests = Vec::new();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            for idx in 0..3 {
                let end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = srv.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF before request {idx}");
                    buf.extend_from_slice(&tmp[..n]);
                };
                let req = String::from_utf8_lossy(&buf[..end]).into_owned();
                buf.drain(..end);
                requests.push(req);
                if idx == 0 {
                    // Use chunked encoding on the first response with 3 same-origin links
                    // (crawler must follow at most 2).
                    let html =
                        "<a href=\"/about\">a</a><a href=\"/docs\">d</a><a href=\"/extra\">e</a>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{html}\r\n0\r\n\r\n",
                        html.len()
                    );
                    srv.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let conn = if idx == 2 { "close" } else { "keep-alive" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: {conn}\r\n\r\nok"
                    );
                    srv.write_all(resp.as_bytes()).await.unwrap();
                }
                srv.flush().await.unwrap();
            }
            requests
        });

        let mut connector = boring::ssl::SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let mut cfg = connector.build().configure().unwrap();
        cfg.set_verify_hostname(false);
        let ssl = cfg.into_ssl("localhost").unwrap();
        let tls = tokio_boring::SslStreamBuilder::new(ssl, client_io)
            .connect()
            .await
            .unwrap();

        spider_fallback_with_profile(
            tls,
            "localhost".into(),
            "/start".into(),
            crate::tls::TlsFingerprint::Firefox,
        )
        .await;

        let requests = server_task.await.unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests[0].starts_with("GET /start HTTP/1.1\r\n"));
        assert!(requests[0].contains("Firefox/151.0"));
        assert!(requests[0].contains("Sec-Fetch-Site: none\r\n"));

        assert!(requests[1].starts_with("GET /about HTTP/1.1\r\n"));
        assert!(requests[1].contains("Firefox/151.0"));
        assert!(requests[1].contains("Referer: https://localhost/start\r\n"));
        assert!(requests[1].contains("Sec-Fetch-Site: same-origin\r\n"));

        assert!(requests[2].starts_with("GET /docs HTTP/1.1\r\n"));
        assert!(requests[2].contains("Referer: https://localhost/start\r\n"));
        assert!(requests[2].contains("Connection: close\r\n"));
    }
}
