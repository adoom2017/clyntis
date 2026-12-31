use clyntis_protocol::Target;
use std::{collections::BTreeMap, time::Duration};
use tokio::io::AsyncReadExt;
const MAX_CLIENT_HELLO: usize = 32768;
const MAX_QUIC_CRYPTO_BUFFER: usize = 8192;
const MAX_QUIC_PENDING_SEGMENTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientHelloAlpn {
    Absent,
    SupportsHttp1,
    NonHttp1Only,
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub(crate) sni: Option<String>,
    pub(crate) alpn: ClientHelloAlpn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClientHelloStatus {
    Incomplete,
    Invalid,
    Complete(ClientHello),
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if input.len() < n {
        return None;
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Some(head)
}
fn length(input: &mut &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(take(input, 2)?.try_into().ok()?) as usize)
}
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
        && !host.contains("..")
        && host
            .trim_end_matches('.')
            .parse::<std::net::IpAddr>()
            .is_err()
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

fn could_be_tls_client_hello(buf: &[u8]) -> bool {
    buf.is_empty() || matches!(parse_client_hello(buf), ClientHelloStatus::Incomplete)
}

fn could_be_http_request(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let method_matches = HTTP_METHODS.iter().any(|m| {
        let len = buf.len().min(m.len());
        buf[..len] == m[..len]
    });
    if !method_matches {
        return false;
    }
    !buf.windows(4).any(|w| w == b"\r\n\r\n")
}
fn parse_sni(mut value: &[u8]) -> Option<String> {
    let n = length(&mut value)?;
    let mut names = take(&mut value, n)?;
    while !names.is_empty() {
        let kind = take(&mut names, 1)?[0];
        let n = length(&mut names)?;
        let host = take(&mut names, n)?;
        if kind == 0 {
            let host = std::str::from_utf8(host).ok()?.to_ascii_lowercase();
            return valid_host(&host).then_some(host);
        }
    }
    None
}
fn parse_alpn(mut value: &[u8]) -> ClientHelloAlpn {
    let Some(list_len) = length(&mut value) else {
        return ClientHelloAlpn::Malformed;
    };
    let Some(mut list) = take(&mut value, list_len) else {
        return ClientHelloAlpn::Malformed;
    };
    if !value.is_empty() {
        return ClientHelloAlpn::Malformed;
    }
    if list.is_empty() {
        return ClientHelloAlpn::Absent;
    }
    let mut supports_http1 = false;
    while !list.is_empty() {
        let Some(plen) = take(&mut list, 1).map(|b| b[0] as usize) else {
            return ClientHelloAlpn::Malformed;
        };
        if plen == 0 {
            return ClientHelloAlpn::Malformed;
        }
        let Some(proto) = take(&mut list, plen) else {
            return ClientHelloAlpn::Malformed;
        };
        if proto == b"http/1.1" {
            supports_http1 = true;
        }
    }
    if supports_http1 {
        ClientHelloAlpn::SupportsHttp1
    } else {
        ClientHelloAlpn::NonHttp1Only
    }
}

fn parse_client_hello_handshake(hello: &[u8]) -> ClientHelloStatus {
    if hello.len() < 4 {
        return ClientHelloStatus::Incomplete;
    }
    if hello[0] != 1 {
        return ClientHelloStatus::Invalid;
    }
    let size = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
    if size + 4 > MAX_CLIENT_HELLO {
        return ClientHelloStatus::Invalid;
    }
    if hello.len() < size + 4 {
        return ClientHelloStatus::Incomplete;
    }
    let Some(mut input) = hello.get(4..4 + size) else {
        return ClientHelloStatus::Invalid;
    };
    if take(&mut input, 34).is_none() {
        return ClientHelloStatus::Invalid;
    }
    let Some(session_len) = take(&mut input, 1).map(|b| b[0] as usize) else {
        return ClientHelloStatus::Invalid;
    };
    if take(&mut input, session_len).is_none() {
        return ClientHelloStatus::Invalid;
    }
    let Some(cipher_len) = length(&mut input) else {
        return ClientHelloStatus::Invalid;
    };
    if take(&mut input, cipher_len).is_none() {
        return ClientHelloStatus::Invalid;
    }
    let Some(comp_len) = take(&mut input, 1).map(|b| b[0] as usize) else {
        return ClientHelloStatus::Invalid;
    };
    if take(&mut input, comp_len).is_none() {
        return ClientHelloStatus::Invalid;
    }
    if input.is_empty() {
        return ClientHelloStatus::Complete(ClientHello {
            sni: None,
            alpn: ClientHelloAlpn::Absent,
        });
    }
    let Some(ext_len) = length(&mut input) else {
        return ClientHelloStatus::Invalid;
    };
    let Some(mut extensions) = take(&mut input, ext_len) else {
        return ClientHelloStatus::Invalid;
    };
    let mut sni = None;
    let mut alpn = ClientHelloAlpn::Absent;
    while !extensions.is_empty() {
        let Some(kind) = length(&mut extensions) else {
            return ClientHelloStatus::Invalid;
        };
        let Some(n) = length(&mut extensions) else {
            return ClientHelloStatus::Invalid;
        };
        let Some(value) = take(&mut extensions, n) else {
            return ClientHelloStatus::Invalid;
        };
        match kind {
            0 if sni.is_none() => sni = parse_sni(value),
            16 => alpn = parse_alpn(value),
            _ => {}
        }
    }
    ClientHelloStatus::Complete(ClientHello { sni, alpn })
}

pub(crate) fn parse_client_hello(data: &[u8]) -> ClientHelloStatus {
    if data.is_empty() {
        return ClientHelloStatus::Incomplete;
    }
    if data[0] != 22 {
        return ClientHelloStatus::Invalid;
    }
    let mut records = data;
    let mut hello: std::borrow::Cow<'_, [u8]> = std::borrow::Cow::Borrowed(&[]);
    while !records.is_empty() {
        if records.len() < 5 {
            return ClientHelloStatus::Incomplete;
        }
        let header = &records[..5];
        if header[0] != 22 {
            return ClientHelloStatus::Invalid;
        }
        let n = u16::from_be_bytes([header[3], header[4]]) as usize;
        if n == 0 || hello.len().saturating_add(n) > MAX_CLIENT_HELLO {
            return ClientHelloStatus::Invalid;
        }
        if records.len() < 5 + n {
            return ClientHelloStatus::Incomplete;
        }
        let fragment = &records[5..5 + n];
        if hello.is_empty() {
            hello = std::borrow::Cow::Borrowed(fragment);
        } else {
            hello.to_mut().extend_from_slice(fragment);
        }
        records = &records[5 + n..];
        if hello.len() >= 4 {
            if hello[0] != 1 {
                return ClientHelloStatus::Invalid;
            }
            let size = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
            if size + 4 > MAX_CLIENT_HELLO {
                return ClientHelloStatus::Invalid;
            }
            if hello.len() >= size + 4 {
                break;
            }
        }
    }
    parse_client_hello_handshake(&hello)
}

pub(crate) fn tls(data: &[u8]) -> Option<String> {
    match parse_client_hello(data) {
        ClientHelloStatus::Complete(hello) => hello.sni,
        ClientHelloStatus::Incomplete | ClientHelloStatus::Invalid => None,
    }
}

#[allow(dead_code)]
fn quic_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *data.get(*pos)?;
    let len = 1usize << (first >> 6);
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    let mut val = (first & 0x3f) as u64;
    for &b in &slice[1..] {
        val = (val << 8) | b as u64;
    }
    *pos = end;
    usize::try_from(val).ok()
}

#[allow(dead_code)]
fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(salt).expect("HMAC key");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

#[allow(dead_code)]
fn hkdf_expand_label_sha256(secret: &[u8; 32], label: &[u8], out_len: usize) -> Vec<u8> {
    use hmac::Mac;
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_label_len + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    info.push(1); // counter = 0x01 (out_len <= 32)
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC key");
    mac.update(&info);
    let digest = mac.finalize().into_bytes();
    digest[..out_len].to_vec()
}

#[allow(dead_code)]
fn aes_128_ecb_block(key: &[u8], block: &[u8]) -> Option<[u8; 16]> {
    let mut crypter = boring::symm::Crypter::new(
        boring::symm::Cipher::aes_128_ecb(),
        boring::symm::Mode::Encrypt,
        key,
        None,
    )
    .ok()?;
    crypter.pad(false);
    let mut out = [0u8; 32];
    let mut count = crypter.update(block, &mut out).ok()?;
    count += crypter.finalize(&mut out[count..]).ok()?;
    if count < 16 {
        return None;
    }
    let mut result = [0u8; 16];
    result.copy_from_slice(&out[..16]);
    Some(result)
}

fn parse_client_hello_sni_prefix(hello: &[u8]) -> Option<String> {
    if hello.len() < 4 || hello[0] != 1 {
        return None;
    }
    let size = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
    let total_declared = size.checked_add(4)?;
    if total_declared > MAX_CLIENT_HELLO {
        return None;
    }
    let avail_end = hello.len().min(total_declared);
    let mut input = hello.get(4..avail_end)?;
    take(&mut input, 34)?;
    let session_len = usize::from(take(&mut input, 1)?[0]);
    take(&mut input, session_len)?;
    let cipher_len = length(&mut input)?;
    take(&mut input, cipher_len)?;
    let comp_len = usize::from(take(&mut input, 1)?[0]);
    take(&mut input, comp_len)?;
    let ext_len = length(&mut input)?;
    let consumed = avail_end - input.len();
    let remaining_declared = total_declared.checked_sub(consumed)?;
    if ext_len > remaining_declared {
        return None;
    }
    let mut extensions = input.get(..input.len().min(ext_len))?;
    while extensions.len() >= 4 {
        let kind = length(&mut extensions)?;
        let n = length(&mut extensions)?;
        let Some(value) = take(&mut extensions, n) else {
            break;
        };
        if kind == 0 {
            return parse_sni(value);
        }
    }
    None
}

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Clone, Debug)]
struct QuicInitialKeys {
    version: u32,
    dcid: Vec<u8>,
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl QuicInitialKeys {
    fn derive(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, key_label, iv_label, hp_label): (&[u8; 20], &[u8], &[u8], &[u8]) = match version
        {
            QUIC_V1 => (&QUIC_V1_SALT, b"quic key", b"quic iv", b"quic hp"),
            QUIC_V2 => (&QUIC_V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
            _ => return None,
        };
        let initial_secret = hkdf_extract_sha256(salt, dcid);
        let client_secret: [u8; 32] = hkdf_expand_label_sha256(&initial_secret, b"client in", 32)
            .try_into()
            .ok()?;
        let key: [u8; 16] = hkdf_expand_label_sha256(&client_secret, key_label, 16)
            .try_into()
            .ok()?;
        let iv: [u8; 12] = hkdf_expand_label_sha256(&client_secret, iv_label, 12)
            .try_into()
            .ok()?;
        let hp: [u8; 16] = hkdf_expand_label_sha256(&client_secret, hp_label, 16)
            .try_into()
            .ok()?;
        Some(Self {
            version,
            dcid: dcid.to_vec(),
            key,
            iv,
            hp,
        })
    }

    fn matches(&self, version: u32, dcid: &[u8]) -> bool {
        self.version == version && self.dcid.as_slice() == dcid
    }
}

fn decrypt_quic_initial_payload(
    packet: &[u8],
    pn_offset: usize,
    payload_len: usize,
    keys: &QuicInitialKeys,
) -> Option<Vec<u8>> {
    let first_byte = *packet.first()?;
    let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
    let mask = aes_128_ecb_block(&keys.hp, sample)?;
    let unprotected_first = first_byte ^ (mask[0] & 0x0f);
    let pn_len = ((unprotected_first & 0x03) + 1) as usize;
    if payload_len < pn_len + 16 {
        return None;
    }

    let mut pn_bytes = [0u8; 4];
    let mut pn = 0u64;
    for i in 0..pn_len {
        let b = *packet.get(pn_offset + i)? ^ mask[1 + i];
        pn_bytes[i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let mut nonce = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let mut aad = packet.get(..pn_offset + pn_len)?.to_vec();
    aad[0] = unprotected_first;
    aad[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);

    let ct_start = pn_offset + pn_len;
    let ct_end = pn_offset.checked_add(payload_len)?;
    let ct = packet.get(ct_start..ct_end.checked_sub(16)?)?;
    let tag = packet.get(ct_end.checked_sub(16)?..ct_end)?;
    boring::symm::decrypt_aead(
        boring::symm::Cipher::aes_128_gcm(),
        &keys.key,
        Some(&nonce),
        &aad,
        ct,
        tag,
    )
    .ok()
}

fn extract_quic_crypto_frames(plaintext: &[u8]) -> Vec<(usize, &[u8])> {
    let mut segments = Vec::new();
    let mut fpos = 0usize;
    while fpos < plaintext.len() {
        let Some(frame_type) = quic_varint(plaintext, &mut fpos) else {
            break;
        };
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                let Some(_largest_ack) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let Some(_ack_delay) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let Some(ack_range_count) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let Some(_first_ack_range) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let mut ok = true;
                for _ in 0..ack_range_count {
                    if quic_varint(plaintext, &mut fpos).is_none()
                        || quic_varint(plaintext, &mut fpos).is_none()
                    {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03
                    && (quic_varint(plaintext, &mut fpos).is_none()
                        || quic_varint(plaintext, &mut fpos).is_none()
                        || quic_varint(plaintext, &mut fpos).is_none())
                {
                    break;
                }
            }
            0x06 => {
                let Some(offset) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let Some(len) = quic_varint(plaintext, &mut fpos) else {
                    break;
                };
                let Some(end) = fpos.checked_add(len) else {
                    break;
                };
                let Some(data) = plaintext.get(fpos..end) else {
                    break;
                };
                fpos = end;
                segments.push((offset, data));
            }
            _ => break,
        }
    }
    segments
}

/// Bounded multi-packet QUIC v1/v2 Initial CRYPTO stream reassembler for SNI
/// extraction across split or out-of-order ClientHello datagrams (such as
/// post-quantum `X25519MLKEM768` handshakes).
#[derive(Clone, Debug, Default)]
pub struct QuicInitialReassembler {
    keys: Option<QuicInitialKeys>,
    contiguous: Vec<u8>,
    pending: BTreeMap<usize, Vec<u8>>,
    sni: Option<String>,
    done: bool,
}

impl QuicInitialReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    #[allow(dead_code)]
    pub fn is_done(&self) -> bool {
        self.done
    }

    #[allow(dead_code)]
    pub fn buffered_len(&self) -> usize {
        self.contiguous.len() + self.pending.values().map(Vec::len).sum::<usize>()
    }

    fn insert_segment(&mut self, mut offset: usize, mut data: &[u8]) {
        if data.is_empty() || offset >= MAX_QUIC_CRYPTO_BUFFER {
            return;
        }
        let max_len = MAX_QUIC_CRYPTO_BUFFER - offset;
        if data.len() > max_len {
            data = &data[..max_len];
        }
        if offset < self.contiguous.len() {
            let overlap = self.contiguous.len() - offset;
            if overlap >= data.len() {
                return;
            }
            data = &data[overlap..];
            offset = self.contiguous.len();
        }
        if offset == self.contiguous.len() {
            self.contiguous.extend_from_slice(data);
            self.drain_pending();
            return;
        }

        // Out-of-order segment strictly beyond contiguous.len(): merge into
        // disjoint sorted intervals in `pending`.
        let end = offset + data.len();
        let prev = self
            .pending
            .range(..=offset)
            .next_back()
            .map(|(&s, v)| (s, s + v.len()));
        let (cur_start, mut cur_end) = match prev {
            Some((prev_start, prev_end)) if prev_end >= offset => {
                if end <= prev_end {
                    return;
                }
                if let Some(entry) = self.pending.get_mut(&prev_start) {
                    entry.extend_from_slice(&data[prev_end - offset..]);
                }
                (prev_start, end)
            }
            _ => {
                if self.pending.len() >= MAX_QUIC_PENDING_SEGMENTS {
                    return;
                }
                self.pending.insert(offset, data.to_vec());
                (offset, end)
            }
        };

        loop {
            let next_key = self
                .pending
                .range((cur_start + 1)..=cur_end)
                .next()
                .map(|(&k, _)| k);
            let Some(next_start) = next_key else {
                break;
            };
            if let Some(next_data) = self.pending.remove(&next_start) {
                let next_end = next_start + next_data.len();
                if next_end > cur_end {
                    if let Some(entry) = self.pending.get_mut(&cur_start) {
                        entry.extend_from_slice(&next_data[cur_end - next_start..]);
                    }
                    cur_end = next_end;
                }
            }
        }
    }

    fn drain_pending(&mut self) {
        while let Some((&start, _)) = self.pending.first_key_value() {
            if start > self.contiguous.len() {
                break;
            }
            let Some((_, seg)) = self.pending.pop_first() else {
                break;
            };
            let overlap = self.contiguous.len() - start;
            if overlap < seg.len() {
                let take_len =
                    (seg.len() - overlap).min(MAX_QUIC_CRYPTO_BUFFER - self.contiguous.len());
                self.contiguous
                    .extend_from_slice(&seg[overlap..overlap + take_len]);
            }
        }
    }

    /// Feeds one UDP datagram (which may contain one or more coalesced QUIC
    /// packets). Returns `Some(sni)` as soon as the TLS ClientHello SNI can be
    /// parsed from the reassembled CRYPTO stream.
    pub fn push(&mut self, datagram: &[u8]) -> Option<String> {
        if let Some(ref sni) = self.sni {
            return Some(sni.clone());
        }
        if self.done {
            return None;
        }

        let mut offset = 0usize;
        let mut updated = false;
        while offset < datagram.len() {
            let slice = &datagram[offset..];
            if slice.len() < 7 {
                break;
            }
            let first_byte = slice[0];
            if (first_byte & 0xc0) != 0xc0 {
                break;
            }
            let Ok(version_bytes) = slice[1..5].try_into() else {
                break;
            };
            let version = u32::from_be_bytes(version_bytes);
            let pkt_type = (first_byte >> 4) & 0x03;
            let is_initial = matches!((version, pkt_type), (QUIC_V1, 0) | (QUIC_V2, 1));
            let is_retry = matches!((version, pkt_type), (QUIC_V1, 3) | (QUIC_V2, 0));
            if (version != QUIC_V1 && version != QUIC_V2) || is_retry {
                break;
            }

            let dcid_len = usize::from(slice[5]);
            if dcid_len > 20 || slice.len() < 6 + dcid_len + 1 {
                break;
            }
            let dcid = &slice[6..6 + dcid_len];
            let mut pos = 6 + dcid_len;

            let Some(&scid_len_u8) = slice.get(pos) else {
                break;
            };
            let scid_len = usize::from(scid_len_u8);
            pos += 1;
            if scid_len > 20 || slice.len() < pos + scid_len {
                break;
            }
            pos += scid_len;

            if is_initial {
                let Some(token_len) = quic_varint(slice, &mut pos) else {
                    break;
                };
                let Some(after_token) = pos.checked_add(token_len) else {
                    break;
                };
                if slice.len() < after_token {
                    break;
                }
                pos = after_token;
            }

            let Some(payload_len) = quic_varint(slice, &mut pos) else {
                break;
            };
            let pn_offset = pos;
            let Some(pkt_end) = pn_offset.checked_add(payload_len) else {
                break;
            };
            if payload_len < 20 || slice.len() < pkt_end {
                break;
            }

            let packet = &slice[..pkt_end];
            offset += pkt_end;

            if !is_initial {
                continue;
            }

            let cached_matches = self.keys.as_ref().is_some_and(|k| k.matches(version, dcid));
            let decrypted = if cached_matches {
                self.keys
                    .as_ref()
                    .and_then(|k| decrypt_quic_initial_payload(packet, pn_offset, payload_len, k))
            } else {
                let Some(derived) = QuicInitialKeys::derive(version, dcid) else {
                    continue;
                };
                let pt = decrypt_quic_initial_payload(packet, pn_offset, payload_len, &derived);
                if pt.is_some() {
                    if self.keys.is_some() {
                        // Valid Initial for a new DCID/version (e.g. post-Retry).
                        self.contiguous.clear();
                        self.pending.clear();
                    }
                    self.keys = Some(derived);
                }
                pt
            };

            let Some(plaintext) = decrypted else {
                continue;
            };
            for (seg_offset, seg_data) in extract_quic_crypto_frames(&plaintext) {
                self.insert_segment(seg_offset, seg_data);
                updated = true;
            }
        }

        if !updated {
            return None;
        }

        match parse_client_hello_handshake(&self.contiguous) {
            ClientHelloStatus::Complete(hello) => {
                self.done = true;
                self.sni = hello.sni;
                self.sni.clone()
            }
            ClientHelloStatus::Invalid => {
                self.done = true;
                None
            }
            ClientHelloStatus::Incomplete => {
                if let Some(sni) = parse_client_hello_sni_prefix(&self.contiguous) {
                    self.done = true;
                    self.sni = Some(sni.clone());
                    return Some(sni);
                }
                if self.contiguous.len() >= MAX_QUIC_CRYPTO_BUFFER {
                    self.done = true;
                }
                None
            }
        }
    }
}

/// Extracts the TLS ClientHello SNI from a QUIC v1 (RFC 9001) or v2 (RFC 9369)
/// Initial packet (including partial/prefix ClientHello where the SNI extension
/// is already present in the first datagram).
#[allow(dead_code)]
pub fn sniff_quic_initial(packet: &[u8]) -> Option<String> {
    QuicInitialReassembler::new().push(packet)
}

/// True only when a complete ClientHello was read and either has no ALPN
/// extension or explicitly offers `http/1.1`. Incomplete, invalid, malformed-ALPN,
/// and `h2`-only handshakes return `false` so MITM passes them through.
#[cfg(test)]
pub(crate) fn tls_supports_http1(data: &[u8]) -> bool {
    matches!(
        parse_client_hello(data),
        ClientHelloStatus::Complete(ClientHello {
            alpn: ClientHelloAlpn::Absent | ClientHelloAlpn::SupportsHttp1,
            ..
        })
    )
}

/// Appends initial client bytes into `prefix` until a complete TLS ClientHello,
/// HTTP request head, non-TLS/non-HTTP first byte, EOF, cap, or `timeout`.
pub(crate) async fn read_first_bytes<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    prefix: &mut Vec<u8>,
    timeout: Duration,
) -> std::io::Result<()> {
    let done = |buf: &[u8]| -> bool {
        if buf.is_empty() {
            return false;
        }
        if buf.len() >= MAX_CLIENT_HELLO {
            return true;
        }
        if buf[0] == 22 {
            return !matches!(parse_client_hello(buf), ClientHelloStatus::Incomplete);
        }
        if buf[0].is_ascii_uppercase() {
            return buf.windows(4).any(|w| w == b"\r\n\r\n");
        }
        true
    };
    if done(prefix) {
        return Ok(());
    }
    match tokio::time::timeout(timeout, async {
        loop {
            prefix.reserve(4096);
            let n = stream.read_buf(prefix).await?;
            if n == 0 {
                break;
            }
            if done(prefix) {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Ok(()),
    }
}
pub(crate) fn http(data: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut r = httparse::Request::new(&mut headers);
    r.parse(data).ok()?;
    let host = std::str::from_utf8(
        r.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("host"))?
            .value,
    )
    .ok()?;
    let host = host.split(':').next()?.trim().to_ascii_lowercase();
    valid_host(&host).then_some(host)
}
impl crate::Core {
    /// `target` (already restored) is a fake-IP address without a mapping.
    pub(crate) fn stale_fake(&self, target: &Target) -> bool {
        target
            .ip()
            .is_some_and(|ip| self.resolver.is_unmapped_fake(ip))
    }
    /// Sniff configured traffic, and always try to recover the domain of a
    /// stale fake-IP connection, which cannot be dialed by address.
    pub(crate) fn wants_sniff(&self, target: &Target) -> bool {
        self.should_sniff(target) || self.stale_fake(target)
    }
    pub(crate) fn should_sniff(&self, target: &Target) -> bool {
        let s = &self.config.sniffer;
        if !s.enable {
            return false;
        }
        if s.skip_domain.iter().any(|p| domain(p, &target.host)) {
            return false;
        }
        (target.ip().is_some() || s.force_domain.iter().any(|p| domain(p, &target.host)))
            && s.sniff
                .values()
                .any(|p| p.ports.iter().any(|r| r.contains(target.port)))
    }
    pub(crate) async fn sniff_target<S: tokio::io::AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        target: &Target,
    ) -> anyhow::Result<(Target, Target, Vec<u8>)> {
        let mut prefix = vec![];
        let mut route = self.restore_target(target);
        let mut destination = route.clone();
        let stale = self.stale_fake(&route);
        if !stale && !self.should_sniff(&route) {
            return Ok((route, destination, prefix));
        }
        let s = &self.config.sniffer;
        let want_tls = stale
            || s.sniff
                .get("TLS")
                .is_some_and(|p| p.ports.iter().any(|r| r.contains(target.port)));
        let want_http = stale
            || s.sniff
                .get("HTTP")
                .is_some_and(|p| p.ports.iter().any(|r| r.contains(target.port)));
        if !want_tls && !want_http {
            return Ok((route, destination, prefix));
        }
        let _ = tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                prefix.reserve(4096);
                let n = stream.read_buf(&mut prefix).await?;
                if n == 0 {
                    break;
                }
                if stale {
                    // The fake IP is meaningless: take any TLS/HTTP host and
                    // dial it, whatever the sniffer's ports or override setting.
                    if let Some(host) = tls(&prefix).or_else(|| http(&prefix)) {
                        route.host = host;
                        destination = route.clone();
                        return Ok::<_, std::io::Error>(());
                    }
                    if prefix.len() >= MAX_CLIENT_HELLO
                        || !(could_be_tls_client_hello(&prefix) || could_be_http_request(&prefix))
                    {
                        break;
                    }
                    continue;
                }
                for (kind, settings) in &s.sniff {
                    if !settings.ports.iter().any(|p| p.contains(target.port)) {
                        continue;
                    }
                    let host = match kind.as_str() {
                        "TLS" => tls(&prefix),
                        "HTTP" => http(&prefix),
                        _ => None,
                    };
                    if let Some(host) = host {
                        if !s.skip_domain.iter().any(|p| domain(p, &host)) {
                            route.host = host;
                            if settings.override_destination {
                                destination = route.clone();
                            }
                        }
                        return Ok::<_, std::io::Error>(());
                    }
                }
                if prefix.len() >= MAX_CLIENT_HELLO
                    || !((want_tls && could_be_tls_client_hello(&prefix))
                        || (want_http && could_be_http_request(&prefix)))
                {
                    break;
                }
            }
            Ok(())
        })
        .await;
        if stale && destination.ip().is_some() {
            anyhow::bail!(
                "fake-IP {} has no domain (cached by the client across a restart); refusing it so the client re-resolves",
                destination.host
            );
        }
        Ok((route, destination, prefix))
    }
    /// Dials a sniffed connection. `dialed` is the target the client asked
    /// for, whose address IP rules keep matching after the sniffed domain
    /// replaced it for routing.
    pub(crate) async fn dial_sniffed(
        &self,
        route: &Target,
        destination: &Target,
        dialed: &Target,
        source: &str,
    ) -> anyhow::Result<(clyntis_protocol::BoxStream, crate::Routed)> {
        let address = self.restore_target(dialed).ip();
        let decision = self
            .trace_route(route, address, "tcp", true)
            .await?
            .decision;
        if decision.node == "REJECT" {
            Self::log_connection("TCP", source, route, &decision);
            self.requests.rejected("tcp", source, route, &decision);
            anyhow::bail!(crate::Rejected(decision));
        }
        let (stream, _, local_ip) = self
            .dial_with_local_ip(destination, Some(&decision.node))
            .await?;
        Self::log_connection("TCP", source, route, &decision);
        Ok((
            stream,
            crate::Routed::new(&decision, source).with_local_ip(local_ip),
        ))
    }
}
fn domain(pattern: &str, host: &str) -> bool {
    clyntis_config::rule::domain_pattern(pattern)
        .is_ok_and(|m| m.evaluate(&host.to_ascii_lowercase(), None, 0, "", false) == Some(true))
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn http_host_and_invalid_data() {
        assert_eq!(
            http(b"GET / HTTP/1.1\r\nHost: WWW.example.test:8080\r\n\r\n"),
            Some("www.example.test".into())
        );
        assert!(tls(&[22, 3, 3, 255, 255]).is_none());
        assert!(http(b"GET / HTTP/1.1\r\nHost: bad/name\r\n\r\n").is_none());
    }

    pub(crate) fn client_hello_with_alpn(host: &str, protos: &[&[u8]]) -> Vec<u8> {
        let mut sni = Vec::new();
        let name = host.as_bytes();
        let list_len = (1 + 2 + name.len()) as u16;
        sni.extend_from_slice(&list_len.to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);

        if !protos.is_empty() {
            let mut proto_list = Vec::new();
            for p in protos {
                proto_list.push(p.len() as u8);
                proto_list.extend_from_slice(p);
            }
            ext.extend_from_slice(&16u16.to_be_bytes());
            ext.extend_from_slice(&((proto_list.len() + 2) as u16).to_be_bytes());
            ext.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
            ext.extend_from_slice(&proto_list);
        }

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[3, 3]); // TLS 1.2
        hello_body.extend_from_slice(&[0u8; 32]); // random
        hello_body.push(0); // session id len
        hello_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hello_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hello_body.push(1); // compression methods len
        hello_body.push(0); // null compression
        hello_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&ext);

        let mut handshake = Vec::new();
        handshake.push(1); // ClientHello
        let len = hello_body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&hello_body);

        let mut record = Vec::new();
        record.extend_from_slice(&[22, 3, 1]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn alpn_detects_h2_only_client_hello() {
        let h2_only = client_hello_with_alpn("grpc.example.test", &[b"h2"]);
        assert_eq!(tls(&h2_only).as_deref(), Some("grpc.example.test"));
        assert!(!tls_supports_http1(&h2_only));

        let mixed = client_hello_with_alpn("app.example.test", &[b"h2", b"http/1.1"]);
        assert_eq!(tls(&mixed).as_deref(), Some("app.example.test"));
        assert!(tls_supports_http1(&mixed));

        let no_alpn = client_hello_with_alpn("legacy.example.test", &[]);
        assert_eq!(tls(&no_alpn).as_deref(), Some("legacy.example.test"));
        assert!(tls_supports_http1(&no_alpn));
        assert_eq!(
            parse_client_hello(&no_alpn),
            ClientHelloStatus::Complete(ClientHello {
                sni: Some("legacy.example.test".into()),
                alpn: ClientHelloAlpn::Absent,
            })
        );

        // Complete ClientHello with zero extensions also has Absent ALPN.
        let mut bare_body = vec![3, 3];
        bare_body.extend_from_slice(&[0u8; 32]);
        bare_body.push(0);
        bare_body.extend_from_slice(&2u16.to_be_bytes());
        bare_body.extend_from_slice(&[0x13, 0x01]);
        bare_body.push(1);
        bare_body.push(0);
        let mut bare = vec![22, 3, 1];
        bare.extend_from_slice(&((bare_body.len() + 4) as u16).to_be_bytes());
        bare.push(1);
        bare.extend_from_slice(&[0, 0, bare_body.len() as u8]);
        bare.extend_from_slice(&bare_body);
        assert_eq!(
            parse_client_hello(&bare),
            ClientHelloStatus::Complete(ClientHello {
                sni: None,
                alpn: ClientHelloAlpn::Absent,
            })
        );
        assert!(tls_supports_http1(&bare));
    }

    #[test]
    fn incomplete_or_fragmented_client_hello_is_distinguished() {
        let h2_only = client_hello_with_alpn("grpc.example.test", &[b"h2"]);

        // Partial TLS record header and partial single record must not claim HTTP/1.1.
        assert_eq!(
            parse_client_hello(&h2_only[..3]),
            ClientHelloStatus::Incomplete
        );
        assert!(!tls_supports_http1(&h2_only[..3]));
        assert_eq!(
            parse_client_hello(&h2_only[..15]),
            ClientHelloStatus::Incomplete
        );
        assert!(!tls_supports_http1(&h2_only[..15]));

        // Multi-record ClientHello: first fragment alone is Incomplete.
        let handshake = &h2_only[5..];
        let split = handshake.len() / 2;
        let mut frag1 = vec![22, 3, 1];
        frag1.extend_from_slice(&(split as u16).to_be_bytes());
        frag1.extend_from_slice(&handshake[..split]);
        assert_eq!(parse_client_hello(&frag1), ClientHelloStatus::Incomplete);
        assert!(!tls_supports_http1(&frag1));

        // Adding the second fragment yields Complete NonHttp1Only.
        let mut two_records = frag1;
        two_records.extend_from_slice(&[22, 3, 1]);
        two_records.extend_from_slice(&((handshake.len() - split) as u16).to_be_bytes());
        two_records.extend_from_slice(&handshake[split..]);
        assert_eq!(
            parse_client_hello(&two_records),
            ClientHelloStatus::Complete(ClientHello {
                sni: Some("grpc.example.test".into()),
                alpn: ClientHelloAlpn::NonHttp1Only,
            })
        );
        assert!(!tls_supports_http1(&two_records));
    }

    #[tokio::test]
    async fn read_first_bytes_completes_partial_prefix_across_chunks() {
        let hello = client_hello_with_alpn("split.example.test", &[b"h2"]);
        let cut = hello.len() / 2;
        let mut prefix = hello[..cut].to_vec();
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut writer, &hello[cut..])
                .await
                .unwrap();
        });
        read_first_bytes(&mut reader, &mut prefix, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            parse_client_hello(&prefix),
            ClientHelloStatus::Complete(ClientHello {
                sni: Some("split.example.test".into()),
                alpn: ClientHelloAlpn::NonHttp1Only,
            })
        );
    }

    fn fake_ip_core() -> std::sync::Arc<crate::Core> {
        let mut config = clyntis_config::Config::default();
        config.dns.enhanced_mode = "fake-ip".into();
        config.sniffer.enable = false; // recovery must not depend on the sniffer
        crate::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap()
    }

    #[tokio::test]
    async fn stale_fake_ip_is_refused_at_once_but_mapped_ones_restore() {
        let core = fake_ip_core();
        let mapped = core.resolver.fake_address("known.test", false).unwrap();
        let known = Target::new(mapped.to_string(), 443).unwrap();
        assert!(!core.stale_fake(&core.restore_target(&known)));
        assert_eq!(core.restore_target(&known).host, "known.test");
        let stale = Target::new("198.18.200.7", 443).unwrap();
        assert!(core.stale_fake(&stale));
        // Outside the pool is a real address, never treated as stale.
        assert!(!core.stale_fake(&Target::new("203.0.113.9", 443).unwrap()));
        let started = std::time::Instant::now();
        let error = core
            .dial(&stale, None)
            .await
            .err()
            .expect("stale fake-IP must not dial");
        assert!(format!("{error:#}").contains("has no domain"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// A sniffed domain routes the connection, but IP rules still see the
    /// address the client dialed (hosts entries, LAN services behind a VPN).
    #[tokio::test]
    async fn ip_rules_match_the_dialed_address_after_sniffing() {
        let config = clyntis_config::Config::parse(
            concat!(
                "rules:\n",
                "- IP-CIDR,192.168.2.0/24,REJECT,no-resolve\n",
                "- MATCH,DIRECT\n",
            )
            .as_bytes(),
        )
        .unwrap();
        let core =
            crate::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let dialed = Target::new("192.168.2.181", 443).unwrap();
        let sniffed = Target::new("nas.example", 443).unwrap();
        for destination in [&dialed, &sniffed] {
            let error = core
                .dial_sniffed(&sniffed, destination, &dialed, "test")
                .await
                .err()
                .expect("the IP rule must reject");
            assert!(
                error.downcast_ref::<crate::Rejected>().is_some(),
                "{error:#}"
            );
        }
    }

    #[tokio::test]
    async fn stale_fake_ip_recovers_the_sniffed_domain() {
        let core = fake_ip_core();
        let stale = Target::new("198.18.200.8", 80).unwrap();
        assert!(core.wants_sniff(&stale));
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"GET / HTTP/1.1\r\nHost: real.test\r\n\r\n",
        )
        .await
        .unwrap();
        let (route, destination, prefix) = core.sniff_target(&mut server, &stale).await.unwrap();
        assert_eq!(route.host, "real.test");
        assert_eq!(destination.host, "real.test");
        assert!(!prefix.is_empty());
        // Nothing recognisable: refused instead of dialing the fake address.
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(&mut client, b"\x00\x01binary")
            .await
            .unwrap();
        drop(client);
        assert!(core.sniff_target(&mut server, &stale).await.is_err());
    }

    #[tokio::test]
    async fn tls_sniff_overrides_destination_by_default() {
        let hello = client_hello_with_alpn("grok.com", &[b"h2"]);
        let poisoned = Target::new("157.240.2.14", 443).unwrap();

        let default_yaml = "sniffer:\n  enable: true\n  sniff:\n    TLS: {ports: [443]}\n";
        let default_cfg = clyntis_config::Config::parse(default_yaml.as_bytes()).unwrap();
        let default_core = crate::Core::new(
            default_cfg,
            std::sync::Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::io::AsyncWriteExt::write_all(&mut client, &hello)
            .await
            .unwrap();
        let (route, destination, _) = default_core
            .sniff_target(&mut server, &poisoned)
            .await
            .unwrap();
        assert_eq!(route.host, "grok.com");
        assert_eq!(destination.host, "grok.com");

        let keep_ip_yaml = "sniffer:\n  enable: true\n  sniff:\n    TLS: {ports: [443], override-destination: false}\n";
        let keep_ip_cfg = clyntis_config::Config::parse(keep_ip_yaml.as_bytes()).unwrap();
        let keep_ip_core = crate::Core::new(
            keep_ip_cfg,
            std::sync::Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::io::AsyncWriteExt::write_all(&mut client, &hello)
            .await
            .unwrap();
        let (route, destination, _) = keep_ip_core
            .sniff_target(&mut server, &poisoned)
            .await
            .unwrap();
        assert_eq!(route.host, "grok.com");
        assert_eq!(destination.host, "157.240.2.14");
    }

    fn build_quic_initial_packet(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        pn: u32,
        frames: &[u8],
    ) -> Vec<u8> {
        const QUIC_V1: u32 = 0x0000_0001;
        const QUIC_V2: u32 = 0x6b33_43cf;
        const V1_SALT: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        const V2_SALT: [u8; 20] = [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ];

        let (pkt_type, salt, key_label, iv_label, hp_label): (u8, &[u8; 20], &[u8], &[u8], &[u8]) =
            if version == QUIC_V2 {
                (1, &V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
            } else {
                assert_eq!(version, QUIC_V1);
                (0, &V1_SALT, b"quic key", b"quic iv", b"quic hp")
            };

        let initial_secret = hkdf_extract_sha256(salt, dcid);
        let client_secret: [u8; 32] = hkdf_expand_label_sha256(&initial_secret, b"client in", 32)
            .try_into()
            .unwrap();
        let key = hkdf_expand_label_sha256(&client_secret, key_label, 16);
        let iv = hkdf_expand_label_sha256(&client_secret, iv_label, 12);
        let hp = hkdf_expand_label_sha256(&client_secret, hp_label, 16);

        let pn_bytes = pn.to_be_bytes();
        let pn_len = 2usize; // encode 2-byte packet number
        let payload_len = pn_len + frames.len() + 16;
        assert!(payload_len < 16384);

        let mut header = Vec::new();
        header.push(0xc0 | (pkt_type << 4) | ((pn_len as u8) - 1));
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(scid);
        header.push(0); // token len = 0
        // 2-byte QUIC varint for payload_len
        header.push(0x40 | ((payload_len >> 8) as u8));
        header.push((payload_len & 0xff) as u8);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes[4 - pn_len..]);

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        let pn_be = (pn as u64).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let mut tag = [0u8; 16];
        let ct = boring::symm::encrypt_aead(
            boring::symm::Cipher::aes_128_gcm(),
            &key,
            Some(&nonce),
            &header,
            frames,
            &mut tag,
        )
        .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ct);
        packet.extend_from_slice(&tag);

        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let mask = aes_128_ecb_block(&hp, &sample).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn sniff_quic_initial_extracts_sni_v1_v2_and_rejects_invalid() {
        let record = client_hello_with_alpn("quic.example.test", &[b"h3"]);
        let handshake = &record[5..]; // strip 5-byte TLS record header

        // Single CRYPTO frame + PADDING in QUIC v1
        let mut frames_v1 = vec![0x00, 0x00, 0x06, 0x00];
        let hlen = handshake.len();
        frames_v1.push(0x40 | ((hlen >> 8) as u8));
        frames_v1.push((hlen & 0xff) as u8);
        frames_v1.extend_from_slice(handshake);
        while frames_v1.len() < 64 {
            frames_v1.push(0x00);
        }
        let pkt_v1 = build_quic_initial_packet(
            0x0000_0001,
            b"\x83\x94\xc8\xf0\x3e\x51\x57\x08",
            b"",
            1,
            &frames_v1,
        );
        assert_eq!(
            sniff_quic_initial(&pkt_v1).as_deref(),
            Some("quic.example.test")
        );

        // Split out-of-order CRYPTO frames in QUIC v2
        let record_v2 = client_hello_with_alpn("v2.quic.test", &[b"h3"]);
        let hs_v2 = &record_v2[5..];
        let mid = hs_v2.len() / 2;
        let mut frames_v2 = Vec::new();
        // Second half first
        frames_v2.push(0x06);
        frames_v2.push(mid as u8);
        frames_v2.push((hs_v2.len() - mid) as u8);
        frames_v2.extend_from_slice(&hs_v2[mid..]);
        // First half second
        frames_v2.push(0x06);
        frames_v2.push(0x00);
        frames_v2.push(mid as u8);
        frames_v2.extend_from_slice(&hs_v2[..mid]);
        let pkt_v2 =
            build_quic_initial_packet(0x6b33_43cf, b"\x01\x02\x03\x04", b"\xaa", 7, &frames_v2);
        assert_eq!(sniff_quic_initial(&pkt_v2).as_deref(), Some("v2.quic.test"));

        // Corrupted / truncated / non-Initial packets return None
        let mut corrupted = pkt_v1.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xff;
        assert_eq!(sniff_quic_initial(&corrupted), None);
        assert_eq!(sniff_quic_initial(&pkt_v1[..10]), None);
        assert_eq!(sniff_quic_initial(&[0x40; 32]), None); // short header
    }

    fn encode_quic_varint(val: usize, out: &mut Vec<u8>) {
        if val < 64 {
            out.push(val as u8);
        } else if val < 16384 {
            out.push(0x40 | ((val >> 8) as u8));
            out.push((val & 0xff) as u8);
        } else {
            out.push(0x80 | ((val >> 24) as u8));
            out.push(((val >> 16) & 0xff) as u8);
            out.push(((val >> 8) & 0xff) as u8);
            out.push((val & 0xff) as u8);
        }
    }

    fn pq_client_hello_handshake(host: &str, key_share_before_sni: bool) -> Vec<u8> {
        let mut sni = Vec::new();
        let name = host.as_bytes();
        let list_len = (1 + 2 + name.len()) as u16;
        sni.extend_from_slice(&list_len.to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        // Simulated X25519MLKEM768 key_share payload (~1216 bytes, total CH ~1600B)
        let mut key_share = Vec::new();
        let entry_payload = vec![0xab; 1216];
        let entries_len = (2 + 2 + entry_payload.len()) as u16;
        key_share.extend_from_slice(&entries_len.to_be_bytes());
        key_share.extend_from_slice(&0x11ecu16.to_be_bytes()); // X25519MLKEM768 group ID
        key_share.extend_from_slice(&(entry_payload.len() as u16).to_be_bytes());
        key_share.extend_from_slice(&entry_payload);

        // Extra padding extension to reach ~1600B total handshake size
        let pad_ext = vec![0x00; 280];

        let mut ext = Vec::new();
        let push_ext = |buf: &mut Vec<u8>, kind: u16, val: &[u8]| {
            buf.extend_from_slice(&kind.to_be_bytes());
            buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
            buf.extend_from_slice(val);
        };
        if key_share_before_sni {
            push_ext(&mut ext, 0x0033, &key_share);
            push_ext(&mut ext, 0x0015, &pad_ext);
            push_ext(&mut ext, 0x0000, &sni);
        } else {
            push_ext(&mut ext, 0x0000, &sni);
            push_ext(&mut ext, 0x0033, &key_share);
            push_ext(&mut ext, 0x0015, &pad_ext);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut handshake = Vec::new();
        handshake.push(1); // ClientHello
        let len = body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&body);
        assert!(handshake.len() > 1500);
        handshake
    }

    fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x06];
        encode_quic_varint(offset, &mut out);
        encode_quic_varint(data.len(), &mut out);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn quic_initial_reassembler_extracts_pq_split_sni_in_order_and_out_of_order() {
        let handshake = pq_client_hello_handshake("pq.example.test", true);
        let split = 1100;
        let dcid = b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44";

        // Datagram 1: PING + ACK + first CRYPTO slice + PADDING
        let mut frames1 = vec![0x01, 0x02, 0x00, 0x00, 0x00, 0x00];
        frames1.extend_from_slice(&crypto_frame(0, &handshake[..split]));
        frames1.extend_from_slice(&[0x00; 16]);
        let pkt1 = build_quic_initial_packet(QUIC_V1, dcid, b"\x01\x02", 0, &frames1);

        // Datagram 2: PADDING + second CRYPTO slice (carries SNI after 1216B ML-KEM key_share)
        let mut frames2 = vec![0x00, 0x00];
        frames2.extend_from_slice(&crypto_frame(split, &handshake[split..]));
        let pkt2 = build_quic_initial_packet(QUIC_V1, dcid, b"\x01\x02", 1, &frames2);

        // Single packet cannot see SNI yet because key_share came first.
        assert_eq!(sniff_quic_initial(&pkt1), None);

        // In-order reassembly across 2 datagrams.
        let mut in_order = QuicInitialReassembler::new();
        assert_eq!(in_order.push(&pkt1), None);
        assert!(!in_order.is_done());
        assert_eq!(in_order.push(&pkt2).as_deref(), Some("pq.example.test"));
        assert!(in_order.is_done());
        assert_eq!(in_order.sni(), Some("pq.example.test"));

        // Out-of-order reassembly: datagram 2 arrives before datagram 1.
        let mut out_of_order = QuicInitialReassembler::new();
        assert_eq!(out_of_order.push(&pkt2), None);
        assert!(!out_of_order.is_done());
        assert_eq!(out_of_order.push(&pkt1).as_deref(), Some("pq.example.test"));
        assert!(out_of_order.is_done());
        assert_eq!(out_of_order.sni(), Some("pq.example.test"));

        // QUIC v2 split across 3 overlapping out-of-order datagrams.
        let hs_v2 = pq_client_hello_handshake("pq-v2.example.test", true);
        let p3 =
            build_quic_initial_packet(QUIC_V2, dcid, b"", 2, &crypto_frame(1050, &hs_v2[1050..]));
        let p2 =
            build_quic_initial_packet(QUIC_V2, dcid, b"", 1, &crypto_frame(500, &hs_v2[500..1120]));
        let p1 = build_quic_initial_packet(QUIC_V2, dcid, b"", 0, &crypto_frame(0, &hs_v2[..550]));
        let mut v2 = QuicInitialReassembler::new();
        assert_eq!(v2.push(&p3), None);
        assert_eq!(v2.push(&p2), None);
        assert_eq!(v2.push(&p1).as_deref(), Some("pq-v2.example.test"));
    }

    #[test]
    fn quic_initial_prefix_extracts_early_sni_from_first_pq_datagram() {
        let handshake = pq_client_hello_handshake("early-pq.example.test", false);
        let dcid = b"\x10\x20\x30\x40\x50\x60\x70\x80";
        let frames1 = crypto_frame(0, &handshake[..1000]);
        let pkt1 = build_quic_initial_packet(QUIC_V1, dcid, b"", 0, &frames1);
        assert_eq!(
            sniff_quic_initial(&pkt1).as_deref(),
            Some("early-pq.example.test")
        );
    }

    #[test]
    fn quic_initial_reassembler_enforces_memory_bounds() {
        let mut reassembler = QuicInitialReassembler::new();
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        // Segment beyond MAX_QUIC_CRYPTO_BUFFER is ignored.
        let far =
            build_quic_initial_packet(QUIC_V1, dcid, b"", 0, &crypto_frame(16384, &[0x11; 64]));
        assert_eq!(reassembler.push(&far), None);
        assert_eq!(reassembler.buffered_len(), 0);

        // Many tiny non-adjacent pending islands are capped.
        for i in 0..100usize {
            let offset = 100 + i * 10;
            let pkt = build_quic_initial_packet(
                QUIC_V1,
                dcid,
                b"",
                (i + 1) as u32,
                &crypto_frame(offset, &[0x22; 4]),
            );
            let _ = reassembler.push(&pkt);
        }
        assert!(reassembler.buffered_len() <= MAX_QUIC_CRYPTO_BUFFER);
        assert!(reassembler.pending.len() <= MAX_QUIC_PENDING_SEGMENTS);
    }

    #[test]
    fn valid_host_rejects_ip_literals_in_sni_and_http() {
        assert!(valid_host("example.com"));
        assert!(valid_host("sub-1.example.test"));
        assert!(!valid_host("1.2.3.4"));
        assert!(!valid_host("192.168.0.1"));
        assert!(!valid_host("192.168.0.1."));
        assert!(!valid_host("::1"));
        assert!(!valid_host("2001:db8::1"));

        let ipv4_hello = client_hello_with_alpn("1.2.3.4", &[b"http/1.1"]);
        assert_eq!(tls(&ipv4_hello), None);

        let ipv4_dot_hello = client_hello_with_alpn("192.168.1.1.", &[b"http/1.1"]);
        assert_eq!(tls(&ipv4_dot_hello), None);

        assert_eq!(
            http(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"),
            None
        );
        assert_eq!(
            http(b"GET / HTTP/1.1\r\nHost: api.example.test:8080\r\n\r\n").as_deref(),
            Some("api.example.test")
        );
    }

    #[tokio::test]
    async fn sniff_target_early_breaks_on_binary_protocols_without_300ms_stall() {
        let yaml = "sniffer:\n  enable: true\n  sniff:\n    TLS: {ports: [80, 443]}\n    HTTP: {ports: [80, 443]}\n";
        let cfg = clyntis_config::Config::parse(yaml.as_bytes()).unwrap();
        let core =
            crate::Core::new(cfg, std::sync::Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let target = Target::new("203.0.113.5", 443).unwrap();

        let binary_payloads: &[(&str, &[u8])] = &[
            ("ssh", b"SSH-2.0-OpenSSH_9.6\r\n"),
            ("redis", b"*1\r\n$4\r\nPING\r\n"),
            ("postgres", b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
            ("smtp", b"EHLO client.example.test\r\n"),
            (
                "http-no-host",
                b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
            ),
        ];

        for (label, payload) in binary_payloads {
            let (mut client, mut server) = tokio::io::duplex(1024);
            tokio::io::AsyncWriteExt::write_all(&mut client, payload)
                .await
                .unwrap();
            // Keep `client` alive (no EOF) to ensure we do NOT wait out the 300ms timeout.
            let started = std::time::Instant::now();
            let (route, destination, prefix) =
                core.sniff_target(&mut server, &target).await.unwrap();
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(150),
                "{label} stalled for {elapsed:?} instead of early-breaking"
            );
            assert_eq!(route.host, "203.0.113.5");
            assert_eq!(destination.host, "203.0.113.5");
            assert_eq!(prefix.as_slice(), *payload);
            drop(client);
        }

        // Split HTTP method + headers across chunks still sniffs cleanly.
        let (mut client, mut server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut client, b"GE")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            tokio::io::AsyncWriteExt::write_all(
                &mut client,
                b"T / HTTP/1.1\r\nHost: split.http.test\r\n\r\n",
            )
            .await
            .unwrap();
            client
        });
        let (route, destination, prefix) = core.sniff_target(&mut server, &target).await.unwrap();
        let _keep = writer.await.unwrap();
        assert_eq!(route.host, "split.http.test");
        assert_eq!(destination.host, "split.http.test");
        assert!(prefix.starts_with(b"GET / HTTP/1.1"));
    }
}
