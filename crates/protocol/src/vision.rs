//! Incremental XTLS Vision padding and independent read/write direct switches.
use crate::{record::RecordStream, vless::ResponseStream};
use rand::Rng;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// RFC 8446 §4.1.3 HelloRetryRequest random sentinel.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerHelloKind {
    Tls13,
    Other,
    HelloRetryRequest,
}

#[derive(Clone, Copy, Default)]
struct UplinkTlsRecords {
    header: [u8; 5],
    header_len: usize,
    remaining_payload: usize,
    current_type: u8,
    failed: bool,
}

impl UplinkTlsRecords {
    fn reset(&mut self) {
        self.header = [0; 5];
        self.header_len = 0;
        self.remaining_payload = 0;
        self.current_type = 0;
        self.failed = false;
    }

    /// Incrementally parses TLS record boundaries across client uplink writes
    /// (matching Xray-core's `tlsRecordEnd`), returning `Some(end)` for the byte
    /// offset of the last complete Application Data (`0x17`) record in `bytes`
    /// if no Handshake (`0x16`) record appears in this write (or spans into it).
    fn observe_complete_app_data_end(&mut self, bytes: &[u8]) -> Option<usize> {
        if self.failed {
            return None;
        }
        let mut saw_handshake = (self.remaining_payload > 0 && self.current_type == 0x16)
            || (self.header_len > 0 && self.header[0] == 0x16);
        let mut last_complete_app_data_end: Option<usize> = None;
        let mut pos = 0;
        while pos < bytes.len() {
            if self.remaining_payload > 0 {
                let skip = (bytes.len() - pos).min(self.remaining_payload);
                self.remaining_payload -= skip;
                pos += skip;
                if self.remaining_payload == 0 && self.current_type == 0x17 {
                    last_complete_app_data_end = Some(pos);
                }
                continue;
            }
            let need = 5 - self.header_len;
            let take = (bytes.len() - pos).min(need);
            self.header[self.header_len..self.header_len + take]
                .copy_from_slice(&bytes[pos..pos + take]);
            self.header_len += take;
            pos += take;

            if self.header_len >= 1 && !(20..=23).contains(&self.header[0]) {
                self.failed = true;
                return None;
            }
            if self.header_len >= 2 && self.header[1] != 3 {
                self.failed = true;
                return None;
            }
            if self.header_len >= 3 && self.header[2] > 4 {
                self.failed = true;
                return None;
            }
            if self.header[0] == 0x16 {
                saw_handshake = true;
            }
            if self.header_len == 5 {
                let len = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if len > 18432 {
                    self.failed = true;
                    return None;
                }
                self.current_type = self.header[0];
                self.remaining_payload = len;
                self.header_len = 0;
                if len == 0 && self.current_type == 0x17 {
                    last_complete_app_data_end = Some(pos);
                }
            }
        }
        if saw_handshake {
            None
        } else {
            last_complete_app_data_end
        }
    }
}

#[derive(Default)]
struct InnerTls {
    client: Vec<u8>,
    uplink: UplinkTlsRecords,
    server: TlsHello,
    tls: bool,
    tls13: bool,
    remaining: usize,
}
impl InnerTls {
    fn release(&mut self) {
        self.remaining = 0;
        self.client = Vec::new();
        self.uplink.reset();
        self.server.finish();
    }

    fn observe_client(&mut self, bytes: &[u8]) -> Option<usize> {
        let complete_end = self.uplink.observe_complete_app_data_end(bytes);
        self.observe(bytes, false);
        complete_end
    }

    fn observe(&mut self, bytes: &[u8], server: bool) {
        if self.remaining == 0 || self.tls13 {
            return;
        }
        self.remaining = self.remaining.saturating_sub(bytes.len());
        if server {
            if let Some(tls13) = self.server.observe(bytes) {
                self.tls = true;
                self.tls13 = tls13;
            }
        } else if !self.tls {
            let count = bytes.len().min(8usize.saturating_sub(self.client.len()));
            self.client.extend_from_slice(&bytes[..count]);
            if self.client.len() >= 6
                && self.client[0] == 22
                && self.client[1] == 3
                && self.client[5] == 1
            {
                self.tls = true;
            }
        }
        if self.tls {
            self.client = Vec::new();
        }
        if self.remaining == 0 || self.tls13 {
            self.client = Vec::new();
            self.server.finish();
        }
    }
}

#[derive(Default)]
struct TlsHello {
    record: Vec<u8>,
    handshake: Vec<u8>,
    saw_hrr: bool,
    saw_ccs: bool,
    done: bool,
}
impl TlsHello {
    fn finish(&mut self) {
        self.done = true;
        self.record = Vec::new();
        self.handshake = Vec::new();
    }

    fn observe(&mut self, mut bytes: &[u8]) -> Option<bool> {
        loop {
            if self.done {
                return None;
            }
            if self.handshake.len() >= 4 {
                if self.handshake[0] != 2 {
                    self.finish();
                    return None;
                }
                let length = u32::from_be_bytes([
                    0,
                    self.handshake[1],
                    self.handshake[2],
                    self.handshake[3],
                ]) as usize;
                if length > 18428 {
                    self.finish();
                    return None;
                }
                if self.handshake.len() >= length + 4 {
                    let result = server_hello(&self.handshake[4..length + 4]);
                    match result {
                        Some(ServerHelloKind::HelloRetryRequest) if !self.saw_hrr => {
                            self.saw_hrr = true;
                            self.handshake.drain(..length + 4);
                            continue;
                        }
                        Some(ServerHelloKind::Tls13) => {
                            self.finish();
                            return Some(true);
                        }
                        Some(ServerHelloKind::Other) => {
                            self.finish();
                            return Some(false);
                        }
                        _ => {
                            self.finish();
                            return None;
                        }
                    }
                }
            }
            if bytes.is_empty() {
                return None;
            }
            let need = if self.record.len() < 5 {
                5
            } else {
                5 + u16::from_be_bytes([self.record[3], self.record[4]]) as usize
            };
            if need > 18437 {
                self.finish();
                return None;
            }
            let count = bytes.len().min(need - self.record.len());
            self.record.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.record.len() < 5 {
                continue;
            }
            if self.record[0] == 20 {
                // RFC 8446 middlebox compatibility dummy ChangeCipherSpec (e.g.
                // after HelloRetryRequest and before the real ServerHello).
                if !self.handshake.is_empty()
                    || self.saw_ccs
                    || self.record[1] != 3
                    || u16::from_be_bytes([self.record[3], self.record[4]]) != 1
                {
                    self.finish();
                    return None;
                }
                if self.record.len() < 6 {
                    continue;
                }
                if self.record[5] != 1 {
                    self.finish();
                    return None;
                }
                self.saw_ccs = true;
                self.record.clear();
                continue;
            }
            if self.record[0] != 22 || self.record[1] != 3 {
                self.finish();
                return None;
            }
            let need = 5 + u16::from_be_bytes([self.record[3], self.record[4]]) as usize;
            if self.record.len() < need {
                continue;
            }
            self.handshake.extend_from_slice(&self.record[5..]);
            self.record.clear();
            if self.handshake.len() > 18432 {
                self.finish();
                return None;
            }
        }
    }
}

fn server_hello(bytes: &[u8]) -> Option<ServerHelloKind> {
    if bytes.len() < 38 || bytes[..2] != [3, 3] {
        return None;
    }
    let is_hrr = bytes[2..34] == HRR_RANDOM;
    let session_len = bytes[34] as usize;
    if session_len > 32 {
        return None;
    }
    let offset = 35 + session_len;
    if offset + 3 > bytes.len() || bytes[offset + 2] != 0 {
        return None;
    }
    let suite = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
    if offset + 3 == bytes.len() {
        return if is_hrr {
            None
        } else {
            Some(ServerHelloKind::Other)
        };
    }
    if offset + 5 > bytes.len() {
        return None;
    }
    let length = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as usize;
    let end = offset + 5 + length;
    if end != bytes.len() {
        return None;
    }
    let mut cursor = offset + 5;
    let mut version = None;
    while cursor < end {
        if cursor + 4 > end {
            return None;
        }
        let kind = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]);
        let n = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + n > end {
            return None;
        }
        if kind == 43 {
            if version.is_some() || n != 2 {
                return None;
            }
            version = Some(&bytes[cursor..cursor + n] == b"\x03\x04");
        }
        cursor += n;
    }
    if is_hrr {
        return (version == Some(true)).then_some(ServerHelloKind::HelloRetryRequest);
    }
    if version == Some(true) && (0x1301..=0x1304).contains(&suite) {
        Some(ServerHelloKind::Tls13)
    } else {
        Some(ServerHelloKind::Other)
    }
}

const VISION_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

pub struct VisionStream<S> {
    inner: ResponseStream<RecordStream<S>>,
    id: [u8; 16],
    initial_header: Vec<u8>,
    header_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    read_header: Vec<u8>,
    read_first: bool,
    content: usize,
    padding: usize,
    command: u8,
    read_plain: bool,
    write_first: bool,
    write_plain: bool,
    pending: Vec<u8>,
    written: usize,
    switch_write: bool,
    sniff: InnerTls,
    failed: bool,
}
impl<S: AsyncRead + AsyncWrite + Unpin> VisionStream<S> {
    pub fn new(inner: RecordStream<S>, id: uuid::Uuid) -> io::Result<Self> {
        Self::new_with_header(inner, id, Vec::new())
    }

    pub fn new_with_header(
        inner: RecordStream<S>,
        id: uuid::Uuid,
        initial_header: Vec<u8>,
    ) -> io::Result<Self> {
        if !inner.tls13() {
            return Err(io::Error::other("Vision requires outer TLS 1.3"));
        }
        Ok(Self::framed_with_header(inner, id, initial_header))
    }

    #[cfg(feature = "fuzzing")]
    fn framed(inner: RecordStream<S>, id: uuid::Uuid) -> Self {
        Self::framed_with_header(inner, id, Vec::new())
    }

    fn framed_with_header(inner: RecordStream<S>, id: uuid::Uuid, initial_header: Vec<u8>) -> Self {
        Self {
            inner: ResponseStream::new(inner),
            id: *id.as_bytes(),
            initial_header,
            header_timer: None,
            read_header: vec![],
            read_first: true,
            content: 0,
            padding: 0,
            command: 0,
            read_plain: false,
            write_first: true,
            write_plain: false,
            pending: vec![],
            written: 0,
            switch_write: false,
            sniff: InnerTls {
                remaining: 65536,
                ..Default::default()
            },
            failed: false,
        }
    }

    fn take_initial_header_into_pending(&mut self) {
        if !self.initial_header.is_empty() {
            self.header_timer = None;
            self.pending.extend_from_slice(&self.initial_header);
            self.initial_header = Vec::new();
        }
    }

    fn compute_padding(&self, content_len: usize) -> usize {
        let max_padding = (8192usize - 21).saturating_sub(content_len);
        if content_len < 900 && self.sniff.tls {
            (900 - content_len + rand::thread_rng().gen_range(0..500)).min(max_padding)
        } else {
            rand::thread_rng().gen_range(0..256).min(max_padding)
        }
    }

    fn queue_empty_header_frame(&mut self, command: u8) {
        self.take_initial_header_into_pending();
        let padding = rand::thread_rng()
            .gen_range(900usize..1400usize)
            .min(8192 - 21);
        if self.write_first {
            self.pending.extend_from_slice(&self.id);
            self.write_first = false;
        }
        self.pending.push(command);
        self.pending.extend_from_slice(&0u16.to_be_bytes());
        self.pending
            .extend_from_slice(&(padding as u16).to_be_bytes());
        self.pending.resize(self.pending.len() + padding, 0);
        if command != 0 {
            self.write_plain = true;
            self.sniff.release();
        }
    }
    fn flush_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let n =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.pending.clear();
        self.written = 0;
        if self.write_plain {
            self.pending = Vec::new();
        }
        if self.switch_write {
            self.inner.inner_mut().write_direct();
            self.switch_write = false;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_frames(data: &[u8]) {
    use std::{io::Cursor, task::Waker};
    let mut expected = TlsHello::default();
    let expected = expected.observe(data);
    for width in [1, 31, 512] {
        let mut parser = TlsHello::default();
        let mut found = None;
        for chunk in data.chunks(width) {
            found = found.or(parser.observe(chunk));
        }
        assert_eq!(found, expected);
    }
    let inner = RecordStream::plain(Cursor::new(data.to_vec()));
    let mut stream = VisionStream::framed(inner, uuid::Uuid::nil());
    let mut cx = Context::from_waker(Waker::noop());
    let mut consumed = 0;
    for _ in 0..=data.len() + 1 {
        let mut bytes = [0; 127];
        let mut buf = ReadBuf::new(&mut bytes);
        match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().is_empty() {
                    return;
                }
                consumed += buf.filled().len();
                assert!(consumed <= data.len());
            }
            Poll::Ready(Err(_)) => return,
            Poll::Pending => {}
        }
    }
    panic!("Vision parser made no progress");
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(io::Error::other("invalid Vision stream")));
        }
        if !this.initial_header.is_empty() {
            let timer = this
                .header_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(VISION_HEADER_TIMEOUT)));
            if std::future::Future::poll(timer.as_mut(), cx).is_ready() {
                this.header_timer = None;
                this.queue_empty_header_frame(0);
            }
        }
        // Writes accepted into our bounded frame buffer must not wait for a
        // second application write before reaching the peer.
        if let Poll::Ready(Err(error)) = this.flush_frame(cx) {
            this.failed = true;
            return Poll::Ready(Err(error));
        }
        let mut frames = 0;
        loop {
            if this.read_plain {
                if !this.read_header.is_empty() {
                    let n = this.read_header.len().min(buf.remaining());
                    buf.put_slice(&this.read_header[..n]);
                    this.read_header.drain(..n);
                    if this.read_header.is_empty() {
                        this.read_header = Vec::new();
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.content > 0 {
                let n = buf.remaining().min(this.content);
                let mut read = ReadBuf::new(&mut buf.initialize_unfilled()[..n]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                let bytes = read.filled();
                if bytes.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.sniff.observe(bytes, true);
                let n = bytes.len();
                this.content -= n;
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            while this.padding > 0 {
                let mut scratch = [0; 2048];
                let n = this.padding.min(scratch.len());
                let mut read = ReadBuf::new(&mut scratch[..n]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                if read.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.padding -= read.filled().len();
            }
            if this.command != 0 {
                if this.command == 2 {
                    debug_assert!(this.read_header.is_empty());
                    this.inner.inner_mut().read_direct();
                }
                this.read_plain = true;
                this.read_header = Vec::new();
                this.sniff.server.finish();
                continue;
            }
            let need = if this.read_first { 21 } else { 5 };
            while this.read_header.len() < need {
                let start = this.read_header.len();
                this.read_header.resize(need, 0);
                let mut read = ReadBuf::new(&mut this.read_header[start..]);
                let result = Pin::new(&mut this.inner).poll_read(cx, &mut read);
                let n = read.filled().len();
                this.read_header.truncate(start + n);
                ready!(result)?;
                if n == 0 {
                    return Poll::Ready(if start == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
            }
            let offset = if this.read_first {
                if this.read_header[..16] != this.id {
                    // Xray's XtlsUnpadding passes through the first block when
                    // it does not start with the user UUID. This supports
                    // peers which negotiate the Vision flow but send an
                    // unpadded downlink (and older compatible servers).
                    this.read_first = false;
                    this.read_plain = true;
                    this.sniff.server.finish();
                    let n = this.read_header.len().min(buf.remaining());
                    buf.put_slice(&this.read_header[..n]);
                    this.read_header.drain(..n);
                    if this.read_header.is_empty() {
                        this.read_header = Vec::new();
                    }
                    return Poll::Ready(Ok(()));
                }
                this.read_first = false;
                16
            } else {
                0
            };
            let h = &this.read_header[offset..];
            this.command = h[0];
            if this.command > 2 {
                this.failed = true;
                return Poll::Ready(Err(io::Error::other("invalid Vision command")));
            }
            this.content = u16::from_be_bytes([h[1], h[2]]) as usize;
            this.padding = u16::from_be_bytes([h[3], h[4]]) as usize;
            this.read_header.clear();
            frames += 1;
            if frames >= 64 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.flush_frame(cx))?;
        if this.write_plain {
            return Pin::new(&mut this.inner).poll_write(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_len = bytes.len().min(8192 - 21);
        let candidate = &bytes[..max_len];
        let (bytes, is_app_data) = if this.sniff.tls && this.sniff.server.done {
            let mut probe = this.sniff.uplink;
            if let Some(end) = probe.observe_complete_app_data_end(candidate)
                && end > 0
            {
                let slice = &candidate[..end];
                let ok = this.sniff.observe_client(slice).is_some();
                (slice, ok)
            } else {
                let ok = this.sniff.observe_client(candidate).is_some();
                (candidate, ok)
            }
        } else {
            let ok = this.sniff.observe_client(candidate).is_some();
            (candidate, ok)
        };
        let command = if this.sniff.tls && !this.sniff.server.done {
            if this.sniff.remaining == 0 { 1 } else { 0 }
        } else if this.sniff.tls && is_app_data {
            if this.sniff.tls13 { 2 } else { 1 }
        } else if this.sniff.remaining == 0 || (!this.sniff.tls && this.sniff.client.len() >= 8) {
            1
        } else {
            0
        };
        let padding = this.compute_padding(bytes.len());
        this.take_initial_header_into_pending();
        if this.write_first {
            this.pending.extend_from_slice(&this.id);
            this.write_first = false;
        }
        this.pending.push(command);
        this.pending
            .extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        this.pending
            .extend_from_slice(&(padding as u16).to_be_bytes());
        this.pending.extend_from_slice(bytes);
        this.pending.resize(this.pending.len() + padding, 0);
        if command != 0 {
            this.write_plain = true;
            this.sniff.release();
        }
        this.switch_write = command == 2;
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.initial_header.is_empty() {
            this.queue_empty_header_frame(0);
        }
        this.flush_frame(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.initial_header.is_empty() {
            this.queue_empty_header_frame(1);
        }
        ready!(this.flush_frame(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn hello(suite: u16, tls13: bool) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&suite.to_be_bytes());
        body.push(0);
        if tls13 {
            body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
        } else {
            body.extend_from_slice(&[0, 0]);
        }
        let mut handshake = vec![2, 0, 0, body.len() as u8];
        handshake.extend(body);
        handshake
    }

    fn tls_record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    fn frame(first: bool, command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut bytes = if first { vec![0; 16] } else { vec![] };
        bytes.push(command);
        bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&(padding as u16).to_be_bytes());
        bytes.extend_from_slice(content);
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    async fn pair() -> (VisionStream<DuplexStream>, DuplexStream) {
        let (client_socket, server_socket) = tokio::io::duplex(256 * 1024);
        (
            VisionStream::new(
                crate::record::RecordStream::test_tls13_plain(client_socket),
                uuid::Uuid::nil(),
            )
            .unwrap(),
            server_socket,
        )
    }

    #[test]
    fn tls_detection_is_independent_of_io_and_record_boundaries() {
        for suite in [0x1301, 0x1302, 0x1303, 0x1304, 0x1305] {
            let handshake = hello(suite, true);
            let mut bytes = tls_record(&handshake[..9]);
            bytes.extend(tls_record(&handshake[9..]));
            let mut sniff = InnerTls {
                remaining: 65536,
                ..Default::default()
            };
            for byte in &bytes {
                sniff.observe(&[*byte], true);
            }
            assert!(sniff.tls);
            assert_eq!(sniff.tls13, suite != 0x1305);
        }
        let mut sniff = InnerTls {
            remaining: 65536,
            ..Default::default()
        };
        sniff.observe(&tls_record(&hello(0xc02f, false)), true);
        assert!(sniff.tls && !sniff.tls13);
        let mut malformed = hello(0x1301, true);
        malformed[38] = 255;
        assert_eq!(TlsHello::default().observe(&tls_record(&malformed)), None);
    }

    #[tokio::test]
    async fn unpadding_handles_segments_end_and_truncation() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, mut server) = pair().await;
            let mut bytes = vec![0, 0];
            bytes.extend(frame(true, 0, b"a", 3));
            bytes.extend(frame(false, 1, b"b", 2));
            bytes.extend_from_slice(b"plain");
            server.write_all(&bytes).await.unwrap();
            server.flush().await.unwrap();
            let mut result = [0; 7];
            client.read_exact(&mut result).await.unwrap();
            assert_eq!(&result, b"abplain");
            drop(server);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            for malformed in [
                vec![0, 0, 1],
                {
                    let mut b = vec![0, 0];
                    b.extend(frame(true, 3, b"invalid", 0));
                    b
                },
                {
                    let mut b = vec![0, 0];
                    let mut f = frame(true, 0, b"abc", 2);
                    f.pop();
                    b.extend(f);
                    b
                },
            ] {
                let (mut client, mut server) = pair().await;
                server.write_all(&malformed).await.unwrap();
                server.flush().await.unwrap();
                drop(server);
                assert!(client.read_to_end(&mut vec![]).await.is_err());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unpadding_passes_through_unframed_downlink() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, mut server) = pair().await;
            let payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
            let mut bytes = vec![0, 0];
            bytes.extend_from_slice(payload);
            server.write_all(&bytes).await.unwrap();
            server.shutdown().await.unwrap();

            let mut result = Vec::new();
            client.read_to_end(&mut result).await.unwrap();
            assert_eq!(result, payload);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_mode_and_completed_sniff_release_buffer_capacities() {
        let mut sniff = InnerTls {
            remaining: 65536,
            ..Default::default()
        };
        sniff.observe(&tls_record(&hello(0x1301, true)), true);
        assert!(sniff.tls && sniff.tls13);
        assert_eq!(sniff.server.record.capacity(), 0);
        assert_eq!(sniff.server.handshake.capacity(), 0);
        assert_eq!(sniff.client.capacity(), 0);

        let (mut client, mut server) = pair().await;
        // Drive client write into plain mode (non-TLS >= 8 bytes triggers command 1).
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        client.flush().await.unwrap();
        assert!(client.write_plain);
        assert_eq!(client.pending.capacity(), 0);
        assert_eq!(client.sniff.client.capacity(), 0);
        assert_eq!(client.sniff.server.record.capacity(), 0);
        assert_eq!(client.sniff.server.handshake.capacity(), 0);

        // Drive client read into direct/plain mode (command 2).
        let mut bytes = vec![0, 0];
        bytes.extend(frame(true, 2, b"hi", 4));
        bytes.extend_from_slice(b"raw");
        server.write_all(&bytes).await.unwrap();
        server.flush().await.unwrap();
        let mut out = [0u8; 5];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hiraw");
        assert!(client.read_plain);
        assert_eq!(client.read_header.capacity(), 0);
    }

    #[tokio::test]
    async fn vision_coalesces_vless_header_with_first_padded_write() {
        let (client_socket, mut server_socket) = tokio::io::duplex(256 * 1024);
        let id = uuid::Uuid::from_u128(0x112233445566778899aabbccddeeff00);
        let header = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let mut client = VisionStream::new_with_header(
            crate::record::RecordStream::test_tls13_plain(client_socket),
            id,
            header.clone(),
        )
        .unwrap();

        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        client.flush().await.unwrap();

        // A single read on the server receives both the VLESS header and the first padded Vision frame.
        let mut buf = vec![0u8; 4096];
        let n = server_socket.read(&mut buf).await.unwrap();
        assert!(n > header.len() + 21 + 16);
        assert_eq!(&buf[..4], &header);
        assert_eq!(&buf[4..20], id.as_bytes());
    }

    #[tokio::test(start_paused = true)]
    async fn vision_flushes_vless_header_with_empty_padding_after_timeout_for_server_first() {
        let (client_socket, mut server_socket) = tokio::io::duplex(256 * 1024);
        let id = uuid::Uuid::from_u128(0x112233445566778899aabbccddeeff01);
        let header = vec![0x11, 0x22, 0x33, 0x44];
        let mut client = VisionStream::new_with_header(
            crate::record::RecordStream::test_tls13_plain(client_socket),
            id,
            header.clone(),
        )
        .unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server_socket.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..4], &header);
            assert_eq!(&buf[4..20], id.as_bytes());
            assert_eq!(buf[20], 0); // command Continue
            assert_eq!(u16::from_be_bytes([buf[21], buf[22]]), 0); // empty content
            let padding = u16::from_be_bytes([buf[23], buf[24]]) as usize;
            assert!((900..1400).contains(&padding));
            assert_eq!(n, 4 + 21 + padding);
            let mut reply = vec![0u8, 0];
            reply.extend_from_slice(id.as_bytes());
            reply.extend_from_slice(&frame(false, 1, b"Hi", 0));
            server_socket.write_all(&reply).await.unwrap();
        });

        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"Hi");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn vision_adds_short_random_padding_for_payloads_at_or_above_900_bytes() {
        let (client_socket, _server_socket) = tokio::io::duplex(256 * 1024);
        let stream = VisionStream::new(
            crate::record::RecordStream::test_tls13_plain(client_socket),
            uuid::Uuid::nil(),
        )
        .unwrap();
        let mut any_nonzero = false;
        for _ in 0..32 {
            let pad = stream.compute_padding(1024);
            assert!(pad < 256);
            if pad > 0 {
                any_nonzero = true;
            }
        }
        assert!(
            any_nonzero,
            "expected short random padding for >= 900B writes"
        );
    }

    fn hello_with_random(suite: u16, tls13: bool, random: [u8; 32]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&suite.to_be_bytes());
        body.push(0);
        if tls13 {
            body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
        } else {
            body.extend_from_slice(&[0, 0]);
        }
        let mut handshake = vec![2, 0, 0, body.len() as u8];
        handshake.extend(body);
        handshake
    }

    fn client_hello_record() -> Vec<u8> {
        let mut handshake = vec![1, 0, 0, 4, 3, 3, 0, 0];
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.append(&mut handshake);
        record
    }

    fn app_data_record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![0x17, 0x03, 0x03];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    async fn read_vision_frame(server: &mut DuplexStream, first: bool) -> (u8, Vec<u8>) {
        if first {
            let mut uuid_buf = [0u8; 16];
            server.read_exact(&mut uuid_buf).await.unwrap();
        }
        let mut hdr = [0u8; 5];
        server.read_exact(&mut hdr).await.unwrap();
        let command = hdr[0];
        let content_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let padding_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut content = vec![0u8; content_len];
        server.read_exact(&mut content).await.unwrap();
        let mut pad = vec![0u8; padding_len];
        server.read_exact(&mut pad).await.unwrap();
        (command, content)
    }

    #[test]
    fn inner_hrr_with_optional_ccs_waits_for_real_server_hello() {
        let hrr = tls_record(&hello_with_random(0x1301, true, HRR_RANDOM));
        let ccs = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
        let real_tls13 = tls_record(&hello(0x1302, true));

        // 1. HRR alone does NOT finalize server sniffing or set tls13.
        let mut sniff = InnerTls {
            remaining: 65536,
            ..Default::default()
        };
        sniff.observe(&hrr, true);
        assert!(!sniff.tls13, "HRR must not set tls13");
        assert!(!sniff.server.done, "HRR must keep server parser active");

        // 2. CCS followed by real TLS 1.3 ServerHello completes detection (1-byte chunks).
        let mut rest = Vec::new();
        rest.extend_from_slice(&ccs);
        rest.extend_from_slice(&real_tls13);
        for b in &rest {
            sniff.observe(&[*b], true);
        }
        assert!(sniff.tls);
        assert!(sniff.tls13);
        assert!(sniff.server.done);

        // 3. HRR followed by non-TLS1.3 (or 0x1305) real ServerHello sets tls=true, tls13=false.
        let mut sniff_other = InnerTls {
            remaining: 65536,
            ..Default::default()
        };
        let mut stream_other = Vec::new();
        stream_other.extend_from_slice(&hrr);
        stream_other.extend_from_slice(&ccs);
        stream_other.extend_from_slice(&tls_record(&hello(0xc02f, false)));
        sniff_other.observe(&stream_other, true);
        assert!(sniff_other.tls);
        assert!(!sniff_other.tls13);
        assert!(sniff_other.server.done);

        // 4. Duplicate HRR is rejected and finishes parser without setting tls13.
        let mut dup = TlsHello::default();
        let mut two_hrrs = Vec::new();
        two_hrrs.extend_from_slice(&hrr);
        two_hrrs.extend_from_slice(&hrr);
        assert_eq!(dup.observe(&two_hrrs), None);
        assert!(dup.done);
    }

    #[tokio::test]
    async fn vision_handles_inner_hrr_and_split_app_data_header_writes() {
        let (mut client, mut server) = pair().await;

        // 1. Client sends ClientHello1.
        let ch1 = client_hello_record();
        client.write_all(&ch1).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, content) = read_vision_frame(&mut server, true).await;
        assert_eq!(cmd, 0);
        assert_eq!(content, ch1);

        // 2. Server sends HRR + CCS wrapped in Vision frames.
        let mut hrr_payload = tls_record(&hello_with_random(0x1301, true, HRR_RANDOM));
        hrr_payload.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        let mut downlink = vec![0u8, 0];
        downlink.extend(frame(true, 0, &hrr_payload, 4));
        server.write_all(&downlink).await.unwrap();
        server.flush().await.unwrap();
        let mut read_back = vec![0u8; hrr_payload.len()];
        client.read_exact(&mut read_back).await.unwrap();
        assert_eq!(read_back, hrr_payload);
        assert!(!client.sniff.tls13);
        assert!(!client.sniff.server.done);

        // 3. Client sends CCS + ClientHello2; must remain in command=0 because HRR isn't final.
        let mut ch2 = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        ch2.extend(client_hello_record());
        client.write_all(&ch2).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, _) = read_vision_frame(&mut server, false).await;
        assert_eq!(cmd, 0, "ClientHello2 after HRR must keep padding");

        // 4. Server sends real TLS 1.3 ServerHello.
        let real_sh = tls_record(&hello(0x1301, true));
        server
            .write_all(&frame(false, 0, &real_sh, 4))
            .await
            .unwrap();
        server.flush().await.unwrap();
        let mut sh_buf = vec![0u8; real_sh.len()];
        client.read_exact(&mut sh_buf).await.unwrap();
        assert!(client.sniff.tls13);
        assert!(client.sniff.server.done);

        // 5. Client writes Application Data split across <3-byte chunks: [0x17, 0x03] then [0x03, ...].
        let app = app_data_record(b"finished-and-data");
        client.write_all(&app[..2]).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, part1) = read_vision_frame(&mut server, false).await;
        assert_eq!(cmd, 0);
        assert_eq!(part1, &app[..2]);

        client.write_all(&app[2..]).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, part2) = read_vision_frame(&mut server, false).await;
        assert_eq!(
            cmd, 2,
            "split 0x17 0x03 0x03 header must transition cleanly to command=2 direct copy"
        );
        assert_eq!(part2, &app[2..]);
        assert!(client.write_plain);
    }

    #[tokio::test]
    async fn vision_detects_coalesced_handshake_ccs_and_app_data_in_single_write() {
        let (mut client, mut server) = pair().await;

        // ClientHello1 + TLS 1.3 ServerHello.
        let ch1 = client_hello_record();
        client.write_all(&ch1).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, _) = read_vision_frame(&mut server, true).await;
        assert_eq!(cmd, 0);

        let real_sh = tls_record(&hello(0x1301, true));
        let mut downlink = vec![0u8, 0];
        downlink.extend(frame(true, 0, &real_sh, 2));
        server.write_all(&downlink).await.unwrap();
        server.flush().await.unwrap();
        let mut sh_buf = vec![0u8; real_sh.len()];
        client.read_exact(&mut sh_buf).await.unwrap();
        assert!(client.sniff.tls13 && client.sniff.server.done);

        // Coalesce Handshake + CCS + Application Data in one write: because a
        // Handshake (0x16) record is present, stay in command=0 (padding), then
        // switch to command=2 on the next clean complete AppData record.
        let mut coalesced = tls_record(&[0x0b, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00]);
        coalesced.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        coalesced.extend_from_slice(&app_data_record(b"encrypted-finished"));

        client.write_all(&coalesced).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, content) = read_vision_frame(&mut server, false).await;
        assert_eq!(
            cmd, 0,
            "coalesced Handshake+CCS+AppData write must stay padded while 0x16 is present"
        );
        assert_eq!(content, coalesced);
        assert!(!client.write_plain);

        // Next clean AppData record switches to direct copy.
        let app2 = app_data_record(b"clean-app-data");
        client.write_all(&app2).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, content) = read_vision_frame(&mut server, false).await;
        assert_eq!(cmd, 2);
        assert_eq!(content, app2);
        assert!(client.write_plain);
    }

    #[tokio::test]
    async fn vision_waits_for_complete_large_app_data_record_and_splits_coalesced_tail() {
        // 1. Large (>8192B) AppData record must NOT switch on the partial first chunk.
        let (mut client, mut server) = pair().await;
        client.write_all(&client_hello_record()).await.unwrap();
        client.flush().await.unwrap();
        let _ = read_vision_frame(&mut server, true).await;

        let real_sh = tls_record(&hello(0x1301, true));
        let mut downlink = vec![0u8, 0];
        downlink.extend(frame(true, 0, &real_sh, 2));
        server.write_all(&downlink).await.unwrap();
        server.flush().await.unwrap();
        client
            .read_exact(&mut vec![0u8; real_sh.len()])
            .await
            .unwrap();

        let big_payload = vec![0xABu8; 10_000];
        let big_app = app_data_record(&big_payload);
        client.write_all(&big_app).await.unwrap();
        client.flush().await.unwrap();
        let (cmd1, part1) = read_vision_frame(&mut server, false).await;
        assert_eq!(cmd1, 0, "mid-record chunk must stay padded (cmd=0)");
        let (cmd2, part2) = read_vision_frame(&mut server, false).await;
        assert_eq!(
            cmd2, 2,
            "completing chunk must switch to direct copy (cmd=2)"
        );
        let mut reassembled = part1;
        reassembled.extend(part2);
        assert_eq!(reassembled, big_app);
        assert!(client.write_plain);

        // 2. Coalesced [Complete AppData | Incomplete AppData]: splits at exact record boundary.
        let (mut client, mut server) = pair().await;
        client.write_all(&client_hello_record()).await.unwrap();
        client.flush().await.unwrap();
        let _ = read_vision_frame(&mut server, true).await;

        let mut downlink = vec![0u8, 0];
        downlink.extend(frame(true, 0, &real_sh, 2));
        server.write_all(&downlink).await.unwrap();
        server.flush().await.unwrap();
        client
            .read_exact(&mut vec![0u8; real_sh.len()])
            .await
            .unwrap();

        let rec1 = app_data_record(b"first-complete-record");
        let rec2 = app_data_record(b"second-record-after-switch");
        let split = rec2.len() - 5;
        let mut combined = rec1.clone();
        combined.extend_from_slice(&rec2[..split]);
        // Write [rec1 | incomplete rec2]: poll_write consumes rec1 with cmd=2 and leaves
        // the trailing incomplete rec2 bytes to be sent unpadded after switching.
        client.write_all(&combined).await.unwrap();
        client.write_all(&rec2[split..]).await.unwrap();
        client.flush().await.unwrap();
        let (cmd, framed_part) = read_vision_frame(&mut server, false).await;
        assert_eq!(cmd, 2);
        assert_eq!(framed_part, rec1);
        let mut direct_tail = vec![0u8; rec2.len()];
        server.read_exact(&mut direct_tail).await.unwrap();
        assert_eq!(direct_tail, rec2);
    }
}
