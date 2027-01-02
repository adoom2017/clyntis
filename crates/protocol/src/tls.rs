//! BoringSSL-only TLS transport and browser ClientHello profiles.
use crate::{
    BoxStream,
    record::{RecordBoundedStream, RecordStream},
};
use anyhow::{Context as _, Result, ensure};
use boring::{
    error::{ErrLib, ErrorStack},
    ssl::{
        CertificateCompressionAlgorithm, CertificateCompressor, ErrorCode, SslAcceptor, SslAlert,
        SslConnector, SslMethod, SslMode, SslOptions, SslSession, SslSessionCacheMode,
        SslVerifyError, SslVerifyMode, SslVersion,
    },
    x509::{
        X509, X509VerifyError,
        store::{X509Store, X509StoreBuilder},
    },
};
use foreign_types_shared::{ForeignType, ForeignTypeRef};
use rand::seq::SliceRandom;
use sha2::{Digest as _, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Default)]
pub struct Clock {
    offset_ms: std::sync::atomic::AtomicI64,
}
impl Clock {
    pub fn set_offset(&self, millis: i64) {
        self.offset_ms
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn unix_seconds(&self) -> Option<i64> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis() as i128;
        let adjusted = now + i128::from(self.offset_ms.load(std::sync::atomic::Ordering::Relaxed));
        (adjusted >= 0).then_some((adjusted / 1000) as i64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsFingerprint {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    _360,
    Qq,
    Random,
    Randomized,
    Native,
}

const CHROME_TWO_WEEK_BASE_VERSION: u32 = 153;
const CHROME_TWO_WEEK_RELEASED_DAYS: i64 = 20_704; // 2026-09-08
const FIREFOX_TWO_WEEK_BASE_VERSION: u32 = 155;
const FIREFOX_TWO_WEEK_RELEASED_DAYS: i64 = 20_697; // 2026-09-01

/// HTTP/2 client SETTINGS profile aligned with Xray-core's `common/http2`
/// browser imitations (`Chromium`, `Firefox`, `Safari`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2BrowserProfile {
    pub header_table_size: Option<u32>,
    pub enable_push: bool,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: u32,
    pub initial_connection_window_size: u32,
    pub max_header_list_size: Option<u32>,
}

impl H2BrowserProfile {
    pub fn for_fingerprint(kind: TlsFingerprint) -> Self {
        match kind {
            TlsFingerprint::Firefox => Self {
                header_table_size: Some(65_536),
                enable_push: false,
                max_concurrent_streams: None,
                initial_window_size: 131_072,
                initial_connection_window_size: 12_582_912,
                max_header_list_size: None,
            },
            TlsFingerprint::Safari | TlsFingerprint::Ios => Self {
                header_table_size: None,
                enable_push: false,
                max_concurrent_streams: Some(100),
                initial_window_size: 2_097_152,
                initial_connection_window_size: 10_485_760,
                max_header_list_size: None,
            },
            TlsFingerprint::Chrome
            | TlsFingerprint::Android
            | TlsFingerprint::Edge
            | TlsFingerprint::_360
            | TlsFingerprint::Qq
            | TlsFingerprint::Random
            | TlsFingerprint::Randomized
            | TlsFingerprint::Native => Self {
                header_table_size: Some(65_536),
                enable_push: false,
                max_concurrent_streams: None,
                initial_window_size: 6_291_456,
                initial_connection_window_size: 15_663_105,
                max_header_list_size: Some(262_144),
            },
        }
    }

    pub fn apply(&self, builder: &mut h2::client::Builder) {
        builder
            .enable_push(self.enable_push)
            .initial_window_size(self.initial_window_size)
            .initial_connection_window_size(self.initial_connection_window_size);
        if let Some(size) = self.header_table_size {
            builder.header_table_size(size);
        }
        if let Some(limit) = self.max_concurrent_streams {
            builder.max_concurrent_streams(limit);
        }
        if let Some(limit) = self.max_header_list_size {
            builder.max_header_list_size(limit);
        }
    }

    /// Clamps HTTP/2 stream and connection receive windows (e.g. for mobile
    /// NetworkExtension / VpnService memory budgets) without changing other
    /// browser settings.
    pub fn with_window_caps(mut self, max_stream_window: u32, max_connection_window: u32) -> Self {
        self.initial_window_size = self.initial_window_size.min(max_stream_window);
        self.initial_connection_window_size = self
            .initial_connection_window_size
            .min(max_connection_window);
        self
    }
}

pub(crate) fn two_week_browser_version(
    base_version: u32,
    released_unix_days: i64,
    now_unix_secs: i64,
) -> u32 {
    let days = (now_unix_secs / 86_400) - released_unix_days - 7;
    base_version + (days.max(0) / 16) as u32
}

/// Computes a browser `User-Agent` matching `kind` at `now_unix_secs`,
/// advancing Chromium/Firefox major versions on their two-week release cadence.
pub fn browser_user_agent_at(kind: TlsFingerprint, now_unix_secs: i64) -> String {
    let ch = two_week_browser_version(
        CHROME_TWO_WEEK_BASE_VERSION,
        CHROME_TWO_WEEK_RELEASED_DAYS,
        now_unix_secs,
    );
    let ff = two_week_browser_version(
        FIREFOX_TWO_WEEK_BASE_VERSION,
        FIREFOX_TWO_WEEK_RELEASED_DAYS,
        now_unix_secs,
    );
    match kind {
        TlsFingerprint::Firefox => {
            format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{ff}.0) Gecko/20100101 Firefox/{ff}.0")
        }
        TlsFingerprint::Safari => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15".to_owned()
        }
        TlsFingerprint::Ios => {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Mobile/15E148 Safari/604.1".to_owned()
        }
        TlsFingerprint::Android => {
            format!("Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ch}.0.0.0 Mobile Safari/537.36")
        }
        TlsFingerprint::Edge => {
            format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ch}.0.0.0 Safari/537.36 Edg/{ch}.0.0.0")
        }
        TlsFingerprint::Chrome
        | TlsFingerprint::_360
        | TlsFingerprint::Qq
        | TlsFingerprint::Random
        | TlsFingerprint::Randomized
        | TlsFingerprint::Native => {
            format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ch}.0.0.0 Safari/537.36")
        }
    }
}

pub fn browser_user_agent(kind: TlsFingerprint) -> String {
    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    browser_user_agent_at(kind, now_unix_secs)
}

impl TlsFingerprint {
    pub fn parse(value: &str) -> Result<Self> {
        Ok(match value.to_ascii_lowercase().as_str() {
            "" | "chrome" => Self::Chrome,
            "firefox" => Self::Firefox,
            "safari" => Self::Safari,
            "ios" => Self::Ios,
            "android" => Self::Android,
            "edge" => Self::Edge,
            "360" => Self::_360,
            "qq" => Self::Qq,
            "random" => Self::Random,
            "randomized" => Self::Randomized,
            "native" => Self::Native,
            "rustls" => {
                anyhow::bail!("TLS profile 'rustls' is unavailable; this build uses BoringSSL only")
            }
            other => anyhow::bail!("unknown TLS client fingerprint: {other}"),
        })
    }
    fn resolve(self) -> Self {
        if self != Self::Random {
            return self;
        }
        *[
            Self::Chrome,
            Self::Firefox,
            Self::Safari,
            Self::Ios,
            Self::Android,
            Self::Edge,
            Self::_360,
            Self::Qq,
        ]
        .choose(&mut rand::thread_rng())
        .unwrap()
    }
}

#[derive(Clone, Debug)]
pub struct TlsProfile {
    pub cipher_list: &'static str,
    pub curves: &'static str,
    pub sigalgs: &'static str,
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub key_shares: &'static [u16],
    pub extension_order: &'static [u16],
    pub certificate_compression: &'static [CertificateCompression],
    pub tls13_ciphers: &'static [u16],
    pub delegated_credential_sigalgs: &'static [u16],
    pub record_size_limit: u16,
    pub alps: bool,
    pub alps_new_codepoint: bool,
    pub empty_trust_anchors: bool,
    pub signed_cert_timestamps: bool,
    pub session_ticket: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum CertificateCompression {
    Zlib,
    Brotli,
    Zstd,
}

const MAX_CERT_CHAIN_BYTES: u64 = 256 * 1024;

fn decompress_bounded<R: std::io::Read, W: std::io::Write>(
    reader: R,
    output: &mut W,
) -> std::io::Result<()> {
    let mut limited = reader.take(MAX_CERT_CHAIN_BYTES + 1);
    let written = std::io::copy(&mut limited, output)?;
    if written > MAX_CERT_CHAIN_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed TLS certificate chain exceeds limit",
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct ZlibCertificateDecompressor;
impl CertificateCompressor for ZlibCertificateDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;
    fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        decompress_bounded(flate2::read::ZlibDecoder::new(input), output)
    }
}

#[derive(Debug, Default)]
struct BrotliCertificateDecompressor;
impl CertificateCompressor for BrotliCertificateDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;
    fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        decompress_bounded(brotli::Decompressor::new(input, 4096), output)
    }
}

#[derive(Debug, Default)]
struct ZstdCertificateDecompressor;
impl CertificateCompressor for ZstdCertificateDecompressor {
    // boring 5.2.0 exposes only the RFC 8879 ZLIB and Brotli constants even
    // though the ABI type is a single u16. Keep this pinned representation in
    // one place until the wrapper exposes ZSTD (IANA algorithm 3).
    const ALGORITHM: CertificateCompressionAlgorithm =
        unsafe { std::mem::transmute::<u16, CertificateCompressionAlgorithm>(3) };
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;
    fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        decompress_bounded(zstd::stream::read::Decoder::new(input)?, output)
    }
}

#[derive(Clone, Debug)]
pub struct BrowserProfile {
    pub name: &'static str,
    pub browser_version: &'static str,
    pub source: &'static str,
    pub fixture_sha256: &'static str,
    pub default_alpn: &'static [&'static str],
    pub tls: TlsProfile,
}

const CHROMIUM_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
const FIREFOX_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";
const SAFARI_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA";
const CHROMIUM_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
const FIREFOX_SIGALGS: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1";
const SAFARI_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1";
/// TLS group code points used in key-share lists.
const X25519_MLKEM768: u16 = 0x11ec;
const X25519: u16 = 29;
const KEY_SHARES_CHROME: &[u16] = &[0x11ec, 29];
const KEY_SHARES_FIREFOX: &[u16] = &[0x11ec, 29, 23];
const KEY_SHARES_SAFARI: &[u16] = &[0x11ec, 29];
const KEY_SHARES_CLASSIC: &[u16] = &[29, 23];
const KEY_SHARES_P256_FIRST: &[u16] = &[23, 29];
const KEY_SHARE_X25519: &[u16] = &[29];
const FIREFOX_EXTENSIONS: &[u16] = &[
    0, 23, 65281, 10, 11, 35, 16, 5, 34, 18, 51, 43, 13, 45, 28, 27, 65037,
];
const CHROMIUM_TLS13_CIPHERS: &[u16] = &[0x1301, 0x1302, 0x1303];
const FIREFOX_TLS13_CIPHERS: &[u16] = &[0x1301, 0x1303, 0x1302];
const ALT_TLS13_CIPHERS: &[u16] = &[0x1302, 0x1301, 0x1303];
const FIREFOX_DELEGATED_CREDENTIAL_SIGALGS: &[u16] = &[0x0403, 0x0503, 0x0603, 0x0203];
const SAFARI_EXTENSIONS: &[u16] = &[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27];
const CHROMIUM_LEGACY_EXTENSIONS: &[u16] = &[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 43, 45];

fn profile(kind: TlsFingerprint) -> BrowserProfile {
    let kind = kind.resolve();
    let (name, version, ciphers, curves, grease, permute, ech, shares, extensions) = match kind {
        TlsFingerprint::Chrome => (
            "chrome",
            "149",
            CHROMIUM_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384",
            true,
            true,
            true,
            KEY_SHARES_CHROME,
            &[][..],
        ),
        TlsFingerprint::Android => (
            "android",
            "Chrome 149",
            CHROMIUM_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384",
            true,
            true,
            true,
            KEY_SHARES_CHROME,
            &[][..],
        ),
        TlsFingerprint::Edge => (
            "edge",
            "148",
            CHROMIUM_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384",
            true,
            true,
            true,
            KEY_SHARES_CHROME,
            &[][..],
        ),
        TlsFingerprint::Firefox => (
            "firefox",
            "151",
            FIREFOX_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
            false,
            false,
            true,
            KEY_SHARES_FIREFOX,
            FIREFOX_EXTENSIONS,
        ),
        TlsFingerprint::Safari => (
            "safari",
            "26.4",
            SAFARI_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            true,
            false,
            false,
            KEY_SHARES_SAFARI,
            SAFARI_EXTENSIONS,
        ),
        TlsFingerprint::Ios => (
            "ios",
            "Safari 26.4",
            SAFARI_CIPHERS,
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            true,
            false,
            false,
            KEY_SHARES_SAFARI,
            SAFARI_EXTENSIONS,
        ),
        TlsFingerprint::_360 => (
            "360",
            "uTLS preset",
            CHROMIUM_CIPHERS,
            "X25519:P-256:P-384",
            true,
            false,
            false,
            KEY_SHARES_CLASSIC,
            CHROMIUM_LEGACY_EXTENSIONS,
        ),
        TlsFingerprint::Qq => (
            "qq",
            "uTLS preset",
            CHROMIUM_CIPHERS,
            "X25519:P-256:P-384",
            true,
            false,
            false,
            KEY_SHARES_CLASSIC,
            CHROMIUM_LEGACY_EXTENSIONS,
        ),
        TlsFingerprint::Randomized => (
            "randomized",
            "constrained",
            CHROMIUM_CIPHERS,
            "X25519:P-256:P-384",
            true,
            true,
            false,
            KEY_SHARES_CLASSIC,
            &[][..],
        ),
        TlsFingerprint::Native => (
            "native",
            "BoringSSL 5.2.0",
            CHROMIUM_CIPHERS,
            "X25519:P-256:P-384",
            false,
            false,
            false,
            KEY_SHARES_CLASSIC,
            &[][..],
        ),
        TlsFingerprint::Random => unreachable!(),
    };
    let sigalgs = match kind {
        TlsFingerprint::Firefox => FIREFOX_SIGALGS,
        TlsFingerprint::Safari | TlsFingerprint::Ios => SAFARI_SIGALGS,
        _ => CHROMIUM_SIGALGS,
    };
    let certificate_compression = match kind {
        TlsFingerprint::Firefox => &[
            CertificateCompression::Zlib,
            CertificateCompression::Brotli,
            CertificateCompression::Zstd,
        ][..],
        TlsFingerprint::Safari | TlsFingerprint::Ios => &[CertificateCompression::Zlib][..],
        TlsFingerprint::Native => &[][..],
        _ => &[CertificateCompression::Brotli][..],
    };
    let alps_new_codepoint = matches!(
        kind,
        TlsFingerprint::Chrome | TlsFingerprint::Android | TlsFingerprint::Edge
    );
    let alps = matches!(
        kind,
        TlsFingerprint::Chrome | TlsFingerprint::Android | TlsFingerprint::Edge
    );
    let empty_trust_anchors = alps;
    let tls13_ciphers = if kind == TlsFingerprint::Firefox {
        FIREFOX_TLS13_CIPHERS
    } else {
        CHROMIUM_TLS13_CIPHERS
    };
    let delegated_credential_sigalgs = if kind == TlsFingerprint::Firefox {
        FIREFOX_DELEGATED_CREDENTIAL_SIGALGS
    } else {
        &[]
    };
    let record_size_limit = if kind == TlsFingerprint::Firefox {
        0x4001
    } else {
        0
    };
    let signed_cert_timestamps = kind != TlsFingerprint::Native;
    let session_ticket = !matches!(kind, TlsFingerprint::Safari | TlsFingerprint::Ios);
    let fixture_sha256 = match kind {
        TlsFingerprint::Chrome => {
            "6c909d834bd3a689b7b7d61c52963700cb7b1f1ab0b09184261131ebac86636b"
        }
        TlsFingerprint::Android => {
            "6c909d834bd3a689b7b7d61c52963700cb7b1f1ab0b09184261131ebac86636b"
        }
        TlsFingerprint::Firefox => {
            "bbaf12e4f0e0a9dee376d9ddbdc25d259f6f714e200ab2780f71c6332ec1d261"
        }
        TlsFingerprint::Safari => {
            "2c1be1d61a5894dceecf19b118e4e172fdea08e76891d7090b38499856552fac"
        }
        TlsFingerprint::Ios => "2c1be1d61a5894dceecf19b118e4e172fdea08e76891d7090b38499856552fac",
        TlsFingerprint::Edge => "6c909d834bd3a689b7b7d61c52963700cb7b1f1ab0b09184261131ebac86636b",
        TlsFingerprint::_360 => "02185a57acbe8c5f282b94b81403320e0d4aa2ea9000ec7da1d54318ce41a4d0",
        TlsFingerprint::Qq => "02185a57acbe8c5f282b94b81403320e0d4aa2ea9000ec7da1d54318ce41a4d0",
        TlsFingerprint::Randomized => {
            "c3cca695dec7a0de8d218e1c2c427458a26f454254591fd67b286317121d6ef3"
        }
        TlsFingerprint::Native => {
            "b0c52a333cb193cafd5f0f90747b366fa22eb38f3c037d57e96789d7520e59ee"
        }
        TlsFingerprint::Random => unreachable!(),
    };
    let source = match kind {
        TlsFingerprint::Chrome => {
            "direct Chrome for Testing 149.0.7827.155 Win64 capture; 2026-09-20"
        }
        TlsFingerprint::Firefox => "direct Mozilla Firefox 151.0.1 Win64 capture; 2026-09-20",
        _ => "wreq-util browser profiles and Mihomo/uTLS presets; catalog 2026-09-18",
    };
    BrowserProfile {
        name,
        browser_version: version,
        source,
        fixture_sha256,
        default_alpn: if kind == TlsFingerprint::Native {
            &[]
        } else {
            &["h2", "http/1.1"]
        },
        tls: TlsProfile {
            cipher_list: ciphers,
            curves,
            sigalgs,
            grease,
            permute_extensions: permute,
            ech_grease: ech,
            key_shares: shares,
            extension_order: extensions,
            certificate_compression,
            tls13_ciphers,
            delegated_credential_sigalgs,
            record_size_limit,
            alps,
            alps_new_codepoint,
            empty_trust_anchors,
            signed_cert_timestamps,
            session_ticket,
        },
    }
}

fn randomized_profile() -> BrowserProfile {
    randomized_profile_with_rng(&mut rand::thread_rng())
}

fn randomized_profile_with_rng(rng: &mut impl rand::Rng) -> BrowserProfile {
    let mut selected = profile(TlsFingerprint::Randomized);
    selected.tls.cipher_list = *[CHROMIUM_CIPHERS, FIREFOX_CIPHERS, SAFARI_CIPHERS]
        .choose(rng)
        .unwrap();
    selected.tls.tls13_ciphers = *[
        CHROMIUM_TLS13_CIPHERS,
        FIREFOX_TLS13_CIPHERS,
        ALT_TLS13_CIPHERS,
    ]
    .choose(rng)
    .unwrap();
    selected.tls.sigalgs = *[CHROMIUM_SIGALGS, FIREFOX_SIGALGS, SAFARI_SIGALGS]
        .choose(rng)
        .unwrap();
    // Key shares must be an ordered subsequence of the supported groups.
    // Include both PQ (X25519MLKEM768) and classic-only group orders.
    const CURVE_SHARE_OPTIONS: &[(&str, &[&[u16]])] = &[
        (
            "X25519MLKEM768:X25519:P-256:P-384",
            &[KEY_SHARES_CHROME, KEY_SHARE_X25519],
        ),
        (
            "X25519MLKEM768:X25519:P-256:P-384:P-521",
            &[KEY_SHARES_FIREFOX, KEY_SHARES_SAFARI, KEY_SHARE_X25519],
        ),
        (
            "X25519:P-256:P-384",
            &[KEY_SHARES_CLASSIC, KEY_SHARE_X25519],
        ),
        (
            "X25519:P-384:P-256",
            &[KEY_SHARES_CLASSIC, KEY_SHARE_X25519],
        ),
        (
            "P-256:X25519:P-384",
            &[KEY_SHARES_P256_FIRST, KEY_SHARE_X25519],
        ),
    ];
    let (curves, share_choices) = CURVE_SHARE_OPTIONS.choose(rng).unwrap();
    selected.tls.curves = curves;
    selected.tls.key_shares = share_choices.choose(rng).unwrap();
    selected.tls.grease = rng.gen_bool(0.5);
    selected.tls.permute_extensions = true;
    selected.tls.extension_order = &[];
    const CERT_COMPRESSIONS: &[&[CertificateCompression]] = &[
        &[],
        &[CertificateCompression::Zlib],
        &[CertificateCompression::Brotli],
        &[CertificateCompression::Zlib, CertificateCompression::Brotli],
    ];
    selected.tls.certificate_compression = CERT_COMPRESSIONS.choose(rng).unwrap();
    selected.tls.ech_grease = rng.gen_bool(0.5);
    selected.tls.session_ticket = rng.gen_bool(0.5);
    selected.tls.signed_cert_timestamps = rng.gen_bool(0.75);
    selected.tls.record_size_limit = if rng.gen_bool(0.3) { 0x4001 } else { 0 };
    selected.tls.empty_trust_anchors = rng.gen_bool(0.3);
    selected
}

#[derive(Clone, Debug)]
pub struct TlsConnectConfig {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub verify_cert: bool,
    pub fingerprint: TlsFingerprint,
    pub reality: Option<clyntis_config::Reality>,
}

/// Extended per-connection TLS options: SHA-256 certificate pinning, custom CA
/// roots, and Encrypted Client Hello (ECH) config list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsExtras {
    pub pin_sha256: Option<[u8; 32]>,
    pub custom_ca_pem: Option<Vec<u8>>,
    pub ech_config_list: Option<Vec<u8>>,
}

impl TlsExtras {
    pub fn is_empty(&self) -> bool {
        self.pin_sha256.is_none() && self.custom_ca_pem.is_none() && self.ech_config_list.is_none()
    }

    pub fn from_proxy(proxy: &clyntis_config::Proxy) -> Result<Self> {
        let pin_sha256 = proxy
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(clyntis_config::parse_sha256_fingerprint)
            .transpose()?;
        let mut ca_pem = Vec::new();
        if let Some(ca_str) = proxy
            .ca_str
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ca_pem.extend_from_slice(ca_str.as_bytes());
            if !ca_pem.ends_with(b"\n") {
                ca_pem.push(b'\n');
            }
        }
        if let Some(ca_path) = proxy.ca.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let bytes = std::fs::read(ca_path)
                .with_context(|| format!("failed to read custom CA file {ca_path}"))?;
            ca_pem.extend_from_slice(&bytes);
        }
        let custom_ca_pem = (!ca_pem.is_empty()).then_some(ca_pem);
        let ech_config_list = match proxy.ech_opts.as_ref() {
            Some(ech) if ech.enable => ech
                .config
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(clyntis_config::decode_reality_base64)
                .transpose()?,
            _ => None,
        };
        Ok(Self {
            pin_sha256,
            custom_ca_pem,
            ech_config_list,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ContextKey {
    profile: TlsFingerprint,
    alpn: Vec<String>,
    verify: bool,
    reality: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    context: ContextKey,
    server_name: String,
}
static CONTEXTS: OnceLock<Mutex<HashMap<ContextKey, SslConnector>>> = OnceLock::new();
/// The webpki roots, parsed once and shared by every verifying context: a
/// context with its own copy holds about 1.2 MiB, and contexts are cached by
/// profile/ALPN/verification mode rather than per server name.
static ROOTS: OnceLock<X509Store> = OnceLock::new();

fn session_server_name_index() -> boring::ex_data::Index<boring::ssl::Ssl, String> {
    static INDEX: OnceLock<boring::ex_data::Index<boring::ssl::Ssl, String>> = OnceLock::new();
    *INDEX.get_or_init(|| boring::ssl::Ssl::new_ex_index().expect("Ssl ex_data index"))
}

fn roots() -> Result<&'static X509Store> {
    if let Some(store) = ROOTS.get() {
        return Ok(store);
    }
    let mut builder = X509StoreBuilder::new()?;
    for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(root.as_ref()) {
            let _ = builder.add_cert(cert);
        }
    }
    Ok(ROOTS.get_or_init(|| builder.build()))
}
static SESSIONS: OnceLock<Mutex<VecDeque<(SessionKey, SslSession)>>> = OnceLock::new();

fn store_session(key: SessionKey, session: SslSession) {
    let mut sessions = SESSIONS.get_or_init(Default::default).lock().unwrap();
    sessions.retain(|(stored, _)| stored != &key);
    sessions.push_back((key, session));
    while sessions.len() > 256 {
        sessions.pop_front();
    }
}

fn take_session(key: &SessionKey) -> Option<SslSession> {
    let mut sessions = SESSIONS.get_or_init(Default::default).lock().unwrap();
    let index = sessions.iter().rposition(|(stored, _)| stored == key)?;
    sessions.remove(index).map(|(_, session)| session)
}

/// Drops cached TLS contexts and resumed sessions while keeping the shared
/// root certificate store intact.
pub fn clear_caches() {
    if let Some(contexts) = CONTEXTS.get() {
        let mut contexts = contexts.lock().unwrap();
        contexts.clear();
        contexts.shrink_to_fit();
    }
    if let Some(sessions) = SESSIONS.get() {
        let mut sessions = sessions.lock().unwrap();
        sessions.clear();
        sessions.shrink_to_fit();
    }
}

fn alpn_wire(alpn: &[String]) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    for item in alpn {
        ensure!(
            !item.is_empty() && item.len() <= 255,
            "invalid ALPN protocol"
        );
        wire.push(item.len() as u8);
        wire.extend_from_slice(item.as_bytes());
    }
    Ok(wire)
}

fn build_custom_store(custom_ca_pem: &[u8]) -> Result<X509Store> {
    let certs =
        X509::stack_from_pem(custom_ca_pem).context("invalid PEM in custom CA certificates")?;
    ensure!(!certs.is_empty(), "custom CA PEM contains no certificates");
    let mut builder = X509StoreBuilder::new()?;
    let mut added = 0usize;
    for cert in certs {
        if builder.add_cert(cert).is_ok() {
            added += 1;
        }
    }
    ensure!(added > 0, "custom CA PEM contains no usable certificates");
    for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(root.as_ref()) {
            let _ = builder.add_cert(cert);
        }
    }
    Ok(builder.build())
}

fn cert_matches_pin(ssl: &boring::ssl::SslRef, expected: &[u8; 32]) -> bool {
    let matches = |cert: &boring::x509::X509Ref| -> bool {
        if let Ok(der) = cert.to_der() {
            let digest: [u8; 32] = Sha256::digest(&der).into();
            if digest == *expected {
                return true;
            }
        }
        if let Ok(pkey) = cert.public_key()
            && let Ok(spki) = pkey.public_key_to_der()
        {
            let spki_digest: [u8; 32] = Sha256::digest(&spki).into();
            if spki_digest == *expected {
                return true;
            }
        }
        false
    };
    if let Some(leaf) = ssl.peer_certificate()
        && matches(&leaf)
    {
        return true;
    }
    if let Some(chain) = ssl.peer_cert_chain() {
        for cert in chain {
            if matches(cert) {
                return true;
            }
        }
    }
    false
}

fn install_pin_verify(
    ssl: &mut boring::ssl::Ssl,
    pin: [u8; 32],
    verify_chain: bool,
    verify_name: bool,
    server_name: String,
    clock: Arc<Clock>,
    custom_store: Option<Arc<X509Store>>,
) {
    ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl_ref| {
        if !cert_matches_pin(ssl_ref, &pin) {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }
        if verify_chain
            && !verify_peer_chain_with_store(
                ssl_ref,
                &server_name,
                &clock,
                verify_name,
                custom_store.as_deref(),
            )
        {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }
        Ok(())
    });
}

fn apply_ech_config_list(ssl: &mut boring::ssl::SslRef, ech_config_list: &[u8]) -> Result<()> {
    ensure!(!ech_config_list.is_empty(), "empty ECH config list");
    // Do not combine fake ECH GREASE with a real ECHConfigList.
    ssl.set_enable_ech_grease(false);
    // SAFETY: `ssl` is a valid BoringSSL `SSL*` and `ech_config_list` is valid for its length.
    let ok = unsafe {
        boring_sys::SSL_set1_ech_config_list(
            ssl.as_ptr(),
            ech_config_list.as_ptr(),
            ech_config_list.len(),
        )
    };
    ensure!(ok == 1, "invalid ECH config list");
    Ok(())
}

fn build_connector(
    profile: &BrowserProfile,
    alpn: &[String],
    verify: bool,
    reality: bool,
    context_key: Option<ContextKey>,
    custom_store: Option<&X509Store>,
) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_mode(SslMode::RELEASE_BUFFERS);
    builder.set_min_proto_version(Some(if reality {
        SslVersion::TLS1_3
    } else {
        SslVersion::TLS1_2
    }))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_cipher_list(profile.tls.cipher_list)?;
    builder.set_curves_list(profile.tls.curves)?;
    builder.set_sigalgs_list(profile.tls.sigalgs)?;
    builder.set_grease_enabled(profile.tls.grease);
    builder.set_permute_extensions(profile.tls.permute_extensions);
    builder.enable_ocsp_stapling();
    if profile.tls.signed_cert_timestamps {
        builder.enable_signed_cert_timestamps();
    }
    builder.set_alpn_protos(&alpn_wire(alpn)?)?;
    builder.set_session_cache_mode(if reality || custom_store.is_some() {
        SslSessionCacheMode::OFF
    } else {
        SslSessionCacheMode::CLIENT
    });
    builder.set_session_cache_size(256);
    if let Some(context) = context_key {
        let index = session_server_name_index();
        builder.set_new_session_callback(move |ssl, session| {
            if let Some(server_name) = ssl.ex_data(index).cloned() {
                store_session(
                    SessionKey {
                        context: context.clone(),
                        server_name,
                    },
                    session,
                );
            }
        });
    }
    if !profile.tls.session_ticket {
        builder.set_options(SslOptions::NO_TICKET);
    }
    for algorithm in profile.tls.certificate_compression {
        match algorithm {
            CertificateCompression::Zlib => {
                builder.add_certificate_compression_algorithm(ZlibCertificateDecompressor)?
            }
            CertificateCompression::Brotli => {
                builder.add_certificate_compression_algorithm(BrotliCertificateDecompressor)?
            }
            CertificateCompression::Zstd => {
                builder.add_certificate_compression_algorithm(ZstdCertificateDecompressor)?
            }
        }
    }
    if verify && !reality {
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_cert_store_ref(match custom_store {
            Some(store) => store,
            None => roots()?,
        });
    } else {
        builder.set_verify(SslVerifyMode::NONE);
    }
    let connector = builder.build();
    if reality {
        crate::reality::configure_context(connector.context());
    }
    Ok(connector)
}

#[cfg(test)]
fn connector(
    config: &TlsConnectConfig,
    check_name: bool,
) -> Result<(
    SslConnector,
    BrowserProfile,
    Vec<String>,
    Option<SessionKey>,
)> {
    connector_with_extras(config, check_name, &TlsExtras::default(), None)
}

fn connector_with_extras(
    config: &TlsConnectConfig,
    check_name: bool,
    extras: &TlsExtras,
    custom_store: Option<&X509Store>,
) -> Result<(
    SslConnector,
    BrowserProfile,
    Vec<String>,
    Option<SessionKey>,
)> {
    let selected = config.fingerprint.resolve();
    let profile = if selected == TlsFingerprint::Randomized {
        randomized_profile()
    } else {
        profile(selected)
    };
    let alpn = if config.alpn.is_empty() {
        profile
            .default_alpn
            .iter()
            .map(|v| (*v).to_owned())
            .collect()
    } else {
        config.alpn.clone()
    };
    let reality = config.reality.is_some();
    let verify = config.verify_cert && !reality && extras.pin_sha256.is_none();
    // Connections with custom name checks, pinning, custom CA, or real ECH do
    // not share the global connector/session caches.
    if selected == TlsFingerprint::Randomized || (!reality && !check_name) || !extras.is_empty() {
        return Ok((
            build_connector(&profile, &alpn, verify, reality, None, custom_store)?,
            profile,
            alpn,
            None,
        ));
    }
    let context_key = ContextKey {
        profile: selected,
        alpn: alpn.clone(),
        verify,
        reality,
    };
    let session_key = (!reality).then(|| SessionKey {
        context: context_key.clone(),
        server_name: config.server_name.clone(),
    });
    let cache = CONTEXTS.get_or_init(Default::default);
    if let Some(found) = cache.lock().unwrap().get(&context_key).cloned() {
        return Ok((found, profile, alpn, session_key));
    }
    let built = build_connector(
        &profile,
        &alpn,
        verify,
        reality,
        (!reality).then(|| context_key.clone()),
        None,
    )?;
    let result = built.clone();
    let mut cache = cache.lock().unwrap();
    if cache.len() >= 64 {
        cache.clear();
    }
    cache.insert(context_key, built);
    Ok((result, profile, alpn, session_key))
}

#[cfg(test)]
fn configure_ssl(
    config: &TlsConnectConfig,
    clock: &Arc<Clock>,
) -> Result<(boring::ssl::Ssl, BrowserProfile)> {
    configure_ssl_with_extras(config, clock, true, &TlsExtras::default(), None)
}

fn normalize_server_name(name: &str) -> &str {
    name.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or(name)
}

/// `check_name: false` verifies the chain without the server name.
fn configure_ssl_with_extras(
    config: &TlsConnectConfig,
    clock: &Arc<Clock>,
    check_name: bool,
    extras: &TlsExtras,
    custom_store: Option<Arc<X509Store>>,
) -> Result<(boring::ssl::Ssl, BrowserProfile)> {
    let custom_store = match custom_store {
        Some(store) => Some(store),
        None => extras
            .custom_ca_pem
            .as_deref()
            .map(build_custom_store)
            .transpose()?
            .map(Arc::new),
    };
    let (connector, profile, alpn, session_key) =
        connector_with_extras(config, check_name, extras, custom_store.as_deref())?;
    let mut configured = connector.configure()?;
    let verify_name =
        check_name && config.verify_cert && config.reality.is_none() && extras.pin_sha256.is_none();
    configured.set_verify_hostname(verify_name);
    let server_name = normalize_server_name(&config.server_name);
    let mut ssl = configured.into_ssl(server_name)?;
    if verify_name && let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
        ssl.verify_param_mut().set_ip(ip)?;
    }
    if let Some(key) = session_key.as_ref() {
        ssl.set_ex_data(session_server_name_index(), key.server_name.clone());
        if let Some(session) = take_session(key) {
            // SAFETY: the cached session came from the same server/profile/ALPN and
            // verification context. BoringSSL takes its own reference on success.
            unsafe { ssl.set_session(&session)? };
        }
    }
    if config.reality.is_some() {
        // Fail-closed default until `connect_xtls_with_extras` installs the
        // mid-handshake REALITY + CA-fallback custom verifier.
        ssl.set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
        });
        // Preserve the browser profile's exact advertised sigalg list while
        // accepting Xray's authenticated ephemeral Ed25519 CertificateVerify.
        unsafe {
            boring_sys::SSL_set_allow_unadvertised_peer_sigalg(ssl.as_ptr(), 1);
            boring_sys::SSL_set_reuse_x25519_key_share(ssl.as_ptr(), 1);
        }
    } else if let Some(pin) = extras.pin_sha256 {
        install_pin_verify(
            &mut ssl,
            pin,
            config.verify_cert,
            check_name && config.verify_cert,
            server_name.to_owned(),
            clock.clone(),
            custom_store,
        );
    }
    if let Some(now) = clock.unix_seconds() {
        ssl.verify_param_mut().set_time(now as _);
    }
    // mihomo's `support-x25519mlkem768: false` asks REALITY not to offer the
    // hybrid group at all; absent keeps the profile (see clyntis_config::Reality).
    let without_mlkem = config
        .reality
        .as_ref()
        .is_some_and(|r| r.support_x25519mlkem768 == Some(false));
    let key_shares = if without_mlkem {
        let shares: Vec<u16> = profile
            .tls
            .key_shares
            .iter()
            .copied()
            .filter(|&group| group != X25519_MLKEM768)
            .collect();
        if shares.is_empty() {
            vec![X25519]
        } else {
            shares
        }
    } else {
        profile.tls.key_shares.to_vec()
    };
    if without_mlkem {
        let groups = std::ffi::CString::new(
            profile
                .tls
                .curves
                .split(':')
                .filter(|group| *group != "X25519MLKEM768")
                .collect::<Vec<_>>()
                .join(":"),
        )?;
        // SAFETY: ssl is valid and `groups` is a NUL-terminated string.
        ensure!(
            unsafe { boring_sys::SSL_set1_curves_list(ssl.as_ptr(), groups.as_ptr()) } == 1,
            "cannot configure TLS groups"
        );
    }
    apply_profile(
        &mut ssl,
        &profile,
        &key_shares,
        config.reality.is_none() && extras.ech_config_list.is_none(),
        false,
    )?;
    if let Some(ech) = extras.ech_config_list.as_deref() {
        apply_ech_config_list(&mut ssl, ech)?;
    }
    if profile.tls.alps && alpn.iter().any(|value| value == "h2") {
        // Chromium advertises ALPS for h2. The transport layer owns the
        // actual HTTP/2 SETTINGS, so the TLS setting payload is empty.
        unsafe {
            let _ = boring_sys::SSL_add_application_settings(
                ssl.as_ptr(),
                b"h2".as_ptr(),
                2,
                std::ptr::null(),
                0,
            );
        }
    }
    Ok((ssl, profile))
}

/// Per-connection parts of a browser profile that the context cannot hold.
/// QUIC carries no TLS records, so the record size limit stays off there.
fn apply_profile(
    ssl: &mut boring::ssl::SslRef,
    profile: &BrowserProfile,
    key_shares: &[u16],
    ech_grease: bool,
    quic: bool,
) -> Result<()> {
    // Keep the supported-groups list and emitted key_share entries separate.
    // SAFETY: ssl is valid and the slice lives for the duration of the call.
    unsafe {
        ensure!(
            boring_sys::SSL_set1_client_key_shares(
                ssl.as_ptr(),
                key_shares.as_ptr(),
                key_shares.len()
            ) == 1,
            "cannot configure TLS key shares"
        );
        ensure!(
            boring_sys::SSL_set1_tls13_cipher_order(
                ssl.as_ptr(),
                profile.tls.tls13_ciphers.as_ptr(),
                profile.tls.tls13_ciphers.len()
            ) == 1,
            "cannot configure TLS 1.3 cipher order"
        );
        ensure!(
            boring_sys::SSL_set1_delegated_credential_sigalgs(
                ssl.as_ptr(),
                profile.tls.delegated_credential_sigalgs.as_ptr(),
                profile.tls.delegated_credential_sigalgs.len()
            ) == 1,
            "cannot configure delegated credential algorithms"
        );
        if !quic {
            boring_sys::SSL_set_record_size_limit(ssl.as_ptr(), profile.tls.record_size_limit);
        }
        if !profile.tls.extension_order.is_empty() {
            ensure!(
                boring_sys::SSL_set1_extension_order(
                    ssl.as_ptr(),
                    profile.tls.extension_order.as_ptr(),
                    profile.tls.extension_order.len()
                ) == 1,
                "cannot configure ClientHello extension order"
            );
        }
    }
    ssl.set_enable_ech_grease(profile.tls.ech_grease && ech_grease);
    unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(
            ssl.as_ptr(),
            i32::from(profile.tls.alps_new_codepoint),
        );
        if profile.tls.empty_trust_anchors {
            ensure!(
                boring_sys::SSL_set1_requested_trust_anchors(ssl.as_ptr(), std::ptr::null(), 0,)
                    == 1,
                "cannot configure empty trust-anchor IDs"
            );
        }
    }
    Ok(())
}

/// A client `Ssl` for a QUIC handshake: the browser profile's ClientHello
/// limited to TLS 1.3 (BoringSSL then leaves out the TLS 1.2-only parts, as in
/// Chromium's own QUIC), the same roots, hostname check and corrected clock
/// as TCP. The caller installs the QUIC method and transport parameters.
#[cfg(test)]
pub(crate) fn quic_ssl(
    server_name: &str,
    alpn: &[String],
    verify: bool,
    fingerprint: TlsFingerprint,
    clock: &Arc<Clock>,
) -> Result<(boring::ssl::Ssl, BrowserProfile)> {
    quic_ssl_with_extras(
        server_name,
        alpn,
        verify,
        fingerprint,
        clock,
        &TlsExtras::default(),
    )
}

pub(crate) fn quic_ssl_with_extras(
    server_name: &str,
    alpn: &[String],
    verify: bool,
    fingerprint: TlsFingerprint,
    clock: &Arc<Clock>,
    extras: &TlsExtras,
) -> Result<(boring::ssl::Ssl, BrowserProfile)> {
    let selected = fingerprint.resolve();
    let profile = if selected == TlsFingerprint::Randomized {
        randomized_profile()
    } else {
        profile(selected)
    };
    let custom_store = extras
        .custom_ca_pem
        .as_deref()
        .map(build_custom_store)
        .transpose()?
        .map(Arc::new);
    let builtin_verify = verify && extras.pin_sha256.is_none();
    let connector = build_connector(
        &profile,
        alpn,
        builtin_verify,
        false,
        None,
        custom_store.as_deref(),
    )?;
    let mut configured = connector.configure()?;
    configured.set_verify_hostname(builtin_verify);
    let server_name = normalize_server_name(server_name);
    let mut ssl = configured.into_ssl(server_name)?;
    if builtin_verify && let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
        ssl.verify_param_mut().set_ip(ip)?;
    }
    if let Some(pin) = extras.pin_sha256 {
        install_pin_verify(
            &mut ssl,
            pin,
            verify,
            verify,
            server_name.to_owned(),
            clock.clone(),
            custom_store,
        );
    }
    ssl.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    ssl.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    if let Some(now) = clock.unix_seconds() {
        ssl.verify_param_mut().set_time(now as _);
    }
    apply_profile(
        &mut ssl,
        &profile,
        profile.tls.key_shares,
        extras.ech_config_list.is_none(),
        true,
    )?;
    if let Some(ech) = extras.ech_config_list.as_deref() {
        apply_ech_config_list(&mut ssl, ech)?;
    }
    Ok((ssl, profile))
}

/// Zero-cost wrapper implementing `Debug` so `tokio_boring::HandshakeError`
/// exposes `std::error::Error::source()`.
pub struct DebugStream<S>(pub S);

impl<S> DebugStream<S> {
    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<S> std::fmt::Debug for DebugStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stream")
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DebugStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for DebugStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

/// Structured category for an upstream TLS client handshake failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsHandshakeErrorKind {
    CertificateInvalid,
    ProtocolIncompatible,
    NetworkIo,
    Setup,
}

/// Classified upstream TLS handshake failure carrying I/O and BoringSSL metadata.
#[derive(Debug)]
pub struct TlsHandshakeError {
    pub kind: TlsHandshakeErrorKind,
    pub message: String,
    pub io_kind: Option<std::io::ErrorKind>,
    pub ssl_reasons: Vec<i32>,
}

impl std::fmt::Display for TlsHandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TlsHandshakeError {}

/// Structured category for a downstream TLS server accept failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientTlsErrorKind {
    CertificateRefused,
    ProtocolIncompatible,
    IoOrDisconnect,
}

/// Classified downstream TLS accept failure carrying I/O and BoringSSL metadata.
#[derive(Debug)]
pub struct ClientTlsError {
    pub kind: ClientTlsErrorKind,
    pub message: String,
    pub io_kind: Option<std::io::ErrorKind>,
    pub ssl_reasons: Vec<i32>,
}

impl std::fmt::Display for ClientTlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClientTlsError {}

fn extract_ssl_reasons(stack: &ErrorStack) -> Vec<i32> {
    let ssl_lib = ErrLib(boring_sys::ERR_LIB_SSL.0 as _);
    stack
        .errors()
        .iter()
        .filter_map(|err| err.library_reason(ssl_lib))
        .collect()
}

fn classify_upstream_handshake_error<S>(
    error: &tokio_boring::HandshakeError<DebugStream<S>>,
) -> TlsHandshakeError {
    let message = format!("TLS handshake failed: {error}");
    let cert_verify_failed = error.ssl().is_some_and(
        |ssl| matches!(ssl.verify_result(), Err(v) if v != X509VerifyError::INVALID_CALL),
    );
    let source = std::error::Error::source(error);
    if let Some(_stack) = source.and_then(|s| s.downcast_ref::<ErrorStack>()) {
        return TlsHandshakeError {
            kind: TlsHandshakeErrorKind::Setup,
            message,
            io_kind: None,
            ssl_reasons: Vec::new(),
        };
    }
    if let Some(ssl_err) = source.and_then(|s| s.downcast_ref::<boring::ssl::Error>()) {
        if let Some(io) = ssl_err.io_error() {
            return TlsHandshakeError {
                kind: TlsHandshakeErrorKind::NetworkIo,
                message,
                io_kind: Some(io.kind()),
                ssl_reasons: Vec::new(),
            };
        }
        let ssl_reasons = ssl_err
            .ssl_error()
            .map(extract_ssl_reasons)
            .unwrap_or_default();
        if matches!(ssl_err.code(), ErrorCode::SYSCALL | ErrorCode::ZERO_RETURN) {
            return TlsHandshakeError {
                kind: TlsHandshakeErrorKind::NetworkIo,
                message,
                io_kind: None,
                ssl_reasons,
            };
        }
        if let Some(stack) = ssl_err.ssl_error() {
            let is_cert = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_CERTIFICATE_VERIFY_FAILED
                        | boring_sys::SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE
                        | boring_sys::SSL_R_CANNOT_PARSE_LEAF_CERT
                        | boring_sys::SSL_R_UNSUPPORTED_CERTIFICATE
                        | boring_sys::SSL_R_CERT_DECOMPRESSION_FAILED
                        | boring_sys::SSL_R_NO_CERTIFICATES_RETURNED
                        | boring_sys::SSL_R_TLS_PEER_DID_NOT_RESPOND_WITH_CERTIFICATE_LIST
                )
            });
            let is_close = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_SSLV3_ALERT_CLOSE_NOTIFY
                        | boring_sys::SSL_R_TLSV1_ALERT_USER_CANCELLED
                )
            });
            let proto_incompatible = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_NO_APPLICATION_PROTOCOL
                        | boring_sys::SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL
                        | boring_sys::SSL_R_TLSV1_ALERT_PROTOCOL_VERSION
                        | boring_sys::SSL_R_UNSUPPORTED_PROTOCOL
                        | boring_sys::SSL_R_NO_SHARED_CIPHER
                        | boring_sys::SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE
                        | boring_sys::SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY
                        | boring_sys::SSL_R_TLSV1_ALERT_CERTIFICATE_REQUIRED
                        | boring_sys::SSL_R_ECH_REJECTED
                )
            });
            let kind = if is_cert {
                TlsHandshakeErrorKind::CertificateInvalid
            } else if is_close || stack.errors().is_empty() {
                TlsHandshakeErrorKind::NetworkIo
            } else if proto_incompatible {
                TlsHandshakeErrorKind::ProtocolIncompatible
            } else if cert_verify_failed {
                TlsHandshakeErrorKind::CertificateInvalid
            } else {
                TlsHandshakeErrorKind::NetworkIo
            };
            return TlsHandshakeError {
                kind,
                message,
                io_kind: None,
                ssl_reasons,
            };
        }
        if cert_verify_failed {
            return TlsHandshakeError {
                kind: TlsHandshakeErrorKind::CertificateInvalid,
                message,
                io_kind: None,
                ssl_reasons,
            };
        }
    }
    TlsHandshakeError {
        kind: if cert_verify_failed {
            TlsHandshakeErrorKind::CertificateInvalid
        } else {
            TlsHandshakeErrorKind::NetworkIo
        },
        message,
        io_kind: None,
        ssl_reasons: Vec::new(),
    }
}

fn classify_client_handshake_error<S>(
    error: &tokio_boring::HandshakeError<DebugStream<S>>,
) -> ClientTlsError {
    let message = error.to_string();
    let source = std::error::Error::source(error);
    if source
        .and_then(|s| s.downcast_ref::<ErrorStack>())
        .is_some()
    {
        return ClientTlsError {
            kind: ClientTlsErrorKind::IoOrDisconnect,
            message,
            io_kind: None,
            ssl_reasons: Vec::new(),
        };
    }
    if let Some(ssl_err) = source.and_then(|s| s.downcast_ref::<boring::ssl::Error>()) {
        if let Some(io) = ssl_err.io_error() {
            return ClientTlsError {
                kind: ClientTlsErrorKind::IoOrDisconnect,
                message,
                io_kind: Some(io.kind()),
                ssl_reasons: Vec::new(),
            };
        }
        if matches!(ssl_err.code(), ErrorCode::SYSCALL | ErrorCode::ZERO_RETURN) {
            return ClientTlsError {
                kind: ClientTlsErrorKind::IoOrDisconnect,
                message,
                io_kind: None,
                ssl_reasons: Vec::new(),
            };
        }
        if let Some(stack) = ssl_err.ssl_error() {
            let ssl_reasons = extract_ssl_reasons(stack);
            let cert_refused = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_SSLV3_ALERT_BAD_CERTIFICATE
                        | boring_sys::SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE
                        | boring_sys::SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED
                        | boring_sys::SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED
                        | boring_sys::SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN
                        | boring_sys::SSL_R_TLSV1_ALERT_UNKNOWN_CA
                        | boring_sys::SSL_R_TLSV1_ALERT_ACCESS_DENIED
                        | boring_sys::SSL_R_TLSV1_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE
                        | boring_sys::SSL_R_TLSV1_ALERT_BAD_CERTIFICATE_HASH_VALUE
                )
            });
            let is_close = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_SSLV3_ALERT_CLOSE_NOTIFY
                        | boring_sys::SSL_R_TLSV1_ALERT_USER_CANCELLED
                )
            });
            let proto_incompatible = ssl_reasons.iter().any(|&r| {
                matches!(
                    r,
                    boring_sys::SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE
                        | boring_sys::SSL_R_TLSV1_ALERT_PROTOCOL_VERSION
                        | boring_sys::SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY
                        | boring_sys::SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL
                        | boring_sys::SSL_R_NO_APPLICATION_PROTOCOL
                        | boring_sys::SSL_R_NO_SHARED_CIPHER
                        | boring_sys::SSL_R_UNSUPPORTED_PROTOCOL
                )
            });
            let kind = if cert_refused {
                ClientTlsErrorKind::CertificateRefused
            } else if is_close || !proto_incompatible {
                ClientTlsErrorKind::IoOrDisconnect
            } else {
                ClientTlsErrorKind::ProtocolIncompatible
            };
            return ClientTlsError {
                kind,
                message,
                io_kind: None,
                ssl_reasons,
            };
        }
    }
    ClientTlsError {
        kind: ClientTlsErrorKind::IoOrDisconnect,
        message,
        io_kind: None,
        ssl_reasons: Vec::new(),
    }
}

/// Accepts a downstream TLS client handshake and returns a structured error
/// classification distinguishing certificate rejection alerts, protocol
/// incompatibilities, and ordinary I/O disconnects.
pub async fn accept_classified<S>(
    acceptor: &SslAcceptor,
    stream: S,
) -> std::result::Result<tokio_boring::SslStream<DebugStream<S>>, ClientTlsError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio_boring::accept(acceptor, DebugStream(stream))
        .await
        .map_err(|error| classify_client_handshake_error(&error))
}

/// Direct TLS stream holding an optional REALITY guard without the
/// per-record yield overhead of `RecordBoundedStream`.
struct GuardedTlsStream<S> {
    // Fields drop in declaration order: SSL must go before callback guard state.
    stream: tokio_boring::SslStream<S>,
    _reality: Option<crate::reality::RealityGuard>,
    suppress_close_notify: bool,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for GuardedTlsStream<S>
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for GuardedTlsStream<S>
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.suppress_close_notify {
            // Chrome / uTLS / REALITY close the underlying transport directly
            // without sending TLS close_notify (Xray-core #7661).
            Pin::new(this.stream.get_mut()).poll_shutdown(cx)
        } else {
            Pin::new(&mut this.stream).poll_shutdown(cx)
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

type RealityState = (
    Arc<Mutex<Option<crate::reality::RealityGuard>>>,
    Arc<RealityVerifyOutcome>,
);

#[derive(Default)]
struct RealityVerifyOutcome {
    verified_reality: AtomicBool,
    verified_real_ca: AtomicBool,
}

#[derive(Clone, Default)]
pub struct SecureConnector {
    clock: Arc<Clock>,
}
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl SecureConnector {
    pub fn new(clock: Arc<Clock>) -> Self {
        Self { clock }
    }
    pub fn clock(&self) -> Arc<Clock> {
        self.clock.clone()
    }

    fn prepare_ssl_with_reality(
        &self,
        config: &TlsConnectConfig,
        extras: &TlsExtras,
    ) -> Result<(boring::ssl::Ssl, BrowserProfile, Option<RealityState>)> {
        let custom_store = extras
            .custom_ca_pem
            .as_deref()
            .map(build_custom_store)
            .transpose()?
            .map(Arc::new);
        let (mut ssl, selected) =
            configure_ssl_with_extras(config, &self.clock, true, extras, custom_store.clone())?;
        let reality_state = if let Some(options) = &config.reality {
            let guard = crate::reality::install(&mut ssl, options, &self.clock)?;
            let guard_slot = Arc::new(Mutex::new(Some(guard)));
            let outcome = Arc::new(RealityVerifyOutcome::default());
            let cb_guard = Arc::clone(&guard_slot);
            let cb_outcome = Arc::clone(&outcome);
            let cb_server_name = normalize_server_name(&config.server_name).to_owned();
            let cb_clock = Arc::clone(&self.clock);
            let cb_store = custom_store;
            // Verify REALITY mid-handshake on Certificate before BoringSSL
            // sends Client Finished: accept REALITY HMAC (+ ML-DSA-65), or a
            // real CA-valid certificate (to trigger spiderX fallback), and
            // reject forged/untrusted certificates immediately with
            // bad_certificate alert.
            ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl_ref| {
                let guard_lock = cb_guard.lock().unwrap_or_else(|e| e.into_inner());
                let Some(guard) = guard_lock.as_ref() else {
                    return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
                };
                match guard.verify_peer(ssl_ref) {
                    Ok(crate::reality::RealityAuth::Verified) => {
                        cb_outcome.verified_reality.store(true, Ordering::Release);
                        Ok(())
                    }
                    Ok(crate::reality::RealityAuth::NotReality) => {
                        if verify_peer_chain_with_store(
                            ssl_ref,
                            &cb_server_name,
                            &cb_clock,
                            true,
                            cb_store.as_deref(),
                        ) {
                            cb_outcome.verified_real_ca.store(true, Ordering::Release);
                            Ok(())
                        } else {
                            Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
                        }
                    }
                    Err(_) => Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)),
                }
            });
            Some((guard_slot, outcome))
        } else {
            None
        };
        tracing::debug!(
            tls_profile = selected.name,
            browser_version = selected.browser_version,
            "using BoringSSL TLS profile"
        );
        Ok((ssl, selected, reality_state))
    }

    async fn finish_reality_handshake<S>(
        tls: tokio_boring::SslStream<S>,
        config: &TlsConnectConfig,
        reality_state: Option<RealityState>,
    ) -> Result<(
        tokio_boring::SslStream<S>,
        Option<crate::reality::RealityGuard>,
    )>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Some((guard_slot, outcome)) = reality_state else {
            return Ok((tls, None));
        };
        let guard = guard_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        if outcome.verified_reality.load(Ordering::Acquire) {
            return Ok((tls, guard));
        }
        if outcome.verified_real_ca.load(Ordering::Acquire) {
            let server_name = normalize_server_name(&config.server_name);
            tracing::warn!(
                server_name,
                "REALITY: received real certificate (potential MITM or redirection)"
            );
            let spider_x = guard
                .as_ref()
                .map(|g| g.spider_x().to_owned())
                .unwrap_or_else(|| "/".to_owned());
            let host = server_name.to_owned();
            tokio::spawn(crate::reality::spider_fallback_with_profile(
                tls,
                host,
                spider_x,
                config.fingerprint,
            ));
            let jitter_ms = rand::Rng::gen_range(&mut rand::thread_rng(), 50..=200);
            tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
            return Err(anyhow::Error::new(TlsHandshakeError {
                kind: TlsHandshakeErrorKind::CertificateInvalid,
                message: "REALITY: received real certificate (potential MITM or redirection)"
                    .into(),
                io_kind: None,
                ssl_reasons: Vec::new(),
            }));
        }
        Err(anyhow::Error::new(TlsHandshakeError {
            kind: TlsHandshakeErrorKind::CertificateInvalid,
            message: "REALITY server authentication rejected".into(),
            io_kind: None,
            ssl_reasons: Vec::new(),
        }))
    }

    pub async fn connect(&self, stream: BoxStream, config: &TlsConnectConfig) -> Result<BoxStream> {
        self.connect_with_extras(stream, config, &TlsExtras::default())
            .await
    }

    pub async fn connect_with_extras(
        &self,
        stream: BoxStream,
        config: &TlsConnectConfig,
        extras: &TlsExtras,
    ) -> Result<BoxStream> {
        let (ssl, _, reality_state) = self.prepare_ssl_with_reality(config, extras)?;
        let tls = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            tokio_boring::SslStreamBuilder::new(ssl, DebugStream(stream)).connect(),
        )
        .await
        .map_err(|_| {
            anyhow::Error::new(TlsHandshakeError {
                kind: TlsHandshakeErrorKind::NetworkIo,
                message: "TLS handshake failed: timed out after 30s".to_owned(),
                io_kind: Some(std::io::ErrorKind::TimedOut),
                ssl_reasons: Vec::new(),
            })
        })?
        .map_err(|error| anyhow::Error::new(classify_upstream_handshake_error(&error)))?;
        let (tls, guard) = Self::finish_reality_handshake(tls, config, reality_state).await?;
        let suppress_close_notify =
            config.reality.is_some() || !matches!(config.fingerprint, TlsFingerprint::Native);
        if guard.is_some() || suppress_close_notify {
            Ok(Box::new(GuardedTlsStream {
                stream: tls,
                _reality: guard,
                suppress_close_notify,
            }))
        } else {
            Ok(Box::new(tls))
        }
    }

    /// Connects verifying the certificate chain but not the server name;
    /// `names_ok` judges the certificate's DNS names instead. For servers
    /// whose clients accept names that do not strictly match.
    pub async fn connect_with_names(
        &self,
        stream: BoxStream,
        config: &TlsConnectConfig,
        names_ok: impl FnOnce(&[String]) -> bool,
    ) -> Result<BoxStream> {
        ensure!(
            config.verify_cert && config.reality.is_none(),
            "name checks need a verified chain"
        );
        // The chain is still verified against the roots; only the name check
        // is left to `names_ok`.
        let (ssl, _) =
            configure_ssl_with_extras(config, &self.clock, false, &TlsExtras::default(), None)?;
        let tls = tokio_boring::SslStreamBuilder::new(ssl, DebugStream(stream))
            .connect()
            .await
            .map_err(|error| anyhow::Error::new(classify_upstream_handshake_error(&error)))?;
        let names = tls
            .ssl()
            .peer_certificate()
            .map(|cert| certificate_names(&cert))
            .unwrap_or_default();
        if !names_ok(&names) {
            return Err(anyhow::Error::new(TlsHandshakeError {
                kind: TlsHandshakeErrorKind::CertificateInvalid,
                message: format!(
                    "TLS handshake failed: certificate names {names:?} do not cover {}",
                    config.server_name
                ),
                io_kind: None,
                ssl_reasons: Vec::new(),
            }));
        }
        Ok(Box::new(tls))
    }

    pub async fn connect_xtls(
        &self,
        stream: BoxStream,
        config: &TlsConnectConfig,
    ) -> Result<RecordStream<BoxStream>> {
        self.connect_xtls_with_extras(stream, config, &TlsExtras::default())
            .await
    }

    pub async fn connect_xtls_with_extras(
        &self,
        stream: BoxStream,
        config: &TlsConnectConfig,
        extras: &TlsExtras,
    ) -> Result<RecordStream<BoxStream>> {
        let (ssl, _, reality_state) = self.prepare_ssl_with_reality(config, extras)?;
        let tls = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            tokio_boring::SslStreamBuilder::new(ssl, RecordBoundedStream::new(stream)).connect(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("TLS handshake failed: timed out after 30s"))?
        .map_err(|error| anyhow::anyhow!("TLS handshake failed: {error}"))?;
        let (tls, guard) = Self::finish_reality_handshake(tls, config, reality_state).await?;
        Ok(RecordStream::tls(tls, guard))
    }
}

fn verify_peer_chain_with_store(
    ssl: &boring::ssl::SslRef,
    server_name: &str,
    clock: &Clock,
    verify_name: bool,
    custom_store: Option<&X509Store>,
) -> bool {
    let Some(leaf) = ssl.peer_certificate() else {
        return false;
    };
    let Some(chain) = ssl.peer_cert_chain() else {
        return false;
    };
    let trust = match custom_store {
        Some(store) => store,
        None => match roots() {
            Ok(store) => store,
            Err(_) => return false,
        },
    };
    let Ok(mut ctx) = boring::x509::X509StoreContext::new() else {
        return false;
    };
    ctx.init(trust, &leaf, chain, |store_ctx| {
        if verify_name {
            if let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
                store_ctx.verify_param_mut().set_ip(ip)?;
            } else {
                store_ctx.verify_param_mut().set_host(server_name)?;
            }
        }
        if let Some(now) = clock.unix_seconds() {
            store_ctx.verify_param_mut().set_time(now as _);
        }
        store_ctx.verify_cert()
    })
    .unwrap_or(false)
}

/// The DNS names a certificate is for: its subject alternative names, else
/// its common name.
pub fn certificate_names(cert: &X509) -> Vec<String> {
    let names: Vec<String> = cert
        .subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| name.dnsname().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !names.is_empty() {
        return names;
    }
    cert.subject_name()
        .entries_by_nid(boring::nid::Nid::COMMONNAME)
        .filter_map(|entry| entry.data().as_utf8().ok().map(|s| s.to_string()))
        .collect()
}

pub async fn connect(
    stream: BoxStream,
    config: &TlsConnectConfig,
    clock: Arc<Clock>,
) -> Result<BoxStream> {
    SecureConnector::new(clock).connect(stream, config).await
}

pub async fn connect_with_extras(
    stream: BoxStream,
    config: &TlsConnectConfig,
    extras: &TlsExtras,
    clock: Arc<Clock>,
) -> Result<BoxStream> {
    SecureConnector::new(clock)
        .connect_with_extras(stream, config, extras)
        .await
}

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reusable HTTP/2 DoH (RFC 8484) client connection backed by a single
/// multiplexed `h2::client::SendRequest` and its background connection driver.
#[derive(Clone)]
pub struct Doh2Conn {
    sender: h2::client::SendRequest<bytes::Bytes>,
    _driver: Arc<AbortOnDrop>,
    alive: Arc<AtomicBool>,
}

impl Doh2Conn {
    fn from_h2<S>(
        sender: h2::client::SendRequest<bytes::Bytes>,
        connection: h2::client::Connection<S, bytes::Bytes>,
    ) -> Self
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let alive = Arc::new(AtomicBool::new(true));
        let alive_task = Arc::clone(&alive);
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
            alive_task.store(false, Ordering::Release);
        }));
        Self {
            sender,
            _driver: Arc::new(driver),
            alive,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Sends one RFC 8484 POST query over this pooled HTTP/2 connection.
    pub async fn query(&mut self, authority: &str, path: &str, query: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.is_alive(), "DoH2 connection closed");
        ensure!(
            !query.is_empty() && query.len() <= MAX_DNS_MESSAGE,
            "invalid DNS query length"
        );
        let normalized_path = if path.is_empty() {
            "/dns-query".to_owned()
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .context("DoH2 HTTP/2 sender readiness")?;
        let request = http::Request::post(format!("https://{authority}{normalized_path}"))
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, query.len().to_string())
            .body(())?;
        let (response_fut, mut send_stream) = sender
            .send_request(request, false)
            .context("DoH2 send request")?;
        let mut offset = 0usize;
        while offset < query.len() {
            let remaining = query.len() - offset;
            send_stream.reserve_capacity(remaining);
            let cap = loop {
                if send_stream.capacity() > 0 {
                    break send_stream.capacity().min(remaining);
                }
                match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        return Err(anyhow::Error::new(err).context("DoH2 send capacity"));
                    }
                    None => anyhow::bail!("DoH2 send stream closed unexpectedly"),
                }
            };
            let end = offset + cap;
            let eos = end == query.len();
            send_stream
                .send_data(bytes::Bytes::copy_from_slice(&query[offset..end]), eos)
                .context("DoH2 send body")?;
            offset = end;
        }
        let response = response_fut.await.context("DoH2 response")?;
        ensure!(
            response.status() == http::StatusCode::OK,
            "DoH2 server returned HTTP {}",
            response.status()
        );
        ensure!(
            response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/dns-message")),
            "DoH2 content type mismatch"
        );
        let mut body = response.into_body();
        let mut resp = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.context("DoH2 read body")?;
            ensure!(
                resp.len() + chunk.len() <= MAX_DNS_MESSAGE,
                "DoH2 response exceeds DNS size limit"
            );
            resp.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        ensure!(
            resp.len() >= 12,
            "DoH2 response too short ({} bytes)",
            resp.len()
        );
        Ok(resp)
    }
}

/// Negotiated DoH transport after a single TLS handshake advertising
/// `["h2", "http/1.1"]`.
pub enum DohTransport {
    Http2(Doh2Conn),
    Http1(BoxStream),
}

/// Establishes TLS over `stream` advertising ALPN `["h2", "http/1.1"]` in one
/// handshake, returning a reusable [`Doh2Conn`] when `"h2"` is negotiated or
/// the raw TLS [`BoxStream`] for HTTP/1.1 keep-alive otherwise.
pub async fn connect_doh_transport(
    stream: BoxStream,
    server_name: &str,
    verify_cert: bool,
    fingerprint: TlsFingerprint,
    clock: Arc<Clock>,
    extras: &TlsExtras,
) -> Result<DohTransport> {
    let tls_config = TlsConnectConfig {
        server_name: server_name.to_owned(),
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        verify_cert,
        fingerprint,
        reality: None,
    };
    let (ssl, _) = configure_ssl_with_extras(&tls_config, &clock, true, extras, None)?;
    let tls = tokio_boring::SslStreamBuilder::new(ssl, DebugStream(stream))
        .connect()
        .await
        .map_err(|err| anyhow::Error::new(classify_upstream_handshake_error(&err)))?;
    if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
        let (sender, connection) = h2::client::handshake(tls)
            .await
            .context("DoH2 HTTP/2 handshake")?;
        Ok(DohTransport::Http2(Doh2Conn::from_h2(sender, connection)))
    } else {
        Ok(DohTransport::Http1(Box::new(tls)))
    }
}

/// Sends a single DNS-over-HTTP/2 (DoH2, RFC 8484) POST query over TLS with
/// ALPN `"h2"`.
#[allow(clippy::too_many_arguments)]
pub async fn query_doh2(
    addrs: &[SocketAddr],
    server_name: &str,
    authority: &str,
    path: &str,
    query: &[u8],
    timeout: Duration,
    insecure: bool,
    custom_ca: Option<&[u8]>,
    ech_config: Option<&[u8]>,
    hooks: &dyn clyntis_platform::PlatformHooks,
    clock: Arc<Clock>,
) -> Result<Vec<u8>> {
    ensure!(!addrs.is_empty(), "no DoH2 server address");
    ensure!(
        !query.is_empty() && query.len() <= MAX_DNS_MESSAGE,
        "invalid DNS query length"
    );
    let tls_config = TlsConnectConfig {
        server_name: server_name.to_owned(),
        alpn: vec!["h2".to_owned()],
        verify_cert: !insecure,
        fingerprint: TlsFingerprint::Chrome,
        reality: None,
    };
    let extras = TlsExtras {
        pin_sha256: None,
        custom_ca_pem: custom_ca.map(ToOwned::to_owned),
        ech_config_list: ech_config.map(ToOwned::to_owned),
    };
    tokio::time::timeout(timeout, async {
        let mut last_err = anyhow::anyhow!("no DoH2 server address");
        let mut connected = None;
        for &addr in addrs.iter().take(4) {
            let tcp = match clyntis_platform::tcp_connect(addr, hooks).await {
                Ok(stream) => stream,
                Err(err) => {
                    last_err = err.context("DoH2 TCP connect");
                    continue;
                }
            };
            let (ssl, _) = match configure_ssl_with_extras(&tls_config, &clock, true, &extras, None)
            {
                Ok(built) => built,
                Err(err) => {
                    last_err = err;
                    continue;
                }
            };
            let tls = match tokio_boring::SslStreamBuilder::new(ssl, DebugStream(tcp))
                .connect()
                .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    last_err = anyhow::Error::new(classify_upstream_handshake_error(&err));
                    continue;
                }
            };
            if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
                last_err = anyhow::anyhow!("DoH2 server did not negotiate ALPN h2");
                continue;
            }
            connected = Some(tls);
            break;
        }
        let tls = match connected {
            Some(stream) => stream,
            None => return Err(last_err),
        };
        let (sender, connection) = h2::client::handshake(tls)
            .await
            .context("DoH2 HTTP/2 handshake")?;
        let mut conn = Doh2Conn::from_h2(sender, connection);
        conn.query(authority, path, query).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("DoH2 query timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::{
        pkey::PKey,
        ssl::{SslAcceptor, SslSessionCacheMode},
    };
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;

    #[derive(Debug)]
    struct WireHello {
        ciphers: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
    }

    impl WireHello {
        fn extension(&self, kind: u16) -> &[u8] {
            self.extensions
                .iter()
                .find(|(found, _)| *found == kind)
                .map(|(_, value)| value.as_slice())
                .unwrap()
        }
    }

    fn u16s(bytes: &[u8]) -> Vec<u16> {
        bytes
            .chunks_exact(2)
            .map(|item| u16::from_be_bytes([item[0], item[1]]))
            .collect()
    }

    fn grease(value: u16) -> bool {
        value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
    }

    fn normalized_fixture(hello: &WireHello) -> String {
        let mut digest = Sha256::new();
        let mut add_u16s = |tag: u8, values: &[u16]| {
            digest.update([tag]);
            for value in values.iter().copied().filter(|value| !grease(*value)) {
                digest.update(value.to_be_bytes());
            }
        };
        add_u16s(1, &hello.ciphers);
        let mut extension_types = hello
            .extensions
            .iter()
            .map(|(kind, _)| *kind)
            .filter(|kind| !grease(*kind))
            .collect::<Vec<_>>();
        extension_types.sort_unstable();
        add_u16s(2, &extension_types);
        for (tag, kind) in [(3, 10), (4, 13), (5, 34), (6, 43)] {
            if let Some((_, bytes)) = hello.extensions.iter().find(|(found, _)| *found == kind) {
                let offset =
                    usize::from(matches!(kind, 10 | 13 | 34)) * 2 + usize::from(kind == 43);
                add_u16s(tag, &u16s(&bytes[offset..]));
            }
        }
        if let Some((_, shares)) = hello.extensions.iter().find(|(kind, _)| *kind == 51) {
            digest.update([7]);
            let mut offset = 2;
            while offset + 4 <= shares.len() {
                let group = u16::from_be_bytes([shares[offset], shares[offset + 1]]);
                let len = u16::from_be_bytes([shares[offset + 2], shares[offset + 3]]);
                if !grease(group) {
                    digest.update(group.to_be_bytes());
                    digest.update(len.to_be_bytes());
                }
                offset += 4 + len as usize;
            }
        }
        for (tag, kind) in [(8, 16), (9, 27), (10, 28), (11, 45)] {
            if let Some((_, bytes)) = hello.extensions.iter().find(|(found, _)| *found == kind) {
                digest.update([tag]);
                digest.update(bytes);
            }
        }
        digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn parse_client_hello(record: &[u8]) -> WireHello {
        assert_eq!(record[0], 22);
        assert_eq!(record[5], 1);
        let hello = &record[9..];
        let mut offset = 34;
        offset += 1 + hello[offset] as usize;
        let cipher_len = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2;
        let ciphers = u16s(&hello[offset..offset + cipher_len]);
        offset += cipher_len;
        offset += 1 + hello[offset] as usize;
        let extension_len = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2;
        let end = offset + extension_len;
        let mut extensions = Vec::new();
        while offset < end {
            let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
            let len = u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]) as usize;
            offset += 4;
            extensions.push((kind, hello[offset..offset + len].to_vec()));
            offset += len;
        }
        WireHello {
            ciphers,
            extensions,
        }
    }

    async fn capture(fingerprint: TlsFingerprint) -> WireHello {
        capture_with_reality(fingerprint, None).await
    }

    async fn capture_with_reality(
        fingerprint: TlsFingerprint,
        reality: Option<clyntis_config::Reality>,
    ) -> WireHello {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = header.to_vec();
            record.resize(5 + len, 0);
            stream.read_exact(&mut record[5..]).await.unwrap();
            record
        });
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let config = TlsConnectConfig {
            server_name: "example.com".into(),
            alpn: Vec::new(),
            verify_cert: false,
            fingerprint,
            reality,
        };
        let _ = SecureConnector::default()
            .connect(Box::new(stream), &config)
            .await;
        parse_client_hello(&server.await.unwrap())
    }

    #[tokio::test]
    async fn reality_mlkem_switch_follows_mihomo_only_when_explicit() {
        let key_share_groups = |hello: &WireHello| {
            let shares = hello.extension(51);
            let (mut offset, mut groups) = (2, vec![]);
            while offset + 4 <= shares.len() {
                groups.push(u16::from_be_bytes([shares[offset], shares[offset + 1]]));
                offset += 4 + u16::from_be_bytes([shares[offset + 2], shares[offset + 3]]) as usize;
            }
            groups
        };
        for (switch, offered) in [(None, true), (Some(true), true), (Some(false), false)] {
            let hello = capture_with_reality(
                TlsFingerprint::Chrome,
                Some(clyntis_config::Reality {
                    public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                    short_id: String::new(),
                    support_x25519mlkem768: switch,
                    ..Default::default()
                }),
            )
            .await;
            // supported_groups (10) and key_share (51) agree on the hybrid group.
            let supported = u16s(&hello.extension(10)[2..]);
            assert_eq!(supported.contains(&0x11ec), offered, "{switch:?}");
            let shares = key_share_groups(&hello);
            assert_eq!(shares.contains(&0x11ec), offered, "{switch:?}");
            assert!(shares.contains(&29), "{switch:?}");
        }
    }

    #[tokio::test]
    async fn reality_reuses_x25519_without_changing_profile_sigalgs() {
        let hello = capture_with_reality(
            TlsFingerprint::Chrome,
            Some(clyntis_config::Reality {
                public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                short_id: "01020304".into(),
                support_x25519mlkem768: None,
                ..Default::default()
            }),
        )
        .await;
        assert!(!u16s(&hello.extension(13)[2..]).contains(&0x0807));
        let shares = hello.extension(51);
        let mut offset = 2;
        let mut hybrid = None;
        let mut classic = None;
        while offset + 4 <= shares.len() {
            let group = u16::from_be_bytes([shares[offset], shares[offset + 1]]);
            let len = u16::from_be_bytes([shares[offset + 2], shares[offset + 3]]) as usize;
            offset += 4;
            if group == 0x11ec {
                hybrid = Some(&shares[offset + len - 32..offset + len]);
            } else if group == 29 {
                classic = Some(&shares[offset..offset + len]);
            }
            offset += len;
        }
        assert_eq!(hybrid.unwrap(), classic.unwrap());
    }

    #[test]
    fn randomized_profiles_configure_key_shares_in_supported_group_order() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let mut combinations = std::collections::BTreeSet::new();
        let mut ciphers = std::collections::BTreeSet::new();
        let mut tls13_orders = std::collections::BTreeSet::new();
        let mut grease_values = std::collections::BTreeSet::new();
        let mut extension_variants = std::collections::BTreeSet::new();
        let mut saw_pq = false;
        let mut saw_classic_only = false;
        for _ in 0..256 {
            let selected = randomized_profile_with_rng(&mut rng);
            combinations.insert((selected.tls.curves, selected.tls.key_shares));
            ciphers.insert(selected.tls.cipher_list);
            tls13_orders.insert(selected.tls.tls13_ciphers);
            grease_values.insert(selected.tls.grease);
            extension_variants.insert((
                selected.tls.certificate_compression.len(),
                selected.tls.ech_grease,
                selected.tls.session_ticket,
                selected.tls.record_size_limit,
            ));
            if selected.tls.curves.contains("X25519MLKEM768") {
                saw_pq = true;
            } else {
                saw_classic_only = true;
            }
            for quic in [false, true] {
                let connector =
                    build_connector(&selected, &["h3".into()], false, false, None, None).unwrap();
                let mut ssl = connector
                    .configure()
                    .unwrap()
                    .into_ssl("example.com")
                    .unwrap();
                if quic {
                    ssl.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
                    ssl.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
                }
                apply_profile(&mut ssl, &selected, selected.tls.key_shares, true, quic)
                    .unwrap_or_else(|error| {
                        panic!(
                            "curves={}, key_shares={:?}, quic={quic}: {error:#}",
                            selected.tls.curves, selected.tls.key_shares
                        )
                    });
            }
        }
        assert_eq!(
            combinations.len(),
            11,
            "exercise all PQ and classic group orders and key-share choices"
        );
        assert_eq!(
            ciphers.len(),
            3,
            "exercise Chromium, Firefox, Safari cipher lists"
        );
        assert_eq!(
            tls13_orders.len(),
            3,
            "exercise multiple TLS 1.3 cipher orders"
        );
        assert_eq!(grease_values.len(), 2, "exercise GREASE on and off");
        assert!(
            extension_variants.len() >= 8,
            "exercise varied extension sets, got {}",
            extension_variants.len()
        );
        assert!(saw_pq && saw_classic_only);
    }

    #[tokio::test]
    async fn safari_and_ios_client_hello_match_authentic_profile() {
        for fingerprint in [TlsFingerprint::Safari, TlsFingerprint::Ios] {
            let hello = capture(fingerprint).await;
            let ciphers: Vec<u16> = hello
                .ciphers
                .iter()
                .copied()
                .filter(|v| !grease(*v))
                .collect();
            assert_eq!(
                ciphers,
                [
                    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                    0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
                ],
                "{fingerprint:?} must use authentic Safari cipher list"
            );
            let ext_ids: Vec<u16> = hello
                .extensions
                .iter()
                .map(|(kind, _)| *kind)
                .filter(|kind| !grease(*kind))
                .collect();
            assert_eq!(ext_ids, SAFARI_EXTENSIONS, "{fingerprint:?}");
            assert!(
                ext_ids.contains(&27),
                "Safari must advertise compress_certificate (27)"
            );
            assert!(
                !ext_ids.contains(&35),
                "Safari must omit disabled session_ticket (35)"
            );
            assert_eq!(
                hello.extension(27),
                [2, 0, 1],
                "Safari zlib cert compression"
            );
            let groups: Vec<u16> = u16s(&hello.extension(10)[2..])
                .into_iter()
                .filter(|v| !grease(*v))
                .collect();
            assert_eq!(groups, [0x11ec, 29, 23, 24, 25]);
            let shares = hello.extension(51);
            let mut offset = 2;
            let mut key_shares = Vec::new();
            while offset + 4 <= shares.len() {
                let group = u16::from_be_bytes([shares[offset], shares[offset + 1]]);
                let len = u16::from_be_bytes([shares[offset + 2], shares[offset + 3]]) as usize;
                if !grease(group) {
                    key_shares.push((group, len));
                }
                offset += 4 + len;
            }
            assert_eq!(key_shares, [(0x11ec, 1216), (29, 32)]);
            let sigalgs = u16s(&hello.extension(13)[2..]);
            assert!(
                sigalgs.contains(&0x0603),
                "Safari sigalgs must include ecdsa_secp521r1_sha512"
            );
            assert!(
                sigalgs.contains(&0x0203),
                "Safari sigalgs must include ecdsa_sha1"
            );
        }
    }

    #[test]
    fn catalog_profiles_build_and_record_metadata() {
        let expected = [
            (TlsFingerprint::Chrome, "chrome", "149"),
            (TlsFingerprint::Android, "android", "Chrome 149"),
            (TlsFingerprint::Firefox, "firefox", "151"),
            (TlsFingerprint::Safari, "safari", "26.4"),
            (TlsFingerprint::Ios, "ios", "Safari 26.4"),
            (TlsFingerprint::Edge, "edge", "148"),
            (TlsFingerprint::_360, "360", "uTLS preset"),
            (TlsFingerprint::Qq, "qq", "uTLS preset"),
        ];
        let clock = Arc::new(Clock::default());
        for (fingerprint, name, version) in expected {
            let selected = profile(fingerprint);
            assert_eq!(selected.name, name);
            assert_eq!(selected.browser_version, version);
            assert!(!selected.fixture_sha256.is_empty());
            let config = TlsConnectConfig {
                server_name: "example.com".into(),
                alpn: Vec::new(),
                verify_cert: false,
                fingerprint,
                reality: None,
            };
            let (_, built) = configure_ssl(&config, &clock).unwrap();
            assert_eq!(built.name, name);
        }
    }

    #[test]
    fn fingerprint_values_match_mihomo_configuration() {
        for value in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
        ] {
            TlsFingerprint::parse(value).unwrap();
        }
        let error = TlsFingerprint::parse("rustls").unwrap_err().to_string();
        assert!(error.contains("BoringSSL only"));
    }

    #[tokio::test]
    async fn chrome_149_client_hello_matches_official_capture() {
        // Golden values were captured from the official Chrome for Testing
        // 149.0.7827.155 Win64 binary with a fresh profile on 2026-09-20.
        let hello = capture(TlsFingerprint::Chrome).await;
        assert_eq!(
            hello
                .ciphers
                .iter()
                .copied()
                .filter(|value| !grease(*value))
                .collect::<Vec<_>>(),
            [
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ]
        );
        let mut extensions = hello
            .extensions
            .iter()
            .map(|(kind, _)| *kind)
            .filter(|kind| !grease(*kind))
            .collect::<Vec<_>>();
        extensions.sort_unstable();
        assert_eq!(
            extensions,
            [
                0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 51764, 65037, 65281,
            ]
        );
        assert_eq!(
            u16s(&hello.extension(10)[2..])
                .into_iter()
                .filter(|value| !grease(*value))
                .collect::<Vec<_>>(),
            [0x11ec, 29, 23, 24]
        );
        assert_eq!(
            u16s(&hello.extension(13)[2..]),
            [
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
            ]
        );
        assert_eq!(hello.extension(16), b"\0\x0c\x02h2\x08http/1.1");
        assert_eq!(hello.extension(27), [2, 0, 2]);
        assert_eq!(hello.extension(17613), [0, 3, 2, b'h', b'2']);
        assert_eq!(hello.extension(51764), [0, 0]);
        assert_eq!(
            normalized_fixture(&hello),
            "6c909d834bd3a689b7b7d61c52963700cb7b1f1ab0b09184261131ebac86636b"
        );
    }

    #[tokio::test]
    async fn firefox_151_client_hello_matches_catalog() {
        // Golden values were captured from the official Mozilla Firefox
        // 151.0.1 Win64 binary with a fresh profile on 2026-09-20.
        let hello = capture(TlsFingerprint::Firefox).await;
        assert_eq!(
            hello.ciphers,
            [
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ]
        );
        assert_eq!(
            hello
                .extensions
                .iter()
                .map(|(kind, _)| *kind)
                .collect::<Vec<_>>(),
            FIREFOX_EXTENSIONS
        );
        let groups = hello.extension(10);
        assert_eq!(u16s(&groups[2..]), [0x11ec, 29, 23, 24, 25, 256, 257]);
        let shares = hello.extension(51);
        let mut offset = 2;
        let mut key_shares = Vec::new();
        while offset < shares.len() {
            let group = u16::from_be_bytes([shares[offset], shares[offset + 1]]);
            let len = u16::from_be_bytes([shares[offset + 2], shares[offset + 3]]) as usize;
            key_shares.push((group, len));
            offset += 4 + len;
        }
        assert_eq!(key_shares, [(0x11ec, 1216), (29, 32), (23, 65)]);
        assert_eq!(
            u16s(&hello.extension(13)[2..]),
            [
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ]
        );
        assert_eq!(
            u16s(&hello.extension(34)[2..]),
            [0x0403, 0x0503, 0x0603, 0x0203]
        );
        assert_eq!(hello.extension(28), [0x40, 0x01]);
        assert_eq!(hello.extension(27), [6, 0, 1, 0, 2, 0, 3]);
        assert_eq!(hello.extension(16), b"\0\x0c\x02h2\x08http/1.1");
        assert!(
            !hello
                .extensions
                .iter()
                .any(|(kind, _)| matches!(*kind, 17513 | 17613))
        );
        assert_eq!(
            normalized_fixture(&hello),
            "bbaf12e4f0e0a9dee376d9ddbdc25d259f6f714e200ab2780f71c6332ec1d261"
        );
    }

    #[test]
    fn only_strict_name_checks_use_the_shared_session_cache() {
        let config = TlsConnectConfig {
            server_name: "session.test".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Native,
            reality: None,
        };
        assert!(connector(&config, false).unwrap().3.is_none());
        assert!(connector(&config, true).unwrap().3.is_some());
    }

    #[test]
    fn verifying_contexts_share_one_root_store() {
        let context_ptrs = |server_name: &str| {
            let (connector, ..) = connector(
                &TlsConnectConfig {
                    server_name: server_name.into(),
                    alpn: vec!["http/1.1".into()],
                    verify_cert: true,
                    fingerprint: TlsFingerprint::Native,
                    reality: None,
                },
                true,
            )
            .unwrap();
            (
                foreign_types_shared::ForeignTypeRef::as_ptr(connector.context()),
                foreign_types_shared::ForeignTypeRef::as_ptr(connector.context().cert_store()),
            )
        };
        let (first_ctx, first_store) = context_ptrs("derp1.example.com");
        let (second_ctx, second_store) = context_ptrs("derp2.example.com");
        assert_eq!(first_ctx, second_ctx);
        assert_eq!(first_store, second_store);
        assert_eq!(first_store, roots().unwrap().as_ptr());
    }

    #[tokio::test]
    async fn normalized_profile_fixtures_are_stable() {
        for fingerprint in [
            TlsFingerprint::Chrome,
            TlsFingerprint::Android,
            TlsFingerprint::Firefox,
            TlsFingerprint::Safari,
            TlsFingerprint::Ios,
            TlsFingerprint::Edge,
            TlsFingerprint::_360,
            TlsFingerprint::Qq,
        ] {
            let hello = capture(fingerprint).await;
            assert_eq!(
                normalized_fixture(&hello),
                profile(fingerprint).fixture_sha256
            );
        }
    }

    #[tokio::test]
    async fn ordinary_tls_resumes_a_cached_session() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["resume.test".into()])?;
        let certificate = X509::from_der(cert.cert.der().as_ref())?;
        let key = PKey::private_key_from_pkcs8(&cert.signing_key.serialize_der())?;
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        server.set_certificate(&certificate)?;
        server.set_private_key(&key)?;
        server.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        server.set_max_proto_version(Some(SslVersion::TLS1_2))?;
        server.set_session_cache_mode(SslSessionCacheMode::SERVER);
        server.set_session_id_context(b"clyntis-session-test")?;
        let server = server.build();
        let config = TlsConnectConfig {
            server_name: format!("resume-{}.test", rand::random::<u64>()),
            alpn: vec!["http/1.1".into()],
            verify_cert: false,
            fingerprint: TlsFingerprint::Native,
            reality: None,
        };
        for expected in [false, true] {
            let (client, peer) = tokio::io::duplex(64 * 1024);
            let server = server.clone();
            let task = tokio::spawn(async move {
                tokio_boring::accept(&server, peer)
                    .await
                    .map_err(|error| anyhow::anyhow!(error.to_string()))
            });
            let (ssl, _) = configure_ssl(&config, &Arc::new(Clock::default()))?;
            let stream = tokio_boring::SslStreamBuilder::new(ssl, Box::new(client) as BoxStream)
                .connect()
                .await
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            assert_eq!(stream.ssl().session_reused(), expected);
            drop(stream);
            task.await??;
        }
        Ok(())
    }

    fn test_acceptor(
        host: &str,
        configure: impl FnOnce(&mut boring::ssl::SslAcceptorBuilder) -> Result<()>,
    ) -> Result<SslAcceptor> {
        let cert = rcgen::generate_simple_self_signed(vec![host.into()])?;
        let certificate = X509::from_der(cert.cert.der().as_ref())?;
        let key = PKey::private_key_from_pkcs8(&cert.signing_key.serialize_der())?;
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        server.set_certificate(&certificate)?;
        server.set_private_key(&key)?;
        configure(&mut server)?;
        Ok(server.build())
    }

    #[tokio::test]
    async fn upstream_handshake_errors_are_structured() -> Result<()> {
        let connector = SecureConnector::default();
        let config = TlsConnectConfig {
            server_name: "ads.test".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Native,
            reality: None,
        };

        // 1. Untrusted self-signed server -> CertificateInvalid.
        let server = test_acceptor("ads.test", |_| Ok(()))?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { tokio_boring::accept(&server, peer).await });
        let err = connector
            .connect(Box::new(client), &config)
            .await
            .err()
            .unwrap();
        let classified = err.downcast_ref::<TlsHandshakeError>().unwrap();
        assert_eq!(
            classified.kind,
            TlsHandshakeErrorKind::CertificateInvalid,
            "{classified:?}"
        );
        let _ = task.await;

        // 2. Server rejecting offered ALPN with ALERT_FATAL -> ProtocolIncompatible.
        let alpn_server = test_acceptor("ads.test", |builder| {
            builder.set_alpn_select_callback(|_, _| Err(boring::ssl::AlpnError::ALERT_FATAL));
            Ok(())
        })?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { tokio_boring::accept(&alpn_server, peer).await });
        let mut no_verify = config.clone();
        no_verify.verify_cert = false;
        let err = connector
            .connect(Box::new(client), &no_verify)
            .await
            .err()
            .unwrap();
        let classified = err.downcast_ref::<TlsHandshakeError>().unwrap();
        assert_eq!(
            classified.kind,
            TlsHandshakeErrorKind::ProtocolIncompatible,
            "{classified:?}"
        );
        let _ = task.await;

        // 3. Peer dropping connection immediately during handshake -> NetworkIo.
        let (client, peer) = tokio::io::duplex(64 * 1024);
        drop(peer);
        let err = connector
            .connect(Box::new(client), &config)
            .await
            .err()
            .unwrap();
        let classified = err.downcast_ref::<TlsHandshakeError>().unwrap();
        assert_eq!(
            classified.kind,
            TlsHandshakeErrorKind::NetworkIo,
            "{classified:?}"
        );

        // 4. Upstream proxy returning plain HTTP error bytes instead of TLS -> NetworkIo.
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ =
                tokio::io::AsyncWriteExt::write_all(&mut peer, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
        });
        let err = connector
            .connect(Box::new(client), &no_verify)
            .await
            .err()
            .unwrap();
        let classified = err.downcast_ref::<TlsHandshakeError>().unwrap();
        assert_eq!(
            classified.kind,
            TlsHandshakeErrorKind::NetworkIo,
            "{classified:?}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn client_accept_distinguishes_cert_refusal_from_io_disconnect() -> Result<()> {
        let acceptor = test_acceptor("ads.test", |_| Ok(()))?;

        // 1. Pinned client rejecting untrusted CA -> CertificateRefused.
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn({
            let acceptor = acceptor.clone();
            async move { accept_classified(&acceptor, peer).await }
        });
        let mut client_cfg = SslConnector::builder(SslMethod::tls())?;
        client_cfg.set_verify(SslVerifyMode::PEER);
        let ssl = client_cfg.build().configure()?;
        assert!(
            tokio_boring::connect(ssl, "ads.test", client)
                .await
                .is_err()
        );
        let err = accept.await?.err().unwrap();
        assert_eq!(
            err.kind,
            ClientTlsErrorKind::CertificateRefused,
            "reasons={:?} msg={}",
            err.ssl_reasons,
            err.message
        );

        // 2. Client closing stream mid-handshake without cert alert -> IoOrDisconnect.
        let (mut client, peer) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move { accept_classified(&acceptor, peer).await });
        tokio::io::AsyncWriteExt::write_all(&mut client, &[22, 3, 1, 0, 5]).await?;
        drop(client);
        let err = accept.await?.err().unwrap();
        assert_eq!(
            err.kind,
            ClientTlsErrorKind::IoOrDisconnect,
            "reasons={:?} msg={}",
            err.ssl_reasons,
            err.message
        );

        Ok(())
    }

    #[test]
    fn clear_caches_drops_contexts_and_sessions_and_keeps_roots() {
        let config = TlsConnectConfig {
            server_name: "clear-cache.test".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Native,
            reality: None,
        };
        let (conn, _, _, key) = connector(&config, true).unwrap();
        let root_ptr = foreign_types_shared::ForeignTypeRef::as_ptr(conn.context().cert_store());
        let key = key.unwrap();
        assert!(
            CONTEXTS
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .contains_key(&key.context)
        );

        clear_caches();
        assert!(
            !CONTEXTS
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .contains_key(&key.context)
        );
        assert!(take_session(&key).is_none());

        let (conn2, ..) = connector(&config, true).unwrap();
        let root_ptr2 = foreign_types_shared::ForeignTypeRef::as_ptr(conn2.context().cert_store());
        assert_eq!(root_ptr, root_ptr2);
    }

    #[tokio::test]
    async fn reality_connector_reuses_cached_context_without_sharing_non_reality() {
        let reality_opts = clyntis_config::Reality {
            public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
            short_id: "01020304".into(),
            support_x25519mlkem768: None,
            ..Default::default()
        };
        let reality_config = TlsConnectConfig {
            server_name: "reality.test".into(),
            alpn: Vec::new(),
            verify_cert: true,
            fingerprint: TlsFingerprint::Chrome,
            reality: Some(reality_opts.clone()),
        };
        let plain_config = TlsConnectConfig {
            reality: None,
            ..reality_config.clone()
        };

        let (r1, _, _, s1) = connector(&reality_config, true).unwrap();
        let (r2, _, _, s2) = connector(&reality_config, true).unwrap();
        let (plain, _, _, sp) = connector(&plain_config, true).unwrap();

        let r1_ptr = foreign_types_shared::ForeignTypeRef::as_ptr(r1.context());
        let r2_ptr = foreign_types_shared::ForeignTypeRef::as_ptr(r2.context());
        let plain_ptr = foreign_types_shared::ForeignTypeRef::as_ptr(plain.context());
        assert_eq!(r1_ptr, r2_ptr);
        assert_ne!(r1_ptr, plain_ptr);
        assert!(s1.is_none());
        assert!(s2.is_none());
        assert!(sp.is_some());

        async fn run_reality_hello(config: &TlsConnectConfig) -> Vec<u8> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).await.unwrap();
                let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let mut record = header.to_vec();
                record.resize(5 + len, 0);
                stream.read_exact(&mut record[5..]).await.unwrap();
                record
            });
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let clock = Arc::new(Clock::default());
            let (mut ssl, _) = configure_ssl(config, &clock).unwrap();
            let guard = crate::reality::install(&mut ssl, config.reality.as_ref().unwrap(), &clock)
                .unwrap();
            let _ = tokio_boring::SslStreamBuilder::new(ssl, DebugStream(stream))
                .connect()
                .await;
            assert!(guard.succeeded());
            let record = server.await.unwrap();
            let hello = &record[9..];
            let sid_len = hello[34] as usize;
            assert_eq!(sid_len, 32);
            hello[35..35 + sid_len].to_vec()
        }

        let sid1 = run_reality_hello(&reality_config).await;
        let sid2 = run_reality_hello(&reality_config).await;
        assert_ne!(sid1, sid2);
    }

    #[test]
    fn certificate_decompressor_rejects_oversized_payload() {
        use std::io::Write as _;
        let over = vec![0x41u8; MAX_CERT_CHAIN_BYTES as usize + 1];
        let exact = vec![0x41u8; MAX_CERT_CHAIN_BYTES as usize];

        let mut zlib_over =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib_over.write_all(&over).unwrap();
        let zlib_over = zlib_over.finish().unwrap();
        let err = ZlibCertificateDecompressor
            .decompress(&zlib_over, &mut Vec::new())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let mut zlib_exact =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib_exact.write_all(&exact).unwrap();
        let zlib_exact = zlib_exact.finish().unwrap();
        let mut out = Vec::new();
        ZlibCertificateDecompressor
            .decompress(&zlib_exact, &mut out)
            .unwrap();
        assert_eq!(out.len(), exact.len());

        let mut brotli_over = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut brotli_over, 4096, 1, 20);
            w.write_all(&over).unwrap();
        }
        let err = BrotliCertificateDecompressor
            .decompress(&brotli_over, &mut Vec::new())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let zstd_over = zstd::stream::encode_all(over.as_slice(), 1).unwrap();
        let err = ZstdCertificateDecompressor
            .decompress(&zstd_over, &mut Vec::new())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn normalize_server_name_strips_ipv6_brackets() {
        assert_eq!(normalize_server_name("[::1]"), "::1");
        assert_eq!(normalize_server_name("1.2.3.4"), "1.2.3.4");
        assert_eq!(normalize_server_name("example.com"), "example.com");
    }

    fn ca_signed_server(host: &str) -> Result<(SslAcceptor, String, [u8; 32])> {
        let ca_key = rcgen::KeyPair::generate()?;
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let leaf_key = rcgen::KeyPair::generate()?;
        let mut leaf_params = rcgen::CertificateParams::new(vec![host.into()])?;
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

        let leaf_der = leaf_cert.der().as_ref();
        let leaf_pin: [u8; 32] = Sha256::digest(leaf_der).into();
        let x509 = X509::from_der(leaf_der)?;
        let pkey = PKey::private_key_from_pkcs8(&leaf_key.serialize_der())?;
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        server.set_certificate(&x509)?;
        server.set_private_key(&pkey)?;
        server.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        let ca_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, ca_cert.der())?;
        Ok((server.build(), ca_pem, leaf_pin))
    }

    fn test_ech_config_list(public_name: &str) -> Vec<u8> {
        let mut hpke_key = std::mem::MaybeUninit::<boring_sys::EVP_HPKE_KEY>::uninit();
        let cname = std::ffi::CString::new(public_name).unwrap();
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        unsafe {
            assert_eq!(
                boring_sys::EVP_HPKE_KEY_generate(
                    hpke_key.as_mut_ptr(),
                    boring_sys::EVP_hpke_x25519_hkdf_sha256(),
                ),
                1
            );
            assert_eq!(
                boring_sys::SSL_marshal_ech_config(
                    &mut out_ptr,
                    &mut out_len,
                    1,
                    hpke_key.as_ptr(),
                    cname.as_ptr(),
                    64,
                ),
                1
            );
            let single = std::slice::from_raw_parts(out_ptr, out_len).to_vec();
            boring_sys::OPENSSL_free(out_ptr.cast());
            boring_sys::EVP_HPKE_KEY_cleanup(hpke_key.as_mut_ptr());
            let mut list = Vec::with_capacity(2 + single.len());
            list.extend_from_slice(&(single.len() as u16).to_be_bytes());
            list.extend_from_slice(&single);
            list
        }
    }

    #[tokio::test]
    async fn reality_forged_cert_aborts_mid_handshake_with_bad_certificate_alert() -> Result<()> {
        let server = test_acceptor("forged.example", |b| {
            b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
            Ok(())
        })?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move { accept_classified(&server, peer).await });

        let config = TlsConnectConfig {
            server_name: "forged.example".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Chrome,
            reality: Some(clyntis_config::Reality {
                public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                short_id: "01020304".into(),
                ..Default::default()
            }),
        };
        let err = SecureConnector::default()
            .connect_xtls(Box::new(client), &config)
            .await
            .err()
            .expect("forged cert must fail mid-handshake");
        assert!(
            err.to_string().contains("TLS handshake failed"),
            "expected mid-handshake TLS failure, got: {err:#}"
        );
        // Server must observe a TLS certificate rejection alert BEFORE Client Finished.
        let server_err = accept
            .await?
            .expect_err("server must NOT complete handshake with forged cert");
        assert_eq!(
            server_err.kind,
            ClientTlsErrorKind::CertificateRefused,
            "expected CertificateRefused alert on server, got: {server_err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn reality_ca_valid_cert_completes_handshake_and_triggers_spider_fallback() -> Result<()>
    {
        let (server, ca_pem, _) = ca_signed_server("decoy.example")?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut tls = tokio_boring::accept(&server, peer)
                .await
                .expect("CA-valid decoy handshake must complete for spiderX fallback");
            let mut req = vec![0u8; 1024];
            let n = tls.read(&mut req).await.unwrap();
            let text = String::from_utf8_lossy(&req[..n]).into_owned();
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
            let _ = tokio::io::AsyncWriteExt::flush(&mut tls).await;
            text
        });

        let config = TlsConnectConfig {
            server_name: "decoy.example".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Chrome,
            reality: Some(clyntis_config::Reality {
                public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                short_id: "01020304".into(),
                spider_x: Some("/decoy-path".into()),
                ..Default::default()
            }),
        };
        let extras = TlsExtras {
            custom_ca_pem: Some(ca_pem.into_bytes()),
            ..Default::default()
        };
        let err = SecureConnector::default()
            .connect_xtls_with_extras(Box::new(client), &config, &extras)
            .await
            .err()
            .expect("CA-valid non-REALITY cert must report redirection error");
        assert!(
            err.to_string().contains("received real certificate"),
            "unexpected error: {err:#}"
        );
        let spider_req = tokio::time::timeout(std::time::Duration::from_secs(2), server_task)
            .await
            .expect("spiderX request timed out")?;
        assert!(
            spider_req.starts_with("GET /decoy-path HTTP/1.1\r\n"),
            "unexpected spiderX request: {spider_req}"
        );
        assert!(spider_req.contains("Cookie: padding="));
        Ok(())
    }

    #[tokio::test]
    async fn tls_sha256_pinning_and_custom_ca_enforced_including_when_insecure() -> Result<()> {
        let (server, ca_pem, leaf_pin) = ca_signed_server("pinned.example")?;
        let mut wrong_pin = leaf_pin;
        wrong_pin[0] ^= 0xff;
        let connector = SecureConnector::default();

        // 1. Custom CA succeeds with verify_cert: true.
        let cfg_verify = TlsConnectConfig {
            server_name: "pinned.example".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Native,
            reality: None,
        };
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let srv = server.clone();
        let task = tokio::spawn(async move { tokio_boring::accept(&srv, peer).await });
        let extras_ca = TlsExtras {
            custom_ca_pem: Some(ca_pem.as_bytes().to_vec()),
            ..Default::default()
        };
        connector
            .connect_with_extras(Box::new(client), &cfg_verify, &extras_ca)
            .await?;
        let _ = task.await;

        // 2. Pin with verify_cert: false (skip_cert_verify: true) accepts matching pin.
        let cfg_insecure = TlsConnectConfig {
            verify_cert: false,
            ..cfg_verify.clone()
        };
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let srv = server.clone();
        let task = tokio::spawn(async move { tokio_boring::accept(&srv, peer).await });
        let extras_pin = TlsExtras {
            pin_sha256: Some(leaf_pin),
            ..Default::default()
        };
        connector
            .connect_with_extras(Box::new(client), &cfg_insecure, &extras_pin)
            .await?;
        let _ = task.await;

        // 3. Pin with verify_cert: false REJECTS wrong pin mid-handshake!
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let srv = server.clone();
        let accept = tokio::spawn(async move { accept_classified(&srv, peer).await });
        let extras_wrong = TlsExtras {
            pin_sha256: Some(wrong_pin),
            ..Default::default()
        };
        let err = connector
            .connect_with_extras(Box::new(client), &cfg_insecure, &extras_wrong)
            .await
            .err()
            .expect("wrong SHA-256 pin must fail even when skip_cert_verify is true");
        assert_eq!(
            err.downcast_ref::<TlsHandshakeError>().unwrap().kind,
            TlsHandshakeErrorKind::CertificateInvalid
        );
        let srv_err = accept.await?.err().unwrap();
        assert_eq!(srv_err.kind, ClientTlsErrorKind::CertificateRefused);

        // 4. Pin + verify_cert: true with custom CA succeeds when both match and fails when CA missing.
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let srv = server.clone();
        let task = tokio::spawn(async move { tokio_boring::accept(&srv, peer).await });
        let extras_both = TlsExtras {
            pin_sha256: Some(leaf_pin),
            custom_ca_pem: Some(ca_pem.into_bytes()),
            ..Default::default()
        };
        connector
            .connect_with_extras(Box::new(client), &cfg_verify, &extras_both)
            .await?;
        let _ = task.await;

        let (client, peer) = tokio::io::duplex(64 * 1024);
        let srv = server.clone();
        let task = tokio::spawn(async move { tokio_boring::accept(&srv, peer).await });
        assert!(
            connector
                .connect_with_extras(Box::new(client), &cfg_verify, &extras_pin)
                .await
                .is_err(),
            "verify_cert: true with untrusted CA must fail even with matching pin"
        );
        let _ = task.await;
        Ok(())
    }

    #[tokio::test]
    async fn real_ech_config_list_is_applied_and_invalid_ech_rejected() -> Result<()> {
        let ech_list = test_ech_config_list("public.example");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = header.to_vec();
            record.resize(5 + len, 0);
            stream.read_exact(&mut record[5..]).await.unwrap();
            record
        });
        let stream = tokio::net::TcpStream::connect(address).await?;
        let config = TlsConnectConfig {
            server_name: "secret-inner.example".into(),
            alpn: vec!["h2".into()],
            verify_cert: false,
            fingerprint: TlsFingerprint::Chrome,
            reality: None,
        };
        let extras = TlsExtras {
            ech_config_list: Some(ech_list),
            ..Default::default()
        };
        let _ = SecureConnector::default()
            .connect_with_extras(Box::new(stream), &config, &extras)
            .await;
        let hello = parse_client_hello(&server.await?);
        // ECH extension 0xfe0d must be present, and outer SNI must be public.example (not secret-inner.example).
        assert!(
            hello.extensions.iter().any(|(kind, _)| *kind == 0xfe0d),
            "ECH extension 0xfe0d missing"
        );
        let sni = String::from_utf8_lossy(hello.extension(0));
        assert!(sni.contains("public.example"), "outer SNI was {sni:?}");
        assert!(
            !sni.contains("secret-inner.example"),
            "inner SNI leaked in outer ClientHello: {sni:?}"
        );

        // Invalid ECHConfigList must fail explicitly.
        let bad_extras = TlsExtras {
            ech_config_list: Some(vec![0x00, 0x01, 0xff]),
            ..Default::default()
        };
        let err = configure_ssl_with_extras(
            &config,
            &Arc::new(Clock::default()),
            true,
            &bad_extras,
            None,
        )
        .expect_err("invalid ECHConfigList must fail");
        assert!(err.to_string().contains("ECH"), "{err:#}");
        Ok(())
    }

    #[test]
    fn tls_extras_from_proxy_loads_ca_file_pin_and_ech() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nFILE\n-----END CERTIFICATE-----\n",
        )?;
        let proxy: clyntis_config::Proxy = serde_json::from_value(serde_json::json!({
            "name": "p",
            "type": "vless",
            "server": "example.com",
            "port": 443,
            "fingerprint": "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
            "ca": ca_path.display().to_string(),
            "ech-opts": {
                "enable": true,
                "config": "AQIDBA=="
            }
        }))?;
        let extras = TlsExtras::from_proxy(&proxy)?;
        assert_eq!(extras.pin_sha256.unwrap()[0], 0xaa);
        assert!(String::from_utf8_lossy(extras.custom_ca_pem.as_deref().unwrap()).contains("FILE"));
        assert_eq!(extras.ech_config_list.as_deref(), Some(&[1, 2, 3, 4][..]));
        Ok(())
    }

    #[tokio::test]
    async fn non_vision_reality_connect_preserves_structured_errors_and_spider_fallback()
    -> Result<()> {
        // 1. Forged cert fails mid-handshake with structured TlsHandshakeError::CertificateInvalid.
        let server = test_acceptor("forged-direct.example", |b| {
            b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
            Ok(())
        })?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move { accept_classified(&server, peer).await });

        let config = TlsConnectConfig {
            server_name: "forged-direct.example".into(),
            alpn: vec!["h2".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Chrome,
            reality: Some(clyntis_config::Reality {
                public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                short_id: "01020304".into(),
                ..Default::default()
            }),
        };
        let err = SecureConnector::default()
            .connect(Box::new(client), &config)
            .await
            .err()
            .expect("forged cert must fail mid-handshake");
        let classified = err
            .downcast_ref::<TlsHandshakeError>()
            .expect("non-Vision REALITY must preserve structured TlsHandshakeError");
        assert_eq!(classified.kind, TlsHandshakeErrorKind::CertificateInvalid);
        let server_err = accept.await?.expect_err("server must see alert");
        assert_eq!(server_err.kind, ClientTlsErrorKind::CertificateRefused);

        // 2. CA-valid decoy cert completes direct SslStream handshake, runs spiderX,
        //    and returns structured TlsHandshakeError::CertificateInvalid.
        let (decoy_server, ca_pem, _) = ca_signed_server("decoy-direct.example")?;
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut tls = tokio_boring::accept(&decoy_server, peer).await.unwrap();
            let mut req = vec![0u8; 1024];
            let n = tls.read(&mut req).await.unwrap();
            let text = String::from_utf8_lossy(&req[..n]).into_owned();
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
            let _ = tokio::io::AsyncWriteExt::flush(&mut tls).await;
            text
        });
        let decoy_cfg = TlsConnectConfig {
            server_name: "decoy-direct.example".into(),
            alpn: vec!["http/1.1".into()],
            verify_cert: true,
            fingerprint: TlsFingerprint::Safari,
            reality: Some(clyntis_config::Reality {
                public_key: "e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM".into(),
                short_id: "01020304".into(),
                spider_x: Some("/direct-spider".into()),
                ..Default::default()
            }),
        };
        let extras = TlsExtras {
            custom_ca_pem: Some(ca_pem.into_bytes()),
            ..Default::default()
        };
        let err = SecureConnector::default()
            .connect_with_extras(Box::new(client), &decoy_cfg, &extras)
            .await
            .err()
            .expect("CA-valid non-REALITY cert must return error");
        let classified = err
            .downcast_ref::<TlsHandshakeError>()
            .expect("spiderX fallback error must be structured TlsHandshakeError");
        assert_eq!(classified.kind, TlsHandshakeErrorKind::CertificateInvalid);
        assert!(classified.message.contains("received real certificate"));
        let spider_req = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("spiderX request timed out")?;
        assert!(spider_req.starts_with("GET /direct-spider HTTP/1.1\r\n"));
        Ok(())
    }

    #[tokio::test]
    async fn query_doh2_end_to_end_over_localhost_http2() -> Result<()> {
        use boring::ssl::AlpnError;

        let ca_key = rcgen::KeyPair::generate()?;
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "DoH2 Test Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let leaf_key = rcgen::KeyPair::generate()?;
        let mut leaf_params = rcgen::CertificateParams::new(vec!["doh2.example".into()])?;
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "doh2.example");
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
        let x509 = X509::from_der(leaf_cert.der().as_ref())?;
        let pkey = PKey::private_key_from_pkcs8(&leaf_key.serialize_der())?;
        let ca_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, ca_cert.der())?;

        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        builder.set_certificate(&x509)?;
        builder.set_private_key(&pkey)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_alpn_select_callback(|_, client| {
            let mut off = 0;
            while off < client.len() {
                let len = usize::from(client[off]);
                let proto = &client[off + 1..off + 1 + len];
                if proto == b"h2" {
                    return Ok(proto);
                }
                off += 1 + len;
            }
            Err(AlpnError::NOACK)
        });
        let acceptor = builder.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let query = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let expected_resp = vec![
            0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1,
        ];
        let q_clone = query.clone();
        let r_clone = expected_resp.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
            let mut h2_conn = h2::server::handshake(tls).await.unwrap();
            let mut handler = None;
            while let Some(req) = h2_conn.accept().await {
                let (req, mut respond) = req.unwrap();
                let q = q_clone.clone();
                let r = r_clone.clone();
                handler = Some(tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(req.uri().path(), "/dns-query");
                    assert_eq!(
                        req.headers()[http::header::CONTENT_TYPE],
                        "application/dns-message"
                    );
                    assert_eq!(
                        req.headers()[http::header::ACCEPT],
                        "application/dns-message"
                    );
                    let mut body_stream = req.into_body();
                    let mut received = Vec::new();
                    while let Some(chunk) = body_stream.data().await {
                        let chunk = chunk.unwrap();
                        received.extend_from_slice(&chunk);
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                    }
                    assert_eq!(received, q);
                    let resp = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(bytes::Bytes::copy_from_slice(&r), true)
                        .unwrap();
                }));
            }
            if let Some(h) = handler {
                h.await.unwrap();
            }
        });

        #[derive(Debug)]
        struct TestHooks;
        impl clyntis_platform::PlatformHooks for TestHooks {
            fn protect_socket(&self, _: &socket2::Socket) -> Result<()> {
                Ok(())
            }
        }
        let hooks = TestHooks;
        let got = query_doh2(
            &[addr],
            "doh2.example",
            "doh2.example",
            "/dns-query",
            &query,
            Duration::from_secs(5),
            false,
            Some(ca_pem.as_bytes()),
            None,
            &hooks,
            Arc::new(Clock::default()),
        )
        .await?;
        assert_eq!(got, expected_resp);
        server_task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn utls_chrome_suppresses_close_notify_while_native_sends_it() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let certified = rcgen::generate_simple_self_signed(["close.example".to_owned()])?;
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        let cert = X509::from_der(certified.cert.der().as_ref())?;
        let pkey = PKey::private_key_from_pkcs8(&certified.signing_key.serialize_der())?;
        builder.set_certificate(&cert)?;
        builder.set_private_key(&pkey)?;
        let acceptor = Arc::new(builder.build());

        for (fp, expect_close_notify) in [
            (TlsFingerprint::Chrome, false),
            (TlsFingerprint::Native, true),
        ] {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let acc = acceptor.clone();
            let server_task = tokio::spawn(async move {
                let mut tls = tokio_boring::accept(&acc, server_io).await.unwrap();
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                let n = tls.read(&mut buf).await.unwrap();
                assert_eq!(n, 0);
                // When the client suppresses close_notify, BoringSSL's SSL_get_shutdown
                // does not observe SSL_RECEIVED_SHUTDOWN (0x02).
                use foreign_types_shared::ForeignTypeRef as _;
                const RECEIVED_SHUTDOWN: i32 = 2;
                let flags = unsafe { boring_sys::SSL_get_shutdown(tls.ssl().as_ptr()) };
                (flags & RECEIVED_SHUTDOWN) != 0
            });
            let connector = SecureConnector::default();
            let cfg = TlsConnectConfig {
                server_name: "close.example".to_owned(),
                alpn: vec!["http/1.1".to_owned()],
                verify_cert: false,
                fingerprint: fp,
                reality: None,
            };
            let mut client = connector.connect(Box::new(client_io), &cfg).await?;
            client.write_all(b"ping").await?;
            client.shutdown().await?;
            let got_close_notify = server_task.await?;
            assert_eq!(got_close_notify, expect_close_notify, "fingerprint={fp:?}");
        }
        Ok(())
    }

    #[test]
    fn h2_browser_profile_and_rolling_ua_follow_fingerprint() {
        let chrome = H2BrowserProfile::for_fingerprint(TlsFingerprint::Chrome);
        assert_eq!(chrome.header_table_size, Some(65_536));
        assert_eq!(chrome.initial_window_size, 6_291_456);
        assert_eq!(chrome.initial_connection_window_size, 15_663_105);
        assert_eq!(chrome.max_concurrent_streams, None);

        let firefox = H2BrowserProfile::for_fingerprint(TlsFingerprint::Firefox);
        assert_eq!(firefox.initial_window_size, 131_072);
        assert_eq!(firefox.initial_connection_window_size, 12_582_912);
        assert_eq!(firefox.max_header_list_size, None);

        let safari = H2BrowserProfile::for_fingerprint(TlsFingerprint::Safari);
        assert_eq!(
            safari,
            H2BrowserProfile::for_fingerprint(TlsFingerprint::Ios)
        );
        assert_eq!(safari.max_concurrent_streams, Some(100));
        assert_eq!(safari.initial_window_size, 2_097_152);
        assert_eq!(safari.initial_connection_window_size, 10_485_760);

        let mut builder = h2::client::Builder::new();
        safari.apply(&mut builder);

        let base_secs = 20_704 * 86_400;
        assert!(browser_user_agent_at(TlsFingerprint::Chrome, 0).contains("Chrome/153.0.0.0"));
        assert!(
            browser_user_agent_at(TlsFingerprint::Chrome, base_secs).contains("Chrome/153.0.0.0")
        );
        assert!(browser_user_agent_at(TlsFingerprint::Edge, base_secs).contains(" Edg/153.0.0.0"));
        assert!(
            browser_user_agent_at(TlsFingerprint::Firefox, base_secs).contains("Firefox/155.0")
        );

        let jan2_2027 = 20_820 * 86_400;
        assert!(
            browser_user_agent_at(TlsFingerprint::Chrome, jan2_2027).contains("Chrome/159.0.0.0")
        );
        assert!(
            browser_user_agent_at(TlsFingerprint::Firefox, jan2_2027).contains("Firefox/162.0")
        );
    }
}
