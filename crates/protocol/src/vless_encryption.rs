//! Xray-core v25.8+ VLESS Encryption (`mlkem768x25519plus`).
//!
//! Wire-compatible with `XTLS/Xray-core/proxy/vless/encryption`:
//! - Hybrid post-quantum key exchange combining X25519 and ML-KEM-768 (FIPS 203).
//! - Modes: `native` (`xor_mode = 0`), `xorpub` (`xor_mode = 1`), `random` (`xor_mode = 2`).
//! - Session resumption: `1rtt` and `0rtt` with replay-protected server tickets.
//! - AEAD: AES-256-GCM and ChaCha20-Poly1305 with BLAKE3 key derivation, TLS 1.3-style
//!   `23 03 03` record headers, automatic rekeying at `MAX_NONCE`, and AES-256-CTR obfuscation.

use anyhow::{Context as _, Result, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use rand::{Rng as _, RngCore as _};
use std::{
    collections::{HashMap, HashSet},
    io,
    mem::MaybeUninit,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, RwLock},
    task::{Context, Poll, ready},
    time::{Duration, SystemTime},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAX_NONCE: [u8; 12] = [255u8; 12];
const MAX_WRITE_CHUNK: usize = 8192;
const MLKEM768_PUB_LEN: usize = boring_sys::MLKEM768_PUBLIC_KEY_BYTES as usize;
const MLKEM768_CT_LEN: usize = boring_sys::MLKEM768_CIPHERTEXT_BYTES as usize;
const MLKEM768_SEED_LEN: usize = boring_sys::MLKEM_SEED_BYTES as usize;
const MLKEM768_SS_LEN: usize = boring_sys::MLKEM_SHARED_SECRET_BYTES as usize;
const MAX_CACHED_CLIENTS: usize = 256;

// ============================================================================
// Pure-Rust BLAKE3 (`Sum256` & `DeriveKey`) matching the official BLAKE3 spec
// ============================================================================

mod blake3_hash {
    const BLOCK_LEN: usize = 64;
    const CHUNK_LEN: usize = 1024;

    const CHUNK_START: u32 = 1 << 0;
    const CHUNK_END: u32 = 1 << 1;
    const PARENT: u32 = 1 << 2;
    const ROOT: u32 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
    const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];

    const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

    #[inline]
    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    #[inline]
    fn round(state: &mut [u32; 16], m: &[u32; 16]) {
        g(state, 0, 4, 8, 12, m[0], m[1]);
        g(state, 1, 5, 9, 13, m[2], m[3]);
        g(state, 2, 6, 10, 14, m[4], m[5]);
        g(state, 3, 7, 11, 15, m[6], m[7]);
        g(state, 0, 5, 10, 15, m[8], m[9]);
        g(state, 1, 6, 11, 12, m[10], m[11]);
        g(state, 2, 7, 8, 13, m[12], m[13]);
        g(state, 3, 4, 9, 14, m[14], m[15]);
    }

    #[inline]
    fn permute(m: &mut [u32; 16]) {
        let mut permuted = [0u32; 16];
        for i in 0..16 {
            permuted[i] = m[MSG_PERMUTATION[i]];
        }
        *m = permuted;
    }

    fn compress(
        cv: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 16] {
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len,
            flags,
        ];
        let mut block = *block_words;
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);

        for i in 0..8 {
            state[i] ^= state[i + 8];
            state[i + 8] ^= cv[i];
        }
        state
    }

    #[inline]
    fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
        compression_output[0..8].try_into().unwrap()
    }

    #[inline]
    fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
        let mut out = [0u32; 16];
        for (i, chunk) in bytes.chunks_exact(4).enumerate() {
            out[i] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        out
    }

    #[inline]
    fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
        let mut out = [0u32; 8];
        for (i, chunk) in bytes.chunks_exact(4).enumerate() {
            out[i] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        out
    }

    struct Output {
        input_cv: [u32; 8],
        block_words: [u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            first_8_words(compress(
                &self.input_cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags,
            ))
        }

        fn root_bytes_32(&self) -> [u8; 32] {
            let words = compress(
                &self.input_cv,
                &self.block_words,
                0,
                self.block_len,
                self.flags | ROOT,
            );
            let mut out = [0u8; 32];
            for (i, word) in words[..8].iter().enumerate() {
                out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
            out
        }
    }

    struct ChunkState {
        cv: [u32; 8],
        chunk_counter: u64,
        block: [u8; BLOCK_LEN],
        block_len: u8,
        blocks_compressed: u8,
        flags: u32,
    }

    impl ChunkState {
        fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
            Self {
                cv: key_words,
                chunk_counter,
                block: [0; BLOCK_LEN],
                block_len: 0,
                blocks_compressed: 0,
                flags,
            }
        }

        fn len(&self) -> usize {
            BLOCK_LEN * self.blocks_compressed as usize + self.block_len as usize
        }

        fn start_flag(&self) -> u32 {
            if self.blocks_compressed == 0 {
                CHUNK_START
            } else {
                0
            }
        }

        fn update(&mut self, mut input: &[u8]) {
            while !input.is_empty() {
                if self.block_len as usize == BLOCK_LEN {
                    let block_words = words_from_le_bytes_64(&self.block);
                    self.cv = first_8_words(compress(
                        &self.cv,
                        &block_words,
                        self.chunk_counter,
                        BLOCK_LEN as u32,
                        self.flags | self.start_flag(),
                    ));
                    self.blocks_compressed += 1;
                    self.block = [0; BLOCK_LEN];
                    self.block_len = 0;
                }
                let want = BLOCK_LEN - self.block_len as usize;
                let take = want.min(input.len());
                self.block[self.block_len as usize..self.block_len as usize + take]
                    .copy_from_slice(&input[..take]);
                self.block_len += take as u8;
                input = &input[take..];
            }
        }

        fn output(&self) -> Output {
            Output {
                input_cv: self.cv,
                block_words: words_from_le_bytes_64(&self.block),
                counter: self.chunk_counter,
                block_len: self.block_len as u32,
                flags: self.flags | self.start_flag() | CHUNK_END,
            }
        }
    }

    fn parent_output(
        left_child_cv: [u32; 8],
        right_child_cv: [u32; 8],
        key_words: [u32; 8],
        flags: u32,
    ) -> Output {
        let mut block_words = [0u32; 16];
        block_words[..8].copy_from_slice(&left_child_cv);
        block_words[8..].copy_from_slice(&right_child_cv);
        Output {
            input_cv: key_words,
            block_words,
            counter: 0,
            block_len: BLOCK_LEN as u32,
            flags: PARENT | flags,
        }
    }

    fn parent_cv(
        left_child_cv: [u32; 8],
        right_child_cv: [u32; 8],
        key_words: [u32; 8],
        flags: u32,
    ) -> [u32; 8] {
        parent_output(left_child_cv, right_child_cv, key_words, flags).chaining_value()
    }

    struct Hasher {
        chunk_state: ChunkState,
        key_words: [u32; 8],
        cv_stack: [[u32; 8]; 54],
        cv_stack_len: u8,
        flags: u32,
    }

    impl Hasher {
        fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
            Self {
                chunk_state: ChunkState::new(key_words, 0, flags),
                key_words,
                cv_stack: [[0; 8]; 54],
                cv_stack_len: 0,
                flags,
            }
        }

        fn push_stack(&mut self, cv: [u32; 8]) {
            self.cv_stack[self.cv_stack_len as usize] = cv;
            self.cv_stack_len += 1;
        }

        fn pop_stack(&mut self) -> [u32; 8] {
            self.cv_stack_len -= 1;
            self.cv_stack[self.cv_stack_len as usize]
        }

        fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
            while total_chunks & 1 == 0 {
                let left = self.pop_stack();
                new_cv = parent_cv(left, new_cv, self.key_words, self.flags);
                total_chunks >>= 1;
            }
            self.push_stack(new_cv);
        }

        fn update(&mut self, mut input: &[u8]) {
            while !input.is_empty() {
                if self.chunk_state.len() == CHUNK_LEN {
                    let chunk_cv = self.chunk_state.output().chaining_value();
                    let total_chunks = self.chunk_state.chunk_counter + 1;
                    self.add_chunk_chaining_value(chunk_cv, total_chunks);
                    self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
                }
                let want = CHUNK_LEN - self.chunk_state.len();
                let take = want.min(input.len());
                self.chunk_state.update(&input[..take]);
                input = &input[take..];
            }
        }

        fn finalize(&self) -> [u8; 32] {
            let mut output = self.chunk_state.output();
            let mut parent_nodes_remaining = self.cv_stack_len as usize;
            while parent_nodes_remaining > 0 {
                parent_nodes_remaining -= 1;
                output = parent_output(
                    self.cv_stack[parent_nodes_remaining],
                    output.chaining_value(),
                    self.key_words,
                    self.flags,
                );
            }
            output.root_bytes_32()
        }
    }

    pub(super) fn sum256(input: &[u8]) -> [u8; 32] {
        let mut h = Hasher::new_internal(IV, 0);
        h.update(input);
        h.finalize()
    }

    pub(super) fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
        let mut ctx_hasher = Hasher::new_internal(IV, DERIVE_KEY_CONTEXT);
        ctx_hasher.update(context);
        let ctx_key = words_from_le_bytes_32(&ctx_hasher.finalize());
        let mut mat_hasher = Hasher::new_internal(ctx_key, DERIVE_KEY_MATERIAL);
        mat_hasher.update(key_material);
        mat_hasher.finalize()
    }
}

// ============================================================================
// BoringSSL wrappers: ML-KEM-768, EVP AEAD (AES-256-GCM / ChaCha20-Poly1305),
// and AES-256-CTR
// ============================================================================

struct Mlkem768PublicKey {
    inner: Box<boring_sys::MLKEM768_public_key>,
}

// SAFETY: `MLKEM768_public_key` is a plain byte buffer with no interior mutability.
unsafe impl Send for Mlkem768PublicKey {}
unsafe impl Sync for Mlkem768PublicKey {}

impl Mlkem768PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == MLKEM768_PUB_LEN,
            "invalid ML-KEM-768 encapsulation key length: {}",
            bytes.len()
        );
        let mut cbs = boring_sys::cbs_init(bytes);
        let mut key = Box::new(MaybeUninit::<boring_sys::MLKEM768_public_key>::uninit());
        // SAFETY: `cbs` borrows `bytes` and `MLKEM768_parse_public_key` initializes `key` on success.
        let inner = unsafe {
            ensure!(
                boring_sys::MLKEM768_parse_public_key(key.as_mut_ptr(), &mut cbs) == 1,
                "invalid ML-KEM-768 encapsulation key"
            );
            Box::from_raw(Box::into_raw(key).cast::<boring_sys::MLKEM768_public_key>())
        };
        Ok(Self { inner })
    }

    fn encap(&self) -> ([u8; MLKEM768_CT_LEN], Zeroizing<[u8; MLKEM768_SS_LEN]>) {
        let mut ct = [0u8; MLKEM768_CT_LEN];
        let mut ss = Zeroizing::new([0u8; MLKEM768_SS_LEN]);
        // SAFETY: output buffers match exact ML-KEM-768 sizes and `self.inner` is initialized.
        unsafe {
            boring_sys::MLKEM768_encap(ct.as_mut_ptr(), ss.as_mut_ptr(), &*self.inner);
        }
        (ct, ss)
    }
}

struct Mlkem768PrivateKey {
    inner: Box<boring_sys::MLKEM768_private_key>,
}

// SAFETY: `MLKEM768_private_key` is a plain byte buffer with no interior mutability.
unsafe impl Send for Mlkem768PrivateKey {}
unsafe impl Sync for Mlkem768PrivateKey {}

impl Drop for Mlkem768PrivateKey {
    fn drop(&mut self) {
        // SAFETY: `self.inner` points to a valid `MLKEM768_private_key` buffer.
        unsafe {
            boring_sys::OPENSSL_cleanse(
                (&mut *self.inner as *mut boring_sys::MLKEM768_private_key).cast(),
                std::mem::size_of::<boring_sys::MLKEM768_private_key>(),
            );
        }
    }
}

impl Mlkem768PrivateKey {
    fn generate() -> (
        [u8; MLKEM768_PUB_LEN],
        Zeroizing<[u8; MLKEM768_SEED_LEN]>,
        Self,
    ) {
        let mut pub_bytes = [0u8; MLKEM768_PUB_LEN];
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        let mut key = Box::new(MaybeUninit::<boring_sys::MLKEM768_private_key>::uninit());
        // SAFETY: all buffers match BoringSSL's documented ML-KEM-768 sizes.
        let inner = unsafe {
            boring_sys::MLKEM768_generate_key(
                pub_bytes.as_mut_ptr(),
                seed.as_mut_ptr(),
                key.as_mut_ptr(),
            );
            Box::from_raw(Box::into_raw(key).cast::<boring_sys::MLKEM768_private_key>())
        };
        (pub_bytes, seed, Self { inner })
    }

    fn from_seed(seed: &[u8]) -> Result<(Self, [u8; MLKEM768_PUB_LEN])> {
        ensure!(
            seed.len() == MLKEM768_SEED_LEN,
            "invalid ML-KEM-768 seed length: {}",
            seed.len()
        );
        let mut key = Box::new(MaybeUninit::<boring_sys::MLKEM768_private_key>::uninit());
        let mut pub_key = Box::new(MaybeUninit::<boring_sys::MLKEM768_public_key>::uninit());
        let mut pub_bytes = [0u8; MLKEM768_PUB_LEN];
        // SAFETY: `seed` is 64 bytes; BoringSSL initializes `key`, `pub_key`, and marshals `pub_bytes`.
        let inner = unsafe {
            ensure!(
                boring_sys::MLKEM768_private_key_from_seed(
                    key.as_mut_ptr(),
                    seed.as_ptr(),
                    seed.len(),
                ) == 1,
                "invalid ML-KEM-768 seed"
            );
            boring_sys::MLKEM768_public_from_private(pub_key.as_mut_ptr(), key.as_ptr());
            let mut cbb = MaybeUninit::<boring_sys::CBB>::uninit();
            ensure!(
                boring_sys::CBB_init_fixed(
                    cbb.as_mut_ptr(),
                    pub_bytes.as_mut_ptr(),
                    pub_bytes.len(),
                ) == 1,
                "CBB_init_fixed failed"
            );
            let mut cbb = cbb.assume_init();
            let ok = boring_sys::MLKEM768_marshal_public_key(&mut cbb, pub_key.as_ptr()) == 1
                && boring_sys::CBB_len(&cbb) == MLKEM768_PUB_LEN;
            boring_sys::CBB_cleanup(&mut cbb);
            ensure!(ok, "MLKEM768_marshal_public_key failed");
            Box::from_raw(Box::into_raw(key).cast::<boring_sys::MLKEM768_private_key>())
        };
        Ok((Self { inner }, pub_bytes))
    }

    fn decap(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; MLKEM768_SS_LEN]>> {
        ensure!(
            ciphertext.len() == MLKEM768_CT_LEN,
            "invalid ML-KEM-768 ciphertext length: {}",
            ciphertext.len()
        );
        let mut ss = Zeroizing::new([0u8; MLKEM768_SS_LEN]);
        // SAFETY: `ciphertext` is 1088 bytes and `self.inner` is initialized.
        unsafe {
            ensure!(
                boring_sys::MLKEM768_decap(
                    ss.as_mut_ptr(),
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                    &*self.inner,
                ) == 1,
                "ML-KEM-768 decapsulation failed"
            );
        }
        Ok(ss)
    }
}

struct Aead {
    ctx: *mut boring_sys::EVP_AEAD_CTX,
    nonce: [u8; 12],
}

// SAFETY: `Aead` uniquely owns `ctx` and BoringSSL `EVP_AEAD_CTX` has no thread affinity.
unsafe impl Send for Aead {}
unsafe impl Sync for Aead {}

impl Drop for Aead {
    fn drop(&mut self) {
        // SAFETY: `self.ctx` was allocated by `EVP_AEAD_CTX_new`.
        unsafe {
            boring_sys::EVP_AEAD_CTX_free(self.ctx);
        }
    }
}

impl Aead {
    fn new(ctx_bytes: &[u8], key: &[u8], use_aes: bool) -> Result<Self> {
        let derived = Zeroizing::new(blake3_hash::derive_key(ctx_bytes, key));
        // SAFETY: `EVP_aead_*` returns a static `EVP_AEAD*` and `derived` is 32 bytes.
        let ctx = unsafe {
            let alg = if use_aes {
                boring_sys::EVP_aead_aes_256_gcm()
            } else {
                boring_sys::EVP_aead_chacha20_poly1305()
            };
            boring_sys::EVP_AEAD_CTX_new(alg, derived.as_ptr(), derived.len(), 16)
        };
        ensure!(!ctx.is_null(), "EVP_AEAD_CTX_new failed");
        Ok(Self {
            ctx,
            nonce: [0u8; 12],
        })
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        increase_nonce(&mut self.nonce);
        self.nonce
    }

    fn seal(
        &mut self,
        explicit_nonce: Option<&[u8; 12]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let mut out = vec![0u8; plaintext.len() + 16];
        self.seal_into(explicit_nonce, plaintext, aad, &mut out)?;
        Ok(out)
    }

    fn seal_into(
        &mut self,
        explicit_nonce: Option<&[u8; 12]>,
        plaintext: &[u8],
        aad: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        ensure!(
            out.len() == plaintext.len() + 16,
            "AEAD seal buffer size mismatch"
        );
        let nonce = match explicit_nonce {
            Some(n) => *n,
            None => self.next_nonce(),
        };
        let mut out_len = 0usize;
        // SAFETY: all pointers/lengths are valid and non-overlapping.
        let ok = unsafe {
            boring_sys::EVP_AEAD_CTX_seal(
                self.ctx,
                out.as_mut_ptr(),
                &mut out_len,
                out.len(),
                nonce.as_ptr(),
                nonce.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        ensure!(ok == 1 && out_len == out.len(), "AEAD seal failed");
        Ok(())
    }

    fn open(
        &mut self,
        explicit_nonce: Option<&[u8; 12]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        ensure!(ciphertext.len() >= 16, "AEAD ciphertext too short");
        let nonce = match explicit_nonce {
            Some(n) => *n,
            None => self.next_nonce(),
        };
        let mut out = vec![0u8; ciphertext.len() - 16];
        let mut out_len = 0usize;
        // SAFETY: all pointers/lengths are valid and non-overlapping.
        let ok = unsafe {
            boring_sys::EVP_AEAD_CTX_open(
                self.ctx,
                out.as_mut_ptr(),
                &mut out_len,
                out.len(),
                nonce.as_ptr(),
                nonce.len(),
                ciphertext.as_ptr(),
                ciphertext.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        ensure!(ok == 1 && out_len == out.len(), "AEAD open failed");
        Ok(out)
    }
}

fn increase_nonce(nonce: &mut [u8; 12]) {
    for i in 0..12 {
        nonce[11 - i] = nonce[11 - i].wrapping_add(1);
        if nonce[11 - i] != 0 {
            break;
        }
    }
}

struct Aes256Ctr {
    ctx: *mut boring_sys::EVP_CIPHER_CTX,
}

// SAFETY: `Aes256Ctr` uniquely owns `ctx` and BoringSSL `EVP_CIPHER_CTX` has no thread affinity.
unsafe impl Send for Aes256Ctr {}

impl Drop for Aes256Ctr {
    fn drop(&mut self) {
        // SAFETY: `self.ctx` was allocated by `EVP_CIPHER_CTX_new`.
        unsafe {
            boring_sys::EVP_CIPHER_CTX_free(self.ctx);
        }
    }
}

impl Aes256Ctr {
    fn new(key: &[u8], iv: &[u8; 16]) -> Result<Self> {
        let derived = Zeroizing::new(blake3_hash::derive_key(b"VLESS", key));
        // SAFETY: `EVP_aes_256_ctr()` is a static cipher; `derived` is 32 bytes; `iv` is 16 bytes.
        let ctx = unsafe {
            let ctx = boring_sys::EVP_CIPHER_CTX_new();
            ensure!(!ctx.is_null(), "EVP_CIPHER_CTX_new failed");
            if boring_sys::EVP_EncryptInit_ex(
                ctx,
                boring_sys::EVP_aes_256_ctr(),
                std::ptr::null_mut(),
                derived.as_ptr(),
                iv.as_ptr(),
            ) != 1
            {
                boring_sys::EVP_CIPHER_CTX_free(ctx);
                bail!("EVP_EncryptInit_ex(AES-256-CTR) failed");
            }
            ctx
        };
        Ok(Self { ctx })
    }

    fn apply_keystream(&mut self, data: &mut [u8]) -> Result<()> {
        let mut scratch = [0u8; 64];
        for chunk in data.chunks_mut(scratch.len()) {
            let mut out_len = 0i32;
            // SAFETY: `chunk` and `scratch[..chunk.len()]` are disjoint valid buffers.
            let ok = unsafe {
                boring_sys::EVP_EncryptUpdate(
                    self.ctx,
                    scratch.as_mut_ptr(),
                    &mut out_len,
                    chunk.as_ptr(),
                    chunk.len() as i32,
                )
            };
            ensure!(
                ok == 1 && out_len as usize == chunk.len(),
                "AES-256-CTR update failed"
            );
            chunk.copy_from_slice(&scratch[..chunk.len()]);
        }
        Ok(())
    }
}

fn hardware_aes_preferred() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        true
    }
}

// ============================================================================
// Wire helpers & padding
// ============================================================================

#[inline]
fn encode_length(len: usize) -> [u8; 2] {
    [(len >> 8) as u8, len as u8]
}

#[inline]
fn decode_length(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 8) | (bytes[1] as usize)
}

#[inline]
fn encode_header(len: usize) -> [u8; 5] {
    [23, 3, 3, (len >> 8) as u8, len as u8]
}

fn decode_header(h: &[u8; 5]) -> Result<usize> {
    let l = if h[0] == 23 && h[1] == 3 && h[2] == 3 {
        ((h[3] as usize) << 8) | (h[4] as usize)
    } else {
        0
    };
    ensure!((17..=16640).contains(&l), "invalid header: {:?}", &h[..5]);
    Ok(l)
}

fn parse_padding(
    padding: &str,
    padding_lens: &mut Vec<[u32; 3]>,
    padding_gaps: &mut Vec<[u32; 3]>,
) -> Result<()> {
    if padding.is_empty() {
        return Ok(());
    }
    let mut max_len = 0usize;
    for (i, seg) in padding.split('.').enumerate() {
        let parts: Vec<&str> = seg.split('-').collect();
        ensure!(
            parts.len() == 3 && parts.iter().all(|p| !p.is_empty()),
            "invalid padding length/gap parameter: {seg}"
        );
        let y = [
            parts[0].parse::<u32>()?,
            parts[1].parse::<u32>()?,
            parts[2].parse::<u32>()?,
        ];
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            bail!("first padding length must not be smaller than 35");
        }
        if i % 2 == 0 {
            padding_lens.push(y);
            max_len = max_len.saturating_add(y[1].max(y[2]) as usize);
        } else {
            padding_gaps.push(y);
        }
    }
    ensure!(
        max_len <= 18 + 65535,
        "total padding length must not be larger than 65553"
    );
    Ok(())
}

fn rand_between(a: u32, b: u32) -> u32 {
    if a == b {
        return a;
    }
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    rand::thread_rng().gen_range(lo..=hi)
}

fn create_padding(
    padding_lens: &[[u32; 3]],
    padding_gaps: &[[u32; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    let default_lens = [[100u32, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75u32, 0, 111]];
    let (lens_cfg, gaps_cfg): (&[[u32; 3]], &[[u32; 3]]) = if padding_lens.is_empty() {
        (&default_lens, &default_gaps)
    } else {
        (padding_lens, padding_gaps)
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_cfg.len());
    let mut gaps = Vec::with_capacity(gaps_cfg.len());
    let mut rng = rand::thread_rng();
    for y in lens_cfg {
        let l = if y[0] >= 100 || (y[0] > 0 && rng.gen_range(0..=100) <= y[0]) {
            rand_between(y[1], y[2]) as usize
        } else {
            0
        };
        lens.push(l);
        total += l;
    }
    for y in gaps_cfg {
        let g = if y[0] >= 100 || (y[0] > 0 && rng.gen_range(0..=100) <= y[0]) {
            rand_between(y[1], y[2]) as u64
        } else {
            0
        };
        gaps.push(Duration::from_millis(g));
    }
    (total, lens, gaps)
}

fn decode_b64url(seg: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(seg)
        .or_else(|_| URL_SAFE.decode(seg))
        .with_context(|| format!("invalid base64url key segment: {seg}"))
}

// ============================================================================
// ClientInstance & ServerInstance
// ============================================================================

enum ClientNfsKey {
    X25519(PublicKey),
    Mlkem768(Mlkem768PublicKey),
}

struct CachedTicket {
    expire: SystemTime,
    pfs_key: Zeroizing<[u8; 64]>,
    ticket: [u8; 16],
}

/// Client-side VLESS `mlkem768x25519plus` encryption instance, reusable across
/// connections to share 0-RTT session tickets.
pub struct ClientInstance {
    nfs_pkeys: Vec<ClientNfsKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[u32; 3]>,
    padding_gaps: Vec<[u32; 3]>,
    use_aes: bool,
    cache: RwLock<Option<CachedTicket>>,
}

impl ClientInstance {
    /// Parses an outbound Xray-core v25.8+ `mlkem768x25519plus` encryption string:
    /// `mlkem768x25519plus.<mode>.<0rtt|1rtt>[.<padding>...].<base64url-key>...`.
    pub fn from_config(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let parts: Vec<&str> = s.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS encryption: {s}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS encryption mode: {other}"),
        };
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            other => bail!("unsupported VLESS encryption rtt: {other}"),
        };
        let mut padding_parts = Vec::new();
        let mut keys = Vec::new();
        for seg in &parts[3..] {
            ensure!(!seg.is_empty(), "empty segment in VLESS encryption string");
            let decoded_key = decode_b64url(seg)
                .ok()
                .filter(|b| b.len() == 32 || b.len() == MLKEM768_PUB_LEN);
            if let Some(decoded) = decoded_key {
                keys.push(decoded);
            } else if keys.is_empty() && seg.contains('-') {
                padding_parts.push(*seg);
            } else {
                bail!("invalid VLESS encryption key segment: {seg}");
            }
        }
        ensure!(
            !keys.is_empty(),
            "VLESS mlkem768x25519plus encryption requires at least one key"
        );
        Self::new(keys, xor_mode, seconds, &padding_parts.join("."))
    }

    pub fn new(
        nfs_pkeys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> Result<Self> {
        ensure!(!nfs_pkeys_bytes.is_empty(), "empty nfs_pkeys_bytes");
        ensure!(xor_mode <= 2, "invalid xor_mode: {xor_mode}");
        let mut nfs_pkeys = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut relays_length = 0usize;
        for k in &nfs_pkeys_bytes {
            if k.len() == 32 {
                let arr: [u8; 32] = k.as_slice().try_into().unwrap();
                nfs_pkeys.push(ClientNfsKey::X25519(PublicKey::from(arr)));
                relays_length += 32 + 32;
            } else if k.len() == MLKEM768_PUB_LEN {
                nfs_pkeys.push(ClientNfsKey::Mlkem768(Mlkem768PublicKey::from_bytes(k)?));
                relays_length += MLKEM768_CT_LEN + 32;
            } else {
                bail!("invalid client encapsulation key length: {}", k.len());
            }
            hash32s.push(blake3_hash::sum256(k));
        }
        relays_length -= 32;
        let mut padding_lens = Vec::new();
        let mut padding_gaps = Vec::new();
        parse_padding(padding, &mut padding_lens, &mut padding_gaps)?;
        Ok(Self {
            nfs_pkeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            use_aes: hardware_aes_preferred(),
            cache: RwLock::new(None),
        })
    }

    /// Overrides whether the client uses AES-256-GCM (`true`) or ChaCha20-Poly1305 (`false`).
    pub fn with_aes(mut self, use_aes: bool) -> Self {
        self.use_aes = use_aes;
        self
    }

    pub fn xor_mode(&self) -> u32 {
        self.xor_mode
    }

    fn invalidate_ticket_if_matching(&self, united_key: &[u8]) {
        if let Ok(mut guard) = self.cache.write()
            && let Some(cached) = guard.as_mut()
            && united_key.starts_with(cached.pfs_key.as_ref())
        {
            cached.expire = SystemTime::UNIX_EPOCH;
        }
    }

    /// Performs the VLESS encryption client handshake (0-RTT if a valid ticket is
    /// cached and `0rtt` is enabled, otherwise full 1-RTT ML-KEM-768 + X25519).
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        mut conn: S,
    ) -> Result<CommonStream<S>> {
        let use_aes = self.use_aes;
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_key_exchange_len = 18 + MLKEM768_PUB_LEN + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_key_exchange_len + padding_len];
        let mut iv = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key = Zeroizing::new([0u8; 32]);
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.nfs_pkeys.iter().enumerate() {
            let index = match key {
                ClientNfsKey::X25519(peer_pub) => {
                    let eph_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
                    let eph_pub = PublicKey::from(&eph_secret);
                    client_hello[offset..offset + 32].copy_from_slice(eph_pub.as_bytes());
                    let shared = eph_secret.diffie_hellman(peer_pub);
                    ensure!(shared.was_contributory(), "non-contributory X25519 share");
                    nfs_key.copy_from_slice(shared.as_bytes());
                    32
                }
                ClientNfsKey::Mlkem768(pub_key) => {
                    let (ct, ss) = pub_key.encap();
                    client_hello[offset..offset + MLKEM768_CT_LEN].copy_from_slice(&ct);
                    nfs_key.copy_from_slice(ss.as_ref());
                    MLKEM768_CT_LEN
                }
            };
            if self.xor_mode > 0 {
                Aes256Ctr::new(&self.nfs_pkeys_bytes[j], &iv)?
                    .apply_keystream(&mut client_hello[offset..offset + index])?;
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut client_hello[offset..offset + 32])?;
            }
            if j == self.nfs_pkeys.len() - 1 {
                break;
            }
            let mut next_ctr = Aes256Ctr::new(nfs_key.as_ref(), &iv)?;
            client_hello[offset + index..offset + index + 32].copy_from_slice(&self.hash32s[j + 1]);
            next_ctr.apply_keystream(&mut client_hello[offset + index..offset + index + 32])?;
            last_ctr = Some(next_ctr);
            offset += index + 32;
        }

        let mut nfs_aead = Aead::new(&iv, nfs_key.as_ref(), use_aes)?;

        // 0-RTT path when enabled and cached ticket is still valid.
        if self.seconds > 0 {
            let cached_hit = {
                let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().and_then(|c| {
                    (SystemTime::now() < c.expire).then(|| (c.pfs_key.clone(), c.ticket))
                })
            };
            if let Some((pfs_key, ticket)) = cached_hit {
                let mut united_key = Zeroizing::new(Vec::with_capacity(96));
                united_key.extend_from_slice(pfs_key.as_ref());
                united_key.extend_from_slice(nfs_key.as_ref());

                nfs_aead.seal_into(
                    None,
                    &encode_length(32),
                    &[],
                    &mut client_hello[iv_and_relays_len..iv_and_relays_len + 18],
                )?;
                nfs_aead.seal_into(
                    None,
                    &ticket,
                    &[],
                    &mut client_hello[iv_and_relays_len + 18..iv_and_relays_len + 18 + 32],
                )?;
                let enc_ticket = &client_hello[iv_and_relays_len + 18..iv_and_relays_len + 18 + 32];
                let write_aead = Aead::new(enc_ticket, &united_key, use_aes)?;
                let pre_write = client_hello[..iv_and_relays_len + 18 + 32].to_vec();
                let out_ctr = if self.xor_mode == 2 {
                    Some(Aes256Ctr::new(&united_key, &iv)?)
                } else {
                    None
                };
                return Ok(CommonStream {
                    inner: conn,
                    use_aes,
                    xor_mode: self.xor_mode,
                    united_key,
                    client_cache: Some(Arc::clone(self)),
                    write_aead,
                    out_ctr,
                    pre_write: Some(pre_write),
                    write_buf: Vec::new(),
                    write_pos: 0,
                    write_direct: false,
                    peer_aead: None,
                    in_ctr: None,
                    read_state: ReadState::ServerRandom {
                        buf: [0u8; 16],
                        filled: 0,
                    },
                    read_direct: false,
                });
            }
        }

        // 1-RTT path: ephemeral ML-KEM-768 + X25519 PFS key exchange.
        let pfs_start = iv_and_relays_len;
        nfs_aead.seal_into(
            None,
            &encode_length(pfs_key_exchange_len - 18),
            &[],
            &mut client_hello[pfs_start..pfs_start + 18],
        )?;
        let (mlkem_pub, _seed, mlkem_priv) = Mlkem768PrivateKey::generate();
        let x25519_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let x25519_pk = PublicKey::from(&x25519_sk);
        let mut pfs_public_key = Vec::with_capacity(MLKEM768_PUB_LEN + 32);
        pfs_public_key.extend_from_slice(&mlkem_pub);
        pfs_public_key.extend_from_slice(x25519_pk.as_bytes());
        nfs_aead.seal_into(
            None,
            &pfs_public_key,
            &[],
            &mut client_hello[pfs_start + 18..pfs_start + pfs_key_exchange_len],
        )?;

        let pad_start = pfs_start + pfs_key_exchange_len;
        nfs_aead.seal_into(
            None,
            &encode_length(padding_len - 18),
            &[],
            &mut client_hello[pad_start..pad_start + 18],
        )?;
        let zero_pad = vec![0u8; padding_len - 34];
        nfs_aead.seal_into(
            None,
            &zero_pad,
            &[],
            &mut client_hello[pad_start + 18..pad_start + padding_len],
        )?;

        padding_lens[0] += iv_and_relays_len + pfs_key_exchange_len;
        let mut sent = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&client_hello[sent..sent + chunk_len])
                    .await?;
                sent += chunk_len;
                if idx < padding_gaps.len() && !padding_gaps[idx].is_zero() {
                    conn.flush().await?;
                }
            }
            if let Some(gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        conn.flush().await?;

        let mut enc_server_pfs = vec![0u8; MLKEM768_CT_LEN + 32 + 16];
        conn.read_exact(&mut enc_server_pfs).await?;
        let server_pfs_pk = nfs_aead
            .open(Some(&MAX_NONCE), &enc_server_pfs, &[])
            .context("failed to decrypt server PFS public key")?;
        let mlkem_ss = mlkem_priv.decap(&server_pfs_pk[..MLKEM768_CT_LEN])?;
        let peer_x25519_bytes: [u8; 32] = server_pfs_pk[MLKEM768_CT_LEN..MLKEM768_CT_LEN + 32]
            .try_into()
            .unwrap();
        let x25519_ss = x25519_sk.diffie_hellman(&PublicKey::from(peer_x25519_bytes));
        ensure!(
            x25519_ss.was_contributory(),
            "non-contributory server X25519 share"
        );

        let mut pfs_key = Zeroizing::new([0u8; 64]);
        pfs_key[..32].copy_from_slice(mlkem_ss.as_ref());
        pfs_key[32..].copy_from_slice(x25519_ss.as_bytes());

        let mut united_key = Zeroizing::new(Vec::with_capacity(96));
        united_key.extend_from_slice(pfs_key.as_ref());
        united_key.extend_from_slice(nfs_key.as_ref());

        let write_aead = Aead::new(&pfs_public_key, &united_key, use_aes)?;
        let mut peer_aead = Aead::new(&server_pfs_pk, &united_key, use_aes)?;

        let mut enc_ticket = [0u8; 32];
        conn.read_exact(&mut enc_ticket).await?;
        let ticket_vec = peer_aead
            .open(None, &enc_ticket, &[])
            .context("failed to decrypt server ticket")?;
        let ticket: [u8; 16] = ticket_vec.as_slice().try_into().unwrap();
        let ticket_seconds = decode_length(&ticket[..2]);
        if self.seconds > 0 && ticket_seconds > 0 {
            let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
            *guard = Some(CachedTicket {
                expire: SystemTime::now() + Duration::from_secs(ticket_seconds as u64),
                pfs_key,
                ticket,
            });
        }

        let mut enc_pad_len = [0u8; 18];
        conn.read_exact(&mut enc_pad_len).await?;
        let pad_len_bytes = peer_aead
            .open(None, &enc_pad_len, &[])
            .context("failed to decrypt server padding length")?;
        let peer_padding_len = decode_length(&pad_len_bytes);
        ensure!(
            peer_padding_len >= 16,
            "invalid server padding length: {peer_padding_len}"
        );

        let (out_ctr, in_ctr) = if self.xor_mode == 2 {
            (
                Some(Aes256Ctr::new(&united_key, &iv)?),
                Some(Aes256Ctr::new(&united_key, &ticket)?),
            )
        } else {
            (None, None)
        };

        Ok(CommonStream {
            inner: conn,
            use_aes,
            xor_mode: self.xor_mode,
            united_key,
            client_cache: None,
            write_aead,
            out_ctr,
            pre_write: None,
            write_buf: Vec::new(),
            write_pos: 0,
            write_direct: false,
            peer_aead: Some(peer_aead),
            in_ctr,
            read_state: ReadState::PeerPadding {
                buf: vec![0u8; peer_padding_len],
                filled: 0,
            },
            read_direct: false,
        })
    }
}

enum ServerNfsKey {
    X25519(StaticSecret),
    Mlkem768(Mlkem768PrivateKey),
}

struct ServerSession {
    pfs_key: Zeroizing<[u8; 64]>,
    nfs_keys: HashSet<[u8; 32]>,
    expires_at: SystemTime,
}

/// Server-side VLESS `mlkem768x25519plus` decryption instance (used for loopback
/// verification and full inbound compatibility).
pub struct ServerInstance {
    nfs_skeys: Vec<ServerNfsKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: u64,
    seconds_to: u64,
    padding_lens: Vec<[u32; 3]>,
    padding_gaps: Vec<[u32; 3]>,
    sessions: Mutex<HashMap<[u8; 16], ServerSession>>,
}

impl ServerInstance {
    /// Parses an inbound Xray-core v25.8+ `mlkem768x25519plus` decryption string:
    /// `mlkem768x25519plus.<mode>.<seconds>[.<padding>...].<base64url-private-key>...`.
    pub fn from_config(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let parts: Vec<&str> = s.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS decryption: {s}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS decryption mode: {other}"),
        };
        let sec_str = parts[2].trim_end_matches('s');
        let (seconds_from, seconds_to) = if let Some((a, b)) = sec_str.split_once('-') {
            (a.parse::<u64>()?, b.parse::<u64>()?)
        } else {
            (sec_str.parse::<u64>()?, 0)
        };
        let mut padding_parts = Vec::new();
        let mut keys = Vec::new();
        for seg in &parts[3..] {
            ensure!(!seg.is_empty(), "empty segment in VLESS decryption string");
            let decoded_key = decode_b64url(seg)
                .ok()
                .filter(|b| b.len() == 32 || b.len() == MLKEM768_SEED_LEN);
            if let Some(decoded) = decoded_key {
                keys.push(decoded);
            } else if keys.is_empty() && seg.contains('-') {
                padding_parts.push(*seg);
            } else {
                bail!("invalid VLESS decryption key segment: {seg}");
            }
        }
        ensure!(
            !keys.is_empty(),
            "VLESS mlkem768x25519plus decryption requires at least one key"
        );
        Self::new(
            keys,
            xor_mode,
            seconds_from,
            seconds_to,
            &padding_parts.join("."),
        )
    }

    pub fn new(
        nfs_skeys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: u64,
        seconds_to: u64,
        padding: &str,
    ) -> Result<Self> {
        ensure!(!nfs_skeys_bytes.is_empty(), "empty nfs_skeys_bytes");
        ensure!(xor_mode <= 2, "invalid xor_mode: {xor_mode}");
        let mut nfs_skeys = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut nfs_pkeys_bytes = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut relays_length = 0usize;
        for k in &nfs_skeys_bytes {
            if k.len() == 32 {
                let arr: [u8; 32] = k.as_slice().try_into().unwrap();
                let sk = StaticSecret::from(arr);
                let pk = PublicKey::from(&sk).to_bytes().to_vec();
                hash32s.push(blake3_hash::sum256(&pk));
                nfs_pkeys_bytes.push(pk);
                nfs_skeys.push(ServerNfsKey::X25519(sk));
                relays_length += 32 + 32;
            } else if k.len() == MLKEM768_SEED_LEN {
                let (sk, pk_bytes) = Mlkem768PrivateKey::from_seed(k)?;
                hash32s.push(blake3_hash::sum256(&pk_bytes));
                nfs_pkeys_bytes.push(pk_bytes.to_vec());
                nfs_skeys.push(ServerNfsKey::Mlkem768(sk));
                relays_length += MLKEM768_CT_LEN + 32;
            } else {
                bail!("invalid server private key length: {}", k.len());
            }
        }
        relays_length -= 32;
        let mut padding_lens = Vec::new();
        let mut padding_gaps = Vec::new();
        parse_padding(padding, &mut padding_lens, &mut padding_gaps)?;
        Ok(Self {
            nfs_skeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Returns the public encapsulation key bytes corresponding to each configured
    /// server private key (32 bytes for X25519, 1184 bytes for ML-KEM-768).
    pub fn public_keys(&self) -> &[Vec<u8>] {
        &self.nfs_pkeys_bytes
    }

    /// Clears all cached 0-RTT sessions (e.g. to simulate ticket expiration in tests).
    pub fn clear_sessions(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut conn: S,
    ) -> Result<CommonStream<S>> {
        let mut use_aes = true;
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut nfs_key = Zeroizing::new([0u8; 32]);
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;

        for (j, key) in self.nfs_skeys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut iv_and_relays[offset..offset + 32])?;
            }
            let index = match key {
                ServerNfsKey::X25519(_) => 32,
                ServerNfsKey::Mlkem768(_) => MLKEM768_CT_LEN,
            };
            if self.xor_mode > 0 {
                Aes256Ctr::new(&self.nfs_pkeys_bytes[j], &iv)?
                    .apply_keystream(&mut iv_and_relays[offset..offset + index])?;
            }
            match key {
                ServerNfsKey::X25519(sk) => {
                    let pub_bytes: [u8; 32] =
                        iv_and_relays[offset..offset + 32].try_into().unwrap();
                    ensure!(
                        pub_bytes[31] <= 127,
                        "highest bit of peer X25519 public key is not 0"
                    );
                    let shared = sk.diffie_hellman(&PublicKey::from(pub_bytes));
                    ensure!(shared.was_contributory(), "non-contributory X25519 share");
                    nfs_key.copy_from_slice(shared.as_bytes());
                }
                ServerNfsKey::Mlkem768(sk) => {
                    let ss = sk.decap(&iv_and_relays[offset..offset + MLKEM768_CT_LEN])?;
                    nfs_key.copy_from_slice(ss.as_ref());
                }
            }
            if j == self.nfs_skeys.len() - 1 {
                break;
            }
            offset += index;
            let mut next_ctr = Aes256Ctr::new(nfs_key.as_ref(), &iv)?;
            next_ctr.apply_keystream(&mut iv_and_relays[offset..offset + 32])?;
            ensure!(
                iv_and_relays[offset..offset + 32] == self.hash32s[j + 1],
                "unexpected relay hash32"
            );
            last_ctr = Some(next_ctr);
            offset += 32;
        }

        let mut nfs_aead = Aead::new(&iv, nfs_key.as_ref(), use_aes)?;
        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;
        let dec_len = match nfs_aead.open(None, &enc_len, &[]) {
            Ok(v) => v,
            Err(_) => {
                use_aes = !use_aes;
                nfs_aead = Aead::new(&iv, nfs_key.as_ref(), use_aes)?;
                nfs_aead
                    .open(None, &enc_len, &[])
                    .context("failed to authenticate VLESS encryption client hello")?
            }
        };
        let length = decode_length(&dec_len);

        // 0-RTT path.
        if length == 32 {
            ensure!(
                self.seconds_from > 0 || self.seconds_to > 0,
                "0-RTT is not allowed"
            );
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            let ticket_vec = nfs_aead
                .open(None, &enc_ticket, &[])
                .context("failed to decrypt 0-RTT ticket")?;
            let ticket: [u8; 16] = ticket_vec.as_slice().try_into().unwrap();
            let now = SystemTime::now();
            let pfs_key_opt = {
                let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                sessions.retain(|_, s| now < s.expires_at);
                if let Some(session) = sessions.get_mut(&ticket) {
                    if !session.nfs_keys.insert(*nfs_key) {
                        bail!("0-RTT replay detected");
                    }
                    Some(session.pfs_key.clone())
                } else {
                    None
                }
            };
            let Some(pfs_key) = pfs_key_opt else {
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noise = vec![0u8; noise_len];
                loop {
                    rand::rngs::OsRng.fill_bytes(&mut noise);
                    let hdr: [u8; 5] = noise[..5].try_into().unwrap();
                    if decode_header(&hdr).is_err() {
                        break;
                    }
                }
                let _ = conn.write_all(&noise).await;
                let _ = conn.flush().await;
                bail!("expired ticket");
            };
            let mut united_key = Zeroizing::new(Vec::with_capacity(96));
            united_key.extend_from_slice(pfs_key.as_ref());
            united_key.extend_from_slice(nfs_key.as_ref());

            let mut server_random = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut server_random);
            let write_aead = Aead::new(&server_random, &united_key, use_aes)?;
            let peer_aead = Aead::new(&enc_ticket, &united_key, use_aes)?;
            let (out_ctr, in_ctr) = if self.xor_mode == 2 {
                (
                    Some(Aes256Ctr::new(&united_key, &server_random)?),
                    Some(Aes256Ctr::new(&united_key, &iv)?),
                )
            } else {
                (None, None)
            };
            return Ok(CommonStream {
                inner: conn,
                use_aes,
                xor_mode: self.xor_mode,
                united_key,
                client_cache: None,
                write_aead,
                out_ctr,
                pre_write: Some(server_random.to_vec()),
                write_buf: Vec::new(),
                write_pos: 0,
                write_direct: false,
                peer_aead: Some(peer_aead),
                in_ctr,
                read_state: ReadState::Header {
                    buf: [0u8; 5],
                    filled: 0,
                },
                read_direct: false,
            });
        }

        // 1-RTT path.
        ensure!(
            length >= MLKEM768_PUB_LEN + 32 + 16,
            "too short PFS key exchange length: {length}"
        );
        let mut enc_client_pfs = vec![0u8; length];
        conn.read_exact(&mut enc_client_pfs).await?;
        let client_pfs_pk = nfs_aead
            .open(None, &enc_client_pfs, &[])
            .context("failed to decrypt client PFS public key")?;
        let client_mlkem_pk = Mlkem768PublicKey::from_bytes(&client_pfs_pk[..MLKEM768_PUB_LEN])?;
        let (mlkem_ct, mlkem_ss) = client_mlkem_pk.encap();
        let client_x25519_bytes: [u8; 32] = client_pfs_pk[MLKEM768_PUB_LEN..MLKEM768_PUB_LEN + 32]
            .try_into()
            .unwrap();
        let x25519_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let x25519_pk = PublicKey::from(&x25519_sk);
        let x25519_ss = x25519_sk.diffie_hellman(&PublicKey::from(client_x25519_bytes));
        ensure!(
            x25519_ss.was_contributory(),
            "non-contributory client X25519 share"
        );

        let mut pfs_key = Zeroizing::new([0u8; 64]);
        pfs_key[..32].copy_from_slice(mlkem_ss.as_ref());
        pfs_key[32..].copy_from_slice(x25519_ss.as_bytes());

        let mut server_pfs_pk = Vec::with_capacity(MLKEM768_CT_LEN + 32);
        server_pfs_pk.extend_from_slice(&mlkem_ct);
        server_pfs_pk.extend_from_slice(x25519_pk.as_bytes());

        let mut united_key = Zeroizing::new(Vec::with_capacity(96));
        united_key.extend_from_slice(pfs_key.as_ref());
        united_key.extend_from_slice(nfs_key.as_ref());

        let mut write_aead = Aead::new(&server_pfs_pk, &united_key, use_aes)?;
        let peer_aead = Aead::new(
            &client_pfs_pk[..MLKEM768_PUB_LEN + 32],
            &united_key,
            use_aes,
        )?;

        let mut ticket = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut ticket);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * u64::from(rand_between(50, 100)) / 100
        } else {
            let (lo, hi) = if self.seconds_from <= self.seconds_to {
                (self.seconds_from, self.seconds_to)
            } else {
                (self.seconds_to, self.seconds_from)
            };
            rand::thread_rng().gen_range(lo..=hi)
        };
        let seconds_u16 = seconds.min(u16::MAX as u64) as usize;
        ticket[..2].copy_from_slice(&encode_length(seconds_u16));
        if seconds_u16 > 0 {
            let max_lifetime = self.seconds_from.max(self.seconds_to).max(seconds) + 120;
            let expires_at = SystemTime::now() + Duration::from_secs(max_lifetime);
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.insert(
                ticket,
                ServerSession {
                    pfs_key,
                    nfs_keys: HashSet::new(),
                    expires_at,
                },
            );
        }

        let pfs_len = MLKEM768_CT_LEN + 32 + 16;
        let enc_ticket_len = 32;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut server_hello = vec![0u8; pfs_len + enc_ticket_len + padding_len];
        nfs_aead.seal_into(
            Some(&MAX_NONCE),
            &server_pfs_pk,
            &[],
            &mut server_hello[..pfs_len],
        )?;
        write_aead.seal_into(
            None,
            &ticket,
            &[],
            &mut server_hello[pfs_len..pfs_len + enc_ticket_len],
        )?;
        let pad_start = pfs_len + enc_ticket_len;
        write_aead.seal_into(
            None,
            &encode_length(padding_len - 18),
            &[],
            &mut server_hello[pad_start..pad_start + 18],
        )?;
        let zero_pad = vec![0u8; padding_len - 34];
        write_aead.seal_into(
            None,
            &zero_pad,
            &[],
            &mut server_hello[pad_start + 18..pad_start + padding_len],
        )?;

        padding_lens[0] += pfs_len + enc_ticket_len;
        let mut sent = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&server_hello[sent..sent + chunk_len])
                    .await?;
                sent += chunk_len;
                if idx < padding_gaps.len() && !padding_gaps[idx].is_zero() {
                    conn.flush().await?;
                }
            }
            if let Some(gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        conn.flush().await?;

        // Read and authenticate client's padding.
        conn.read_exact(&mut enc_len).await?;
        let client_pad_len_bytes = nfs_aead
            .open(None, &enc_len, &[])
            .context("failed to decrypt client padding length")?;
        let client_pad_len = decode_length(&client_pad_len_bytes);
        ensure!(
            client_pad_len >= 16,
            "invalid client padding length: {client_pad_len}"
        );
        let mut enc_client_pad = vec![0u8; client_pad_len];
        conn.read_exact(&mut enc_client_pad).await?;
        nfs_aead
            .open(None, &enc_client_pad, &[])
            .context("failed to authenticate client padding")?;

        let (out_ctr, in_ctr) = if self.xor_mode == 2 {
            (
                Some(Aes256Ctr::new(&united_key, &ticket)?),
                Some(Aes256Ctr::new(&united_key, &iv)?),
            )
        } else {
            (None, None)
        };

        Ok(CommonStream {
            inner: conn,
            use_aes,
            xor_mode: self.xor_mode,
            united_key,
            client_cache: None,
            write_aead,
            out_ctr,
            pre_write: None,
            write_buf: Vec::new(),
            write_pos: 0,
            write_direct: false,
            peer_aead: Some(peer_aead),
            in_ctr,
            read_state: ReadState::Header {
                buf: [0u8; 5],
                filled: 0,
            },
            read_direct: false,
        })
    }
}

type ClientCacheKey = (String, u16, String);
type ClientCache = Mutex<HashMap<ClientCacheKey, Arc<ClientInstance>>>;

/// Returns a cached [`ClientInstance`] for the given proxy endpoint and
/// encryption string so 0-RTT tickets persist across connections.
pub fn client_for_proxy(
    server: &str,
    port: u16,
    raw_encryption: &str,
) -> Result<Arc<ClientInstance>> {
    static CACHE: OnceLock<ClientCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (server.to_owned(), port, raw_encryption.trim().to_owned());
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&key) {
        return Ok(Arc::clone(existing));
    }
    let client = Arc::new(ClientInstance::from_config(raw_encryption)?);
    if guard.len() >= MAX_CACHED_CLIENTS {
        guard.clear();
    }
    guard.insert(key, Arc::clone(&client));
    Ok(client)
}

// ============================================================================
// CommonStream: async encrypted record stream with optional `random` header XOR
// ============================================================================

enum ReadState {
    ServerRandom {
        buf: [u8; 16],
        filled: usize,
    },
    PeerPadding {
        buf: Vec<u8>,
        filled: usize,
    },
    Header {
        buf: [u8; 5],
        filled: usize,
    },
    Body {
        header: [u8; 5],
        buf: Vec<u8>,
        filled: usize,
    },
    Plain {
        buf: Vec<u8>,
        pos: usize,
    },
    Direct,
}

/// Encrypted bidirectional async stream produced by a VLESS `mlkem768x25519plus`
/// client or server handshake.
pub struct CommonStream<S> {
    inner: S,
    use_aes: bool,
    xor_mode: u32,
    united_key: Zeroizing<Vec<u8>>,
    client_cache: Option<Arc<ClientInstance>>,
    write_aead: Aead,
    out_ctr: Option<Aes256Ctr>,
    pre_write: Option<Vec<u8>>,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_direct: bool,
    peer_aead: Option<Aead>,
    in_ctr: Option<Aes256Ctr>,
    read_state: ReadState,
    read_direct: bool,
}

impl<S> CommonStream<S> {
    pub fn xor_mode(&self) -> u32 {
        self.xor_mode
    }

    pub fn read_direct(&mut self) {
        self.read_direct = true;
        if matches!(self.read_state, ReadState::Header { filled: 0, .. }) {
            self.read_state = ReadState::Direct;
        }
    }

    pub fn write_direct(&mut self) {
        self.write_direct = true;
    }
}

impl<S: AsyncWrite + Unpin> CommonStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn poll_fill_exact<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    filled: &mut usize,
    allow_clean_eof: bool,
) -> Poll<io::Result<bool>> {
    while *filled < buf.len() {
        let mut read = ReadBuf::new(&mut buf[*filled..]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
        let n = read.filled().len();
        if n == 0 {
            if allow_clean_eof && *filled == 0 {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        *filled += n;
    }
    Poll::Ready(Ok(true))
}

impl<S: AsyncRead + Unpin> AsyncRead for CommonStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            match &mut this.read_state {
                ReadState::Direct => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadState::Plain { buf: plain, pos } => {
                    let take = (plain.len() - *pos).min(buf.remaining());
                    buf.put_slice(&plain[*pos..*pos + take]);
                    *pos += take;
                    if *pos == plain.len() {
                        this.read_state = if this.read_direct {
                            ReadState::Direct
                        } else {
                            ReadState::Header {
                                buf: [0u8; 5],
                                filled: 0,
                            }
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::ServerRandom { buf: sr, filled } => {
                    ready!(poll_fill_exact(&mut this.inner, cx, sr, filled, false))?;
                    let peer_aead =
                        Aead::new(sr, &this.united_key, this.use_aes).map_err(io::Error::other)?;
                    this.peer_aead = Some(peer_aead);
                    if this.xor_mode == 2 {
                        let ctr = Aes256Ctr::new(&this.united_key, sr).map_err(io::Error::other)?;
                        this.in_ctr = Some(ctr);
                    }
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::PeerPadding { buf: pad, filled } => {
                    ready!(poll_fill_exact(&mut this.inner, cx, pad, filled, false))?;
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing peer AEAD"))?;
                    peer_aead
                        .open(None, pad, &[])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::Header { buf: hdr, filled } => {
                    let got = ready!(poll_fill_exact(&mut this.inner, cx, hdr, filled, true))?;
                    if !got {
                        return Poll::Ready(Ok(()));
                    }
                    if let Some(ctr) = this.in_ctr.as_mut() {
                        ctr.apply_keystream(hdr).map_err(io::Error::other)?;
                    }
                    let len = match decode_header(hdr) {
                        Ok(l) => l,
                        Err(err) => {
                            if let Some(client) = this.client_cache.take() {
                                client.invalidate_ticket_if_matching(&this.united_key);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "new handshake needed",
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    };
                    let header = *hdr;
                    this.read_state = ReadState::Body {
                        header,
                        buf: vec![0u8; len],
                        filled: 0,
                    };
                }
                ReadState::Body {
                    header,
                    buf: body,
                    filled,
                } => {
                    if let Err(err) =
                        ready!(poll_fill_exact(&mut this.inner, cx, body, filled, false))
                    {
                        if let Some(client) = this.client_cache.take() {
                            client.invalidate_ticket_if_matching(&this.united_key);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "new handshake needed",
                            )));
                        }
                        return Poll::Ready(Err(err));
                    }
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing peer AEAD"))?;
                    let new_aead = if peer_aead.is_max_nonce() {
                        let mut ctx = Vec::with_capacity(5 + body.len());
                        ctx.extend_from_slice(header);
                        ctx.extend_from_slice(body);
                        Some(
                            Aead::new(&ctx, &this.united_key, this.use_aes)
                                .map_err(io::Error::other)?,
                        )
                    } else {
                        None
                    };
                    let plain = match peer_aead.open(None, body, header) {
                        Ok(plain) => {
                            // First chunk authenticated: 0-RTT ticket is confirmed valid.
                            // Release client_cache handle so later stream errors do not evict it.
                            this.client_cache = None;
                            plain
                        }
                        Err(e) => {
                            if let Some(client) = this.client_cache.take() {
                                client.invalidate_ticket_if_matching(&this.united_key);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "new handshake needed",
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                        }
                    };
                    if let Some(next) = new_aead {
                        *peer_aead = next;
                    }
                    let take = plain.len().min(buf.remaining());
                    buf.put_slice(&plain[..take]);
                    if take < plain.len() {
                        this.read_state = ReadState::Plain {
                            buf: plain,
                            pos: take,
                        };
                    } else {
                        this.read_state = if this.read_direct {
                            ReadState::Direct
                        } else {
                            ReadState::Header {
                                buf: [0u8; 5],
                                filled: 0,
                            }
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CommonStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        if this.write_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
        if let Some(pre) = this.pre_write.take() {
            this.write_buf.extend_from_slice(&pre);
        }
        let mut header = encode_header(chunk.len() + 16);
        let was_max = this.write_aead.is_max_nonce();
        let ciphertext = this
            .write_aead
            .seal(None, chunk, &header)
            .map_err(io::Error::other)?;
        if was_max {
            let mut ctx = Vec::with_capacity(5 + ciphertext.len());
            ctx.extend_from_slice(&header);
            ctx.extend_from_slice(&ciphertext);
            this.write_aead =
                Aead::new(&ctx, &this.united_key, this.use_aes).map_err(io::Error::other)?;
        }
        if let Some(ctr) = this.out_ctr.as_mut() {
            ctr.apply_keystream(&mut header).map_err(io::Error::other)?;
        }
        this.write_buf.extend_from_slice(&header);
        this.write_buf.extend_from_slice(&ciphertext);
        // Opportunistically flush what the underlying stream accepts right now.
        let _ = this.poll_drain_write_buf(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn blake3_matches_official_test_vectors() {
        let ctx = b"BLAKE3 2019-12-27 16:29:52 test vectors context";
        let cases: &[(usize, &str, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
                "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
                "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
                "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
                "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
                "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
                "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
                "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273",
            ),
            (
                4096,
                "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
                "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9",
            ),
        ];
        for &(len, expected_hash, expected_derive) in cases {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(
                hex(&blake3_hash::sum256(&input)),
                expected_hash,
                "sum256 mismatch for len={len}"
            );
            assert_eq!(
                hex(&blake3_hash::derive_key(ctx, &input)),
                expected_derive,
                "derive_key mismatch for len={len}"
            );
        }
    }

    #[test]
    fn mlkem768_and_ctr_primitives_roundtrip() {
        let (pub_bytes, seed, priv_key) = Mlkem768PrivateKey::generate();
        let (priv_from_seed, derived_pub) = Mlkem768PrivateKey::from_seed(seed.as_ref()).unwrap();
        assert_eq!(derived_pub, pub_bytes);

        let parsed_pub = Mlkem768PublicKey::from_bytes(&pub_bytes).unwrap();
        let (ct, ss_enc) = parsed_pub.encap();
        let ss_dec1 = priv_key.decap(&ct).unwrap();
        let ss_dec2 = priv_from_seed.decap(&ct).unwrap();
        assert_eq!(ss_enc.as_ref(), ss_dec1.as_ref());
        assert_eq!(ss_enc.as_ref(), ss_dec2.as_ref());

        // AES-256-CTR streaming across 5-byte chunks matches single-shot encryption.
        let key = [0x42u8; 32];
        let iv = [0x99u8; 16];
        let mut single = vec![0xabu8; 25];
        Aes256Ctr::new(&key, &iv)
            .unwrap()
            .apply_keystream(&mut single)
            .unwrap();
        let mut chunked = vec![0xabu8; 25];
        let mut ctr = Aes256Ctr::new(&key, &iv).unwrap();
        for c in chunked.chunks_mut(5) {
            ctr.apply_keystream(c).unwrap();
        }
        assert_eq!(single, chunked);
    }

    #[test]
    fn aead_supports_aes256gcm_and_chacha20poly1305_and_nonce_increment() {
        for use_aes in [true, false] {
            let mut enc = Aead::new(b"ctx", b"key-material", use_aes).unwrap();
            let mut dec = Aead::new(b"ctx", b"key-material", use_aes).unwrap();
            let ct1 = enc.seal(None, b"hello", b"aad1").unwrap();
            let ct2 = enc.seal(None, b"world", b"aad2").unwrap();
            assert_eq!(dec.open(None, &ct1, b"aad1").unwrap(), b"hello");
            assert_eq!(dec.open(None, &ct2, b"aad2").unwrap(), b"world");
            assert!(dec.open(None, &ct2, b"wrong-aad").is_err());

            // Explicit MAX_NONCE does not disturb counter.
            let ct_max = enc.seal(Some(&MAX_NONCE), b"max", b"").unwrap();
            assert_eq!(dec.open(Some(&MAX_NONCE), &ct_max, b"").unwrap(), b"max");
        }
    }

    fn make_keypair_configs(
        mode: &str,
        rtt: &str,
        use_x25519: bool,
        use_mlkem: bool,
    ) -> (String, String) {
        let mut server_keys = Vec::new();
        let mut client_keys = Vec::new();
        if use_x25519 {
            let mut sk_bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut sk_bytes);
            let sk = StaticSecret::from(sk_bytes);
            let pk = PublicKey::from(&sk).to_bytes();
            server_keys.push(URL_SAFE_NO_PAD.encode(sk.to_bytes()));
            client_keys.push(URL_SAFE_NO_PAD.encode(pk));
        }
        if use_mlkem {
            let (pk, seed, _sk) = Mlkem768PrivateKey::generate();
            server_keys.push(URL_SAFE_NO_PAD.encode(seed.as_ref()));
            client_keys.push(URL_SAFE_NO_PAD.encode(pk));
        }
        let sec = if rtt == "0rtt" { "600s" } else { "0s" };
        // Use minimal valid padding with zero delay so tests execute quickly.
        let pad = "100-40-64";
        let server_cfg = format!(
            "mlkem768x25519plus.{mode}.{sec}.{pad}.{}",
            server_keys.join(".")
        );
        let client_cfg = format!(
            "mlkem768x25519plus.{mode}.{rtt}.{pad}.{}",
            client_keys.join(".")
        );
        (server_cfg, client_cfg)
    }

    async fn run_roundtrip(
        server: &Arc<ServerInstance>,
        client: &Arc<ClientInstance>,
        payload_len: usize,
    ) -> Result<()> {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let expected_c2s = payload.clone();
        let reply: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();
        let expected_s2c = reply.clone();

        let srv = Arc::clone(server);
        let server_task = tokio::spawn(async move {
            let mut s = srv.handshake(s_io).await?;
            let mut got = vec![0u8; expected_c2s.len()];
            s.read_exact(&mut got).await?;
            ensure!(got == expected_c2s, "server received wrong payload");
            s.write_all(&reply).await?;
            s.flush().await?;
            Ok::<_, anyhow::Error>(())
        });

        let mut c = client.handshake(c_io).await?;
        c.write_all(&payload).await?;
        c.flush().await?;
        let mut got_reply = vec![0u8; expected_s2c.len()];
        c.read_exact(&mut got_reply).await?;
        ensure!(got_reply == expected_s2c, "client received wrong reply");
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn full_matrix_native_xorpub_random_1rtt_0rtt_and_ciphers() -> Result<()> {
        for mode in ["native", "xorpub", "random"] {
            for (use_x25519, use_mlkem) in [(true, false), (false, true), (true, true)] {
                for rtt in ["1rtt", "0rtt"] {
                    for use_aes in [true, false] {
                        let (server_cfg, client_cfg) =
                            make_keypair_configs(mode, rtt, use_x25519, use_mlkem);
                        let server = Arc::new(ServerInstance::from_config(&server_cfg)?);
                        let client =
                            Arc::new(ClientInstance::from_config(&client_cfg)?.with_aes(use_aes));

                        // First connection: always 1-RTT (populates 0-RTT ticket when rtt == "0rtt").
                        run_roundtrip(&server, &client, 20_000).await.with_context(|| {
                            format!(
                                "first conn failed mode={mode} x25519={use_x25519} mlkem={use_mlkem} rtt={rtt} aes={use_aes}"
                            )
                        })?;

                        if rtt == "0rtt" {
                            // Verify ticket is cached and second connection uses 0-RTT cleanly.
                            assert!(
                                client.cache.read().unwrap().is_some(),
                                "0-RTT ticket should be cached after first handshake"
                            );
                            run_roundtrip(&server, &client, 20_000).await.with_context(|| {
                                format!(
                                    "0-RTT conn failed mode={mode} x25519={use_x25519} mlkem={use_mlkem} aes={use_aes}"
                                )
                            })?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn expired_0rtt_ticket_invalidates_client_cache_and_recovers() -> Result<()> {
        let (server_cfg, client_cfg) = make_keypair_configs("random", "0rtt", true, true);
        let server = Arc::new(ServerInstance::from_config(&server_cfg)?);
        let client = Arc::new(ClientInstance::from_config(&client_cfg)?);

        // Connection 1: 1-RTT populates ticket.
        run_roundtrip(&server, &client, 512).await?;
        assert!(client.cache.read().unwrap().is_some());

        // Expire all server-side tickets.
        server.clear_sessions();

        // Connection 2: client tries 0-RTT, server sends noise, client detects invalid header
        // and invalidates its cached ticket.
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = Arc::clone(&server);
        let server_task = tokio::spawn(async move { srv.handshake(s_io).await });
        let mut c = client.handshake(c_io).await?;
        c.write_all(b"0rtt-after-expiry").await?;
        c.flush().await?;
        let mut buf = [0u8; 16];
        let err = c.read(&mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("new handshake needed"),
            "expected ticket expiration error, got: {err}"
        );
        assert!(server_task.await.unwrap().is_err());

        // Connection 3: client automatically falls back to 1-RTT and succeeds!
        run_roundtrip(&server, &client, 1024).await?;
        Ok(())
    }

    #[tokio::test]
    async fn body_aead_failure_on_0rtt_invalidates_ticket_and_authenticated_chunk_retains_it()
    -> Result<()> {
        let (server_cfg, client_cfg) = make_keypair_configs("native", "0rtt", true, false);
        let server = Arc::new(ServerInstance::from_config(&server_cfg)?);
        let client = Arc::new(ClientInstance::from_config(&client_cfg)?);

        // 1. Populate a valid 0-RTT ticket via 1-RTT.
        run_roundtrip(&server, &client, 256).await?;
        let ticket_expire = client.cache.read().unwrap().as_ref().unwrap().expire;
        assert!(ticket_expire > SystemTime::now());

        // 2. On 0-RTT, peer sends 16-byte ServerRandom + valid TLS record header
        //    ([23, 3, 3, 0, 32]) + 32 bytes of garbage body that fails AEAD open.
        //    Ticket MUST be invalidated rather than falsely retained.
        let (c_io, mut s_io) = tokio::io::duplex(64 * 1024);
        let fake_peer = tokio::spawn(async move {
            let mut drain = [0u8; 512];
            let _ = s_io.read(&mut drain).await?;
            let mut resp = Vec::new();
            resp.extend_from_slice(&[0x42u8; 16]); // ServerRandom
            resp.extend_from_slice(&encode_header(32)); // Passes decode_header!
            resp.extend_from_slice(&[0xdeu8; 32]); // Garbage ciphertext/tag
            s_io.write_all(&resp).await?;
            s_io.flush().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut c = client.handshake(c_io).await?;
        c.write_all(b"0rtt-probe").await?;
        c.flush().await?;
        let mut out = [0u8; 16];
        let err = c.read(&mut out).await.unwrap_err();
        assert!(
            err.to_string().contains("new handshake needed"),
            "expected ticket invalidation on Body AEAD failure, got: {err}"
        );
        fake_peer.await??;
        assert_eq!(
            client.cache.read().unwrap().as_ref().unwrap().expire,
            SystemTime::UNIX_EPOCH,
            "cached ticket must be invalidated after first-chunk Body AEAD failure"
        );

        // 3. Recover via 1-RTT to obtain a fresh ticket, then verify that after
        //    the first 0-RTT chunk authenticates, a later corrupted chunk fails
        //    without evicting the valid cached ticket.
        run_roundtrip(&server, &client, 256).await?;
        let fresh_expire = client.cache.read().unwrap().as_ref().unwrap().expire;
        assert!(fresh_expire > SystemTime::now());

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = Arc::clone(&server);
        let server_task = tokio::spawn(async move {
            let mut s = srv.handshake(s_io).await?;
            let mut got = [0u8; 5];
            s.read_exact(&mut got).await?;
            s.write_all(b"ok123").await?;
            s.flush().await?;
            // Corrupt a second record directly on the underlying transport.
            let mut raw_corrupt = Vec::new();
            raw_corrupt.extend_from_slice(&encode_header(24));
            raw_corrupt.extend_from_slice(&[0x55u8; 24]);
            s.inner.write_all(&raw_corrupt).await?;
            s.inner.flush().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut c = client.handshake(c_io).await?;
        c.write_all(b"hello").await?;
        c.flush().await?;
        let mut first = [0u8; 5];
        c.read_exact(&mut first).await?;
        assert_eq!(&first, b"ok123");
        assert!(
            c.client_cache.is_none(),
            "client_cache handle should be cleared after first chunk authenticates"
        );
        let mut second = [0u8; 8];
        let err = c.read(&mut second).await.unwrap_err();
        assert!(
            !err.to_string().contains("new handshake needed"),
            "subsequent AEAD error should not be misclassified as expired ticket: {err}"
        );
        server_task.await??;
        assert_eq!(
            client.cache.read().unwrap().as_ref().unwrap().expire,
            fresh_expire,
            "valid 0-RTT ticket must remain cached after later mid-stream corruption"
        );
        Ok(())
    }
}
