//! Digests and canonical encoding.
//!
//! Both BLAKE3 (1024-byte Merkle chunk tree, keyed hash, and KDF) and SHA-256
//! (FIPS 180-4) are implemented on `std` alone so the core has zero external
//! dependencies and `#![forbid(unsafe_code)]`. Internal content and Merkle keys
//! use BLAKE3 via [`Enc::finish`]; FIPS 180-4 SHA-256 remains available via
//! [`sha256`] and [`Enc::finish_sha256`]. Every hashed value goes through
//! [`Enc`], a length-prefixed, domain-separated encoding, so no two distinct
//! values share an encoding.

use std::fmt::{self, Write};

/// A 32-byte digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Full lowercase hex.
    pub fn hex(&self) -> String {
        let mut out = String::with_capacity(self.0.len() * 2);
        for byte in &self.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
    /// Parse 64 hex characters.
    pub fn from_hex(s: &str) -> Option<Digest> {
        let s = s.trim().as_bytes();
        if s.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, pair) in s.chunks_exact(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out[i] = (hi * 16 + lo) as u8;
        }
        Some(Digest(out))
    }
    /// First 12 hex characters, for display.
    pub fn short(&self) -> String {
        self.hex()[..12].to_string()
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.short())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Digest {
    let mut h = H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for block in msg.chunks_exact(64) {
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    Digest(out)
}

/// Canonical, domain-separated, length-prefixed encoder.
pub struct Enc {
    buf: Vec<u8>,
}

impl Enc {
    /// Start an encoding under a domain tag such as `"rcevc/unit/v1"`.
    pub fn new(domain: &str) -> Self {
        let mut e = Enc { buf: Vec::with_capacity(128) };
        e.str(domain);
        e
    }
    /// Append one byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    /// Append a u64, little-endian.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// Append length-prefixed bytes.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u64(v.len() as u64);
        self.buf.extend_from_slice(v);
        self
    }
    /// Append a length-prefixed UTF-8 string.
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    /// Append a digest (fixed width).
    pub fn digest(&mut self, d: &Digest) -> &mut Self {
        self.buf.extend_from_slice(&d.0);
        self
    }
    /// Append an optional digest with a presence tag.
    pub fn opt_digest(&mut self, d: Option<&Digest>) -> &mut Self {
        match d {
            Some(d) => self.u8(1).digest(d),
            None => self.u8(0),
        }
    }
    /// Hash the encoding with BLAKE3 (the canonical internal digest).
    pub fn finish(&self) -> Digest {
        blake3(&self.buf)
    }
    /// Hash the encoding explicitly with BLAKE3.
    pub fn finish_blake3(&self) -> Digest {
        blake3(&self.buf)
    }
    /// Hash the encoding explicitly with FIPS 180-4 SHA-256.
    pub fn finish_sha256(&self) -> Digest {
        sha256(&self.buf)
    }
    /// Hash the encoding under the chosen [`HashAlg`].
    pub fn finish_with(&self, alg: HashAlg) -> Digest {
        match alg {
            HashAlg::Blake3 => blake3(&self.buf),
            HashAlg::Sha256 => sha256(&self.buf),
        }
    }
    /// Borrow the encoded bytes. The digest of a value is [`blake3`] of this
    /// slice; callers that store the bytes beside the digest use the same
    /// slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

/// Cryptographic digest family supported by `rcevc-core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    /// BLAKE3 256-bit Merkle digest (default for internal RCE-VC keys).
    Blake3,
    /// SHA-256 (FIPS 180-4) digest.
    Sha256,
}

// ---------------------------------------------------------------------------
// Pure-Rust BLAKE3 (256-bit, 1024-byte chunk Merkle tree, keyed & KDF modes)
// ---------------------------------------------------------------------------

const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;
const B3_KEYED_HASH: u32 = 1 << 4;
const B3_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const B3_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const B3_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_round(s: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        H0[0],
        H0[1],
        H0[2],
        H0[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    b3_round(&mut s, &m);
    for _ in 0..6 {
        let mut next = [0u32; 16];
        for i in 0..16 {
            next[i] = m[B3_PERM[i]];
        }
        m = next;
        b3_round(&mut s, &m);
    }
    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

fn b3_first8(out: &[u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

fn b3_words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    out
}

fn b3_words_from_block(block: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    out
}

#[derive(Clone)]
struct B3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self) -> [u32; 8] {
        b3_first8(&b3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_digest(&self) -> Digest {
        let words = b3_compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | B3_ROOT,
        );
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&words[i].to_le_bytes());
        }
        Digest(out)
    }
}

struct B3Chunk {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; 64],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl B3Chunk {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; 64],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        64 * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            B3_CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len == 64 {
                let bw = b3_words_from_block(&self.block);
                self.cv = b3_first8(&b3_compress(
                    &self.cv,
                    &bw,
                    self.chunk_counter,
                    64,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; 64];
                self.block_len = 0;
            }
            let want = 64 - (self.block_len as usize);
            let take = want.min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + take]
                .copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> B3Output {
        B3Output {
            input_cv: self.cv,
            block_words: b3_words_from_block(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | B3_CHUNK_END,
        }
    }
}

fn b3_parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> B3Output {
    let mut bw = [0u32; 16];
    bw[..8].copy_from_slice(&left_cv);
    bw[8..16].copy_from_slice(&right_cv);
    B3Output {
        input_cv: key_words,
        block_words: bw,
        counter: 0,
        block_len: 64,
        flags: flags | B3_PARENT,
    }
}

fn b3_hash_internal(key_words: [u32; 8], flags: u32, mut input: &[u8]) -> Digest {
    let mut chunk = B3Chunk::new(key_words, 0, flags);
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();

    while !input.is_empty() {
        if chunk.len() == 1024 {
            let mut new_cv = chunk.output().chaining_value();
            let mut total_chunks = chunk.chunk_counter + 1;
            while total_chunks & 1 == 0 {
                let left = cv_stack.pop().unwrap_or(key_words);
                new_cv = b3_parent_output(left, new_cv, key_words, flags).chaining_value();
                total_chunks >>= 1;
            }
            cv_stack.push(new_cv);
            chunk = B3Chunk::new(key_words, chunk.chunk_counter + 1, flags);
        }
        let want = 1024 - chunk.len();
        let take = want.min(input.len());
        chunk.update(&input[..take]);
        input = &input[take..];
    }

    let mut out = chunk.output();
    while let Some(left) = cv_stack.pop() {
        out = b3_parent_output(left, out.chaining_value(), key_words, flags);
    }
    out.root_digest()
}

/// BLAKE3 256-bit digest of `data` (1024-byte Merkle chunk tree, zero external deps).
pub fn blake3(data: &[u8]) -> Digest {
    b3_hash_internal(H0, 0, data)
}

/// BLAKE3 keyed 256-bit MAC of `data` under 32-byte `key`.
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> Digest {
    b3_hash_internal(b3_words_from_le_bytes_32(key), B3_KEYED_HASH, data)
}

/// BLAKE3 context-separated key derivation (`DERIVE_KEY_CONTEXT` -> `DERIVE_KEY_MATERIAL`).
pub fn blake3_derive_key(context: &str, material: &[u8]) -> Digest {
    let ctx_key = b3_hash_internal(H0, B3_DERIVE_KEY_CONTEXT, context.as_bytes());
    b3_hash_internal(b3_words_from_le_bytes_32(&ctx_key.0), B3_DERIVE_KEY_MATERIAL, material)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_180_vectors() {
        assert_eq!(
            sha256(b"").hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc").hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256(&vec![b'a'; 1_000_000]).hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn encoding_is_injective_on_boundaries() {
        let mut a = Enc::new("t");
        a.str("ab").str("c");
        let mut b = Enc::new("t");
        b.str("a").str("bc");
        assert_ne!(a.finish(), b.finish());
        assert_ne!(a.finish_sha256(), b.finish_sha256());
    }

    #[test]
    fn blake3_official_vectors_and_merkle_chunk_boundaries() {
        // Official BLAKE3 reference test vectors (`input[i] = (i % 251) as u8`).
        let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        assert_eq!(
            blake3(&pattern(0)).hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            blake3(&pattern(1)).hex(),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            blake3(&pattern(64)).hex(),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            blake3(&pattern(65)).hex(),
            "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"
        );
        assert_eq!(
            blake3(&pattern(1024)).hex(),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            blake3(&pattern(1025)).hex(),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            blake3(&pattern(2048)).hex(),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
        assert_eq!(
            blake3(&pattern(2049)).hex(),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );
        assert_eq!(
            blake3(&pattern(4096)).hex(),
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"
        );
        assert_eq!(
            blake3(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        let key = *b"whats the Elvish word for friend";
        assert_eq!(
            blake3_keyed(&key, &pattern(0)).hex(),
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"
        );
        assert_eq!(
            blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", &pattern(64)).hex(),
            "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"
        );
    }
}
