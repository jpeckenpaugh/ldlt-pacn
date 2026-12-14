#![no_std]
#![forbid(unsafe_code)]

//! # ldlt-pacn — Lodolite Packing Utility
//!
//! A deterministic, allocation-free, zero-dependency `no_std` packing toolkit:
//!
//! - [`deflate`]: raw RFC 1951 DEFLATE encoder (fixed and dynamic Huffman)
//! - [`inflate`]: raw RFC 1951 DEFLATE decoder (stored, fixed, dynamic blocks)
//! - [`zlib`]: RFC 1950 zlib streams with Adler-32 verification
//! - [`zip`]: single/multi-entry ZIP reader and ZIP writer (method 0/8)
//! - [`gzip`]: RFC 1952 GZIP reader/writer including multi-member streams and CRC/ISIZE checks
//! - [`stream`]: bounded-memory chunked GZIP encoder/decoder state machines
//! - [`lz4`]: LZ4 raw block and frame codecs with xxHash32 checksums
//! - [`snappy`]: Snappy raw block and framed stream codecs with CRC32C checksums
//! - [`rle`]: byte-run RLE and PackBits codecs
//! - [`Compressor`]: legacy NSC2 LZSS container codec
//!
//! All codecs operate on caller-provided buffers. The crate itself performs no
//! heap allocation and contains no `unsafe` code.

/// Core codec error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    OutputFull,
    InputTruncated,
    InvalidBackref,
}

/// Stream phase for the legacy LZSS state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    EmitBlock,
    Done,
}

const WINDOW: usize = 32768;
const HASH_SIZE: usize = 1 << 14; // 16384
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 18;
const MAX_PROBES: usize = 16;

pub mod deflate;
pub mod gzip;
pub mod inflate;
pub mod lz4;
pub mod rle;
pub mod snappy;
pub mod stream;
pub mod zip;
pub mod zlib;

/// Legacy NSC2 LZSS-style compressor with an explicit state machine.
///
/// Format (byte-oriented, deterministic):
/// - stream of flag bytes; each flag controls up to 8 items, LSB-first
/// - bit 0 => literal byte
/// - bit 1 => backreference: u16 LE offset, u8 len_minus_3 (len = 3..=18)
pub struct Compressor {
    pub phase: Phase,
    head: [i32; HASH_SIZE], // -1 or absolute position
    prev: [i32; WINDOW],    // previous position with same hash (mod window)
}

impl Compressor {
    pub const fn new() -> Self {
        Self {
            phase: Phase::EmitBlock,
            head: [-1i32; HASH_SIZE],
            prev: [-1i32; WINDOW],
        }
    }

    fn reset_hash(&mut self) {
        let mut i = 0;
        while i < HASH_SIZE {
            self.head[i] = -1i32;
            i += 1;
        }
        let mut j = 0;
        while j < WINDOW {
            self.prev[j] = -1i32;
            j += 1;
        }
    }

    #[inline(always)]
    fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
        let v = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16);
        ((v ^ (v >> 9) ^ (v.wrapping_mul(2654435761))) as usize) & (HASH_SIZE - 1)
    }

    fn insert(&mut self, input: &[u8], pos: usize) {
        if pos + MIN_MATCH <= input.len() {
            let h = Self::hash3(input[pos], input[pos + 1], input[pos + 2]);
            let old = self.head[h];
            self.prev[pos & (WINDOW - 1)] = old;
            self.head[h] = pos as i32;
        }
    }

    fn find_match(&self, input: &[u8], inp: usize) -> (usize, usize) {
        let mut best_len: usize = 0;
        let mut best_off: usize = 0;
        let remaining = input.len() - inp;
        if remaining < MIN_MATCH {
            return (0, 0);
        }
        let h = Self::hash3(input[inp], input[inp + 1], input[inp + 2]);
        let mut pos = self.head[h];
        let mut probes = 0usize;
        let max_len = if remaining < MAX_MATCH {
            remaining
        } else {
            MAX_MATCH
        };
        while pos >= 0 && probes < MAX_PROBES {
            let j = pos as usize;
            if j >= inp {
                break;
            }
            let off = inp - j;
            if off > WINDOW {
                break;
            }
            if input[j] == input[inp]
                && input[j + best_len.min(max_len - 1)] == input[inp + best_len.min(max_len - 1)]
                && input[j + 1] == input[inp + 1]
                && input[j + 2] == input[inp + 2]
            {
                let mut l = 3usize;
                while l < max_len && input[j + l] == input[inp + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_off = off;
                    if best_len == max_len {
                        break;
                    }
                }
            }
            let next = self.prev[j & (WINDOW - 1)];
            if next == pos {
                break;
            }
            pos = next;
            probes += 1;
        }
        (best_len, best_off)
    }

    pub fn compress(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        self.phase = Phase::EmitBlock;
        self.reset_hash();
        let mut inp: usize = 0;
        let mut out: usize = 0;
        while inp < input.len() {
            if out >= output.len() {
                return Err(Error::OutputFull);
            }
            let flag_pos = out;
            output[flag_pos] = 0;
            out += 1;
            let mut flags: u8 = 0;
            let mut bit: u8 = 0;
            while bit < 8 && inp < input.len() {
                let (mut best_len, mut best_off) = self.find_match(input, inp);
                // lazy match
                if (MIN_MATCH..MAX_MATCH).contains(&best_len) && inp + 1 < input.len() {
                    let (l2, _) = self.find_match(input, inp + 1);
                    if l2 > best_len + 1 {
                        best_len = 0;
                        best_off = 0;
                    }
                }
                if best_len >= MIN_MATCH {
                    if out + 3 > output.len() {
                        return Err(Error::OutputFull);
                    }
                    let offb = (best_off as u16).to_le_bytes();
                    output[out] = offb[0];
                    output[out + 1] = offb[1];
                    output[out + 2] = (best_len - MIN_MATCH) as u8;
                    out += 3;
                    flags |= 1 << bit;
                    let mut k = 0usize;
                    while k < best_len {
                        self.insert(input, inp + k);
                        k += 1;
                    }
                    inp += best_len;
                } else {
                    if out >= output.len() {
                        return Err(Error::OutputFull);
                    }
                    self.insert(input, inp);
                    output[out] = input[inp];
                    out += 1;
                    inp += 1;
                }
                bit += 1;
            }
            output[flag_pos] = flags;
        }
        self.phase = Phase::Done;
        Ok(out)
    }

    pub fn decompress(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        self.phase = Phase::EmitBlock;
        let mut inp: usize = 0;
        let mut out: usize = 0;
        while inp < input.len() {
            let flags = input[inp];
            inp += 1;
            let mut bit: u8 = 0;
            while bit < 8 {
                if inp >= input.len() {
                    break;
                }
                if (flags & (1 << bit)) == 0 {
                    if out >= output.len() {
                        return Err(Error::OutputFull);
                    }
                    output[out] = input[inp];
                    inp += 1;
                    out += 1;
                } else {
                    if inp + 3 > input.len() {
                        return Err(Error::InputTruncated);
                    }
                    let off = u16::from_le_bytes([input[inp], input[inp + 1]]) as usize;
                    let len = (input[inp + 2] as usize) + MIN_MATCH;
                    inp += 3;
                    if off == 0 || off > out {
                        return Err(Error::InvalidBackref);
                    }
                    if out + len > output.len() {
                        return Err(Error::OutputFull);
                    }
                    let mut i = 0usize;
                    while i < len {
                        output[out] = output[out - off];
                        out += 1;
                        i += 1;
                    }
                }
                bit += 1;
                if inp >= input.len() {
                    break;
                }
            }
        }
        self.phase = Phase::Done;
        Ok(out)
    }
}

impl Default for Compressor {
    fn default() -> Self {
        Self::new()
    }
}
