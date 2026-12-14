//! Allocation-free incremental (streaming) GZIP codec.
//!
//! This module provides push-style state machines for GZIP (RFC 1952) built on
//! a streaming RFC 1951 DEFLATE decoder and encoder. Both sides operate on
//! caller-provided input/output slices and arbitrary chunk boundaries, with
//! bounded internal memory (a 32 KiB sliding window plus small state). No heap
//! allocation is performed.
//!
//! # Decoder — [`GzipDecoder`]
//!
//! ```ignore
//! let mut dec = GzipDecoder::new();
//! let (consumed, written) = dec.decode(input_chunk, &mut out_chunk)?;
//! // ... feed all chunks, consuming/producing as much as possible ...
//! dec.finish()?; // verifies that a complete member was seen and none is partial
//! ```
//!
//! The decoder accepts any input and output chunk size (including zero or
//! single-byte chunks) and resumes exactly where it left off. It supports:
//!
//! - concatenated GZIP members;
//! - all optional header fields (`FEXTRA`, `FNAME`, `FCOMMENT`, `FHCRC`);
//! - stored, fixed-Huffman and dynamic-Huffman DEFLATE blocks;
//! - per-member CRC32 and ISIZE (mod 2^32) verification.
//!
//! `decode` returns `(input_bytes_consumed, output_bytes_written)`. Input bytes
//! that have been pulled into the internal bit buffer are counted as consumed;
//! they are never lost. When `decode` stops because input is exhausted or
//! output is full, calling it again with more input/output resumes seamlessly.
//! Once a member trailer has been verified, `decode` will attempt to parse a
//! following member if more bytes are supplied.
//!
//! # Encoder — [`GzipEncoder`]
//!
//! ```ignore
//! let mut enc = GzipEncoder::new();
//! // Feed input chunks while draining output chunks:
//! let (consumed, written) = enc.encode(input_chunk, &mut out_chunk)?;
//! // After all input has been consumed, flush the trailer:
//! loop {
//!     let written = enc.finish(&mut out_chunk)?;
//!     if enc.is_finished() { break; }
//!     out_chunk = next_output_buffer(&mut written);
//! }
//! ```
//!
//! The encoder emits a deterministic GZIP header (`MTIME=0`, `XFL=0`,
//! `OS=255`, no optional fields), one or more fixed-Huffman DEFLATE blocks
//! using greedy LZ77 matching against a 32 KiB history window and a small
//! single-candidate hash table, and the CRC32/ISIZE trailer. `encode` never
//! needs to buffer the input: bytes are consumed as they are encoded. A
//! final empty fixed block terminates the stream when `finish` is called.
//!
//! Limitations: the encoder does not perform dynamic-Huffman coding or
//! lazy/optimal parsing; it favors simplicity and bounded memory over maximum
//! compression ratio. The decoder rejects trailing garbage after the last
//! member (including non-empty padding).

/// Error returned by the streaming GZIP decoder and encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// GZIP magic, method, flags or header CRC was invalid.
    BadFormat,
    /// Compression method was not DEFLATE (8).
    Unsupported,
    /// The DEFLATE payload was malformed.
    InvalidData,
    /// A back-reference pointed outside the 32 KiB window.
    InvalidBackref,
    /// Member payload CRC32 did not match its trailer.
    CrcMismatch,
    /// Member uncompressed size did not match its trailer ISIZE.
    SizeMismatch,
    /// The stream ended in the middle of a header, block or trailer.
    Truncated,
    /// The encoder was used after it finished, or with non-empty input after
    /// `finish` was requested.
    InvalidState,
}

const WINDOW: usize = 32768;
const WINDOW_MASK: usize = WINDOW - 1;
const MAX_MATCH: usize = 258;
const MIN_MATCH: usize = 3;
const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HEADER_LEN: usize = 10;
const TRAILER_LEN: usize = 8;

const FLG_FHCRC: u8 = 0x02;
const FLG_FEXTRA: u8 = 0x04;
const FLG_FNAME: u8 = 0x08;
const FLG_FCOMMENT: u8 = 0x10;

const CRC_POLY: u32 = 0xEDB8_8320;

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                CRC_POLY ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = make_crc_table();

#[inline]
fn crc_update(state: u32, byte: u8) -> u32 {
    (state >> 8) ^ CRC_TABLE[((state ^ byte as u32) & 0xff) as usize]
}

#[inline]
fn crc_final(state: u32) -> u32 {
    state ^ 0xffff_ffff
}

// ---------------------------------------------------------------------------
// Bit reader helpers (shared by decoder phases)
// ---------------------------------------------------------------------------

fn ensure_bits(bitbuf: &mut u64, bits: &mut u8, input: &[u8], pos: &mut usize, n: u8) -> bool {
    while *bits < n {
        if *pos >= input.len() {
            return false;
        }
        *bitbuf |= (input[*pos] as u64) << *bits;
        *pos += 1;
        *bits += 8;
    }
    true
}

fn read_bits(bitbuf: &mut u64, bits: &mut u8, input: &[u8], pos: &mut usize, n: u8) -> Option<u32> {
    if n == 0 {
        return Some(0);
    }
    if !ensure_bits(bitbuf, bits, input, pos, n) {
        return None;
    }
    let v = (*bitbuf & ((1u64 << n) - 1)) as u32;
    *bitbuf >>= n;
    *bits -= n;
    Some(v)
}

fn align_byte(bitbuf: &mut u64, bits: &mut u8) {
    let drop = *bits % 8;
    if drop > 0 {
        *bitbuf >>= drop;
        *bits -= drop;
    }
}

fn read_byte(bitbuf: &mut u64, bits: &mut u8, input: &[u8], pos: &mut usize) -> Option<u8> {
    if *bits >= 8 {
        let b = (*bitbuf & 0xff) as u8;
        *bitbuf >>= 8;
        *bits -= 8;
        return Some(b);
    }
    if *bits == 0 && *pos < input.len() {
        let b = input[*pos];
        *pos += 1;
        return Some(b);
    }
    None
}

// ---------------------------------------------------------------------------
// Huffman decoding table (incremental-friendly)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CodeTable {
    count: [u16; 16],
    first_code: [u16; 16],
    first_sym: [u16; 16],
    syms: [u16; 288],
    max_len: u8,
}

impl CodeTable {
    const fn empty() -> Self {
        Self {
            count: [0; 16],
            first_code: [0; 16],
            first_sym: [0; 16],
            syms: [0; 288],
            max_len: 0,
        }
    }

    fn build(lengths: &[u8], n: usize) -> Result<Self, StreamError> {
        let mut t = Self::empty();
        if n > t.syms.len() {
            return Err(StreamError::InvalidData);
        }
        let mut i = 0usize;
        while i < n {
            let l = lengths[i] as usize;
            if l > 15 {
                return Err(StreamError::InvalidData);
            }
            if l > 0 {
                t.count[l] += 1;
                if l as u8 > t.max_len {
                    t.max_len = l as u8;
                }
            }
            i += 1;
        }
        let mut code: u32 = 0;
        let mut l: usize = 1;
        let mut next_index: u16 = 0;
        while l <= 15 {
            code = (code + t.count[l - 1] as u32) << 1;
            t.first_code[l] = code as u16;
            t.first_sym[l] = next_index;
            next_index += t.count[l];
            l += 1;
        }
        let mut offs = [0u16; 16];
        let mut k = 0usize;
        while k < 16 {
            offs[k] = t.first_sym[k];
            k += 1;
        }
        let mut sym = 0usize;
        while sym < n {
            let l = lengths[sym] as usize;
            if l != 0 {
                let idx = offs[l] as usize;
                if idx >= t.syms.len() {
                    return Err(StreamError::InvalidData);
                }
                t.syms[idx] = sym as u16;
                offs[l] += 1;
            }
            sym += 1;
        }
        if t.max_len > 0 {
            let mut left: i32 = 1;
            let mut l3: usize = 1;
            while l3 <= 15 {
                left *= 2;
                left -= t.count[l3] as i32;
                if left < 0 {
                    return Err(StreamError::InvalidData);
                }
                l3 += 1;
            }
        }
        Ok(t)
    }

    /// Decode one symbol. Returns `Ok(None)` when more input is required;
    /// in that case no bits have been dropped.
    fn decode(
        &self,
        bitbuf: &mut u64,
        bits: &mut u8,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<Option<u16>, StreamError> {
        if self.max_len == 0 {
            return Err(StreamError::InvalidData);
        }
        let max_len = self.max_len;
        if !ensure_bits(bitbuf, bits, input, pos, max_len) {
            return Ok(None);
        }
        let raw = *bitbuf & ((1u64 << max_len) - 1);
        // Reverse the `max_len` peeked bits so the first stream bit becomes the
        // most significant code bit.
        let mut rev = 0u16;
        let mut i = 0u8;
        while i < max_len {
            rev = (rev << 1) | (((raw >> i) & 1) as u16);
            i += 1;
        }
        let mut l: u8 = 1;
        while l <= max_len {
            let code = rev >> (max_len - l);
            let c = self.count[l as usize];
            if c > 0 {
                let fc = self.first_code[l as usize];
                if code >= fc {
                    let off = code - fc;
                    if off < c {
                        let idx = self.first_sym[l as usize] as usize + off as usize;
                        *bitbuf >>= l;
                        *bits -= l;
                        return Ok(Some(self.syms[idx]));
                    }
                }
            }
            l += 1;
        }
        Err(StreamError::InvalidData)
    }
}

fn fixed_litlen_table() -> CodeTable {
    let mut lens = [0u8; 288];
    let mut i = 0usize;
    while i <= 143 {
        lens[i] = 8;
        i += 1;
    }
    while i <= 255 {
        lens[i] = 9;
        i += 1;
    }
    while i <= 279 {
        lens[i] = 7;
        i += 1;
    }
    while i <= 287 {
        lens[i] = 8;
        i += 1;
    }
    match CodeTable::build(&lens, 288) {
        Ok(t) => t,
        Err(_) => CodeTable::empty(),
    }
}

fn fixed_dist_table() -> CodeTable {
    let lens = [5u8; 32];
    match CodeTable::build(&lens, 32) {
        Ok(t) => t,
        Err(_) => CodeTable::empty(),
    }
}

fn length_base_extra(code: u16) -> Result<(usize, u8), StreamError> {
    let r = match code {
        257 => (3, 0),
        258 => (4, 0),
        259 => (5, 0),
        260 => (6, 0),
        261 => (7, 0),
        262 => (8, 0),
        263 => (9, 0),
        264 => (10, 0),
        265 => (11, 1),
        266 => (13, 1),
        267 => (15, 1),
        268 => (17, 1),
        269 => (19, 2),
        270 => (23, 2),
        271 => (27, 2),
        272 => (31, 2),
        273 => (35, 3),
        274 => (43, 3),
        275 => (51, 3),
        276 => (59, 3),
        277 => (67, 4),
        278 => (83, 4),
        279 => (99, 4),
        280 => (115, 4),
        281 => (131, 5),
        282 => (163, 5),
        283 => (195, 5),
        284 => (227, 5),
        285 => (258, 0),
        _ => return Err(StreamError::InvalidData),
    };
    Ok(r)
}

fn dist_base_extra(code: u16) -> Result<(usize, u8), StreamError> {
    let r = match code {
        0 => (1, 0),
        1 => (2, 0),
        2 => (3, 0),
        3 => (4, 0),
        4 => (5, 1),
        5 => (7, 1),
        6 => (9, 2),
        7 => (13, 2),
        8 => (17, 3),
        9 => (25, 3),
        10 => (33, 4),
        11 => (49, 4),
        12 => (65, 5),
        13 => (97, 5),
        14 => (129, 6),
        15 => (193, 6),
        16 => (257, 7),
        17 => (385, 7),
        18 => (513, 8),
        19 => (769, 8),
        20 => (1025, 9),
        21 => (1537, 9),
        22 => (2049, 10),
        23 => (3073, 10),
        24 => (4097, 11),
        25 => (6145, 11),
        26 => (8193, 12),
        27 => (12289, 12),
        28 => (16385, 13),
        29 => (24577, 13),
        _ => return Err(StreamError::InvalidData),
    };
    Ok(r)
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Pending {
    None,
    Literal { byte: u8 },
    Len { base: usize, extra: u8 },
    Dist { len: usize },
    DistExtra { len: usize, base: usize, extra: u8 },
    Match { len: usize, dist: usize },
}

#[derive(Clone, Copy)]
enum HeaderStage {
    Fixed,
    ExtraLen { have_lo: bool, lo: u8 },
    Extra { remaining: usize },
    Name,
    Comment,
    Hcrc { have_lo: bool, lo: u8 },
}

#[derive(Clone, Copy)]
enum DynStage {
    Sizes,
    Clen,
    Lens,
    Repeat { sym: u8, prev: u8 },
    Build,
}

#[derive(Clone, Copy)]
enum Phase {
    Header(HeaderStage),
    BlockHeader,
    StoredHeader { bfinal: bool },
    Stored { bfinal: bool, remaining: usize },
    Fixed { bfinal: bool, pending: Pending },
    DynamicSetup { bfinal: bool, stage: DynStage },
    Dynamic { bfinal: bool, pending: Pending },
    Trailer { got: u8 },
    Boundary,
}

enum Step {
    Continue,
    NeedInput,
    OutputFull,
}

/// Streaming GZIP decoder with bounded memory.
pub struct GzipDecoder {
    phase: Phase,
    bitbuf: u64,
    bits: u8,
    window: [u8; WINDOW],
    win_pos: usize,
    win_len: usize,
    members: usize,
    // Header parsing state.
    hdr: [u8; HEADER_LEN],
    hdr_idx: usize,
    hdr_crc: u32,
    flags: u8,
    // Per-member payload state.
    member_crc: u32,
    member_size: u32,
    // Trailer bytes.
    trailer: [u8; TRAILER_LEN],
    // Dynamic block state.
    cl_table: CodeTable,
    lit_table: CodeTable,
    dist_table: CodeTable,
    clen: [u8; 19],
    hclen: usize,
    clen_idx: usize,
    dyn_hlit: usize,
    dyn_hdist: usize,
    dyn_total: usize,
    lens: [u8; 320],
    lens_idx: usize,
}

impl Default for GzipDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for GzipDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GzipDecoder")
            .field("members", &self.members)
            .field("done", &self.is_done())
            .field("bits", &self.bits)
            .finish()
    }
}

const CLEN_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

impl GzipDecoder {
    /// Create a decoder positioned at the start of a GZIP stream.
    pub fn new() -> Self {
        Self {
            phase: Phase::Header(HeaderStage::Fixed),
            bitbuf: 0,
            bits: 0,
            window: [0u8; WINDOW],
            win_pos: 0,
            win_len: 0,
            members: 0,
            hdr: [0u8; HEADER_LEN],
            hdr_idx: 0,
            hdr_crc: 0xffff_ffff,
            flags: 0,
            member_crc: 0xffff_ffff,
            member_size: 0,
            trailer: [0u8; TRAILER_LEN],
            cl_table: CodeTable::empty(),
            lit_table: CodeTable::empty(),
            dist_table: CodeTable::empty(),
            clen: [0u8; 19],
            hclen: 0,
            clen_idx: 0,
            dyn_hlit: 0,
            dyn_hdist: 0,
            dyn_total: 0,
            lens: [0u8; 320],
            lens_idx: 0,
        }
    }

    /// True when at least one complete member has been verified and no partial
    /// member is in progress.
    pub fn is_done(&self) -> bool {
        self.members > 0 && matches!(self.phase, Phase::Boundary)
    }

    /// Number of complete, verified GZIP members decoded so far.
    pub fn members_decoded(&self) -> usize {
        self.members
    }

    /// Decode as much as possible from `input` into `out`.
    ///
    /// Returns `(consumed, written)`. It is valid for either slice to be empty.
    /// Stop conditions are: input exhausted, output full, or an error. The
    /// decoder's state is preserved across calls.
    pub fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), StreamError> {
        let mut ipos = 0usize;
        let mut opos = 0usize;
        while let Step::Continue = self.step(input, &mut ipos, out, &mut opos)? {}
        Ok((ipos, opos))
    }

    /// Verify that the stream ended at a member boundary with at least one
    /// complete member and no partial data remaining.
    pub fn finish(&self) -> Result<(), StreamError> {
        if self.is_done() && self.bits == 0 {
            Ok(())
        } else {
            Err(StreamError::Truncated)
        }
    }

    fn start_next_header_stage(&mut self, done: u8) {
        let flg = self.flags;
        if done < 1 && flg & FLG_FEXTRA != 0 {
            self.phase = Phase::Header(HeaderStage::ExtraLen {
                have_lo: false,
                lo: 0,
            });
            return;
        }
        if done < 2 && flg & FLG_FNAME != 0 {
            self.phase = Phase::Header(HeaderStage::Name);
            return;
        }
        if done < 3 && flg & FLG_FCOMMENT != 0 {
            self.phase = Phase::Header(HeaderStage::Comment);
            return;
        }
        if flg & FLG_FHCRC != 0 {
            self.phase = Phase::Header(HeaderStage::Hcrc {
                have_lo: false,
                lo: 0,
            });
            return;
        }
        self.start_payload();
    }

    fn start_payload(&mut self) {
        self.member_crc = 0xffff_ffff;
        self.member_size = 0;
        self.win_pos = 0;
        self.win_len = 0;
        self.phase = Phase::BlockHeader;
    }

    fn emit_byte(&mut self, b: u8) {
        self.window[self.win_pos] = b;
        self.win_pos = (self.win_pos + 1) & WINDOW_MASK;
        if self.win_len < WINDOW {
            self.win_len += 1;
        }
        self.member_crc = crc_update(self.member_crc, b);
        self.member_size = self.member_size.wrapping_add(1);
    }

    fn step(
        &mut self,
        input: &[u8],
        ipos: &mut usize,
        out: &mut [u8],
        opos: &mut usize,
    ) -> Result<Step, StreamError> {
        match self.phase {
            Phase::Header(stage) => self.step_header(stage, input, ipos),
            Phase::BlockHeader => {
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, 3) {
                    Some(v) => v,
                    None => return Ok(Step::NeedInput),
                };
                let bfinal = v & 1 != 0;
                let btype = (v >> 1) & 3;
                match btype {
                    0 => {
                        align_byte(&mut self.bitbuf, &mut self.bits);
                        self.phase = Phase::StoredHeader { bfinal };
                    }
                    1 => {
                        self.lit_table = fixed_litlen_table();
                        self.dist_table = fixed_dist_table();
                        self.phase = Phase::Fixed {
                            bfinal,
                            pending: Pending::None,
                        };
                    }
                    2 => {
                        self.phase = Phase::DynamicSetup {
                            bfinal,
                            stage: DynStage::Sizes,
                        };
                    }
                    _ => return Err(StreamError::InvalidData),
                }
                Ok(Step::Continue)
            }
            Phase::StoredHeader { bfinal } => {
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, 32) {
                    Some(v) => v,
                    None => return Ok(Step::NeedInput),
                };
                let len = (v & 0xffff) as usize;
                let nlen = (v >> 16) as usize;
                if (len ^ 0xffff) != nlen {
                    return Err(StreamError::InvalidData);
                }
                if len == 0 {
                    self.phase = if bfinal {
                        Phase::Trailer { got: 0 }
                    } else {
                        Phase::BlockHeader
                    };
                } else {
                    self.phase = Phase::Stored {
                        bfinal,
                        remaining: len,
                    };
                }
                Ok(Step::Continue)
            }
            Phase::Stored { bfinal, remaining } => {
                let mut rem = remaining;
                loop {
                    if rem == 0 {
                        if bfinal {
                            align_byte(&mut self.bitbuf, &mut self.bits);
                            self.phase = Phase::Trailer { got: 0 };
                        } else {
                            self.phase = Phase::BlockHeader;
                        }
                        return Ok(Step::Continue);
                    }
                    if *opos >= out.len() {
                        self.phase = Phase::Stored {
                            bfinal,
                            remaining: rem,
                        };
                        return Ok(Step::OutputFull);
                    }
                    if self.bits >= 8 {
                        let b = (self.bitbuf & 0xff) as u8;
                        self.bitbuf >>= 8;
                        self.bits -= 8;
                        out[*opos] = b;
                        *opos += 1;
                        self.emit_byte(b);
                        rem -= 1;
                        continue;
                    }
                    if *ipos >= input.len() {
                        self.phase = Phase::Stored {
                            bfinal,
                            remaining: rem,
                        };
                        return Ok(Step::NeedInput);
                    }
                    let n = rem.min(input.len() - *ipos).min(out.len() - *opos);
                    let mut i = 0usize;
                    while i < n {
                        let b = input[*ipos + i];
                        out[*opos + i] = b;
                        self.emit_byte(b);
                        i += 1;
                    }
                    *ipos += n;
                    *opos += n;
                    rem -= n;
                }
            }
            Phase::Fixed { bfinal, pending } => {
                self.step_compressed(bfinal, pending, false, input, ipos, out, opos)
            }
            Phase::Dynamic { bfinal, pending } => {
                self.step_compressed(bfinal, pending, true, input, ipos, out, opos)
            }
            Phase::DynamicSetup { bfinal, stage } => {
                self.step_dynamic_setup(bfinal, stage, input, ipos)
            }
            Phase::Trailer { got } => {
                let mut n = got as usize;
                while n < TRAILER_LEN {
                    match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                        Some(b) => {
                            self.trailer[n] = b;
                            n += 1;
                        }
                        None => {
                            self.phase = Phase::Trailer { got: n as u8 };
                            return Ok(Step::NeedInput);
                        }
                    }
                }
                let expected_crc = u32::from_le_bytes([
                    self.trailer[0],
                    self.trailer[1],
                    self.trailer[2],
                    self.trailer[3],
                ]);
                let expected_size = u32::from_le_bytes([
                    self.trailer[4],
                    self.trailer[5],
                    self.trailer[6],
                    self.trailer[7],
                ]);
                if crc_final(self.member_crc) != expected_crc {
                    return Err(StreamError::CrcMismatch);
                }
                if self.member_size != expected_size {
                    return Err(StreamError::SizeMismatch);
                }
                self.members += 1;
                self.phase = Phase::Boundary;
                Ok(Step::Continue)
            }
            Phase::Boundary => {
                if self.bits >= 8 || *ipos < input.len() {
                    self.hdr_idx = 0;
                    self.hdr_crc = 0xffff_ffff;
                    self.flags = 0;
                    self.phase = Phase::Header(HeaderStage::Fixed);
                    Ok(Step::Continue)
                } else {
                    Ok(Step::NeedInput)
                }
            }
        }
    }

    fn step_header(
        &mut self,
        stage: HeaderStage,
        input: &[u8],
        ipos: &mut usize,
    ) -> Result<Step, StreamError> {
        match stage {
            HeaderStage::Fixed => {
                while self.hdr_idx < HEADER_LEN {
                    match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                        Some(b) => {
                            self.hdr[self.hdr_idx] = b;
                            self.hdr_crc = crc_update(self.hdr_crc, b);
                            self.hdr_idx += 1;
                        }
                        None => return Ok(Step::NeedInput),
                    }
                }
                if self.hdr[0] != 0x1f || self.hdr[1] != 0x8b {
                    return Err(StreamError::BadFormat);
                }
                if self.hdr[2] != 8 {
                    return Err(StreamError::Unsupported);
                }
                if self.hdr[3] & 0xe0 != 0 {
                    return Err(StreamError::BadFormat);
                }
                self.flags = self.hdr[3];
                self.start_next_header_stage(0);
                Ok(Step::Continue)
            }
            HeaderStage::ExtraLen { have_lo, lo } => {
                let b = match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                    Some(b) => b,
                    None => return Ok(Step::NeedInput),
                };
                self.hdr_crc = crc_update(self.hdr_crc, b);
                if !have_lo {
                    self.phase = Phase::Header(HeaderStage::ExtraLen {
                        have_lo: true,
                        lo: b,
                    });
                } else {
                    let xlen = lo as usize | ((b as usize) << 8);
                    if xlen == 0 {
                        self.start_next_header_stage(1);
                    } else {
                        self.phase = Phase::Header(HeaderStage::Extra { remaining: xlen });
                    }
                }
                Ok(Step::Continue)
            }
            HeaderStage::Extra { remaining } => {
                let mut rem = remaining;
                while rem > 0 {
                    match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                        Some(b) => {
                            self.hdr_crc = crc_update(self.hdr_crc, b);
                            rem -= 1;
                        }
                        None => {
                            self.phase = Phase::Header(HeaderStage::Extra { remaining: rem });
                            return Ok(Step::NeedInput);
                        }
                    }
                }
                self.start_next_header_stage(1);
                Ok(Step::Continue)
            }
            HeaderStage::Name => {
                loop {
                    match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                        Some(b) => {
                            self.hdr_crc = crc_update(self.hdr_crc, b);
                            if b == 0 {
                                break;
                            }
                        }
                        None => return Ok(Step::NeedInput),
                    }
                }
                self.start_next_header_stage(2);
                Ok(Step::Continue)
            }
            HeaderStage::Comment => {
                loop {
                    match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                        Some(b) => {
                            self.hdr_crc = crc_update(self.hdr_crc, b);
                            if b == 0 {
                                break;
                            }
                        }
                        None => return Ok(Step::NeedInput),
                    }
                }
                self.start_next_header_stage(3);
                Ok(Step::Continue)
            }
            HeaderStage::Hcrc { have_lo, lo } => {
                let b = match read_byte(&mut self.bitbuf, &mut self.bits, input, ipos) {
                    Some(b) => b,
                    None => return Ok(Step::NeedInput),
                };
                if !have_lo {
                    self.phase = Phase::Header(HeaderStage::Hcrc {
                        have_lo: true,
                        lo: b,
                    });
                } else {
                    let expected = lo as u16 | ((b as u16) << 8);
                    let actual = (crc_final(self.hdr_crc) & 0xffff) as u16;
                    if expected != actual {
                        return Err(StreamError::CrcMismatch);
                    }
                    self.start_payload();
                }
                Ok(Step::Continue)
            }
        }
    }

    fn step_dynamic_setup(
        &mut self,
        bfinal: bool,
        stage: DynStage,
        input: &[u8],
        ipos: &mut usize,
    ) -> Result<Step, StreamError> {
        match stage {
            DynStage::Sizes => {
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, 14) {
                    Some(v) => v,
                    None => return Ok(Step::NeedInput),
                };
                self.dyn_hlit = (v & 31) as usize + 257;
                self.dyn_hdist = ((v >> 5) & 31) as usize + 1;
                self.hclen = ((v >> 10) & 15) as usize + 4;
                self.clen = [0u8; 19];
                self.clen_idx = 0;
                self.phase = Phase::DynamicSetup {
                    bfinal,
                    stage: DynStage::Clen,
                };
                Ok(Step::Continue)
            }
            DynStage::Clen => {
                while self.clen_idx < self.hclen {
                    let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, 3) {
                        Some(v) => v,
                        None => {
                            self.phase = Phase::DynamicSetup {
                                bfinal,
                                stage: DynStage::Clen,
                            };
                            return Ok(Step::NeedInput);
                        }
                    };
                    let idx = self.clen_idx;
                    self.clen[CLEN_ORDER[idx] as usize] = v as u8;
                    self.clen_idx += 1;
                }
                self.cl_table = CodeTable::build(&self.clen, 19)?;
                self.lens = [0u8; 320];
                self.lens_idx = 0;
                self.dyn_total = self.dyn_hlit + self.dyn_hdist;
                self.phase = Phase::DynamicSetup {
                    bfinal,
                    stage: DynStage::Lens,
                };
                Ok(Step::Continue)
            }
            DynStage::Lens => {
                if self.lens_idx >= self.dyn_total {
                    self.phase = Phase::DynamicSetup {
                        bfinal,
                        stage: DynStage::Build,
                    };
                    return Ok(Step::Continue);
                }
                let sym =
                    match self
                        .cl_table
                        .decode(&mut self.bitbuf, &mut self.bits, input, ipos)?
                    {
                        Some(s) => s,
                        None => return Ok(Step::NeedInput),
                    };
                match sym {
                    0..=15 => {
                        let idx = self.lens_idx;
                        self.lens[idx] = sym as u8;
                        self.lens_idx += 1;
                        self.phase = Phase::DynamicSetup {
                            bfinal,
                            stage: DynStage::Lens,
                        };
                    }
                    16 => {
                        if self.lens_idx == 0 {
                            return Err(StreamError::InvalidData);
                        }
                        let prev = self.lens[self.lens_idx - 1];
                        self.phase = Phase::DynamicSetup {
                            bfinal,
                            stage: DynStage::Repeat { sym: 16, prev },
                        };
                    }
                    17 | 18 => {
                        self.phase = Phase::DynamicSetup {
                            bfinal,
                            stage: DynStage::Repeat {
                                sym: sym as u8,
                                prev: 0,
                            },
                        };
                    }
                    _ => return Err(StreamError::InvalidData),
                }
                Ok(Step::Continue)
            }
            DynStage::Repeat { sym, prev } => {
                let (extra_bits, base, val_fill) = match sym {
                    16 => (2u8, 3usize, prev),
                    17 => (3, 3, 0),
                    18 => (7, 11, 0),
                    _ => return Err(StreamError::InvalidData),
                };
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, extra_bits) {
                    Some(v) => v as usize,
                    None => {
                        self.phase = Phase::DynamicSetup {
                            bfinal,
                            stage: DynStage::Repeat { sym, prev },
                        };
                        return Ok(Step::NeedInput);
                    }
                };
                let repeat = base + v;
                if self.lens_idx + repeat > self.dyn_total {
                    return Err(StreamError::InvalidData);
                }
                let mut k = 0usize;
                while k < repeat {
                    self.lens[self.lens_idx] = val_fill;
                    self.lens_idx += 1;
                    k += 1;
                }
                let next = if self.lens_idx >= self.dyn_total {
                    DynStage::Build
                } else {
                    DynStage::Lens
                };
                self.phase = Phase::DynamicSetup {
                    bfinal,
                    stage: next,
                };
                Ok(Step::Continue)
            }
            DynStage::Build => {
                let mut ll_lens = [0u8; 288];
                let mut d_lens = [0u8; 32];
                let mut i = 0usize;
                while i < self.dyn_hlit {
                    ll_lens[i] = self.lens[i];
                    i += 1;
                }
                let mut j = 0usize;
                while j < self.dyn_hdist {
                    d_lens[j] = self.lens[self.dyn_hlit + j];
                    j += 1;
                }
                self.lit_table = CodeTable::build(&ll_lens, self.dyn_hlit)?;
                self.dist_table = CodeTable::build(&d_lens, self.dyn_hdist)?;
                self.phase = Phase::Dynamic {
                    bfinal,
                    pending: Pending::None,
                };
                Ok(Step::Continue)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_compressed(
        &mut self,
        bfinal: bool,
        pending: Pending,
        dynamic: bool,
        input: &[u8],
        ipos: &mut usize,
        out: &mut [u8],
        opos: &mut usize,
    ) -> Result<Step, StreamError> {
        let make_phase = |p: Pending| {
            if dynamic {
                Phase::Dynamic { bfinal, pending: p }
            } else {
                Phase::Fixed { bfinal, pending: p }
            }
        };
        match pending {
            Pending::None => {
                let sym =
                    match self
                        .lit_table
                        .decode(&mut self.bitbuf, &mut self.bits, input, ipos)?
                    {
                        Some(s) => s,
                        None => return Ok(Step::NeedInput),
                    };
                if sym < 256 {
                    let b = sym as u8;
                    if *opos >= out.len() {
                        self.phase = make_phase(Pending::Literal { byte: b });
                        return Ok(Step::OutputFull);
                    }
                    out[*opos] = b;
                    *opos += 1;
                    self.emit_byte(b);
                    self.phase = make_phase(Pending::None);
                } else if sym == 256 {
                    if bfinal {
                        align_byte(&mut self.bitbuf, &mut self.bits);
                        self.phase = Phase::Trailer { got: 0 };
                    } else {
                        self.phase = Phase::BlockHeader;
                    }
                } else {
                    let (base, extra) = length_base_extra(sym)?;
                    self.phase = make_phase(if extra == 0 {
                        Pending::Dist { len: base }
                    } else {
                        Pending::Len { base, extra }
                    });
                }
                Ok(Step::Continue)
            }
            Pending::Literal { byte } => {
                if *opos >= out.len() {
                    self.phase = make_phase(Pending::Literal { byte });
                    return Ok(Step::OutputFull);
                }
                out[*opos] = byte;
                *opos += 1;
                self.emit_byte(byte);
                self.phase = make_phase(Pending::None);
                Ok(Step::Continue)
            }
            Pending::Len { base, extra } => {
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, extra) {
                    Some(v) => v as usize,
                    None => {
                        self.phase = make_phase(Pending::Len { base, extra });
                        return Ok(Step::NeedInput);
                    }
                };
                self.phase = make_phase(Pending::Dist { len: base + v });
                Ok(Step::Continue)
            }
            Pending::Dist { len } => {
                let dcode =
                    match self
                        .dist_table
                        .decode(&mut self.bitbuf, &mut self.bits, input, ipos)?
                    {
                        Some(s) => s,
                        None => {
                            self.phase = make_phase(Pending::Dist { len });
                            return Ok(Step::NeedInput);
                        }
                    };
                let (base, extra) = dist_base_extra(dcode)?;
                self.phase = make_phase(if extra == 0 {
                    Pending::Match { len, dist: base }
                } else {
                    Pending::DistExtra { len, base, extra }
                });
                Ok(Step::Continue)
            }
            Pending::DistExtra { len, base, extra } => {
                let v = match read_bits(&mut self.bitbuf, &mut self.bits, input, ipos, extra) {
                    Some(v) => v as usize,
                    None => {
                        self.phase = make_phase(Pending::DistExtra { len, base, extra });
                        return Ok(Step::NeedInput);
                    }
                };
                self.phase = make_phase(Pending::Match {
                    len,
                    dist: base + v,
                });
                Ok(Step::Continue)
            }
            Pending::Match { len, dist } => {
                if dist == 0 || dist > self.win_len {
                    return Err(StreamError::InvalidBackref);
                }
                let mut remaining = len;
                while remaining > 0 {
                    if *opos >= out.len() {
                        self.phase = make_phase(Pending::Match {
                            len: remaining,
                            dist,
                        });
                        return Ok(Step::OutputFull);
                    }
                    let src = (self.win_pos + WINDOW - dist) & WINDOW_MASK;
                    let b = self.window[src];
                    out[*opos] = b;
                    *opos += 1;
                    self.emit_byte(b);
                    remaining -= 1;
                }
                self.phase = make_phase(Pending::None);
                Ok(Step::Continue)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

fn fixed_litlen_sym(code: u16) -> (u16, u8) {
    if code <= 143 {
        (0b0011_0000 + code, 8)
    } else if code <= 255 {
        (0b1_1001_0000 + (code - 144), 9)
    } else if code <= 279 {
        (code - 256, 7)
    } else {
        (0b1100_0000 + (code - 280), 8)
    }
}

fn reverse_bits(mut v: u16, n: u8) -> u16 {
    let mut r = 0u16;
    let mut i = 0u8;
    while i < n {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

fn encode_length(len: usize) -> (u16, u8, u16) {
    match len {
        3 => (257, 0, 0),
        4 => (258, 0, 0),
        5 => (259, 0, 0),
        6 => (260, 0, 0),
        7 => (261, 0, 0),
        8 => (262, 0, 0),
        9 => (263, 0, 0),
        10 => (264, 0, 0),
        11..=12 => (265, 1, (len - 11) as u16),
        13..=14 => (266, 1, (len - 13) as u16),
        15..=16 => (267, 1, (len - 15) as u16),
        17..=18 => (268, 1, (len - 17) as u16),
        19..=22 => (269, 2, (len - 19) as u16),
        23..=26 => (270, 2, (len - 23) as u16),
        27..=30 => (271, 2, (len - 27) as u16),
        31..=34 => (272, 2, (len - 31) as u16),
        35..=42 => (273, 3, (len - 35) as u16),
        43..=50 => (274, 3, (len - 43) as u16),
        51..=58 => (275, 3, (len - 51) as u16),
        59..=66 => (276, 3, (len - 59) as u16),
        67..=82 => (277, 4, (len - 67) as u16),
        83..=98 => (278, 4, (len - 83) as u16),
        99..=114 => (279, 4, (len - 99) as u16),
        115..=130 => (280, 4, (len - 115) as u16),
        131..=162 => (281, 5, (len - 131) as u16),
        163..=194 => (282, 5, (len - 163) as u16),
        195..=226 => (283, 5, (len - 195) as u16),
        227..=257 => (284, 5, (len - 227) as u16),
        _ => (285, 0, 0),
    }
}

fn encode_dist(dist: usize) -> (u16, u8, u16) {
    if dist <= 4 {
        return ((dist - 1) as u16, 0, 0);
    }
    let mut code: u16 = 4;
    while code <= 29 {
        let eb = ((code >> 1) - 1) as u8;
        let base = ((2usize + ((code & 1) as usize)) << eb) + 1;
        let size = 1usize << eb;
        if dist < base + size || code == 29 {
            return (code, eb, (dist - base) as u16);
        }
        code += 1;
    }
    (29, 13, (dist.saturating_sub(24577)) as u16)
}

#[derive(Clone, Copy)]
enum EncPhase {
    Header { sent: u8 },
    Deflate,
    Trailer { sent: u8 },
    Done,
}

/// Streaming GZIP encoder with bounded memory.
pub struct GzipEncoder {
    phase: EncPhase,
    bitbuf: u64,
    bits: u8,
    window: [u8; WINDOW],
    win_pos: usize,
    win_len: usize,
    head: [u32; HASH_SIZE],
    pos: u32,
    crc: u32,
    isize: u32,
    block_started: bool,
    finishing: bool,
    final_emitted: bool,
    trailer: [u8; TRAILER_LEN],
}

impl Default for GzipEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for GzipEncoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GzipEncoder")
            .field("finished", &self.is_finished())
            .field("bits", &self.bits)
            .field("input_size", &self.isize)
            .finish()
    }
}

const GZIP_HEADER: [u8; HEADER_LEN] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];

impl GzipEncoder {
    /// Create an encoder positioned at the start of a GZIP member.
    pub fn new() -> Self {
        Self {
            phase: EncPhase::Header { sent: 0 },
            bitbuf: 0,
            bits: 0,
            window: [0u8; WINDOW],
            win_pos: 0,
            win_len: 0,
            head: [0u32; HASH_SIZE],
            pos: 0,
            crc: 0xffff_ffff,
            isize: 0,
            block_started: false,
            finishing: false,
            final_emitted: false,
            trailer: [0u8; TRAILER_LEN],
        }
    }

    /// True once `finish` has emitted the complete trailer.
    pub fn is_finished(&self) -> bool {
        matches!(self.phase, EncPhase::Done)
    }

    #[inline]
    fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
        let v = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16);
        ((v ^ (v >> 9) ^ v.wrapping_mul(2_654_435_761)) as usize) & (HASH_SIZE - 1)
    }

    #[inline]
    fn push_byte(&mut self, b: u8) {
        self.window[self.win_pos] = b;
        self.win_pos = (self.win_pos + 1) & WINDOW_MASK;
        if self.win_len < WINDOW {
            self.win_len += 1;
        }
        self.crc = crc_update(self.crc, b);
        self.isize = self.isize.wrapping_add(1);
        self.pos = self.pos.wrapping_add(1);
    }

    fn window_at_dist(&self, dist: usize) -> u8 {
        let idx = (self.win_pos + WINDOW - dist) & WINDOW_MASK;
        self.window[idx]
    }

    /// Find a match for `input[cur..]` using the current window history and
    /// hash table. Must be called before inserting the hash for `cur`.
    fn find_match(&self, input: &[u8], cur: usize) -> (usize, usize) {
        let remaining = input.len() - cur;
        if remaining < MIN_MATCH || self.win_len == 0 {
            return (0, 0);
        }
        let h = Self::hash3(input[cur], input[cur + 1], input[cur + 2]);
        let cand = self.head[h];
        let dist = self.pos.wrapping_sub(cand) as usize;
        if dist == 0 || dist > self.win_len || dist > WINDOW {
            return (0, 0);
        }
        let max_len = remaining.min(MAX_MATCH);
        let mut l = 0usize;
        while l < max_len {
            let b = if l < dist {
                let age = dist - l;
                if age > self.win_len {
                    break;
                }
                self.window_at_dist(age)
            } else {
                input[cur + l - dist]
            };
            if b != input[cur + l] {
                break;
            }
            l += 1;
        }
        if l >= MIN_MATCH {
            (l, dist)
        } else {
            (0, 0)
        }
    }

    fn insert_hash(&mut self, b0: u8, b1: u8, b2: u8) {
        let h = Self::hash3(b0, b1, b2);
        self.head[h] = self.pos;
    }

    fn append_bits(&mut self, value: u16, nbits: u8) {
        if nbits == 0 {
            return;
        }
        self.bitbuf |= (value as u64) << self.bits;
        self.bits += nbits;
    }

    fn append_huff(&mut self, sym: (u16, u8)) {
        let (bits, nbits) = sym;
        self.append_bits(reverse_bits(bits, nbits), nbits);
    }

    fn append_literal(&mut self, b: u8) {
        self.append_huff(fixed_litlen_sym(b as u16));
    }

    fn append_match(&mut self, len: usize, dist: usize) {
        let (lc, leb, lev) = encode_length(len);
        self.append_huff(fixed_litlen_sym(lc));
        self.append_bits(lev, leb);
        let (dc, deb, dev) = encode_dist(dist);
        self.append_huff((dc, 5));
        self.append_bits(dev, deb);
    }

    fn drain(&mut self, out: &mut [u8], opos: &mut usize) {
        while self.bits >= 8 && *opos < out.len() {
            out[*opos] = (self.bitbuf & 0xff) as u8;
            *opos += 1;
            self.bitbuf >>= 8;
            self.bits -= 8;
        }
    }

    /// Encode as much input as possible into `out`.
    ///
    /// Returns `(input_consumed, output_written)`. The caller should repeat
    /// calls with remaining input and fresh output space until all input is
    /// consumed, then call [`GzipEncoder::finish`].
    pub fn encode(&mut self, input: &[u8], out: &mut [u8]) -> Result<(usize, usize), StreamError> {
        if self.finishing || matches!(self.phase, EncPhase::Done) {
            if !input.is_empty() {
                return Err(StreamError::InvalidState);
            }
            let mut opos = 0usize;
            self.pump(&[], out, &mut 0usize, &mut opos)?;
            return Ok((0, opos));
        }
        let mut ipos = 0usize;
        let mut opos = 0usize;
        self.pump(input, out, &mut ipos, &mut opos)?;
        Ok((ipos, opos))
    }

    /// Flush the final DEFLATE block, padding bits and GZIP trailer.
    ///
    /// Returns the number of output bytes written. Check
    /// [`GzipEncoder::is_finished`] to see whether more output space is needed.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, StreamError> {
        if matches!(self.phase, EncPhase::Done) {
            return Ok(0);
        }
        self.finishing = true;
        let mut opos = 0usize;
        self.pump(&[], out, &mut 0usize, &mut opos)?;
        Ok(opos)
    }

    fn pump(
        &mut self,
        input: &[u8],
        out: &mut [u8],
        ipos: &mut usize,
        opos: &mut usize,
    ) -> Result<(), StreamError> {
        loop {
            match self.phase {
                EncPhase::Header { sent } => {
                    let mut sent = sent;
                    while (sent as usize) < HEADER_LEN && *opos < out.len() {
                        out[*opos] = GZIP_HEADER[sent as usize];
                        *opos += 1;
                        sent += 1;
                    }
                    if (sent as usize) >= HEADER_LEN {
                        self.phase = EncPhase::Deflate;
                        continue;
                    }
                    self.phase = EncPhase::Header { sent };
                    return Ok(());
                }
                EncPhase::Deflate => {
                    self.drain(out, opos);
                    if self.finishing {
                        if !self.final_emitted {
                            if self.block_started {
                                // Terminate the non-final block.
                                self.append_huff(fixed_litlen_sym(256));
                            }
                            // Final empty fixed-Huffman block.
                            self.append_bits(1, 1); // BFINAL = 1
                            self.append_bits(1, 2); // BTYPE = 01 (fixed)
                            self.append_huff(fixed_litlen_sym(256)); // EOB
                            while self.bits % 8 != 0 {
                                self.append_bits(0, 1);
                            }
                            self.final_emitted = true;
                        }
                        self.drain(out, opos);
                        if self.bits > 0 {
                            return Ok(());
                        }
                        let crc = crc_final(self.crc).to_le_bytes();
                        let isize = self.isize.to_le_bytes();
                        self.trailer[0] = crc[0];
                        self.trailer[1] = crc[1];
                        self.trailer[2] = crc[2];
                        self.trailer[3] = crc[3];
                        self.trailer[4] = isize[0];
                        self.trailer[5] = isize[1];
                        self.trailer[6] = isize[2];
                        self.trailer[7] = isize[3];
                        self.phase = EncPhase::Trailer { sent: 0 };
                        continue;
                    }
                    // Need output room to emit at least a token's bits.
                    if *opos >= out.len() || *ipos >= input.len() {
                        return Ok(());
                    }
                    if !self.block_started {
                        self.append_bits(0, 1); // BFINAL = 0
                        self.append_bits(1, 2); // BTYPE = 01
                        self.block_started = true;
                    }
                    self.encode_token(input, ipos);
                    self.drain(out, opos);
                    if self.bits >= 8 && *opos >= out.len() {
                        return Ok(());
                    }
                }
                EncPhase::Trailer { sent } => {
                    let mut sent = sent;
                    while *opos < out.len() && (sent as usize) < TRAILER_LEN {
                        out[*opos] = self.trailer[sent as usize];
                        *opos += 1;
                        sent += 1;
                    }
                    if (sent as usize) >= TRAILER_LEN {
                        self.phase = EncPhase::Done;
                        return Ok(());
                    }
                    self.phase = EncPhase::Trailer { sent };
                    return Ok(());
                }
                EncPhase::Done => return Ok(()),
            }
        }
    }

    fn encode_token(&mut self, input: &[u8], ipos: &mut usize) {
        let cur = *ipos;
        let remaining = input.len() - cur;
        let (mut match_len, match_dist) = self.find_match(input, cur);
        if match_len < MIN_MATCH {
            match_len = 0;
        }
        if match_len >= MIN_MATCH {
            self.append_match(match_len, match_dist);
            let mut k = 0usize;
            while k < match_len {
                if cur + k + MIN_MATCH <= input.len() {
                    self.insert_hash(input[cur + k], input[cur + k + 1], input[cur + k + 2]);
                }
                let b = input[cur + k];
                self.push_byte(b);
                k += 1;
            }
            *ipos += match_len;
        } else {
            if remaining >= MIN_MATCH {
                self.insert_hash(input[cur], input[cur + 1], input[cur + 2]);
            }
            let b = input[cur];
            self.append_literal(b);
            self.push_byte(b);
            *ipos += 1;
        }
    }
}
