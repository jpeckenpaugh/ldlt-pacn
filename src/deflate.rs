// Minimal deflate encoder (RFC 1951), no_std.
// Supports fixed Huffman and dynamic Huffman (type 2).
// Configurable runtime knobs for search/parse/block-split/cost-model.

use crate::{Error, MIN_MATCH, WINDOW};

const MAX_MATCH: usize = 258;
const MAX_CHAIN_DEFAULT: usize = 32;
const HASH_SIZE: usize = 1 << 15;
const MAX_CANDS: usize = 32; // max match candidates collected per position for DP parse
const DP_WINDOW: usize = 1024; // bounded windowed optimal parse size (stack-safe)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSplit {
    /// Single final block.
    Off,
    /// Split input into fixed-size byte chunks; each chunk emitted as a dynamic block.
    FixedBytes,
}

/// Runtime/config knobs. All deterministic. no_std-friendly (plain integers/enums).
///
/// "Optimal parse / aggressive width" meaning in this implementation:
/// - `parse_width == 1`: greedy parse with optional lazy matching (legacy behavior).
/// - `parse_width >= 2`: bounded windowed optimal parse (DP-lite) over `DP_WINDOW`-byte
///   windows. For each position the DP considers a literal and up to `min(parse_width, MAX_CANDS)`
///   match candidates (best-by-length from hash-chain search, deduped). The cost model is either
///   fixed estimates (`cost_model_iters==1`) or actual Huffman bit lengths from a previous pass
///   (`cost_model_iters==2` reparse). This is optimal within the window given the candidate set
///   and cost model, not a global whole-stream optimal parser.
/// - `search_targets`: number of deterministic hash probes/starting points (multi-target search).
/// - `block_split`: Off = one block; FixedBytes = multiple dynamic blocks split by `block_size` input bytes.
#[derive(Clone, Copy, Debug)]
pub struct SearchConfig {
    /// Max hash-chain probes per search target.
    pub chain_depth: u16,
    /// Number of parallel hash targets/candidate sources to probe (1 = legacy).
    pub search_targets: u8,
    /// Parse width / candidate breadth.
    /// 1 = greedy+lazy. >=2 = bounded windowed optimal parse considering up to this many candidates (capped).
    pub parse_width: u8,
    /// Stop match search early when length >= nice_len.
    pub nice_len: u16,
    /// Enable lazy matching (only used for greedy parse_width==1; DP parse is inherently non-lazy).
    pub lazy_matching: bool,
    /// Block splitting mode.
    pub block_split: BlockSplit,
    /// Block size in input bytes when block_split==FixedBytes.
    pub block_size: u32,
    /// Cost-model iterations: 1 = fixed-estimate costs/freq parse, 2 = reparse with actual Huffman lengths.
    pub cost_model_iters: u8,
}

impl SearchConfig {
    pub const fn fast() -> Self {
        Self {
            chain_depth: 32,
            search_targets: 1,
            parse_width: 1,
            nice_len: 64,
            lazy_matching: true,
            block_split: BlockSplit::Off,
            block_size: 32 * 1024,
            cost_model_iters: 1,
        }
    }
    pub const fn balanced() -> Self {
        Self {
            chain_depth: 64,
            search_targets: 16,
            parse_width: 16,
            nice_len: 258,
            lazy_matching: true,
            block_split: BlockSplit::Off,
            block_size: 32 * 1024,
            cost_model_iters: 1,
        }
    }
    pub const fn wide() -> Self {
        Self {
            chain_depth: 128,
            search_targets: 64,
            parse_width: 16,
            nice_len: 258,
            lazy_matching: true,
            block_split: BlockSplit::Off,
            block_size: 32 * 1024,
            cost_model_iters: 1,
        }
    }
    /// Aggressive preset: wider search + DP parse + 2-pass cost model.
    pub const fn aggressive() -> Self {
        Self {
            chain_depth: 128,
            search_targets: 64,
            parse_width: 16,
            nice_len: 258,
            lazy_matching: true,
            block_split: BlockSplit::Off,
            block_size: 32 * 1024,
            cost_model_iters: 2,
        }
    }
    pub fn normalized(self) -> Self {
        let mut c = self;
        if c.chain_depth == 0 {
            c.chain_depth = 1;
        }
        if c.search_targets == 0 {
            c.search_targets = 1;
        }
        if c.parse_width == 0 {
            c.parse_width = 1;
        }
        if c.nice_len < MIN_MATCH as u16 {
            c.nice_len = MIN_MATCH as u16;
        }
        if c.block_size == 0 {
            c.block_size = 32 * 1024;
        }
        c.cost_model_iters = c.cost_model_iters.clamp(1, 2);
        c
    }
}

pub struct DeflateCompressor {
    head: [i32; HASH_SIZE],
    prev: [i32; WINDOW],
}

impl Default for DeflateCompressor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
struct Sym {
    bits: u16,
    nbits: u8,
}

fn fixed_litlen(code: u16) -> Sym {
    // RFC 1951 3.2.6
    if code <= 143 {
        Sym {
            bits: 0b00110000 + code,
            nbits: 8,
        }
    } else if code <= 255 {
        Sym {
            bits: 0b110010000 + (code - 144),
            nbits: 9,
        }
    } else if code <= 279 {
        Sym {
            bits: code - 256,
            nbits: 7,
        }
    } else {
        Sym {
            bits: 0b11000000 + (code - 280),
            nbits: 8,
        }
    }
}

fn fixed_dist(code: u16) -> Sym {
    Sym {
        bits: code,
        nbits: 5,
    }
}

fn rev_bits(mut v: u16, n: u8) -> u16 {
    let mut r = 0u16;
    let mut i = 0u8;
    while i < n {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

struct BitWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
    bitbuf: u32,
    bitcount: u8,
}
impl<'a> BitWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            pos: 0,
            bitbuf: 0,
            bitcount: 0,
        }
    }
    fn write_bits(&mut self, value: u16, nbits: u8) -> Result<(), Error> {
        self.bitbuf |= (value as u32) << self.bitcount;
        self.bitcount += nbits;
        while self.bitcount >= 8 {
            if self.pos >= self.out.len() {
                return Err(Error::OutputFull);
            }
            self.out[self.pos] = (self.bitbuf & 0xff) as u8;
            self.pos += 1;
            self.bitbuf >>= 8;
            self.bitcount -= 8;
        }
        Ok(())
    }
    fn write_huff(&mut self, sym: Sym) -> Result<(), Error> {
        // deflate writes Huffman codes MSB-first bit pattern as LSB-first bitstream
        self.write_bits(rev_bits(sym.bits, sym.nbits), sym.nbits)
    }
    fn flush(&mut self) -> Result<usize, Error> {
        if self.bitcount > 0 {
            if self.pos >= self.out.len() {
                return Err(Error::OutputFull);
            }
            self.out[self.pos] = (self.bitbuf & 0xff) as u8;
            self.pos += 1;
            self.bitbuf = 0;
            self.bitcount = 0;
        }
        Ok(self.pos)
    }
}

fn length_code(len: usize) -> (u16, u8, u16) {
    // code, extra_bits, extra_value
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
        258 => (285, 0, 0),
        _ => (285, 0, 0),
    }
}
fn dist_code(dist: usize) -> (u16, u8, u16) {
    if dist <= 4 {
        return ((dist - 1) as u16, 0, 0);
    }
    let mut code: u16 = 4;
    while code <= 29 {
        let eb = ((code >> 1) - 1) as u8;
        let base = ((2usize + ((code & 1) as usize)) << eb) + 1;
        let size = 1usize << eb;
        if dist < base + size || code == 29 {
            debug_assert!(dist >= base);
            return (code, eb, (dist - base) as u16);
        }
        code += 1;
    }
    (29, 13, (dist.saturating_sub(24577)) as u16)
}

impl DeflateCompressor {
    pub const fn new() -> Self {
        Self {
            head: [-1i32; HASH_SIZE],
            prev: [-1i32; WINDOW],
        }
    }
    fn reset(&mut self) {
        let mut i = 0;
        while i < HASH_SIZE {
            self.head[i] = -1;
            i += 1;
        }
        let mut j = 0;
        while j < WINDOW {
            self.prev[j] = -1;
            j += 1;
        }
    }
    #[inline(always)]
    fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
        let v = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16);
        ((v ^ (v >> 9) ^ v.wrapping_mul(2654435761)) as usize) & (HASH_SIZE - 1)
    }
    #[inline(always)]
    fn hash3_variant(b0: u8, b1: u8, b2: u8, variant: u8) -> usize {
        let v = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16);
        let salt = (variant as u32)
            .wrapping_mul(0x9E3779B1)
            .wrapping_add(variant as u32);
        let x = v ^ (v.rotate_left(7)) ^ salt ^ (v >> (variant & 7));
        ((x ^ (x >> 11)).wrapping_mul(2654435761)) as usize & (HASH_SIZE - 1)
    }
    fn insert(&mut self, input: &[u8], pos: usize) {
        if pos + MIN_MATCH <= input.len() {
            let h = Self::hash3(input[pos], input[pos + 1], input[pos + 2]);
            self.prev[pos & (WINDOW - 1)] = self.head[h];
            self.head[h] = pos as i32;
        }
    }

    /// Find best match (len,dist) for greedy/lazy parsing.
    fn find_match_cfg(&self, input: &[u8], inp: usize, cfg: SearchConfig) -> (usize, usize) {
        let mut best_len = 0usize;
        let mut best_off = 0usize;
        let rem = input.len() - inp;
        if rem < MIN_MATCH {
            return (0, 0);
        }
        let max_len = if rem < MAX_MATCH { rem } else { MAX_MATCH };
        let nice = {
            let n = cfg.nice_len as usize;
            if n < MIN_MATCH {
                MIN_MATCH
            } else if n > max_len {
                max_len
            } else {
                n
            }
        };
        let chain_depth = if cfg.chain_depth == 0 {
            MAX_CHAIN_DEFAULT
        } else {
            cfg.chain_depth as usize
        };
        let targets = if cfg.search_targets == 0 {
            1
        } else {
            cfg.search_targets as usize
        };

        let mut t = 0usize;
        while t < targets {
            let start = if t == 0 {
                Self::hash3(input[inp], input[inp + 1], input[inp + 2])
            } else {
                Self::hash3_variant(input[inp], input[inp + 1], input[inp + 2], t as u8)
            };
            let mut pos = self.head[start];
            let mut probes = 0usize;
            while pos >= 0 && probes < chain_depth {
                let j = pos as usize;
                if j >= inp {
                    break;
                }
                let off = inp - j;
                if off > WINDOW {
                    break;
                }
                if input[j] == input[inp]
                    && input[j + 2] == input[inp + 2]
                    && input[j + 1] == input[inp + 1]
                {
                    let mut l = 3usize;
                    while l < max_len && input[j + l] == input[inp + l] {
                        l += 1;
                    }
                    if l > best_len || (l == best_len && off < best_off && best_len > 0) {
                        best_len = l;
                        best_off = off;
                        if l >= nice {
                            return (best_len, best_off);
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
            t += 1;
        }
        (best_len, best_off)
    }

    /// Collect up to `max_cands` match candidates (len,dist), deduped by (len,dist).
    /// Candidates are best-first by (len desc, dist asc). Always includes overall best if any.
    fn collect_match_candidates(
        &self,
        input: &[u8],
        inp: usize,
        cfg: SearchConfig,
        out: &mut [(u16, u16); MAX_CANDS],
    ) -> usize {
        let rem = input.len() - inp;
        if rem < MIN_MATCH {
            return 0;
        }
        let max_len = if rem < MAX_MATCH { rem } else { MAX_MATCH };
        let nice = {
            let n = cfg.nice_len as usize;
            if n < MIN_MATCH {
                MIN_MATCH
            } else if n > max_len {
                max_len
            } else {
                n
            }
        };
        let chain_depth = if cfg.chain_depth == 0 {
            MAX_CHAIN_DEFAULT
        } else {
            cfg.chain_depth as usize
        };
        let targets = if cfg.search_targets == 0 {
            1
        } else {
            cfg.search_targets as usize
        };
        let max_cands = {
            let w = cfg.parse_width as usize;
            if w < 2 {
                1
            } else if w > MAX_CANDS {
                MAX_CANDS
            } else {
                w
            }
        };
        let mut n: usize = 0;
        let mut best_len: usize = 0;
        let mut best_off: usize = 0;
        let mut t = 0usize;
        while t < targets {
            let start = if t == 0 {
                Self::hash3(input[inp], input[inp + 1], input[inp + 2])
            } else {
                Self::hash3_variant(input[inp], input[inp + 1], input[inp + 2], t as u8)
            };
            let mut pos = self.head[start];
            let mut probes = 0usize;
            while pos >= 0 && probes < chain_depth {
                let j = pos as usize;
                if j >= inp {
                    break;
                }
                let off = inp - j;
                if off > WINDOW {
                    break;
                }
                if input[j] == input[inp]
                    && input[j + 2] == input[inp + 2]
                    && input[j + 1] == input[inp + 1]
                {
                    let mut l = 3usize;
                    while l < max_len && input[j + l] == input[inp + l] {
                        l += 1;
                    }
                    if l >= MIN_MATCH {
                        // insert candidate if useful: keep diverse set (prefer longer, and also some shorter/closer)
                        // dedupe
                        let mut seen = false;
                        let mut k = 0usize;
                        while k < n {
                            if out[k].0 as usize == l && out[k].1 as usize == off {
                                seen = true;
                                break;
                            }
                            k += 1;
                        }
                        if !seen {
                            if n < max_cands {
                                out[n] = (l as u16, off as u16);
                                n += 1;
                            } else {
                                // replace worst (shortest, then farthest) if this is better
                                let mut worst = 0usize;
                                let mut k = 1usize;
                                while k < n {
                                    let wk =
                                        (out[worst].0 as usize, usize::MAX - out[worst].1 as usize);
                                    let ck = (out[k].0 as usize, usize::MAX - out[k].1 as usize);
                                    if ck < wk {
                                        worst = k;
                                    }
                                    k += 1;
                                }
                                let wv =
                                    (out[worst].0 as usize, usize::MAX - out[worst].1 as usize);
                                let cv = (l, usize::MAX - off);
                                if cv > wv {
                                    out[worst] = (l as u16, off as u16);
                                }
                            }
                        }
                        if l > best_len || (l == best_len && off < best_off && best_len > 0) {
                            best_len = l;
                            best_off = off;
                        }
                        if l >= nice {
                            /* keep scanning a bit? no, early exit */
                            // ensure best is present
                            let mut has_best = false;
                            let mut k = 0usize;
                            while k < n {
                                if out[k].0 as usize == best_len && out[k].1 as usize == best_off {
                                    has_best = true;
                                    break;
                                }
                                k += 1;
                            }
                            if !has_best {
                                if n < max_cands {
                                    out[n] = (best_len as u16, best_off as u16);
                                    n += 1;
                                } else {
                                    out[0] = (best_len as u16, best_off as u16);
                                }
                            }
                            return n;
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
            t += 1;
        }
        // ensure best is present
        if best_len >= MIN_MATCH {
            let mut has_best = false;
            let mut k = 0usize;
            while k < n {
                if out[k].0 as usize == best_len && out[k].1 as usize == best_off {
                    has_best = true;
                    break;
                }
                k += 1;
            }
            if !has_best {
                if n < max_cands {
                    out[n] = (best_len as u16, best_off as u16);
                    n += 1;
                } else {
                    out[0] = (best_len as u16, best_off as u16);
                }
            }
        }
        n
    }

    fn find_match(&self, input: &[u8], inp: usize) -> (usize, usize) {
        self.find_match_cfg(input, inp, SearchConfig::fast())
    }

    pub fn compress_raw_deflate(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.compress_raw_deflate_fixed(input, output)
    }

    pub fn compress_raw_deflate_fixed(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.reset();
        let mut bw = BitWriter::new(output);
        // header: BFINAL=1, BTYPE=01 (fixed)
        bw.write_bits(1, 1)?; // BFINAL
        bw.write_bits(1, 2)?; // BTYPE = 01
        let mut inp = 0usize;
        while inp < input.len() {
            let (mut best_len, mut best_off) = self.find_match(input, inp);
            if (MIN_MATCH..MAX_MATCH).contains(&best_len) && inp + 1 < input.len() {
                let (l2, _) = self.find_match(input, inp + 1);
                if l2 > best_len + 1 {
                    best_len = 0;
                    best_off = 0;
                }
            }
            if best_len >= MIN_MATCH {
                let (code, eb, ev) = length_code(best_len);
                bw.write_huff(fixed_litlen(code))?;
                if eb > 0 {
                    bw.write_bits(ev, eb)?;
                }
                let (dc, deb, dev) = dist_code(best_off);
                bw.write_huff(fixed_dist(dc))?;
                if deb > 0 {
                    bw.write_bits(dev, deb)?;
                }
                let mut k = 0usize;
                while k < best_len {
                    self.insert(input, inp + k);
                    k += 1;
                }
                inp += best_len;
            } else {
                self.insert(input, inp);
                bw.write_huff(fixed_litlen(input[inp] as u16))?;
                inp += 1;
            }
        }
        // end of block symbol 256
        bw.write_huff(fixed_litlen(256))?;
        bw.flush()
    }
}

#[derive(Clone, Copy)]
struct Code {
    bits: u16,
    len: u8,
}

fn build_codes_from_lengths(lengths: &[u8], codes: &mut [Code], n: usize) {
    let mut bl_count = [0u16; 16];
    let mut i = 0usize;
    while i < n {
        let l = lengths[i] as usize;
        if l > 0 {
            bl_count[l] += 1;
        }
        codes[i] = Code {
            bits: 0,
            len: lengths[i],
        };
        i += 1;
    }
    let mut next_code = [0u16; 16];
    let mut code: u16 = 0;
    let mut bits: usize = 1;
    while bits <= 15 {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
        bits += 1;
    }
    let mut sym: usize = 0;
    while sym < n {
        let l = lengths[sym] as usize;
        if l != 0 {
            codes[sym] = Code {
                bits: next_code[l],
                len: l as u8,
            };
            next_code[l] += 1;
        }
        sym += 1;
    }
}

fn huffman_lengths(freq: &[u32], n: usize, max_bits: u8, out: &mut [u8]) {
    let mut f = [0u32; 288];
    let mut i = 0usize;
    while i < n {
        f[i] = freq[i];
        out[i] = 0;
        i += 1;
    }
    let mut nonzero = 0usize;
    let mut last = 0usize;
    i = 0;
    while i < n {
        if f[i] > 0 {
            nonzero += 1;
            last = i;
        }
        i += 1;
    }
    if nonzero == 0 {
        return;
    }
    if nonzero == 1 {
        out[last] = 1;
        let other = if last == 0 {
            if n > 1 {
                1
            } else {
                0
            }
        } else {
            0
        };
        if other != last && n > 1 {
            out[other] = 1;
        }
        return;
    }
    let mut attempt = 0u32;
    loop {
        i = 0;
        while i < n {
            out[i] = 0;
            i += 1;
        }
        let mut weight = [0u32; 575];
        let mut parent = [-1i16; 575];
        let mut leaf_sym = [-1i16; 575];
        let mut node_count: usize = 0;
        let mut nodes = [0usize; 575];
        let mut nodes_n: usize = 0;
        i = 0;
        while i < n {
            if f[i] > 0 {
                weight[node_count] = f[i];
                leaf_sym[node_count] = i as i16;
                nodes[nodes_n] = node_count;
                nodes_n += 1;
                node_count += 1;
            }
            i += 1;
        }
        if nodes_n == 1 {
            let sym = leaf_sym[nodes[0]] as usize;
            out[sym] = 1;
            break;
        }
        while nodes_n > 1 {
            let mut m1 = 0usize;
            let mut m2 = 1usize;
            if weight[nodes[m2]] < weight[nodes[m1]] {
                core::mem::swap(&mut m1, &mut m2);
            }
            let mut k = 2usize;
            while k < nodes_n {
                let w = weight[nodes[k]];
                if w < weight[nodes[m1]] {
                    m2 = m1;
                    m1 = k;
                } else if w < weight[nodes[m2]] {
                    m2 = k;
                }
                k += 1;
            }
            let n1 = nodes[m1];
            let n2 = nodes[m2];
            let new_idx = node_count;
            weight[new_idx] = weight[n1].saturating_add(weight[n2]);
            leaf_sym[new_idx] = -1;
            parent[n1] = new_idx as i16;
            parent[n2] = new_idx as i16;
            parent[new_idx] = -1;
            node_count += 1;
            let (hi, lo) = if m1 > m2 { (m1, m2) } else { (m2, m1) };
            nodes[lo] = new_idx;
            nodes[hi] = nodes[nodes_n - 1];
            nodes_n -= 1;
        }
        let mut too_long = false;
        i = 0;
        while i < n {
            if f[i] > 0 {
                let mut leaf: i16 = -1;
                let mut j = 0usize;
                while j < node_count {
                    if leaf_sym[j] == i as i16 {
                        leaf = j as i16;
                        break;
                    }
                    j += 1;
                }
                let mut d: u8 = 0;
                let mut cur = leaf;
                while cur >= 0 && parent[cur as usize] >= 0 {
                    d = d.saturating_add(1);
                    cur = parent[cur as usize];
                }
                if d == 0 {
                    d = 1;
                }
                out[i] = d;
                if d > max_bits {
                    too_long = true;
                }
            }
            i += 1;
        }
        if !too_long || attempt > 20 {
            if too_long {
                i = 0;
                while i < n {
                    if out[i] > max_bits {
                        out[i] = max_bits;
                    }
                    i += 1;
                }
                repair_lengths(out, n, max_bits);
            }
            break;
        }
        i = 0;
        while i < n {
            if f[i] > 0 && out[i] > max_bits {
                f[i] = f[i].saturating_mul(2).saturating_add(1);
            }
            i += 1;
        }
        attempt += 1;
    }
}

fn repair_lengths(lens: &mut [u8], n: usize, max_bits: u8) {
    let m = max_bits as i32;
    let mut guard: u32 = 0;
    loop {
        guard += 1;
        if guard > 10000 {
            return;
        }
        let mut k: i32 = 0;
        let mut i: usize = 0;
        while i < n {
            let l = lens[i] as i32;
            if l > 0 {
                k += 1i32 << (m - l);
            }
            i += 1;
        }
        let target: i32 = 1i32 << m;
        if k == target {
            return;
        }
        if k < target {
            let mut best: i32 = -1;
            let mut best_len: u8 = 0;
            i = 0;
            while i < n {
                let l = lens[i];
                if l > 1 && l <= max_bits {
                    let add = 1i32 << (m - l as i32);
                    if k + add <= target && (best < 0 || l > best_len) {
                        best = i as i32;
                        best_len = l;
                    }
                }
                i += 1;
            }
            if best >= 0 {
                lens[best as usize] -= 1;
                continue;
            }
            let mut did = false;
            i = 0;
            while i < n {
                let l = lens[i];
                if l > 1 {
                    let add = 1i32 << (m - l as i32);
                    if k + add <= target {
                        lens[i] -= 1;
                        did = true;
                        break;
                    }
                }
                i += 1;
            }
            if !did {
                return;
            }
        } else {
            let mut best: i32 = -1;
            let mut best_len: u8 = 255;
            i = 0;
            while i < n {
                let l = lens[i];
                if l > 0 && l < max_bits && ((best < 0) || l < best_len) {
                    best = i as i32;
                    best_len = l;
                }
                i += 1;
            }
            if best >= 0 {
                lens[best as usize] += 1;
                continue;
            }
            return;
        }
    }
}

fn fixed_lit_bits(_lit: u8) -> u32 {
    8
}
fn fixed_match_bits(len: usize, dist: usize) -> u32 {
    let (_lc, leb, _) = length_code(len);
    let (_dc, deb, _) = dist_code(dist);
    // rough fixed-model estimate: litlen symbol ~8 bits, dist symbol ~5 bits
    8 + (leb as u32) + 5 + (deb as u32)
}

fn actual_lit_bits(lit: u8, ll_lens: &[u8; 286]) -> u32 {
    let l = ll_lens[lit as usize] as u32;
    if l > 0 {
        l
    } else {
        8
    }
}
fn actual_match_bits(len: usize, dist: usize, ll_lens: &[u8; 286], d_lens: &[u8; 30]) -> u32 {
    let (lc, leb, _) = length_code(len);
    let (dc, deb, _) = dist_code(dist);
    let ll = ll_lens[lc as usize] as u32;
    let dl = d_lens[dc as usize] as u32;
    let llb = if ll > 0 { ll } else { 15 };
    let db = if dl > 0 { dl } else { 15 };
    llb + (leb as u32) + db + (deb as u32)
}

#[derive(Clone, Copy)]
enum CostModel<'a> {
    FixedEstimate,
    Actual(&'a [u8; 286], &'a [u8; 30]),
}

#[inline(always)]
fn lit_cost(cm: CostModel, lit: u8) -> u32 {
    match cm {
        CostModel::FixedEstimate => fixed_lit_bits(lit),
        CostModel::Actual(ll, _) => actual_lit_bits(lit, ll),
    }
}
#[inline(always)]
fn match_cost_cm(cm: CostModel, len: usize, dist: usize) -> u32 {
    match cm {
        CostModel::FixedEstimate => fixed_match_bits(len, dist),
        CostModel::Actual(ll, d) => actual_match_bits(len, dist, ll, d),
    }
}

fn rle_push(
    rle_sym: &mut [u16; 320],
    rle_extra: &mut [u16; 320],
    rle_nbits: &mut [u8; 320],
    rle_count: &mut usize,
    sym: u16,
    extra: u16,
    nbits: u8,
) -> Result<(), Error> {
    if *rle_count >= 320 {
        return Err(Error::OutputFull);
    }
    rle_sym[*rle_count] = sym;
    rle_extra[*rle_count] = extra;
    rle_nbits[*rle_count] = nbits;
    *rle_count += 1;
    Ok(())
}

fn build_rle(
    seq: &[u8],
    seq_n: usize,
    rle_sym: &mut [u16; 320],
    rle_extra: &mut [u16; 320],
    rle_nbits: &mut [u8; 320],
) -> Result<usize, Error> {
    let mut rle_count: usize = 0;
    let mut idx: usize = 0;
    while idx < seq_n {
        let cur = seq[idx];
        let mut run = 1usize;
        while idx + run < seq_n && seq[idx + run] == cur {
            run += 1;
        }
        if cur == 0 {
            let mut rem = run;
            while rem >= 11 {
                let take = if rem > 138 { 138 } else { rem };
                rle_push(
                    rle_sym,
                    rle_extra,
                    rle_nbits,
                    &mut rle_count,
                    18,
                    (take - 11) as u16,
                    7,
                )?;
                rem -= take;
            }
            while rem >= 3 {
                let take = if rem > 10 { 10 } else { rem };
                rle_push(
                    rle_sym,
                    rle_extra,
                    rle_nbits,
                    &mut rle_count,
                    17,
                    (take - 3) as u16,
                    3,
                )?;
                rem -= take;
            }
            let mut k = 0;
            while k < rem {
                rle_push(rle_sym, rle_extra, rle_nbits, &mut rle_count, 0, 0, 0)?;
                k += 1;
            }
        } else {
            rle_push(
                rle_sym,
                rle_extra,
                rle_nbits,
                &mut rle_count,
                cur as u16,
                0,
                0,
            )?;
            let mut rem = run - 1;
            while rem >= 3 {
                let take = if rem > 6 { 6 } else { rem };
                rle_push(
                    rle_sym,
                    rle_extra,
                    rle_nbits,
                    &mut rle_count,
                    16,
                    (take - 3) as u16,
                    2,
                )?;
                rem -= take;
            }
            let mut k = 0;
            while k < rem {
                rle_push(
                    rle_sym,
                    rle_extra,
                    rle_nbits,
                    &mut rle_count,
                    cur as u16,
                    0,
                    0,
                )?;
                k += 1;
            }
        }
        idx += run;
    }
    Ok(rle_count)
}

impl DeflateCompressor {
    fn reset_hash(&mut self) {
        let mut i = 0usize;
        while i < HASH_SIZE {
            self.head[i] = -1;
            i += 1;
        }
        let mut j = 0usize;
        while j < WINDOW {
            self.prev[j] = -1;
            j += 1;
        }
    }

    /// Greedy/lazy parse over input[inp0..inp_end). Updates hash. Either counts freqs or emits.
    #[allow(clippy::too_many_arguments)]
    fn parse_greedy_range(
        &mut self,
        input: &[u8],
        inp0: usize,
        inp_end: usize,
        cfg: SearchConfig,
        cm: CostModel,
        count: &mut Option<(&mut [u32; 286], &mut [u32; 30])>,
        emit: &mut Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])>,
    ) -> Result<(), Error> {
        let mut inp = inp0;
        let lazy = cfg.lazy_matching;
        while inp < inp_end {
            let (mut bl, mut bo) = self.find_match_cfg(input, inp, cfg);
            let max_bl = inp_end - inp;
            if bl > max_bl {
                bl = max_bl;
            }
            if bl < MIN_MATCH {
                bl = 0;
                bo = 0;
            }
            if lazy && (MIN_MATCH..MAX_MATCH).contains(&bl) && inp + 1 < inp_end {
                let (l2raw, bo2) = self.find_match_cfg(input, inp + 1, cfg);
                let mut l2 = l2raw;
                let max_l2 = inp_end - (inp + 1);
                if l2 > max_l2 {
                    l2 = max_l2;
                }
                if l2 < MIN_MATCH {
                    l2 = 0;
                }
                // Cost-aware lazy decision when we have actual costs; otherwise length heuristic.
                let use_l2 = match cm {
                    CostModel::FixedEstimate => l2 > bl + 1,
                    CostModel::Actual(_, _) => {
                        let c_lit = lit_cost(cm, input[inp]);
                        let c_m1 = if bl >= MIN_MATCH {
                            match_cost_cm(cm, bl, bo)
                        } else {
                            u32::MAX / 4
                        };
                        let c_m2 = if l2 >= MIN_MATCH {
                            match_cost_cm(cm, l2, bo2)
                        } else {
                            u32::MAX / 4
                        };
                        // prefer literal+match2 if cheaper than match1 (approx, ignores future)
                        c_lit.saturating_add(c_m2) < c_m1 || l2 > bl + 1
                    }
                };
                if use_l2 {
                    bl = 0;
                    bo = 0;
                }
            }
            if bl >= MIN_MATCH {
                if let Some((ref mut fll, ref mut fd)) = count {
                    let (lc, _, _) = length_code(bl);
                    fll[lc as usize] += 1;
                    let (dc, _, _) = dist_code(bo);
                    fd[dc as usize] += 1;
                }
                if let Some((ref mut bw, llc, dcodes)) = emit {
                    let (lc, eb, ev) = length_code(bl);
                    let c = llc[lc as usize];
                    bw.write_huff(Sym {
                        bits: c.bits,
                        nbits: c.len,
                    })?;
                    if eb > 0 {
                        bw.write_bits(ev, eb)?;
                    }
                    let (dc, deb, dev) = dist_code(bo);
                    let cd = dcodes[dc as usize];
                    bw.write_huff(Sym {
                        bits: cd.bits,
                        nbits: cd.len,
                    })?;
                    if deb > 0 {
                        bw.write_bits(dev, deb)?;
                    }
                }
                let mut k = 0usize;
                while k < bl {
                    self.insert(input, inp + k);
                    k += 1;
                }
                inp += bl;
            } else {
                if let Some((ref mut fll, _)) = count {
                    fll[input[inp] as usize] += 1;
                }
                if let Some((ref mut bw, llc, _)) = emit {
                    let lit = input[inp] as usize;
                    let c = llc[lit];
                    bw.write_huff(Sym {
                        bits: c.bits,
                        nbits: c.len,
                    })?;
                }
                self.insert(input, inp);
                inp += 1;
            }
        }
        Ok(())
    }

    /// Bounded windowed optimal parse (DP-lite) over [inp0..inp_end).
    /// For each DP window, computes minimum bit-cost path using `cm` and up to parse_width candidates.
    /// Then applies the decided path (count or emit), inserting hash positions in order.
    #[allow(clippy::too_many_arguments)]
    fn parse_dp_range(
        &mut self,
        input: &[u8],
        inp0: usize,
        inp_end: usize,
        cfg: SearchConfig,
        cm: CostModel,
        count: &mut Option<(&mut [u32; 286], &mut [u32; 30])>,
        emit: &mut Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])>,
    ) -> Result<(), Error> {
        let mut inp = inp0;
        // DP buffers (stack). +1 for end sentinel.
        let mut dp_cost = [0u32; DP_WINDOW + 1];
        let mut dp_kind = [0u8; DP_WINDOW + 1]; // 0=lit,1=match
        let mut dp_len = [0u16; DP_WINDOW + 1];
        let mut dp_dist = [0u16; DP_WINDOW + 1];
        // For matches, we also need to know which prev index they came from; dp stores decision at position.
        // We'll reconstruct by forward walk from 0 using chosen decisions.
        let mut cand_buf = [(0u16, 0u16); MAX_CANDS];

        while inp < inp_end {
            let win_end = {
                let e = inp + DP_WINDOW;
                if e > inp_end {
                    inp_end
                } else {
                    e
                }
            };
            let n = win_end - inp; // 1..=DP_WINDOW
                                   // init dp
            let mut i = 0usize;
            while i <= n {
                dp_cost[i] = u32::MAX / 4;
                i += 1;
            }
            dp_cost[0] = 0;
            // We need match candidates at each position in window. Gather by scanning forward once.
            // To avoid storing per-position candidate lists, run DP forward: at each pos we know dp_cost[pos],
            // try literal and matches found now.
            // Also need hash state as it would be at pos for match finding. But DP evaluates positions in order
            // without committing inserts. That means match candidates should be based on hash state including
            // positions before `inp` plus positions within window [inp, inp+pos) as if we had parsed them.
            // For correctness of hash availability, we do a lightweight approach: build candidates using current
            // hash state (which includes everything before inp). We DO NOT insert window positions during DP
            // candidate discovery; instead we insert as we commit the chosen path. This means DP may miss
            // matches whose source is inside the same window. That is a bounded limitation but keeps it simple.
            // To mitigate, we use a small local rolling insertion: when committing path we insert; for DP we
            // only see matches against pre-window history + prior committed blocks. For typical 1KB windows this
            // is fine; we also do sequential windows so later windows see earlier inserts.
            //
            // Forward DP:
            let mut p = 0usize;
            while p < n {
                let cur_cost = dp_cost[p];
                // literal
                let litc = cur_cost.saturating_add(lit_cost(cm, input[inp + p]));
                if litc < dp_cost[p + 1] {
                    dp_cost[p + 1] = litc;
                    // only record decision if this is the best way to reach p+1; we store decision at destination
                    // But we need to reconstruct path. Store prev decision at p+1.
                    dp_kind[p + 1] = 0;
                    dp_len[p + 1] = 0;
                    dp_dist[p + 1] = input[inp + p] as u16;
                }
                // matches
                let rem = inp_end - (inp + p);
                if rem >= MIN_MATCH {
                    let nc = self.collect_match_candidates(input, inp + p, cfg, &mut cand_buf);
                    let mut ci = 0usize;
                    while ci < nc {
                        let mut ml = cand_buf[ci].0 as usize;
                        let md = cand_buf[ci].1 as usize;
                        let maxl = n - p;
                        if ml > maxl {
                            ml = maxl;
                        }
                        if ml >= MIN_MATCH {
                            let mc = cur_cost.saturating_add(match_cost_cm(cm, ml, md));
                            if mc < dp_cost[p + ml] {
                                dp_cost[p + ml] = mc;
                                dp_kind[p + ml] = 1;
                                dp_len[p + ml] = ml as u16;
                                dp_dist[p + ml] = md as u16;
                            }
                        }
                        ci += 1;
                    }
                }
                p += 1;
            }

            // Reconstruct path backwards
            // We need sequence of decisions from 0..n. Build reverse then apply forward.
            // Use dp arrays themselves? We stored decision at destination. That's enough.
            let mut decisions_kind = [0u8; DP_WINDOW + 1];
            let mut decisions_len = [0u16; DP_WINDOW + 1];
            let mut decisions_dist = [0u16; DP_WINDOW + 1]; // for lit stores lit byte
            let mut pos = n;
            let mut ok = true;
            while pos > 0 {
                decisions_kind[pos] = dp_kind[pos];
                decisions_len[pos] = dp_len[pos];
                decisions_dist[pos] = dp_dist[pos];
                if dp_kind[pos] == 1 {
                    let l = dp_len[pos] as usize;
                    if l == 0 || l > pos {
                        ok = false;
                        break;
                    }
                    pos -= l;
                } else {
                    pos -= 1;
                }
            }
            if !ok || pos != 0 {
                // fallback: greedy for this window
                self.parse_greedy_range(input, inp, win_end, cfg, cm, count, emit)?;
                inp = win_end;
                continue;
            }

            // Apply forward by reconstructing forward steps
            // precompute forward steps
            let mut step_kind = [0u8; DP_WINDOW];
            let mut step_len = [0u16; DP_WINDOW];
            let mut step_dist = [0u16; DP_WINDOW];
            let mut rpos = n;
            while rpos > 0 {
                if decisions_kind[rpos] == 1 {
                    let l = decisions_len[rpos] as usize;
                    let s = rpos - l;
                    step_kind[s] = 1;
                    step_len[s] = decisions_len[rpos];
                    step_dist[s] = decisions_dist[rpos];
                    rpos = s;
                } else {
                    let s = rpos - 1;
                    step_kind[s] = 0;
                    step_len[s] = 0;
                    step_dist[s] = decisions_dist[rpos]; // lit
                    rpos = s;
                }
            }
            // emit/count forward
            let mut cur = 0usize;
            while cur < n {
                if step_kind[cur] == 1 {
                    let bl = step_len[cur] as usize;
                    let bo = step_dist[cur] as usize;
                    if bl < MIN_MATCH || cur + bl > n {
                        // safety fallback
                        // literal
                        let lit = input[inp + cur];
                        if let Some((ref mut fll, _)) = count {
                            fll[lit as usize] += 1;
                        }
                        if let Some((ref mut bw, llc, _)) = emit {
                            let c = llc[lit as usize];
                            bw.write_huff(Sym {
                                bits: c.bits,
                                nbits: c.len,
                            })?;
                        }
                        self.insert(input, inp + cur);
                        cur += 1;
                        continue;
                    }
                    if let Some((ref mut fll, ref mut fd)) = count {
                        let (lc, _, _) = length_code(bl);
                        fll[lc as usize] += 1;
                        let (dc, _, _) = dist_code(bo);
                        fd[dc as usize] += 1;
                    }
                    if let Some((ref mut bw, llc, dcodes)) = emit {
                        let (lc, eb, ev) = length_code(bl);
                        let c = llc[lc as usize];
                        bw.write_huff(Sym {
                            bits: c.bits,
                            nbits: c.len,
                        })?;
                        if eb > 0 {
                            bw.write_bits(ev, eb)?;
                        }
                        let (dc, deb, dev) = dist_code(bo);
                        let cd = dcodes[dc as usize];
                        bw.write_huff(Sym {
                            bits: cd.bits,
                            nbits: cd.len,
                        })?;
                        if deb > 0 {
                            bw.write_bits(dev, deb)?;
                        }
                    }
                    let mut k = 0usize;
                    while k < bl {
                        self.insert(input, inp + cur + k);
                        k += 1;
                    }
                    cur += bl;
                } else {
                    let lit = input[inp + cur];
                    if let Some((ref mut fll, _)) = count {
                        fll[lit as usize] += 1;
                    }
                    if let Some((ref mut bw, llc, _)) = emit {
                        let c = llc[lit as usize];
                        bw.write_huff(Sym {
                            bits: c.bits,
                            nbits: c.len,
                        })?;
                    }
                    self.insert(input, inp + cur);
                    cur += 1;
                }
            }

            inp = win_end;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_range(
        &mut self,
        input: &[u8],
        inp0: usize,
        inp_end: usize,
        cfg: SearchConfig,
        cm: CostModel,
        count: &mut Option<(&mut [u32; 286], &mut [u32; 30])>,
        emit: &mut Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])>,
    ) -> Result<(), Error> {
        if cfg.parse_width <= 1 {
            self.parse_greedy_range(input, inp0, inp_end, cfg, cm, count, emit)
        } else {
            self.parse_dp_range(input, inp0, inp_end, cfg, cm, count, emit)
        }
    }
}

fn build_huffman_for_block(
    freq_ll: &[u32; 286],
    freq_d: &[u32; 30],
    ll_lens: &mut [u8; 286],
    d_lens: &mut [u8; 30],
    ll_codes: &mut [Code; 286],
    d_codes: &mut [Code; 30],
) {
    huffman_lengths(freq_ll, 286, 15, ll_lens);
    huffman_lengths(freq_d, 30, 15, d_lens);
    if ll_lens[256] == 0 {
        ll_lens[256] = 1;
        repair_lengths(ll_lens, 286, 15);
    }
    build_codes_from_lengths(ll_lens, ll_codes, 286);
    build_codes_from_lengths(d_lens, d_codes, 30);
}

fn write_dynamic_block_header(
    bw: &mut BitWriter<'_>,
    ll_lens: &[u8; 286],
    d_lens: &[u8; 30],
    is_final: bool,
) -> Result<(), Error> {
    let mut hlit: usize = 286;
    while hlit > 257 && ll_lens[hlit - 1] == 0 {
        hlit -= 1;
    }
    let mut hdist: usize = 30;
    while hdist > 1 && d_lens[hdist - 1] == 0 {
        hdist -= 1;
    }

    let mut seq = [0u8; 320];
    let mut seq_n: usize = 0;
    let mut i: usize = 0;
    while i < hlit {
        seq[seq_n] = ll_lens[i];
        seq_n += 1;
        i += 1;
    }
    i = 0;
    while i < hdist {
        seq[seq_n] = d_lens[i];
        seq_n += 1;
        i += 1;
    }
    let mut rle_sym = [0u16; 320];
    let mut rle_extra = [0u16; 320];
    let mut rle_nbits = [0u8; 320];
    let rle_count = build_rle(&seq, seq_n, &mut rle_sym, &mut rle_extra, &mut rle_nbits)?;

    let order: [u8; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_freq = [0u32; 19];
    i = 0;
    while i < rle_count {
        let s = rle_sym[i] as usize;
        if s < 19 {
            cl_freq[s] += 1;
        }
        i += 1;
    }
    let mut cl_lens_arr = [0u8; 19];
    huffman_lengths(&cl_freq, 19, 7, &mut cl_lens_arr);
    let mut cl_codes_arr = [Code { bits: 0, len: 0 }; 19];
    build_codes_from_lengths(&cl_lens_arr, &mut cl_codes_arr, 19);
    let mut hclen: usize = 19;
    while hclen > 4 && cl_lens_arr[order[hclen - 1] as usize] == 0 {
        hclen -= 1;
    }

    bw.write_bits(if is_final { 1 } else { 0 }, 1)?; // BFINAL
    bw.write_bits(2, 2)?; // BTYPE=10 dynamic
    bw.write_bits((hlit - 257) as u16, 5)?;
    bw.write_bits((hdist - 1) as u16, 5)?;
    bw.write_bits((hclen - 4) as u16, 4)?;
    i = 0;
    while i < hclen {
        bw.write_bits(cl_lens_arr[order[i] as usize] as u16, 3)?;
        i += 1;
    }
    i = 0;
    while i < rle_count {
        let sym = rle_sym[i] as usize;
        let c = cl_codes_arr[sym];
        bw.write_huff(Sym {
            bits: c.bits,
            nbits: c.len,
        })?;
        if rle_nbits[i] > 0 {
            bw.write_bits(rle_extra[i], rle_nbits[i])?;
        }
        i += 1;
    }
    Ok(())
}

impl DeflateCompressor {
    fn encode_dynamic_block(
        &mut self,
        input: &[u8],
        block_start: usize,
        block_end: usize,
        bw: &mut BitWriter<'_>,
        cfg: SearchConfig,
        is_final: bool,
    ) -> Result<(), Error> {
        // Per-block hash reset for determinism and simplicity (no cross-block backrefs).
        // This makes fixed block splitting valid and memory-simple.
        self.reset_hash();

        // Pass 1: count frequencies with fixed-estimate cost model
        let mut freq1_ll = [0u32; 286];
        let mut freq1_d = [0u32; 30];
        let mut count1: Option<(&mut [u32; 286], &mut [u32; 30])> =
            Some((&mut freq1_ll, &mut freq1_d));
        let mut emit_none: Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])> = None;
        self.parse_range(
            input,
            block_start,
            block_end,
            cfg,
            CostModel::FixedEstimate,
            &mut count1,
            &mut emit_none,
        )?;
        // EOB
        freq1_ll[256] += 1;

        let mut ll1 = [0u8; 286];
        let mut d1 = [0u8; 30];
        let mut llc1 = [Code { bits: 0, len: 0 }; 286];
        let mut dc1 = [Code { bits: 0, len: 0 }; 30];
        build_huffman_for_block(&freq1_ll, &freq1_d, &mut ll1, &mut d1, &mut llc1, &mut dc1);

        // Decide final model
        let mut final_ll = ll1;
        let mut final_d = d1;
        let mut final_llc = llc1;
        let mut final_dc = dc1;
        if cfg.cost_model_iters >= 2 {
            // Pass 2: reparse with actual huffman costs from pass 1, collect freq2
            self.reset_hash();
            let mut freq2_ll = [0u32; 286];
            let mut freq2_d = [0u32; 30];
            let mut count2: Option<(&mut [u32; 286], &mut [u32; 30])> =
                Some((&mut freq2_ll, &mut freq2_d));
            let mut emit_none2: Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])> = None;
            let cm1 = CostModel::Actual(&ll1, &d1);
            self.parse_range(
                input,
                block_start,
                block_end,
                cfg,
                cm1,
                &mut count2,
                &mut emit_none2,
            )?;
            freq2_ll[256] += 1;
            let mut ll2 = [0u8; 286];
            let mut d2 = [0u8; 30];
            let mut llc2 = [Code { bits: 0, len: 0 }; 286];
            let mut dc2 = [Code { bits: 0, len: 0 }; 30];
            build_huffman_for_block(&freq2_ll, &freq2_d, &mut ll2, &mut d2, &mut llc2, &mut dc2);
            final_ll = ll2;
            final_d = d2;
            final_llc = llc2;
            final_dc = dc2;
        }
        let final_ll_ref = if cfg.cost_model_iters >= 2 {
            ll1
        } else {
            [0u8; 286]
        };
        let final_d_ref = if cfg.cost_model_iters >= 2 {
            d1
        } else {
            [0u8; 30]
        };
        let final_cm = if cfg.cost_model_iters >= 2 {
            CostModel::Actual(&final_ll_ref, &final_d_ref)
        } else {
            CostModel::FixedEstimate
        };

        // Write header
        write_dynamic_block_header(bw, &final_ll, &final_d, is_final)?;

        // Final emit pass: must reproduce decisions of final count pass.
        self.reset_hash();
        let mut count_none: Option<(&mut [u32; 286], &mut [u32; 30])> = None;
        let mut emit_some: Option<(&mut BitWriter<'_>, &[Code; 286], &[Code; 30])> =
            Some((bw, &final_llc, &final_dc));
        self.parse_range(
            input,
            block_start,
            block_end,
            cfg,
            final_cm,
            &mut count_none,
            &mut emit_some,
        )?;

        // EOB
        let eob = final_llc[256];
        if let Some((ref mut bw2, _, _)) = emit_some {
            bw2.write_huff(Sym {
                bits: eob.bits,
                nbits: eob.len,
            })?;
        }
        Ok(())
    }

    pub fn compress_raw_deflate_dynamic(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.compress_raw_deflate_dynamic_with_config(input, output, SearchConfig::fast())
    }

    pub fn compress_raw_deflate_dynamic_with_config(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        cfg: SearchConfig,
    ) -> Result<usize, Error> {
        let cfg = cfg.normalized();
        let mut bw = BitWriter::new(output);

        if input.is_empty() {
            // Emit a single empty final dynamic block.
            let mut ll = [0u8; 286];
            let mut d = [0u8; 30];
            ll[256] = 1; // EOB
            let mut llc = [Code { bits: 0, len: 0 }; 286];
            let mut dc = [Code { bits: 0, len: 0 }; 30];
            build_codes_from_lengths(&ll, &mut llc, 286);
            build_codes_from_lengths(&d, &mut dc, 30);
            // need at least one dist code length
            d[0] = 1;
            build_codes_from_lengths(&d, &mut dc, 30);
            write_dynamic_block_header(&mut bw, &ll, &d, true)?;
            let eob = llc[256];
            bw.write_huff(Sym {
                bits: eob.bits,
                nbits: eob.len,
            })?;
            return bw.flush();
        }

        match cfg.block_split {
            BlockSplit::Off => {
                self.encode_dynamic_block(input, 0, input.len(), &mut bw, cfg, true)?;
            }
            BlockSplit::FixedBytes => {
                let bsz = cfg.block_size as usize;
                let mut start: usize = 0;
                while start < input.len() {
                    let mut end = start + bsz;
                    if end > input.len() {
                        end = input.len();
                    }
                    let is_final = end == input.len();
                    self.encode_dynamic_block(input, start, end, &mut bw, cfg, is_final)?;
                    start = end;
                }
            }
        }
        bw.flush()
    }
}
