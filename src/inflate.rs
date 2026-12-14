// no_std deflate/zip inflate (RFC 1951). Supports stored, fixed, dynamic blocks.
// Small and correct; not optimized.
use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflateError {
    OutputFull,
    InputTruncated,
    InvalidData,
    InvalidBackref,
    Unsupported,
}

impl From<InflateError> for Error {
    fn from(_: InflateError) -> Self {
        Error::InvalidBackref
    } // coarse mapping
}

struct BitReader<'a> {
    input: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bits: u8,
}
impl<'a> BitReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            bitbuf: 0,
            bits: 0,
        }
    }
    fn ensure(&mut self, n: u8) -> Result<(), InflateError> {
        while self.bits < n {
            if self.pos >= self.input.len() {
                return Err(InflateError::InputTruncated);
            }
            self.bitbuf |= (self.input[self.pos] as u32) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        Ok(())
    }
    fn peek(&mut self, n: u8) -> Result<u32, InflateError> {
        self.ensure(n)?;
        Ok(self.bitbuf & ((1u32 << n) - 1))
    }
    fn drop_bits(&mut self, n: u8) {
        self.bitbuf >>= n;
        self.bits -= n;
    }
    fn read_bits(&mut self, n: u8) -> Result<u32, InflateError> {
        let v = self.peek(n)?;
        self.drop_bits(n);
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.bits % 8;
        self.bitbuf >>= drop;
        self.bits -= drop;
    }
    fn read_u16_le(&mut self) -> Result<u16, InflateError> {
        self.align_byte();
        if self.pos + 2 > self.input.len() {
            return Err(InflateError::InputTruncated);
        }
        let v = u16::from_le_bytes([self.input[self.pos], self.input[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
}

#[derive(Clone, Copy)]
struct CodeTable {
    // For each code length l >= 1: count[l], first_code[l], first_sym_index[l]
    count: [u16; 16],
    first_code: [u16; 16],
    first_sym: [u16; 16],
    // symbols sorted by (len, canonical_code)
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

    fn build(lengths: &[u8], n: usize) -> Result<Self, InflateError> {
        let mut t = Self::empty();
        if n > t.syms.len() {
            return Err(InflateError::InvalidData);
        }
        let mut i = 0usize;
        while i < n {
            let l = lengths[i] as usize;
            if l > 15 {
                return Err(InflateError::InvalidData);
            }
            if l > 0 {
                t.count[l] += 1;
                if l as u8 > t.max_len {
                    t.max_len = l as u8;
                }
            }
            i += 1;
        }
        // compute first_code per length (RFC 3.2.2)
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
        // assign symbols
        let mut offs = [0u16; 16];
        let mut l2: usize = 0;
        while l2 < 16 {
            offs[l2] = t.first_sym[l2];
            l2 += 1;
        }
        let mut sym: usize = 0;
        while sym < n {
            let l = lengths[sym] as usize;
            if l != 0 {
                let idx = offs[l] as usize;
                if idx >= t.syms.len() {
                    return Err(InflateError::InvalidData);
                }
                t.syms[idx] = sym as u16;
                offs[l] += 1;
            }
            sym += 1;
        }
        // validate: oversubscribed codes?
        // if max_len==0 it's an empty table (ok for dist sometimes)
        if t.max_len > 0 {
            // Check that the code space is exactly filled for the used lengths.
            // compute total: sum(count[l] /? ) canonical check: last code must fit
            // Simpler: ensure code-1 at max_len+? We'll do a lightweight check.
            // For a valid tree, sum(count[l] * (2^(max_len-l))) == 2^max_len (complete) or <= (incomplete but allowed in some cases).
            let mut left: i32 = 1;
            let mut l3: usize = 1;
            while l3 <= 15 {
                left *= 2;
                left -= t.count[l3] as i32;
                if left < 0 {
                    return Err(InflateError::InvalidData);
                }
                l3 += 1;
            }
            // left can be nonzero (incomplete tree) which is tolerated by some streams; allow.
        }
        Ok(t)
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, InflateError> {
        // Read bits MSB-first for Huffman code (first stream bit = MSB)
        let mut code: u16 = 0;
        let mut l: u8 = 1;
        while l <= self.max_len {
            let bit = br.read_bits(1)? as u16;
            code = (code << 1) | bit;
            let c = self.count[l as usize];
            if c > 0 {
                let fc = self.first_code[l as usize];
                if code >= fc {
                    let off = code - fc;
                    if off < c {
                        let idx = self.first_sym[l as usize] + off;
                        return Ok(self.syms[idx as usize]);
                    }
                }
            }
            l += 1;
        }
        Err(InflateError::InvalidData)
    }
}

fn fixed_litlen_table() -> CodeTable {
    // Build fixed literal/length code lengths (288 symbols)
    let mut lens = [0u8; 288];
    let mut i: usize = 0;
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
    // unwrap: fixed tables are valid
    CodeTable::build(&lens, 288).unwrap_or(CodeTable::empty())
}

fn fixed_dist_table() -> CodeTable {
    let lens = [5u8; 32];
    CodeTable::build(&lens, 32).unwrap_or(CodeTable::empty())
}

fn make_fixed_tables() -> (CodeTable, CodeTable) {
    (fixed_litlen_table(), fixed_dist_table())
}

fn decode_lengths(
    br: &mut BitReader<'_>,
    nlit: usize,
    ndist: usize,
    out_lens: &mut [u8],
) -> Result<(), InflateError> {
    // read code length alphabet (19 codes in odd order)
    let order: [u8; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hclen = br.read_bits(4)? as usize + 4;
    let mut clen = [0u8; 19];
    let mut i = 0usize;
    while i < hclen {
        clen[order[i] as usize] = br.read_bits(3)? as u8;
        i += 1;
    }
    while i < 19 {
        clen[order[i] as usize] = 0;
        i += 1;
    }
    let cl_table = CodeTable::build(&clen, 19)?;

    let total = nlit + ndist;
    if total > out_lens.len() {
        return Err(InflateError::InvalidData);
    }
    let mut idx: usize = 0;
    while idx < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => {
                out_lens[idx] = sym as u8;
                idx += 1;
            }
            16 => {
                if idx == 0 {
                    return Err(InflateError::InvalidData);
                }
                let repeat = br.read_bits(2)? as usize + 3;
                let prev = out_lens[idx - 1];
                if idx + repeat > total {
                    return Err(InflateError::InvalidData);
                }
                let mut k = 0;
                while k < repeat {
                    out_lens[idx] = prev;
                    idx += 1;
                    k += 1;
                }
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                if idx + repeat > total {
                    return Err(InflateError::InvalidData);
                }
                let mut k = 0;
                while k < repeat {
                    out_lens[idx] = 0;
                    idx += 1;
                    k += 1;
                }
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                if idx + repeat > total {
                    return Err(InflateError::InvalidData);
                }
                let mut k = 0;
                while k < repeat {
                    out_lens[idx] = 0;
                    idx += 1;
                    k += 1;
                }
            }
            _ => return Err(InflateError::InvalidData),
        }
    }
    Ok(())
}

fn len_from_code(code: u16, br: &mut BitReader<'_>) -> Result<usize, InflateError> {
    let (base, extra): (usize, u8) = match code {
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
        _ => return Err(InflateError::InvalidData),
    };
    let v = if extra == 0 {
        0
    } else {
        br.read_bits(extra)? as usize
    };
    Ok(base + v)
}

fn dist_from_code(code: u16, br: &mut BitReader<'_>) -> Result<usize, InflateError> {
    let (base, extra): (usize, u8) = match code {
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
        _ => return Err(InflateError::InvalidData),
    };
    let v = if extra == 0 {
        0
    } else {
        br.read_bits(extra)? as usize
    };
    Ok(base + v)
}

fn copy_match(
    out: &mut [u8],
    out_pos: &mut usize,
    dist: usize,
    len: usize,
) -> Result<(), InflateError> {
    if dist == 0 || dist > *out_pos {
        return Err(InflateError::InvalidBackref);
    }
    if *out_pos + len > out.len() {
        return Err(InflateError::OutputFull);
    }
    let mut i = 0usize;
    while i < len {
        out[*out_pos] = out[*out_pos - dist];
        *out_pos += 1;
        i += 1;
    }
    Ok(())
}

fn decode_block(
    br: &mut BitReader<'_>,
    litlen: &CodeTable,
    dist: &CodeTable,
    out: &mut [u8],
    out_pos: &mut usize,
) -> Result<(), InflateError> {
    loop {
        let sym = litlen.decode(br)?;
        if sym < 256 {
            if *out_pos >= out.len() {
                return Err(InflateError::OutputFull);
            }
            out[*out_pos] = sym as u8;
            *out_pos += 1;
        } else if sym == 256 {
            return Ok(());
        } else {
            let len = len_from_code(sym, br)?;
            let dcode = dist.decode(br)?;
            let distv = dist_from_code(dcode, br)?;
            copy_match(out, out_pos, distv, len)?;
        }
    }
}

/// Inflate a raw deflate stream (no zlib/gzip wrapper) into `out`.
/// Returns `(bytes_written, bytes_consumed)` from `input`.
///
/// `bytes_consumed` is the offset immediately after the final deflate block's
/// last byte (including any padding bits in that byte), so callers can locate
/// trailing container data such as a gzip trailer or a following member.
pub fn inflate_raw_with_consumed(
    input: &[u8],
    out: &mut [u8],
) -> Result<(usize, usize), InflateError> {
    let mut br = BitReader::new(input);
    let mut out_pos: usize = 0;
    let (fixed_ll, fixed_d) = make_fixed_tables();
    loop {
        let bfinal = br.read_bits(1)? != 0;
        let btype = br.read_bits(2)? as u8;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_le()? as usize;
                let nlen = br.read_u16_le()? as usize;
                if (len ^ 0xffff) != nlen {
                    return Err(InflateError::InvalidData);
                }
                if br.pos + len > br.input.len() {
                    return Err(InflateError::InputTruncated);
                }
                if out_pos + len > out.len() {
                    return Err(InflateError::OutputFull);
                }
                out[out_pos..out_pos + len].copy_from_slice(&br.input[br.pos..br.pos + len]);
                br.pos += len;
                out_pos += len;
            }
            1 => {
                decode_block(&mut br, &fixed_ll, &fixed_d, out, &mut out_pos)?;
            }
            2 => {
                let hlit = br.read_bits(5)? as usize + 257;
                let hdist = br.read_bits(5)? as usize + 1;
                // lengths buffer: up to 288+32 = 320
                let mut lens = [0u8; 320];
                decode_lengths(&mut br, hlit, hdist, &mut lens)?;
                // split
                let mut ll_lens = [0u8; 288];
                let mut d_lens = [0u8; 32];
                let mut i = 0usize;
                while i < hlit {
                    ll_lens[i] = lens[i];
                    i += 1;
                }
                let mut j = 0usize;
                while j < hdist {
                    d_lens[j] = lens[hlit + j];
                    j += 1;
                }
                let ll = CodeTable::build(&ll_lens, hlit)?;
                let dd = if hdist == 0 {
                    CodeTable::empty()
                } else {
                    CodeTable::build(&d_lens, hdist)?
                };
                // If there is no distance code but a length appears, that's invalid; handled by decode.
                decode_block(&mut br, &ll, &dd, out, &mut out_pos)?;
            }
            _ => return Err(InflateError::InvalidData),
        }
        if bfinal {
            break;
        }
    }
    Ok((out_pos, br.pos))
}

/// Inflate a raw deflate stream (no zlib/gzip wrapper) into `out`.
/// Returns number of bytes written.
pub fn inflate_raw(input: &[u8], out: &mut [u8]) -> Result<usize, InflateError> {
    inflate_raw_with_consumed(input, out).map(|(n, _)| n)
}
