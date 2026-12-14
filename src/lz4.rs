//! LZ4 block and frame codecs, with a built-in xxHash32 implementation.
//!
//! This module implements two related formats:
//!
//! * **Raw blocks** ([`compress_block`], [`decompress_block`]): the LZ4 block
//!   format made of tokens, literal runs, 16-bit little-endian match offsets
//!   and extended lengths. The compressor respects the standard end-of-block
//!   rules (matches are at least 4 bytes, the last match starts at least
//!   12 bytes before the end, and the final 5 bytes are always literals). Raw
//!   blocks carry no length or checksum, so the caller is responsible for
//!   framing them.
//! * **Frames** ([`compress_frame`], [`decompress_frame`]): the standard LZ4
//!   frame format (`0x184D2204` magic). The encoder writes a descriptor with
//!   content size and content checksum, 64 KiB independent blocks (falling back
//!   to uncompressed blocks whenever compression does not shrink a block), an
//!   end mark and an xxHash32 content checksum. The decoder validates the
//!   descriptor, header checksum, optional block checksums, optional content
//!   checksum, optional content size, block bounds and trailing input.
//!
//! Everything is deterministic and allocation-free: all state lives in
//! caller-provided output buffers or fixed-size stack arrays. No `unsafe` is
//! used.

/// LZ4 magic number, little-endian on the wire.
pub const FRAME_MAGIC: u32 = 0x184D_2204;

/// Maximum block size used by [`compress_frame`] (64 KiB, block size ID 4).
pub const FRAME_BLOCK_SIZE: usize = 64 * 1024;

/// Maximum match offset representable in a raw block.
pub const MAX_OFFSET: usize = 0xFFFF;

/// Minimum match length in the LZ4 block format.
pub const MIN_MATCH: usize = 4;

/// Number of bytes at the end of a block reserved for final literals.
const LAST_LITERALS: usize = 5;

/// Minimum distance from the end of a block at which a match may start.
const MFLIMIT: usize = 12;

/// Hash table size (2^12 entries) used by the block compressor.
const HASH_LOG: u32 = 12;
const HASH_SIZE: usize = 1 << HASH_LOG;

const PRIME1: u32 = 0x9E37_79B1;
const PRIME2: u32 = 0x85EB_CA77;
const PRIME3: u32 = 0xC2B2_AE3D;
const PRIME4: u32 = 0x27D4_EB2F;
const PRIME5: u32 = 0x1656_67B1;

/// Errors produced by the LZ4 block and frame codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lz4Error {
    /// The provided output buffer cannot hold the encoded or decoded data.
    OutputTooSmall,
    /// The input ended in the middle of a token, length field, payload or
    /// frame structure.
    InputTruncated,
    /// A match offset was zero or pointed before the available history.
    InvalidOffset,
    /// A length field overflowed or a frame block had an impossible size.
    InvalidLength,
    /// The frame did not start with the LZ4 frame magic number.
    InvalidMagic,
    /// The frame descriptor version bits were not `01`.
    UnsupportedVersion,
    /// Reserved FLG or BD bits were set.
    ReservedBitsSet,
    /// The frame requires a dictionary, which this implementation does not
    /// support.
    UnsupportedDictionary,
    /// The BD block-size identifier was not one of the four valid values, or
    /// an empty payload block was declared.
    InvalidBlockSize,
    /// The frame descriptor's header checksum did not match xxHash32.
    HeaderChecksumMismatch,
    /// A frame block's checksum did not match xxHash32 of the block.
    BlockChecksumMismatch,
    /// The frame's content checksum did not match xxHash32 of the output.
    ContentChecksumMismatch,
    /// The declared content size did not match the decoded output size.
    ContentSizeMismatch,
    /// A block exceeded the maximum block size declared in the frame header.
    BlockTooLarge,
    /// Bytes remained after the end of a complete frame.
    TrailingData,
}

#[inline]
fn read_u32_le(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}

#[inline]
fn xxhash_round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(PRIME2))
        .rotate_left(13)
        .wrapping_mul(PRIME1)
}

/// Compute the 32-bit xxHash of `data` with the given `seed`.
///
/// This is the reference xxHash32 algorithm (used by LZ4 frame header, block
/// and content checksums).
pub fn xxhash32(data: &[u8], seed: u32) -> u32 {
    let len = data.len();
    let mut pos = 0usize;
    let mut hash: u32;

    if len >= 16 {
        let mut v1 = seed.wrapping_add(PRIME1).wrapping_add(PRIME2);
        let mut v2 = seed.wrapping_add(PRIME2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME1);

        while pos + 16 <= len {
            v1 = xxhash_round(v1, read_u32_le(data, pos));
            v2 = xxhash_round(v2, read_u32_le(data, pos + 4));
            v3 = xxhash_round(v3, read_u32_le(data, pos + 8));
            v4 = xxhash_round(v4, read_u32_le(data, pos + 12));
            pos += 16;
        }

        hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        hash = seed.wrapping_add(PRIME5);
    }

    hash = hash.wrapping_add(len as u32);

    while pos + 4 <= len {
        hash = hash.wrapping_add(read_u32_le(data, pos).wrapping_mul(PRIME3));
        hash = hash.rotate_left(17).wrapping_mul(PRIME4);
        pos += 4;
    }

    while pos < len {
        hash = hash.wrapping_add((data[pos] as u32).wrapping_mul(PRIME5));
        hash = hash.rotate_left(11).wrapping_mul(PRIME1);
        pos += 1;
    }

    hash ^= hash >> 15;
    hash = hash.wrapping_mul(PRIME2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(PRIME3);
    hash ^= hash >> 16;
    hash
}

#[inline]
fn hash4(input: &[u8], pos: usize) -> usize {
    let v = read_u32_le(input, pos);
    (v.wrapping_mul(PRIME1) >> (32 - HASH_LOG)) as usize
}

fn write_var_len(value: usize, out: &mut [u8], pos: &mut usize) -> Result<(), Lz4Error> {
    let mut rem = value;
    while rem >= 255 {
        if *pos >= out.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        out[*pos] = 255;
        *pos += 1;
        rem -= 255;
    }
    if *pos >= out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    out[*pos] = rem as u8;
    *pos += 1;
    Ok(())
}

fn emit_sequence(
    input: &[u8],
    out: &mut [u8],
    mut pos: usize,
    anchor: usize,
    match_pos: usize,
    match_len: usize,
    offset: usize,
) -> Result<usize, Lz4Error> {
    let lit_len = match_pos - anchor;
    let match_code = match_len - MIN_MATCH;
    let lit_nibble = lit_len.min(15) as u8;
    let match_nibble = match_code.min(15) as u8;

    if pos >= out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    out[pos] = (lit_nibble << 4) | match_nibble;
    pos += 1;

    if lit_len >= 15 {
        write_var_len(lit_len - 15, out, &mut pos)?;
    }

    let lit_end = pos.checked_add(lit_len).ok_or(Lz4Error::InvalidLength)?;
    if lit_end > out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    out[pos..lit_end].copy_from_slice(&input[anchor..match_pos]);
    pos = lit_end;

    if pos + 2 > out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    let offset_bytes = (offset as u16).to_le_bytes();
    out[pos] = offset_bytes[0];
    out[pos + 1] = offset_bytes[1];
    pos += 2;

    if match_code >= 15 {
        write_var_len(match_code - 15, out, &mut pos)?;
    }

    Ok(pos)
}

fn emit_last_literals(
    input: &[u8],
    out: &mut [u8],
    mut pos: usize,
    anchor: usize,
) -> Result<usize, Lz4Error> {
    let lit_len = input.len() - anchor;
    if pos >= out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    let nibble = lit_len.min(15) as u8;
    out[pos] = nibble << 4;
    pos += 1;

    if lit_len >= 15 {
        write_var_len(lit_len - 15, out, &mut pos)?;
    }

    let lit_end = pos.checked_add(lit_len).ok_or(Lz4Error::InvalidLength)?;
    if lit_end > out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    out[pos..lit_end].copy_from_slice(&input[anchor..]);
    Ok(lit_end)
}

/// Compress `input` as a raw LZ4 block into `out`.
///
/// Returns the number of compressed bytes written. An empty input encodes as
/// the single token byte `0x00`. Compressed data is deterministic for a given
/// input and does not depend on uninitialised memory. Returns
/// [`Lz4Error::OutputTooSmall`] if `out` cannot hold the encoded block.
pub fn compress_block(input: &[u8], out: &mut [u8]) -> Result<usize, Lz4Error> {
    let mut table = [usize::MAX; HASH_SIZE];
    let mut out_pos = 0usize;
    let mut anchor = 0usize;

    if input.len() >= MFLIMIT {
        let search_limit = input.len() - MFLIMIT;
        let match_limit = input.len() - LAST_LITERALS;
        let mut i = 0usize;

        while i <= search_limit {
            let h = hash4(input, i);
            let candidate = table[h];
            table[h] = i;

            if candidate != usize::MAX
                && i - candidate <= MAX_OFFSET
                && input[candidate..candidate + 4] == input[i..i + 4]
            {
                let mut match_len = 4usize;
                while i + match_len < match_limit
                    && input[candidate + match_len] == input[i + match_len]
                {
                    match_len += 1;
                }

                out_pos = emit_sequence(input, out, out_pos, anchor, i, match_len, i - candidate)?;

                // Populate the hash table with positions inside the match so
                // subsequent matches can find nearby repetitions.
                let next_i = i + match_len;
                let mut p = i + 1;
                while p < next_i {
                    let ph = hash4(input, p);
                    table[ph] = p;
                    p += 1;
                }
                i = next_i;
                anchor = i;
            } else {
                i += 1;
            }
        }
    }

    emit_last_literals(input, out, out_pos, anchor)
}

fn decode_block_inner(
    input: &[u8],
    out: &mut [u8],
    start: usize,
    min_ref: usize,
    limit: usize,
) -> Result<usize, Lz4Error> {
    let mut ip = 0usize;
    let mut op = start;

    if input.is_empty() {
        return Err(Lz4Error::InputTruncated);
    }

    while ip < input.len() {
        let token = input[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= input.len() {
                    return Err(Lz4Error::InputTruncated);
                }
                let b = input[ip];
                ip += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or(Lz4Error::InvalidLength)?;
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = ip.checked_add(lit_len).ok_or(Lz4Error::InvalidLength)?;
        if lit_end > input.len() {
            return Err(Lz4Error::InputTruncated);
        }
        let out_lit_end = op.checked_add(lit_len).ok_or(Lz4Error::InvalidLength)?;
        if out_lit_end > limit || out_lit_end > out.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        out[op..out_lit_end].copy_from_slice(&input[ip..lit_end]);
        ip = lit_end;
        op = out_lit_end;

        if ip == input.len() {
            if (token & 0x0F) != 0 {
                return Err(Lz4Error::InputTruncated);
            }
            return Ok(op);
        }

        if ip + 2 > input.len() {
            return Err(Lz4Error::InputTruncated);
        }
        let offset = u16::from_le_bytes([input[ip], input[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > op - min_ref {
            return Err(Lz4Error::InvalidOffset);
        }

        let mut match_code = (token & 0x0F) as usize;
        if match_code == 15 {
            loop {
                if ip >= input.len() {
                    return Err(Lz4Error::InputTruncated);
                }
                let b = input[ip];
                ip += 1;
                match_code = match_code
                    .checked_add(b as usize)
                    .ok_or(Lz4Error::InvalidLength)?;
                if b != 255 {
                    break;
                }
            }
        }
        let match_len = match_code
            .checked_add(MIN_MATCH)
            .ok_or(Lz4Error::InvalidLength)?;
        let out_match_end = op.checked_add(match_len).ok_or(Lz4Error::InvalidLength)?;
        if out_match_end > limit || out_match_end > out.len() {
            return Err(Lz4Error::OutputTooSmall);
        }

        let mut remaining = match_len;
        while remaining > 0 {
            out[op] = out[op - offset];
            op += 1;
            remaining -= 1;
        }

        // A well-formed block always terminates with a literal-only sequence.
        if ip == input.len() {
            return Err(Lz4Error::InputTruncated);
        }
    }

    Ok(op)
}

/// Decompress a raw LZ4 block from `input` into `out`.
///
/// Returns the number of decoded bytes written. The output capacity acts as
/// the decompression bound: a block that expands past `out` returns
/// [`Lz4Error::OutputTooSmall`]. A single `0x00` token (the encoding of an
/// empty block) decodes to zero bytes; a completely empty input is rejected as
/// truncated because it lacks even a token byte.
pub fn decompress_block(input: &[u8], out: &mut [u8]) -> Result<usize, Lz4Error> {
    decode_block_inner(input, out, 0, 0, out.len())
}

/// Compress `input` into a complete LZ4 frame in `out`.
///
/// The frame contains:
/// * magic `0x184D2204`, FLG with version `01`, independent blocks, content
///   size and content checksum enabled, and BD selecting 64 KiB blocks;
/// * the 64-bit little-endian content size;
/// * the descriptor header checksum byte;
/// * one block per 64 KiB chunk, stored compressed when it is strictly
///   smaller than the raw chunk and uncompressed otherwise;
/// * the 4-byte end mark and the 32-bit xxHash32 content checksum.
///
/// Returns the number of frame bytes written, or [`Lz4Error::OutputTooSmall`]
/// if `out` is too small (at minimum, header + block headers + input bytes +
/// end mark + checksum).
pub fn compress_frame(input: &[u8], out: &mut [u8]) -> Result<usize, Lz4Error> {
    // FLG: version 01 (0x40) | independent blocks (0x20) |
    // content size present (0x08) | content checksum present (0x04).
    const FLG: u8 = 0x40 | 0x20 | 0x08 | 0x04;
    // BD: block max size ID 4 (64 KiB), reserved bits zero.
    const BD: u8 = 0x40;

    if out.len() < 15 {
        return Err(Lz4Error::OutputTooSmall);
    }

    out[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
    out[4] = FLG;
    out[5] = BD;
    out[6..14].copy_from_slice(&(input.len() as u64).to_le_bytes());
    out[14] = (xxhash32(&out[4..14], 0) >> 8) as u8;
    let mut out_pos = 15usize;

    let mut offset = 0usize;
    while offset < input.len() {
        let end = (offset + FRAME_BLOCK_SIZE).min(input.len());
        let block = &input[offset..end];

        if out_pos + 4 > out.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        let size_pos = out_pos;
        out_pos += 4;

        let available = out.len() - out_pos;
        let limit = available.min(block.len());
        let result = compress_block(block, &mut out[out_pos..out_pos + limit]);

        match result {
            Ok(n) if n < block.len() => {
                out[size_pos..size_pos + 4].copy_from_slice(&(n as u32).to_le_bytes());
                out_pos += n;
            }
            Ok(_) | Err(Lz4Error::OutputTooSmall) => {
                if out.len() - out_pos < block.len() {
                    return Err(Lz4Error::OutputTooSmall);
                }
                let field = (block.len() as u32) | 0x8000_0000;
                out[size_pos..size_pos + 4].copy_from_slice(&field.to_le_bytes());
                out[out_pos..out_pos + block.len()].copy_from_slice(block);
                out_pos += block.len();
            }
            Err(e) => return Err(e),
        }

        offset = end;
    }

    if out_pos + 8 > out.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    // End mark.
    out[out_pos..out_pos + 4].copy_from_slice(&0u32.to_le_bytes());
    out_pos += 4;
    // Content checksum (xxHash32 of the uncompressed input).
    out[out_pos..out_pos + 4].copy_from_slice(&xxhash32(input, 0).to_le_bytes());
    out_pos += 4;

    Ok(out_pos)
}

/// Decompress a complete LZ4 frame from `input` into `out`.
///
/// Supports independent and dependent blocks, compressed and uncompressed
/// blocks, optional block checksums, optional content size, optional content
/// checksum, and the standard 64 KiB / 256 KiB / 1 MiB / 4 MiB block sizes.
/// Frames requiring a dictionary or an unsupported version are rejected.
/// Malformed, truncated, checksum-mismatched or trailing-input frames fail
/// closed without panicking.
pub fn decompress_frame(input: &[u8], out: &mut [u8]) -> Result<usize, Lz4Error> {
    if input.len() < 4 {
        return Err(Lz4Error::InputTruncated);
    }
    if read_u32_le(input, 0) != FRAME_MAGIC {
        return Err(Lz4Error::InvalidMagic);
    }
    if input.len() < 6 {
        return Err(Lz4Error::InputTruncated);
    }

    let flg = input[4];
    let bd = input[5];

    if (flg >> 6) != 0x01 {
        return Err(Lz4Error::UnsupportedVersion);
    }
    if (flg & 0x02) != 0 || (bd & 0x8F) != 0 {
        return Err(Lz4Error::ReservedBitsSet);
    }

    let independent = (flg & 0x20) != 0;
    let block_checksum = (flg & 0x10) != 0;
    let has_content_size = (flg & 0x08) != 0;
    let has_content_checksum = (flg & 0x04) != 0;
    let has_dict_id = (flg & 0x01) != 0;

    if has_dict_id {
        return Err(Lz4Error::UnsupportedDictionary);
    }

    let block_max = match (bd >> 4) & 0x07 {
        4 => 64 * 1024usize,
        5 => 256 * 1024usize,
        6 => 1024 * 1024usize,
        7 => 4 * 1024 * 1024usize,
        _ => return Err(Lz4Error::InvalidBlockSize),
    };

    let mut ip = 6usize;
    let mut content_size: Option<u64> = None;
    if has_content_size {
        if input.len() - ip < 8 {
            return Err(Lz4Error::InputTruncated);
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&input[ip..ip + 8]);
        content_size = Some(u64::from_le_bytes(bytes));
        ip += 8;
    }

    if ip >= input.len() {
        return Err(Lz4Error::InputTruncated);
    }
    let stored_header_checksum = input[ip];
    let descriptor_end = ip;
    ip += 1;

    let computed_header_checksum = (xxhash32(&input[4..descriptor_end], 0) >> 8) as u8;
    if stored_header_checksum != computed_header_checksum {
        return Err(Lz4Error::HeaderChecksumMismatch);
    }

    let mut out_pos = 0usize;

    loop {
        if input.len() - ip < 4 {
            return Err(Lz4Error::InputTruncated);
        }
        let size_field = read_u32_le(input, ip);
        ip += 4;
        if size_field == 0 {
            break;
        }

        let uncompressed = (size_field & 0x8000_0000) != 0;
        let block_size = (size_field & 0x7FFF_FFFF) as usize;
        if block_size == 0 || block_size > block_max {
            return Err(Lz4Error::BlockTooLarge);
        }
        if input.len() - ip < block_size {
            return Err(Lz4Error::InputTruncated);
        }
        let payload = &input[ip..ip + block_size];
        ip += block_size;

        let block_start = out_pos;
        if uncompressed {
            let end = out_pos
                .checked_add(block_size)
                .ok_or(Lz4Error::InvalidLength)?;
            if end > out.len() {
                return Err(Lz4Error::OutputTooSmall);
            }
            out[out_pos..end].copy_from_slice(payload);
            out_pos = end;
        } else {
            let min_ref = if independent { out_pos } else { 0 };
            out_pos = decode_block_inner(payload, out, out_pos, min_ref, out.len())?;
            if out_pos - block_start > block_max {
                return Err(Lz4Error::BlockTooLarge);
            }
        }

        if let Some(declared) = content_size {
            if out_pos as u64 > declared {
                return Err(Lz4Error::ContentSizeMismatch);
            }
        }

        if block_checksum {
            if input.len() - ip < 4 {
                return Err(Lz4Error::InputTruncated);
            }
            let expected = read_u32_le(input, ip);
            ip += 4;
            let actual = xxhash32(&out[block_start..out_pos], 0);
            if actual != expected {
                return Err(Lz4Error::BlockChecksumMismatch);
            }
        }
    }

    if has_content_checksum {
        if input.len() - ip < 4 {
            return Err(Lz4Error::InputTruncated);
        }
        let expected = read_u32_le(input, ip);
        ip += 4;
        let actual = xxhash32(&out[..out_pos], 0);
        if actual != expected {
            return Err(Lz4Error::ContentChecksumMismatch);
        }
    }

    if let Some(declared) = content_size {
        if out_pos as u64 != declared {
            return Err(Lz4Error::ContentSizeMismatch);
        }
    }

    if ip != input.len() {
        return Err(Lz4Error::TrailingData);
    }

    Ok(out_pos)
}
