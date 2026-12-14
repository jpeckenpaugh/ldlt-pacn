//! Deterministic, allocation-free Snappy codec (raw block and framed formats).
//!
//! This module implements the [Snappy](https://github.com/google/snappy)
//! formats from scratch, with no dependencies, no heap allocation, no `unsafe`
//! code, and full caller-provided input/output buffers.
//!
//! # Raw block format
//!
//! [`compress_block`] and [`decompress_block`] implement the Snappy raw block
//! format:
//!
//! - A little-endian base-128 varint header holding the uncompressed length
//!   (at most 5 bytes / `u32::MAX`).
//! - A sequence of tagged elements:
//!   - **Literal** (`tag & 3 == 0`): lengths 1..=60 in the tag; longer
//!     literals use tag codes 60..=63 followed by 1..=4 little-endian bytes
//!     holding `length - 1`.
//!   - **Copy with 1-byte offset** (`tag & 3 == 1`): length 4..=11, 11-bit
//!     offset.
//!   - **Copy with 2-byte offset** (`tag & 3 == 2`): length 1..=64, 16-bit
//!     little-endian offset.
//!   - **Copy with 4-byte offset** (`tag & 3 == 3`): length 1..=64, 32-bit
//!     little-endian offset.
//! - Copies with overlapping source/destination ranges are byte-repeated in the
//!   usual LZ77 manner.
//!
//! The encoder uses a 4-byte hash matcher with a fixed 4096-entry table and
//! only emits offsets up to 65535 (the standard Snappy compressor window).
//! The decoder accepts all valid offset forms, including 4-byte offsets.
//!
//! # Framed format
//!
//! [`compress_frame`] and [`decompress_frame`] implement the Snappy framed
//! stream format:
//!
//! - The stream starts with the 10-byte stream identifier
//!   `ff 06 00 00 73 4e 61 50 70 59`.
//! - Each chunk has a 1-byte type and a 3-byte little-endian payload length.
//! - Chunk type `0x00` (compressed data): 4-byte masked CRC32C (Castagnoli,
//!   little-endian) followed by a raw Snappy block whose uncompressed size is
//!   at most 65536 bytes (64 KiB).
//! - Chunk type `0x01` (uncompressed data): 4-byte masked CRC32C followed by
//!   at most 65536 raw bytes.
//! - Chunk type `0xfe` (padding): ignored by the decoder.
//! - Chunk type `0xff` (stream identifier): must appear first; repeated
//!   identifiers with the exact six-byte `sNaPpY` payload are accepted.
//! - Unknown chunk types are rejected fail-closed with
//!   [`SnappyError::UnsupportedChunkType`].
//!
//! The encoder emits the stream identifier even for empty input (yielding a
//! valid 10-byte empty framed stream). Each input chunk is compressed only if
//! the resulting raw block is strictly smaller than the uncompressed chunk;
//! otherwise it is stored uncompressed.
//!
//! # Fail-closed behavior
//!
//! Both decoders validate all lengths, offsets, bounds, trailing bytes, frame
//! chunk sizes, checksums, and output capacity. Malformed input yields a
//! [`SnappyError`] instead of panicking or over-reading.

/// Error returned by the Snappy raw block and framed codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnappyError {
    /// The caller-provided output buffer is too small for the result.
    OutputTooSmall,
    /// The input ended in the middle of a header, tag operand, or payload.
    InputTruncated,
    /// An input length does not fit in the 32-bit Snappy length header.
    InputTooLarge,
    /// A raw-block varint length header is malformed or overflows `u32`.
    InvalidHeader,
    /// A copy element references offset 0 or an offset beyond decoded output.
    InvalidOffset,
    /// Decoded output length does not match the declared uncompressed length.
    LengthMismatch,
    /// Extra bytes remain after the expected raw block or framed stream ended.
    TrailingData,
    /// The framed stream is missing or has an invalid stream identifier or
    /// chunk structure (for example, a chunk larger than 64 KiB).
    InvalidFrame,
    /// A framed chunk has an unknown unskippable chunk type.
    UnsupportedChunkType,
    /// A framed chunk's masked CRC32C checksum did not match its contents.
    CrcMismatch,
}

impl core::fmt::Display for SnappyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            SnappyError::OutputTooSmall => "output buffer too small",
            SnappyError::InputTruncated => "input truncated",
            SnappyError::InputTooLarge => "input too large for Snappy 32-bit length",
            SnappyError::InvalidHeader => "invalid Snappy length header",
            SnappyError::InvalidOffset => "invalid Snappy copy offset",
            SnappyError::LengthMismatch => "decoded length does not match header",
            SnappyError::TrailingData => "trailing data after Snappy block",
            SnappyError::InvalidFrame => "invalid Snappy framed stream",
            SnappyError::UnsupportedChunkType => "unsupported Snappy frame chunk type",
            SnappyError::CrcMismatch => "Snappy frame CRC32C mismatch",
        };
        f.write_str(msg)
    }
}

/// Maximum uncompressed size of a single Snappy framed chunk (64 KiB).
pub const MAX_FRAME_CHUNK: usize = 65536;

const STREAM_IDENTIFIER: [u8; 10] = [0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];
const STREAM_ID_PAYLOAD: &[u8] = b"sNaPpY";

const HASH_BITS: u32 = 12;
const HASH_TABLE_SIZE: usize = 1 << HASH_BITS;
const MAX_COPY_OFFSET: usize = 65535;

#[inline]
fn put_u8(out: &mut [u8], op: &mut usize, byte: u8) -> Result<(), SnappyError> {
    if *op >= out.len() {
        return Err(SnappyError::OutputTooSmall);
    }
    out[*op] = byte;
    *op += 1;
    Ok(())
}

fn write_varint32(out: &mut [u8], op: &mut usize, mut value: u32) -> Result<(), SnappyError> {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        put_u8(out, op, byte)?;
        if value == 0 {
            return Ok(());
        }
    }
}

fn read_varint32(input: &[u8], ip: &mut usize) -> Result<u32, SnappyError> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        if *ip >= input.len() {
            return Err(SnappyError::InputTruncated);
        }
        let byte = input[*ip];
        *ip += 1;
        if shift == 28 {
            // Fifth byte may only contribute the low 4 bits and must not
            // continue the varint.
            if byte & 0xf0 != 0 {
                return Err(SnappyError::InvalidHeader);
            }
            result |= (byte as u32) << 28;
            return Ok(result);
        }
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

#[inline]
fn hash4(bytes: &[u8]) -> u32 {
    let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    v.wrapping_mul(0x1e35_a7bd)
}

fn emit_literal(
    input: &[u8],
    start: usize,
    len: usize,
    out: &mut [u8],
    op: &mut usize,
) -> Result<(), SnappyError> {
    if len == 0 {
        return Ok(());
    }
    let end = start.checked_add(len).ok_or(SnappyError::InputTooLarge)?;
    if end > input.len() {
        return Err(SnappyError::InputTruncated);
    }
    if len <= 60 {
        put_u8(out, op, ((len - 1) as u8) << 2)?;
    } else {
        let encoded = (len - 1) as u64;
        let extra_bytes: u32 = if encoded < (1u64 << 8) {
            1
        } else if encoded < (1u64 << 16) {
            2
        } else if encoded < (1u64 << 24) {
            3
        } else {
            4
        };
        put_u8(out, op, ((59 + extra_bytes) as u8) << 2)?;
        let mut i = 0u32;
        while i < extra_bytes {
            put_u8(out, op, ((encoded >> (8 * i)) & 0xff) as u8)?;
            i += 1;
        }
    }
    let remaining = out.len().saturating_sub(*op);
    if remaining < len {
        return Err(SnappyError::OutputTooSmall);
    }
    out[*op..*op + len].copy_from_slice(&input[start..end]);
    *op += len;
    Ok(())
}

fn emit_copy(offset: usize, len: usize, out: &mut [u8], op: &mut usize) -> Result<(), SnappyError> {
    debug_assert!((1..=64).contains(&len));
    debug_assert!((1..=MAX_COPY_OFFSET).contains(&offset));
    if offset <= 2047 && (4..=11).contains(&len) {
        let tag = 0x01 | (((len - 4) as u8) << 2) | (((offset >> 8) as u8) << 5);
        put_u8(out, op, tag)?;
        put_u8(out, op, (offset & 0xff) as u8)
    } else if offset <= MAX_COPY_OFFSET {
        let tag = 0x02 | (((len - 1) as u8) << 2);
        put_u8(out, op, tag)?;
        put_u8(out, op, (offset & 0xff) as u8)?;
        put_u8(out, op, ((offset >> 8) & 0xff) as u8)
    } else {
        Err(SnappyError::InvalidOffset)
    }
}

/// Compress `input` into the Snappy raw block format.
///
/// Returns the number of bytes written to the start of `out`. The output
/// length for incompressible data can exceed `input.len()`, so callers should
/// provide a buffer at least `input.len() + input.len() / 6 + 64` bytes (or
/// handle [`SnappyError::OutputTooSmall`]).
///
/// Empty input encodes as a single zero byte (the varint length header `0`).
///
/// The encoder is deterministic, uses no allocation, and never emits copy
/// offsets larger than 65535.
pub fn compress_block(input: &[u8], out: &mut [u8]) -> Result<usize, SnappyError> {
    let input_len = u32::try_from(input.len()).map_err(|_| SnappyError::InputTooLarge)?;
    let mut op = 0usize;
    write_varint32(out, &mut op, input_len)?;
    if input.is_empty() {
        return Ok(op);
    }

    let mut table = [u32::MAX; HASH_TABLE_SIZE];
    let mut ip = 0usize;
    let mut next_emit = 0usize;

    while ip + 4 <= input.len() {
        let hash = (hash4(&input[ip..ip + 4]) >> (32 - HASH_BITS)) as usize;
        let candidate = table[hash];
        table[hash] = ip as u32;
        if candidate != u32::MAX {
            let cand = candidate as usize;
            // `cand` was inserted at an earlier position, so cand < ip.
            let offset = ip - cand;
            if offset != 0
                && offset <= MAX_COPY_OFFSET
                && input[cand..cand + 4] == input[ip..ip + 4]
            {
                let mut match_len = 4usize;
                while ip + match_len < input.len()
                    && input[cand + match_len] == input[ip + match_len]
                {
                    match_len += 1;
                }
                if ip > next_emit {
                    emit_literal(input, next_emit, ip - next_emit, out, &mut op)?;
                }
                let mut remaining = match_len;
                while remaining > 0 {
                    let take = if remaining > 64 { 64 } else { remaining };
                    emit_copy(offset, take, out, &mut op)?;
                    remaining -= take;
                }
                ip += match_len;
                next_emit = ip;
                continue;
            }
        }
        ip += 1;
    }

    if next_emit < input.len() {
        emit_literal(input, next_emit, input.len() - next_emit, out, &mut op)?;
    }
    Ok(op)
}

fn apply_copy(
    out: &mut [u8],
    op: &mut usize,
    offset: usize,
    len: usize,
    limit: usize,
) -> Result<(), SnappyError> {
    if offset == 0 || offset > *op {
        return Err(SnappyError::InvalidOffset);
    }
    let end = op.checked_add(len).ok_or(SnappyError::LengthMismatch)?;
    if end > limit {
        return Err(SnappyError::LengthMismatch);
    }
    let mut i = 0usize;
    while i < len {
        out[*op + i] = out[*op - offset + i];
        i += 1;
    }
    *op = end;
    Ok(())
}

/// Decompress a Snappy raw block from `input` into `out`.
///
/// Returns the number of bytes written to `out`. The decoded size must match
/// the varint header exactly; trailing input bytes, invalid offsets,
/// truncated elements, and output buffers smaller than the declared size are
/// all rejected.
pub fn decompress_block(input: &[u8], out: &mut [u8]) -> Result<usize, SnappyError> {
    let mut ip = 0usize;
    let declared = read_varint32(input, &mut ip)?;
    let declared = declared as usize;
    if declared > out.len() {
        return Err(SnappyError::OutputTooSmall);
    }

    let mut op = 0usize;
    while op < declared {
        if ip >= input.len() {
            return Err(SnappyError::InputTruncated);
        }
        let tag = input[ip];
        ip += 1;
        match tag & 0x03 {
            0 => {
                let code = (tag >> 2) as usize;
                let len: usize = if code < 60 {
                    code + 1
                } else {
                    let extra = code - 59;
                    if input.len() - ip < extra {
                        return Err(SnappyError::InputTruncated);
                    }
                    let mut value: u32 = 0;
                    let mut i = 0usize;
                    while i < extra {
                        value |= (input[ip + i] as u32) << (8 * i);
                        i += 1;
                    }
                    ip += extra;
                    (value as u64)
                        .checked_add(1)
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or(SnappyError::LengthMismatch)?
                };
                if len > declared - op {
                    return Err(SnappyError::LengthMismatch);
                }
                if input.len() - ip < len {
                    return Err(SnappyError::InputTruncated);
                }
                out[op..op + len].copy_from_slice(&input[ip..ip + len]);
                ip += len;
                op += len;
            }
            1 => {
                let len = (((tag >> 2) & 0x07) as usize) + 4;
                if ip >= input.len() {
                    return Err(SnappyError::InputTruncated);
                }
                let offset = (((tag >> 5) as usize) << 8) | (input[ip] as usize);
                ip += 1;
                apply_copy(out, &mut op, offset, len, declared)?;
            }
            2 => {
                let len = ((tag >> 2) as usize) + 1;
                if input.len() - ip < 2 {
                    return Err(SnappyError::InputTruncated);
                }
                let offset = u16::from_le_bytes([input[ip], input[ip + 1]]) as usize;
                ip += 2;
                apply_copy(out, &mut op, offset, len, declared)?;
            }
            _ => {
                let len = ((tag >> 2) as usize) + 1;
                if input.len() - ip < 4 {
                    return Err(SnappyError::InputTruncated);
                }
                let offset =
                    u32::from_le_bytes([input[ip], input[ip + 1], input[ip + 2], input[ip + 3]])
                        as usize;
                ip += 4;
                apply_copy(out, &mut op, offset, len, declared)?;
            }
        }
    }

    if ip != input.len() {
        return Err(SnappyError::TrailingData);
    }
    Ok(op)
}

/// Compute the CRC32C (Castagnoli, reflected polynomial `0x82f63b78`) checksum
/// used by the Snappy framed format.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= byte as u32;
        let mut bit = 0u32;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
            bit += 1;
        }
    }
    !crc
}

/// Apply the Snappy framed-format CRC mask:
/// `((crc >> 15) | (crc << 17)) + 0xa282ead8` (wrapping).
pub fn mask_crc(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}

fn write_chunk_header(
    out: &mut [u8],
    at: usize,
    chunk_type: u8,
    payload_len: usize,
) -> Result<(), SnappyError> {
    if payload_len > 0x00ff_ffff {
        return Err(SnappyError::InputTooLarge);
    }
    if out.len() - at < 4 {
        return Err(SnappyError::OutputTooSmall);
    }
    out[at] = chunk_type;
    out[at + 1] = (payload_len & 0xff) as u8;
    out[at + 2] = ((payload_len >> 8) & 0xff) as u8;
    out[at + 3] = ((payload_len >> 16) & 0xff) as u8;
    Ok(())
}

/// Compress `input` into the Snappy framed stream format.
///
/// The output begins with the standard 10-byte stream identifier. Input is
/// split into chunks of at most 64 KiB; each chunk is emitted as compressed
/// (type `0x00`) if that is strictly smaller than storing it uncompressed
/// (type `0x01`), with a masked CRC32C checksum. Empty input produces a valid
/// 10-byte stream containing only the stream identifier.
///
/// Returns the number of bytes written to `out`.
pub fn compress_frame(input: &[u8], out: &mut [u8]) -> Result<usize, SnappyError> {
    if out.len() < STREAM_IDENTIFIER.len() {
        return Err(SnappyError::OutputTooSmall);
    }
    out[..STREAM_IDENTIFIER.len()].copy_from_slice(&STREAM_IDENTIFIER);
    let mut op = STREAM_IDENTIFIER.len();
    let mut pos = 0usize;

    while pos < input.len() {
        let end = core::cmp::min(pos + MAX_FRAME_CHUNK, input.len());
        let chunk = &input[pos..end];
        let crc = mask_crc(crc32c(chunk));

        if out.len() - op < 8 {
            return Err(SnappyError::OutputTooSmall);
        }
        let header_pos = op;
        let payload_start = op + 8;

        match compress_block(chunk, &mut out[payload_start..]) {
            Ok(compressed_len) if compressed_len < chunk.len() => {
                write_chunk_header(out, header_pos, 0x00, 4 + compressed_len)?;
                out[header_pos + 4..header_pos + 8].copy_from_slice(&crc.to_le_bytes());
                op = payload_start + compressed_len;
            }
            Ok(_) | Err(SnappyError::OutputTooSmall) => {
                if out.len() - header_pos < 8 + chunk.len() {
                    return Err(SnappyError::OutputTooSmall);
                }
                write_chunk_header(out, header_pos, 0x01, 4 + chunk.len())?;
                out[header_pos + 4..header_pos + 8].copy_from_slice(&crc.to_le_bytes());
                out[header_pos + 8..header_pos + 8 + chunk.len()].copy_from_slice(chunk);
                op = header_pos + 8 + chunk.len();
            }
            Err(err) => return Err(err),
        }
        pos = end;
    }
    Ok(op)
}

/// Decompress a Snappy framed stream from `input` into `out`.
///
/// The first chunk must be the stream identifier. Compressed (`0x00`) and
/// uncompressed (`0x01`) chunks are checksum-verified against their masked
/// CRC32C before being accepted; padding (`0xfe`) is skipped; repeated stream
/// identifiers are accepted; unknown chunk types are rejected. Chunks larger
/// than 64 KiB uncompressed are rejected, as are truncated streams and output
/// buffers that are too small.
pub fn decompress_frame(input: &[u8], out: &mut [u8]) -> Result<usize, SnappyError> {
    let mut ip = 0usize;
    let mut op = 0usize;
    let mut seen_identifier = false;

    while ip < input.len() {
        if input.len() - ip < 4 {
            return Err(SnappyError::InputTruncated);
        }
        let chunk_type = input[ip];
        let payload_len = (input[ip + 1] as usize)
            | ((input[ip + 2] as usize) << 8)
            | ((input[ip + 3] as usize) << 16);
        ip += 4;
        if input.len() - ip < payload_len {
            return Err(SnappyError::InputTruncated);
        }
        let payload = &input[ip..ip + payload_len];
        ip += payload_len;

        if !seen_identifier {
            if chunk_type != 0xff || payload != STREAM_ID_PAYLOAD {
                return Err(SnappyError::InvalidFrame);
            }
            seen_identifier = true;
            continue;
        }

        match chunk_type {
            0xff => {
                if payload != STREAM_ID_PAYLOAD {
                    return Err(SnappyError::InvalidFrame);
                }
            }
            0xfe => {
                // Padding: ignored.
            }
            0x00 => {
                if payload.len() < 4 {
                    return Err(SnappyError::InvalidFrame);
                }
                let expected = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let body = &payload[4..];
                let mut header_pos = 0usize;
                let declared = read_varint32(body, &mut header_pos)?;
                if declared as usize > MAX_FRAME_CHUNK {
                    return Err(SnappyError::InvalidFrame);
                }
                let declared = declared as usize;
                let end = op
                    .checked_add(declared)
                    .ok_or(SnappyError::OutputTooSmall)?;
                if end > out.len() {
                    return Err(SnappyError::OutputTooSmall);
                }
                let produced = decompress_block(body, &mut out[op..end])?;
                if produced != declared {
                    return Err(SnappyError::LengthMismatch);
                }
                let actual = mask_crc(crc32c(&out[op..end]));
                if actual != expected {
                    return Err(SnappyError::CrcMismatch);
                }
                op = end;
            }
            0x01 => {
                if payload.len() < 4 {
                    return Err(SnappyError::InvalidFrame);
                }
                let expected = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let data = &payload[4..];
                if data.len() > MAX_FRAME_CHUNK {
                    return Err(SnappyError::InvalidFrame);
                }
                let end = op
                    .checked_add(data.len())
                    .ok_or(SnappyError::OutputTooSmall)?;
                if end > out.len() {
                    return Err(SnappyError::OutputTooSmall);
                }
                let actual = mask_crc(crc32c(data));
                if actual != expected {
                    return Err(SnappyError::CrcMismatch);
                }
                out[op..end].copy_from_slice(data);
                op = end;
            }
            _ => return Err(SnappyError::UnsupportedChunkType),
        }
    }

    if !seen_identifier {
        return Err(SnappyError::InvalidFrame);
    }
    Ok(op)
}
