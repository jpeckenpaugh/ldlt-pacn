//! RFC 1952 GZIP container support on top of the raw DEFLATE codec.
//!
//! - [`read_gzip`] expands one or more concatenated gzip members, parsing
//!   optional header fields and verifying per-member CRC32 and ISIZE.
//! - [`compress_gzip`] deflates with the dynamic-Huffman encoder and wraps the
//!   stream in a deterministic gzip header/trailer.
//! - [`write_gzip`] wraps an already-produced raw DEFLATE stream.
//!
//! All routines are allocation-free and operate on caller-provided buffers.

use crate::deflate::{DeflateCompressor, SearchConfig};
use crate::inflate::{inflate_raw_with_consumed, InflateError};
use crate::zip::Crc32;

/// Gzip magic bytes (`ID1`, `ID2`).
pub const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
/// Minimum gzip header size (without optional fields).
pub const GZIP_HEADER_LEN: usize = 10;
/// Gzip trailer size (`CRC32` + `ISIZE`).
pub const GZIP_TRAILER_LEN: usize = 8;

const FLG_FHCRC: u8 = 0x02;
const FLG_FEXTRA: u8 = 0x04;
const FLG_FNAME: u8 = 0x08;
const FLG_FCOMMENT: u8 = 0x10;

/// Gzip container errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipError {
    /// Not a valid gzip header/stream, or truncated metadata.
    BadFormat,
    /// Compression method other than DEFLATE (8), or reserved flags set.
    Unsupported,
    /// Caller-provided output buffer was too small.
    OutputFull,
    /// Embedded raw DEFLATE stream was invalid or truncated.
    Inflate,
    /// CRC32 did not match the member trailer.
    CrcMismatch,
    /// Uncompressed length did not match the member trailer's ISIZE.
    SizeMismatch,
    /// Non-gzip bytes followed a completed gzip member.
    TrailingData,
}

impl From<InflateError> for GzipError {
    fn from(e: InflateError) -> Self {
        match e {
            InflateError::OutputFull => GzipError::OutputFull,
            _ => GzipError::Inflate,
        }
    }
}

fn from_core(e: crate::Error) -> GzipError {
    match e {
        crate::Error::OutputFull => GzipError::OutputFull,
        _ => GzipError::Inflate,
    }
}

fn get_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let bytes = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn get_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let bytes = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn put_u32_le(out: &mut [u8], pos: usize, v: u32) {
    let b = v.to_le_bytes();
    out[pos..pos + 4].copy_from_slice(&b);
}

/// Returns true when `input` starts with the gzip magic bytes.
pub fn is_gzip(input: &[u8]) -> bool {
    input.len() >= 2 && input[0] == GZIP_MAGIC[0] && input[1] == GZIP_MAGIC[1]
}

/// Length of the gzip member header at the start of `input`.
///
/// Handles all optional RFC 1952 fields (`FEXTRA`, `FNAME`, `FCOMMENT`,
/// `FHCRC`) and validates the header CRC when present. The returned offset is
/// the first byte of the raw DEFLATE payload.
pub fn header_len(input: &[u8]) -> Result<usize, GzipError> {
    if input.len() < GZIP_HEADER_LEN {
        return Err(GzipError::BadFormat);
    }
    if input[0] != GZIP_MAGIC[0] || input[1] != GZIP_MAGIC[1] {
        return Err(GzipError::BadFormat);
    }
    if input[2] != 8 {
        return Err(GzipError::Unsupported);
    }
    let flg = input[3];
    if flg & 0xE0 != 0 {
        return Err(GzipError::BadFormat);
    }
    let mut p = GZIP_HEADER_LEN;

    if flg & FLG_FEXTRA != 0 {
        let xlen = get_u16_le(input, p).ok_or(GzipError::BadFormat)? as usize;
        p += 2;
        if p + xlen > input.len() {
            return Err(GzipError::BadFormat);
        }
        p += xlen;
    }
    if flg & FLG_FNAME != 0 {
        while p < input.len() && input[p] != 0 {
            p += 1;
        }
        if p >= input.len() {
            return Err(GzipError::BadFormat);
        }
        p += 1;
    }
    if flg & FLG_FCOMMENT != 0 {
        while p < input.len() && input[p] != 0 {
            p += 1;
        }
        if p >= input.len() {
            return Err(GzipError::BadFormat);
        }
        p += 1;
    }
    if flg & FLG_FHCRC != 0 {
        let expected = get_u16_le(input, p).ok_or(GzipError::BadFormat)?;
        let actual = (Crc32::new().checksum(&input[..p]) & 0xffff) as u16;
        if actual != expected {
            return Err(GzipError::CrcMismatch);
        }
        p += 2;
    }
    Ok(p)
}

/// Write a gzip member around an already-compressed raw DEFLATE payload.
///
/// The header is deterministic: no optional fields, `MTIME=0`, `XFL=0`,
/// `OS=255` (unknown). `crc` must be the CRC32 of `uncompressed`.
pub fn write_gzip(
    out: &mut [u8],
    uncompressed: &[u8],
    deflated: &[u8],
    crc: u32,
) -> Result<usize, GzipError> {
    let total = GZIP_HEADER_LEN + deflated.len() + GZIP_TRAILER_LEN;
    if out.len() < total {
        return Err(GzipError::OutputFull);
    }
    out[0] = GZIP_MAGIC[0];
    out[1] = GZIP_MAGIC[1];
    out[2] = 8; // CM = deflate
    out[3] = 0; // FLG
    out[4..8].copy_from_slice(&0u32.to_le_bytes()); // MTIME
    out[8] = 0; // XFL
    out[9] = 255; // OS unknown
    out[10..10 + deflated.len()].copy_from_slice(deflated);
    let p = 10 + deflated.len();
    put_u32_le(out, p, crc);
    put_u32_le(out, p + 4, uncompressed.len() as u32);
    Ok(total)
}

/// Compress `input` to a single gzip member.
///
/// `scratch` receives the intermediate raw DEFLATE stream and must be large
/// enough for the deflate encoder (for incompressible input, at least
/// `input.len() + input.len() / 8 + 1024` bytes is a safe bound).
pub fn compress_gzip(
    input: &[u8],
    out: &mut [u8],
    scratch: &mut [u8],
    cfg: SearchConfig,
) -> Result<usize, GzipError> {
    let mut compressor = DeflateCompressor::new();
    let n = compressor
        .compress_raw_deflate_dynamic_with_config(input, scratch, cfg)
        .map_err(from_core)?;
    let crc = Crc32::new().checksum(input);
    write_gzip(out, input, &scratch[..n], crc)
}

/// Expand a gzip stream (one or more concatenated members) into `out`.
///
/// Returns the number of uncompressed bytes written. Per-member CRC32 and
/// ISIZE are verified before success is returned.
pub fn read_gzip(input: &[u8], out: &mut [u8]) -> Result<usize, GzipError> {
    if input.is_empty() {
        return Err(GzipError::BadFormat);
    }
    let crc32 = Crc32::new();
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut members = 0usize;

    while in_pos < input.len() {
        if !is_gzip(&input[in_pos..]) {
            return if members == 0 {
                Err(GzipError::BadFormat)
            } else {
                Err(GzipError::TrailingData)
            };
        }
        let hlen = header_len(&input[in_pos..])?;
        let data_start = in_pos + hlen;
        if data_start >= input.len() {
            return Err(GzipError::BadFormat);
        }
        let member_out_start = out_pos;
        let (written, consumed) =
            inflate_raw_with_consumed(&input[data_start..], &mut out[out_pos..])?;
        out_pos += written;
        let trailer_start = data_start
            .checked_add(consumed)
            .ok_or(GzipError::BadFormat)?;
        let trailer_end = trailer_start
            .checked_add(GZIP_TRAILER_LEN)
            .ok_or(GzipError::BadFormat)?;
        if trailer_end > input.len() {
            return Err(GzipError::BadFormat);
        }
        let expected_crc = get_u32_le(input, trailer_start).ok_or(GzipError::BadFormat)?;
        let expected_isize = get_u32_le(input, trailer_start + 4).ok_or(GzipError::BadFormat)?;
        let member_len = out_pos - member_out_start;
        let actual_crc = crc32.checksum(&out[member_out_start..out_pos]);
        if actual_crc != expected_crc {
            return Err(GzipError::CrcMismatch);
        }
        if (member_len as u32) != expected_isize {
            return Err(GzipError::SizeMismatch);
        }
        in_pos = trailer_end;
        members += 1;
    }

    Ok(out_pos)
}

/// ISIZE hint from the final 4 bytes of a gzip stream.
///
/// For a single-member file this is the uncompressed size modulo 2^32. For a
/// multi-member file it describes only the last member.
pub fn isize_hint(input: &[u8]) -> Option<u32> {
    if input.len() < GZIP_HEADER_LEN + GZIP_TRAILER_LEN {
        return None;
    }
    get_u32_le(input, input.len() - 4)
}
