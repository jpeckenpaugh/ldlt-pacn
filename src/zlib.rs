//! RFC 1950 zlib container support on top of the raw DEFLATE codec.
//!
//! A zlib stream consists of:
//!
//! - a 2-byte header (`CMF`, `FLG`) whose big-endian 16-bit value is a
//!   multiple of 31, with compression method `CM = 8` (DEFLATE) and window
//!   size `CINFO <= 7` (at most a 32 KiB window),
//! - a raw RFC 1951 DEFLATE payload,
//! - a 4-byte big-endian Adler-32 checksum of the uncompressed data.
//!
//! Preset dictionaries (`FDICT`) are not supported and are rejected as
//! [`ZlibError::Unsupported`]. Trailing bytes after a complete stream are
//! rejected as [`ZlibError::TrailingData`].
//!
//! - [`adler32`] / [`Adler32`]: checksum computation (incremental or one-shot).
//! - [`write_zlib`]: wrap an already-produced raw DEFLATE stream.
//! - [`compress_zlib`]: deflate with [`SearchConfig`] and wrap the result.
//! - [`read_zlib`]: validate the header, inflate, and verify the checksum.
//!
//! All routines are allocation-free, deterministic, and operate on
//! caller-provided buffers.

use crate::deflate::{DeflateCompressor, SearchConfig};
use crate::inflate::{inflate_raw_with_consumed, InflateError};

/// Size of the zlib header in bytes.
pub const ZLIB_HEADER_LEN: usize = 2;
/// Size of the zlib Adler-32 trailer in bytes.
pub const ZLIB_TRAILER_LEN: usize = 4;
/// Deterministic CMF byte emitted by [`write_zlib`] / [`compress_zlib`]:
/// `CM = 8` (DEFLATE), `CINFO = 7` (32 KiB window).
pub const ZLIB_DEFAULT_CMF: u8 = 0x78;
/// Deterministic FLG byte emitted by [`write_zlib`] / [`compress_zlib`]:
/// `FLEVEL = 2`, `FDICT = 0`, `FCHECK` chosen so the header is divisible by 31.
pub const ZLIB_DEFAULT_FLG: u8 = 0x9c;

const ADLER_BASE: u32 = 65521;
const ADLER_NMAX: usize = 5552;
const FLG_FDICT: u8 = 0x20;

/// Errors produced by the zlib codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZlibError {
    /// Malformed or truncated header/trailer, or invalid header parameters.
    BadFormat,
    /// Compression method other than DEFLATE (`CM != 8`) or preset
    /// dictionary requested (`FDICT`).
    Unsupported,
    /// Caller-provided output buffer (or scratch buffer for compression) was
    /// too small.
    OutputFull,
    /// Embedded raw DEFLATE payload was invalid or truncated.
    Inflate,
    /// Adler-32 of the uncompressed data did not match the trailer.
    ChecksumMismatch,
    /// Extra bytes followed a complete zlib stream.
    TrailingData,
}

impl From<InflateError> for ZlibError {
    fn from(e: InflateError) -> Self {
        match e {
            InflateError::OutputFull => ZlibError::OutputFull,
            _ => ZlibError::Inflate,
        }
    }
}

fn from_core(e: crate::Error) -> ZlibError {
    match e {
        crate::Error::OutputFull => ZlibError::OutputFull,
        _ => ZlibError::Inflate,
    }
}

/// Incremental Adler-32 checksum (RFC 1950, section 9).
///
/// Start with [`Adler32::new`], call [`Adler32::update`] zero or more times,
/// then read [`Adler32::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adler32 {
    s1: u32,
    s2: u32,
}

impl Adler32 {
    /// Initial Adler-32 state (`s1 = 1`, `s2 = 0`).
    pub const fn new() -> Self {
        Self { s1: 1, s2: 0 }
    }

    /// Feed additional bytes into the checksum.
    pub fn update(&mut self, data: &[u8]) {
        let mut s1 = self.s1;
        let mut s2 = self.s2;
        for chunk in data.chunks(ADLER_NMAX) {
            let mut i = 0usize;
            while i < chunk.len() {
                s1 += chunk[i] as u32;
                s2 += s1;
                i += 1;
            }
            s1 %= ADLER_BASE;
            s2 %= ADLER_BASE;
        }
        self.s1 = s1;
        self.s2 = s2;
    }

    /// Return the current Adler-32 checksum.
    pub const fn finish(&self) -> u32 {
        (self.s2 << 16) | self.s1
    }
}

impl Default for Adler32 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the Adler-32 checksum of `data`.
pub fn adler32(data: &[u8]) -> u32 {
    let mut state = Adler32::new();
    state.update(data);
    state.finish()
}

/// Validate a 2-byte zlib header (`CMF`, `FLG`).
///
/// Rejects headers whose big-endian value is not divisible by 31, whose
/// compression method is not DEFLATE (`CM != 8`), whose window size is out of
/// range (`CINFO > 7`), or that request a preset dictionary (`FDICT`).
pub fn validate_header(header: [u8; 2]) -> Result<(), ZlibError> {
    let cmf = header[0];
    let flg = header[1];
    let word = ((cmf as u16) << 8) | (flg as u16);
    if word % 31 != 0 {
        return Err(ZlibError::BadFormat);
    }
    if cmf & 0x0f != 8 {
        return Err(ZlibError::Unsupported);
    }
    if cmf >> 4 > 7 {
        return Err(ZlibError::BadFormat);
    }
    if flg & FLG_FDICT != 0 {
        return Err(ZlibError::Unsupported);
    }
    Ok(())
}

/// Write a zlib stream around an already-produced raw DEFLATE payload.
///
/// The header is deterministic: `CMF = 0x78`, `FLG = 0x9c` (`CM = 8`,
/// 32 KiB window, `FLEVEL = 2`, `FDICT = 0`, valid `FCHECK`). `adler` must be
/// the Adler-32 of the original uncompressed data and is written big-endian.
/// `uncompressed` is accepted for API symmetry with container writers and is
/// not otherwise inspected.
pub fn write_zlib(
    out: &mut [u8],
    uncompressed: &[u8],
    deflated: &[u8],
    adler: u32,
) -> Result<usize, ZlibError> {
    let _ = uncompressed;
    let total = ZLIB_HEADER_LEN
        .checked_add(deflated.len())
        .and_then(|n| n.checked_add(ZLIB_TRAILER_LEN))
        .ok_or(ZlibError::OutputFull)?;
    if out.len() < total {
        return Err(ZlibError::OutputFull);
    }
    out[0] = ZLIB_DEFAULT_CMF;
    out[1] = ZLIB_DEFAULT_FLG;
    let payload_end = ZLIB_HEADER_LEN + deflated.len();
    out[ZLIB_HEADER_LEN..payload_end].copy_from_slice(deflated);
    out[payload_end..payload_end + ZLIB_TRAILER_LEN].copy_from_slice(&adler.to_be_bytes());
    Ok(total)
}

/// Compress `input` into a zlib stream.
///
/// `scratch` receives the intermediate raw DEFLATE stream and must be large
/// enough for the deflate encoder (for incompressible input, at least
/// `input.len() + input.len() / 8 + 1024` bytes is a safe bound). `out` must
/// hold the 2-byte header, the deflated payload, and the 4-byte trailer.
pub fn compress_zlib(
    input: &[u8],
    out: &mut [u8],
    scratch: &mut [u8],
    cfg: SearchConfig,
) -> Result<usize, ZlibError> {
    let mut compressor = DeflateCompressor::new();
    let n = compressor
        .compress_raw_deflate_dynamic_with_config(input, scratch, cfg)
        .map_err(from_core)?;
    let adler = adler32(input);
    write_zlib(out, input, &scratch[..n], adler)
}

/// Expand a zlib stream into `out`.
///
/// Returns the number of uncompressed bytes written. The header is validated,
/// the embedded raw DEFLATE payload is inflated, trailing bytes are rejected,
/// and the big-endian Adler-32 trailer is verified against the output.
pub fn read_zlib(input: &[u8], out: &mut [u8]) -> Result<usize, ZlibError> {
    if input.len() < ZLIB_HEADER_LEN {
        return Err(ZlibError::BadFormat);
    }
    validate_header([input[0], input[1]])?;

    let payload = &input[ZLIB_HEADER_LEN..];
    let (written, consumed) = inflate_raw_with_consumed(payload, out)?;
    let trailer_start = ZLIB_HEADER_LEN
        .checked_add(consumed)
        .ok_or(ZlibError::BadFormat)?;
    let trailer_end = trailer_start
        .checked_add(ZLIB_TRAILER_LEN)
        .ok_or(ZlibError::BadFormat)?;
    if trailer_end > input.len() {
        return Err(ZlibError::BadFormat);
    }
    let expected = u32::from_be_bytes([
        input[trailer_start],
        input[trailer_start + 1],
        input[trailer_start + 2],
        input[trailer_start + 3],
    ]);
    let actual = adler32(&out[..written]);
    if actual != expected {
        return Err(ZlibError::ChecksumMismatch);
    }
    if trailer_end != input.len() {
        return Err(ZlibError::TrailingData);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler_known_values_and_incremental() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let mut state = Adler32::new();
        state.update(b"Wiki");
        state.update(b"pedia");
        assert_eq!(state.finish(), 0x11e6_0398);
        assert_eq!(adler32(b"Wikipedia"), state.finish());
    }

    #[test]
    fn adler_large_input_matches_chunked() {
        let mut data = [0u8; 12000];
        let mut i = 0usize;
        while i < data.len() {
            data[i] = (i.wrapping_mul(31) & 0xff) as u8;
            i += 1;
        }
        let mut state = Adler32::new();
        let mut start = 0usize;
        while start < data.len() {
            let end = (start + 777).min(data.len());
            state.update(&data[start..end]);
            start = end;
        }
        assert_eq!(state.finish(), adler32(&data));
    }

    #[test]
    fn header_validation() {
        assert_eq!(validate_header([0x78, 0x9c]), Ok(()));
        assert_eq!(validate_header([0x78, 0xda]), Ok(()));
        assert_eq!(validate_header([0x78, 0x9d]), Err(ZlibError::BadFormat));
        assert_eq!(validate_header([0x79, 0x9c]), Err(ZlibError::BadFormat));
        // Valid check bits but CM=7.
        let cmf = 0x77u8;
        let flg = (31 - (((cmf as u16) << 8) % 31)) as u8;
        assert_eq!(validate_header([cmf, flg]), Err(ZlibError::Unsupported));
        // CINFO=8 is out of range.
        let cmf = 0x88u8;
        let flg = (31 - (((cmf as u16) << 8) % 31)) as u8;
        assert_eq!(validate_header([cmf, flg]), Err(ZlibError::BadFormat));
        // FDICT with valid check bits.
        let cmf = 0x78u8;
        let base = 31 - ((((cmf as u16) << 8) | 0x20) % 31);
        let flg = 0x20u8 | (base as u8 & 0x1f);
        assert_eq!(validate_header([cmf, flg]), Err(ZlibError::Unsupported));
    }

    #[test]
    fn read_empty_known_vector() {
        let stream = [0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut out = [];
        assert_eq!(read_zlib(&stream, &mut out), Ok(0));
        let mut one = [0u8; 1];
        assert_eq!(read_zlib(&stream, &mut one), Ok(0));
    }

    #[test]
    fn write_zlib_checks_output_full_without_writing() {
        let mut out = [0xAAu8; 5];
        let err = write_zlib(&mut out, b"hello", &[0x03, 0x00], 0x062c_0215);
        assert_eq!(err, Err(ZlibError::OutputFull));
        assert_eq!(out, [0xAAu8; 5]);
    }
}
