//! Run-length encoding codecs.
//!
//! This module provides two deterministic, allocation-free RLE codecs that
//! operate on caller-provided buffers:
//!
//! - [`packbits_compress`] / [`packbits_decompress`]: standard PackBits
//!   (Apple RLE) semantics.
//! - [`rle_compress`] / [`rle_decompress`]: a simple byte-oriented RLE format
//!   with a high-bit packet header.
//!
//! # PackBits format
//!
//! The stream is a sequence of packets, each starting with a header byte `h`:
//!
//! - `0..=127`: copy the next `h + 1` bytes literally (1..=128 bytes).
//! - `129..=255`: repeat the next byte `257 - h` times (2..=128 bytes).
//! - `128`: no-op (ignored by the decoder).
//!
//! The encoder emits repeat packets for runs of length at least 3 (up to 128
//! bytes per packet) and literal packets of at most 128 bytes. Runs longer
//! than 128 bytes are split across multiple packets.
//!
//! # Byte-oriented RLE format
//!
//! The stream is a sequence of packets, each starting with a control byte `c`:
//!
//! - `0..=127` (`c & 0x80 == 0`): copy the next `c + 1` bytes literally
//!   (1..=128 bytes).
//! - `128..=255` (`c & 0x80 != 0`): repeat the next byte `(c & 0x7f) + 1`
//!   times (1..=128 bytes).
//!
//! The encoder uses the same run threshold (runs of at least 3 bytes) and
//! packet size limit (128 bytes) as the PackBits encoder.
//!
//! # Errors
//!
//! All functions return the number of bytes written on success. If the output
//! buffer is too small, [`RleError::OutputFull`] is returned and no silent
//! truncation occurs. If an input packet is truncated, [`RleError::BadFormat`]
//! is returned.

/// Errors produced by the RLE codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RleError {
    /// The caller-provided output buffer is too small for the encoded or
    /// decoded data.
    OutputFull,
    /// The input stream ends in the middle of a packet (truncated or
    /// malformed).
    BadFormat,
}

const MAX_PACKET: usize = 128;

/// Compress `input` into `out` using PackBits encoding.
///
/// Returns the number of bytes written to `out`. On success this is at most
/// `input.len() + input.len() / 128 + 1` (empty input produces 0 bytes).
pub fn packbits_compress(input: &[u8], out: &mut [u8]) -> Result<usize, RleError> {
    let mut inp = 0usize;
    let mut outp = 0usize;

    while inp < input.len() {
        let mut run = 1usize;
        while run < MAX_PACKET && inp + run < input.len() && input[inp + run] == input[inp] {
            run += 1;
        }

        if run >= 3 {
            if outp + 2 > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp] = (257 - run) as u8;
            out[outp + 1] = input[inp];
            outp += 2;
            inp += run;
        } else {
            let lit_start = inp;
            let mut lit_len = 0usize;
            while lit_len < MAX_PACKET && inp < input.len() {
                if inp + 2 < input.len()
                    && input[inp] == input[inp + 1]
                    && input[inp + 1] == input[inp + 2]
                {
                    break;
                }
                inp += 1;
                lit_len += 1;
            }
            if outp + 1 + lit_len > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp] = (lit_len - 1) as u8;
            out[outp + 1..outp + 1 + lit_len].copy_from_slice(&input[lit_start..inp]);
            outp += 1 + lit_len;
        }
    }

    Ok(outp)
}

/// Decompress a PackBits stream from `input` into `out`.
///
/// Returns the number of bytes written to `out`. Header byte `128` is skipped
/// as a no-op. Returns [`RleError::OutputFull`] if the decoded output would
/// exceed `out`, and [`RleError::BadFormat`] if a packet is truncated.
pub fn packbits_decompress(input: &[u8], out: &mut [u8]) -> Result<usize, RleError> {
    let mut inp = 0usize;
    let mut outp = 0usize;

    while inp < input.len() {
        let header = input[inp];
        inp += 1;
        match header {
            0..=127 => {
                let count = header as usize + 1;
                if inp + count > input.len() {
                    return Err(RleError::BadFormat);
                }
                if outp + count > out.len() {
                    return Err(RleError::OutputFull);
                }
                out[outp..outp + count].copy_from_slice(&input[inp..inp + count]);
                inp += count;
                outp += count;
            }
            128 => {}
            129..=255 => {
                let count = 257 - header as usize;
                if inp >= input.len() {
                    return Err(RleError::BadFormat);
                }
                let value = input[inp];
                inp += 1;
                if outp + count > out.len() {
                    return Err(RleError::OutputFull);
                }
                out[outp..outp + count].fill(value);
                outp += count;
            }
        }
    }

    Ok(outp)
}

/// Compress `input` into `out` using the simple byte-oriented RLE format.
///
/// Returns the number of bytes written to `out`.
pub fn rle_compress(input: &[u8], out: &mut [u8]) -> Result<usize, RleError> {
    let mut inp = 0usize;
    let mut outp = 0usize;

    while inp < input.len() {
        let mut run = 1usize;
        while run < MAX_PACKET && inp + run < input.len() && input[inp + run] == input[inp] {
            run += 1;
        }

        if run >= 3 {
            if outp + 2 > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp] = 0x80 | (run - 1) as u8;
            out[outp + 1] = input[inp];
            outp += 2;
            inp += run;
        } else {
            let lit_start = inp;
            let mut lit_len = 0usize;
            while lit_len < MAX_PACKET && inp < input.len() {
                if inp + 2 < input.len()
                    && input[inp] == input[inp + 1]
                    && input[inp + 1] == input[inp + 2]
                {
                    break;
                }
                inp += 1;
                lit_len += 1;
            }
            if outp + 1 + lit_len > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp] = (lit_len - 1) as u8;
            out[outp + 1..outp + 1 + lit_len].copy_from_slice(&input[lit_start..inp]);
            outp += 1 + lit_len;
        }
    }

    Ok(outp)
}

/// Decompress a byte-oriented RLE stream from `input` into `out`.
///
/// Returns the number of bytes written to `out`.
pub fn rle_decompress(input: &[u8], out: &mut [u8]) -> Result<usize, RleError> {
    let mut inp = 0usize;
    let mut outp = 0usize;

    while inp < input.len() {
        let control = input[inp];
        inp += 1;
        if control & 0x80 == 0 {
            let count = control as usize + 1;
            if inp + count > input.len() {
                return Err(RleError::BadFormat);
            }
            if outp + count > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp..outp + count].copy_from_slice(&input[inp..inp + count]);
            inp += count;
            outp += count;
        } else {
            let count = (control & 0x7f) as usize + 1;
            if inp >= input.len() {
                return Err(RleError::BadFormat);
            }
            let value = input[inp];
            inp += 1;
            if outp + count > out.len() {
                return Err(RleError::OutputFull);
            }
            out[outp..outp + count].fill(value);
            outp += count;
        }
    }

    Ok(outp)
}
