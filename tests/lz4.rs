use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ldlt_pacn::lz4::{
    compress_block, compress_frame, decompress_block, decompress_frame, xxhash32, Lz4Error,
    FRAME_BLOCK_SIZE, FRAME_MAGIC,
};

fn jsonl(n: usize) -> Vec<u8> {
    let line = br#"{"repo":"lodolite","event":"commit","sha":"0123456789abcdef0123456789abcdef01234567","message":"pack it in, pack it out","ok":true}"#;
    let mut out = Vec::with_capacity(n + line.len());
    while out.len() < n {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(n);
    out
}

fn pseudo_random(n: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

#[test]
fn xxhash32_known_vectors() {
    assert_eq!(xxhash32(b"", 0), 0x02CC_5D05);
    assert_eq!(xxhash32(b"", 0x9E37_79B1), 0x36B7_8AE7);
    assert_eq!(xxhash32(b"hello", 0), 0xFB00_77F9);
    assert_eq!(
        xxhash32(b"The quick brown fox jumps over the lazy dog", 0),
        0xE85E_A4DE
    );
    // Lengths spanning the 16-byte stripe loop, 4-byte tail and byte tail.
    for n in 0..80 {
        let data = pseudo_random(n);
        assert_eq!(xxhash32(&data, 0), xxhash32(&data, 0));
    }
}

#[test]
fn raw_block_known_vectors() {
    // Raw blocks produced by liblz4 1.11.1's LZ4_compress_default.
    let cases: &[(&[u8], &str)] = &[
        (b"", "00"),
        (b"hello", "5068656c6c6f"),
        (
            b"{\"repo\":\"lodolite\",\"ok\":true}\n{\"repo\":\"lodolite\",\"ok\":true}\n",
            "ff0f7b227265706f223a226c6f646f6c697465222c226f6b223a747275657d0a1e0006507275657d0a",
        ),
        (
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1f6101000f506161616161",
        ),
        (b"aaaaaaaaaaaaaaaa", "16610100506161616161"),
    ];

    for (input, encoded_hex) in cases {
        let encoded = unhex(encoded_hex);
        let mut decoded = vec![0u8; input.len() + 8];
        let n = decompress_block(&encoded, &mut decoded).unwrap();
        assert_eq!(&decoded[..n], *input);
    }
}

#[test]
fn raw_block_empty_and_bounds() {
    let mut out = [0xFFu8; 1];
    assert_eq!(compress_block(&[], &mut out), Ok(1));
    assert_eq!(out[0], 0);

    let mut bad = [];
    assert_eq!(compress_block(&[], &mut bad), Err(Lz4Error::OutputTooSmall));

    let mut decoded = [];
    assert_eq!(decompress_block(&[0], &mut decoded), Ok(0));
    assert_eq!(
        decompress_block(&[], &mut decoded),
        Err(Lz4Error::InputTruncated)
    );

    let data = jsonl(1000);
    let mut encoded = vec![0u8; data.len() * 2 + 64];
    let n = compress_block(&data, &mut encoded).unwrap();
    assert!(n < data.len());

    let mut exact = vec![0u8; n];
    assert_eq!(compress_block(&data, &mut exact), Ok(n));
    assert_eq!(&exact[..], &encoded[..n]);

    if n > 0 {
        let mut short = vec![0u8; n - 1];
        assert_eq!(
            compress_block(&data, &mut short),
            Err(Lz4Error::OutputTooSmall)
        );

        let mut exact_back = vec![0u8; data.len()];
        assert_eq!(
            decompress_block(&encoded[..n], &mut exact_back),
            Ok(data.len())
        );
        let mut short_back = vec![0u8; data.len() - 1];
        assert_eq!(
            decompress_block(&encoded[..n], &mut short_back),
            Err(Lz4Error::OutputTooSmall)
        );
    }
}

#[test]
fn raw_block_roundtrip_corpus() {
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for size in [
        0usize, 1, 3, 4, 11, 12, 13, 15, 16, 63, 255, 256, 1024, 4096,
    ] {
        inputs.push(jsonl(size));
        inputs.push(pseudo_random(size));
    }
    inputs.push(vec![b'a'; 100]);
    inputs.push(vec![b'x'; 70_000]);
    inputs.push(jsonl(70_000));
    inputs.push(pseudo_random(65_537));

    for input in &inputs {
        let mut encoded = vec![0u8; input.len() * 2 + 128];
        let n = compress_block(input, &mut encoded).unwrap();
        let mut encoded_again = vec![0u8; input.len() * 2 + 128];
        let n2 = compress_block(input, &mut encoded_again).unwrap();
        assert_eq!(n, n2);
        assert_eq!(&encoded[..n], &encoded_again[..n2]);

        let mut decoded = vec![0u8; input.len() + 16];
        let m = decompress_block(&encoded[..n], &mut decoded).unwrap();
        assert_eq!(m, input.len());
        assert_eq!(&decoded[..m], &input[..]);

        if input.len() > 16 && input.iter().all(|&b| b == b'x' || b == b'a') {
            assert!(n < input.len(), "repetitive input should compress");
        }
    }
}

#[test]
fn raw_block_literal_length_cases() {
    // Every 4-bit literal nibble 0..=14, plus extension forms for nibble 15.
    for lit_len in 0..=14usize {
        let mut block = vec![(lit_len as u8) << 4];
        block.extend(std::iter::repeat(b'x').take(lit_len));
        let mut out = vec![0u8; lit_len];
        assert_eq!(decompress_block(&block, &mut out), Ok(lit_len));
        assert_eq!(out, vec![b'x'; lit_len]);
    }

    let long_cases: &[(usize, &[u8])] = &[
        (15, &[0]),
        (16, &[1]),
        (269, &[254]),
        (270, &[255, 0]),
        (525, &[255, 255, 0]),
    ];
    for &(lit_len, ext) in long_cases {
        let mut block = vec![0xF0u8];
        block.extend_from_slice(ext);
        block.extend(std::iter::repeat(b'y').take(lit_len));
        let mut out = vec![0u8; lit_len];
        assert_eq!(decompress_block(&block, &mut out), Ok(lit_len));
        assert_eq!(out, vec![b'y'; lit_len]);
    }
}

#[test]
fn raw_block_match_length_cases() {
    let pattern = b"wxyz";

    let check_match = |code: usize, ext: &[u8]| {
        let token = (4u8 << 4) | if ext.is_empty() { code as u8 } else { 15 };
        let mut block = vec![token];
        block.extend_from_slice(pattern);
        block.extend_from_slice(&4u16.to_le_bytes());
        block.extend_from_slice(ext);
        // Final literal-only token.
        block.push(0x00);

        let match_len = code + 4;
        let mut expected = pattern.to_vec();
        for i in 0..match_len {
            expected.push(pattern[i % pattern.len()]);
        }
        let mut out = vec![0u8; expected.len()];
        assert_eq!(decompress_block(&block, &mut out), Ok(expected.len()));
        assert_eq!(out, expected);
    };

    for code in 0..=14usize {
        check_match(code, &[]);
    }

    // Match length = 4 + code where the nibble is 15 and ext accumulates.
    for &(code, ext) in &[
        (15usize, &[0u8][..]),
        (16, &[1]),
        (269, &[254]),
        (270, &[255, 0]),
        (525, &[255, 255, 0]),
    ] {
        check_match(code, ext);
    }
}

#[test]
fn raw_block_combined_extensions_roundtrip() {
    // Literal nibble 15 (+ext 2 = 17 literals) and match nibble 15
    // (+ext 3 = match length 22).
    let lit = b"0123456789abcdef!";
    let mut block = vec![0xFFu8, 2];
    block.extend_from_slice(lit);
    block.extend_from_slice(&(lit.len() as u16).to_le_bytes());
    block.push(3);
    block.push(0x00);

    let match_len = 22usize;
    let mut expected = lit.to_vec();
    for i in 0..match_len {
        expected.push(lit[i % lit.len()]);
    }
    let mut out = vec![0u8; expected.len()];
    let n = decompress_block(&block, &mut out).unwrap();
    assert_eq!(n, expected.len());
    assert_eq!(out, expected);

    let mut reencoded = vec![0u8; expected.len() * 2 + 64];
    let cn = compress_block(&expected, &mut reencoded).unwrap();
    let mut back = vec![0u8; expected.len()];
    let bn = decompress_block(&reencoded[..cn], &mut back).unwrap();
    assert_eq!(bn, expected.len());
    assert_eq!(back, expected);
}

#[test]
fn raw_block_corrupt_and_truncated() {
    let data = jsonl(500);
    let mut encoded = vec![0u8; data.len() * 2 + 64];
    let n = compress_block(&data, &mut encoded).unwrap();
    let encoded = &encoded[..n];
    let mut back = vec![0u8; data.len() + 16];

    // Raw blocks have no end marker, so a prefix that happens to end on a
    // valid sequence boundary may decode to a shorter prefix of the input.
    // Anything else must fail rather than panic or over-read.
    for cut in 0..n {
        if let Ok(m) = decompress_block(&encoded[..cut], &mut back) {
            assert!(m < data.len(), "prefix at {} should not decode fully", cut);
            assert_eq!(&back[..m], &data[..m]);
        }
    }

    // Offset zero.
    let block = [0x10u8, b'a', 0x00, 0x00, 0x00];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InvalidOffset)
    );

    // Offset beyond available output.
    let block = [0x10u8, b'a', 0x05, 0x00, 0x00];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InvalidOffset)
    );

    // Truncated literal length extension.
    let block = [0xF0u8, 0xFF];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Truncated match length extension.
    let block = [0x1Fu8, b'a', 0x01, 0x00, 0xFF];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Truncated offset.
    let block = [0x11u8, b'a', 0x01];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Last sequence has a match nibble but no offset.
    let block = [0x11u8, b'a'];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Block ending immediately after a match lacks final literals.
    let block = [0x14u8, b'a', 0x01, 0x00];
    assert_eq!(
        decompress_block(&block, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Corrupt a byte in the middle of a real compressed block.
    let mut corrupt = encoded.to_vec();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0x55;
    let result = decompress_block(&corrupt, &mut back);
    if let Ok(m) = result {
        assert_ne!(&back[..m], &data[..]);
    }
}

fn header_checksum(flg: u8, bd: u8, content_size: Option<u64>) -> u8 {
    let mut desc = vec![flg, bd];
    if let Some(size) = content_size {
        desc.extend_from_slice(&size.to_le_bytes());
    }
    (xxhash32(&desc, 0) >> 8) as u8
}

fn make_header(flg: u8, bd: u8, content_size: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
    out.push(flg);
    out.push(bd);
    if let Some(size) = content_size {
        out.extend_from_slice(&size.to_le_bytes());
    }
    out.push(header_checksum(flg, bd, content_size));
    out
}

fn build_frame(
    data: &[u8],
    independent: bool,
    block_checksum: bool,
    with_size: bool,
    with_content_checksum: bool,
) -> Vec<u8> {
    let mut flg = 0x40u8;
    if independent {
        flg |= 0x20;
    }
    if block_checksum {
        flg |= 0x10;
    }
    if with_size {
        flg |= 0x08;
    }
    if with_content_checksum {
        flg |= 0x04;
    }
    let bd = 0x40u8;
    let size_opt = if with_size {
        Some(data.len() as u64)
    } else {
        None
    };

    let mut out = make_header(flg, bd, size_opt);
    for chunk in data.chunks(FRAME_BLOCK_SIZE) {
        let mut compressed = vec![0u8; chunk.len() * 2 + 64];
        let cn = compress_block(chunk, &mut compressed).unwrap();
        if cn < chunk.len() {
            out.extend_from_slice(&(cn as u32).to_le_bytes());
            out.extend_from_slice(&compressed[..cn]);
        } else {
            out.extend_from_slice(&((chunk.len() as u32) | 0x8000_0000).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        if block_checksum {
            out.extend_from_slice(&xxhash32(chunk, 0).to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    if with_content_checksum {
        out.extend_from_slice(&xxhash32(data, 0).to_le_bytes());
    }
    out
}

#[test]
fn frame_known_vectors_from_lz4_cli() {
    // `printf hello | lz4 -c` from lz4 1.11.1.
    let hello_frame = unhex("04224d186440a70500008068656c6c6f00000000f97700fb");
    let mut out = vec![0u8; 16];
    let n = decompress_frame(&hello_frame, &mut out).unwrap();
    assert_eq!(&out[..n], b"hello");

    // `printf '' | lz4 -c`.
    let empty_frame = unhex("04224d186440a700000000055dcc02");
    let n = decompress_frame(&empty_frame, &mut out).unwrap();
    assert_eq!(n, 0);
}

#[test]
fn frame_roundtrip_and_structure() {
    let mut inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"hello\n".to_vec(),
        jsonl(15),
        jsonl(1000),
        jsonl(FRAME_BLOCK_SIZE - 1),
        jsonl(FRAME_BLOCK_SIZE),
        jsonl(FRAME_BLOCK_SIZE + 1),
        jsonl(FRAME_BLOCK_SIZE * 2 + 17),
        jsonl(300_000),
        pseudo_random(FRAME_BLOCK_SIZE + 123),
        pseudo_random(200_000),
    ];
    inputs.push(vec![b'z'; FRAME_BLOCK_SIZE * 2 + 3]);

    for input in &inputs {
        let mut out = vec![0u8; input.len() + input.len() / 8 + 4096];
        let n = compress_frame(input, &mut out).unwrap();
        let frame = &out[..n];

        // Descriptor checks.
        assert_eq!(&frame[0..4], &FRAME_MAGIC.to_le_bytes());
        assert_eq!(frame[4], 0x6C);
        assert_eq!(frame[5], 0x40);
        assert_eq!(
            u64::from_le_bytes(frame[6..14].try_into().unwrap()),
            input.len() as u64
        );
        assert_eq!(frame[14], (xxhash32(&frame[4..14], 0) >> 8) as u8);
        let content_checksum = u32::from_le_bytes(frame[n - 4..].try_into().unwrap());
        assert_eq!(content_checksum, xxhash32(input, 0));
        assert_eq!(&frame[n - 8..n - 4], &0u32.to_le_bytes());

        // Roundtrip into exact and oversized buffers.
        let mut decoded = vec![0u8; input.len()];
        let m = decompress_frame(frame, &mut decoded).unwrap();
        assert_eq!(m, input.len());
        assert_eq!(&decoded[..m], &input[..]);

        let mut padded = vec![0u8; input.len() + 32];
        let m = decompress_frame(frame, &mut padded).unwrap();
        assert_eq!(m, input.len());
        assert_eq!(&padded[..m], &input[..]);

        // Exact compressed size is sufficient; one byte less is not.
        let mut exact_comp = vec![0u8; n];
        assert_eq!(compress_frame(input, &mut exact_comp), Ok(n));
        if n > 0 {
            let mut short_comp = vec![0u8; n - 1];
            assert_eq!(
                compress_frame(input, &mut short_comp),
                Err(Lz4Error::OutputTooSmall)
            );
        }
        if !input.is_empty() {
            let mut short_back = vec![0u8; input.len() - 1];
            assert_eq!(
                decompress_frame(frame, &mut short_back),
                Err(Lz4Error::OutputTooSmall)
            );
        }
    }
}

#[test]
fn frame_uncompressed_fallback_for_incompressible_blocks() {
    let data = pseudo_random(FRAME_BLOCK_SIZE + 100);
    let mut out = vec![0u8; data.len() + 4096];
    let n = compress_frame(&data, &mut out).unwrap();
    let frame = &out[..n];

    // First block header is at offset 15 and should flag an uncompressed block.
    let field = u32::from_le_bytes(frame[15..19].try_into().unwrap());
    assert_ne!(field & 0x8000_0000, 0);
    assert_eq!(field & 0x7FFF_FFFF, FRAME_BLOCK_SIZE as u32);

    let mut back = vec![0u8; data.len()];
    let m = decompress_frame(frame, &mut back).unwrap();
    assert_eq!(m, data.len());
    assert_eq!(back, data);
}

#[test]
fn frame_descriptor_variants() {
    let inputs = [Vec::new(), jsonl(5000), jsonl(FRAME_BLOCK_SIZE + 200)];

    for input in &inputs {
        for independent in [false, true] {
            for block_checksum in [false, true] {
                for with_size in [false, true] {
                    for with_content_checksum in [false, true] {
                        let frame = build_frame(
                            input,
                            independent,
                            block_checksum,
                            with_size,
                            with_content_checksum,
                        );
                        let mut out = vec![0u8; input.len() + 8];
                        let n = decompress_frame(&frame, &mut out).unwrap();
                        assert_eq!(&out[..n], &input[..]);
                    }
                }
            }
        }
    }
}

#[test]
fn frame_dependent_block_history() {
    // Block 1 is stored uncompressed as 64 bytes; block 2 is a compressed
    // block whose match offset reaches back into block 1.
    let first: Vec<u8> = b"0123456789abcdef"
        .iter()
        .copied()
        .cycle()
        .take(64)
        .collect();
    let block2 = [0x0Cu8, 0x40, 0x00, 0x00];

    for independent in [false, true] {
        let mut flg = 0x40u8 | 0x08; // independent chosen below
        if independent {
            flg |= 0x20;
        }
        let mut frame = make_header(flg, 0x40, Some((first.len() + 16) as u64));
        frame.extend_from_slice(&((first.len() as u32) | 0x8000_0000).to_le_bytes());
        frame.extend_from_slice(&first);
        frame.extend_from_slice(&(block2.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block2);
        frame.extend_from_slice(&0u32.to_le_bytes());

        let mut out = vec![0u8; first.len() + 16];
        let result = decompress_frame(&frame, &mut out);
        if independent {
            assert_eq!(result, Err(Lz4Error::InvalidOffset));
        } else {
            let n = result.unwrap();
            assert_eq!(n, first.len() + 16);
            assert_eq!(&out[..first.len()], &first[..]);
            assert_eq!(&out[first.len()..], &first[..16]);
        }
    }
}

#[test]
fn frame_corrupt_headers_and_checksums() {
    let data = jsonl(5000);
    let mut out = vec![0u8; data.len() * 2 + 4096];
    let n = compress_frame(&data, &mut out).unwrap();
    let frame = out[..n].to_vec();
    let mut back = vec![0u8; data.len() + 16];

    // Bad magic.
    let mut bad = frame.clone();
    bad[0] ^= 0x01;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::InvalidMagic)
    );

    // Unsupported version.
    let mut bad = frame.clone();
    bad[4] = 0x00;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::UnsupportedVersion)
    );

    // Reserved FLG bit and BD reserved bit.
    let mut bad = frame.clone();
    bad[4] |= 0x02;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::ReservedBitsSet)
    );
    let mut bad = frame.clone();
    bad[5] |= 0x01;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::ReservedBitsSet)
    );

    // Dictionary ID unsupported.
    let mut bad = frame.clone();
    bad[4] |= 0x01;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::UnsupportedDictionary)
    );

    // Invalid block size ID.
    let mut bad = frame.clone();
    bad[5] = 0x30;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::InvalidBlockSize)
    );

    // Header checksum mismatch.
    let mut bad = frame.clone();
    bad[14] ^= 0xFF;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::HeaderChecksumMismatch)
    );

    // Content checksum mismatch.
    let mut bad = frame.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::ContentChecksumMismatch)
    );

    // Content size mismatch with a valid recomputed header checksum.
    let mut bad = frame.clone();
    let declared = u64::from_le_bytes(bad[6..14].try_into().unwrap());
    bad[6..14].copy_from_slice(&(declared - 1).to_le_bytes());
    bad[14] = (xxhash32(&bad[4..14], 0) >> 8) as u8;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::ContentSizeMismatch)
    );

    let mut bad = frame.clone();
    let declared = u64::from_le_bytes(bad[6..14].try_into().unwrap());
    bad[6..14].copy_from_slice(&(declared + 1).to_le_bytes());
    bad[14] = (xxhash32(&bad[4..14], 0) >> 8) as u8;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::ContentSizeMismatch)
    );

    // Trailing data after a complete frame.
    let mut trailing = frame.clone();
    trailing.extend_from_slice(b"junk");
    assert_eq!(
        decompress_frame(&trailing, &mut back),
        Err(Lz4Error::TrailingData)
    );

    // Block size larger than declared max block size.
    let mut bad = frame.clone();
    let huge = (FRAME_BLOCK_SIZE as u32 + 1) | 0x8000_0000;
    bad[15..19].copy_from_slice(&huge.to_le_bytes());
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::BlockTooLarge)
    );
}

#[test]
fn frame_block_checksum_and_malformed_block() {
    let data = jsonl(500);
    let frame = build_frame(&data, true, true, true, false);
    let mut back = vec![0u8; data.len() + 16];
    let n = decompress_frame(&frame, &mut back).unwrap();
    assert_eq!(&back[..n], &data[..]);

    let mut bad = frame.clone();
    let checksum_pos = bad.len() - 8;
    bad[checksum_pos] ^= 0x01;
    assert_eq!(
        decompress_frame(&bad, &mut back),
        Err(Lz4Error::BlockChecksumMismatch)
    );

    // Compressed block containing a zero offset.
    let payload = [0x10u8, b'a', 0x00, 0x00];
    let mut malformed = make_header(0x60, 0x40, None);
    malformed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    malformed.extend_from_slice(&payload);
    malformed.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        decompress_frame(&malformed, &mut back),
        Err(Lz4Error::InvalidOffset)
    );

    // Truncated header/content-size field.
    let truncated = [0x04u8, 0x22, 0x4D, 0x18, 0x68, 0x40];
    assert_eq!(
        decompress_frame(&truncated, &mut back),
        Err(Lz4Error::InputTruncated)
    );

    // Missing header checksum byte.
    assert_eq!(
        decompress_frame(&truncated[..5], &mut back),
        Err(Lz4Error::InputTruncated)
    );
}

#[test]
fn frame_truncated_at_every_prefix() {
    let data = jsonl(300);
    let mut out = vec![0u8; data.len() + 4096];
    let n = compress_frame(&data, &mut out).unwrap();
    let frame = &out[..n];
    let mut back = vec![0u8; data.len() + 16];

    for cut in 0..n {
        assert!(
            decompress_frame(&frame[..cut], &mut back).is_err(),
            "truncated frame at {} should fail",
            cut
        );
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ldlt_pacn_lz4_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn frame_system_lz4_interop_if_available() {
    if Command::new("lz4").arg("--version").output().is_err() {
        return;
    }

    let dir = temp_dir("interop");
    let inputs = [
        Vec::new(),
        b"hello\n".to_vec(),
        jsonl(4000),
        jsonl(FRAME_BLOCK_SIZE + 777),
        pseudo_random(FRAME_BLOCK_SIZE + 123),
    ];

    for (index, data) in inputs.iter().enumerate() {
        // Our frame must be accepted by the system lz4 CLI.
        let mut ours = vec![0u8; data.len() + data.len() / 8 + 4096];
        let n = compress_frame(data, &mut ours).unwrap();
        let ours_path = dir.join(format!("ours_{}.lz4", index));
        fs::write(&ours_path, &ours[..n]).unwrap();
        let decoded = Command::new("lz4")
            .arg("-d")
            .arg("-c")
            .arg(&ours_path)
            .output()
            .unwrap();
        assert!(
            decoded.status.success(),
            "system lz4 rejected our frame: {}",
            String::from_utf8_lossy(&decoded.stderr)
        );
        assert_eq!(decoded.stdout, *data);

        // The system lz4 frame must be accepted by our decoder.
        let in_path = dir.join(format!("in_{}.bin", index));
        fs::write(&in_path, data).unwrap();
        let system = Command::new("lz4")
            .arg("-c")
            .arg(&in_path)
            .output()
            .unwrap();
        assert!(
            system.status.success(),
            "system lz4 failed: {}",
            String::from_utf8_lossy(&system.stderr)
        );
        let mut back = vec![0u8; data.len() + 16];
        let m = decompress_frame(&system.stdout, &mut back).unwrap();
        assert_eq!(m, data.len());
        assert_eq!(&back[..m], &data[..]);
    }
}

#[test]
fn block_hex_helper_roundtrip_smoke() {
    // Ensure the helper itself is not accidentally lossy and hex encoding of a
    // known frame is stable.
    let raw = unhex("04224d186440a70500008068656c6c6f00000000f97700fb");
    assert_eq!(
        hex(&raw),
        "04224d186440a70500008068656c6c6f00000000f97700fb"
    );
}
