use ldlt_pacn::snappy::{
    compress_block, compress_frame, crc32c, decompress_block, decompress_frame, mask_crc,
    SnappyError, MAX_FRAME_CHUNK,
};

const STREAM_ID: [u8; 10] = [0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];

fn jsonl_sample(len: usize) -> Vec<u8> {
    let line = br#"{"repo":"lodolite","event":"commit","sha":"0123456789abcdef0123456789abcdef01234567","message":"pack it in, pack it out","ok":true}"#;
    let mut out = Vec::with_capacity(len + line.len());
    while out.len() < len {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(len);
    out
}

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state & 0xff) as u8);
    }
    out
}

fn copy2_block(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len() + data.len() / 6 + 64];
    let n = compress_block(data, &mut out).unwrap();
    out.truncate(n);
    out
}

fn push_varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
        }
        out.push(b);
        if value == 0 {
            break;
        }
    }
}

/// Independent literal-only raw block builder used to exercise decoder literal
/// length boundaries (60, 61, 256, 257, 65536, 65537, ...).
fn literal_only_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint(&mut out, data.len() as u32);
    let len = data.len();
    if len == 0 {
        return out;
    }
    if len <= 60 {
        out.push(((len - 1) as u8) << 2);
    } else {
        let enc = (len - 1) as u32;
        let bytes = if enc < (1 << 8) {
            1
        } else if enc < (1 << 16) {
            2
        } else if enc < (1 << 24) {
            3
        } else {
            4
        };
        out.push(((59 + bytes) as u8) << 2);
        for i in 0..bytes {
            out.push(((enc >> (8 * i)) & 0xff) as u8);
        }
    }
    out.extend_from_slice(data);
    out
}

#[test]
fn known_raw_block_vectors() {
    // "hello" -> varint 5, literal tag (5-1)<<2 = 0x10, "hello".
    let mut out = [0u8; 32];
    let n = compress_block(b"hello", &mut out).unwrap();
    assert_eq!(&out[..n], &[0x05, 0x10, b'h', b'e', b'l', b'l', b'o']);
    let mut back = [0u8; 5];
    assert_eq!(decompress_block(&out[..n], &mut back).unwrap(), 5);
    assert_eq!(&back, b"hello");

    // "aaaaaaaaaa" -> literal "a", then copy-1 offset 1 length 9.
    let n = compress_block(b"aaaaaaaaaa", &mut out).unwrap();
    assert_eq!(&out[..n], &[0x0a, 0x00, b'a', 0x15, 0x01]);
    let mut back = [0u8; 10];
    assert_eq!(decompress_block(&out[..n], &mut back).unwrap(), 10);
    assert_eq!(&back, b"aaaaaaaaaa");

    // Hand-written copy-1, copy-2, and copy-4 forms all decode to "abcabcabc".
    let copy1 = [0x09, 0x08, b'a', b'b', b'c', 0x09, 0x03];
    let copy2 = [0x09, 0x08, b'a', b'b', b'c', 0x16, 0x03, 0x00];
    let copy4 = [0x09, 0x08, b'a', b'b', b'c', 0x17, 0x03, 0x00, 0x00, 0x00];
    for block in [&copy1[..], &copy2[..], &copy4[..]] {
        let mut decoded = [0u8; 9];
        let m = decompress_block(block, &mut decoded).unwrap();
        assert_eq!(m, 9);
        assert_eq!(&decoded, b"abcabcabc");
    }
}

#[test]
fn empty_and_single_byte_blocks() {
    let mut out = [0u8; 8];
    let n = compress_block(&[], &mut out).unwrap();
    assert_eq!(&out[..n], &[0x00]);
    let mut empty_out: [u8; 0] = [];
    assert_eq!(decompress_block(&[0x00], &mut empty_out).unwrap(), 0);
    assert_eq!(
        decompress_block(&[0x00], &mut out),
        Ok(0),
        "decoding empty block into non-empty out"
    );

    for byte in [0u8, b'a', 0xff] {
        let input = [byte];
        let n = compress_block(&input, &mut out).unwrap();
        assert_eq!(&out[..n], &[0x01, 0x00, byte]);
        let mut back = [0u8; 1];
        assert_eq!(decompress_block(&out[..n], &mut back).unwrap(), 1);
        assert_eq!(back[0], byte);
    }
}

#[test]
fn literal_length_boundaries() {
    // Unique 4-grams so the compressor must emit one literal.
    let linear = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect()
    };

    for len in [60usize, 61, 256, 257] {
        let data = linear(len);
        let mut out = vec![0u8; len + 64];
        let n = compress_block(&data, &mut out).unwrap();
        let mut back = vec![0u8; len];
        let m = decompress_block(&out[..n], &mut back).unwrap();
        assert_eq!(m, len);
        assert_eq!(back, data);
    }

    // Check exact literal tag prefixes for the 60/61/256/257 boundaries.
    for (len, prefix) in [
        (60usize, vec![0x3c, 0xec]),
        (61usize, vec![0x3d, 0xf0, 0x3c]),
        (256usize, vec![0x80, 0x02, 0xf0, 0xff]),
        (257usize, vec![0x81, 0x02, 0xf4, 0x00, 0x01]),
    ] {
        let data = linear(len);
        let block = copy2_block(&data);
        assert_eq!(&block[..prefix.len()], &prefix[..], "len={len}");
    }

    // Decoder extended literal forms, including independent literal-only blocks.
    for len in [60usize, 61, 256, 257, 65535, 65536, 65537] {
        let data = linear(len);
        let block = literal_only_block(&data);
        let mut back = vec![0u8; len];
        let m = decompress_block(&block, &mut back).unwrap();
        assert_eq!(m, len);
        assert_eq!(back, data);
    }
}

#[test]
fn roundtrip_sizes_and_patterns() {
    let mut inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        jsonl_sample(60),
        jsonl_sample(61),
        jsonl_sample(64),
        jsonl_sample(255),
        jsonl_sample(256),
        jsonl_sample(257),
        jsonl_sample(1024),
        jsonl_sample(65535),
        jsonl_sample(65536),
        jsonl_sample(65537),
        jsonl_sample(200_000),
        pseudo_random(1024, 0x1234_5678),
        pseudo_random(65535, 0xdead_beef),
        pseudo_random(65537, 0x0bad_f00d),
        vec![b'z'; 65535],
        vec![b'z'; 65536],
        vec![b'z'; 65537],
    ];

    // A match at offset > 255 exercises copy-2 in the encoder.
    let mut spaced = vec![0u8; 400];
    for (i, b) in spaced.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    inputs.push(spaced);

    for data in &inputs {
        let mut comp = vec![0u8; data.len() + data.len() / 6 + 128];
        let n = compress_block(data, &mut comp).unwrap();
        let mut back = vec![0u8; data.len()];
        let m = decompress_block(&comp[..n], &mut back).unwrap();
        assert_eq!(m, data.len());
        assert_eq!(&back, data);
    }

    // Repetitive JSONL-like data should compress substantially.
    let jsonl = jsonl_sample(64 * 1024);
    let compressed = copy2_block(&jsonl);
    assert!(
        compressed.len() < jsonl.len() / 4,
        "expected strong compression, got {} from {}",
        compressed.len(),
        jsonl.len()
    );
}

#[test]
fn encoder_uses_copy1_and_copy2_forms() {
    // Short offset/length uses copy-1.
    let short = b"abcabcabc";
    let block = copy2_block(short);
    assert!(block.iter().any(|&b| b & 3 == 1));

    // Longer repeats use copy-2 (offset <= 65535).
    let long = b"abcdefghij".repeat(100);
    let block = copy2_block(&long);
    assert!(block.iter().any(|&b| b & 3 == 2));
    assert_eq!(&block[..1], &[long.len() as u8]);
}

#[test]
fn decoder_error_cases() {
    let mut out = [0u8; 64];

    // Empty input / truncated varint.
    assert_eq!(
        decompress_block(&[], &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_block(&[0x80], &mut out),
        Err(SnappyError::InputTruncated)
    );

    // Malformed / overflowing varint.
    assert_eq!(
        decompress_block(&[0xff, 0xff, 0xff, 0xff, 0x10], &mut out),
        Err(SnappyError::InvalidHeader)
    );
    assert_eq!(
        decompress_block(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], &mut out),
        Err(SnappyError::InvalidHeader)
    );

    // Declared length mismatch / truncation / trailing data.
    assert_eq!(
        decompress_block(&[0x05, 0x00, b'a'], &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_block(&[0x01, 0x04, b'a', b'b'], &mut out),
        Err(SnappyError::LengthMismatch)
    );
    assert_eq!(
        decompress_block(&[0x01, 0x00, b'a', 0x00], &mut out),
        Err(SnappyError::TrailingData)
    );
    assert_eq!(
        decompress_block(&[0x05, 0x10, b'h'], &mut out),
        Err(SnappyError::InputTruncated)
    );

    // Extended literal truncated in the length bytes or the payload.
    assert_eq!(
        decompress_block(&[0x3d, 0xf0], &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_block(&[0x3d, 0xf0, 0x3c], &mut out),
        Err(SnappyError::InputTruncated)
    );
    // 4-byte extended literal length overflows the declared output length.
    assert_eq!(
        decompress_block(&[0x05, 0xfc, 0xff, 0xff, 0xff, 0xff], &mut out),
        Err(SnappyError::LengthMismatch)
    );

    // Copy offsets: zero, beyond current output, and truncated operands.
    assert_eq!(
        decompress_block(&[0x09, 0x08, b'a', b'b', b'c', 0x16, 0x00, 0x00], &mut out),
        Err(SnappyError::InvalidOffset)
    );
    assert_eq!(
        decompress_block(&[0x09, 0x08, b'a', b'b', b'c', 0x16, 0x04, 0x00], &mut out),
        Err(SnappyError::InvalidOffset)
    );
    assert_eq!(
        decompress_block(&[0x09, 0x08, b'a', b'b', b'c', 0x04], &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_block(&[0x09, 0x08, b'a', b'b', b'c', 0x16, 0x03], &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_block(
            &[0x09, 0x08, b'a', b'b', b'c', 0x17, 0x03, 0x00, 0x00],
            &mut out
        ),
        Err(SnappyError::InputTruncated)
    );
    // Copy writing past declared length.
    assert_eq!(
        decompress_block(&[0x05, 0x08, b'a', b'b', b'c', 0x16, 0x03, 0x00], &mut out),
        Err(SnappyError::LengthMismatch)
    );
}

#[test]
fn output_too_small_cases() {
    let mut no_space: [u8; 0] = [];
    assert_eq!(
        compress_block(&[], &mut no_space),
        Err(SnappyError::OutputTooSmall)
    );
    // Large literal requires the output slice to hold tag + payload.
    assert_eq!(
        compress_block(b"hello", &mut [0u8; 6]),
        Err(SnappyError::OutputTooSmall)
    );
    let mut exact = [0u8; 7];
    assert_eq!(compress_block(b"hello", &mut exact), Ok(7));

    // Decompress refuses a buffer smaller than the declared length.
    let block = copy2_block(b"hello");
    assert_eq!(
        decompress_block(&block, &mut [0u8; 4]),
        Err(SnappyError::OutputTooSmall)
    );

    // Framed encoder/decoder capacity checks.
    assert_eq!(
        compress_frame(&[], &mut [0u8; 9]),
        Err(SnappyError::OutputTooSmall)
    );
    let data = jsonl_sample(500);
    let mut frame = vec![0u8; 2048];
    let n = compress_frame(&data, &mut frame).unwrap();
    let mut too_small = vec![0u8; data.len() - 1];
    assert_eq!(
        decompress_frame(&frame[..n], &mut too_small),
        Err(SnappyError::OutputTooSmall)
    );
    assert_eq!(
        compress_frame(&data, &mut [0u8; 11]),
        Err(SnappyError::OutputTooSmall)
    );
}

#[test]
fn crc32c_known_vector_and_mask() {
    assert_eq!(crc32c(&[]), 0);
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(mask_crc(0), 0xa282_ead8);
    // Masking is reversible by construction; check rotate/add relationship.
    let crc = crc32c(b"snappy frame checksum");
    let masked = mask_crc(crc);
    assert_eq!(masked, crc.rotate_right(15).wrapping_add(0xa282_ead8));
}

#[test]
fn framed_roundtrip_sizes_and_chunk_types() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"x".to_vec(),
        jsonl_sample(64),
        jsonl_sample(65535),
        jsonl_sample(65536),
        jsonl_sample(65537),
        jsonl_sample(200_000),
        pseudo_random(64, 0x1111_2222),
        pseudo_random(65536, 0x3333_4444),
        pseudo_random(65537, 0x5555_6666),
        pseudo_random(150_000, 0x7777_8888),
    ];

    for data in &cases {
        let mut frame = vec![0u8; data.len() * 2 + 1024];
        let n = compress_frame(data, &mut frame).unwrap();
        let frame = &frame[..n];
        assert!(frame.len() >= STREAM_ID.len());
        assert_eq!(&frame[..STREAM_ID.len()], &STREAM_ID);

        let mut back = vec![0u8; data.len()];
        let m = decompress_frame(frame, &mut back).unwrap();
        assert_eq!(m, data.len());
        assert_eq!(&back, data);
    }

    // Empty input is just the stream identifier.
    let mut empty_frame = [0u8; 32];
    let n = compress_frame(&[], &mut empty_frame).unwrap();
    assert_eq!(&empty_frame[..n], &STREAM_ID);
    let mut empty_out: [u8; 0] = [];
    assert_eq!(decompress_frame(&empty_frame[..n], &mut empty_out), Ok(0));

    // Repetitive chunk is stored compressed (type 0x00); random-ish chunk is
    // stored uncompressed (type 0x01).
    let repetitive = jsonl_sample(4096);
    let mut frame = vec![0u8; 16384];
    let n = compress_frame(&repetitive, &mut frame).unwrap();
    assert_eq!(frame[10], 0x00);
    let mut back = vec![0u8; repetitive.len()];
    assert_eq!(
        decompress_frame(&frame[..n], &mut back).unwrap(),
        repetitive.len()
    );
    assert_eq!(back, repetitive);

    let random = pseudo_random(4096, 0x99aa_bbcc);
    let mut frame = vec![0u8; 16384];
    let n = compress_frame(&random, &mut frame).unwrap();
    assert_eq!(frame[10], 0x01);
    let mut back = vec![0u8; random.len()];
    assert_eq!(
        decompress_frame(&frame[..n], &mut back).unwrap(),
        random.len()
    );
    assert_eq!(back, random);
}

#[test]
fn framed_padding_and_repeated_identifier() {
    let data = b"framed stream with padding".repeat(10);
    let mut frame = vec![0u8; 4096];
    let n = compress_frame(&data, &mut frame).unwrap();
    let original = &frame[..n];

    // Insert padding and a repeated stream identifier right after the header.
    let mut altered = Vec::new();
    altered.extend_from_slice(&STREAM_ID);
    // padding chunk type 0xfe, length 3, payload [1,2,3]
    altered.extend_from_slice(&[0xfe, 0x03, 0x00, 0x00, 1, 2, 3]);
    // repeated stream identifier
    altered.extend_from_slice(&STREAM_ID);
    altered.extend_from_slice(&original[STREAM_ID.len()..]);

    let mut back = vec![0u8; data.len()];
    let m = decompress_frame(&altered, &mut back).unwrap();
    assert_eq!(m, data.len());
    assert_eq!(&back[..], &data[..]);
}

#[test]
fn framed_error_cases() {
    let mut out = [0u8; 256];

    // Missing / wrong stream identifier.
    assert_eq!(
        decompress_frame(&[], &mut out),
        Err(SnappyError::InvalidFrame)
    );
    let mut wrong_id = STREAM_ID;
    wrong_id[9] = b'Z';
    assert_eq!(
        decompress_frame(&wrong_id, &mut out),
        Err(SnappyError::InvalidFrame)
    );
    assert_eq!(
        decompress_frame(&[0x01, 0x00, 0x00, 0x00], &mut out),
        Err(SnappyError::InvalidFrame)
    );

    // Truncated chunk header, identifier payload, and chunk payload.
    let mut truncated_header = STREAM_ID.to_vec();
    truncated_header.extend_from_slice(&[0x01, 0x00]);
    assert_eq!(
        decompress_frame(&truncated_header, &mut out),
        Err(SnappyError::InputTruncated)
    );
    assert_eq!(
        decompress_frame(&[0xff, 0x06, 0x00, 0x00, b's'], &mut out),
        Err(SnappyError::InputTruncated)
    );
    let mut truncated_payload = STREAM_ID.to_vec();
    truncated_payload.extend_from_slice(&[0x01, 0x10, 0x00, 0x00, 1, 2]);
    assert_eq!(
        decompress_frame(&truncated_payload, &mut out),
        Err(SnappyError::InputTruncated)
    );

    // Unknown unskippable chunk type.
    let mut unknown = STREAM_ID.to_vec();
    unknown.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
    assert_eq!(
        decompress_frame(&unknown, &mut out),
        Err(SnappyError::UnsupportedChunkType)
    );

    // Short compressed/uncompressed payloads cannot hold a CRC.
    for ctype in [0x00u8, 0x01] {
        let mut short = STREAM_ID.to_vec();
        short.extend_from_slice(&[ctype, 0x02, 0x00, 0x00, 0xaa, 0xbb]);
        assert_eq!(
            decompress_frame(&short, &mut out),
            Err(SnappyError::InvalidFrame)
        );
    }

    // Bad CRC on an uncompressed chunk (data tampered, CRC stale).
    let mut plain = Vec::new();
    let payload = b"checksum me";
    let crc = mask_crc(crc32c(payload));
    plain.extend_from_slice(&STREAM_ID);
    plain.push(0x01);
    let len = 4 + payload.len();
    plain.extend_from_slice(&[len as u8, 0, 0]);
    plain.extend_from_slice(&crc.to_le_bytes());
    plain.extend_from_slice(payload);
    let mut back = [0u8; 32];
    assert_eq!(
        decompress_frame(&plain, &mut back).unwrap() as usize,
        payload.len()
    );
    assert_eq!(&back[..payload.len()], payload);

    let mut bad_crc = plain.clone();
    let crc_offset = STREAM_ID.len() + 4;
    bad_crc[crc_offset] ^= 0x01;
    assert_eq!(
        decompress_frame(&bad_crc, &mut back),
        Err(SnappyError::CrcMismatch)
    );

    // Bad CRC on a compressed chunk.
    let data = jsonl_sample(1024);
    let mut frame = vec![0u8; 4096];
    let n = compress_frame(&data, &mut frame).unwrap();
    assert_eq!(frame[10], 0x00);
    frame[STREAM_ID.len() + 4] ^= 0x80;
    let mut data_back = vec![0u8; data.len()];
    assert_eq!(
        decompress_frame(&frame[..n], &mut data_back),
        Err(SnappyError::CrcMismatch)
    );

    // Uncompressed chunk larger than 64 KiB is rejected.
    let oversized = MAX_FRAME_CHUNK + 1;
    let mut too_big = Vec::new();
    too_big.extend_from_slice(&STREAM_ID);
    too_big.push(0x01);
    let payload_len = 4 + oversized;
    too_big.extend_from_slice(&[
        (payload_len & 0xff) as u8,
        ((payload_len >> 8) & 0xff) as u8,
        ((payload_len >> 16) & 0xff) as u8,
    ]);
    too_big.extend_from_slice(&0u32.to_le_bytes());
    too_big.resize(too_big.len() + oversized, 0);
    let mut big_out = vec![0u8; oversized];
    assert_eq!(
        decompress_frame(&too_big, &mut big_out),
        Err(SnappyError::InvalidFrame)
    );

    // Compressed chunk declaring more than 64 KiB uncompressed is rejected.
    let mut too_big_compressed = Vec::new();
    too_big_compressed.extend_from_slice(&STREAM_ID);
    let mut body = Vec::new();
    push_varint(&mut body, (MAX_FRAME_CHUNK + 1) as u32);
    let payload_len = 4 + body.len();
    too_big_compressed.push(0x00);
    too_big_compressed.extend_from_slice(&[
        payload_len as u8,
        ((payload_len >> 8) & 0xff) as u8,
        ((payload_len >> 16) & 0xff) as u8,
    ]);
    too_big_compressed.extend_from_slice(&0u32.to_le_bytes());
    too_big_compressed.extend_from_slice(&body);
    assert_eq!(
        decompress_frame(&too_big_compressed, &mut big_out),
        Err(SnappyError::InvalidFrame)
    );
}
