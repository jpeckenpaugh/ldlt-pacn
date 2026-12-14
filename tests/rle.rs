use ldlt_pacn::rle::{
    packbits_compress, packbits_decompress, rle_compress, rle_decompress, RleError,
};

fn packbits_roundtrip(data: &[u8]) {
    let mut compressed = vec![0u8; data.len() + data.len() / 128 + 8];
    let clen = packbits_compress(data, &mut compressed).expect("compress");
    compressed.truncate(clen);

    let mut out = vec![0u8; data.len() + 16];
    let dlen = packbits_decompress(&compressed, &mut out).expect("decompress");
    assert_eq!(&out[..dlen], data);
}

fn rle_roundtrip(data: &[u8]) {
    let mut compressed = vec![0u8; data.len() + data.len() / 128 + 8];
    let clen = rle_compress(data, &mut compressed).expect("compress");
    compressed.truncate(clen);

    let mut out = vec![0u8; data.len() + 16];
    let dlen = rle_decompress(&compressed, &mut out).expect("decompress");
    assert_eq!(&out[..dlen], data);
}

#[test]
fn empty_input() {
    let mut out = [0u8; 4];
    assert_eq!(packbits_compress(&[], &mut out), Ok(0));
    assert_eq!(packbits_decompress(&[], &mut out), Ok(0));
    assert_eq!(rle_compress(&[], &mut out), Ok(0));
    assert_eq!(rle_decompress(&[], &mut out), Ok(0));
    packbits_roundtrip(&[]);
    rle_roundtrip(&[]);
}

#[test]
fn single_byte() {
    let mut out = [0u8; 4];
    assert_eq!(packbits_compress(&[0xAB], &mut out), Ok(2));
    assert_eq!(&out[..2], &[0, 0xAB]);
    assert_eq!(packbits_decompress(&[0, 0xAB], &mut out), Ok(1));
    assert_eq!(out[0], 0xAB);

    assert_eq!(rle_compress(&[0xAB], &mut out), Ok(2));
    assert_eq!(&out[..2], &[0, 0xAB]);
    assert_eq!(rle_decompress(&[0, 0xAB], &mut out), Ok(1));
    assert_eq!(out[0], 0xAB);

    packbits_roundtrip(&[0x5A]);
    rle_roundtrip(&[0x5A]);
}

#[test]
fn identical_buffers() {
    let data = vec![0x77u8; 1000];
    packbits_roundtrip(&data);
    rle_roundtrip(&data);

    let mut compressed = vec![0u8; 64];
    let clen = packbits_compress(&data, &mut compressed).unwrap();
    // 1000 = 7 * 128 + 104 -> 8 repeat packets, 16 bytes total.
    assert_eq!(clen, 16);
    let mut out = vec![0u8; 1000];
    let dlen = packbits_decompress(&compressed[..clen], &mut out).unwrap();
    assert_eq!(dlen, 1000);
    assert!(out.iter().all(|&b| b == 0x77));

    let mut compressed = vec![0u8; 64];
    let clen = rle_compress(&data, &mut compressed).unwrap();
    assert_eq!(clen, 16);
    let mut out = vec![0u8; 1000];
    let dlen = rle_decompress(&compressed[..clen], &mut out).unwrap();
    assert_eq!(dlen, 1000);
    assert!(out.iter().all(|&b| b == 0x77));
}

#[test]
fn run_lengths_around_threshold() {
    for run in 1..=300usize {
        let data = vec![0x42u8; run];
        packbits_roundtrip(&data);
        rle_roundtrip(&data);
    }

    // Runs of 2 use literal encoding, runs of 3 use repeat packets.
    let mut out = [0u8; 16];
    assert_eq!(packbits_compress(&[1, 1], &mut out), Ok(3));
    assert_eq!(&out[..3], &[1, 1, 1]);
    assert_eq!(packbits_compress(&[1, 1, 1], &mut out), Ok(2));
    assert_eq!(&out[..2], &[254, 1]);

    // 129 identical bytes: 128-byte run plus one literal.
    let data = vec![9u8; 129];
    let clen = packbits_compress(&data, &mut out).unwrap();
    assert_eq!(clen, 4);
    assert_eq!(&out[..4], &[129, 9, 0, 9]);
    let mut decoded = vec![0u8; 130];
    assert_eq!(packbits_decompress(&out[..clen], &mut decoded), Ok(129));
    assert_eq!(&decoded[..129], &data[..]);
}

#[test]
fn alternating_bytes() {
    let data: Vec<u8> = (0..500)
        .map(|i| if i % 2 == 0 { 0xAA } else { 0x55 })
        .collect();
    packbits_roundtrip(&data);
    rle_roundtrip(&data);
}

#[test]
fn incompressible_data() {
    // Deterministic pseudo-random bytes with no runs of length >= 3.
    let mut state: u32 = 0x1234_5678;
    let mut data = Vec::with_capacity(1000);
    for _ in 0..1000 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
    }
    packbits_roundtrip(&data);
    rle_roundtrip(&data);

    // Ensure output encoding extends cleanly across literal packet boundaries.
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    packbits_roundtrip(&data);
    rle_roundtrip(&data);
}

#[test]
fn roundtrip_many_sizes_and_patterns() {
    for size in 0..=600usize {
        let all_same = vec![0xE3u8; size];
        packbits_roundtrip(&all_same);
        rle_roundtrip(&all_same);

        let alternating: Vec<u8> = (0..size)
            .map(|i| if i % 2 == 0 { 0 } else { 0xFF })
            .collect();
        packbits_roundtrip(&alternating);
        rle_roundtrip(&alternating);

        let ramp: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        packbits_roundtrip(&ramp);
        rle_roundtrip(&ramp);

        let mixed: Vec<u8> = (0..size)
            .map(|i| {
                if i % 37 < 20 {
                    (i / 37) as u8
                } else {
                    (i * 7) as u8
                }
            })
            .collect();
        packbits_roundtrip(&mixed);
        rle_roundtrip(&mixed);
    }
}

#[test]
fn packbits_decoder_semantics() {
    let mut out = [0u8; 64];
    // Literal packet.
    assert_eq!(packbits_decompress(&[2, b'a', b'b', b'c'], &mut out), Ok(3));
    assert_eq!(&out[..3], b"abc");

    // Repeat packet: 257 - 254 = 3 copies.
    assert_eq!(packbits_decompress(&[254, b'x'], &mut out), Ok(3));
    assert_eq!(&out[..3], b"xxx");

    // 128 is a no-op and can appear anywhere.
    assert_eq!(
        packbits_decompress(&[128, 0, b'q', 128, 255, b'z', 128], &mut out),
        Ok(3)
    );
    assert_eq!(&out[..3], b"qzz");

    // Maximum length packets.
    let literal: Vec<u8> = core::iter::once(127).chain(0..128).collect();
    assert_eq!(
        packbits_decompress(&literal, &mut out),
        Err(RleError::OutputFull)
    );
    let mut big = [0u8; 128];
    assert_eq!(packbits_decompress(&literal, &mut big), Ok(128));
    assert_eq!(&big[..], &(0..128).collect::<Vec<u8>>()[..]);

    let mut big = [0u8; 128];
    assert_eq!(packbits_decompress(&[129, 7], &mut big), Ok(128));
    assert!(big.iter().all(|&b| b == 7));
}

#[test]
fn malformed_and_truncated_input() {
    let mut out = [0u8; 64];

    // Literal packet claims more bytes than remain.
    assert_eq!(
        packbits_decompress(&[3, 1, 2], &mut out),
        Err(RleError::BadFormat)
    );
    assert_eq!(
        packbits_decompress(&[127], &mut out),
        Err(RleError::BadFormat)
    );
    // Repeat packet without its value byte.
    assert_eq!(
        packbits_decompress(&[129], &mut out),
        Err(RleError::BadFormat)
    );
    assert_eq!(
        packbits_decompress(&[255], &mut out),
        Err(RleError::BadFormat)
    );

    assert_eq!(
        rle_decompress(&[3, 1, 2], &mut out),
        Err(RleError::BadFormat)
    );
    assert_eq!(rle_decompress(&[127], &mut out), Err(RleError::BadFormat));
    assert_eq!(rle_decompress(&[0x80], &mut out), Err(RleError::BadFormat));
    assert_eq!(rle_decompress(&[0xFF], &mut out), Err(RleError::BadFormat));
}

#[test]
fn output_too_small_no_silent_truncation() {
    let data = vec![0x11u8; 300];
    // Compressed is 6 bytes (three repeat packets); require exact buffer.
    let mut compressed = [0u8; 6];
    let clen = packbits_compress(&data, &mut compressed).unwrap();
    assert_eq!(clen, 6);

    for cap in 0..6usize {
        let mut small = [0u8; 6];
        assert_eq!(
            packbits_compress(&data, &mut small[..cap]),
            Err(RleError::OutputFull)
        );
    }
    for cap in 0..300usize {
        let mut small = vec![0u8; cap];
        assert_eq!(
            packbits_decompress(&compressed[..clen], &mut small),
            Err(RleError::OutputFull)
        );
    }

    let mut compressed = [0u8; 6];
    let clen = rle_compress(&data, &mut compressed).unwrap();
    assert_eq!(clen, 6);
    for cap in 0..6usize {
        let mut small = [0u8; 6];
        assert_eq!(
            rle_compress(&data, &mut small[..cap]),
            Err(RleError::OutputFull)
        );
    }
    for cap in 0..300usize {
        let mut small = vec![0u8; cap];
        assert_eq!(
            rle_decompress(&compressed[..clen], &mut small),
            Err(RleError::OutputFull)
        );
    }

    // Literal-heavy data must also fail cleanly on undersized output.
    let data: Vec<u8> = (0..300).map(|i| (i % 256) as u8).collect();
    let mut compressed = vec![0u8; 400];
    let clen = packbits_compress(&data, &mut compressed).unwrap();
    for cap in [0usize, 1, 2, 3, 10, 100, 299] {
        let mut small = vec![0u8; cap];
        assert_eq!(
            packbits_decompress(&compressed[..clen], &mut small),
            Err(RleError::OutputFull)
        );
    }

    let mut compressed = vec![0u8; 400];
    let clen = rle_compress(&data, &mut compressed).unwrap();
    for cap in [0usize, 1, 2, 3, 10, 100, 299] {
        let mut small = vec![0u8; cap];
        assert_eq!(
            rle_decompress(&compressed[..clen], &mut small),
            Err(RleError::OutputFull)
        );
    }
}
