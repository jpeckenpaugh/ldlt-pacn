use ldlt_pacn::deflate::{DeflateCompressor, SearchConfig};
use ldlt_pacn::zlib::{
    adler32, compress_zlib, read_zlib, validate_header, write_zlib, Adler32, ZlibError,
};

fn from_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    assert!(bytes.len() % 2 == 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn jsonl_sample(n: usize) -> Vec<u8> {
    let line = br#"{"repo":"lodolite","event":"commit","sha":"0123456789abcdef0123456789abcdef01234567","message":"pack it in, pack it out","ok":true}"#;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(n);
    out
}

fn pseudo_random(n: usize) -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn compress(input: &[u8], cfg: SearchConfig) -> Vec<u8> {
    let mut scratch = vec![0u8; input.len() + input.len() / 8 + 4096];
    let mut out = vec![0u8; scratch.len() + 64];
    let n = compress_zlib(input, &mut out, &mut scratch, cfg).unwrap();
    out.truncate(n);
    out
}

fn read(input: &[u8], capacity: usize) -> Result<(usize, Vec<u8>), ZlibError> {
    let mut out = vec![0u8; capacity];
    let n = read_zlib(input, &mut out)?;
    out.truncate(n);
    Ok((n, out))
}

#[test]
fn adler32_known_vectors() {
    assert_eq!(adler32(b""), 1);
    assert_eq!(adler32(b"hello"), 0x062c_0215);
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);

    let data = jsonl_sample(10_000);
    let mut state = Adler32::new();
    for chunk in data.chunks(311) {
        state.update(chunk);
    }
    assert_eq!(state.finish(), adler32(&data));
}

#[test]
fn decodes_known_zlib_vectors() {
    let vectors: &[(&str, &[u8])] = &[
        ("78da030000000001", b""),
        ("78dacb48cdc9c90700062c0215", b"hello"),
        (
            "78daab564a54b232ace5aa46a30150670637",
            b"{\"a\":1}\n{\"a\":1}\n{\"a\":1}\n",
        ),
        ("78da0bcfccce2c484dc94c040011e60398", b"Wikipedia"),
        ("7801010500faff68656c6c6f062c0215", b"hello"),
    ];
    for (hex, expected) in vectors {
        let stream = from_hex(hex);
        let (n, decoded) = read(&stream, expected.len() + 32).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(decoded, *expected);
    }
}

#[test]
fn roundtrips_empty_repetitive_and_incompressible() {
    let cases = [
        Vec::new(),
        b"x".to_vec(),
        jsonl_sample(48 * 1024),
        pseudo_random(16 * 1024),
    ];
    for (idx, data) in cases.iter().enumerate() {
        for cfg in [SearchConfig::fast(), SearchConfig::balanced()] {
            let stream = compress(data, cfg);
            assert_eq!(&stream[..2], &[0x78, 0x9c]);
            assert_eq!(validate_header([stream[0], stream[1]]), Ok(()));

            let (n, decoded) = read(&stream, data.len() + 64).unwrap();
            assert_eq!(n, data.len(), "case {idx} len");
            assert_eq!(&decoded, data, "case {idx} data");
        }
    }
}

#[test]
fn compress_zlib_is_deterministic() {
    let data = jsonl_sample(20_000);
    let a = compress(&data, SearchConfig::fast());
    let b = compress(&data, SearchConfig::fast());
    assert_eq!(a, b);
}

#[test]
fn write_zlib_wraps_raw_deflate() {
    let data = b"wrapped raw deflate payload\n".repeat(12);
    let mut compressor = DeflateCompressor::new();
    let mut deflated = vec![0u8; data.len() * 2 + 1024];
    let dn = compressor
        .compress_raw_deflate_fixed(&data, &mut deflated)
        .unwrap();
    deflated.truncate(dn);

    let expected_adler = adler32(&data);
    let mut wrapped = vec![0u8; 2 + deflated.len() + 4];
    let n = write_zlib(&mut wrapped, &data, &deflated, expected_adler).unwrap();
    assert_eq!(n, wrapped.len());
    assert_eq!(&wrapped[..2], &[0x78, 0x9c]);
    assert_eq!(&wrapped[wrapped.len() - 4..], &expected_adler.to_be_bytes());

    let (rn, decoded) = read(&wrapped, data.len() + 8).unwrap();
    assert_eq!(rn, data.len());
    assert_eq!(decoded, data);

    // A mismatching trailer adler must be rejected on read.
    let mut bad = wrapped.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(read(&bad, data.len() + 8), Err(ZlibError::ChecksumMismatch));
}

#[test]
fn rejects_bad_headers() {
    let valid = compress(b"hello header", SearchConfig::fast());

    // Too short to hold a header.
    assert_eq!(read(&[], 16), Err(ZlibError::BadFormat));
    assert_eq!(read(&[0x78], 16), Err(ZlibError::BadFormat));

    // Header checksum not divisible by 31.
    let mut bad_check = valid.clone();
    bad_check[1] ^= 0x01;
    assert_eq!(read(&bad_check, 64), Err(ZlibError::BadFormat));

    // CM != 8 with a valid FCHECK.
    let mut bad_cm = valid.clone();
    bad_cm[0] = 0x77;
    bad_cm[1] = 0x09;
    assert_eq!(read(&bad_cm, 64), Err(ZlibError::Unsupported));

    // CINFO > 7 with a valid FCHECK.
    let mut bad_cinfo = valid.clone();
    bad_cinfo[0] = 0x88;
    bad_cinfo[1] = 0x1c;
    assert_eq!(read(&bad_cinfo, 64), Err(ZlibError::BadFormat));

    // Preset dictionary flag set with a valid FCHECK.
    let mut fdict = valid.clone();
    fdict[1] = 0x3f;
    assert_eq!(validate_header([0x78, 0x3f]), Err(ZlibError::Unsupported));
    assert_eq!(read(&fdict, 64), Err(ZlibError::Unsupported));
}

#[test]
fn rejects_corrupt_payload_and_trailer() {
    let data = jsonl_sample(512);
    let valid = compress(&data, SearchConfig::fast());

    // Invalid DEFLATE block type after a valid header.
    let garbage = from_hex("789cffffffffff00000000");
    assert_eq!(read(&garbage, 64), Err(ZlibError::Inflate));

    // Corrupt the first DEFLATE payload byte; must not silently succeed.
    let mut bad_payload = valid.clone();
    bad_payload[2] ^= 0xff;
    assert!(matches!(
        read(&bad_payload, data.len() + 64),
        Err(ZlibError::Inflate) | Err(ZlibError::ChecksumMismatch)
    ));

    // Flip each trailer byte: checksum mismatch.
    for i in 0..4 {
        let mut bad_trailer = valid.clone();
        let idx = bad_trailer.len() - 4 + i;
        bad_trailer[idx] ^= 0x80;
        assert_eq!(
            read(&bad_trailer, data.len() + 64),
            Err(ZlibError::ChecksumMismatch),
            "trailer byte {i}"
        );
    }

    // Truncated trailer.
    for cut in 1..=4 {
        let truncated = &valid[..valid.len() - cut];
        assert_eq!(
            read(truncated, data.len() + 64),
            Err(ZlibError::BadFormat),
            "cut {cut}"
        );
    }

    // Trailing bytes after a valid stream are rejected.
    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"junk");
    assert_eq!(
        read(&trailing, data.len() + 64),
        Err(ZlibError::TrailingData)
    );
}

#[test]
fn output_and_scratch_too_small() {
    let data = jsonl_sample(4096);
    let valid = compress(&data, SearchConfig::fast());

    // Output buffer one byte too small.
    let mut small_out = vec![0u8; data.len() - 1];
    assert_eq!(
        read_zlib(&valid, &mut small_out),
        Err(ZlibError::OutputFull)
    );

    // Zero-length output for non-empty payload.
    let mut empty_out = [];
    assert_eq!(
        read_zlib(&valid, &mut empty_out),
        Err(ZlibError::OutputFull)
    );

    // write_zlib requires room for header + payload + trailer.
    let mut tiny = vec![0u8; valid.len() - 1];
    assert_eq!(
        write_zlib(&mut tiny, &data, &valid[2..valid.len() - 4], adler32(&data)),
        Err(ZlibError::OutputFull)
    );

    // Compression scratch too small.
    let mut scratch = [0u8; 8];
    let mut out = vec![0u8; data.len() * 2 + 4096];
    assert_eq!(
        compress_zlib(&data, &mut out, &mut scratch, SearchConfig::fast()),
        Err(ZlibError::OutputFull)
    );

    // Compression output too small (scratch is ample).
    let mut scratch = vec![0u8; data.len() + data.len() / 8 + 4096];
    let mut tiny_compressed = [0u8; 4];
    assert_eq!(
        compress_zlib(
            &data,
            &mut tiny_compressed,
            &mut scratch,
            SearchConfig::fast()
        ),
        Err(ZlibError::OutputFull)
    );
}
