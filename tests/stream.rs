use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ldlt_pacn::stream::{GzipDecoder, GzipEncoder, StreamError};

fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xffff_ffff;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            if c & 1 != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
    }
    c ^ 0xffff_ffff
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ldlt_pacn_stream_test_{}_{}",
        std::process::id(),
        name
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample(n: usize) -> Vec<u8> {
    let line = br#"{"repo":"lodolite","event":"commit","sha":"0123456789abcdef0123456789abcdef01234567","message":"pack it in, pack it out","ok":true}"#;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(n);
    out
}

fn stream_decode(
    gz: &[u8],
    in_chunk: usize,
    out_chunk: usize,
) -> Result<(Vec<u8>, GzipDecoder), StreamError> {
    let mut dec = GzipDecoder::new();
    let mut out = Vec::new();
    let mut ip = 0usize;
    let mut buf = vec![0u8; out_chunk.max(1)];
    loop {
        let end = (ip + in_chunk.max(1)).min(gz.len());
        let (c, w) = dec.decode(&gz[ip..end], &mut buf[..out_chunk.max(1)])?;
        ip += c;
        out.extend_from_slice(&buf[..w]);
        if c == 0 && w == 0 {
            break;
        }
    }
    dec.finish()?;
    Ok((out, dec))
}

fn stream_encode(data: &[u8], in_chunk: usize, out_chunk: usize) -> Vec<u8> {
    let mut enc = GzipEncoder::new();
    let mut out = Vec::new();
    let mut ip = 0usize;
    let mut buf = vec![0u8; out_chunk.max(1)];
    while ip < data.len() {
        let end = (ip + in_chunk.max(1)).min(data.len());
        let (c, w) = enc
            .encode(&data[ip..end], &mut buf[..out_chunk.max(1)])
            .unwrap();
        ip += c;
        out.extend_from_slice(&buf[..w]);
        assert!(
            c > 0 || w > 0 || end == data.len(),
            "encoder made no progress with input remaining"
        );
    }
    loop {
        let w = enc.finish(&mut buf[..out_chunk.max(1)]).unwrap();
        out.extend_from_slice(&buf[..w]);
        if enc.is_finished() {
            break;
        }
        assert!(w > 0, "finish made no progress and is not finished");
    }
    out
}

#[test]
fn large_roundtrip_small_chunks() {
    let data = sample(256 * 1024 + 77);
    let gz = stream_encode(&data, 13, 17);
    assert!(gz.len() > 18);
    let (back, dec) = stream_decode(&gz, 13, 17).unwrap();
    assert_eq!(back, data);
    assert_eq!(dec.members_decoded(), 1);
    assert!(dec.is_done());
    // Repetitive input should actually be compressed.
    assert!(gz.len() < data.len());
}

#[test]
fn all_small_chunk_boundary_combinations() {
    let data = sample(4096 + 11);
    for out_chunk in 1..=8 {
        let gz = stream_encode(&data, 1 + (out_chunk % 3), out_chunk);
        for in_chunk in 1..=8 {
            let (back, _) = stream_decode(&gz, in_chunk, out_chunk).unwrap();
            assert_eq!(back, data, "in={in_chunk} out={out_chunk}");
        }
    }
    // Also test empty and tiny payloads.
    for payload in [Vec::new(), b"a".to_vec(), b"abc".to_vec()] {
        let gz = stream_encode(&payload, 1, 1);
        let (back, _) = stream_decode(&gz, 1, 1).unwrap();
        assert_eq!(back, payload);
    }
}

#[test]
fn decoder_handles_stored_block() {
    let data = b"stored block payload with some bytes".repeat(10);
    let mut raw = Vec::new();
    raw.push(0x01); // BFINAL=1, BTYPE=00, padding
    let len = data.len() as u16;
    raw.extend_from_slice(&len.to_le_bytes());
    raw.extend_from_slice(&(!len).to_le_bytes());
    raw.extend_from_slice(&data);

    let mut gz = Vec::new();
    gz.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
    gz.extend_from_slice(&raw);
    gz.extend_from_slice(&crc32(&data).to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());

    let (back, _) = stream_decode(&gz, 3, 5).unwrap();
    assert_eq!(back, data);
}

#[test]
fn decoder_parses_optional_header_fields() {
    let data = sample(3000);
    let gz = stream_encode(&data, 17, 19);
    let payload_and_trailer = &gz[10..];

    let mut header = vec![0x1f, 0x8b, 8, 0x04 | 0x08 | 0x10 | 0x02, 0, 0, 0, 0, 0, 255];
    // FEXTRA: length 3 + data
    header.extend_from_slice(&3u16.to_le_bytes());
    header.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    // FNAME and FCOMMENT, NUL-terminated
    header.extend_from_slice(b"stream-test.bin\0");
    header.extend_from_slice(b"optional fields\0");
    // FHCRC (low 16 bits of CRC32 of header so far)
    let hcrc = (crc32(&header) & 0xffff) as u16;
    header.extend_from_slice(&hcrc.to_le_bytes());

    let mut full = header;
    full.extend_from_slice(payload_and_trailer);

    for (ic, oc) in [(1, 1), (3, 7), (13, 17), (64, 64)] {
        let (back, _) = stream_decode(&full, ic, oc).unwrap();
        assert_eq!(back, data, "chunks {ic}/{oc}");
    }

    // Corrupt FHCRC must be rejected.
    let mut bad = full.clone();
    let crc_pos = bad.len() - payload_and_trailer.len() - 2;
    bad[crc_pos] ^= 0x01;
    assert_eq!(
        stream_decode(&bad, 3, 5).unwrap_err(),
        StreamError::CrcMismatch
    );
}

#[test]
fn decoder_detects_crc_and_size_failures() {
    let data = sample(2048);
    let gz = stream_encode(&data, 29, 31);

    let mut bad_crc = gz.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 0x01;
    assert_eq!(
        stream_decode(&bad_crc, 11, 13).unwrap_err(),
        StreamError::CrcMismatch
    );

    let mut bad_size = gz.clone();
    let n = bad_size.len();
    bad_size[n - 1] ^= 0x01;
    assert_eq!(
        stream_decode(&bad_size, 11, 13).unwrap_err(),
        StreamError::SizeMismatch
    );

    // Truncated stream: decode succeeds partially, finish reports truncation.
    let truncated = &gz[..gz.len() - 4];
    let mut dec = GzipDecoder::new();
    let mut out = vec![0u8; data.len() + 16];
    let mut ip = 0usize;
    loop {
        let end = (ip + 13).min(truncated.len());
        let (c, _w) = dec.decode(&truncated[ip..end], &mut out).unwrap();
        ip += c;
        if c == 0 && end == truncated.len() {
            break;
        }
    }
    assert_eq!(dec.finish(), Err(StreamError::Truncated));

    let mut bad_magic = gz.clone();
    bad_magic[0] = 0;
    assert_eq!(
        stream_decode(&bad_magic, 5, 5).unwrap_err(),
        StreamError::BadFormat
    );
}

#[test]
fn decoder_handles_multi_member_stream() {
    let a = b"first member data\n".repeat(50);
    let b = sample(1000);
    let mut gz = stream_encode(&a, 7, 11);
    gz.extend_from_slice(&stream_encode(&b, 5, 13));
    let (back, dec) = stream_decode(&gz, 3, 7).unwrap();
    let mut expected = a.clone();
    expected.extend_from_slice(&b);
    assert_eq!(back, expected);
    assert_eq!(dec.members_decoded(), 2);
}

#[test]
fn system_gzip_interop() {
    let dir = temp_dir("interop");
    for data in [Vec::new(), b"hello gzip\n".to_vec(), sample(256 * 1024 + 3)] {
        // Our stream encoder -> system gzip decoder.
        let ours = stream_encode(&data, 13, 17);
        let ours_path = dir.join("ours.gz");
        fs::write(&ours_path, &ours).unwrap();
        let test = Command::new("gzip")
            .arg("-t")
            .arg(&ours_path)
            .output()
            .unwrap();
        assert!(
            test.status.success(),
            "gzip -t rejected our stream: {}",
            String::from_utf8_lossy(&test.stderr)
        );
        let decoded = Command::new("gzip")
            .arg("-dc")
            .arg(&ours_path)
            .output()
            .unwrap();
        assert!(decoded.status.success());
        assert_eq!(decoded.stdout, data);

        // System gzip encoder -> our stream decoder.
        let in_path = dir.join("input.bin");
        fs::write(&in_path, &data).unwrap();
        let system = Command::new("gzip")
            .args(["-9", "-n", "-c"])
            .arg(&in_path)
            .output()
            .unwrap();
        assert!(system.status.success());
        let (back, _) = stream_decode(&system.stdout, 13, 17).unwrap();
        assert_eq!(back, data);
    }
}
