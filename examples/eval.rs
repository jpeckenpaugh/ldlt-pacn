//! Basic end-to-end compression integrity evals.
//!
//! Run with:
//!   cargo run --release --example eval
//!   cargo run --release --example eval -- path/to/file1 path/to/file2
//!
//! For every fixture/file and codec, the eval compresses the payload, expands
//! it again, and requires byte-for-byte equality with the original. A
//! non-zero exit code is returned if any codec compromises the payload.

use std::env;
use std::fs;
use std::process::ExitCode;

use ldlt_pacn::deflate::SearchConfig;
use ldlt_pacn::stream::{GzipDecoder, GzipEncoder};
use ldlt_pacn::{gzip, lz4, rle, snappy, zip, zlib};

const OVERHEAD: usize = 64 * 1024;

fn main() -> ExitCode {
    let fixtures = load_fixtures();
    let mut failures = 0usize;
    let mut checks = 0usize;

    for fixture in &fixtures {
        println!("\n=== {} ({} bytes) ===", fixture.name, fixture.data.len());
        println!(
            "{:<18} {:>10} {:>8} {:>8}  {:<10} notes",
            "codec", "compressed", "ratio", "ms", "roundtrip"
        );
        for (codec, result) in run_all(&fixture.data) {
            checks += 1;
            let ok = result.is_ok();
            if !ok {
                failures += 1;
            }
            match result {
                Ok(r) => println!(
                    "{:<18} {:>10} {:>7.2}% {:>8.2}  {:<10} {}",
                    codec,
                    r.compressed,
                    (r.compressed as f64 / fixture.data.len().max(1) as f64) * 100.0,
                    r.ms,
                    "OK",
                    r.note
                ),
                Err(e) => println!(
                    "{:<18} {:>10} {:>8} {:>8}  {:<10} {}",
                    codec, "-", "-", "-", "FAIL", e
                ),
            }
        }
    }

    println!("\n{checks} codec/fixture checks, {failures} failures");
    if failures == 0 {
        println!("EVAL_OK");
        ExitCode::SUCCESS
    } else {
        println!("EVAL_FAILED");
        ExitCode::FAILURE
    }
}

struct EvalResult {
    compressed: usize,
    ms: f64,
    note: String,
}

type EvalOutcome = Result<EvalResult, String>;

fn run_all(data: &[u8]) -> Vec<(&'static str, EvalOutcome)> {
    vec![
        ("gzip", run_gzip(data)),
        ("zlib", run_zlib(data)),
        ("zip", run_zip(data)),
        ("lz4-block", run_lz4_block(data)),
        ("lz4-frame", run_lz4_frame(data)),
        ("snappy-block", run_snappy_block(data)),
        ("snappy-frame", run_snappy_frame(data)),
        ("rle-packbits", run_packbits(data)),
        ("rle-byte", run_rle(data)),
        ("stream-gzip", run_stream_gzip(data)),
        ("deflate-fixed", run_deflate_fixed(data)),
        ("deflate-dynamic", run_deflate_dynamic(data)),
    ]
}

fn elapsed_ms(t: std::time::Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn run_gzip(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut scratch = vec![0u8; data.len() * 2 + OVERHEAD];
    let mut compressed = vec![0u8; scratch.len() + 64];
    let n = gzip::compress_gzip(data, &mut compressed, &mut scratch, SearchConfig::fast())
        .map_err(|e| format!("gzip compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = gzip::read_gzip(&compressed[..n], &mut decoded)
        .map_err(|e| format!("gzip decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "gzip")?;
    if n > GZIP_TAIL + 1 {
        let mut tampered = compressed[..n].to_vec();
        let idx = tampered.len() - 8; // stored CRC32 trailer
        tampered[idx] ^= 0x01;
        let mut out = vec![0u8; data.len() + 64];
        if gzip::read_gzip(&tampered, &mut out).is_ok() {
            return Err("gzip accepted a tampered CRC32 trailer".into());
        }
    }
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal + checksum".into(),
    })
}

const GZIP_TAIL: usize = 18;

fn run_zlib(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut scratch = vec![0u8; data.len() * 2 + OVERHEAD];
    let mut compressed = vec![0u8; scratch.len() + 64];
    let n = zlib::compress_zlib(data, &mut compressed, &mut scratch, SearchConfig::fast())
        .map_err(|e| format!("zlib compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = zlib::read_zlib(&compressed[..n], &mut decoded)
        .map_err(|e| format!("zlib decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "zlib")?;
    if n > 6 {
        let mut tampered = compressed[..n].to_vec();
        let idx = tampered.len() - 4; // stored Adler-32 trailer
        tampered[idx] ^= 0x01;
        let mut out = vec![0u8; data.len() + 64];
        if zlib::read_zlib(&tampered, &mut out).is_ok() {
            return Err("zlib accepted a tampered Adler-32 trailer".into());
        }
    }
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal + Adler-32".into(),
    })
}

fn run_zip(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut scratch = vec![0u8; data.len() * 2 + OVERHEAD];
    let mut compressed = vec![0u8; scratch.len() + 256];
    let n = zip::compress_zip(
        &mut compressed,
        "fixture.jsonl",
        data,
        &mut scratch,
        SearchConfig::fast(),
    )
    .map_err(|e| format!("zip compress failed: {e:?}"))?;
    let entry =
        zip::read_first_entry(&compressed[..n]).map_err(|e| format!("zip parse failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = zip::decompress_entry(&entry, &mut decoded)
        .map_err(|e| format!("zip decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "zip")?;
    // Flip a byte in the central-directory CRC32 field (EOCD is last 22 bytes;
    // CD offset is at EOCD+16, and the CRC field is at CD entry +16).
    if n > 22 {
        let eocd = n - 22;
        let cd_off =
            u32::from_le_bytes(compressed[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let crc_off = cd_off + 16;
        if crc_off + 4 <= compressed.len() {
            let mut tampered = compressed[..n].to_vec();
            tampered[crc_off] ^= 0x01;
            if let Ok(e) = zip::read_first_entry(&tampered) {
                let mut out = vec![0u8; data.len() + 64];
                if zip::decompress_entry(&e, &mut out).is_ok() {
                    return Err("zip accepted a tampered central-directory CRC32".into());
                }
            }
        }
    }
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal + CRC32".into(),
    })
}

fn run_lz4_block(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = lz4::compress_block(data, &mut compressed)
        .map_err(|e| format!("lz4 block compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = lz4::decompress_block(&compressed[..n], &mut decoded)
        .map_err(|e| format!("lz4 block decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "lz4-block")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn run_lz4_frame(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = lz4::compress_frame(data, &mut compressed)
        .map_err(|e| format!("lz4 frame compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = lz4::decompress_frame(&compressed[..n], &mut decoded)
        .map_err(|e| format!("lz4 frame decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "lz4-frame")?;
    if n > 16 {
        let mut tampered = compressed[..n].to_vec();
        let idx = tampered.len() / 2;
        tampered[idx] ^= 0x01;
        let mut out = vec![0u8; data.len() + 64];
        if lz4::decompress_frame(&tampered, &mut out).is_ok() && out[..data.len()] == *data {
            return Err("lz4 frame accepted a tampered payload".into());
        }
    }
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal + xxHash32".into(),
    })
}

fn run_snappy_block(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = snappy::compress_block(data, &mut compressed)
        .map_err(|e| format!("snappy block compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = snappy::decompress_block(&compressed[..n], &mut decoded)
        .map_err(|e| format!("snappy block decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "snappy-block")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn run_snappy_frame(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = snappy::compress_frame(data, &mut compressed)
        .map_err(|e| format!("snappy frame compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = snappy::decompress_frame(&compressed[..n], &mut decoded)
        .map_err(|e| format!("snappy frame decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "snappy-frame")?;
    if n > 20 {
        let mut tampered = compressed[..n].to_vec();
        let idx = tampered.len() / 2;
        tampered[idx] ^= 0x01;
        let mut out = vec![0u8; data.len() + 64];
        if snappy::decompress_frame(&tampered, &mut out).is_ok() && out[..data.len()] == *data {
            return Err("snappy frame accepted a tampered payload".into());
        }
    }
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal + CRC32C".into(),
    })
}

fn run_packbits(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = rle::packbits_compress(data, &mut compressed)
        .map_err(|e| format!("packbits compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = rle::packbits_decompress(&compressed[..n], &mut decoded)
        .map_err(|e| format!("packbits decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "packbits")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn run_rle(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let n = rle::rle_compress(data, &mut compressed)
        .map_err(|e| format!("rle compress failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = rle::rle_decompress(&compressed[..n], &mut decoded)
        .map_err(|e| format!("rle decompress failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "rle")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn run_deflate_fixed(data: &[u8]) -> EvalOutcome {
    use ldlt_pacn::deflate::DeflateCompressor;
    use ldlt_pacn::inflate;
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let mut c = DeflateCompressor::new();
    let n = c
        .compress_raw_deflate_fixed(data, &mut compressed)
        .map_err(|e| format!("deflate fixed failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = inflate::inflate_raw(&compressed[..n], &mut decoded)
        .map_err(|e| format!("inflate failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "deflate-fixed")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn run_deflate_dynamic(data: &[u8]) -> EvalOutcome {
    use ldlt_pacn::deflate::DeflateCompressor;
    use ldlt_pacn::inflate;
    let t = std::time::Instant::now();
    let mut compressed = vec![0u8; data.len() * 2 + OVERHEAD];
    let mut c = DeflateCompressor::new();
    let n = c
        .compress_raw_deflate_dynamic(data, &mut compressed)
        .map_err(|e| format!("deflate dynamic failed: {e:?}"))?;
    let mut decoded = vec![0u8; data.len() + 64];
    let m = inflate::inflate_raw(&compressed[..n], &mut decoded)
        .map_err(|e| format!("inflate failed: {e:?}"))?;
    check_roundtrip(data, &decoded, m, "deflate-dynamic")?;
    Ok(EvalResult {
        compressed: n,
        ms: elapsed_ms(t),
        note: "byte-equal".into(),
    })
}

fn check_roundtrip(data: &[u8], decoded: &[u8], m: usize, name: &str) -> Result<(), String> {
    if m != data.len() || decoded[..m] != *data {
        return Err(format!(
            "{name} roundtrip mismatch: got {m} bytes, expected {} bytes",
            data.len()
        ));
    }
    Ok(())
}

fn run_stream_gzip(data: &[u8]) -> EvalOutcome {
    let t = std::time::Instant::now();
    let in_chunk = 257usize;
    let out_chunk = 313usize;

    let mut enc = GzipEncoder::new();
    let mut compressed = Vec::new();
    let mut ip = 0usize;
    let mut buf = vec![0u8; out_chunk];
    while ip < data.len() {
        let end = (ip + in_chunk).min(data.len());
        let (c, w) = enc
            .encode(&data[ip..end], &mut buf)
            .map_err(|e| format!("stream gzip encode failed: {e:?}"))?;
        ip += c;
        compressed.extend_from_slice(&buf[..w]);
        if c == 0 && w == 0 && end < data.len() {
            return Err("stream gzip encoder made no progress".into());
        }
    }
    loop {
        let w = enc
            .finish(&mut buf)
            .map_err(|e| format!("stream gzip finish failed: {e:?}"))?;
        compressed.extend_from_slice(&buf[..w]);
        if enc.is_finished() {
            break;
        }
        if w == 0 {
            return Err("stream gzip finish made no progress".into());
        }
    }

    let mut dec = GzipDecoder::new();
    let mut decoded = Vec::new();
    let mut ip = 0usize;
    let mut out = vec![0u8; out_chunk];
    while ip < compressed.len() {
        let end = (ip + in_chunk).min(compressed.len());
        let (c, w) = dec
            .decode(&compressed[ip..end], &mut out)
            .map_err(|e| format!("stream gzip decode failed: {e:?}"))?;
        ip += c;
        decoded.extend_from_slice(&out[..w]);
        if c == 0 && w == 0 {
            break;
        }
    }
    dec.finish()
        .map_err(|e| format!("stream gzip verify failed: {e:?}"))?;
    if !dec.is_done() || decoded != data {
        return Err(format!(
            "stream gzip roundtrip mismatch: got {} bytes, expected {} bytes",
            decoded.len(),
            data.len()
        ));
    }
    if compressed.len() > 20 {
        let mut tampered = compressed.clone();
        let idx = tampered.len() / 2;
        tampered[idx] ^= 0x01;
        let mut d = GzipDecoder::new();
        let mut sink = vec![0u8; data.len() + 64];
        if let Ok((_, w)) = d.decode(&tampered, &mut sink) {
            if d.finish().is_ok() && sink[..w] == *data {
                return Err("stream gzip accepted a tampered payload".into());
            }
        }
    }
    Ok(EvalResult {
        compressed: compressed.len(),
        ms: elapsed_ms(t),
        note: "chunked byte-equal + CRC32".into(),
    })
}

struct Fixture {
    name: String,
    data: Vec<u8>,
}

fn load_fixtures() -> Vec<Fixture> {
    let args: Vec<String> = env::args().skip(1).collect();
    if !args.is_empty() {
        return args
            .into_iter()
            .map(|path| {
                let data = fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
                Fixture { name: path, data }
            })
            .collect();
    }
    vec![
        Fixture {
            name: "jsonl-commit-events".into(),
            data: make_jsonl(128 * 1024),
        },
        Fixture {
            name: "repetitive-text".into(),
            data: b"pack it in, pack it out; lossless ablation with verifiable rehydration.\n"
                .repeat(2048),
        },
        Fixture {
            name: "zeros-64k".into(),
            data: vec![0u8; 64 * 1024],
        },
        Fixture {
            name: "alternating-bytes".into(),
            data: (0..64 * 1024)
                .map(|i| if i % 2 == 0 { 0xAA } else { 0x55 })
                .collect(),
        },
        Fixture {
            name: "pseudo-random-32k".into(),
            data: pseudo_random(32 * 1024),
        },
        Fixture {
            name: "mixed-200k".into(),
            data: make_mixed(200 * 1024),
        },
    ]
}

fn make_jsonl(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 256);
    let mut i = 0u64;
    while out.len() < n {
        let line = format!(
            "{{\"repo\":\"lodolite\",\"repo_id\":{},\"sha\":\"{:040x}\",\"message\":\"pack it in: commit {} of lodolite build\",\"additions\":{},\"deletions\":{},\"is_bot\":{}}}\n",
            i % 89,
            i.wrapping_mul(0x9e3779b97f4a7c15),
            i,
            i % 137,
            i % 41,
            i % 7 == 0
        );
        out.extend_from_slice(line.as_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

fn pseudo_random(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 24) as u8);
    }
    out
}

fn make_mixed(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 512);
    out.extend_from_slice(&make_jsonl(n / 3));
    out.extend_from_slice(&vec![0u8; n / 6]);
    out.extend_from_slice(&pseudo_random(n / 6));
    out.extend_from_slice(&b"the quick brown fox jumps over the lazy dog\n".repeat(n / 180));
    out.truncate(n);
    out
}
