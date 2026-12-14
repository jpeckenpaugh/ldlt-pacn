use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ldlt_pacn::deflate::{DeflateCompressor, SearchConfig};
use ldlt_pacn::{gzip, inflate, zip};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ldlt_pacn_test_{}_{}", std::process::id(), name));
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

#[test]
fn raw_deflate_roundtrip_and_consumed_offset() {
    let data = sample(4096);
    for dynamic in [false, true] {
        let mut c = DeflateCompressor::new();
        let mut comp = vec![0u8; data.len() * 2 + 4096];
        let n = if dynamic {
            c.compress_raw_deflate_dynamic(&data, &mut comp).unwrap()
        } else {
            c.compress_raw_deflate_fixed(&data, &mut comp).unwrap()
        };
        comp.truncate(n);
        let mut padded = comp.clone();
        padded.extend_from_slice(b"TRAILING");
        let mut back = vec![0u8; data.len() + 16];
        let (m, consumed) = inflate::inflate_raw_with_consumed(&padded, &mut back).unwrap();
        assert_eq!(&back[..m], &data[..]);
        assert_eq!(consumed, comp.len());
    }
}

#[test]
fn gzip_roundtrip_and_system_gzip_interop() {
    let dir = temp_dir("gzip_interop");
    for data in [Vec::new(), b"hello\n".to_vec(), sample(128 * 1024)] {
        let mut scratch = vec![0u8; data.len() + data.len() / 8 + 4096];
        let mut out = vec![0u8; scratch.len() + 64];
        let n = gzip::compress_gzip(&data, &mut out, &mut scratch, SearchConfig::fast()).unwrap();
        let gz = &out[..n];

        let mut back = vec![0u8; data.len() + 64];
        let m = gzip::read_gzip(gz, &mut back).unwrap();
        assert_eq!(&back[..m], &data[..]);

        let in_path = dir.join("input.bin");
        let gz_path = dir.join("ours.gz");
        fs::write(&in_path, &data).unwrap();
        fs::write(&gz_path, gz).unwrap();

        let test = Command::new("gzip")
            .arg("-t")
            .arg(&gz_path)
            .output()
            .unwrap();
        assert!(
            test.status.success(),
            "system gzip -t rejected our stream: {}",
            String::from_utf8_lossy(&test.stderr)
        );
        let decoded = Command::new("gzip")
            .arg("-dc")
            .arg(&gz_path)
            .output()
            .unwrap();
        assert!(decoded.status.success());
        assert_eq!(decoded.stdout, data);

        let system = Command::new("gzip")
            .args(["-9", "-n", "-c"])
            .arg(&in_path)
            .output()
            .unwrap();
        assert!(system.status.success());
        let mut sys_back = vec![0u8; data.len() + 64];
        let m = gzip::read_gzip(&system.stdout, &mut sys_back).unwrap();
        assert_eq!(&sys_back[..m], &data[..]);
    }
}

#[test]
fn gzip_multi_member() {
    let a = b"first member\n".repeat(20);
    let b = b"second member\n".repeat(40);
    let mut gz = Vec::new();
    for data in [&a, &b] {
        let mut scratch = vec![0u8; data.len() * 2 + 4096];
        let mut out = vec![0u8; scratch.len() + 64];
        let n = gzip::compress_gzip(data, &mut out, &mut scratch, SearchConfig::fast()).unwrap();
        gz.extend_from_slice(&out[..n]);
    }
    let mut expected = a.clone();
    expected.extend_from_slice(&b);
    let mut back = vec![0u8; expected.len() + 16];
    let m = gzip::read_gzip(&gz, &mut back).unwrap();
    assert_eq!(&back[..m], &expected[..]);
}

#[test]
fn gzip_optional_header_fields_and_checks() {
    let data = b"optional header fields payload".repeat(10);
    let mut c = DeflateCompressor::new();
    let mut deflated = vec![0u8; data.len() * 2 + 1024];
    let dn = c.compress_raw_deflate_fixed(&data, &mut deflated).unwrap();
    deflated.truncate(dn);

    let mut hdr = vec![0x1f, 0x8b, 8, 0x04 | 0x08 | 0x10 | 0x02, 0, 0, 0, 0, 0, 255];
    hdr.extend_from_slice(&2u16.to_le_bytes());
    hdr.extend_from_slice(b"EX");
    hdr.extend_from_slice(b"name.bin\0");
    hdr.extend_from_slice(b"comment\0");
    let hcrc = (zip::Crc32::new().checksum(&hdr) & 0xffff) as u16;
    hdr.extend_from_slice(&hcrc.to_le_bytes());
    assert_eq!(gzip::header_len(&hdr).unwrap(), hdr.len());

    let mut gz = hdr;
    gz.extend_from_slice(&deflated);
    gz.extend_from_slice(&zip::Crc32::new().checksum(&data).to_le_bytes());
    gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
    let mut back = vec![0u8; data.len() + 16];
    let m = gzip::read_gzip(&gz, &mut back).unwrap();
    assert_eq!(&back[..m], &data[..]);

    let mut bad_crc = gz.clone();
    let len = bad_crc.len();
    bad_crc[len - 8] ^= 0x01;
    assert_eq!(
        gzip::read_gzip(&bad_crc, &mut back),
        Err(gzip::GzipError::CrcMismatch)
    );

    let mut bad_size = gz.clone();
    let len = bad_size.len();
    bad_size[len - 1] ^= 0x01;
    assert_eq!(
        gzip::read_gzip(&bad_size, &mut back),
        Err(gzip::GzipError::SizeMismatch)
    );

    let mut trailing = gz.clone();
    trailing.extend_from_slice(b"junk");
    assert_eq!(
        gzip::read_gzip(&trailing, &mut back),
        Err(gzip::GzipError::TrailingData)
    );
}

#[test]
fn zip_roundtrip_and_system_interop() {
    let dir = temp_dir("zip_interop");
    let data = sample(64 * 1024);
    let mut scratch = vec![0u8; data.len() + data.len() / 8 + 4096];
    let mut out = vec![0u8; scratch.len() + 128];
    let n = zip::compress_zip(
        &mut out,
        "data.jsonl",
        &data,
        &mut scratch,
        SearchConfig::fast(),
    )
    .unwrap();
    let archive = &out[..n];

    let entry = zip::read_first_entry(archive).unwrap();
    assert_eq!(entry.name, b"data.jsonl");
    let mut back = vec![0u8; data.len() + 16];
    let m = zip::decompress_entry(&entry, &mut back).unwrap();
    assert_eq!(&back[..m], &data[..]);

    let zip_path = dir.join("ours.zip");
    fs::write(&zip_path, archive).unwrap();
    let test = Command::new("unzip")
        .args(["-t"])
        .arg(&zip_path)
        .output()
        .unwrap();
    assert!(
        test.status.success(),
        "system unzip -t rejected our archive"
    );
    let extracted = Command::new("unzip")
        .args(["-p"])
        .arg(&zip_path)
        .output()
        .unwrap();
    assert!(extracted.status.success());
    assert_eq!(extracted.stdout, data);

    let a_path = dir.join("a.txt");
    let b_path = dir.join("b.txt");
    fs::write(&a_path, b"alpha".repeat(100)).unwrap();
    fs::write(&b_path, b"beta".repeat(200)).unwrap();
    let sys_zip = dir.join("system.zip");
    let status = Command::new("zip")
        .arg("-j")
        .arg("-9")
        .arg(&sys_zip)
        .arg(&a_path)
        .arg(&b_path)
        .output()
        .unwrap();
    assert!(status.status.success());
    let sys_bytes = fs::read(&sys_zip).unwrap();
    let b_entry = zip::find_entry(&sys_bytes, b"b.txt").unwrap();
    let mut b_out = vec![0u8; b_entry.uncompressed_size as usize + 16];
    let bn = zip::decompress_entry(&b_entry, &mut b_out).unwrap();
    assert_eq!(&b_out[..bn], b"beta".repeat(200));
    let suffix_entry = zip::find_entry_suffix(&sys_bytes, b".txt").unwrap();
    assert_eq!(suffix_entry.name, b"a.txt");
}
