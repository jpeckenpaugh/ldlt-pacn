use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use ldlt_pacn::deflate::SearchConfig;
use ldlt_pacn::{gzip, zip};

const USAGE: &str = "\
pacn — Lodolite Packing Utility

USAGE:
  pacn gzip   <input> [output]     Pack input into a .gz file
  pacn gunzip <input> [output]     Expand a .gz file
  pacn zip    <input> [output]     Pack input into a .zip file
  pacn unzip  <input.zip> [output] Expand the first entry of a .zip file
  pacn help                        Show this help

Paths default to <input>.gz / <input>.zip or the input with .gz stripped.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pacn: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        println!("{USAGE}");
        return Ok(());
    };
    let input_path = args.next();
    let output_path = args.next();

    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        "gzip" => {
            let input_path = input_path.ok_or("gzip needs an input file")?;
            let data = fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
            let out_path = output_path.unwrap_or_else(|| format!("{input_path}.gz"));
            let mut scratch = vec![0u8; deflate_bound(data.len())];
            let mut out = vec![0u8; scratch.len() + 64];
            let n = gzip::compress_gzip(&data, &mut out, &mut scratch, SearchConfig::fast())
                .map_err(|e| format!("gzip: {e:?}"))?;
            fs::write(&out_path, &out[..n]).map_err(|e| format!("write {out_path}: {e}"))?;
            println!("{input_path} -> {out_path} ({} -> {} bytes)", data.len(), n);
            Ok(())
        }
        "gunzip" => {
            let input_path = input_path.ok_or("gunzip needs an input file")?;
            let data = fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
            let out_path = output_path.unwrap_or_else(|| default_gunzip_path(&input_path));
            let mut cap = gzip::isize_hint(&data)
                .map(|v| v as usize)
                .filter(|&v| v > 0)
                .unwrap_or_else(|| data.len().saturating_mul(4).max(64 * 1024));
            let out = loop {
                let mut buf = vec![0u8; cap];
                match gzip::read_gzip(&data, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        break buf;
                    }
                    Err(gzip::GzipError::OutputFull) if cap < (1usize << 32) => {
                        cap = cap.saturating_mul(2);
                    }
                    Err(e) => return Err(format!("gunzip: {e:?}")),
                }
            };
            fs::write(&out_path, &out).map_err(|e| format!("write {out_path}: {e}"))?;
            println!(
                "{input_path} -> {out_path} ({out_len} bytes)",
                out_len = out.len()
            );
            Ok(())
        }
        "zip" => {
            let input_path = input_path.ok_or("zip needs an input file")?;
            let data = fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
            let out_path = output_path.unwrap_or_else(|| format!("{input_path}.zip"));
            let name = Path::new(&input_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "data".to_string());
            let mut scratch = vec![0u8; deflate_bound(data.len())];
            let mut out = vec![0u8; scratch.len() + name.len() + 128];
            let n = zip::compress_zip(&mut out, &name, &data, &mut scratch, SearchConfig::fast())
                .map_err(|e| format!("zip: {e:?}"))?;
            fs::write(&out_path, &out[..n]).map_err(|e| format!("write {out_path}: {e}"))?;
            println!("{input_path} -> {out_path} ({} -> {} bytes)", data.len(), n);
            Ok(())
        }
        "unzip" => {
            let input_path = input_path.ok_or("unzip needs a .zip file")?;
            let data = fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
            let entry = zip::read_first_entry(&data).map_err(|e| format!("unzip: {e:?}"))?;
            let entry_name = String::from_utf8_lossy(entry.name).into_owned();
            let out_path = output_path.unwrap_or_else(|| {
                Path::new(&entry_name)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unzipped.out".to_string())
            });
            let mut out = vec![0u8; entry.uncompressed_size as usize + 64];
            let n = match zip::decompress_entry(&entry, &mut out) {
                Ok(n) => n,
                Err(zip::ZipError::OutputFull) => {
                    out = vec![0u8; data.len().saturating_mul(8).max(64 * 1024)];
                    zip::decompress_entry(&entry, &mut out).map_err(|e| format!("unzip: {e:?}"))?
                }
                Err(e) => return Err(format!("unzip: {e:?}")),
            };
            fs::write(&out_path, &out[..n]).map_err(|e| format!("write {out_path}: {e}"))?;
            println!("{input_path}:{entry_name} -> {out_path} ({n} bytes)");
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (try 'pacn help')")),
    }
}

fn deflate_bound(len: usize) -> usize {
    len + len / 8 + 4096
}

fn default_gunzip_path(path: &str) -> String {
    if let Some(stripped) = path.strip_suffix(".gz") {
        if !stripped.is_empty() {
            return stripped.to_string();
        }
    }
    format!("{path}.out")
}
