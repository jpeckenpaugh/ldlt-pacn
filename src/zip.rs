#![allow(dead_code)]
use crate::Error;

pub struct Crc32 {
    table: [u32; 256],
}
impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub const fn new() -> Self {
        let mut table = [0u32; 256];
        let mut i = 0u32;
        while i < 256 {
            let mut c = i;
            let mut k = 0;
            while k < 8 {
                c = if (c & 1) != 0 {
                    0xEDB88320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[i as usize] = c;
            i += 1;
        }
        Self { table }
    }
    pub fn checksum(&self, data: &[u8]) -> u32 {
        let mut c: u32 = 0xFFFFFFFF;
        let mut i = 0usize;
        while i < data.len() {
            c = self.table[((c ^ (data[i] as u32)) & 0xFF) as usize] ^ (c >> 8);
            i += 1;
        }
        c ^ 0xFFFFFFFF
    }
}

fn put_u16_le(out: &mut [u8], pos: usize, v: u16) {
    let b = v.to_le_bytes();
    out[pos] = b[0];
    out[pos + 1] = b[1];
}
fn put_u32_le(out: &mut [u8], pos: usize, v: u32) {
    let b = v.to_le_bytes();
    out[pos] = b[0];
    out[pos + 1] = b[1];
    out[pos + 2] = b[2];
    out[pos + 3] = b[3];
}

/// Write a single-file ZIP (method 8 deflate) into out. Returns bytes written.
pub fn write_zip_deflate(
    out: &mut [u8],
    name: &str,
    uncompressed: &[u8],
    deflated: &[u8],
    crc: u32,
) -> Result<usize, Error> {
    let nameb = name.as_bytes();
    let lh_len = 30 + nameb.len();
    let cd_len = 46 + nameb.len();
    let eocd_len = 22;
    let total = lh_len + deflated.len() + cd_len + eocd_len;
    if out.len() < total {
        return Err(Error::OutputFull);
    }
    let mut p = 0usize;
    // local header
    put_u32_le(out, p, 0x04034b50);
    p += 4;
    put_u16_le(out, p, 20);
    p += 2; // version needed
    put_u16_le(out, p, 0);
    p += 2; // flags
    put_u16_le(out, p, 8);
    p += 2; // method deflate
    put_u16_le(out, p, 0);
    p += 2; // mod time
    put_u16_le(out, p, 0);
    p += 2; // mod date
    put_u32_le(out, p, crc);
    p += 4;
    put_u32_le(out, p, deflated.len() as u32);
    p += 4;
    put_u32_le(out, p, uncompressed.len() as u32);
    p += 4;
    put_u16_le(out, p, nameb.len() as u16);
    p += 2;
    put_u16_le(out, p, 0);
    p += 2; // extra len
    out[p..p + nameb.len()].copy_from_slice(nameb);
    p += nameb.len();
    let local_off = 0u32;
    out[p..p + deflated.len()].copy_from_slice(deflated);
    p += deflated.len();
    let cd_off = p as u32;
    // central dir
    put_u32_le(out, p, 0x02014b50);
    p += 4;
    put_u16_le(out, p, 20);
    p += 2; // version made by
    put_u16_le(out, p, 20);
    p += 2; // version needed
    put_u16_le(out, p, 0);
    p += 2; // flags
    put_u16_le(out, p, 8);
    p += 2; // method
    put_u16_le(out, p, 0);
    p += 2;
    put_u16_le(out, p, 0);
    p += 2;
    put_u32_le(out, p, crc);
    p += 4;
    put_u32_le(out, p, deflated.len() as u32);
    p += 4;
    put_u32_le(out, p, uncompressed.len() as u32);
    p += 4;
    put_u16_le(out, p, nameb.len() as u16);
    p += 2;
    put_u16_le(out, p, 0);
    p += 2; // extra
    put_u16_le(out, p, 0);
    p += 2; // comment
    put_u16_le(out, p, 0);
    p += 2; // disk
    put_u16_le(out, p, 0);
    p += 2; // internal attrs
    put_u32_le(out, p, 0);
    p += 4; // external attrs
    put_u32_le(out, p, local_off);
    p += 4;
    out[p..p + nameb.len()].copy_from_slice(nameb);
    p += nameb.len();
    let cd_size = (p as u32) - cd_off;
    // EOCD
    put_u32_le(out, p, 0x06054b50);
    p += 4;
    put_u16_le(out, p, 0);
    p += 2; // disk
    put_u16_le(out, p, 0);
    p += 2; // cd disk
    put_u16_le(out, p, 1);
    p += 2; // entries on disk
    put_u16_le(out, p, 1);
    p += 2; // total entries
    put_u32_le(out, p, cd_size);
    p += 4;
    put_u32_le(out, p, cd_off);
    p += 4;
    put_u16_le(out, p, 0);
    p += 2; // comment len
    Ok(p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipError {
    BadFormat,
    Unsupported,
    OutputFull,
    Inflate,
    Deflate,
    CrcMismatch,
}

#[derive(Clone, Copy)]
pub struct ZipEntry<'a> {
    pub name: &'a [u8],
    pub method: u16,
    pub crc32: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub data: &'a [u8],
}

fn get_u16_le(b: &[u8], off: usize) -> Option<u16> {
    if off + 2 > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}
fn get_u32_le(b: &[u8], off: usize) -> Option<u32> {
    if off + 4 > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

fn find_eocd(buf: &[u8]) -> Option<usize> {
    // EOCD min 22 bytes, comment up to 65535
    if buf.len() < 22 {
        return None;
    }
    let max_back = if buf.len() - 22 > 65535 {
        65535
    } else {
        buf.len() - 22
    };
    let mut i: usize = 0;
    while i <= max_back {
        let pos = buf.len() - 22 - i;
        if get_u32_le(buf, pos) == Some(0x06054b50) {
            // sanity check comment len
            let comment_len = get_u16_le(buf, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len <= buf.len() {
                return Some(pos);
            }
        }
        i += 1;
    }
    None
}

/// Read the first file entry from a ZIP (supports method 0 and 8).
/// Returns the entry and the compressed data slice.
pub fn read_first_entry(buf: &[u8]) -> Result<ZipEntry<'_>, ZipError> {
    // Prefer central directory
    if let Some(eocd) = find_eocd(buf) {
        let cd_off = get_u32_le(buf, eocd + 16).ok_or(ZipError::BadFormat)? as usize;
        let cd_entries = get_u16_le(buf, eocd + 10).ok_or(ZipError::BadFormat)? as usize;
        if cd_entries == 0 {
            return Err(ZipError::BadFormat);
        }
        let p = cd_off;
        // parse first central dir entry
        if get_u32_le(buf, p) != Some(0x02014b50) {
            return Err(ZipError::BadFormat);
        }
        let method = get_u16_le(buf, p + 10).ok_or(ZipError::BadFormat)?;
        let crc32 = get_u32_le(buf, p + 16).ok_or(ZipError::BadFormat)?;
        let comp_size = get_u32_le(buf, p + 20).ok_or(ZipError::BadFormat)?;
        let uncomp_size = get_u32_le(buf, p + 24).ok_or(ZipError::BadFormat)?;
        let name_len = get_u16_le(buf, p + 28).ok_or(ZipError::BadFormat)? as usize;
        let extra_len = get_u16_le(buf, p + 30).ok_or(ZipError::BadFormat)? as usize;
        let comment_len = get_u16_le(buf, p + 32).ok_or(ZipError::BadFormat)? as usize;
        let local_off = get_u32_le(buf, p + 42).ok_or(ZipError::BadFormat)? as usize;
        let name_start = p + 46;
        if name_start + name_len > buf.len() {
            return Err(ZipError::BadFormat);
        }
        let name = &buf[name_start..name_start + name_len];
        // parse local header for data offset (extra may differ)
        if get_u32_le(buf, local_off) != Some(0x04034b50) {
            return Err(ZipError::BadFormat);
        }
        let lh_name_len = get_u16_le(buf, local_off + 26).ok_or(ZipError::BadFormat)? as usize;
        let lh_extra_len = get_u16_le(buf, local_off + 28).ok_or(ZipError::BadFormat)? as usize;
        let data_off = local_off + 30 + lh_name_len + lh_extra_len;
        let data_end = data_off
            .checked_add(comp_size as usize)
            .ok_or(ZipError::BadFormat)?;
        if data_end > buf.len() {
            return Err(ZipError::BadFormat);
        }
        // handle data descriptor case (sizes may be 0 in local/central) - try to resolve
        let (crc32, comp_size, uncomp_size, data_end) = if comp_size == 0
            && uncomp_size == 0
            && (get_u16_le(buf, local_off + 6).unwrap_or(0) & 0x0008) != 0
        {
            // scan for data descriptor after data? Hard. Fallback: not supported for now.
            // but try to find next local/central signature as boundary
            return Err(ZipError::Unsupported);
        } else {
            (crc32, comp_size, uncomp_size, data_end)
        };
        let _ = (cd_entries, comment_len, extra_len, p); // silence
        return Ok(ZipEntry {
            name,
            method,
            crc32,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            data: &buf[data_off..data_end],
        });
    }
    // Fallback: local header only
    if get_u32_le(buf, 0) != Some(0x04034b50) {
        return Err(ZipError::BadFormat);
    }
    let flags = get_u16_le(buf, 6).ok_or(ZipError::BadFormat)?;
    let method = get_u16_le(buf, 8).ok_or(ZipError::BadFormat)?;
    let crc32 = get_u32_le(buf, 14).ok_or(ZipError::BadFormat)?;
    let comp_size = get_u32_le(buf, 18).ok_or(ZipError::BadFormat)?;
    let uncomp_size = get_u32_le(buf, 22).ok_or(ZipError::BadFormat)?;
    let name_len = get_u16_le(buf, 26).ok_or(ZipError::BadFormat)? as usize;
    let extra_len = get_u16_le(buf, 28).ok_or(ZipError::BadFormat)? as usize;
    if flags & 0x0008 != 0 {
        return Err(ZipError::Unsupported);
    }
    let name_start = 30usize;
    let data_off = 30 + name_len + extra_len;
    if name_start + name_len > buf.len() || data_off + (comp_size as usize) > buf.len() {
        return Err(ZipError::BadFormat);
    }
    Ok(ZipEntry {
        name: &buf[name_start..name_start + name_len],
        method,
        crc32,
        compressed_size: comp_size,
        uncompressed_size: uncomp_size,
        data: &buf[data_off..data_off + comp_size as usize],
    })
}

/// Parse one central-directory record at `p`, returning the entry and the
/// offset of the next record. Shared by the first-entry and named-entry paths.
fn entry_at_cd(buf: &[u8], p: usize) -> Result<(ZipEntry<'_>, usize), ZipError> {
    if get_u32_le(buf, p) != Some(0x02014b50) {
        return Err(ZipError::BadFormat);
    }
    let method = get_u16_le(buf, p + 10).ok_or(ZipError::BadFormat)?;
    let crc32 = get_u32_le(buf, p + 16).ok_or(ZipError::BadFormat)?;
    let comp_size = get_u32_le(buf, p + 20).ok_or(ZipError::BadFormat)?;
    let uncomp_size = get_u32_le(buf, p + 24).ok_or(ZipError::BadFormat)?;
    let name_len = get_u16_le(buf, p + 28).ok_or(ZipError::BadFormat)? as usize;
    let extra_len = get_u16_le(buf, p + 30).ok_or(ZipError::BadFormat)? as usize;
    let comment_len = get_u16_le(buf, p + 32).ok_or(ZipError::BadFormat)? as usize;
    let local_off = get_u32_le(buf, p + 42).ok_or(ZipError::BadFormat)? as usize;
    let name_start = p + 46;
    if name_start + name_len > buf.len() {
        return Err(ZipError::BadFormat);
    }
    let name = &buf[name_start..name_start + name_len];
    let next = name_start + name_len + extra_len + comment_len;
    if get_u32_le(buf, local_off) != Some(0x04034b50) {
        return Err(ZipError::BadFormat);
    }
    let lh_name_len = get_u16_le(buf, local_off + 26).ok_or(ZipError::BadFormat)? as usize;
    let lh_extra_len = get_u16_le(buf, local_off + 28).ok_or(ZipError::BadFormat)? as usize;
    let data_off = local_off + 30 + lh_name_len + lh_extra_len;
    if comp_size == 0
        && uncomp_size == 0
        && (get_u16_le(buf, local_off + 6).unwrap_or(0) & 0x0008) != 0
    {
        return Err(ZipError::Unsupported);
    }
    let data_end = data_off
        .checked_add(comp_size as usize)
        .ok_or(ZipError::BadFormat)?;
    if data_end > buf.len() {
        return Err(ZipError::BadFormat);
    }
    Ok((
        ZipEntry {
            name,
            method,
            crc32,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            data: &buf[data_off..data_end],
        },
        next,
    ))
}

/// Find a file entry by exact name via the central directory (method 0/8).
/// Enables multi-entry archives (e.g. PACT pack + SHA sidecar + manifest).
pub fn find_entry<'a>(buf: &'a [u8], name: &[u8]) -> Result<ZipEntry<'a>, ZipError> {
    let eocd = find_eocd(buf).ok_or(ZipError::BadFormat)?;
    let cd_off = get_u32_le(buf, eocd + 16).ok_or(ZipError::BadFormat)? as usize;
    let cd_entries = get_u16_le(buf, eocd + 10).ok_or(ZipError::BadFormat)? as usize;
    let mut p = cd_off;
    let mut i = 0usize;
    while i < cd_entries {
        let (entry, next) = entry_at_cd(buf, p)?;
        if entry.name == name {
            return Ok(entry);
        }
        p = next;
        i += 1;
    }
    Err(ZipError::BadFormat)
}

/// Find the first file whose name ends with `suffix` (e.g. `.pact`, `.bin`).
/// Useful when the bundle entry names are not fixed ahead of time.
pub fn find_entry_suffix<'a>(buf: &'a [u8], suffix: &[u8]) -> Result<ZipEntry<'a>, ZipError> {
    let eocd = find_eocd(buf).ok_or(ZipError::BadFormat)?;
    let cd_off = get_u32_le(buf, eocd + 16).ok_or(ZipError::BadFormat)? as usize;
    let cd_entries = get_u16_le(buf, eocd + 10).ok_or(ZipError::BadFormat)? as usize;
    let mut p = cd_off;
    let mut i = 0usize;
    while i < cd_entries {
        let (entry, next) = entry_at_cd(buf, p)?;
        if entry.name.ends_with(suffix) {
            return Ok(entry);
        }
        p = next;
        i += 1;
    }
    Err(ZipError::BadFormat)
}

/// Decompress a ZIP entry (method 0 or 8) into out. Returns bytes written.
pub fn decompress_entry(entry: &ZipEntry<'_>, out: &mut [u8]) -> Result<usize, ZipError> {
    let n = match entry.method {
        0 => {
            if out.len() < entry.data.len() {
                return Err(ZipError::OutputFull);
            }
            out[..entry.data.len()].copy_from_slice(entry.data);
            entry.data.len()
        }
        8 => crate::inflate::inflate_raw(entry.data, out).map_err(|_| ZipError::Inflate)?,
        _ => return Err(ZipError::Unsupported),
    };
    if entry.uncompressed_size != 0 && n != entry.uncompressed_size as usize {
        // allow mismatch only if size was unknown
        return Err(ZipError::BadFormat);
    }
    let crc = Crc32::new().checksum(&out[..n]);
    if entry.crc32 != 0 && crc != entry.crc32 {
        return Err(ZipError::CrcMismatch);
    }
    Ok(n)
}

/// Convenience: read first file from ZIP buffer and decompress.
pub fn read_zip_first(buf: &[u8], out: &mut [u8]) -> Result<usize, ZipError> {
    let entry = read_first_entry(buf)?;
    decompress_entry(&entry, out)
}

/// Compress `input` with the dynamic-Huffman DEFLATE encoder and wrap it in a
/// single-file ZIP archive (method 8).
///
/// `scratch` receives the raw DEFLATE stream. Returns bytes written to `out`.
pub fn compress_zip(
    out: &mut [u8],
    name: &str,
    input: &[u8],
    scratch: &mut [u8],
    cfg: crate::deflate::SearchConfig,
) -> Result<usize, ZipError> {
    let mut compressor = crate::deflate::DeflateCompressor::new();
    let n = compressor
        .compress_raw_deflate_dynamic_with_config(input, scratch, cfg)
        .map_err(|e| match e {
            crate::Error::OutputFull => ZipError::OutputFull,
            _ => ZipError::Deflate,
        })?;
    let crc = Crc32::new().checksum(input);
    write_zip_deflate(out, name, input, &scratch[..n], crc).map_err(|e| match e {
        crate::Error::OutputFull => ZipError::OutputFull,
        _ => ZipError::Deflate,
    })
}
