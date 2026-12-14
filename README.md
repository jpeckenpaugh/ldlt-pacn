# ldlt-pacn

**Lodolite Packing Utility** — a deterministic, dependency-free `no_std` Rust
codec for raw DEFLATE, ZIP, and GZIP streams.

The name *pacn* reads like **Pack In** (or *packin'* / *pack it in*): one small
contained package for packing bytes in and unpacking them back out.

## What it is

- **`no_std` core**, `#![forbid(unsafe_code)]`, zero third-party dependencies,
  no heap allocation in the library.
- **Raw DEFLATE (RFC 1951)** encoder (fixed and dynamic Huffman, configurable
  search) and decoder (stored, fixed, and dynamic blocks).
- **ZIP (method 0/8)** — compress a single file, read single/multi-entry
  archives, look up entries by exact name or suffix, verify CRC32 and size.
- **GZIP (RFC 1952)** — compress to a `.gz` member, expand one or more
  concatenated members, parse optional headers (`FEXTRA`, `FNAME`, `FCOMMENT`,
  `FHCRC`), verify per-member CRC32 and ISIZE.
- **Legacy NSC2 LZSS codec** kept as `ldlt_pacn::Compressor`.
- Caller-provided buffers everywhere: works on bare metal, wasm, or hosted.

## Quick start (library)

```rust
use ldlt_pacn::deflate::SearchConfig;
use ldlt_pacn::gzip;

let input = b"pack it in, pack it out\n".repeat(100);
let mut scratch = vec![0u8; input.len() * 2 + 1024];
let mut gz = vec![0u8; scratch.len() + 64];

let n = gzip::compress_gzip(&input, &mut gz, &mut scratch, SearchConfig::fast()).unwrap();
let mut back = vec![0u8; input.len() + 16];
let m = gzip::read_gzip(&gz[..n], &mut back).unwrap();
assert_eq!(&back[..m], &input[..]);
```

```rust
use ldlt_pacn::deflate::SearchConfig;
use ldlt_pacn::zip;

let input = b"{\"ok\":true}\n".repeat(100);
let mut scratch = vec![0u8; input.len() * 2 + 1024];
let mut archive = vec![0u8; scratch.len() + 128];
let n = zip::compress_zip(
    &mut archive,
    "data.jsonl",
    &input,
    &mut scratch,
    SearchConfig::fast(),
).unwrap();

let entry = zip::read_first_entry(&archive[..n]).unwrap();
let mut out = vec![0u8; entry.uncompressed_size as usize + 16];
let m = zip::decompress_entry(&entry, &mut out).unwrap();
assert_eq!(&out[..m], &input[..]);
```

## CLI (`pacn`)

The crate also ships a small std-only command-line utility:

```sh
cargo run --bin pacn -- gzip   data.jsonl          # -> data.jsonl.gz
cargo run --bin pacn -- gunzip data.jsonl.gz       # -> data.jsonl
cargo run --bin pacn -- zip    data.jsonl          # -> data.jsonl.zip
cargo run --bin pacn -- unzip  data.jsonl.zip      # -> data.jsonl
```

Pass an explicit output path as the third argument. The library itself stays
`no_std`; only `src/main.rs` uses `std`.

## API surface

| Module / item | Purpose |
|---|---|
| `deflate::DeflateCompressor` | Raw DEFLATE encoding (`compress_raw_deflate_fixed`, `compress_raw_deflate_dynamic`, `..._with_config`) |
| `deflate::SearchConfig` | Deterministic presets: `fast`, `balanced`, `wide`, `aggressive` |
| `inflate::inflate_raw` | Raw DEFLATE decoding |
| `inflate::inflate_raw_with_consumed` | Same, also returns input bytes consumed (for containers) |
| `zip::Crc32` | Standard IEEE CRC32 |
| `zip::write_zip_deflate` | Low-level single-entry ZIP writer |
| `zip::compress_zip` | Deflate + ZIP writer from raw bytes |
| `zip::read_first_entry` / `find_entry` / `find_entry_suffix` | ZIP central-directory lookup |
| `zip::decompress_entry` / `read_zip_first` | Entry extraction/verification |
| `gzip::write_gzip` | Low-level gzip writer around a raw DEFLATE payload |
| `gzip::compress_gzip` | Deflate + gzip writer from raw bytes |
| `gzip::read_gzip` | Gzip expansion for one or more members |
| `gzip::header_len` / `is_gzip` / `isize_hint` | Gzip header inspection helpers |

## Bounds and behavior

- DEFLATE uses a 32 KiB window for ZIP/gzip compatibility.
- Fixed-capacity APIs; callers supply input, output, and scratch buffers.
- Gzip output is deterministic: no optional fields, `MTIME=0`, `XFL=0`,
  `OS=255`.
- Decoding verifies container sizes and CRC32; corrupt/truncated input fails
  closed with explicit errors.
- The dynamic-Huffman encoder favors deterministic simplicity over matching
  `gzip -9` ratios byte-for-byte.

## Testing

```sh
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo build --lib
```

Tests cover raw DEFLATE round trips, gzip round trips, multi-member gzip,
optional gzip headers and CRC/size/trailing-data failures, ZIP round trips,
multi-entry archive lookup, and two-way interoperability with system `gzip`
and `zip`/`unzip`.

## Lineage

Extracted and reorganized from the NSC codec in
[`ll-pact-livive-net`](https://github.com/jpeckenpaugh/ll-pact-livive-net)
(`codec/nsc`) for the LodaLite packing paradigm, with GZIP support added and
packaged as the standalone Lodolite Packing Utility.

## License

MIT — see [LICENSE](LICENSE).
