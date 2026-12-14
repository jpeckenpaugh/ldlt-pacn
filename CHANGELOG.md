# Changelog

## 0.1.0 - 2026-12-14

- Initial standalone Lodolite Packing Utility (`ldlt-pacn`).
- `no_std` raw DEFLATE encoder/decoder with fixed/dynamic Huffman and configurable search.
- ZIP method 0/8 reader/writer with named-entry lookup and CRC verification.
- GZIP reader/writer with optional header fields, multi-member expansion, and CRC32/ISIZE checks.
- `pacn` CLI for gzip, gunzip, zip, and unzip.
- Legacy NSC2 LZSS compressor preserved as `Compressor`.
- zlib (RFC 1950) wrapper with Adler-32, header validation, and checksum verification.
- LZ4 raw block and frame codecs with xxHash32 checksums.
- Snappy raw block and framed stream codecs with masked CRC32C checksums.
- RLE and PackBits codecs.
- Bounded-memory streaming GZIP encoder/decoder (`stream::{GzipEncoder, GzipDecoder}`).
- End-to-end integrity eval example (`examples/eval.rs`).
