# Changelog

## 0.1.0 - 2026-12-14

- Initial standalone Lodolite Packing Utility (`ldlt-pacn`).
- `no_std` raw DEFLATE encoder/decoder with fixed/dynamic Huffman and configurable search.
- ZIP method 0/8 reader/writer with named-entry lookup and CRC verification.
- GZIP reader/writer with optional header fields, multi-member expansion, and CRC32/ISIZE checks.
- `pacn` CLI for gzip, gunzip, zip, and unzip.
- Legacy NSC2 LZSS compressor preserved as `Compressor`.
