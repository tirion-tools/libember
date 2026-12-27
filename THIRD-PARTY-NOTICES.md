# Third-party notices

The code in this repository is MIT-licensed (`LICENSE`, Copyright (c) 2026 Tirion) unless this file says otherwise.

## Bundled third-party code and data

None.

## Dependencies (not bundled)

Dependencies are fetched at build time (Rust crates from crates.io, pinned in `Cargo.lock`) under their own licences, checked by `cargo deny` (`deny.toml`):

- `aes-gcm`, `hmac`, `sha2` (MIT OR Apache-2.0)
- `base64`, `getrandom`, `hex`, `serde`, `serde_json`, `url` (MIT OR Apache-2.0)
