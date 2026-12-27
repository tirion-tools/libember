# libember

Pure-Rust (`#![forbid(unsafe_code)]`, zero I/O) protocol library for Ember: zero-knowledge, end-to-end encrypted, strictly read-only family status check-ins shared across Tirion Hearth, Graphein, and future Tirion tools.

Each home keeps its own hearth; encrypted embers pass between them via [`ember-relay`](https://github.com/tirion-tools/ember-relay) (`https://ember.tirion.tools` by default, or self-hosted). A device that stops checking in has gone cold.

## What it provides

- **Zero-knowledge crypto:** per-device 256-bit `circle_key` (out-of-band pairing code `ember-v1:...`), separate local-only `write_token` (TOFU write protection on `ember-relay`), HMAC-SHA256 `mailbox_id` & key derivation, `AES-256-GCM` with AAD binding `(mailbox_id, device_id, schema)`, and monotonic `seq` anti-replay.
- **Cross-app status:** supports `EmberApp::Hearth` and `EmberApp::Graphein` (plus legacy `hearth-family-v1:` decoding), so a helper can monitor both in one Family Status view.
- **Privacy sanitizer:** `sanitize_title` strips URLs, filesystem paths, email addresses, raw IPv4/IPv6 addresses, and control characters before encryption.
- **C ABI (`ffi/`):** `ember-ffi` (`cdylib`/`staticlib` + `ffi/include/ember.h`) for C++20, Swift, and Kotlin consumers.

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, audit
```

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
