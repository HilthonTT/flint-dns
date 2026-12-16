# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-16

The project is renamed from *federation* to **oakdns** and rebuilt as a Cargo workspace.

### Added
- Concurrent UDP and TCP server with bounded concurrency, EDNS(0) and truncation.
- Iterative resolver with bailiwick checking, a delegation cache and per-request query budgets, plus a forwarding mode.
- DNSSEC validation up to the IANA root trust anchors, including NSEC/NSEC3 denial of existence.
- Answer cache with negative caching (RFC 2308).
- Authoritative zones from zone files, with referrals, wildcards and DNSSEC for pre-signed zones.
- `oakdns sign-zone` for ECDSA P-256 zone signing.
- TOML configuration, recursion ACLs, `--check`, SIGHUP zone reload, graceful shutdown.
- CI (fmt, clippy, tests on Linux/macOS/Windows, MSRV, docs, cargo-deny, Docker), release builds and container images.

### Changed
- Name compression when writing, preserved unknown record types (RFC 3597), and EDNS extended response codes.

### Fixed
- Compression pointers that point forward or loop are rejected.
- Out-of-bailiwick records from upstream servers are discarded instead of trusted.
- Bailiwick checks compare whole labels, so `evilexample.com` is not treated as part of `example.com`.
- Upstream replies must match the query ID and question, and arrive on a random source port.
- Upstream timeouts no longer block the server.

[Unreleased]: https://github.com/HilthonTT/federation/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/HilthonTT/federation/releases/tag/v0.2.0
