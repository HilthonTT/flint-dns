<p align="center">
  <img src="assets/banner.svg" alt="oakdns: DNS, rooted in trust" width="100%">
</p>

<p align="center">
  A concurrent, caching, DNSSEC-validating recursive resolver and authoritative DNS server, written in Rust.
</p>

<p align="center">
  <a href="https://github.com/HilthonTT/federation/actions/workflows/ci.yml"><img src="https://github.com/HilthonTT/federation/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="MSRV 1.88">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>

---

## Features

- **Recursive resolution** from the root servers, or via upstream forwarders, with CNAME chasing and per-request query budgets.
- **DNSSEC validation** (RFC 4033–4035, 5155): a chain of trust anchored at the built-in IANA root keys (KSK-2017 and KSK-2024). Supports RSA/SHA-1/256/512, ECDSA P-256/P-384 and Ed25519, and verifies authenticated denial of existence with both NSEC and NSEC3, including opt-out. Bogus answers become `SERVFAIL`. Validated answers get the `AD` flag. Clients can opt out with `CD`.
- **Cache poisoning defenses** besides DNSSEC: random query IDs and source ports, connected sockets, reply/question matching, bailiwick scrubbing of every upstream response, downgrade-resistant proofs of insecure delegations, and glue that is never served as an answer.
- **Authoritative zones** from standard zone files: referrals with glue, wildcards, CNAME chains, empty non-terminals, negative answers with SOA, and DNSSEC records for pre-signed zones.
- **Zone signing** built in: `oakdns sign-zone` creates ECDSA P-256 keys, NSEC chains and signatures, and prints the DS record for your registrar.
- **Caching** with TTL decay, negative caching (RFC 2308), bounded size, and short lifetimes for bogus data.
- **UDP and TCP** on every listen address, EDNS(0), truncation with TCP fallback, and bounded concurrency so overload drops work instead of exhausting memory.
- **Operations**: TOML configuration, `--check`, recursion ACLs, zone reload on `SIGHUP`, graceful shutdown, structured logs, Docker image and a hardened systemd unit.

## Quick start

```sh
cargo build --release
./target/release/oakdns --config config/oakdns.toml
```

In another terminal:

```sh
dig @127.0.0.1 -p 2053 example.com +dnssec      # recursive, validated (flags: ad)
dig @127.0.0.1 -p 2053 www.example.internal     # authoritative (flags: aa)
dig @127.0.0.1 -p 2053 dnssec-failed.org        # SERVFAIL: broken DNSSEC
dig @127.0.0.1 -p 2053 dnssec-failed.org +cd    # answered anyway with checking disabled
```

Without `--config`, oakdns runs as a validating recursive resolver on `127.0.0.1:2053`.

## Configuration

All settings live in one TOML file. [`config/oakdns.toml`](config/oakdns.toml) documents every key with its default value. Run `oakdns --config <file> --check` to validate a configuration and its zone files without starting the server.

| Section | Purpose |
| --- | --- |
| `[server]` | Listen addresses (UDP+TCP), EDNS buffer size, concurrency and connection limits |
| `[recursion]` | On/off, client ACL, forwarders, DNSSEC validation, timeouts |
| `[cache]` | Size and TTL bounds |
| `[[zones]]` | Authoritative zones: `origin` and `file` |

> **Never open recursion to the internet** (`allow = ["0.0.0.0/0"]`) on a public address. Open resolvers get abused for DDoS amplification, so oakdns warns at startup if you do.

Log verbosity follows `RUST_LOG` (for example `RUST_LOG=debug`). Logs go to stderr.

## Hosting your own zones

Write a standard zone file (see [`config/zones/example.internal.zone`](config/zones/example.internal.zone)) and list it under `[[zones]]`. To serve it with DNSSEC:

```sh
oakdns sign-zone --origin example.com \
  --zone zones/example.com.zone \
  --keys /etc/oakdns/keys \
  --out zones/example.com.signed.zone
```

The first run creates a key-signing key and a zone-signing key. Back them up: they are private. The command prints the DS record to publish at your registrar. Point the zone's `file` at the signed output and send `SIGHUP` (or `systemctl reload oakdns`) to load it. Signatures are valid for 30 days by default (`--validity-days`), so **re-sign on a schedule** well before they expire, for example weekly from cron.

## Deployment

- **Binaries**: every `v*` tag publishes builds for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows on the Releases page.
- **Docker**: `docker run -p 53:2053/udp -p 53:2053/tcp ghcr.io/hilthontt/oakdns`. Mount your own `/etc/oakdns` to change the config.
- **systemd**: [`contrib/systemd/oakdns.service`](contrib/systemd/oakdns.service) binds port 53 through a capability rather than root, and enables systemd's sandboxing.

## Project layout

```text
bin/              the `oakdns` executable: CLI, config, signals
crates/proto/     wire format, zone files, DNSSEC primitives and signer
crates/resolver/  cache, upstream client, iterative recursor, chain-of-trust validator
crates/server/    authoritative zones, request handler, ACLs, UDP/TCP transports
config/           example configuration and zone
contrib/          systemd unit
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) walks through how a query flows through these crates.

## Development

```sh
cargo test --workspace                                         # unit + integration tests
cargo test -p oakdns-resolver --test live -- --ignored       # against the real internet
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

The integration test in [`crates/server/tests/hierarchy.rs`](crates/server/tests/hierarchy.rs) runs a private signed DNS tree (root, TLD and zones) on loopback addresses. It checks validation, broken and stripped signatures, insecure delegations, and a malicious server attempting cache poisoning. It needs Linux, which routes all of `127.0.0.0/8` to loopback.

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Limitations

oakdns is young. Known gaps, roughly in priority order:

- No response rate limiting (RRL) or per-client quotas beyond global concurrency limits.
- No zone transfers (AXFR/IXFR) and no NOTIFY. Secondaries must get zone files another way.
- No DNS-over-TLS / DNS-over-HTTPS / DNS-over-QUIC.
- The signer produces NSEC, not NSEC3, and re-signing isn't automatic.
- The validator doesn't verify the "no closer match" proof for wildcard-expanded answers, or DNAME-synthesized CNAMEs.
- No metrics endpoint, aggressive NSEC caching (RFC 8198), or query coalescing.

## License

[MIT](LICENSE)
