# Architecture

oakdns is a Cargo workspace with one binary and three library crates. Dependencies only point downward:

```text
bin (oakdns) ──► oakdns-server ──► oakdns-resolver ──► oakdns-proto
```

## `oakdns-proto`

Everything about bytes and records, with no I/O:

- `wire`: a bounds-checked `Reader` (compression pointers must point backwards) and a size-limited `Writer` that compresses names.
- `header`, `types`, `rdata`, `record`, `message`: typed messages, with EDNS(0) split out of the additional section. Unknown types round-trip as opaque bytes (RFC 3597).
- `name`: names are stored *normalized*: lowercase, no trailing dot, escaped. Compare them label-wise with `is_subdomain`, never with `ends_with`.
- `zonefile`: an RFC 1035 master-file parser.
- `dnssec`: key tags, DS digests, signature verification (`ring`), canonical RRset encoding, NSEC/NSEC3 proofs, root trust anchors, and the zone signer.

## `oakdns-resolver`

- `client`: one upstream exchange. Random ID and source port, a connected UDP socket, reply/question matching, TCP on truncation.
- `recursor`: `Resolver::resolve` checks the cache, then either asks forwarders or walks down from the closest known delegation. Every response is **scrubbed** to the bailiwick of the zone whose servers sent it before anything is used. Referrals must point strictly downward towards the query name. CNAME chains that leave a zone are re-resolved from scratch.
- `validator`: for each RRset, finds the signer's zone and its trusted keys. A zone's keys are trusted when its DNSKEY RRset is signed by a key matching the parent's validated DS set (or a root anchor). A zone is *insecure* only when the parent proves, with signed NSEC/NSEC3, that the delegation exists and has no DS. Zone trust is memoized with a TTL.
- `cache`: whole answers keyed by `(name, type)`, with TTL decay and bounds.

## `oakdns-server`

- `authority`: `Zone` implements RFC 1034 §4.3.2: referrals with glue, CNAME chains, wildcards, empty non-terminals and negative answers, adding RRSIG/NSEC/NSEC3 for DO queries to signed zones. `ZoneSet` picks the most specific zone.
- `handler`: request policy. Malformed requests get `FORMERR`, then opcode, class and EDNS checks. Authoritative data comes first, then recursion for clients in the ACL. Bogus answers become `SERVFAIL` unless `CD` is set, and DNSSEC records are stripped for clients without `DO`.
- `transport`: one task per UDP query (bounded by a semaphore), one task per TCP connection (bounded, with idle timeouts).

## `bin`

CLI parsing, TOML configuration, logging, `sign-zone`, SIGHUP reload, and graceful shutdown on SIGINT/SIGTERM.
