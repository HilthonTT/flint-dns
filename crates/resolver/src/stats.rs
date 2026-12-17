//! Resolver counters, exported as metrics by the server.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) cache_hits: AtomicU64,
    pub(crate) cache_misses: AtomicU64,
    pub(crate) coalesced: AtomicU64,
    pub(crate) nsec_synthesized: AtomicU64,
    pub(crate) upstream_queries: AtomicU64,
    pub(crate) upstream_failures: AtomicU64,
    pub(crate) upstream_hedged: AtomicU64,
    pub(crate) stale_served: AtomicU64,
    pub(crate) prefetches: AtomicU64,
}

impl Counters {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Stats {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Stats {
            cache_hits: get(&self.cache_hits),
            cache_misses: get(&self.cache_misses),
            coalesced: get(&self.coalesced),
            nsec_synthesized: get(&self.nsec_synthesized),
            upstream_queries: get(&self.upstream_queries),
            upstream_failures: get(&self.upstream_failures),
            upstream_hedged: get(&self.upstream_hedged),
            stale_served: get(&self.stale_served),
            prefetches: get(&self.prefetches),
            cache_entries: 0,
        }
    }
}

/// A point-in-time copy of the resolver's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Client questions answered from the cache.
    pub cache_hits: u64,
    /// Client questions that needed resolution.
    pub cache_misses: u64,
    /// Client questions that joined a resolution already in progress.
    pub coalesced: u64,
    /// Negative answers synthesized from cached NSEC records (RFC 8198).
    pub nsec_synthesized: u64,
    /// Queries sent to upstream servers.
    pub upstream_queries: u64,
    /// Upstream queries that failed (timeouts, errors, bad replies).
    pub upstream_failures: u64,
    /// Upstream queries sent in parallel because an earlier server was slow.
    pub upstream_hedged: u64,
    /// Expired answers served because resolution failed (RFC 8767).
    pub stale_served: u64,
    /// Background refreshes of answers close to expiry.
    pub prefetches: u64,
    /// Answers currently cached.
    pub cache_entries: u64,
}
