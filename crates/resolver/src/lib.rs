//! Caching, DNSSEC-validating recursive resolver.
//!
//! [`Resolver`] resolves names iteratively from the root servers (or via
//! configured forwarders), caches answers, and validates them against the
//! DNSSEC chain of trust anchored at the root.

mod aggressive;
pub mod cache;
pub mod client;
mod encrypted;
mod lru;
mod recursor;
mod servers;
mod stats;
mod validator;

pub use cache::{Cache, CacheConfig, CachedAnswer, Hit};
pub use encrypted::{Protocol, Upstream};
pub use recursor::{Answer, ROOT_HINTS, Resolver, ResolverConfig};
pub use stats::Stats;
