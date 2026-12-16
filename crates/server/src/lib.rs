//! The oakdns DNS server: authoritative zones, recursion via
//! [`oakdns_resolver`], and concurrent UDP/TCP transports.

pub mod acl;
pub mod authority;
pub mod handler;
pub mod ratelimit;
pub mod transport;

pub use acl::Acl;
pub use authority::{AuthAnswer, Zone, ZoneSet};
pub use handler::{Handler, Transport};
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use transport::{Server, ServerConfig};
