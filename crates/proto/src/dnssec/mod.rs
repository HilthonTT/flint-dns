//! DNSSEC validation building blocks (RFC 4033-4035, 5155).
//!
//! The chain of trust itself is walked by the resolver (see
//! `resolver::validator`), which uses these primitives.

pub mod anchors;
pub mod crypto;
pub mod denial;
pub mod sign;
pub mod verify;

use std::fmt;

/// Outcome of validating a piece of data (RFC 4033 section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Security {
    /// Validation failed: the data is or may be forged.
    Bogus,
    /// Validation was not attempted (disabled, or checking disabled).
    Indeterminate,
    /// The data is provably not signed.
    Insecure,
    /// The data was validated up to a trust anchor.
    Secure,
}

impl Security {
    /// Combines the security of two parts of one answer (the weaker wins).
    pub fn and(self, other: Security) -> Security {
        self.min(other)
    }
}

impl fmt::Display for Security {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Security::Bogus => "bogus",
            Security::Indeterminate => "indeterminate",
            Security::Insecure => "insecure",
            Security::Secure => "secure",
        })
    }
}

/// Current time in DNSSEC (32-bit, wrapping) seconds.
pub fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}
