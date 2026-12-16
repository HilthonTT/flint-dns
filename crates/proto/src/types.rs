//! Record types, classes, opcodes and response codes.

use std::fmt;
use std::str::FromStr;

macro_rules! record_types {
    ($($variant:ident = $num:expr),* $(,)?) => {
        /// A DNS resource record type.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum RecordType {
            $($variant,)*
            Unknown(u16),
        }

        impl From<u16> for RecordType {
            fn from(n: u16) -> Self {
                match n {
                    $($num => RecordType::$variant,)*
                    n => RecordType::Unknown(n),
                }
            }
        }

        impl From<RecordType> for u16 {
            fn from(t: RecordType) -> u16 {
                match t {
                    $(RecordType::$variant => $num,)*
                    RecordType::Unknown(n) => n,
                }
            }
        }

        impl fmt::Display for RecordType {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(RecordType::$variant => f.write_str(stringify!($variant)),)*
                    RecordType::Unknown(n) => write!(f, "TYPE{n}"),
                }
            }
        }

        impl FromStr for RecordType {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                let upper = s.to_ascii_uppercase();
                $(if upper == stringify!($variant) { return Ok(RecordType::$variant); })*
                upper
                    .strip_prefix("TYPE")
                    .and_then(|n| n.parse::<u16>().ok())
                    .map(RecordType::from)
                    .ok_or_else(|| format!("unknown record type {s:?}"))
            }
        }
    };
}

record_types! {
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    HINFO = 13,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    DNAME = 39,
    OPT = 41,
    DS = 43,
    RRSIG = 46,
    NSEC = 47,
    DNSKEY = 48,
    NSEC3 = 50,
    NSEC3PARAM = 51,
    CDS = 59,
    CDNSKEY = 60,
    SVCB = 64,
    HTTPS = 65,
    CAA = 257,
    IXFR = 251,
    AXFR = 252,
    ANY = 255,
}

impl RecordType {
    pub fn to_u16(self) -> u16 {
        self.into()
    }

    /// Types that only exist to support DNSSEC and are hidden from clients
    /// that did not set the DO bit (unless explicitly queried).
    pub fn is_dnssec(self) -> bool {
        matches!(
            self,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    }
}

pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;
pub const CLASS_ANY: u16 = 255;

pub const OPCODE_QUERY: u8 = 0;
/// Zone change notification (RFC 1996).
pub const OPCODE_NOTIFY: u8 = 4;

/// A response code, including EDNS extended codes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Rcode(pub u16);

impl Rcode {
    pub const NOERROR: Rcode = Rcode(0);
    pub const FORMERR: Rcode = Rcode(1);
    pub const SERVFAIL: Rcode = Rcode(2);
    pub const NXDOMAIN: Rcode = Rcode(3);
    pub const NOTIMP: Rcode = Rcode(4);
    pub const REFUSED: Rcode = Rcode(5);
    /// A DNAME substitution would produce a name that is too long.
    pub const YXDOMAIN: Rcode = Rcode(6);
    /// Not authoritative for the zone (RFC 2136); also used for NOTIFY and
    /// transfers of zones we don't serve.
    pub const NOTAUTH: Rcode = Rcode(9);
    pub const BADVERS: Rcode = Rcode(16);
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            9 => "NOTAUTH",
            16 => "BADVERS",
            n => return write!(f, "RCODE{n}"),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_type_round_trips() {
        for n in [1u16, 28, 46, 65, 257, 9999] {
            assert_eq!(RecordType::from(n).to_u16(), n);
        }
        assert_eq!("aaaa".parse::<RecordType>().unwrap(), RecordType::AAAA);
        assert_eq!(
            "TYPE65534".parse::<RecordType>().unwrap(),
            RecordType::Unknown(65534)
        );
        assert_eq!(RecordType::Unknown(65534).to_string(), "TYPE65534");
        assert!("BOGUS".parse::<RecordType>().is_err());
    }
}
