//! Resource records.

use std::fmt;

use crate::error::Result;
use crate::name::fqdn;
use crate::rdata::RData;
use crate::types::{CLASS_IN, RecordType};
use crate::wire::{Reader, Writer};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Record {
    /// Normalized owner name.
    pub name: String,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    pub fn new(name: impl Into<String>, ttl: u32, rdata: RData) -> Record {
        Record {
            name: name.into(),
            class: CLASS_IN,
            ttl,
            rdata,
        }
    }

    pub fn rtype(&self) -> RecordType {
        self.rdata.rtype()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Record> {
        let name = r.read_name()?;
        let rtype = RecordType::from(r.read_u16()?);
        let class = r.read_u16()?;
        let mut ttl = r.read_u32()?;
        let rdlen = r.read_u16()? as usize;
        let rdata = RData::decode(rtype, r, rdlen)?;
        // RFC 2181 section 8: TTLs with the top bit set are treated as zero.
        // (OPT reuses the TTL field for flags, so it is left untouched.)
        if rtype != RecordType::OPT && ttl > i32::MAX as u32 {
            ttl = 0;
        }
        Ok(Record {
            name,
            class,
            ttl,
            rdata,
        })
    }

    pub fn write(&self, w: &mut Writer, compress: bool) -> Result<()> {
        w.write_name(&self.name, compress)?;
        w.write_u16(self.rtype().to_u16())?;
        w.write_u16(self.class)?;
        w.write_u32(self.ttl)?;
        let len_pos = w.len();
        w.write_u16(0)?;
        self.rdata.encode(w, compress)?;
        let rdlen = w.len() - len_pos - 2;
        w.patch_u16(len_pos, rdlen as u16)
    }
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = if self.class == CLASS_IN {
            "IN".to_string()
        } else {
            format!("CLASS{}", self.class)
        };
        write!(
            f,
            "{} {} {} {} {}",
            fqdn(&self.name),
            self.ttl,
            class,
            self.rtype(),
            self.rdata
        )
    }
}
