//! The fixed 12-byte message header.

use crate::error::Result;
use crate::wire::{Reader, Writer};

pub const HEADER_LEN: usize = 12;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub z: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
    /// Low four bits of the response code (see `Message::rcode`).
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    pub fn read(r: &mut Reader<'_>) -> Result<Header> {
        let id = r.read_u16()?;
        let a = r.read_u8()?;
        let b = r.read_u8()?;
        Ok(Header {
            id,
            response: a & 0x80 != 0,
            opcode: (a >> 3) & 0x0F,
            authoritative: a & 0x04 != 0,
            truncated: a & 0x02 != 0,
            recursion_desired: a & 0x01 != 0,
            recursion_available: b & 0x80 != 0,
            z: b & 0x40 != 0,
            authentic_data: b & 0x20 != 0,
            checking_disabled: b & 0x10 != 0,
            rcode: b & 0x0F,
            qdcount: r.read_u16()?,
            ancount: r.read_u16()?,
            nscount: r.read_u16()?,
            arcount: r.read_u16()?,
        })
    }

    pub fn write(&self, w: &mut Writer) -> Result<()> {
        w.write_u16(self.id)?;
        w.write_u8(
            (self.response as u8) << 7
                | (self.opcode & 0x0F) << 3
                | (self.authoritative as u8) << 2
                | (self.truncated as u8) << 1
                | self.recursion_desired as u8,
        )?;
        w.write_u8(
            (self.recursion_available as u8) << 7
                | (self.z as u8) << 6
                | (self.authentic_data as u8) << 5
                | (self.checking_disabled as u8) << 4
                | (self.rcode & 0x0F),
        )?;
        w.write_u16(self.qdcount)?;
        w.write_u16(self.ancount)?;
        w.write_u16(self.nscount)?;
        w.write_u16(self.arcount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_round_trip() {
        let h = Header {
            id: 0xBEEF,
            response: true,
            opcode: 2,
            authoritative: true,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            z: false,
            authentic_data: true,
            checking_disabled: false,
            rcode: 3,
            qdcount: 1,
            ancount: 2,
            nscount: 3,
            arcount: 4,
        };
        let mut w = Writer::new(512);
        h.write(&mut w).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(Header::read(&mut Reader::new(&bytes)).unwrap(), h);
    }
}
