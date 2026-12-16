use crate::error::Result;

pub struct BytePacketBuffer {
    pub buf: [u8; 512],
    pub pos: usize,
}

impl BytePacketBuffer {
    /// This gives us a fresh buffer for holding the packet contents, and a
    /// field for keeping track of where we are.
    pub fn new() -> BytePacketBuffer {
        BytePacketBuffer {
            buf: [0; 512],
            pos: 0,
        }
    }

    /// Current position within buffer
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Step the buffer position forward a specific number of steps
    #[allow(dead_code)]
    pub fn step(&mut self, steps: usize) -> Result<()> {
        self.pos += steps;
        Ok(())
    }

    /// Change the buffer position
    pub fn seek(&mut self, pos: usize) -> Result<()> {
        self.pos = pos;

        Ok(())
    }

    /// Read a single byte and move the position one step forward
    pub fn read(&mut self) -> Result<u8> {
        if self.pos >= 512 {
            return Err("End of buffer".into());
        }

        let res = self.buf[self.pos];
        self.pos += 1;

        Ok(res)
    }

    /// Get a single byte, without changing the buffer position
    pub fn get(&mut self, pos: usize) -> Result<u8> {
        if pos >= 512 {
            return Err("End of buffer".into());
        }

        Ok(self.buf[pos])
    }

    /// Get a range of bytes
    pub fn get_range(&mut self, start: usize, len: usize) -> Result<&[u8]> {
        if start + len > 512 {
            return Err("End of buffer".into());
        }
        Ok(&self.buf[start..start + len as usize])
    }

    /// Read two bytes, stepping two steps forward
    pub fn read_u16(&mut self) -> Result<u16> {
        let res = ((self.read()? as u16) << 8) | (self.read()? as u16);

        Ok(res)
    }

    /// Read four bytes, stepping four steps forward
    pub fn read_u32(&mut self) -> Result<u32> {
        let res = ((self.read()? as u32) << 24)
            | ((self.read()? as u32) << 16)
            | ((self.read()? as u32) << 8)
            | ((self.read()? as u32) << 0);

        Ok(res)
    }

    /// Read a qname
    ///
    /// The tricky part: Reading domain names, taking labels into consideration.
    /// Will take something like [3]www[6]google[3]com[0] and append
    /// www.google.com to outstr.
    pub fn read_qname(&mut self, outstr: &mut String) -> Result<()> {
        // Since we might encounter jumps, we'll keep track of our position
        // locally as opposed to using the position within the struct. This
        // allows us to move the shared position to a point past our current
        // qname, while keeping track of our progress on the current qname
        // using this variable.
        let mut pos = self.pos();

        // track whether or not we've jumped
        let mut jumped = false;
        let max_jumps = 5;
        let mut jumps_performed = 0;

        // Our delimiter which we append for each label. Since we don't want a
        // dot at the beginning of the domain name we'll leave it empty for now
        // and set it to "." at the end of the first iteration.
        let mut delim = "";

        loop {
            // DNS Packets are untrusted data, so we need to be paranoid. Someone
            // can craft a packet with a cycle in the jump instruction. This guards
            // against such packets
            if jumps_performed > max_jumps {
                return Err(format!("Limit of {} jumps executed", max_jumps).into());
            }

            // At this point, we're always at the beginning of a label. Recall
            // that labels start with a length byte
            let len = self.get(pos)?;

            // If len has two most significant bit are set, it represents a
            // jump to some other offset in the packet.
            if (len & 0xC0) == 0xC0 {
                // Update the buffer position to a point past the current
                // label. We don't need to touch it any further.
                if !jumped {
                    self.seek(pos + 2)?;
                }

                // Read another byte, calculate offset and perform the jump by
                // updating our local position variable
                let b2 = self.get(pos + 1)? as u16;
                let offset = (((len as u16) ^ 0xC0) << 8) | b2;
                pos = offset as usize;

                // Indicate that a jump was performed
                jumped = true;
                jumps_performed += 1;

                continue;
            }
            // The base scenario, where we're reading a single label and
            // appending it to the output:
            else {
                // Move a single byte forward to move past the length byte.
                pos += 1;

                // Domain names are terminated by an empty label of length 0
                // so if the length is zero we're done.
                if len == 0 {
                    break;
                }

                // Append the delimiter to our output buffer first.
                outstr.push_str(delim);

                // Extract the actual ASCII bytes for this label and append them
                // to the output buffer.
                let str_buffer = self.get_range(pos, len as usize)?;
                outstr.push_str(&String::from_utf8_lossy(str_buffer).to_lowercase());

                delim = ".";

                // Move forward the full length of the label.
                pos += len as usize;
            }
        }

        if !jumped {
            self.seek(pos)?;
        }

        Ok(())
    }

    fn write(&mut self, val: u8) -> Result<()> {
        if self.pos >= 512 {
            return Err("End of buffer".into());
        }

        self.buf[self.pos] = val;
        self.pos += 1;

        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<()> {
        self.write(val)?;

        Ok(())
    }

    pub fn write_u16(&mut self, val: u16) -> Result<()> {
        self.write((val >> 8) as u8)?;
        self.write((val & 0xFF) as u8)?;

        Ok(())
    }

    pub fn write_u32(&mut self, val: u32) -> Result<()> {
        self.write(((val >> 24) & 0xFF) as u8)?;
        self.write(((val >> 16) & 0xFF) as u8)?;
        self.write(((val >> 8) & 0xFF) as u8)?;
        self.write(((val >> 0) & 0xFF) as u8)?;

        Ok(())
    }

    pub fn write_qname(&mut self, qname: &str) -> Result<()> {
        // Skip empty labels so that the root name ("") and fully qualified
        // names with a trailing dot ("google.com.") don't emit a stray
        // zero-length label before the terminator.
        for label in qname.split('.').filter(|l| !l.is_empty()) {
            let len = label.len();
            if len > 0x3f {
                return Err("Single label exceeds 63 characters of length".into());
            }

            self.write_u8(len as u8)?;
            for b in label.as_bytes() {
                self.write_u8(*b)?;
            }
        }

        self.write(0)?;

        Ok(())
    }

    pub fn set(&mut self, pos: usize, val: u8) -> Result<()> {
        if pos >= 512 {
            return Err("End of buffer".into());
        }

        self.buf[pos] = val;

        Ok(())
    }

    pub fn set_u16(&mut self, pos: usize, val: u16) -> Result<()> {
        self.set(pos, (val >> 8) as u8)?;
        self.set(pos + 1, (val & 0xFF) as u8)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_rejects_out_of_bounds_position() {
        let mut buffer = BytePacketBuffer::new();
        assert!(buffer.get(511).is_ok());
        assert!(buffer.get(512).is_err());
    }

    #[test]
    fn read_qname_errors_on_jump_past_end_of_buffer() {
        let mut buffer = BytePacketBuffer::new();
        // Compression pointer to offset 0x3FFF, far past the 512-byte buffer.
        buffer.buf[0] = 0xFF;
        buffer.buf[1] = 0xFF;

        let mut name = String::new();
        assert!(buffer.read_qname(&mut name).is_err());
    }

    #[test]
    fn read_qname_reads_label_ending_at_end_of_buffer() {
        let mut buffer = BytePacketBuffer::new();
        // A 3-byte label "com" whose last byte is the final byte of the buffer.
        buffer.buf[508] = 3;
        buffer.buf[509..512].copy_from_slice(b"com");
        buffer.seek(508).unwrap();

        let mut name = String::new();
        // The terminating zero-length label would be at 512, so this still
        // errors, but on the terminator rather than on the label itself.
        let err = buffer.read_qname(&mut name).unwrap_err();
        assert_eq!(name, "com");
        assert_eq!(err.to_string(), "End of buffer");
    }

    #[test]
    fn get_range_allows_range_ending_at_end_of_buffer() {
        let mut buffer = BytePacketBuffer::new();
        assert_eq!(buffer.get_range(508, 4).unwrap().len(), 4);
        assert!(buffer.get_range(508, 5).is_err());
    }

    #[test]
    fn set_rejects_out_of_bounds_position() {
        let mut buffer = BytePacketBuffer::new();
        assert!(buffer.set(511, 1).is_ok());
        assert!(buffer.set(512, 1).is_err());
        assert!(buffer.set_u16(511, 1).is_err());
    }

    #[test]
    fn write_qname_handles_root_and_trailing_dot() {
        let mut buffer = BytePacketBuffer::new();
        buffer.write_qname("").unwrap();
        assert_eq!(buffer.pos(), 1);
        assert_eq!(buffer.buf[0], 0);

        let mut buffer = BytePacketBuffer::new();
        buffer.write_qname("google.com.").unwrap();
        assert_eq!(&buffer.buf[..buffer.pos()], b"\x06google\x03com\x00");

        buffer.seek(0).unwrap();
        let mut name = String::new();
        buffer.read_qname(&mut name).unwrap();
        assert_eq!(name, "google.com");
    }
}
