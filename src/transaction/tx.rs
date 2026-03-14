use std::io::Read;

#[derive(Clone)]
pub struct Tx {
    pub version: u32,
}

impl Tx {
    pub fn new(version: u32 ) -> Self {
        Self {
            version
        }
    }

    // Parse the first 4 bytes of a transaction and interpret them as a little-endian 32-bit integer.
    pub fn parse<R: Read>(mut reader: R) -> Result<Self, Box<dyn std::error::Error>> {
        // Write your implementation
        // create a 4 byte buffer
        let mut version_bytes = [0u8; 4];

        // read exactly 4 bytes from the reader in to the buffer
        reader.read_exact(&mut version_bytes)?;

        // interpret the 4 bytes as 32-bit little-endian integer
        let version = u32::from_le_bytes(version_bytes);

        Ok(Self::new(version))

    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn print_tx_version() {
        let raw_version_bytes = vec![0x01, 0x00, 0x00, 0x00];

        let cursor = Cursor::new(raw_version_bytes);

        let result = Tx::parse(cursor);

        // print the result to console

        match result {
            Ok(tx) => {
               println!("\n=================================================");
               println!("Sucessfully parsed Transaction!");
               println!("Transaction Version: {}", tx.version);
               println!("\n=================================================");

            },
            Err(e) => {
                println!("Failed to parse transaction: {}", e);
            }
        }

        
    }
}
