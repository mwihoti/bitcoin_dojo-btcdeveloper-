use std::io::Read;
use super::tx_input::TxInput;
use crate::utils::varint::decode_varint;
use super::tx_output::TxOutput;
#[derive(Clone, Debug, PartialEq)]
pub struct Tx {
    pub version: u32,
    pub tx_ins: Vec<TxInput>,
    pub tx_outs: Vec<TxOutput>,
    pub locktime: u32,
}

impl Tx {
    pub fn new(version: u32, tx_ins: Vec<TxInput>, tx_outs: Vec<TxOutput>, locktime: u32 ) -> Self {
        Self {
            version,
            tx_ins,
            tx_outs,
            locktime,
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
        let num_inputs = decode_varint(&mut reader)?;

        let mut tx_ins = Vec::new();
        for _ in 0..num_inputs {
            tx_ins.push(TxInput::parse(&mut reader)?);
        }
        let num_outputs = decode_varint(&mut reader)?;
        let mut tx_outs = Vec::new();
        for _ in 0..num_outputs {
            tx_outs.push(TxOutput::parse(&mut reader)?);
        }

        // parse locktime (4 bytes, little-endian)
        
        let mut locktime_bytes = [0u8; 4];
        reader.read_exact(&mut locktime_bytes)?;
        let locktime = u32::from_le_bytes(locktime_bytes);

        Ok(Self::new(version, tx_ins, tx_outs, locktime))

    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn print_tx_version() {
        // Updated to include 1 input marker (0x01) after version
        let raw_tx_bytes = vec![
            0x01, 0x00, 0x00, 0x00, // Version 1
            0x00,                   // 0 inputs (VarInt)
            0x00, // outputs,
            0x00, 0x00, 0x00, 0x00 // locktime
        ];
        
        let cursor = Cursor::new(raw_tx_bytes);
        let result = Tx::parse(cursor);

        match result {
            Ok(tx) => {
                println!("\n=================================================");
                println!("Successfully parsed Transaction!");
                println!("Version: {}", tx.version);
                println!("Number of inputs: {}", tx.tx_ins.len());
                println!("Number of outputs: {}", tx.tx_outs.len());
                println!("Locktime: {}", tx.locktime);
                println!("=================================================\n");
            },
            Err(e) => println!("Failed: {}", e),
        }
    }

}
