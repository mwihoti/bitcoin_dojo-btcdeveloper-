use super::scalar::Scalar;
use super::curve::Point;
use super::field::FieldElement;
use num_bigint::BigUint;

#[derive(Debug, Clone)]
pub struct PrivateKey {
    scalar: Scalar,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PublicKey {
    point: Point,
}

impl PrivateKey {
    pub fn new() -> Self {
        // Write your implementation
        Self {
            scalar: Scalar::random(),
        }
    }
    
    pub fn from_scalar(scalar: Scalar) -> Self {
        Self { scalar }
    }
    
    pub fn public_key(&self) -> PublicKey {
        // Write your implementation
        let generator = Point::generator();
        let point = generator.multiply(&self.scalar);
        PublicKey { point }
    }
    
    pub fn scalar(&self) -> &Scalar {
        &self.scalar
    }
  
}

impl Default for PrivateKey {
    fn default() -> Self {
        Self::new()
    }
}

impl PublicKey {
    pub fn point(&self) -> &Point {
        &self.point
    }

      pub fn to_sec(&self, compressed: bool) -> Vec<u8> {
        // Write your implementation
        // standard efficiency cryptography router
        if compressed {
            self.sec_compressed()
        } else {
            self.sec_uncompressed()
        }
    }
    
    fn sec_compressed(&self) -> Vec<u8> {
        let x = self.point.x().as_ref().unwrap();
        let y = self.point.y().as_ref().unwrap();

        let y_bytes = y.to_bytes_fixed(32);
        // If the last bit is 0, the number is even. If it's 1, the number is odd. 
        let prefix = if y_bytes[31] & 1 == 0 {
            0x02
        }  else {
            0x03
        };

        let mut result = vec![prefix];
        result.extend(x.to_bytes_fixed(32));
        result
    }

    fn sec_uncompressed(&self) -> Vec<u8> {
        let x = self.point.x().as_ref().unwrap();
        let y = self.point.y().as_ref().unwrap();

        let mut result = vec![0x04]; // add marker reading    
        result.extend(x.to_bytes_fixed(32));
        result.extend(y.to_bytes_fixed(32));
        result
    }

    // Parse a SEC format public key (compressed or uncompressed)
    /// Compressed format: 33 bytes [0x02/0x03, x_coordinate (32 bytes)]
    /// Uncompressed format: 65 bytes [0x04, x_coordinate (32 bytes), y_coordinate (32 bytes)]
    pub fn parse(sec_bytes: &[u8]) -> Result<Self, &'static str> {
        match sec_bytes.len() {
            65 => Self::parse_uncompressed(sec_bytes),
            33 => Self::parse_compressed(sec_bytes),
            _ => Err("Invalid SEC format: expected 33 bytes (compressed) or 65 bytes (uncompressed)"),
        }
    }

    fn parse_uncompressed(sec_bytes: &[u8]) -> Result<Self, &'static str> {
        if sec_bytes[0] != 0x04 {
            return Err("Invalid uncompressed SEC: must start with 0x04");
        }

        let x = FieldElement::from_bytes(&sec_bytes[1..33]);
        let y = FieldElement::from_bytes(&sec_bytes[33..65]);

        let point = Point::new(Some(x), Some(y));
        Ok(PublicKey { point })
    }

    fn parse_compressed(sec_bytes: &[u8]) -> Result<Self, &'static str> {
        if sec_bytes[0] != 0x02 && sec_bytes[0] != 0x03 {
            return Err("Invalid compressed SEC: must start with 0x02 or 0x03");
        }
        let is_even = sec_bytes[0] == 0x02;
        let x = FieldElement::from_bytes(&sec_bytes[1..33]);

        // y^2 = x^3 + 7
        let x_cubed = x.pow_biguint(&BigUint::from(3u32));
        let seven = FieldElement::new(BigUint::from(7u32));
        let y_squared = x_cubed + seven;
        // compute y = √(y²)
        let y = y_squared.sqrt();

        // sqrt() gives us one root - check if it's the right parity
        let y_bytes = y.to_bytes_fixed(32);
        let y_is_even = y_bytes[31] & 1 == 0;

        // if parity doesn't match, use other root: p - y
        let final_y = if y_is_even == is_even {
            y
        } else {
            let p = y.prime().clone();
            FieldElement::new(p - y.value())
        };

        let point = Point::new(Some(x), Some(final_y));
        Ok(PublicKey { point })
    }
}
 