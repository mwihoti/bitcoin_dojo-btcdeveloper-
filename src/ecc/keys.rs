use super::scalar::Scalar;
use super::curve::Point;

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
}
