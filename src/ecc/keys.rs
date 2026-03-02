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
}
