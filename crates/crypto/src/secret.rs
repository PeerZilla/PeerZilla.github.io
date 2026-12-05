//! Secret byte containers: zeroized on drop, never Debug-printed or serialized.

use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> core::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Fills a buffer from the platform CSPRNG (Web Crypto on wasm). Fails closed.
pub fn random<const N: usize>() -> Result<[u8; N], crate::CryptoError> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| crate::CryptoError::Random)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts() {
        assert_eq!(format!("{:?}", Secret::new([7u8; 4])), "Secret(..)");
    }

    #[test]
    fn random_differs() {
        assert_ne!(random::<32>().unwrap(), random::<32>().unwrap());
    }
}
