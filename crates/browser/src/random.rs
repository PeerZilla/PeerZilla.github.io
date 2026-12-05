//! `crypto.getRandomValues` adapter. Fails closed; never falls back to Math.random.

use peerzilla_core::invite::RandomSource;
use peerzilla_core::CoreError;

#[derive(Clone, Copy, Debug, Default)]
pub struct BrowserRandom;

impl RandomSource for BrowserRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        let crypto = crate::window().crypto().map_err(|_| CoreError::Random)?;
        for chunk in buf.chunks_mut(65536) {
            crypto
                .get_random_values_with_u8_array(chunk)
                .map_err(|_| CoreError::Random)?;
        }
        Ok(())
    }
}
