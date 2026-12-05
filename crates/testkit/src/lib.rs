//! Deterministic test doubles shared across PeerZilla crates: a controllable
//! clock (including sleep/resume and wall-clock jumps), a seeded random source,
//! and a sink that fails after a byte budget.

use peerzilla_core::clock::{Clock, ClockSample};
use peerzilla_core::error::CoreError;
use peerzilla_core::invite::RandomSource;

/// Manually advanced clock. Monotonic and wall time move independently so tests
/// can model suspend/resume and wall-clock corrections.
#[derive(Clone, Copy, Debug, Default)]
pub struct ManualClock {
    monotonic_ms: f64,
    wall_ms: f64,
}

impl ManualClock {
    pub fn new(monotonic_ms: f64, wall_ms: f64) -> Self {
        Self {
            monotonic_ms,
            wall_ms,
        }
    }

    /// Normal passage of time: both clocks advance together.
    pub fn advance(&mut self, secs: f64) {
        self.monotonic_ms += secs * 1000.0;
        self.wall_ms += secs * 1000.0;
    }

    /// Device sleep: wall time passes while the monotonic clock is paused.
    pub fn suspend(&mut self, secs: f64) {
        self.wall_ms += secs * 1000.0;
    }

    /// Wall-clock correction (either direction) without monotonic change.
    pub fn jump_wall(&mut self, secs: f64) {
        self.wall_ms += secs * 1000.0;
    }

    pub fn now(&self) -> ClockSample {
        self.sample()
    }
}

impl Clock for ManualClock {
    fn monotonic_ms(&self) -> f64 {
        self.monotonic_ms
    }
    fn wall_ms(&self) -> f64 {
        self.wall_ms
    }
}

/// Seeded deterministic generator (LCG). Never for production entropy.
#[derive(Clone, Debug)]
pub struct SeqRandom(pub u64);

impl RandomSource for SeqRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        for b in buf {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

/// Random source that always fails, to prove fail-closed behaviour.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailingRandom;

impl RandomSource for FailingRandom {
    fn fill(&mut self, _buf: &mut [u8]) -> Result<(), CoreError> {
        Err(CoreError::Random)
    }
}

/// In-memory sink that accepts at most `budget` bytes, then reports a write error.
#[derive(Clone, Debug, Default)]
pub struct FaultySink {
    pub data: Vec<u8>,
    budget: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkFull;

impl FaultySink {
    pub fn with_budget(budget: usize) -> Self {
        Self {
            data: Vec::new(),
            budget,
        }
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<(), SinkFull> {
        if self.data.len() + bytes.len() > self.budget {
            return Err(SinkFull);
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peerzilla_core::clock::InviteAge;

    #[test]
    fn suspend_is_detected_by_invitation_age() {
        let mut c = ManualClock::new(1_000.0, 1_700_000_000_000.0);
        let mut age = InviteAge::new(c.now(), 120.0).unwrap();
        c.advance(10.0);
        assert!(age.valid(c.now(), false));
        c.suspend(300.0);
        assert!(!age.valid(c.now(), false));
    }

    #[test]
    fn seq_random_is_deterministic_and_failing_random_fails() {
        let (mut a, mut b) = (SeqRandom(1), SeqRandom(1));
        assert_eq!(a.array::<8>().unwrap(), b.array::<8>().unwrap());
        assert!(FailingRandom.array::<4>().is_err());
    }

    #[test]
    fn faulty_sink_rejects_past_budget() {
        let mut s = FaultySink::with_budget(4);
        assert!(s.write(b"abc").is_ok());
        assert_eq!(s.write(b"de"), Err(SinkFull));
        assert_eq!(s.data, b"abc");
    }
}
