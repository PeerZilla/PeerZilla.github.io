//! Pairing attempt gates (doc 03). Both are tab-local; a reload loses them.

use crate::clock::{AdmissionClock, ClockSample};

pub const SENDER_FAIL_PER_MINUTE: usize = 10;
pub const SENDER_FAIL_PER_HOUR: usize = 100;
pub const SENDER_MAX_HANDSHAKES: usize = 2;
/// Separate bounded admission rate for legitimate capability holders.
pub const SENDER_SUCCESS_PER_MINUTE: usize = 10;
pub const RECEIVER_STARTS_PER_MINUTE: usize = 3;

/// Why the sender gate refused an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateRefusal {
    RateLimited,
    Busy,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Pending,
    Failed,
    Succeeded,
}

#[derive(Clone, Copy, Debug)]
struct Attempt {
    id: u64,
    start: f64,
    outcome: Outcome,
}

/// Handle for one admitted pairing attempt; resolve exactly once.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct AttemptToken(u64);

/// Sender-side rolling attempt gate for one share, across all aliases and QR routes.
///
/// Pending attempts are debited from both failure windows until resolved; a
/// failure stays debited for the full credible window; success releases the
/// failure debit but counts against the separate admission rate. Clock doubt
/// never refunds budget.
#[derive(Debug, Default)]
pub struct SenderGate {
    clock: AdmissionClock,
    attempts: Vec<Attempt>,
    next_id: u64,
}

impl SenderGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn gc(&mut self, now: f64) {
        self.attempts.retain(|a| match a.outcome {
            Outcome::Pending => true,
            Outcome::Failed | Outcome::Succeeded => now - a.start < 3600.0,
        });
    }

    fn count(&self, now: f64, window: f64, pred: impl Fn(Outcome) -> bool) -> usize {
        self.attempts
            .iter()
            .filter(|a| pred(a.outcome) && now - a.start < window)
            .count()
    }

    pub fn in_flight(&self) -> usize {
        self.attempts
            .iter()
            .filter(|a| a.outcome == Outcome::Pending)
            .count()
    }

    /// Admits one attempt before any CPU-heavy PAKE work.
    pub fn try_begin(
        &mut self,
        sample: ClockSample,
        uncertain: bool,
    ) -> Result<AttemptToken, GateRefusal> {
        let now = self.clock.observe(sample, uncertain);
        self.gc(now);
        if self.in_flight() >= SENDER_MAX_HANDSHAKES {
            return Err(GateRefusal::Busy);
        }
        // Pending attempts count against both windows regardless of age.
        let pending = self.in_flight();
        let minute = self.count(now, 60.0, |o| o == Outcome::Failed) + pending;
        let hour = self.count(now, 3600.0, |o| o == Outcome::Failed) + pending;
        let ok_minute = self.count(now, 60.0, |o| o == Outcome::Succeeded);
        if minute >= SENDER_FAIL_PER_MINUTE
            || hour >= SENDER_FAIL_PER_HOUR
            || ok_minute >= SENDER_SUCCESS_PER_MINUTE
        {
            return Err(GateRefusal::RateLimited);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.attempts.push(Attempt {
            id,
            start: now,
            outcome: Outcome::Pending,
        });
        Ok(AttemptToken(id))
    }

    /// Records the outcome at resolution time.
    pub fn resolve(&mut self, token: AttemptToken, success: bool, sample: ClockSample) {
        let now = self.clock.observe(sample, false);
        if let Some(a) = self.attempts.iter_mut().find(|a| a.id == token.0) {
            a.outcome = if success {
                Outcome::Succeeded
            } else {
                Outcome::Failed
            };
            // A failure is debited from its resolution time onward.
            if !success {
                a.start = now;
            }
        }
    }
}

/// Receiver-side cap: one in-flight PAKE per explicit gesture and at most three
/// starts per rolling credible 60 seconds across all invitations.
#[derive(Debug, Default)]
pub struct ReceiverAdmission {
    clock: AdmissionClock,
    starts: Vec<f64>,
    in_flight: bool,
}

impl ReceiverAdmission {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start(&mut self, sample: ClockSample, explicit: bool, uncertain: bool) -> bool {
        let now = self.clock.observe(sample, uncertain);
        self.starts.retain(|t| now - t < 60.0);
        if !explicit
            || uncertain
            || !sample.is_valid()
            || self.in_flight
            || self.starts.len() >= RECEIVER_STARTS_PER_MINUTE
        {
            return false;
        }
        self.starts.push(now);
        self.in_flight = true;
        true
    }

    pub fn finish(&mut self) {
        self.in_flight = false;
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(m: f64, w: f64) -> ClockSample {
        ClockSample::new(m, w)
    }

    #[test]
    fn receiver_attempt_gate() {
        let mut g = ReceiverAdmission::new();
        assert!(!g.start(s(0.0, 1000.0), false, false));
        assert!(g.start(s(0.0, 1000.0), true, false));
        assert!(!g.start(s(1.0, 1001.0), true, false));
        g.finish();
        assert!(g.start(s(2.0, 1002.0), true, false));
        g.finish();
        assert!(g.start(s(3.0, 1003.0), true, false));
        g.finish();
        assert!(!g.start(s(59.0, 1059.0), true, false));
        assert!(g.start(s(60.0, 1060.0), true, false));
    }

    #[test]
    fn receiver_gate_clock_jump_cannot_refill() {
        let mut g = ReceiverAdmission::new();
        for i in 0..3 {
            let t = i as f64;
            assert!(g.start(s(t, 1000.0 + t), true, false));
            g.finish();
        }
        assert!(!g.start(s(2.0, 5000.0), true, false));
        assert!(!g.start(s(3.0, 5001.0), true, false));
        assert!(!g.start(s(1000.0, 6000.0), true, true));
        assert!(g.start(s(1060.0, 6060.0), true, false));
    }

    #[test]
    fn sender_two_handshakes_max() {
        let mut g = SenderGate::new();
        let a = g.try_begin(s(0.0, 0.0), false).unwrap();
        let _b = g.try_begin(s(0.0, 0.0), false).unwrap();
        assert_eq!(g.try_begin(s(0.0, 0.0), false), Err(GateRefusal::Busy));
        g.resolve(a, true, s(1.0, 1.0));
        assert!(g.try_begin(s(1.0, 1.0), false).is_ok());
    }

    #[test]
    fn sender_minute_and_hour_windows() {
        let mut g = SenderGate::new();
        let mut t = 0.0;
        for _ in 0..10 {
            let k = g.try_begin(s(t, t), false).unwrap();
            g.resolve(k, false, s(t, t));
            t += 1.0;
        }
        assert_eq!(g.try_begin(s(t, t), false), Err(GateRefusal::RateLimited));
        // first failure was at 0; it ages out at 60
        assert!(g.try_begin(s(60.0, 60.0), false).is_ok());
    }

    #[test]
    fn sender_hour_cap() {
        let mut g = SenderGate::new();
        let mut t = 0.0;
        let mut failures = 0;
        while t < 3600.0 {
            match g.try_begin(s(t, t), false) {
                Ok(k) => {
                    g.resolve(k, false, s(t, t));
                    failures += 1;
                }
                Err(e) => assert_eq!(e, GateRefusal::RateLimited),
            }
            t += 6.0;
        }
        assert_eq!(failures, 100);
    }

    #[test]
    fn sender_clock_discontinuity_grants_nothing() {
        let mut g = SenderGate::new();
        for i in 0..10 {
            let t = i as f64;
            let k = g.try_begin(s(t, t), false).unwrap();
            g.resolve(k, false, s(t, t));
        }
        // wall jumps an hour forward, monotonic stalls: no credible time elapses
        assert!(g.try_begin(s(10.0, 3700.0), false).is_err());
        assert!(g.try_begin(s(0.0, 3800.0), true).is_err());
    }

    #[test]
    fn sender_pending_attempts_are_debited() {
        let mut g = SenderGate::new();
        let mut t = 0.0;
        for _ in 0..9 {
            let k = g.try_begin(s(t, t), false).unwrap();
            g.resolve(k, false, s(t, t));
            t += 1.0;
        }
        let _pending = g.try_begin(s(t, t), false).unwrap();
        assert_eq!(g.try_begin(s(t, t), false), Err(GateRefusal::RateLimited));
    }

    #[test]
    fn sender_success_rate_is_bounded() {
        let mut g = SenderGate::new();
        for i in 0..SENDER_SUCCESS_PER_MINUTE {
            let t = i as f64;
            let k = g.try_begin(s(t, t), false).unwrap();
            g.resolve(k, true, s(t, t));
        }
        assert_eq!(
            g.try_begin(s(20.0, 20.0), false),
            Err(GateRefusal::RateLimited)
        );
    }
}
