//! Speed and ETA estimator (doc 04). Port of `examples/eta_reference.py`.
//! Times are seconds of local monotonic time; bytes are confirmed bytes.

use crate::clock::finite_time;
use crate::limits::MAX_TRANSFER_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EtaState {
    Invalid,
    Paused,
    Sampling,
    Estimating,
    Stalled,
    Verifying,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EtaSnapshot {
    pub state: EtaState,
    /// Blended useful throughput, bytes/second.
    pub rate: Option<f64>,
    /// Seconds remaining including the finalize allowance.
    pub eta: Option<f64>,
    pub confidence: Option<Confidence>,
}

impl EtaSnapshot {
    fn only(state: EtaState) -> Self {
        Self {
            state,
            rate: None,
            eta: None,
            confidence: None,
        }
    }
    fn with_rate(state: EtaState, rate: f64) -> Self {
        Self {
            state,
            rate: Some(rate),
            eta: None,
            confidence: None,
        }
    }
}

fn valid_bytes(v: u64) -> bool {
    v <= MAX_TRANSFER_BYTES
}

pub const FINISH_ALLOWANCE_S: f64 = 0.5;

#[derive(Clone, Debug)]
pub struct Estimator {
    t: f64,
    b: u64,
    last: f64,
    seen: (f64, u64),
    total: Option<u64>,
    pub(crate) fast: f64,
    pub(crate) slow: f64,
    pub(crate) var: f64,
    pub(crate) n: u32,
    paused: bool,
}

impl Default for Estimator {
    fn default() -> Self {
        Self::new(0.0, 0, None).expect("zero baseline is valid")
    }
}

impl Estimator {
    /// Explicit baseline at accepted transfer start.
    pub fn new(now: f64, confirmed: u64, total: Option<u64>) -> Option<Self> {
        let mut e = Self {
            t: 0.0,
            b: 0,
            last: 0.0,
            seen: (0.0, 0),
            total: None,
            fast: 0.0,
            slow: 0.0,
            var: 0.0,
            n: 0,
            paused: false,
        };
        e.reset(now, confirmed, total).then_some(e)
    }

    /// Rebaselines; returns false (and leaves state unchanged) on invalid input.
    pub fn reset(&mut self, now: f64, confirmed: u64, total: Option<u64>) -> bool {
        let total_ok = match total {
            None => true,
            Some(t) => valid_bytes(t) && confirmed <= t,
        };
        if !finite_time(now) || !valid_bytes(confirmed) || !total_ok {
            return false;
        }
        self.t = now;
        self.b = confirmed;
        self.last = now;
        self.seen = (now, confirmed);
        self.total = total;
        self.fast = 0.0;
        self.slow = 0.0;
        self.var = 0.0;
        self.n = 0;
        self.paused = false;
        true
    }

    pub fn observe(&mut self, now: f64, confirmed: u64, total: u64, paused: bool) -> EtaSnapshot {
        if !(finite_time(now) && valid_bytes(confirmed) && valid_bytes(total) && confirmed <= total)
        {
            return EtaSnapshot::only(EtaState::Invalid);
        }
        if self.total.is_some_and(|t| t != total) {
            return EtaSnapshot::only(EtaState::Invalid);
        }
        self.total = Some(total);
        if now < self.seen.0 || confirmed < self.seen.1 {
            let was_paused = self.paused || paused;
            self.reset(now, confirmed, Some(total));
            self.paused = was_paused;
            return EtaSnapshot::only(EtaState::Invalid);
        }
        self.seen = (now, confirmed);
        if paused {
            self.reset(now, confirmed, Some(total));
            self.paused = true;
            return EtaSnapshot::only(EtaState::Paused);
        }
        if self.paused {
            self.reset(now, confirmed, Some(total));
            if confirmed != total {
                return EtaSnapshot::with_rate(EtaState::Estimating, 0.0);
            }
        }
        if confirmed == total {
            return EtaSnapshot::only(EtaState::Verifying);
        }
        let dt = now - self.t;
        if dt < 0.5 {
            return EtaSnapshot::only(EtaState::Sampling);
        }
        let delta = confirmed - self.b;
        let x = delta as f64 / dt;
        self.t = now;
        self.b = confirmed;
        if delta > 0 {
            self.last = now;
        }
        if self.n == 0 && x > 0.0 {
            self.fast = x;
            self.slow = x;
            self.n = 1;
        } else if self.n > 0 {
            let af = -(-dt / 2.0).exp_m1();
            let a = -(-dt / 8.0).exp_m1();
            let residual = x - self.slow;
            self.var += a * (residual * residual - self.var);
            self.fast += af * (x - self.fast);
            self.slow += a * (x - self.slow);
            self.n += 1;
        }
        let r = (0.65 * self.fast + 0.35 * self.slow).max(0.0);
        if now - self.last >= 5.0 {
            return EtaSnapshot::with_rate(EtaState::Stalled, r);
        }
        if self.n < 4 || r <= 0.0 {
            return EtaSnapshot::with_rate(EtaState::Estimating, r);
        }
        let sd = self.var.max(0.0).sqrt();
        let cv = sd / r.max(1.0);
        let remaining = (total - confirmed) as f64;
        EtaSnapshot {
            state: EtaState::Active,
            rate: Some(r),
            eta: Some(remaining / (r - 0.5 * sd).max(1.0) + FINISH_ALLOWANCE_S),
            confidence: Some(if cv < 0.20 {
                Confidence::High
            } else if cv < 0.55 {
                Confidence::Medium
            } else {
                Confidence::Low
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, d: f64) -> bool {
        (a - b).abs() <= d
    }

    #[test]
    fn steady() {
        let mut e = Estimator::default();
        let mut s = EtaSnapshot::only(EtaState::Invalid);
        for i in 1..5 {
            s = e.observe(i as f64, i * 1000, 10000, false);
        }
        assert_eq!(s.state, EtaState::Active);
        assert!(close(s.eta.unwrap(), 6.5, 1e-9));
        assert_eq!(s.confidence, Some(Confidence::High));
    }

    #[test]
    fn stall() {
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        assert_eq!(e.observe(6.0, 1000, 10000, false).state, EtaState::Stalled);
    }

    #[test]
    fn pause_reset() {
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        assert_eq!(e.observe(2.0, 1000, 10000, true).state, EtaState::Paused);
        assert_eq!(
            e.observe(20.0, 2000, 10000, false).state,
            EtaState::Estimating
        );
    }

    #[test]
    fn zero_total() {
        assert_eq!(
            Estimator::default().observe(0.0, 0, 0, false).state,
            EtaState::Verifying
        );
    }

    #[test]
    fn invalid_time() {
        assert_eq!(
            Estimator::default().observe(-1.0, 0, 100, false).state,
            EtaState::Invalid
        );
        assert_eq!(
            Estimator::default().observe(f64::NAN, 0, 100, false).state,
            EtaState::Invalid
        );
    }

    #[test]
    fn step_change() {
        let mut e = Estimator::default();
        let mut s = EtaSnapshot::only(EtaState::Invalid);
        for i in 1..5 {
            s = e.observe(i as f64, i * 1000, 100000, false);
        }
        let old = s.rate.unwrap();
        let s = e.observe(5.0, 8000, 100000, false);
        assert!(s.rate.unwrap() > old);
        assert!(s.rate.unwrap() < 4000.0);
    }

    #[test]
    fn rollback_resets_baseline() {
        let mut e = Estimator::default();
        for i in 1..6 {
            e.observe(i as f64, i * 1000, 100000, false);
        }
        assert_eq!(e.observe(6.0, 3000, 100000, false).state, EtaState::Invalid);
        let s = e.observe(7.0, 4000, 100000, false);
        assert_ne!(s.state, EtaState::Invalid);
        assert_eq!(s.rate, Some(1000.0));
    }

    #[test]
    fn clock_backward_resets_baseline() {
        let mut e = Estimator::default();
        for i in 1..6 {
            e.observe(i as f64, i * 1000, 100000, false);
        }
        assert_eq!(e.observe(2.0, 6000, 100000, false).state, EtaState::Invalid);
        assert_ne!(e.observe(3.0, 7000, 100000, false).state, EtaState::Invalid);
    }

    #[test]
    fn oversized_bytes_rejected() {
        let big = 21 * (1u64 << 30);
        assert_eq!(
            Estimator::default().observe(1.0, 1000, big, false).state,
            EtaState::Invalid
        );
        assert_eq!(
            Estimator::default().observe(1.0, big, big, false).state,
            EtaState::Invalid
        );
        assert_eq!(
            Estimator::default()
                .observe(1.0, u64::MAX, u64::MAX, false)
                .state,
            EtaState::Invalid
        );
    }

    #[test]
    fn doc_example() {
        let m = (1u64 << 20) as f64;
        let mut e = Estimator {
            fast: 10.0 * m,
            slow: 10.0 * m,
            var: (2.0 * m) * (2.0 * m),
            n: 4,
            ..Default::default()
        };
        let mib = 1u64 << 20;
        let s = e.observe(0.5, 5 * mib, 5 * mib + 2048 * mib, false);
        assert_eq!((s.eta.unwrap() / 60.0).round(), 4.0);
        assert!(close(s.eta.unwrap(), 2048.0 / 9.0 + 0.5, 2.0));
    }

    #[test]
    fn nonzero_start_time() {
        let mut e = Estimator::new(500.0, 100, Some(10000)).unwrap();
        let mut s = EtaSnapshot::only(EtaState::Invalid);
        for i in 1..5 {
            s = e.observe(500.0 + i as f64, 100 + i * 1000, 10000, false);
        }
        assert!(close(s.rate.unwrap(), 1000.0, 1e-9));
    }

    #[test]
    fn resume_excludes_pause() {
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        e.observe(2.0, 1000, 10000, true);
        let s = e.observe(100.0, 1000, 10000, false);
        assert_eq!(s.rate, Some(0.0));
        let s = e.observe(101.0, 2000, 10000, false);
        assert_eq!(s.rate, Some(1000.0));
    }

    #[test]
    fn invalid_value_does_not_mutate() {
        let mut e = Estimator::default();
        for v in [21 * (1u64 << 30), u64::MAX] {
            assert_eq!(e.observe(1.0, 0, v, false).state, EtaState::Invalid);
        }
        assert_eq!(e.observe(1.0, 100, 1000, false).rate, Some(100.0));
    }

    #[test]
    fn total_change_requires_reset() {
        let mut e = Estimator::new(0.0, 0, Some(10000)).unwrap();
        e.observe(1.0, 1000, 10000, false);
        assert_eq!(e.observe(2.0, 2000, 20000, false).state, EtaState::Invalid);
        assert!(e.reset(2.0, 2000, Some(20000)));
        assert_eq!(e.observe(3.0, 3000, 20000, false).rate, Some(1000.0));
    }

    #[test]
    fn regression_within_sampling_window() {
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        assert_eq!(e.observe(1.4, 3000, 10000, false).state, EtaState::Sampling);
        assert_eq!(e.observe(1.2, 3000, 10000, false).state, EtaState::Invalid);
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        e.observe(1.4, 3000, 10000, false);
        assert_eq!(e.observe(1.6, 2000, 10000, false).state, EtaState::Invalid);
        assert_eq!(e.observe(2.6, 3000, 10000, false).rate, Some(1000.0));
    }

    #[test]
    fn rollback_during_pause_preserves_paused_state() {
        let mut e = Estimator::default();
        e.observe(1.0, 1000, 10000, false);
        e.observe(2.0, 1000, 10000, true);
        assert_eq!(e.observe(3.0, 500, 10000, true).state, EtaState::Invalid);
        let s = e.observe(100.0, 500, 10000, false);
        assert_eq!(s.state, EtaState::Estimating);
        assert_eq!(s.rate, Some(0.0));
        assert_eq!(e.observe(101.0, 1500, 10000, false).rate, Some(1000.0));
    }
}
