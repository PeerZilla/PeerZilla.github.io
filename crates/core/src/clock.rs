//! Dual-clock elapsed-time policy (doc 03). Times are seconds unless named `_ms`.
//!
//! No browser-only clock can prove elapsed real time; these types fail closed on
//! any sample that is non-finite, out of range, backward or discontinuous.

/// Upper bound for accepted clock samples, in seconds (reference range 0–10^15).
pub const MAX_TIME_S: f64 = 1e15;
/// Maximum tolerated disagreement between monotonic and wall deltas.
pub const DISCONTINUITY_S: f64 = 2.0;

/// True when `v` is a finite, nonnegative, in-range time sample.
pub fn finite_time(v: f64) -> bool {
    v.is_finite() && (0.0..=MAX_TIME_S).contains(&v)
}

/// One simultaneous reading of the monotonic and wall clocks, in seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClockSample {
    pub monotonic: f64,
    pub wall: f64,
}

impl ClockSample {
    pub const fn new(monotonic: f64, wall: f64) -> Self {
        Self { monotonic, wall }
    }

    pub fn is_valid(&self) -> bool {
        finite_time(self.monotonic) && finite_time(self.wall)
    }
}

/// Platform clock adapter. Browser implementation uses `performance.now()` and `Date.now()`.
pub trait Clock {
    fn monotonic_ms(&self) -> f64;
    fn wall_ms(&self) -> f64;
    fn sample(&self) -> ClockSample {
        ClockSample::new(self.monotonic_ms() / 1000.0, self.wall_ms() / 1000.0)
    }
}

fn discontinuous(last: ClockSample, anchor: ClockSample, now: ClockSample) -> bool {
    let dm = now.monotonic - last.monotonic;
    let dw = now.wall - last.wall;
    let am = now.monotonic - anchor.monotonic;
    let aw = now.wall - anchor.wall;
    dm.min(dw) < 0.0 || (dm - dw).abs() > DISCONTINUITY_S || (am - aw).abs() > DISCONTINUITY_S
}

/// Outcome of one invitation age check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgeCheck {
    Valid,
    /// Reached its maximum age.
    Expired,
    /// Clock doubt (invalid, backward, discontinuous or uncertain resume).
    Doubt,
    /// Already revoked earlier.
    Revoked,
}

/// Nondecreasing high-water age of one invitation. Expiry is sticky.
#[derive(Clone, Debug)]
pub struct InviteAge {
    start: ClockSample,
    last: ClockSample,
    age: f64,
    revoked: bool,
    max_age: f64,
}

impl InviteAge {
    /// Starts an age tracker. Fails on an invalid initial sample.
    pub fn new(start: ClockSample, max_age: f64) -> Option<Self> {
        if !start.is_valid() {
            return None;
        }
        Some(Self {
            start,
            last: start,
            age: 0.0,
            revoked: false,
            max_age,
        })
    }

    /// Validates the invitation at `now`; any doubt revokes it permanently.
    pub fn valid(&mut self, now: ClockSample, uncertain_resume: bool) -> bool {
        self.check(now, uncertain_resume) == AgeCheck::Valid
    }

    /// Like [`valid`](Self::valid) but reports why an invitation stopped being valid.
    pub fn check(&mut self, now: ClockSample, uncertain_resume: bool) -> AgeCheck {
        if self.revoked {
            return AgeCheck::Revoked;
        }
        if uncertain_resume || !now.is_valid() || discontinuous(self.last, self.start, now) {
            self.revoked = true;
            return AgeCheck::Doubt;
        }
        let age_m = now.monotonic - self.start.monotonic;
        let age_w = now.wall - self.start.wall;
        self.age = self.age.max(age_m).max(age_w).max(0.0);
        self.last = now;
        if self.age >= self.max_age {
            self.revoked = true;
            return AgeCheck::Expired;
        }
        AgeCheck::Valid
    }

    /// Last observed high-water age in seconds.
    pub fn age(&self) -> f64 {
        self.age
    }

    pub fn remaining(&self) -> f64 {
        if self.revoked {
            0.0
        } else {
            (self.max_age - self.age).max(0.0)
        }
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
}

/// Conservative elapsed-time oracle for rolling rate windows.
///
/// Accumulates `min(monotonic delta, wall delta)` only while both clocks are
/// credible; invalid, stalled, backward or discontinuous intervals add zero.
#[derive(Clone, Debug, Default)]
pub struct AdmissionClock {
    elapsed: f64,
    last: Option<ClockSample>,
    anchor: Option<ClockSample>,
}

impl AdmissionClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn elapsed(&self) -> f64 {
        self.elapsed
    }

    pub fn observe(&mut self, now: ClockSample, uncertain_resume: bool) -> f64 {
        if !now.is_valid() {
            self.last = None;
            self.anchor = None;
            return self.elapsed;
        }
        let (last, anchor) = match (self.last, self.anchor) {
            (Some(l), Some(a)) if !uncertain_resume => (l, a),
            _ => {
                self.last = Some(now);
                self.anchor = Some(now);
                return self.elapsed;
            }
        };
        self.last = Some(now);
        if discontinuous(last, anchor, now) {
            self.anchor = Some(now);
            return self.elapsed;
        }
        let dm = now.monotonic - last.monotonic;
        let dw = now.wall - last.wall;
        self.elapsed += dm.min(dw);
        self.elapsed
    }
}

/// Deterministic fake clock for tests and the testkit.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedClock {
    pub monotonic_ms: f64,
    pub wall_ms: f64,
}

impl Clock for FixedClock {
    fn monotonic_ms(&self) -> f64 {
        self.monotonic_ms
    }
    fn wall_ms(&self) -> f64 {
        self.wall_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(m: f64, w: f64) -> ClockSample {
        ClockSample::new(m, w)
    }

    fn age(m: f64, w: f64) -> InviteAge {
        InviteAge::new(s(m, w), 120.0).unwrap()
    }

    #[test]
    fn boundary_and_sticky_expiry() {
        let mut a = age(10.0, 1000.0);
        assert!(a.valid(s(129.999, 1119.999), false));
        assert!(!a.valid(s(130.0, 1120.0), false));
        assert!(!a.valid(s(10.0, 1000.0), false));
    }

    #[test]
    fn rotation_boundaries() {
        let mut a = age(0.0, 0.0);
        assert!(a.valid(s(29.999, 29.999), false));
        assert!(a.valid(s(30.0, 30.0), false));
        assert!(a.valid(s(119.999, 119.999), false));
        assert!(!a.valid(s(120.0, 120.0), false));
    }

    #[test]
    fn sleep_discontinuity() {
        assert!(!age(0.0, 1000.0).valid(s(10.0, 1100.0), false));
    }

    #[test]
    fn suspension_thirty_minutes() {
        let mut a = age(0.0, 1000.0);
        assert!(!a.valid(s(1800.0, 2800.0), false));
    }

    #[test]
    fn backward_wall() {
        let mut a = age(0.0, 1000.0);
        assert!(a.valid(s(20.0, 1020.0), false));
        assert!(!a.valid(s(25.0, 1019.0), false));
        assert!(!a.valid(s(30.0, 1030.0), false));
    }

    #[test]
    fn forward_wall_adjustment() {
        let mut a = age(0.0, 1000.0);
        assert!(!a.valid(s(5.0, 1500.0), false));
    }

    #[test]
    fn uncertain_resume() {
        assert!(!age(0.0, 1000.0).valid(s(10.0, 1010.0), true));
    }

    #[test]
    fn drift_accumulation() {
        let mut a = age(0.0, 1000.0);
        assert!(a.valid(s(10.0, 1011.0), false));
        assert!(a.valid(s(20.0, 1022.0), false));
        assert!(!a.valid(s(30.0, 1033.0), false));
    }

    #[test]
    fn invalid_clock_fails_closed() {
        for v in [f64::NAN, f64::INFINITY, -1.0, -1e308, 1e308] {
            let mut a = age(0.0, 1000.0);
            assert!(!a.valid(s(10.0, v), false));
            assert!(!a.valid(s(10.0, 1010.0), false));
            assert!(InviteAge::new(s(0.0, v), 120.0).is_none());
        }
    }

    #[test]
    fn age_is_nondecreasing() {
        let mut a = age(0.0, 1000.0);
        assert!(a.valid(s(10.0, 1011.5), false));
        let high = a.age();
        assert!(a.valid(s(11.0, 1012.0), false));
        assert!(a.age() >= high);
    }

    #[test]
    fn admission_clock_never_refunds_uncertain_time() {
        let mut c = AdmissionClock::new();
        assert_eq!(c.observe(s(0.0, 1000.0), false), 0.0);
        assert_eq!(c.observe(s(10.0, 1010.0), false), 10.0);
        assert_eq!(c.observe(s(10.0, 1100.0), false), 10.0);
        assert_eq!(c.observe(s(5.0, 1101.0), false), 10.0);
        assert_eq!(c.observe(s(6.0, f64::NAN), false), 10.0);
        assert_eq!(c.observe(s(50.0, 1150.0), false), 10.0);
        assert_eq!(c.observe(s(51.0, 1151.0), false), 11.0);
        assert_eq!(c.observe(s(1000.0, 2100.0), true), 11.0);
        assert_eq!(c.observe(s(1001.0, 2101.0), false), 12.0);
    }
}
