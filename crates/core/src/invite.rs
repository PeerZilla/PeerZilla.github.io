//! Rotating invitation codes (doc 03): 4 routing digits + 8 secret digits,
//! current + up to three previous epochs, each with a 120 s maximum age.

use crate::clock::{AgeCheck, ClockSample, InviteAge};
use crate::error::CoreError;

pub const MAX_CODE_INPUT_CHARS: usize = 64;
pub const EPOCH_SECONDS: f64 = 30.0;
pub const MAX_INVITE_AGE_SECONDS: f64 = 120.0;
pub const MAX_ACTIVE_INVITES: usize = 4;
pub const ALIAS_SPACE: u32 = 10_000;
pub const SECRET_SPACE: u32 = 100_000_000;
pub const MAX_ALIAS_RETRIES: usize = 10;
/// Retired aliases are not reused within a share for this many issues.
pub const ALIAS_REUSE_GUARD: usize = 8;

/// Normalizes user input using the exact doc 03 allowlist.
///
/// Accepts ASCII digits, fullwidth digits (mapped to ASCII), and removes
/// SPACE, IDEOGRAPHIC SPACE, HYPHEN-MINUS and FULLWIDTH HYPHEN-MINUS. Any other
/// code point, or a result that is not exactly 12 digits, is rejected.
pub fn normalize_code(input: &str) -> Result<String, CoreError> {
    if input.chars().count() > MAX_CODE_INPUT_CHARS {
        return Err(CoreError::InvalidCode);
    }
    let mut digits = String::with_capacity(12);
    for c in input.chars() {
        match c {
            ' ' | '\u{3000}' | '-' | '\u{FF0D}' => {}
            '0'..='9' => digits.push(c),
            '\u{FF10}'..='\u{FF19}' => {
                digits.push(char::from(b'0' + (c as u32 - 0xFF10) as u8));
            }
            _ => return Err(CoreError::InvalidCode),
        }
    }
    if digits.len() != 12 {
        return Err(CoreError::InvalidCode);
    }
    Ok(digits)
}

/// A parsed 12-digit invitation code. The secret never goes to the broker.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteCode {
    pub alias: u16,
    secret: u32,
}

impl core::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InviteCode")
            .field("alias", &self.alias)
            .finish_non_exhaustive()
    }
}

impl InviteCode {
    pub fn new(alias: u16, secret: u32) -> Result<Self, CoreError> {
        if u32::from(alias) >= ALIAS_SPACE || secret >= SECRET_SPACE {
            return Err(CoreError::InvalidCode);
        }
        Ok(Self { alias, secret })
    }

    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let d = normalize_code(input)?;
        let alias: u16 = d[..4].parse().map_err(|_| CoreError::InvalidCode)?;
        let secret: u32 = d[4..].parse().map_err(|_| CoreError::InvalidCode)?;
        Self::new(alias, secret)
    }

    /// Eight zero-padded secret digits used as the PAKE password.
    pub fn secret_digits(&self) -> String {
        format!("{:08}", self.secret)
    }

    pub fn digits(&self) -> String {
        format!("{:04}{:08}", self.alias, self.secret)
    }

    /// Display form `XXX XXX XXX XXX`.
    pub fn grouped(&self) -> String {
        let d = self.digits();
        format!("{} {} {} {}", &d[0..3], &d[3..6], &d[6..9], &d[9..12])
    }
}

/// Secure random source adapter (browser: `crypto.getRandomValues`). Fails closed.
pub trait RandomSource {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CoreError>;

    /// Uniform integer in `0..bound` by rejection sampling (no modulo bias).
    fn uniform_below(&mut self, bound: u32) -> Result<u32, CoreError> {
        if bound == 0 {
            return Err(CoreError::Random);
        }
        let zone = u32::MAX - (u32::MAX % bound);
        loop {
            let mut b = [0u8; 4];
            self.fill(&mut b)?;
            let v = u32::from_be_bytes(b);
            if v < zone {
                return Ok(v % bound);
            }
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        let mut out = [0u8; N];
        self.fill(&mut out)?;
        Ok(out)
    }
}

/// One issued epoch: independent numeric and QR routes, each with its own opaque ID.
pub struct Invitation {
    pub epoch: u64,
    pub code: InviteCode,
    pub numeric_invitation_id: [u8; 16],
    pub qr_route: [u8; 16],
    pub qr_secret: [u8; 32],
    pub qr_invitation_id: [u8; 16],
    pub age: InviteAge,
    pub registered: bool,
}

impl core::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Invitation")
            .field("epoch", &self.epoch)
            .field("alias", &self.code.alias)
            .field("registered", &self.registered)
            .finish_non_exhaustive()
    }
}

/// Which route a join arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Numeric(u16),
    Qr([u8; 16]),
}

/// The sender's active invitations for one share (at most four, including pending).
#[derive(Debug, Default)]
pub struct InviteSet {
    invites: Vec<Invitation>,
    retired_aliases: Vec<u16>,
    next_epoch: u64,
}

impl InviteSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.invites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.invites.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Invitation> {
        self.invites.iter()
    }

    /// Newest registered invitation that is still valid at the last check.
    pub fn current(&self) -> Option<&Invitation> {
        self.invites
            .iter()
            .rev()
            .find(|i| i.registered && !i.age.is_revoked())
    }

    /// True when no registered current invitation exists or it is at least one epoch old.
    pub fn rotation_due(&mut self, now: ClockSample) -> bool {
        self.prune(now);
        match self.invites.iter_mut().rev().find(|i| i.registered) {
            Some(cur) => cur.age.age() >= EPOCH_SECONDS,
            None => true,
        }
    }

    /// Revalidates every invite at `now`; expired or doubtful ones are removed.
    /// Returns true if any discontinuity forced a fail-closed revocation of all.
    pub fn prune(&mut self, now: ClockSample) -> bool {
        self.revalidate(now, false)
    }

    /// Revalidation used on visibility/pageshow; `uncertain` revokes everything.
    pub fn revalidate(&mut self, now: ClockSample, uncertain: bool) -> bool {
        let mut fail_closed = uncertain;
        for inv in &mut self.invites {
            if inv.age.check(now, uncertain) == AgeCheck::Doubt {
                fail_closed = true;
            }
        }
        if fail_closed {
            for inv in &mut self.invites {
                inv.age.revoke();
            }
        }
        let retired: Vec<u16> = self
            .invites
            .iter()
            .filter(|i| i.age.is_revoked())
            .map(|i| i.code.alias)
            .collect();
        for a in retired {
            self.retire_alias(a);
        }
        self.invites.retain(|i| !i.age.is_revoked());
        fail_closed
    }

    fn retire_alias(&mut self, alias: u16) {
        self.retired_aliases.push(alias);
        let excess = self.retired_aliases.len().saturating_sub(ALIAS_REUSE_GUARD);
        self.retired_aliases.drain(..excess);
    }

    /// Creates a pending invitation, atomically retiring the oldest so at most
    /// four remain. `alias_free` reports broker-side availability; collisions are
    /// retried a bounded number of times.
    pub fn issue(
        &mut self,
        rng: &mut impl RandomSource,
        now: ClockSample,
        mut alias_free: impl FnMut(u16) -> bool,
    ) -> Result<&Invitation, CoreError> {
        self.prune(now);
        let mut alias = None;
        for _ in 0..MAX_ALIAS_RETRIES {
            let a = rng.uniform_below(ALIAS_SPACE)? as u16;
            let in_use =
                self.invites.iter().any(|i| i.code.alias == a) || self.retired_aliases.contains(&a);
            if !in_use && alias_free(a) {
                alias = Some(a);
                break;
            }
        }
        let alias = alias.ok_or(CoreError::AliasUnavailable)?;
        let secret = rng.uniform_below(SECRET_SPACE)?;
        let age = InviteAge::new(now, MAX_INVITE_AGE_SECONDS).ok_or(CoreError::ClockUncertain)?;
        let inv = Invitation {
            epoch: self.next_epoch,
            code: InviteCode::new(alias, secret)?,
            numeric_invitation_id: rng.array()?,
            qr_route: rng.array()?,
            qr_secret: rng.array()?,
            qr_invitation_id: rng.array()?,
            age,
            registered: false,
        };
        self.next_epoch = self.next_epoch.checked_add(1).ok_or(CoreError::Overflow)?;
        while self.invites.len() >= MAX_ACTIVE_INVITES {
            let old = self.invites.remove(0);
            self.retire_alias(old.code.alias);
        }
        self.invites.push(inv);
        Ok(self.invites.last().expect("just pushed"))
    }

    /// Marks an issued invitation as registered by the broker. Revalidates first.
    pub fn mark_registered(&mut self, epoch: u64, now: ClockSample) -> bool {
        self.prune(now);
        match self.invites.iter_mut().find(|i| i.epoch == epoch) {
            Some(i) => {
                i.registered = true;
                true
            }
            None => false,
        }
    }

    /// Drops a pending invitation whose registration failed.
    pub fn discard(&mut self, epoch: u64) {
        if let Some(pos) = self.invites.iter().position(|i| i.epoch == epoch) {
            let inv = self.invites.remove(pos);
            self.retire_alias(inv.code.alias);
        }
    }

    /// Finds a registered, still valid invitation for an incoming route.
    pub fn lookup(&mut self, route: Route, now: ClockSample) -> Option<&Invitation> {
        self.prune(now);
        self.invites.iter().find(|i| {
            i.registered
                && match route {
                    Route::Numeric(a) => i.code.alias == a,
                    Route::Qr(r) => i.qr_route == r,
                }
        })
    }

    /// Revokes every invitation (stop invitations / fail closed).
    pub fn revoke_all(&mut self) -> Vec<Invitation> {
        let all: Vec<Invitation> = self.invites.drain(..).collect();
        for i in &all {
            self.retire_alias(i.code.alias);
        }
        all
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Deterministic counter-based source; test only.
    pub struct SeqRng(pub u64);
    impl RandomSource for SeqRng {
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

    fn s(t: f64) -> ClockSample {
        ClockSample::new(t, 1000.0 + t)
    }

    #[test]
    fn ascii_grouping() {
        assert_eq!(normalize_code("012 345-678 901").unwrap(), "012345678901");
    }

    #[test]
    fn japanese_grouping() {
        assert_eq!(
            normalize_code("０１２　３４５－６７８　９０１").unwrap(),
            "012345678901"
        );
    }

    #[test]
    fn rejects_lookalikes() {
        let bad = [
            "01234567890",
            "0123456789012",
            "٠١٢٣٤٥٦٧٨٩٠١",
            "012\u{200b}345678901",
            "012\u{2013}345678901",
            "012\t345678901",
            "①12345678901",
        ];
        for v in bad {
            assert!(normalize_code(v).is_err(), "{v:?}");
        }
        assert!(normalize_code(&"0".repeat(65)).is_err());
        assert!(normalize_code(&format!("{}{}", " ".repeat(52), "012345678901")).is_ok());
        assert!(normalize_code(&format!("{}{}", " ".repeat(53), "012345678901")).is_err());
    }

    #[test]
    fn leading_zeros_preserved() {
        let c = InviteCode::parse("000 000 000 001").unwrap();
        assert_eq!(c.alias, 0);
        assert_eq!(c.secret_digits(), "00000001");
        assert_eq!(c.grouped(), "000 000 000 001");
    }

    #[test]
    fn doc_example() {
        let c = InviteCode::new(5721, 8_364_915).unwrap();
        assert_eq!(c.grouped(), "572 108 364 915");
    }

    #[test]
    fn debug_hides_secret() {
        let c = InviteCode::new(1, 12_345_678).unwrap();
        assert!(!format!("{c:?}").contains("12345678"));
    }

    #[test]
    fn rejection_sampling_bounds() {
        let mut r = SeqRng(7);
        for _ in 0..1000 {
            assert!(r.uniform_below(10_000).unwrap() < 10_000);
        }
    }

    #[test]
    fn current_plus_three_only() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(1);
        let mut aliases = vec![];
        for k in 0..5 {
            let t = k as f64 * 30.0;
            let e = set.issue(&mut rng, s(t), |_| true).unwrap().epoch;
            assert!(set.mark_registered(e, s(t)));
            aliases.push(set.current().unwrap().code.alias);
            assert!(set.len() <= MAX_ACTIVE_INVITES);
        }
        assert_eq!(set.len(), 4);
        assert!(set.lookup(Route::Numeric(aliases[0]), s(120.0)).is_none());
        for a in &aliases[1..] {
            assert!(set.lookup(Route::Numeric(*a), s(120.0)).is_some());
        }
        // epoch 1 issued at 30s expires at 150s
        assert!(set.lookup(Route::Numeric(aliases[1]), s(150.0)).is_none());
        assert!(set.lookup(Route::Numeric(aliases[4]), s(150.0)).is_some());
    }

    #[test]
    fn rotation_due_after_epoch() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(2);
        assert!(set.rotation_due(s(0.0)));
        let e = set.issue(&mut rng, s(0.0), |_| true).unwrap().epoch;
        set.mark_registered(e, s(0.1));
        assert!(!set.rotation_due(s(29.999)));
        assert!(set.rotation_due(s(30.0)));
    }

    #[test]
    fn collision_retry_and_failure() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(3);
        let mut tries = 0;
        let inv = set
            .issue(&mut rng, s(0.0), |_| {
                tries += 1;
                tries > 3
            })
            .unwrap();
        assert_eq!(inv.epoch, 0);
        assert_eq!(tries, 4);
        assert_eq!(
            set.issue(&mut rng, s(1.0), |_| false).unwrap_err(),
            CoreError::AliasUnavailable
        );
    }

    #[test]
    fn suspension_fails_closed() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(4);
        let e = set.issue(&mut rng, s(0.0), |_| true).unwrap().epoch;
        set.mark_registered(e, s(0.0));
        // wall jumped 1800 s while monotonic stalled
        assert!(set.prune(ClockSample::new(5.0, 2800.0)));
        assert!(set.is_empty());
    }

    #[test]
    fn uncertain_resume_revokes_all() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(5);
        let e = set.issue(&mut rng, s(0.0), |_| true).unwrap().epoch;
        set.mark_registered(e, s(0.0));
        assert!(set.revalidate(s(1.0), true));
        assert!(set.is_empty());
    }

    #[test]
    fn unregistered_not_routable() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(6);
        let a = set.issue(&mut rng, s(0.0), |_| true).unwrap().code.alias;
        assert!(set.lookup(Route::Numeric(a), s(1.0)).is_none());
    }

    #[test]
    fn retired_alias_not_reused() {
        let mut set = InviteSet::new();
        let mut rng = SeqRng(8);
        let first = set.issue(&mut rng, s(0.0), |_| true).unwrap().code.alias;
        set.revoke_all();
        let mut offered = vec![];
        let _ = set.issue(&mut rng, s(1.0), |a| {
            offered.push(a);
            true
        });
        assert!(!offered.contains(&first));
    }
}
