//! Fair deficit round robin over active peers with an aggregate byte budget (doc 04).
//!
//! Grants reserve bytes from the aggregate protocol-owned buffer budget; the
//! caller releases them once the chunk has been handed to the transport.

use crate::limits::KIB;

pub const DEFAULT_QUANTUM: u64 = 64 * KIB;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerKey(pub u64);

#[derive(Debug)]
struct Slot {
    key: PeerKey,
    deficit: u64,
    demand: Option<u64>,
}

#[derive(Debug)]
pub struct Scheduler {
    slots: Vec<Slot>,
    cursor: usize,
    quantum: u64,
    budget: u64,
    reserved: u64,
}

/// One scheduling decision: `peer` may read and send `bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub peer: PeerKey,
    pub bytes: u64,
}

impl Scheduler {
    pub fn new(budget: u64) -> Self {
        Self {
            slots: Vec::new(),
            cursor: 0,
            quantum: DEFAULT_QUANTUM,
            budget,
            reserved: 0,
        }
    }

    pub fn reserved(&self) -> u64 {
        self.reserved
    }

    pub fn budget(&self) -> u64 {
        self.budget
    }

    pub fn add(&mut self, key: PeerKey) {
        if !self.slots.iter().any(|s| s.key == key) {
            self.slots.push(Slot {
                key,
                deficit: 0,
                demand: None,
            });
        }
    }

    pub fn remove(&mut self, key: PeerKey) {
        if let Some(i) = self.slots.iter().position(|s| s.key == key) {
            self.slots.remove(i);
            if self.cursor > i {
                self.cursor -= 1;
            }
            if self.cursor >= self.slots.len() {
                self.cursor = 0;
            }
        }
    }

    /// Declares the size of the next chunk a peer wants to send, or `None` when idle.
    pub fn set_demand(&mut self, key: PeerKey, bytes: Option<u64>) {
        if let Some(s) = self.slots.iter_mut().find(|s| s.key == key) {
            s.demand = bytes.filter(|b| *b > 0);
            if s.demand.is_none() {
                s.deficit = 0;
            }
        }
    }

    /// Picks the next peer allowed to send, reserving its bytes from the budget.
    pub fn grant(&mut self) -> Option<Grant> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let quantum = self.quantum;
        // Each pass adds at least one quantum to every demanding slot, so a
        // chunk of size d is reached within ceil(d / quantum) + 1 passes.
        let max_demand = self.slots.iter().filter_map(|s| s.demand).max()?;
        let passes = max_demand / quantum + 2;
        for _ in 0..passes * n as u64 {
            let i = self.cursor;
            let free = self.budget - self.reserved;
            let slot = &mut self.slots[i];
            if let Some(d) = slot.demand {
                if slot.deficit >= d {
                    if d > free {
                        return None;
                    }
                    slot.deficit -= d;
                    slot.demand = None;
                    self.reserved += d;
                    return Some(Grant {
                        peer: slot.key,
                        bytes: d,
                    });
                }
                slot.deficit = slot.deficit.saturating_add(quantum);
            }
            self.cursor = (i + 1) % n;
        }
        None
    }

    pub fn release(&mut self, bytes: u64) {
        self.reserved = self.reserved.saturating_sub(bytes);
    }
}

/// Counting semaphore for tab-wide transfer slots and similar caps.
#[derive(Clone, Copy, Debug)]
pub struct Slots {
    max: usize,
    used: usize,
}

impl Slots {
    pub const fn new(max: usize) -> Self {
        Self { max, used: 0 }
    }
    pub fn try_acquire(&mut self) -> bool {
        if self.used < self.max {
            self.used += 1;
            true
        } else {
            false
        }
    }
    pub fn release(&mut self) {
        self.used = self.used.saturating_sub(1);
    }
    pub fn used(&self) -> usize {
        self.used
    }
    pub fn max(&self) -> usize {
        self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn fair_between_equal_peers() {
        let mut s = Scheduler::new(1 << 30);
        let (a, b) = (PeerKey(1), PeerKey(2));
        s.add(a);
        s.add(b);
        let mut counts = [0u32; 2];
        for _ in 0..100 {
            s.set_demand(a, Some(16 * KIB));
            s.set_demand(b, Some(16 * KIB));
            let g = s.grant().unwrap();
            counts[(g.peer.0 - 1) as usize] += 1;
            s.release(g.bytes);
        }
        // DRR serves up to one quantum (4 chunks) per turn.
        assert!(
            (counts[0] as i64 - counts[1] as i64).abs() <= 4,
            "{counts:?}"
        );
    }

    #[test]
    fn large_chunk_peer_not_starving_small() {
        let mut s = Scheduler::new(1 << 30);
        let (a, b) = (PeerKey(1), PeerKey(2));
        s.add(a);
        s.add(b);
        let mut bytes = [0u64; 2];
        for _ in 0..400 {
            s.set_demand(a, Some(64 * KIB));
            s.set_demand(b, Some(16 * KIB));
            let g = s.grant().unwrap();
            bytes[(g.peer.0 - 1) as usize] += g.bytes;
            s.release(g.bytes);
        }
        let ratio = bytes[0] as f64 / bytes[1] as f64;
        assert!((0.8..1.25).contains(&ratio), "{bytes:?}");
    }

    #[test]
    fn budget_blocks_until_release() {
        let mut s = Scheduler::new(32 * KIB);
        s.add(PeerKey(1));
        s.set_demand(PeerKey(1), Some(32 * KIB));
        let g = s.grant().unwrap();
        s.set_demand(PeerKey(1), Some(16 * KIB));
        assert!(s.grant().is_none());
        s.release(g.bytes);
        assert!(s.grant().is_some());
    }

    #[test]
    fn removed_peer_never_granted() {
        let mut s = Scheduler::new(1 << 20);
        s.add(PeerKey(1));
        s.add(PeerKey(2));
        s.set_demand(PeerKey(1), Some(1024));
        s.remove(PeerKey(1));
        assert!(s.grant().is_none());
    }

    #[test]
    fn slots() {
        let mut sl = Slots::new(2);
        assert!(sl.try_acquire() && sl.try_acquire());
        assert!(!sl.try_acquire());
        sl.release();
        assert!(sl.try_acquire());
    }

    proptest! {
        #[test]
        fn aggregate_budget_never_exceeded(ops in prop::collection::vec((0u64..4, 1u64..200_000, any::<bool>()), 1..300)) {
            let budget = 512 * KIB;
            let mut s = Scheduler::new(budget);
            let mut outstanding: Vec<u64> = vec![];
            for k in 0..4 { s.add(PeerKey(k)); }
            for (peer, size, release) in ops {
                if release {
                    if let Some(b) = outstanding.pop() { s.release(b); }
                }
                s.set_demand(PeerKey(peer), Some(size));
                if let Some(g) = s.grant() {
                    outstanding.push(g.bytes);
                }
                prop_assert!(s.reserved() <= budget);
                prop_assert_eq!(s.reserved(), outstanding.iter().sum::<u64>());
            }
        }
    }
}
