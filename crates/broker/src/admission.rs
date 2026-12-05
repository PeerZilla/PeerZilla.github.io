//! Broker-side abuse limits: per-socket message token bucket and per-key rolling join windows.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

pub const MSG_RATE_PER_S: f64 = 50.0;
pub const MSG_BURST: f64 = 100.0;
pub const JOINS_PER_SOCKET_PER_MIN: usize = 6;
pub const JOINS_PER_IP_PER_MIN: usize = 60;
pub const JOINS_PER_ROUTE_PER_MIN: usize = 20;

#[derive(Debug)]
pub struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(now: Instant) -> Self {
        Self {
            tokens: MSG_BURST,
            last: now,
        }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * MSG_RATE_PER_S).min(MSG_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Rolling 60-second window counter keyed by IP, route or socket.
#[derive(Debug)]
pub struct Window<K> {
    hits: HashMap<K, Vec<Instant>>,
    limit: usize,
}

impl<K: Eq + Hash + Clone> Window<K> {
    pub fn new(limit: usize) -> Self {
        Self {
            hits: HashMap::new(),
            limit,
        }
    }

    pub fn hit(&mut self, key: &K, now: Instant) -> bool {
        let v = self.hits.entry(key.clone()).or_default();
        v.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(60));
        if v.len() >= self.limit {
            return false;
        }
        v.push(now);
        true
    }

    pub fn sweep(&mut self, now: Instant) {
        self.hits.retain(|_, v| {
            v.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(60));
            !v.is_empty()
        });
    }
}

/// Coarse IP key: IPv4 address, or IPv6 /64 prefix (NAT/IPv6 policy).
pub fn ip_key(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            o
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(t0);
        for _ in 0..100 {
            assert!(b.take(t0));
        }
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(100)));
    }

    #[test]
    fn window_rolls() {
        let t0 = Instant::now();
        let mut w = Window::new(2);
        assert!(w.hit(&1, t0) && w.hit(&1, t0));
        assert!(!w.hit(&1, t0));
        assert!(w.hit(&2, t0));
        assert!(w.hit(&1, t0 + Duration::from_secs(60)));
    }

    #[test]
    fn ipv6_prefix_grouping() {
        let a: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let b: std::net::IpAddr = "2001:db8::ffff".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
    }
}
