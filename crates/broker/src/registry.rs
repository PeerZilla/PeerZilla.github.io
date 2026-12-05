//! In-memory routing registry. No persistence, no file bytes, no payload logging.
//!
//! All transitions are synchronous and return the messages to deliver, so the
//! policy is unit-testable without sockets.

use crate::admission::{
    Window, JOINS_PER_IP_PER_MIN, JOINS_PER_ROUTE_PER_MIN, JOINS_PER_SOCKET_PER_MIN,
};
use crate::wire::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub type SocketId = u64;

pub const MAX_INVITES_PER_SHARE: usize = 4;
pub const PRE_AUTH_PER_SHARE: usize = 16;
pub const ACTIVE_PAKE_PER_SHARE: usize = 2;
pub const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(90);
pub const SIGNAL_TIMEOUT: Duration = Duration::from_secs(600);
pub const MAX_RELAY_PAYLOAD: usize = 48 * 1024;
pub const MAX_JOIN_PAYLOAD: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RouteKey {
    Alias(u16),
    Qr([u8; 16]),
}

#[derive(Debug)]
struct RouteEntry {
    owner: SocketId,
    epoch: u64,
    /// Absolute, non-renewable invitation deadline.
    expires: Instant,
}

#[derive(Debug)]
struct Invite {
    epoch: u64,
    alias: u16,
    qr: [u8; 16],
}

#[derive(Debug)]
struct Socket {
    ip: [u8; 16],
    share: Option<[u8; 16]>,
    lease_until: Instant,
    invites: Vec<Invite>,
}

#[derive(Debug)]
struct Attempt {
    owner: SocketId,
    receiver: SocketId,
    in_pake: bool,
    authenticated: bool,
    created: Instant,
}

/// Outgoing message for a socket.
pub type Out = (SocketId, ServerMsg);

#[derive(Debug)]
pub struct Registry {
    routes: HashMap<RouteKey, RouteEntry>,
    sockets: HashMap<SocketId, Socket>,
    attempts: HashMap<[u8; 16], Attempt>,
    max_live_shares: usize,
    joins_socket: Window<SocketId>,
    joins_ip: Window<[u8; 16]>,
    joins_route: Window<RouteKey>,
}

impl Registry {
    pub fn new(max_live_shares: usize) -> Self {
        Self {
            routes: HashMap::new(),
            sockets: HashMap::new(),
            attempts: HashMap::new(),
            max_live_shares,
            joins_socket: Window::new(JOINS_PER_SOCKET_PER_MIN),
            joins_ip: Window::new(JOINS_PER_IP_PER_MIN),
            joins_route: Window::new(JOINS_PER_ROUTE_PER_MIN),
        }
    }

    pub fn connect(&mut self, id: SocketId, ip: [u8; 16], now: Instant) {
        self.sockets.insert(
            id,
            Socket {
                ip,
                share: None,
                lease_until: now,
                invites: Vec::new(),
            },
        );
    }

    pub fn socket_count(&self) -> usize {
        self.sockets.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn attempt_count(&self) -> usize {
        self.attempts.len()
    }

    fn live_shares(&self) -> usize {
        self.sockets
            .values()
            .filter(|s| !s.invites.is_empty())
            .count()
    }

    fn remove_invite(&mut self, id: SocketId, epoch: Option<u64>) {
        let Some(s) = self.sockets.get_mut(&id) else {
            return;
        };
        let mut removed = Vec::new();
        s.invites.retain(|i| {
            let hit = epoch.is_none_or(|e| e == i.epoch);
            if hit {
                removed.push((i.alias, i.qr));
            }
            !hit
        });
        for (a, q) in removed {
            for k in [RouteKey::Alias(a), RouteKey::Qr(q)] {
                if self.routes.get(&k).is_some_and(|r| r.owner == id) {
                    self.routes.remove(&k);
                }
            }
        }
    }

    fn close_attempt(
        &mut self,
        attempt: [u8; 16],
        reason: FailReason,
        except: Option<SocketId>,
        out: &mut Vec<Out>,
    ) {
        if let Some(a) = self.attempts.remove(&attempt) {
            let msg = ServerMsg::Closed {
                attempt: b64(&attempt),
                reason,
            };
            for s in [a.owner, a.receiver] {
                if Some(s) != except {
                    out.push((s, msg.clone()));
                }
            }
        }
    }

    pub fn disconnect(&mut self, id: SocketId) -> Vec<Out> {
        let mut out = Vec::new();
        self.remove_invite(id, None);
        self.sockets.remove(&id);
        let mine: Vec<[u8; 16]> = self
            .attempts
            .iter()
            .filter(|(_, a)| a.owner == id || a.receiver == id)
            .map(|(k, _)| *k)
            .collect();
        for k in mine {
            self.close_attempt(k, FailReason::Closed, Some(id), &mut out);
        }
        out
    }

    /// Periodic cleanup: expired invitations and leases, stale attempts.
    pub fn sweep(&mut self, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        let expired: Vec<(SocketId, u64)> = self
            .routes
            .values()
            .filter(|r| r.expires <= now)
            .map(|r| (r.owner, r.epoch))
            .collect();
        for (s, e) in expired {
            self.remove_invite(s, Some(e));
        }
        let lapsed: Vec<SocketId> = self
            .sockets
            .iter()
            .filter(|(_, s)| !s.invites.is_empty() && s.lease_until <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in lapsed {
            self.remove_invite(id, None);
        }
        let stale: Vec<[u8; 16]> = self
            .attempts
            .iter()
            .filter(|(_, a)| {
                let age = now.saturating_duration_since(a.created);
                (!a.authenticated && age >= PRE_AUTH_TIMEOUT) || age >= SIGNAL_TIMEOUT
            })
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            self.close_attempt(k, FailReason::Expired, None, &mut out);
        }
        self.joins_socket.sweep(now);
        self.joins_ip.sweep(now);
        self.joins_route.sweep(now);
        out
    }

    pub fn handle(&mut self, id: SocketId, msg: ClientMsg, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        if !self.sockets.contains_key(&id) {
            return out;
        }
        match msg {
            ClientMsg::Hello { v } => {
                if v == BROKER_VERSION {
                    out.push((id, ServerMsg::Welcome { v: BROKER_VERSION }));
                } else {
                    out.push((
                        id,
                        ServerMsg::Error {
                            reason: FailReason::Protocol,
                        },
                    ));
                }
            }
            ClientMsg::Register {
                share,
                epoch,
                alias,
                qr,
                ttl_s,
            } => {
                let fail = |reason| (id, ServerMsg::RegisterFailed { epoch, reason });
                let (Some(share), Some(qr)) = (unb64_fixed::<16>(&share), unb64_fixed::<16>(&qr))
                else {
                    out.push(fail(FailReason::Protocol));
                    return out;
                };
                if alias >= 10_000 || ttl_s == 0 {
                    out.push(fail(FailReason::Protocol));
                    return out;
                }
                let sock = self.sockets.get(&id).expect("checked");
                if sock.share.is_some_and(|s| s != share) {
                    out.push(fail(FailReason::Protocol));
                    return out;
                }
                if sock.invites.iter().any(|i| i.epoch == epoch) {
                    out.push(fail(FailReason::Protocol));
                    return out;
                }
                let new_share = sock.invites.is_empty();
                if new_share && self.live_shares() >= self.max_live_shares {
                    out.push(fail(FailReason::Capacity));
                    return out;
                }
                // Expired-but-unswept routes do not block registration.
                for k in [RouteKey::Alias(alias), RouteKey::Qr(qr)] {
                    if self.routes.get(&k).is_some_and(|r| r.expires <= now) {
                        let (o, e) = (self.routes[&k].owner, self.routes[&k].epoch);
                        self.remove_invite(o, Some(e));
                    }
                }
                if self.routes.contains_key(&RouteKey::Alias(alias))
                    || self.routes.contains_key(&RouteKey::Qr(qr))
                {
                    out.push(fail(FailReason::Collision));
                    return out;
                }
                // Atomically retire the oldest so at most four remain.
                let oldest: Vec<u64> = {
                    let s = &self.sockets[&id];
                    let excess = (s.invites.len() + 1).saturating_sub(MAX_INVITES_PER_SHARE);
                    s.invites.iter().take(excess).map(|i| i.epoch).collect()
                };
                for e in oldest {
                    self.remove_invite(id, Some(e));
                }
                let expires = now + Duration::from_secs(ttl_s.min(MAX_INVITE_TTL_S));
                self.routes.insert(
                    RouteKey::Alias(alias),
                    RouteEntry {
                        owner: id,
                        epoch,
                        expires,
                    },
                );
                self.routes.insert(
                    RouteKey::Qr(qr),
                    RouteEntry {
                        owner: id,
                        epoch,
                        expires,
                    },
                );
                let s = self.sockets.get_mut(&id).expect("checked");
                s.share = Some(share);
                s.invites.push(Invite { epoch, alias, qr });
                s.lease_until = now + Duration::from_secs(LEASE_EXPIRY_S);
                out.push((id, ServerMsg::Registered { epoch }));
            }
            ClientMsg::Renew {} => {
                // Renews presence only; never extends any invitation deadline.
                if let Some(s) = self.sockets.get_mut(&id) {
                    s.lease_until = now + Duration::from_secs(LEASE_EXPIRY_S);
                }
            }
            ClientMsg::Revoke { epoch } => self.remove_invite(id, epoch),
            ClientMsg::Join {
                route,
                attempt,
                payload,
            } => {
                let Some(att) = unb64_fixed::<16>(&attempt) else {
                    out.push((
                        id,
                        ServerMsg::Error {
                            reason: FailReason::Protocol,
                        },
                    ));
                    return out;
                };
                let closed = |reason| {
                    (
                        id,
                        ServerMsg::Closed {
                            attempt: attempt.clone(),
                            reason,
                        },
                    )
                };
                if unb64(&payload, MAX_JOIN_PAYLOAD).is_none() {
                    out.push(closed(FailReason::Protocol));
                    return out;
                }
                let key = match &route {
                    JoinRoute::Alias(a) if *a < 10_000 => RouteKey::Alias(*a),
                    JoinRoute::Qr(q) => match unb64_fixed::<16>(q) {
                        Some(q) => RouteKey::Qr(q),
                        None => {
                            out.push(closed(FailReason::Protocol));
                            return out;
                        }
                    },
                    JoinRoute::Alias(_) => {
                        out.push(closed(FailReason::Protocol));
                        return out;
                    }
                };
                let ip = self.sockets[&id].ip;
                if !self.joins_socket.hit(&id, now)
                    || !self.joins_ip.hit(&ip, now)
                    || !self.joins_route.hit(&key, now)
                {
                    out.push(closed(FailReason::RateLimited));
                    return out;
                }
                if self.attempts.contains_key(&att) {
                    out.push(closed(FailReason::Protocol));
                    return out;
                }
                let owner = match self.routes.get(&key) {
                    Some(r) if r.expires > now && r.owner != id => r.owner,
                    _ => {
                        out.push(closed(FailReason::Unavailable));
                        return out;
                    }
                };
                let pending = self
                    .attempts
                    .values()
                    .filter(|a| a.owner == owner && !a.authenticated)
                    .count();
                if pending >= PRE_AUTH_PER_SHARE {
                    out.push(closed(FailReason::Busy));
                    return out;
                }
                self.attempts.insert(
                    att,
                    Attempt {
                        owner,
                        receiver: id,
                        in_pake: false,
                        authenticated: false,
                        created: now,
                    },
                );
                out.push((
                    owner,
                    ServerMsg::Incoming {
                        attempt: attempt.clone(),
                        route,
                        payload,
                    },
                ));
                out.push((id, ServerMsg::JoinPending { attempt }));
            }
            ClientMsg::Relay {
                attempt,
                kind,
                payload,
            } => {
                let Some(att) = unb64_fixed::<16>(&attempt) else {
                    out.push((
                        id,
                        ServerMsg::Error {
                            reason: FailReason::Protocol,
                        },
                    ));
                    return out;
                };
                if unb64(&payload, MAX_RELAY_PAYLOAD).is_none() {
                    self.close_attempt(att, FailReason::Protocol, None, &mut out);
                    return out;
                }
                let Some(a) = self.attempts.get(&att) else {
                    out.push((
                        id,
                        ServerMsg::Closed {
                            attempt,
                            reason: FailReason::Closed,
                        },
                    ));
                    return out;
                };
                let (owner, receiver) = (a.owner, a.receiver);
                if id != owner && id != receiver {
                    out.push((
                        id,
                        ServerMsg::Closed {
                            attempt,
                            reason: FailReason::Closed,
                        },
                    ));
                    return out;
                }
                let from_owner = id == owner;
                let legal = match kind {
                    RelayKind::Pake1 => from_owner && !a.in_pake && !a.authenticated,
                    RelayKind::Pake2 => id == receiver && a.in_pake && !a.authenticated,
                    RelayKind::Confirm => from_owner && a.in_pake && !a.authenticated,
                    RelayKind::Signal => (from_owner || id == receiver) && a.authenticated,
                };
                if !legal {
                    self.close_attempt(att, FailReason::Protocol, None, &mut out);
                    return out;
                }
                if kind == RelayKind::Pake1 {
                    let active = self
                        .attempts
                        .values()
                        .filter(|x| x.owner == owner && x.in_pake && !x.authenticated)
                        .count();
                    if active >= ACTIVE_PAKE_PER_SHARE {
                        self.close_attempt(att, FailReason::Busy, None, &mut out);
                        return out;
                    }
                }
                let a = self.attempts.get_mut(&att).expect("present");
                match kind {
                    RelayKind::Pake1 => a.in_pake = true,
                    RelayKind::Confirm => a.authenticated = true,
                    _ => {}
                }
                let to = if from_owner { receiver } else { owner };
                out.push((
                    to,
                    ServerMsg::Relay {
                        attempt,
                        kind,
                        payload,
                    },
                ));
            }
            ClientMsg::Close { attempt } => {
                if let Some(att) = unb64_fixed::<16>(&attempt) {
                    if self
                        .attempts
                        .get(&att)
                        .is_some_and(|a| a.owner == id || a.receiver == id)
                    {
                        self.close_attempt(att, FailReason::Closed, Some(id), &mut out);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: SocketId = 1;
    const RECV: SocketId = 2;

    fn reg(
        r: &mut Registry,
        id: SocketId,
        epoch: u64,
        alias: u16,
        qr: u8,
        now: Instant,
    ) -> Vec<Out> {
        r.handle(
            id,
            ClientMsg::Register {
                share: b64(&[id as u8; 16]),
                epoch,
                alias,
                qr: b64(&[qr; 16]),
                ttl_s: 120,
            },
            now,
        )
    }

    fn join(r: &mut Registry, id: SocketId, alias: u16, att: u8, now: Instant) -> Vec<Out> {
        r.handle(
            id,
            ClientMsg::Join {
                route: JoinRoute::Alias(alias),
                attempt: b64(&[att; 16]),
                payload: b64(&[0; 32]),
            },
            now,
        )
    }

    fn setup() -> (Registry, Instant) {
        let now = Instant::now();
        let mut r = Registry::new(500);
        r.connect(OWNER, [0; 16], now);
        r.connect(RECV, [1; 16], now);
        (r, now)
    }

    #[test]
    fn register_join_relay_flow_without_share_id_leak() {
        let (mut r, now) = setup();
        assert_eq!(
            reg(&mut r, OWNER, 0, 1234, 9, now),
            vec![(OWNER, ServerMsg::Registered { epoch: 0 })]
        );
        let out = join(&mut r, RECV, 1234, 5, now);
        assert!(matches!(out[0], (OWNER, ServerMsg::Incoming { .. })));
        assert!(matches!(out[1], (RECV, ServerMsg::JoinPending { .. })));
        let share_b64 = b64(&[OWNER as u8; 16]);
        for (_, m) in &out {
            assert!(!m.to_json().contains(&share_b64));
        }
        let att = b64(&[5; 16]);
        let relay = |kind| ClientMsg::Relay {
            attempt: att.clone(),
            kind,
            payload: b64(b"x"),
        };
        // signal before authentication is refused
        assert!(matches!(
            r.handle(RECV, relay(RelayKind::Signal), now)[0].1,
            ServerMsg::Closed { .. }
        ));
        join(&mut r, RECV, 1234, 6, now);
        let att6 = b64(&[6; 16]);
        let relay6 = |kind| ClientMsg::Relay {
            attempt: att6.clone(),
            kind,
            payload: b64(b"x"),
        };
        assert_eq!(r.handle(OWNER, relay6(RelayKind::Pake1), now)[0].0, RECV);
        assert_eq!(r.handle(RECV, relay6(RelayKind::Pake2), now)[0].0, OWNER);
        assert_eq!(r.handle(OWNER, relay6(RelayKind::Confirm), now)[0].0, RECV);
        assert_eq!(r.handle(RECV, relay6(RelayKind::Signal), now)[0].0, OWNER);
        assert_eq!(r.handle(OWNER, relay6(RelayKind::Signal), now)[0].0, RECV);
    }

    #[test]
    fn collision_and_max_four() {
        let (mut r, now) = setup();
        r.connect(3, [3; 16], now);
        reg(&mut r, OWNER, 0, 1, 1, now);
        assert!(matches!(
            reg(&mut r, 3, 0, 1, 2, now)[0].1,
            ServerMsg::RegisterFailed {
                reason: FailReason::Collision,
                ..
            }
        ));
        for e in 1..6 {
            reg(&mut r, OWNER, e, 10 + e as u16, 10 + e as u8, now);
        }
        assert_eq!(r.route_count(), 8);
        assert!(matches!(
            join(&mut r, RECV, 1, 1, now)[0].1,
            ServerMsg::Closed {
                reason: FailReason::Unavailable,
                ..
            }
        ));
    }

    #[test]
    fn absolute_expiry_not_extended_by_renew() {
        let (mut r, now) = setup();
        reg(&mut r, OWNER, 0, 42, 1, now);
        for s in (10..=110).step_by(10) {
            r.handle(OWNER, ClientMsg::Renew {}, now + Duration::from_secs(s));
        }
        let later = now + Duration::from_secs(120);
        r.sweep(later);
        assert!(matches!(
            join(&mut r, RECV, 42, 1, later)[0].1,
            ServerMsg::Closed {
                reason: FailReason::Unavailable,
                ..
            }
        ));
    }

    #[test]
    fn lease_lapse_revokes() {
        let (mut r, now) = setup();
        reg(&mut r, OWNER, 0, 42, 1, now);
        r.sweep(now + Duration::from_secs(LEASE_EXPIRY_S));
        assert_eq!(r.route_count(), 0);
    }

    #[test]
    fn pre_auth_queue_and_active_pake_caps() {
        let now = Instant::now();
        let mut r = Registry::new(500);
        r.connect(OWNER, [0; 16], now);
        reg(&mut r, OWNER, 0, 7, 1, now);
        for i in 0..17u8 {
            let id = 100 + u64::from(i);
            r.connect(id, [i; 16], now);
            let out = join(&mut r, id, 7, i, now);
            if i < 16 {
                assert!(
                    matches!(out[1].1, ServerMsg::JoinPending { .. }),
                    "join {i}"
                );
            } else {
                assert!(matches!(
                    out[0].1,
                    ServerMsg::Closed {
                        reason: FailReason::Busy,
                        ..
                    }
                ));
            }
        }
        let p1 = |a: u8| ClientMsg::Relay {
            attempt: b64(&[a; 16]),
            kind: RelayKind::Pake1,
            payload: b64(b"x"),
        };
        assert!(matches!(
            r.handle(OWNER, p1(0), now)[0].1,
            ServerMsg::Relay { .. }
        ));
        assert!(matches!(
            r.handle(OWNER, p1(1), now)[0].1,
            ServerMsg::Relay { .. }
        ));
        assert!(matches!(
            r.handle(OWNER, p1(2), now)[0].1,
            ServerMsg::Closed {
                reason: FailReason::Busy,
                ..
            }
        ));
    }

    #[test]
    fn join_rate_limits() {
        let (mut r, now) = setup();
        reg(&mut r, OWNER, 0, 7, 1, now);
        for i in 0..JOINS_PER_SOCKET_PER_MIN as u8 {
            assert!(matches!(
                join(&mut r, RECV, 7, i, now)[1].1,
                ServerMsg::JoinPending { .. }
            ));
        }
        assert!(matches!(
            join(&mut r, RECV, 7, 99, now)[0].1,
            ServerMsg::Closed {
                reason: FailReason::RateLimited,
                ..
            }
        ));
    }

    #[test]
    fn wrong_direction_and_other_socket_rejected() {
        let (mut r, now) = setup();
        r.connect(3, [3; 16], now);
        reg(&mut r, OWNER, 0, 7, 1, now);
        join(&mut r, RECV, 7, 1, now);
        let m = |k| ClientMsg::Relay {
            attempt: b64(&[1; 16]),
            kind: k,
            payload: b64(b"x"),
        };
        // a third socket cannot inject into the attempt
        let out = r.handle(3, m(RelayKind::Pake1), now);
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], (3, ServerMsg::Closed { .. })));
        assert_eq!(r.attempt_count(), 1);
        r.handle(
            RECV,
            ClientMsg::Close {
                attempt: b64(&[1; 16]),
            },
            now,
        );
        assert_eq!(r.attempt_count(), 0);
        join(&mut r, RECV, 7, 2, now);
        let m2 = |k| ClientMsg::Relay {
            attempt: b64(&[2; 16]),
            kind: k,
            payload: b64(b"x"),
        };
        let out = r.handle(RECV, m2(RelayKind::Pake1), now);
        assert!(out
            .iter()
            .all(|(_, msg)| matches!(msg, ServerMsg::Closed { .. })));
        // other sockets may not revoke someone else's routes
        r.handle(3, ClientMsg::Revoke { epoch: None }, now);
        assert_eq!(r.route_count(), 2);
    }

    #[test]
    fn disconnect_cleans_everything() {
        let (mut r, now) = setup();
        reg(&mut r, OWNER, 0, 7, 1, now);
        join(&mut r, RECV, 7, 1, now);
        let out = r.disconnect(OWNER);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, RECV);
        assert_eq!((r.route_count(), r.attempt_count()), (0, 0));
    }

    #[test]
    fn capacity_limit() {
        let now = Instant::now();
        let mut r = Registry::new(1);
        r.connect(1, [0; 16], now);
        r.connect(2, [0; 16], now);
        reg(&mut r, 1, 0, 1, 1, now);
        assert!(matches!(
            reg(&mut r, 2, 0, 2, 2, now)[0].1,
            ServerMsg::RegisterFailed {
                reason: FailReason::Capacity,
                ..
            }
        ));
    }

    #[test]
    fn stale_preauth_attempts_expire() {
        let (mut r, now) = setup();
        reg(&mut r, OWNER, 0, 7, 1, now);
        join(&mut r, RECV, 7, 1, now);
        let out = r.sweep(now + PRE_AUTH_TIMEOUT);
        assert_eq!(out.len(), 2);
        assert_eq!(r.attempt_count(), 0);
    }
}
