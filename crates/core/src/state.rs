//! Share and connection state machines (doc 04) and their coarse UI projections (doc 07).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharePhase {
    Draft,
    Registering,
    Live,
    Degraded,
    /// Live with new joins closed; active transfers continue.
    JoinClosed,
    Closed,
}

impl SharePhase {
    pub fn can_transition(self, to: SharePhase) -> bool {
        use SharePhase::*;
        match (self, to) {
            (Closed, _) => false,
            (_, Closed) => true,
            (Draft, Registering) | (Draft, JoinClosed) => true,
            (Registering, Live) | (Registering, Degraded) | (Registering, JoinClosed) => true,
            (Live, Degraded) | (Degraded, Live) | (Degraded, Registering) => true,
            (Live, Registering) | (Live, JoinClosed) | (Degraded, JoinClosed) => true,
            _ => false,
        }
    }
}

/// Fine-grained connection states from doc 04.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    Idle,
    Routing,
    Authenticating,
    IceConnecting,
    ChannelBinding,
    Reviewing,
    ReceivingReady,
    Transferring,
    Paused,
    Verifying,
    Complete,
    Reconnecting,
    Failed,
    Canceled,
}

impl ConnState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ConnState::Complete | ConnState::Failed | ConnState::Canceled
        )
    }

    pub fn can_transition(self, to: ConnState) -> bool {
        use ConnState::*;
        if self.is_terminal() {
            return false;
        }
        if matches!(to, Failed | Canceled) {
            return true;
        }
        matches!(
            (self, to),
            (Idle, Routing)
                | (Idle, IceConnecting)
                | (Routing, Authenticating)
                | (Authenticating, IceConnecting)
                | (IceConnecting, ChannelBinding)
                | (ChannelBinding, Reviewing)
                | (Reviewing, ReceivingReady)
                | (ReceivingReady, Transferring)
                | (ReceivingReady, Verifying)
                | (Transferring, Paused)
                | (Paused, Transferring)
                | (Transferring, Verifying)
                | (Verifying, Transferring)
                | (Verifying, Complete)
                | (IceConnecting, Reconnecting)
                | (ChannelBinding, Reconnecting)
                | (Reviewing, Reconnecting)
                | (ReceivingReady, Reconnecting)
                | (Transferring, Reconnecting)
                | (Paused, Reconnecting)
                | (Verifying, Reconnecting)
                | (Reconnecting, ReceivingReady)
                | (Reconnecting, Transferring)
                | (Reconnecting, Reviewing)
        )
    }

    pub fn phase(self) -> TransferPhase {
        use ConnState::*;
        match self {
            Idle | Routing | Authenticating => TransferPhase::Pairing,
            IceConnecting | ChannelBinding => TransferPhase::Connecting,
            Reviewing => TransferPhase::Reviewing,
            ReceivingReady => TransferPhase::Ready,
            Transferring => TransferPhase::Transferring,
            Paused => TransferPhase::Paused,
            Reconnecting => TransferPhase::Reconnecting,
            Verifying => TransferPhase::Verifying,
            Complete => TransferPhase::Complete,
            Failed => TransferPhase::Failed,
            Canceled => TransferPhase::Canceled,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferPhase {
    Pairing,
    Connecting,
    Reviewing,
    Ready,
    Transferring,
    Paused,
    Reconnecting,
    Verifying,
    Complete,
    Failed,
    Canceled,
}

/// A guarded state cell: illegal transitions are refused, terminal is immutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn(ConnState);

impl Default for Conn {
    fn default() -> Self {
        Self(ConnState::Idle)
    }
}

impl Conn {
    pub fn get(self) -> ConnState {
        self.0
    }
    pub fn go(&mut self, to: ConnState) -> bool {
        if self.0.can_transition(to) {
            self.0 = to;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path() {
        let mut c = Conn::default();
        for s in [
            ConnState::Routing,
            ConnState::Authenticating,
            ConnState::IceConnecting,
            ConnState::ChannelBinding,
            ConnState::Reviewing,
            ConnState::ReceivingReady,
            ConnState::Transferring,
            ConnState::Paused,
            ConnState::Transferring,
            ConnState::Verifying,
            ConnState::Complete,
        ] {
            assert!(c.go(s), "{s:?}");
        }
        assert!(!c.go(ConnState::Failed));
        assert_eq!(c.get().phase(), TransferPhase::Complete);
    }

    #[test]
    fn receipt_after_cancel_stays_terminal() {
        let mut c = Conn::default();
        c.go(ConnState::Routing);
        assert!(c.go(ConnState::Canceled));
        assert!(!c.go(ConnState::Complete));
    }

    #[test]
    fn no_skip_to_transfer() {
        let mut c = Conn::default();
        assert!(!c.go(ConnState::Transferring));
    }

    #[test]
    fn share_closed_terminal() {
        assert!(SharePhase::Live.can_transition(SharePhase::JoinClosed));
        assert!(!SharePhase::Closed.can_transition(SharePhase::Live));
        assert!(!SharePhase::JoinClosed.can_transition(SharePhase::Live));
    }
}
