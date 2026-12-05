//! Per-file absolute credit (doc 04). Credit never retracts; ACKs are monotonic
//! within a file and generation; stale ACKs for another file grant nothing.

use crate::ProtocolError;

/// Receiver side: computes absolute grants from written bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverCredit {
    pub file_id: u32,
    pub size: u64,
    pub written: u64,
    pub granted: u64,
    pub window: u64,
}

impl ReceiverCredit {
    pub fn new(file_id: u32, size: u64, window: u64) -> Self {
        Self {
            file_id,
            size,
            written: 0,
            granted: 0,
            window,
        }
    }

    /// `max(previous grant, min(size, written + window))`.
    pub fn grant(&mut self) -> u64 {
        let target = self.size.min(self.written.saturating_add(self.window));
        self.granted = self.granted.max(target);
        self.granted
    }

    /// Validates an incoming chunk against contiguity, size and credit.
    pub fn check_chunk(&self, file_id: u32, offset: u64, len: u64) -> Result<(), ProtocolError> {
        if file_id != self.file_id || offset != self.written {
            return Err(ProtocolError::Sequence);
        }
        let end = offset.checked_add(len).ok_or(ProtocolError::Credit)?;
        if end > self.size || end > self.granted {
            return Err(ProtocolError::Credit);
        }
        Ok(())
    }

    pub fn record_written(&mut self, len: u64) {
        self.written += len;
    }
}

/// Sender side: tracks sent bytes against the receiver's absolute grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderCredit {
    pub file_id: u32,
    pub size: u64,
    pub sent: u64,
    pub acked: u64,
    pub credit: u64,
}

impl SenderCredit {
    pub fn new(file_id: u32, size: u64) -> Self {
        Self {
            file_id,
            size,
            sent: 0,
            acked: 0,
            credit: 0,
        }
    }

    /// Applies an authenticated ACK. Rejects other-file ACKs, regressions,
    /// written bytes beyond what was sent, and credit beyond the file size.
    pub fn apply_ack(
        &mut self,
        file_id: u32,
        written: u64,
        credit: u64,
    ) -> Result<(), ProtocolError> {
        if file_id != self.file_id {
            return Err(ProtocolError::StaleAck);
        }
        if written < self.acked || credit < self.credit {
            return Err(ProtocolError::Sequence);
        }
        if written > self.sent || credit > self.size || written > credit {
            return Err(ProtocolError::Credit);
        }
        self.acked = written;
        self.credit = credit;
        Ok(())
    }

    /// Bytes that may be sent now, capped at `max`.
    pub fn available(&self, max: u64) -> u64 {
        self.credit.saturating_sub(self.sent).min(max)
    }

    pub fn record_sent(&mut self, len: u64) -> Result<(), ProtocolError> {
        let end = self.sent.checked_add(len).ok_or(ProtocolError::Credit)?;
        if end > self.credit {
            return Err(ProtocolError::Credit);
        }
        self.sent = end;
        Ok(())
    }

    pub fn all_sent(&self) -> bool {
        self.sent == self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn grant_never_retracts() {
        let mut r = ReceiverCredit::new(0, 10_000, 4096);
        assert_eq!(r.grant(), 4096);
        r.window = 1024;
        assert_eq!(r.grant(), 4096);
        r.record_written(4096);
        assert_eq!(r.grant(), 5120);
        r.written = 10_000;
        assert_eq!(r.grant(), 10_000);
    }

    #[test]
    fn zero_byte_file() {
        let mut r = ReceiverCredit::new(0, 0, 4096);
        assert_eq!(r.grant(), 0);
        let mut s = SenderCredit::new(0, 0);
        s.apply_ack(0, 0, 0).unwrap();
        assert!(s.all_sent());
    }

    #[test]
    fn rejects_bad_chunks() {
        let mut r = ReceiverCredit::new(1, 100, 50);
        r.grant();
        assert_eq!(r.check_chunk(2, 0, 10), Err(ProtocolError::Sequence));
        assert_eq!(r.check_chunk(1, 5, 10), Err(ProtocolError::Sequence));
        assert_eq!(r.check_chunk(1, 0, 51), Err(ProtocolError::Credit));
        assert!(r.check_chunk(1, 0, 50).is_ok());
        assert_eq!(r.check_chunk(1, 0, u64::MAX), Err(ProtocolError::Credit));
    }

    #[test]
    fn stale_and_bogus_acks() {
        let mut s = SenderCredit::new(3, 100);
        assert_eq!(s.apply_ack(2, 0, 50), Err(ProtocolError::StaleAck));
        s.apply_ack(3, 0, 50).unwrap();
        assert_eq!(s.apply_ack(3, 10, 50), Err(ProtocolError::Credit)); // beyond sent
        s.record_sent(50).unwrap();
        assert_eq!(s.record_sent(1), Err(ProtocolError::Credit));
        s.apply_ack(3, 50, 100).unwrap();
        assert_eq!(s.apply_ack(3, 40, 100), Err(ProtocolError::Sequence));
        assert_eq!(s.apply_ack(3, 50, 90), Err(ProtocolError::Sequence));
        assert_eq!(s.apply_ack(3, 50, 101), Err(ProtocolError::Credit));
    }

    proptest! {
        #[test]
        fn conservation(size in 0u64..1_000_000, window in 1u64..100_000, steps in prop::collection::vec(1u64..70_000, 1..200)) {
            let mut r = ReceiverCredit::new(0, size, window);
            let mut s = SenderCredit::new(0, size);
            s.apply_ack(0, 0, r.grant()).unwrap();
            for step in steps {
                let n = s.available(step);
                if n == 0 { break; }
                r.check_chunk(0, s.sent, n).unwrap();
                s.record_sent(n).unwrap();
                r.record_written(n);
                let c = r.grant();
                s.apply_ack(0, r.written, c).unwrap();
                prop_assert!(s.sent <= s.credit && s.credit <= size);
            }
        }
    }
}
