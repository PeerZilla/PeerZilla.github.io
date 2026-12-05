//! Sans-IO transfer engine. The browser driver moves records between the data
//! channel and these state machines and performs file reads and sink writes.

pub mod channel;
pub mod receiver;
pub mod sender;

pub use channel::{Channel, EngineError};
pub use receiver::{Action, ReceiverPeer, ReceiverState};
pub use sender::{ReadRequest, SenderPeer, SenderState};

#[cfg(test)]
mod tests {
    use super::*;
    use peerzilla_crypto::keys::Role;
    use peerzilla_crypto::manual::ManualOffer;
    use peerzilla_crypto::SessionKeys;
    use peerzilla_protocol::control::{Reason, SinkKind};
    use peerzilla_protocol::frame::DEFAULT_FRAME;
    use peerzilla_protocol::manifest::Manifest;

    fn sessions() -> (SessionKeys, SessionKeys, [u8; 32], [u8; 32]) {
        let offer = ManualOffer::create("offer-sdp".into(), 0).unwrap();
        let (text, ans_r, kr) = offer.answer("answer-sdp".into()).unwrap();
        let (_, ks) = offer.verify_answer(&text, 1).unwrap();
        (ks, kr, offer.nonce, ans_r.nonce)
    }

    fn peers(files: &[Vec<u8>], frame: usize) -> (SenderPeer, ReceiverPeer, Manifest) {
        let (ks, kr, ns, nr) = sessions();
        let raw: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (format!("f{i}.bin"), f.len() as u64, String::new()))
            .collect();
        let manifest = Manifest::build([7; 16], &raw).unwrap();
        let ds = ks.data(Role::Sender, 1, &ns, &nr, "o", "a");
        let dr = kr.data(Role::Receiver, 1, &ns, &nr, "o", "a");
        let s = SenderPeer::new(Channel::new(ds, frame), manifest.clone()).unwrap();
        let r = ReceiverPeer::new(Channel::new(dr, frame), 64 * 1024, 16 * 1024).unwrap();
        (s, r, manifest)
    }

    /// Drives both peers until quiescent. Returns written files.
    fn pump(
        s: &mut SenderPeer,
        r: &mut ReceiverPeer,
        files: &[Vec<u8>],
        out: &mut [Vec<u8>],
        mut tamper: impl FnMut(&mut Vec<u8>),
    ) -> Result<(), EngineError> {
        for _ in 0..1_000_000 {
            let mut progressed = false;
            for mut rec in s.take_outbox() {
                tamper(&mut rec);
                r.handle(&rec)?;
                progressed = true;
            }
            for a in r.take_actions() {
                progressed = true;
                match a {
                    Action::Open { file_id } => {
                        out[file_id as usize].clear();
                        r.sink_ready(file_id)?;
                    }
                    Action::Write {
                        file_id,
                        offset,
                        bytes,
                    } => {
                        assert_eq!(offset as usize, out[file_id as usize].len());
                        out[file_id as usize].extend_from_slice(&bytes);
                        r.write_done(file_id, bytes.len() as u64)?;
                    }
                    Action::Finalize { file_id } => r.finalized(file_id, true)?,
                    Action::Abort { file_id } => out[file_id as usize].clear(),
                }
            }
            for rec in r.take_outbox() {
                s.handle(&rec)?;
                progressed = true;
            }
            if let Some(req) = s.next_read() {
                let f = &files[req.file_id as usize];
                let bytes = f[req.offset as usize..(req.offset + req.len) as usize].to_vec();
                s.on_read(req, bytes)?;
                progressed = true;
            }
            if r.state() == ReceiverState::Reviewing {
                let ids = r.manifest().unwrap().files.iter().map(|f| f.id).collect();
                r.accept(ids, SinkKind::Stream)?;
                progressed = true;
            }
            if !progressed {
                return Ok(());
            }
        }
        panic!("did not quiesce");
    }

    fn patterned(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn transfers_multiple_files_including_edges() {
        let payload = peerzilla_protocol::frame::chunk_payload(DEFAULT_FRAME);
        let files = vec![
            vec![],
            vec![0xAB],
            patterned(payload - 1, 1),
            patterned(payload, 2),
            patterned(payload + 1, 3),
            (0..=255u8).collect(),
            patterned(300_000, 4),
        ];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = vec![Vec::new(); files.len()];
        pump(&mut s, &mut r, &files, &mut out, |_| {}).unwrap();
        assert_eq!(s.state(), SenderState::Complete);
        assert_eq!(r.state(), ReceiverState::Complete);
        assert_eq!(out, files);
        let total: u64 = files.iter().map(|f| f.len() as u64).sum();
        assert_eq!(s.progress(), (total, total));
        assert_eq!(r.progress(), (total, total));
    }

    #[test]
    fn subset_accept() {
        let files = vec![patterned(10, 1), patterned(20, 2), patterned(30, 3)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = vec![Vec::new(); 3];
        // run until reviewing, then accept only file 2
        for rec in s.take_outbox() {
            r.handle(&rec).unwrap();
        }
        for rec in r.take_outbox() {
            s.handle(&rec).unwrap();
        }
        for rec in s.take_outbox() {
            r.handle(&rec).unwrap();
        }
        for rec in r.take_outbox() {
            s.handle(&rec).unwrap();
        }
        for rec in s.take_outbox() {
            r.handle(&rec).unwrap();
        }
        assert_eq!(r.state(), ReceiverState::Reviewing);
        r.accept(vec![2], SinkKind::Blob).unwrap();
        pump(&mut s, &mut r, &files, &mut out, |_| {}).unwrap();
        assert_eq!(s.state(), SenderState::Complete);
        assert_eq!(s.verified(), &[2]);
        assert_eq!(out[2], files[2]);
        assert!(out[0].is_empty());
    }

    #[test]
    fn tampered_data_fails_closed() {
        let files = vec![patterned(100_000, 9)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = [Vec::new()];
        let mut n = 0;
        let res = pump(&mut s, &mut r, &files, &mut out, |rec| {
            n += 1;
            if n == 12 {
                let last = rec.len() - 1;
                rec[last] ^= 1;
            }
        });
        assert!(res.is_err());
        assert!(matches!(r.state(), ReceiverState::Failed(_)));
        assert_ne!(s.state(), SenderState::Complete);
    }

    #[test]
    fn replayed_record_rejected() {
        let files = vec![patterned(50_000, 9)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = [Vec::new()];
        let mut prev: Option<Vec<u8>> = None;
        let mut n = 0;
        let res = pump(&mut s, &mut r, &files, &mut out, |rec| {
            n += 1;
            if n == 10 {
                *rec = prev.clone().unwrap();
            }
            prev = Some(rec.clone());
        });
        assert!(res.is_err());
        assert!(matches!(r.state(), ReceiverState::Failed(_)));
    }

    #[test]
    fn sink_failure_reports_disk_and_no_completion() {
        let files = vec![patterned(1000, 1)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = [Vec::new()];
        // custom pump: finalize with sink failure
        for _ in 0..100 {
            for rec in s.take_outbox() {
                r.handle(&rec).unwrap();
            }
            for a in r.take_actions() {
                match a {
                    Action::Open { file_id } => r.sink_ready(file_id).unwrap(),
                    Action::Write { file_id, bytes, .. } => {
                        out[0].extend_from_slice(&bytes);
                        r.write_done(file_id, bytes.len() as u64).unwrap();
                    }
                    Action::Finalize { file_id } => r.finalized(file_id, false).unwrap(),
                    Action::Abort { .. } => out[0].clear(),
                }
            }
            for rec in r.take_outbox() {
                let _ = s.handle(&rec);
            }
            if let Some(req) = s.next_read() {
                s.on_read(
                    req,
                    files[0][req.offset as usize..(req.offset + req.len) as usize].to_vec(),
                )
                .unwrap();
            }
            if r.state() == ReceiverState::Reviewing {
                r.accept(vec![0], SinkKind::Stream).unwrap();
            }
        }
        assert_eq!(r.state(), ReceiverState::Failed(Reason::Disk));
        assert_eq!(s.state(), SenderState::Failed(Reason::Integrity));
        assert!(out[0].is_empty());
    }

    #[test]
    fn source_read_error_fails_transfer() {
        let files = vec![patterned(1000, 1)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..50 {
            for rec in s.take_outbox() {
                let _ = r.handle(&rec);
            }
            for a in r.take_actions() {
                if let Action::Open { file_id } = a {
                    r.sink_ready(file_id).unwrap();
                }
                if let Action::Abort { .. } = a {
                    out[0].clear();
                }
            }
            for rec in r.take_outbox() {
                let _ = s.handle(&rec);
            }
            if s.next_read().is_some() {
                s.on_read_error();
            }
            if r.state() == ReceiverState::Reviewing {
                r.accept(vec![0], SinkKind::Stream).unwrap();
            }
        }
        assert_eq!(s.state(), SenderState::Failed(Reason::SourceUnreadable));
        assert_eq!(r.state(), ReceiverState::Failed(Reason::SourceUnreadable));
    }

    #[test]
    fn short_read_never_sends_other_bytes() {
        let files = vec![patterned(1000, 1)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        for _ in 0..20 {
            for rec in s.take_outbox() {
                let _ = r.handle(&rec);
            }
            for a in r.take_actions() {
                if let Action::Open { file_id } = a {
                    r.sink_ready(file_id).unwrap();
                }
            }
            for rec in r.take_outbox() {
                let _ = s.handle(&rec);
            }
            if let Some(req) = s.next_read() {
                s.on_read(req, vec![0; 3]).unwrap();
            }
            if r.state() == ReceiverState::Reviewing {
                r.accept(vec![0], SinkKind::Stream).unwrap();
            }
        }
        assert_eq!(s.state(), SenderState::Failed(Reason::SourceUnreadable));
    }

    #[test]
    fn decline_and_cancel() {
        let files = [patterned(10, 1)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        for _ in 0..3 {
            for rec in s.take_outbox() {
                r.handle(&rec).unwrap();
            }
            for rec in r.take_outbox() {
                s.handle(&rec).unwrap();
            }
        }
        r.reject().unwrap();
        for rec in r.take_outbox() {
            s.handle(&rec).unwrap();
        }
        assert_eq!(s.state(), SenderState::Declined);

        let files = vec![patterned(200_000, 1)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        let mut out = [Vec::new()];
        let mut sent = 0;
        let _ = pump(&mut s, &mut r, &files, &mut out, |_| {
            sent += 1;
        });
        assert_eq!(r.state(), ReceiverState::Complete);
        // cancel after completion keeps it terminal
        r.cancel();
        assert_eq!(r.state(), ReceiverState::Complete);
    }

    #[test]
    fn pause_stops_reads_until_resume() {
        let files = vec![patterned(200_000, 5)];
        let (mut s, mut r, _) = peers(&files, DEFAULT_FRAME);
        for _ in 0..6 {
            for rec in s.take_outbox() {
                r.handle(&rec).unwrap();
            }
            for rec in r.take_outbox() {
                s.handle(&rec).unwrap();
            }
            if r.state() == ReceiverState::Reviewing {
                r.accept(vec![0], SinkKind::Stream).unwrap();
            }
        }
        for a in r.take_actions() {
            if let Action::Open { file_id } = a {
                r.sink_ready(file_id).unwrap();
            }
        }
        r.pause().unwrap();
        for rec in r.take_outbox() {
            s.handle(&rec).unwrap();
        }
        assert!(s.next_read().is_none());
        r.resume().unwrap();
        for rec in r.take_outbox() {
            s.handle(&rec).unwrap();
        }
        assert!(s.next_read().is_some());
    }

    #[test]
    fn data_before_accept_rejected() {
        let files = [patterned(10, 1)];
        let (ks, kr, ns, nr) = sessions();
        let manifest = Manifest::build([1; 16], &[("a".into(), 10, String::new())]).unwrap();
        let mut ds = Channel::new(ks.data(Role::Sender, 1, &ns, &nr, "o", "a"), DEFAULT_FRAME);
        let mut r = ReceiverPeer::new(
            Channel::new(
                kr.data(Role::Receiver, 1, &ns, &nr, "o", "a"),
                DEFAULT_FRAME,
            ),
            1 << 16,
            1 << 14,
        )
        .unwrap();
        let bind = ds.bind_record().unwrap();
        r.handle(&bind).unwrap();
        let rec = ds
            .data(&peerzilla_protocol::frame::DataChunk {
                file_id: 0,
                offset: 0,
                bytes: files[0].clone(),
            })
            .unwrap();
        assert!(r.handle(&rec).is_err());
        let _ = manifest;
    }

    #[test]
    fn wrong_binding_rejected() {
        let (ks, kr, ns, nr) = sessions();
        let mut s = Channel::new(ks.data(Role::Sender, 1, &ns, &nr, "o", "a"), DEFAULT_FRAME);
        let mut r = ReceiverPeer::new(
            Channel::new(
                kr.data(Role::Receiver, 1, &ns, &nr, "o", "a-mitm"),
                DEFAULT_FRAME,
            ),
            1 << 16,
            1 << 14,
        )
        .unwrap();
        let bind = s.bind_record().unwrap();
        assert!(r.handle(&bind).is_err());
    }

    /// One delivery round with a cut point checked between phases. Returns
    /// `Ok(true)` when `cut` fired (undelivered records are then lost).
    fn run_until(
        s: &mut SenderPeer,
        r: &mut ReceiverPeer,
        files: &[Vec<u8>],
        out: &mut [Vec<u8>],
        mut cut: impl FnMut(&SenderPeer, &ReceiverPeer) -> bool,
    ) -> Result<bool, EngineError> {
        for _ in 0..1_000_000 {
            let mut progressed = false;
            for rec in s.take_outbox() {
                r.handle(&rec)?;
                progressed = true;
                if cut(s, r) {
                    return Ok(true);
                }
            }
            for a in r.take_actions() {
                progressed = true;
                match a {
                    Action::Open { file_id } => {
                        out[file_id as usize].clear();
                        r.sink_ready(file_id)?;
                    }
                    Action::Write {
                        file_id,
                        offset,
                        bytes,
                    } => {
                        assert_eq!(offset as usize, out[file_id as usize].len());
                        out[file_id as usize].extend_from_slice(&bytes);
                        r.write_done(file_id, bytes.len() as u64)?;
                    }
                    Action::Finalize { file_id } => r.finalized(file_id, true)?,
                    Action::Abort { file_id } => out[file_id as usize].clear(),
                }
            }
            if cut(s, r) {
                return Ok(true);
            }
            for rec in r.take_outbox() {
                s.handle(&rec)?;
                progressed = true;
            }
            if let Some(req) = s.next_read() {
                let f = &files[req.file_id as usize];
                s.on_read(
                    req,
                    f[req.offset as usize..(req.offset + req.len) as usize].to_vec(),
                )?;
                progressed = true;
            }
            if r.state() == ReceiverState::Reviewing {
                let ids = r.manifest().unwrap().files.iter().map(|f| f.id).collect();
                r.accept(ids, SinkKind::Stream)?;
                progressed = true;
            }
            if cut(s, r) {
                return Ok(true);
            }
            if !progressed {
                return Ok(false);
            }
        }
        panic!("did not quiesce");
    }

    struct Pair {
        s: SenderPeer,
        r: ReceiverPeer,
        ks: SessionKeys,
        kr: SessionKeys,
    }

    fn pair(files: &[Vec<u8>], window: u64) -> Pair {
        let (ks, kr, ns, nr) = sessions();
        let raw: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (format!("f{i}.bin"), f.len() as u64, String::new()))
            .collect();
        let manifest = Manifest::build([7; 16], &raw).unwrap();
        let ds = ks.data(Role::Sender, 1, &ns, &nr, "o", "a");
        let dr = kr.data(Role::Receiver, 1, &ns, &nr, "o", "a");
        let s = SenderPeer::new(Channel::new(ds, DEFAULT_FRAME), manifest).unwrap();
        let r = ReceiverPeer::new(Channel::new(dr, DEFAULT_FRAME), window, 16 * 1024).unwrap();
        Pair { s, r, ks, kr }
    }

    /// Transport loss, then a fresh generation from the same authenticated session.
    fn reconnect(p: &mut Pair, s_gen: u32, r_gen: u32) {
        assert!(p.s.suspend_transport());
        assert!(p.r.suspend_transport());
        let (ns, nr) = ([s_gen as u8; 32], [40 + s_gen as u8; 32]);
        let ds = p.ks.data(Role::Sender, s_gen, &ns, &nr, "o2", "a2");
        let dr = p.kr.data(Role::Receiver, r_gen, &ns, &nr, "o2", "a2");
        p.s.resume_transport(Channel::new(ds, DEFAULT_FRAME))
            .unwrap();
        p.r.resume_transport(Channel::new(dr, DEFAULT_FRAME))
            .unwrap();
    }

    #[test]
    fn resumes_mid_file_on_new_generation() {
        let files = vec![patterned(700_000, 5), patterned(5_000, 6)];
        let mut p = pair(&files, 64 * 1024);
        let mut out = vec![Vec::new(); 2];
        let cut = run_until(&mut p.s, &mut p.r, &files, &mut out, |_, r| {
            r.progress().0 > 200_000
        })
        .unwrap();
        assert!(cut);
        reconnect(&mut p, 2, 2);
        assert!(!run_until(&mut p.s, &mut p.r, &files, &mut out, |_, _| false).unwrap());
        assert_eq!(p.s.state(), SenderState::Complete);
        assert_eq!(p.r.state(), ReceiverState::Complete);
        assert_eq!(out, files);
    }

    #[test]
    fn drop_during_resumed_handshake_can_reconnect_again() {
        let files = vec![patterned(300_000, 7)];
        let mut p = pair(&files, 64 * 1024);
        let mut out = vec![Vec::new(); 1];
        let cut = run_until(&mut p.s, &mut p.r, &files, &mut out, |_, r| {
            r.progress().0 > 100_000
        })
        .unwrap();
        assert!(cut);
        reconnect(&mut p, 2, 2);
        // The generation-2 channel dies before its handshake records arrive.
        reconnect(&mut p, 3, 3);
        assert!(!run_until(&mut p.s, &mut p.r, &files, &mut out, |_, _| false).unwrap());
        assert_eq!(p.s.state(), SenderState::Complete);
        assert_eq!(p.r.state(), ReceiverState::Complete);
        assert_eq!(out, files);
    }

    #[test]
    fn lost_file_ok_is_reconciled_without_resending() {
        let files = vec![patterned(40_000, 1), patterned(30_000, 2)];
        let mut p = pair(&files, 64 * 1024);
        let mut out = vec![Vec::new(); 2];
        // Receiver verified file 0 but the sender never saw FILE_OK.
        let cut = run_until(&mut p.s, &mut p.r, &files, &mut out, |s, r| {
            r.verified().len() == 1 && s.verified().is_empty()
        })
        .unwrap();
        assert!(cut);
        reconnect(&mut p, 2, 2);
        assert!(!run_until(&mut p.s, &mut p.r, &files, &mut out, |_, _| false).unwrap());
        assert_eq!(p.s.state(), SenderState::Complete);
        assert_eq!(p.s.verified(), &[0, 1]);
        assert_eq!(out, files);
    }

    #[test]
    fn lost_batch_end_retransmits_receipt_exchange() {
        let files = vec![patterned(1000, 3)];
        let mut p = pair(&files, 64 * 1024);
        let mut out = vec![Vec::new(); 1];
        let cut = run_until(&mut p.s, &mut p.r, &files, &mut out, |s, r| {
            s.state() == SenderState::AwaitReceipt && r.state() == ReceiverState::AwaitBatchEnd
        })
        .unwrap();
        assert!(cut);
        reconnect(&mut p, 2, 2);
        assert!(!run_until(&mut p.s, &mut p.r, &files, &mut out, |_, _| false).unwrap());
        assert_eq!(p.s.state(), SenderState::Complete);
        assert_eq!(p.r.state(), ReceiverState::Complete);
    }

    #[test]
    fn mismatched_generation_keys_fail_binding() {
        let files = vec![patterned(300_000, 7)];
        let mut p = pair(&files, 64 * 1024);
        let mut out = vec![Vec::new(); 1];
        assert!(
            run_until(&mut p.s, &mut p.r, &files, &mut out, |_, r| r.progress().0
                > 50_000)
            .unwrap()
        );
        reconnect(&mut p, 2, 3);
        assert!(run_until(&mut p.s, &mut p.r, &files, &mut out, |_, _| false).is_err());
        assert_ne!(p.s.state(), SenderState::Complete);
    }

    #[test]
    fn cannot_resume_before_acceptance() {
        let files = vec![patterned(10, 1)];
        let mut p = pair(&files, 64 * 1024);
        assert!(!p.s.suspend_transport());
        assert!(!p.r.suspend_transport());
    }

    #[test]
    fn unacknowledged_bytes_are_capped_whatever_the_credit() {
        let files = vec![patterned(12 * 1024 * 1024, 8)];
        // A receiver granting far more credit than the sender will retain.
        let mut p = pair(&files, 64 * 1024 * 1024);
        let mut out = vec![Vec::new(); 1];
        run_until(&mut p.s, &mut p.r, &files, &mut out, |s, _| {
            s.peek_read().is_some()
        })
        .unwrap();
        let mut sent = 0;
        while let Some(req) = p.s.next_read() {
            let f = &files[0];
            p.s.on_read(
                req,
                f[req.offset as usize..(req.offset + req.len) as usize].to_vec(),
            )
            .unwrap();
            sent += req.len;
        }
        // The setup round may already have sent one chunk; reads stop at the cap
        // even though credit (the whole 12 MiB file) remains.
        let first_chunk = peerzilla_protocol::frame::chunk_payload(DEFAULT_FRAME) as u64;
        assert!(sent <= sender::MAX_UNACKED && sent + first_chunk >= sender::MAX_UNACKED);
    }
}
