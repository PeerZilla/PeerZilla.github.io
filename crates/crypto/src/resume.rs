//! Authenticated resume proofs. The resume key comes from
//! [`SessionKeys::resume_key`](crate::keys::SessionKeys::resume_key) and is held
//! only in this tab; each resume uses fresh challenges from both sides and a
//! new generation, so no nonce/key pair is ever reused.

use crate::keys::{ct_eq, hmac, Role};
use crate::secret::Secret;

pub fn resume_proof(
    key: &Secret<32>,
    role: Role,
    challenge_s: &[u8; 32],
    challenge_r: &[u8; 32],
    generation: u32,
) -> [u8; 32] {
    hmac(
        key.expose(),
        &[
            b"resume",
            role.label(),
            challenge_s,
            challenge_r,
            &generation.to_be_bytes(),
        ],
    )
}

pub fn verify_resume(
    key: &Secret<32>,
    peer: Role,
    challenge_s: &[u8; 32],
    challenge_r: &[u8; 32],
    generation: u32,
    proof: &[u8; 32],
) -> bool {
    ct_eq(
        &resume_proof(key, peer, challenge_s, challenge_r, generation),
        proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_binds_role_generation_and_challenges() {
        let k = Secret::new([1; 32]);
        let p = resume_proof(&k, Role::Receiver, &[2; 32], &[3; 32], 4);
        assert!(verify_resume(&k, Role::Receiver, &[2; 32], &[3; 32], 4, &p));
        assert!(!verify_resume(&k, Role::Sender, &[2; 32], &[3; 32], 4, &p));
        assert!(!verify_resume(
            &k,
            Role::Receiver,
            &[2; 32],
            &[3; 32],
            5,
            &p
        ));
        assert!(!verify_resume(
            &k,
            Role::Receiver,
            &[9; 32],
            &[3; 32],
            4,
            &p
        ));
        assert!(!verify_resume(
            &Secret::new([0; 32]),
            Role::Receiver,
            &[2; 32],
            &[3; 32],
            4,
            &p
        ));
    }
}
