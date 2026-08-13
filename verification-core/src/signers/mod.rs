//! Signer set, quorum collection, and key handling.
//!
//! This replaces the `unimplemented!()` that stood here. Its job sounds like
//! plumbing and is not: the counting rules below are the difference between a
//! real M-of-N threshold and one that only looks like it.
//!
//! Three rules, each of which is a way the threshold silently collapses:
//!
//! 1. **Every signature is verified before it counts.** An unverified signature
//!    is a string. Counting it toward quorum means anyone who can reach the
//!    collector can manufacture a quorum.
//! 2. **Every signer counts at most once.** Without dedup, one compromised
//!    signer replays its signature M times and single-handedly reaches quorum.
//!    This is the subtle one — the code looks correct and the threshold is
//!    effectively 1-of-N.
//! 3. **Only configured signers count.** A valid signature from a key outside
//!    the set is a valid signature from a stranger.

use crate::types::VerificationError;
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use std::collections::BTreeSet;
use std::time::Duration;

/// A signature contributed by one member of the signer set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerResponse {
    /// Compressed secp256k1 public key identifying the signer.
    pub public_key: [u8; 33],
    /// DER- or fixed-encoded ECDSA signature over the digest.
    pub signature: Vec<u8>,
}

/// One signer, local or remote.
///
/// Remote implementations (HSM, KMS, a peer node) are the production case; the
/// trait exists so quorum logic is testable without any of them.
#[async_trait]
pub trait AttestationSigner: Send + Sync {
    fn public_key(&self) -> [u8; 33];

    /// Signs the digest.
    ///
    /// A conforming signer independently re-derives the digest from source-chain
    /// state before signing. A signer that signs whatever it is handed adds no
    /// security: the set becomes N copies of one trust assumption, and the
    /// threshold is theatre.
    async fn sign(&self, digest: &[u8; 32]) -> Result<SignerResponse, VerificationError>;
}

/// An in-process signer. Test and single-node use only.
///
/// Production keys belong in an HSM or KMS behind the trait above — a private
/// key in process memory is one crash dump away from disclosure.
pub struct LocalSigner {
    key: SigningKey,
}

impl LocalSigner {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, VerificationError> {
        let key = SigningKey::from_bytes(bytes.into())
            .map_err(|e| VerificationError::MalformedPacket(format!("bad signing key: {e}")))?;
        Ok(Self { key })
    }

    pub fn public_key(&self) -> [u8; 33] {
        compress(self.key.verifying_key())
    }
}

fn compress(key: &VerifyingKey) -> [u8; 33] {
    let point = key.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(point.as_bytes());
    out
}

#[async_trait]
impl AttestationSigner for LocalSigner {
    fn public_key(&self) -> [u8; 33] {
        // Derived directly rather than via `self.public_key()`. That call
        // resolves to the inherent method only because inherent methods win
        // method resolution — delete the inherent one and it silently becomes
        // infinite recursion.
        compress(self.key.verifying_key())
    }

    async fn sign(&self, digest: &[u8; 32]) -> Result<SignerResponse, VerificationError> {
        use k256::ecdsa::signature::hazmat::PrehashSigner;

        let (signature, _): (Signature, _) = self
            .key
            .sign_prehash(digest)
            .map_err(|e| VerificationError::MalformedPacket(format!("signing failed: {e}")))?;

        Ok(SignerResponse {
            public_key: self.public_key(),
            signature: signature.to_vec(),
        })
    }
}

/// Verifies one signature against a digest and a claimed public key.
pub fn verify_signature(response: &SignerResponse, digest: &[u8; 32]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&response.public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&response.signature) else {
        return false;
    };
    verifying_key.verify_prehash(digest, &signature).is_ok()
}

/// The outcome of collecting signatures.
#[derive(Debug)]
pub struct QuorumResult {
    /// Verified, deduplicated, in-set signatures.
    pub accepted: Vec<SignerResponse>,
    /// Responses discarded, with the reason — surfaced so a persistently
    /// failing signer is visible rather than quietly ignored.
    pub rejected: Vec<(usize, &'static str)>,
}

/// Counts responses toward a quorum.
///
/// Pure and synchronous so the counting rules can be tested exhaustively,
/// separately from whatever transport gathered the responses.
pub fn tally(
    responses: &[SignerResponse],
    digest: &[u8; 32],
    signer_set: &[[u8; 33]],
) -> QuorumResult {
    let allowed: BTreeSet<[u8; 33]> = signer_set.iter().copied().collect();
    let mut seen: BTreeSet<[u8; 33]> = BTreeSet::new();

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();

    for (index, response) in responses.iter().enumerate() {
        if !allowed.contains(&response.public_key) {
            rejected.push((index, "not in signer set"));
            continue;
        }
        // Rule 2. Checked before verification so a replayed valid signature is
        // rejected for the right reason.
        if seen.contains(&response.public_key) {
            rejected.push((index, "duplicate signer"));
            continue;
        }
        if !verify_signature(response, digest) {
            rejected.push((index, "invalid signature"));
            continue;
        }

        seen.insert(response.public_key);
        accepted.push(response.clone());
    }

    QuorumResult { accepted, rejected }
}

/// Default per-signer and overall deadline for collecting a quorum.
pub const DEFAULT_QUORUM_DEADLINE: Duration = Duration::from_secs(10);

/// Dispatches to every signer concurrently and tallies responses as they land.
///
/// Three properties that only matter once signers are remote, and that a
/// sequential loop gets wrong:
///
/// 1. **Concurrent dispatch.** Serially awaiting N signers costs N × latency.
///    Across a network that turns a 200 ms quorum into a second or more.
/// 2. **Return as soon as quorum is met.** Waiting for stragglers after M valid
///    signatures have arrived adds the slowest signer's latency to *every*
///    attestation, even when the quorum was satisfied immediately.
/// 3. **A hung signer cannot stall the batch.** Each request is bounded by
///    `deadline`. Without it one unresponsive node blocks the pathway
///    indefinitely — the exact failure M-of-N exists to tolerate.
///
/// A signer that errors, times out, or returns something invalid is skipped, not
/// fatal: tolerating N−M failures is the entire point of a threshold.
pub async fn collect_quorum(
    signers: &[Box<dyn AttestationSigner>],
    digest: &[u8; 32],
    signer_set: &[[u8; 33]],
    quorum: u32,
    deadline: Duration,
) -> Result<Vec<SignerResponse>, VerificationError> {
    let mut pending: FuturesUnordered<_> = signers
        .iter()
        .map(|signer| async move {
            tokio::time::timeout(deadline, signer.sign(digest))
                .await
                .map_err(|_| VerificationError::SourceUnavailable("signer timed out".into()))?
        })
        .collect();

    let mut responses: Vec<SignerResponse> = Vec::new();

    while let Some(result) = pending.next().await {
        let Ok(response) = result else {
            continue;
        };
        responses.push(response);

        // Re-tally the accumulated set rather than counting inline, so the
        // verify / dedup / membership rules have exactly one implementation.
        // Duplicating them here is precisely how a threshold silently drifts.
        let tallied = tally(&responses, digest, signer_set);
        if tallied.accepted.len() as u32 >= quorum {
            return Ok(tallied.accepted);
        }
    }

    let final_tally = tally(&responses, digest, signer_set);
    Err(VerificationError::QuorumNotMet {
        have: final_tally.accepted.len() as u32,
        need: quorum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(seed: u8) -> LocalSigner {
        let mut bytes = [1u8; 32];
        bytes[31] = seed;
        LocalSigner::from_bytes(&bytes).unwrap()
    }

    const DIGEST: [u8; 32] = [0x7a; 32];

    #[tokio::test]
    async fn a_valid_signature_verifies() {
        let s = signer(1);
        let response = s.sign(&DIGEST).await.unwrap();
        assert!(verify_signature(&response, &DIGEST));
    }

    #[tokio::test]
    async fn a_signature_does_not_verify_against_a_different_digest() {
        let s = signer(1);
        let response = s.sign(&DIGEST).await.unwrap();
        assert!(!verify_signature(&response, &[0x00; 32]));
    }

    #[tokio::test]
    async fn tallies_distinct_valid_signers() {
        let (a, b) = (signer(1), signer(2));
        let set = vec![a.public_key(), b.public_key()];
        let responses = vec![
            a.sign(&DIGEST).await.unwrap(),
            b.sign(&DIGEST).await.unwrap(),
        ];

        let result = tally(&responses, &DIGEST, &set);
        assert_eq!(result.accepted.len(), 2);
        assert!(result.rejected.is_empty());
    }

    /// Rule 2. Without this, one compromised signer reaches any quorum alone.
    #[tokio::test]
    async fn the_same_signer_counts_only_once() {
        let a = signer(1);
        let set = vec![
            a.public_key(),
            signer(2).public_key(),
            signer(3).public_key(),
        ];

        let response = a.sign(&DIGEST).await.unwrap();
        let replayed = vec![response.clone(), response.clone(), response];

        let result = tally(&replayed, &DIGEST, &set);
        assert_eq!(result.accepted.len(), 1, "replay must not build a quorum");
        assert_eq!(result.rejected.len(), 2);
        assert!(result
            .rejected
            .iter()
            .all(|(_, why)| *why == "duplicate signer"));
    }

    /// Rule 3. A valid signature from a stranger is still a stranger.
    #[tokio::test]
    async fn a_signer_outside_the_set_is_rejected() {
        let insider = signer(1);
        let outsider = signer(9);
        let set = vec![insider.public_key()];

        let result = tally(&[outsider.sign(&DIGEST).await.unwrap()], &DIGEST, &set);
        assert!(result.accepted.is_empty());
        assert_eq!(result.rejected[0].1, "not in signer set");
    }

    /// Rule 1. Garbage must never be counted.
    #[tokio::test]
    async fn a_forged_signature_is_rejected() {
        let a = signer(1);
        let set = vec![a.public_key()];

        let forged = SignerResponse {
            public_key: a.public_key(),
            signature: vec![0u8; 64],
        };
        let result = tally(&[forged], &DIGEST, &set);

        assert!(result.accepted.is_empty());
        assert_eq!(result.rejected[0].1, "invalid signature");
    }

    #[tokio::test]
    async fn a_signature_over_the_wrong_digest_is_rejected() {
        let a = signer(1);
        let set = vec![a.public_key()];

        // Signed the wrong thing — must not count for this digest.
        let response = a.sign(&[0x11; 32]).await.unwrap();
        let result = tally(&[response], &DIGEST, &set);

        assert!(result.accepted.is_empty());
        assert_eq!(result.rejected[0].1, "invalid signature");
    }

    #[tokio::test]
    async fn collect_quorum_succeeds_when_enough_signers_respond() {
        let (a, b, c) = (signer(1), signer(2), signer(3));
        let set = vec![a.public_key(), b.public_key(), c.public_key()];
        let signers: Vec<Box<dyn AttestationSigner>> = vec![Box::new(a), Box::new(b), Box::new(c)];

        let accepted = collect_quorum(&signers, &DIGEST, &set, 2, DEFAULT_QUORUM_DEADLINE)
            .await
            .unwrap();
        assert!(accepted.len() >= 2);
    }

    /// N−M failures must be survivable, or M-of-N buys nothing.
    #[tokio::test]
    async fn collect_quorum_tolerates_a_failing_signer() {
        struct Broken(LocalSigner);
        #[async_trait]
        impl AttestationSigner for Broken {
            fn public_key(&self) -> [u8; 33] {
                self.0.public_key()
            }
            async fn sign(&self, _d: &[u8; 32]) -> Result<SignerResponse, VerificationError> {
                Err(VerificationError::SourceUnavailable(
                    "signer offline".into(),
                ))
            }
        }

        let (a, b, c) = (signer(1), signer(2), signer(3));
        let set = vec![a.public_key(), b.public_key(), c.public_key()];
        let signers: Vec<Box<dyn AttestationSigner>> =
            vec![Box::new(a), Box::new(b), Box::new(Broken(c))];

        let accepted = collect_quorum(&signers, &DIGEST, &set, 2, DEFAULT_QUORUM_DEADLINE)
            .await
            .unwrap();
        assert_eq!(accepted.len(), 2, "2-of-3 must survive one signer failing");
    }

    #[tokio::test]
    async fn collect_quorum_fails_below_threshold() {
        let (a, b, c) = (signer(1), signer(2), signer(3));
        let set = vec![a.public_key(), b.public_key(), c.public_key()];
        let signers: Vec<Box<dyn AttestationSigner>> = vec![Box::new(a)];

        let err = collect_quorum(&signers, &DIGEST, &set, 2, DEFAULT_QUORUM_DEADLINE)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            VerificationError::QuorumNotMet { have: 1, need: 2 }
        ));
    }
}
