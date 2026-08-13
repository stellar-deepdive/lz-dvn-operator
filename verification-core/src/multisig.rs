//! M-of-N multisig verification.
//!
//! The pragmatic first mechanism: it mirrors the existing reference DVN, so it
//! minimizes novel cryptography and is the fastest route to a production track
//! record — which is the gate that actually blocks Path 2.
//!
//! Its weakness is honest: multisig is *common*, and the RFP prefers mechanism
//! diversity. The edge here is operational reliability, not novelty. A team with
//! the R&D depth should consider TEE instead (see `tee.rs`, not implemented).
//!
//! # Status
//!
//! Working. The payload hash is recomputed from source-chain state
//! (`recompute.rs`) and signatures are verified, deduplicated, and counted
//! against the configured signer set (`signers/`). Not audited.

use crate::core::{PayloadRecompute, VerificationCore};
use crate::signers::{collect_quorum, AttestationSigner, SignerResponse};
use crate::types::{Attestation, Packet, Proof, VerificationError};
use async_trait::async_trait;

pub struct MultisigCore<R: PayloadRecompute> {
    /// Compressed secp256k1 public keys of the signer set.
    pub signers: Vec<[u8; 33]>,
    /// Signatures required. Must be > signers.len() / 2 to prevent split-brain.
    pub quorum: u32,
    /// Confirmations required per source EID.
    pub confirmations: Vec<(u32, u64)>,
    /// Default when a source EID has no explicit entry.
    pub default_confirmations: u64,
    pub recompute: R,
    /// Signers this node dispatches to. May be fewer than `signers` when other
    /// members are reached by a peer node instead.
    pub transport: Vec<Box<dyn AttestationSigner>>,
    /// How long to wait for a signer before giving up on it.
    pub quorum_deadline: std::time::Duration,
}

impl<R: PayloadRecompute> MultisigCore<R> {
    /// Validates the configuration.
    ///
    /// Rejects a quorum at or below half the signer set: two disjoint groups
    /// could each reach quorum and attest to conflicting payloads for the same
    /// packet, which is exactly the failure a threshold is supposed to prevent.
    pub fn validate(&self) -> Result<(), String> {
        if self.signers.is_empty() {
            return Err("signer set is empty".into());
        }
        if self.quorum == 0 {
            return Err("quorum must be greater than zero".into());
        }
        if self.quorum as usize > self.signers.len() {
            return Err(format!(
                "quorum {} exceeds signer count {}",
                self.quorum,
                self.signers.len()
            ));
        }
        if self.quorum as usize * 2 <= self.signers.len() {
            return Err(format!(
                "quorum {} must exceed half of {} signers to prevent split-brain",
                self.quorum,
                self.signers.len()
            ));
        }

        let mut sorted = self.signers.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != self.signers.len() {
            // A duplicated key lets one operator contribute two signatures
            // toward quorum, silently lowering the real threshold.
            return Err("signer set contains duplicates".into());
        }

        Ok(())
    }

    /// Collects signatures from the signer set.
    ///
    /// Each signer must independently re-derive the digest from source-chain
    /// state before signing. A signer that signs whatever it is handed adds no
    /// security — the signer set would be N copies of one trust assumption.
    async fn collect_quorum_signatures(
        &self,
        digest: &[u8; 32],
    ) -> Result<Vec<SignerResponse>, VerificationError> {
        collect_quorum(
            &self.transport,
            digest,
            &self.signers,
            self.quorum,
            self.quorum_deadline,
        )
        .await
    }
}

#[async_trait]
impl<R: PayloadRecompute> VerificationCore for MultisigCore<R> {
    fn mechanism(&self) -> &'static str {
        "multisig"
    }

    async fn verify_packet(&self, packet: &Packet) -> Result<Attestation, VerificationError> {
        let required = self.required_confirmations(packet.src_eid);
        if packet.observed_confirmations < required {
            // Transient: the packet is fine, the chain just has not settled.
            return Err(VerificationError::InsufficientConfirmations {
                have: packet.observed_confirmations,
                need: required,
            });
        }

        // The security step: derive the hash from source-chain state rather than
        // trusting the packet as delivered.
        let payload_hash = self.recompute.recompute_payload_hash(packet).await?;

        // `collect_quorum` already enforces the threshold over verified,
        // deduplicated, in-set signatures; it returns Err below quorum.
        let accepted = self.collect_quorum_signatures(&payload_hash).await?;

        Ok(Attestation {
            payload_hash,
            confirmations: required,
            proof: Proof::Multisig {
                signatures: accepted.into_iter().map(|r| r.signature).collect(),
                quorum: self.quorum,
            },
        })
    }

    fn required_confirmations(&self, src_eid: u32) -> u64 {
        self.confirmations
            .iter()
            .find(|(eid, _)| *eid == src_eid)
            .map(|(_, c)| *c)
            .unwrap_or(self.default_confirmations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recompute::{delivered_payload, keccak256};
    use crate::signers::{LocalSigner, DEFAULT_QUORUM_DEADLINE};

    struct NoopRecompute;
    #[async_trait]
    impl PayloadRecompute for NoopRecompute {
        async fn recompute_payload_hash(
            &self,
            packet: &Packet,
        ) -> Result<[u8; 32], VerificationError> {
            Ok(keccak256(&delivered_payload(packet)))
        }
    }

    fn local(seed: u8) -> LocalSigner {
        let mut bytes = [1u8; 32];
        bytes[31] = seed;
        LocalSigner::from_bytes(&bytes).unwrap()
    }

    fn packet(confirmations: u64) -> Packet {
        Packet {
            version: 1,
            nonce: 42,
            src_eid: 30_101,
            sender: [0x11; 32],
            dst_eid: 30_316,
            receiver: [0x22; 32],
            guid: [0x33; 32],
            message: b"payload".to_vec(),
            header: vec![0u8; 81],
            observed_confirmations: confirmations,
            source_tx: Some("0xtest".into()),
        }
    }

    /// Config-only core: validation tests do not need a transport.
    fn core(signers: usize, quorum: u32) -> MultisigCore<NoopRecompute> {
        MultisigCore {
            signers: (0..signers).map(|i| [i as u8; 33]).collect(),
            quorum,
            confirmations: vec![(30_101, 15)],
            default_confirmations: 20,
            recompute: NoopRecompute,
            transport: Vec::new(),
            quorum_deadline: DEFAULT_QUORUM_DEADLINE,
        }
    }

    /// A fully wired 2-of-3 core with real signers.
    fn wired(quorum: u32) -> MultisigCore<NoopRecompute> {
        let (a, b, c) = (local(1), local(2), local(3));
        let signers = vec![a.public_key(), b.public_key(), c.public_key()];
        MultisigCore {
            signers,
            quorum,
            confirmations: vec![(30_101, 15)],
            default_confirmations: 20,
            recompute: NoopRecompute,
            transport: vec![Box::new(a), Box::new(b), Box::new(c)],
            quorum_deadline: DEFAULT_QUORUM_DEADLINE,
        }
    }

    #[test]
    fn accepts_a_majority_quorum() {
        assert!(core(3, 2).validate().is_ok());
        assert!(core(5, 3).validate().is_ok());
    }

    #[test]
    fn rejects_quorum_at_or_below_half() {
        // 2-of-4 allows two disjoint groups to attest to conflicting payloads.
        assert!(core(4, 2).validate().is_err());
        assert!(core(5, 2).validate().is_err());
    }

    #[test]
    fn rejects_quorum_larger_than_signer_set() {
        assert!(core(3, 4).validate().is_err());
    }

    #[test]
    fn rejects_duplicate_signers() {
        let mut c = core(3, 2);
        c.signers[1] = c.signers[0];
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_empty_signer_set() {
        assert!(core(0, 1).validate().is_err());
    }

    #[test]
    fn uses_per_chain_confirmations_with_a_default() {
        let c = core(3, 2);
        assert_eq!(c.required_confirmations(30_101), 15);
        assert_eq!(c.required_confirmations(30_999), 20);
    }

    #[test]
    fn transient_and_permanent_errors_are_distinguished() {
        assert!(VerificationError::SourceUnavailable("rpc".into()).is_transient());
        assert!(VerificationError::InsufficientConfirmations { have: 1, need: 5 }.is_transient());
        assert!(!VerificationError::QuorumNotMet { have: 1, need: 2 }.is_transient());
        assert!(!VerificationError::MalformedPacket("bad".into()).is_transient());
    }

    /// End to end: a real packet produces a real multisig attestation.
    #[tokio::test]
    async fn produces_an_attestation_over_the_recomputed_hash() {
        let core = wired(2);
        let pkt = packet(20);

        let attestation = core.verify_packet(&pkt).await.unwrap();

        assert_eq!(
            attestation.payload_hash,
            keccak256(&delivered_payload(&pkt))
        );
        assert_eq!(attestation.confirmations, 15);
        match attestation.proof {
            Proof::Multisig { signatures, quorum } => {
                assert_eq!(quorum, 2);
                assert!(signatures.len() >= 2);
            }
            _ => panic!("expected a multisig proof"),
        }
    }

    /// Attesting before finality is how a reorg becomes a double-spend.
    #[tokio::test]
    async fn refuses_to_attest_before_enough_confirmations() {
        let core = wired(2);
        let err = core.verify_packet(&packet(3)).await.unwrap_err();

        assert!(matches!(
            err,
            VerificationError::InsufficientConfirmations { have: 3, need: 15 }
        ));
        assert!(
            err.is_transient(),
            "too-early is retryable, not a rejection"
        );
    }

    /// With no reachable signers there is no quorum, so no attestation.
    #[tokio::test]
    async fn produces_no_attestation_without_a_quorum() {
        let mut core = wired(2);
        core.transport.clear();

        let err = core.verify_packet(&packet(20)).await.unwrap_err();
        assert!(matches!(
            err,
            VerificationError::QuorumNotMet { have: 0, need: 2 }
        ));
    }

    #[test]
    fn reports_its_mechanism() {
        assert_eq!(core(3, 2).mechanism(), "multisig");
    }
}
