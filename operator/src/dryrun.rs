//! Dry-run submitter.
//!
//! Verifies everything and submits nothing.
//!
//! This exists because the on-chain DVN contract is not built (no `solc`/Foundry
//! here) and its ABI is therefore unconfirmed. Rather than write a submitter
//! against a guessed interface, the operator runs verify-only — which is
//! genuinely useful on its own: you can point it at a live chain and watch it
//! detect and independently verify real traffic before ever spending gas or
//! making an on-chain claim.
//!
//! It records what it *would* have submitted, so the attestation path is
//! observable without being live.

use async_trait::async_trait;
use std::sync::Mutex;
use verification_core::{Attestation, Packet, VerificationError};
use workers::chain::ChainSubmitter;

#[derive(Clone, Debug)]
pub struct WouldSubmit {
    pub src_eid: u32,
    pub dst_eid: u32,
    pub nonce: u64,
    pub payload_hash: String,
    pub confirmations: u64,
    pub signatures: usize,
}

pub struct DryRunSubmitter {
    dst_eid: u32,
    recorded: Mutex<Vec<WouldSubmit>>,
}

impl DryRunSubmitter {
    pub fn new(dst_eid: u32) -> Self {
        Self {
            dst_eid,
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded(&self) -> Vec<WouldSubmit> {
        self.recorded.lock().expect("dry-run poisoned").clone()
    }

    pub fn count(&self) -> usize {
        self.recorded.lock().expect("dry-run poisoned").len()
    }
}

#[async_trait]
impl ChainSubmitter for DryRunSubmitter {
    fn dst_eid(&self) -> u32 {
        self.dst_eid
    }

    async fn submit(
        &self,
        packet: &Packet,
        attestation: &Attestation,
    ) -> Result<String, VerificationError> {
        let signatures = match &attestation.proof {
            verification_core::Proof::Multisig { signatures, .. } => signatures.len(),
            _ => 0,
        };

        let record = WouldSubmit {
            src_eid: packet.src_eid,
            dst_eid: packet.dst_eid,
            nonce: packet.nonce,
            payload_hash: hex::encode(attestation.payload_hash),
            confirmations: attestation.confirmations,
            signatures,
        };

        println!(
            "[dry-run] WOULD SUBMIT {}->{} nonce={} hash={} confirmations={} sigs={}",
            record.src_eid,
            record.dst_eid,
            record.nonce,
            &record.payload_hash[..16],
            record.confirmations,
            record.signatures,
        );

        self.recorded.lock().expect("dry-run poisoned").push(record);

        // Deliberately not a plausible-looking transaction hash: nothing was
        // submitted, and a fake hash in a log is how a dry run gets mistaken for
        // a live one.
        Ok("dry-run:not-submitted".to_string())
    }

    async fn already_submitted(&self, _packet: &Packet) -> Result<bool, VerificationError> {
        Ok(false)
    }
}
