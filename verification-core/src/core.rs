//! The verification mechanism — the differentiator.
//!
//! Everything else in this repo (contracts, listeners, submitters, fee
//! management) exists to carry this module's output to chain. This is the piece
//! Path 1 never built, because on Path 1 the partner supplied it.
//!
//! # Why this is a trait
//!
//! LayerZero is agnostic to *how* a DVN verifies. The mechanism choice —
//! multisig, TEE, ZK, K-of-N — sets build burden, trust assumptions, and, given
//! the RFP's explicit preference for mechanism diversity, selection odds. Fixing
//! it in a trait keeps that choice reversible: the workers and contracts depend
//! on `VerificationCore`, never on multisig specifically.
//!
//! # Why these methods are async
//!
//! Every real implementation is I/O-bound. Recomputing a payload hash means
//! reading source-chain state over RPC; collecting a quorum means dispatching to
//! signers across a network and waiting with a deadline; a TEE mechanism talks to
//! an enclave, a ZK one to a prover. A synchronous trait would force
//! implementations to block a runtime thread or to `block_on` inside an async
//! context, which deadlocks.
//!
//! # The one rule
//!
//! A verifier must **independently establish** that a packet is valid — by
//! re-reading source-chain state, checking an enclave attestation, or verifying
//! a proof. Accepting the packet as presented, or trusting a hash someone else
//! computed, defeats the entire purpose: the DVN would attest to whatever it was
//! handed, which is worse than no DVN at all because applications would count it
//! toward their security threshold.

use crate::types::{Attestation, Packet, VerificationError};
use async_trait::async_trait;

/// A verification mechanism.
#[async_trait]
pub trait VerificationCore: Send + Sync {
    /// Human-readable mechanism name, surfaced in telemetry and the directory listing.
    fn mechanism(&self) -> &'static str;

    /// Decides whether a packet observed on a source chain is valid.
    ///
    /// Returning `Ok` is a security assertion: it means this operator is
    /// willing to stake its attestation history on the packet being genuine.
    async fn verify_packet(&self, packet: &Packet) -> Result<Attestation, VerificationError>;

    /// Confirmations this mechanism requires before attesting.
    ///
    /// Distinct from `verify_packet` because it is pathway-dependent: a chain
    /// with probabilistic finality needs more confirmations than one with
    /// instant finality, and attesting too early is how reorgs become
    /// double-spends.
    fn required_confirmations(&self, src_eid: u32) -> u64;
}

/// Recomputes the payload hash from source-chain data.
///
/// Deliberately separate from any mechanism: *every* mechanism needs it, and it
/// must never be skipped. The hash is recomputed from what the source chain
/// actually says, never taken from the packet as delivered.
#[async_trait]
pub trait PayloadRecompute: Send + Sync {
    async fn recompute_payload_hash(&self, packet: &Packet) -> Result<[u8; 32], VerificationError>;
}
