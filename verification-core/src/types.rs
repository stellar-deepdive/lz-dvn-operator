//! Shared types for the verification core.

use std::fmt;

/// A packet observed on a source chain, normalized across chain families.
///
/// Normalization matters more than it looks: EVM, Solana, and Stellar deliver
/// wildly different event shapes, and every chain adapter must produce exactly
/// this before the mechanism sees it. Chain-specific quirks leaking into the
/// verification core is how a mechanism ends up accidentally chain-dependent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub version: u8,
    pub nonce: u64,
    pub src_eid: u32,
    pub sender: [u8; 32],
    pub dst_eid: u32,
    pub receiver: [u8; 32],
    pub guid: [u8; 32],
    pub message: Vec<u8>,
    /// Raw 81-byte header, forwarded verbatim to the destination library.
    pub header: Vec<u8>,
    /// Confirmations observed on the source chain at read time.
    pub observed_confirmations: u64,
    /// Transaction that emitted this packet on the source chain.
    ///
    /// Required for independent re-reading: without it a verifier can only
    /// re-hash the bytes it was handed, which verifies nothing. `None` means the
    /// adapter could not identify the source transaction, and verification must
    /// fail closed rather than fall back.
    pub source_tx: Option<String>,
}

/// A completed attestation, ready for submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub payload_hash: [u8; 32],
    pub confirmations: u64,
    /// Mechanism-specific proof: signatures, an enclave quote, or a ZK proof.
    pub proof: Proof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    /// M-of-N secp256k1 signatures over the attestation digest.
    Multisig {
        signatures: Vec<Vec<u8>>,
        quorum: u32,
    },
    /// Enclave attestation document plus the signed result.
    Tee { quote: Vec<u8>, signature: Vec<u8> },
    /// Succinct proof of source-chain state.
    Zk {
        proof: Vec<u8>,
        public_inputs: Vec<u8>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// Source chain does not agree with the packet as presented.
    SourceMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Not enough confirmations yet — retry later, do not reject permanently.
    InsufficientConfirmations { have: u64, need: u64 },
    /// Fewer signers responded than the quorum requires.
    QuorumNotMet { have: u32, need: u32 },
    /// Source chain unreachable. Transient; must not be treated as invalid.
    SourceUnavailable(String),
    /// The packet itself is malformed.
    MalformedPacket(String),
}

impl VerificationError {
    /// Whether retrying could succeed.
    ///
    /// The distinction is load-bearing: treating a transient RPC failure as a
    /// permanent rejection silently drops real messages, while retrying a
    /// genuine mismatch forever wedges the pipeline.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::SourceUnavailable(_) | Self::InsufficientConfirmations { .. }
        )
    }
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceMismatch { .. } => write!(f, "source chain disagrees with packet"),
            Self::InsufficientConfirmations { have, need } => {
                write!(f, "insufficient confirmations: {have} of {need}")
            }
            Self::QuorumNotMet { have, need } => write!(f, "quorum not met: {have} of {need}"),
            Self::SourceUnavailable(why) => write!(f, "source unavailable: {why}"),
            Self::MalformedPacket(why) => write!(f, "malformed packet: {why}"),
        }
    }
}

impl std::error::Error for VerificationError {}
