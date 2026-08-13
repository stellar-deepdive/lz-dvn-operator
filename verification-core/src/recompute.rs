//! Independent payload-hash recomputation.
//!
//! This is where a DVN earns the name "verifier". The packet handed to us by a
//! listener is *a claim*: it says a message with some payload was sent. Hashing
//! that claim and signing the result would verify nothing — we would be
//! attesting that the claim is self-consistent, which it trivially is even when
//! forged.
//!
//! So the payload is re-read from the source chain and the hash derived from
//! *that*, then compared against the delivered packet. A mismatch means the
//! packet was tampered with in transit, and is a hard rejection.

use crate::core::PayloadRecompute;
use crate::types::{Packet, VerificationError};
use async_trait::async_trait;
use sha3::{Digest, Keccak256};

/// Reads authoritative packet data from a source chain.
///
/// One implementation per chain family (EVM, Solana, Stellar). Kept as a trait
/// so the verification logic is testable without a live node — and so a chain
/// adapter cannot smuggle chain-specific quirks into the mechanism.
#[async_trait]
pub trait SourceChainReader: Send + Sync {
    /// Returns the payload (`guid ‖ message`) as the source chain reports it.
    ///
    /// Implementations must read from the chain, not from any cache populated
    /// by the same listener that produced the packet — otherwise a compromised
    /// listener would be checking its own work.
    async fn read_payload(&self, packet: &Packet) -> Result<Vec<u8>, VerificationError>;

    /// Confirmations the source chain currently reports for this packet.
    async fn confirmations(&self, packet: &Packet) -> Result<u64, VerificationError>;
}

/// Computes `keccak256(guid ‖ message)`.
///
/// Matches the LayerZero payload hash used across chain families, and matches
/// the derivation verified against contract-generated vectors in the Stellar
/// adapter (`../../stellar-lz-dvn`).
pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// The payload as delivered, for comparison against the source chain.
pub fn delivered_payload(packet: &Packet) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32 + packet.message.len());
    payload.extend_from_slice(&packet.guid);
    payload.extend_from_slice(&packet.message);
    payload
}

/// Recomputes the payload hash by re-reading the source chain.
pub struct ChainRecompute<R: SourceChainReader> {
    pub reader: R,
}

impl<R: SourceChainReader> ChainRecompute<R> {
    pub fn new(reader: R) -> Self {
        Self { reader }
    }
}

#[async_trait]
impl<R: SourceChainReader> PayloadRecompute for ChainRecompute<R> {
    async fn recompute_payload_hash(&self, packet: &Packet) -> Result<[u8; 32], VerificationError> {
        let authoritative = self.reader.read_payload(packet).await?;
        let authoritative_hash = keccak256(&authoritative);
        let delivered_hash = keccak256(&delivered_payload(packet));

        // The comparison is the whole point. Without it this function would be
        // an expensive way to hash data we were already given.
        if authoritative_hash != delivered_hash {
            return Err(VerificationError::SourceMismatch {
                expected: authoritative_hash,
                actual: delivered_hash,
            });
        }

        Ok(authoritative_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(guid: u8, message: &[u8]) -> Packet {
        Packet {
            version: 1,
            nonce: 42,
            src_eid: 30_101,
            sender: [0x11; 32],
            dst_eid: 30_316,
            receiver: [0x22; 32],
            guid: [guid; 32],
            message: message.to_vec(),
            header: vec![0u8; 81],
            observed_confirmations: 20,
            source_tx: Some("0xtest".into()),
        }
    }

    struct HonestChain;
    #[async_trait]
    impl SourceChainReader for HonestChain {
        async fn read_payload(&self, packet: &Packet) -> Result<Vec<u8>, VerificationError> {
            Ok(delivered_payload(packet))
        }
        async fn confirmations(&self, packet: &Packet) -> Result<u64, VerificationError> {
            Ok(packet.observed_confirmations)
        }
    }

    /// The source chain reports a different message than the packet claims.
    struct TamperedDelivery;
    #[async_trait]
    impl SourceChainReader for TamperedDelivery {
        async fn read_payload(&self, packet: &Packet) -> Result<Vec<u8>, VerificationError> {
            let mut real = delivered_payload(packet);
            real.push(0xff); // what the chain actually says
            Ok(real)
        }
        async fn confirmations(&self, _p: &Packet) -> Result<u64, VerificationError> {
            Ok(100)
        }
    }

    struct DownChain;
    #[async_trait]
    impl SourceChainReader for DownChain {
        async fn read_payload(&self, _p: &Packet) -> Result<Vec<u8>, VerificationError> {
            Err(VerificationError::SourceUnavailable("rpc timeout".into()))
        }
        async fn confirmations(&self, _p: &Packet) -> Result<u64, VerificationError> {
            Err(VerificationError::SourceUnavailable("rpc timeout".into()))
        }
    }

    #[tokio::test]
    async fn accepts_a_packet_matching_the_source_chain() {
        let core = ChainRecompute::new(HonestChain);
        let pkt = packet(0x33, b"hello");

        let hash = core.recompute_payload_hash(&pkt).await.unwrap();
        assert_eq!(hash, keccak256(&delivered_payload(&pkt)));
    }

    /// The security property: a tampered packet must not produce an attestation.
    #[tokio::test]
    async fn rejects_a_packet_the_source_chain_contradicts() {
        let core = ChainRecompute::new(TamperedDelivery);
        let err = core
            .recompute_payload_hash(&packet(0x33, b"hello"))
            .await
            .unwrap_err();

        assert!(matches!(err, VerificationError::SourceMismatch { .. }));
        assert!(!err.is_transient(), "tampering is permanent, not retryable");
    }

    /// An unreachable node must not look like a tampered packet.
    #[tokio::test]
    async fn propagates_source_unavailability_as_transient() {
        let core = ChainRecompute::new(DownChain);
        let err = core
            .recompute_payload_hash(&packet(0x33, b"x"))
            .await
            .unwrap_err();

        assert!(err.is_transient(), "an RPC failure must be retryable");
    }

    #[test]
    fn payload_is_guid_then_message() {
        let pkt = packet(0xab, b"xy");
        let payload = delivered_payload(&pkt);

        assert_eq!(payload.len(), 34);
        assert_eq!(&payload[..32], &[0xab; 32]);
        assert_eq!(&payload[32..], b"xy");
    }

    /// Pins the hash so a future refactor cannot silently change the derivation.
    #[test]
    fn keccak256_matches_the_known_empty_hash() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }
}
