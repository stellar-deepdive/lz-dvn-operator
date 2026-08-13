//! Multi-chain payload recomputation.
//!
//! `VerificationCore` holds one `PayloadRecompute`, but an operator serves many
//! source chains. This routes each packet to the reader for *its* chain.
//!
//! Routing on `src_eid` is a security boundary, not a convenience. If a packet
//! from chain A were re-read against chain B, the read would simply fail to find
//! it — and a naive fallback ("try them all") would let a packet forged for one
//! chain be validated against another where a colliding transaction exists.
//! An unknown chain therefore fails closed.

use async_trait::async_trait;
use chain_evm::rpc::HttpRpcClient;
use chain_evm::EvmSourceReader;
use std::collections::HashMap;
use verification_core::recompute::{delivered_payload, keccak256, SourceChainReader};
use verification_core::{Packet, PayloadRecompute, VerificationError};

pub struct ChainRouter {
    readers: HashMap<u32, EvmSourceReader<HttpRpcClient>>,
}

impl ChainRouter {
    pub fn new() -> Self {
        Self {
            readers: HashMap::new(),
        }
    }

    pub fn insert(&mut self, src_eid: u32, reader: EvmSourceReader<HttpRpcClient>) {
        self.readers.insert(src_eid, reader);
    }
}

impl Default for ChainRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PayloadRecompute for ChainRouter {
    async fn recompute_payload_hash(&self, packet: &Packet) -> Result<[u8; 32], VerificationError> {
        let reader = self.readers.get(&packet.src_eid).ok_or_else(|| {
            // Permanent, not transient: no amount of retrying adds a chain we
            // are not configured to read.
            VerificationError::MalformedPacket(format!(
                "no source reader configured for src_eid {}",
                packet.src_eid
            ))
        })?;

        let authoritative = reader.read_payload(packet).await?;
        let authoritative_hash = keccak256(&authoritative);
        let delivered_hash = keccak256(&delivered_payload(packet));

        if authoritative_hash != delivered_hash {
            return Err(VerificationError::SourceMismatch {
                expected: authoritative_hash,
                actual: delivered_hash,
            });
        }

        Ok(authoritative_hash)
    }
}
