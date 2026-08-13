//! `SourceChainReader` for EVM chains.
//!
//! This is what turns `recompute.rs` from a trait with a fake behind it into
//! real verification. The listener produced a packet; this re-reads the log from
//! the chain **by transaction hash** and returns what the chain actually says.
//!
//! The independence matters. If this read came from the listener's own cache, a
//! compromised listener would be checking its own work and the comparison would
//! always pass.

use crate::abi::{decode_packet_sent, PACKET_SENT_TOPIC0};
use crate::packet::decode_packet;
use crate::rpc::{parse_quantity, JsonRpcClient, Log};
use async_trait::async_trait;
use verification_core::recompute::{delivered_payload, SourceChainReader};
use verification_core::{Packet, VerificationError};

pub struct EvmSourceReader<C: JsonRpcClient> {
    client: C,
    /// EndpointV2 address, lowercased for comparison.
    endpoint_address: String,
}

impl<C: JsonRpcClient> EvmSourceReader<C> {
    pub fn new(client: C, endpoint_address: impl Into<String>) -> Self {
        Self {
            client,
            endpoint_address: endpoint_address.into().to_lowercase(),
        }
    }

    /// Fetches the `PacketSent` logs of a transaction, from the endpoint only.
    async fn packet_logs(&self, tx_hash: &str) -> Result<Vec<Log>, VerificationError> {
        let result = self
            .client
            .call("eth_getTransactionReceipt", serde_json::json!([tx_hash]))
            .await?;

        if result.is_null() {
            // Receipt absent means unmined or reorged out — transient, and
            // emphatically not evidence the packet was forged.
            return Err(VerificationError::SourceUnavailable(format!(
                "no receipt for {tx_hash}"
            )));
        }

        let logs: Vec<Log> = serde_json::from_value(result["logs"].clone())
            .map_err(|e| VerificationError::SourceUnavailable(format!("bad receipt: {e}")))?;

        let topic0 = format!("0x{}", hex::encode(PACKET_SENT_TOPIC0));

        Ok(logs
            .into_iter()
            .filter(|log| {
                // Only the canonical endpoint counts. Any contract can emit a
                // log with this topic; accepting those would let anyone mint
                // packets that pass verification.
                log.address.to_lowercase() == self.endpoint_address
                    && log.topics.first().map(|t| t.to_lowercase()) == Some(topic0.clone())
                    && !log.removed
            })
            .collect())
    }
}

#[async_trait]
impl<C: JsonRpcClient> SourceChainReader for EvmSourceReader<C> {
    async fn read_payload(&self, packet: &Packet) -> Result<Vec<u8>, VerificationError> {
        // Fails closed when the adapter could not identify the source
        // transaction. Falling back to hashing the packet we were handed would
        // make every verification trivially pass while looking like it worked —
        // the exact failure this module exists to prevent.
        let tx_hash = packet.source_tx.as_deref().ok_or_else(|| {
            VerificationError::SourceUnavailable("packet has no source transaction hash".into())
        })?;

        self.read_payload_at(packet, tx_hash).await
    }

    async fn confirmations(&self, packet: &Packet) -> Result<u64, VerificationError> {
        let head = {
            let result = self
                .client
                .call("eth_blockNumber", serde_json::json!([]))
                .await?;
            let quantity = result.as_str().ok_or_else(|| {
                VerificationError::SourceUnavailable("blockNumber not a string".into())
            })?;
            parse_quantity(quantity)?
        };

        Ok(head.saturating_sub(packet.observed_confirmations))
    }
}

impl<C: JsonRpcClient> EvmSourceReader<C> {
    /// Re-reads a packet's payload from the transaction that emitted it.
    ///
    /// The tx hash is required: it is what makes this an independent read of a
    /// specific on-chain event rather than a re-hash of data we were handed.
    pub async fn read_payload_at(
        &self,
        packet: &Packet,
        tx_hash: &str,
    ) -> Result<Vec<u8>, VerificationError> {
        let logs = self.packet_logs(tx_hash).await?;

        // A transaction can emit several packets; match the one whose header
        // equals this packet's. Matching on the header rather than on log order
        // means a reordered or extra log cannot substitute a different packet.
        for log in logs {
            let data = log.data_bytes()?;
            let Ok(event) = decode_packet_sent(&data) else {
                continue;
            };
            let Ok(candidate) = decode_packet(
                &event.encoded_payload,
                packet.observed_confirmations,
                packet.source_tx.clone(),
            ) else {
                continue;
            };

            if candidate.header == packet.header {
                return Ok(delivered_payload(&candidate));
            }
        }

        // The chain does not contain this packet in that transaction. Permanent:
        // retrying cannot make it appear.
        Err(VerificationError::SourceMismatch {
            expected: [0u8; 32],
            actual: [0u8; 32],
        })
    }
}
