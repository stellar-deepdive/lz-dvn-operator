//! `ChainListener` over `eth_getLogs`.
//!
//! # Confirmation depth is not optional
//!
//! The listener never reads to the chain head. It stops `confirmations` blocks
//! behind it, because a log at the head can be reorganized away — and a DVN that
//! attested to a packet from an orphaned block has signed for a message that
//! never happened. That signature is on chain and cannot be withdrawn.
//!
//! Trailing the head costs latency and buys correctness, which is the right
//! trade for a verifier.

use crate::abi::{decode_packet_sent, PACKET_SENT_TOPIC0};
use crate::packet::decode_packet;
use crate::rpc::{parse_quantity, to_quantity, JsonRpcClient, Log};
use async_trait::async_trait;
use std::sync::Mutex;
use verification_core::{Packet, VerificationError};
use workers::chain::{ChainListener, Cursor};

pub struct EvmListenerConfig {
    /// Endpoint id of this chain.
    pub src_eid: u32,
    /// LayerZero EndpointV2 address, `0x`-prefixed.
    ///
    /// Must be the published deployment for this chain — a wrong address is a
    /// listener that matches nothing and looks perfectly healthy.
    pub endpoint_address: String,
    /// Blocks to stay behind the head before treating a log as final.
    pub confirmations: u64,
    /// Maximum block span per request; most providers cap this.
    pub max_block_range: u64,
    /// Block to begin from when there is no stored cursor.
    pub start_block: Option<u64>,
}

pub struct EvmListener<C: JsonRpcClient> {
    config: EvmListenerConfig,
    client: C,
    next_block: Mutex<Option<u64>>,
    latest_seen: Mutex<u64>,
}

impl<C: JsonRpcClient> EvmListener<C> {
    pub fn new(config: EvmListenerConfig, client: C) -> Self {
        let start = config.start_block;
        Self {
            config,
            client,
            next_block: Mutex::new(start),
            latest_seen: Mutex::new(0),
        }
    }

    async fn block_number(&self) -> Result<u64, VerificationError> {
        let result = self
            .client
            .call("eth_blockNumber", serde_json::json!([]))
            .await?;
        let quantity = result.as_str().ok_or_else(|| {
            VerificationError::SourceUnavailable("blockNumber not a string".into())
        })?;
        Ok(parse_quantity(quantity)?)
    }

    /// The highest block considered final.
    fn safe_head(&self, head: u64) -> u64 {
        head.saturating_sub(self.config.confirmations)
    }
}

#[async_trait]
impl<C: JsonRpcClient> ChainListener for EvmListener<C> {
    fn src_eid(&self) -> u32 {
        self.config.src_eid
    }

    async fn poll(&self) -> Result<Vec<Packet>, VerificationError> {
        let head = self.block_number().await?;
        *self.latest_seen.lock().expect("listener poisoned") = head;

        let safe_head = self.safe_head(head);

        // A fresh listener with no configured start begins at the safe head:
        // back-filling history should be an explicit choice, not a silent
        // default that replays months of packets on first run.
        let from = {
            let mut next = self.next_block.lock().expect("listener poisoned");
            let from = next.unwrap_or(safe_head);
            *next = Some(from);
            from
        };

        if from > safe_head {
            // Nothing final yet. Not an error — a quiet pathway must not trip
            // the caller's backoff.
            return Ok(Vec::new());
        }

        let to = safe_head.min(from + self.config.max_block_range.saturating_sub(1));

        let params = serde_json::json!([{
            "fromBlock": to_quantity(from),
            "toBlock": to_quantity(to),
            "address": self.config.endpoint_address,
            "topics": [format!("0x{}", hex::encode(PACKET_SENT_TOPIC0))],
        }]);

        let result = self.client.call("eth_getLogs", params).await?;
        let logs: Vec<Log> = serde_json::from_value(result).map_err(|e| {
            VerificationError::SourceUnavailable(format!("bad getLogs response: {e}"))
        })?;

        let mut packets = Vec::new();
        for log in logs {
            // A reorganized log must never become an attestation.
            if log.removed {
                continue;
            }

            let block = log.block_number_u64()?;
            let observed = head.saturating_sub(block);

            let data = log.data_bytes()?;
            // One malformed log must not stall the pathway behind it. Anything
            // undecodable is skipped; the packet simply is not attested.
            let Ok(event) = decode_packet_sent(&data) else {
                continue;
            };
            let Ok(packet) = decode_packet(
                &event.encoded_payload,
                observed,
                Some(log.transaction_hash.clone()),
            ) else {
                continue;
            };

            packets.push(packet);
        }

        // Advance past the scanned window even when it was empty, or a quiet
        // range is rescanned forever and the listener never reaches the head.
        *self.next_block.lock().expect("listener poisoned") = Some(to + 1);

        Ok(packets)
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            value: self
                .next_block
                .lock()
                .expect("listener poisoned")
                .map(|b| b.to_string()),
            latest_block: *self.latest_seen.lock().expect("listener poisoned"),
        }
    }
}
