//! EVM adapter behaviour, driven by a scripted RPC node.
//!
//! No live chain: every failure path a real node produces — reorgs, malformed
//! logs, spoofed emitters, missing receipts — is reproduced here deterministically.
//! Those paths are exactly the ones that never get exercised against a healthy
//! testnet and that matter most in production.

use async_trait::async_trait;
use chain_evm::abi::PACKET_SENT_TOPIC0;
use chain_evm::rpc::{JsonRpcClient, RpcError};
use chain_evm::{EvmListener, EvmListenerConfig, EvmSourceReader};
use std::sync::Mutex;
use verification_core::recompute::SourceChainReader;
use verification_core::Packet;
use workers::chain::ChainListener;

const ENDPOINT: &str = "0x1a44076050125825900e736c501f859c50fE728c";
const OTHER_CONTRACT: &str = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

/// A node that replays scripted responses and records the requests it received.
struct FakeNode {
    head: u64,
    logs: serde_json::Value,
    receipt: serde_json::Value,
    calls: Mutex<Vec<(String, serde_json::Value)>>,
}

impl FakeNode {
    fn new(head: u64) -> Self {
        Self {
            head,
            logs: serde_json::json!([]),
            receipt: serde_json::Value::Null,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn with_logs(mut self, logs: serde_json::Value) -> Self {
        self.logs = logs;
        self
    }

    fn with_receipt(mut self, receipt: serde_json::Value) -> Self {
        self.receipt = receipt;
        self
    }

    fn requested(&self, method: &str) -> Vec<serde_json::Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, p)| p.clone())
            .collect()
    }
}

#[async_trait]
impl JsonRpcClient for &FakeNode {
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));

        match method {
            "eth_blockNumber" => Ok(serde_json::json!(format!("0x{:x}", self.head))),
            "eth_getLogs" => Ok(self.logs.clone()),
            "eth_getTransactionReceipt" => Ok(self.receipt.clone()),
            other => Err(RpcError::Node {
                code: -32601,
                message: format!("unexpected method {other}"),
            }),
        }
    }
}

/// Loads the contract-generated packet vector.
fn encoded_packet_hex() -> String {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/packet_v1.json")).unwrap();
    v["encodedPacket"].as_str().unwrap().to_string()
}

/// ABI-encodes `(bytes encodedPayload, bytes options, address sendLibrary)`.
fn encode_log_data(payload: &[u8]) -> String {
    fn pad32(value: usize) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        out[24..].copy_from_slice(&(value as u64).to_be_bytes());
        out
    }
    fn tail(bytes: &[u8]) -> Vec<u8> {
        let mut out = pad32(bytes.len());
        out.extend_from_slice(bytes);
        let remainder = bytes.len() % 32;
        if remainder != 0 {
            out.extend(std::iter::repeat_n(0u8, 32 - remainder));
        }
        out
    }

    let payload_tail = tail(payload);
    let options_tail = tail(&[0x00, 0x03]);

    let mut out = pad32(96);
    out.extend(pad32(96 + payload_tail.len()));
    out.extend(vec![0u8; 12]);
    out.extend(vec![0xab; 20]);
    out.extend(payload_tail);
    out.extend(options_tail);

    format!("0x{}", hex::encode(out))
}

fn log(address: &str, block: u64, removed: bool, data: String) -> serde_json::Value {
    serde_json::json!({
        "address": address,
        "topics": [format!("0x{}", hex::encode(PACKET_SENT_TOPIC0))],
        "data": data,
        "blockNumber": format!("0x{block:x}"),
        "transactionHash": "0xabc123",
        "logIndex": "0x0",
        "removed": removed,
    })
}

fn config(start_block: Option<u64>) -> EvmListenerConfig {
    EvmListenerConfig {
        src_eid: 30_101,
        endpoint_address: ENDPOINT.to_string(),
        confirmations: 15,
        max_block_range: 1_000,
        start_block,
    }
}

#[tokio::test]
async fn decodes_a_packet_from_a_log() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_logs(serde_json::json!([log(
        ENDPOINT,
        900,
        false,
        encode_log_data(&payload)
    )]));

    let listener = EvmListener::new(config(Some(900)), &node);
    let packets = listener.poll().await.unwrap();

    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].nonce, 42);
    assert_eq!(packets[0].src_eid, 30_316);
    assert_eq!(packets[0].observed_confirmations, 100);
}

/// The listener must never read to the head: a log there can be reorged away,
/// and an attestation cannot be withdrawn.
#[tokio::test]
async fn never_scans_within_the_confirmation_window() {
    let node = FakeNode::new(1_000);
    let listener = EvmListener::new(config(Some(500)), &node);

    listener.poll().await.unwrap();

    let requests = node.requested("eth_getLogs");
    let to_block = requests[0][0]["toBlock"].as_str().unwrap();
    let to = u64::from_str_radix(to_block.trim_start_matches("0x"), 16).unwrap();

    assert_eq!(to, 985, "must stop 15 blocks behind head 1000");
}

/// A reorganized log must never become an attestation.
#[tokio::test]
async fn skips_removed_logs() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_logs(serde_json::json!([log(
        ENDPOINT,
        900,
        true,
        encode_log_data(&payload)
    )]));

    let listener = EvmListener::new(config(Some(900)), &node);
    assert!(listener.poll().await.unwrap().is_empty());
}

/// One undecodable log must not stall the packets behind it.
#[tokio::test]
async fn skips_malformed_logs_without_failing_the_batch() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_logs(serde_json::json!([
        log(ENDPOINT, 900, false, "0xdeadbeef".to_string()),
        log(ENDPOINT, 901, false, encode_log_data(&payload)),
    ]));

    let listener = EvmListener::new(config(Some(900)), &node);
    let packets = listener.poll().await.unwrap();

    assert_eq!(packets.len(), 1, "the good packet still comes through");
}

/// A quiet range must not be rescanned forever.
#[tokio::test]
async fn advances_the_cursor_past_an_empty_range() {
    let node = FakeNode::new(1_000);
    let listener = EvmListener::new(config(Some(500)), &node);

    listener.poll().await.unwrap();
    assert_eq!(listener.cursor().value.as_deref(), Some("986"));
}

/// Nothing final yet is a normal quiet pathway, not an error.
#[tokio::test]
async fn returns_empty_when_nothing_is_final_yet() {
    let node = FakeNode::new(10);
    let listener = EvmListener::new(config(Some(500)), &node);

    assert!(listener.poll().await.unwrap().is_empty());
}

/// A fresh listener starts at the safe head rather than replaying all history.
#[tokio::test]
async fn starts_at_the_safe_head_without_a_configured_start() {
    let node = FakeNode::new(1_000);
    let listener = EvmListener::new(config(None), &node);

    listener.poll().await.unwrap();

    let from = node.requested("eth_getLogs")[0][0]["fromBlock"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(from, "0x3d9", "985 in hex");
}

#[tokio::test]
async fn caps_the_block_range_per_request() {
    let node = FakeNode::new(100_000);
    let mut cfg = config(Some(0));
    cfg.max_block_range = 500;

    let listener = EvmListener::new(cfg, &node);
    listener.poll().await.unwrap();

    let to = node.requested("eth_getLogs")[0][0]["toBlock"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(to, "0x1f3", "499 — the range cap, not the safe head");
}

// ---- source reader ---------------------------------------------------------

fn packet_from_vector() -> Packet {
    chain_evm::decode_packet(
        &hex::decode(encoded_packet_hex()).unwrap(),
        20,
        Some("0xabc123".into()),
    )
    .unwrap()
}

/// The security property: only the canonical endpoint's logs count.
///
/// Any contract can emit a log with this topic. Accepting those would let anyone
/// mint packets that pass verification.
#[tokio::test]
async fn ignores_a_packet_log_from_a_different_contract() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_receipt(serde_json::json!({
        "logs": [log(OTHER_CONTRACT, 900, false, encode_log_data(&payload))]
    }));

    let reader = EvmSourceReader::new(&node, ENDPOINT);
    let result = reader
        .read_payload_at(&packet_from_vector(), "0xabc123")
        .await;

    assert!(
        result.is_err(),
        "a spoofed emitter must not satisfy the read"
    );
}

#[tokio::test]
async fn reads_a_packet_emitted_by_the_endpoint() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_receipt(serde_json::json!({
        "logs": [log(ENDPOINT, 900, false, encode_log_data(&payload))]
    }));

    let reader = EvmSourceReader::new(&node, ENDPOINT);
    let read = reader
        .read_payload_at(&packet_from_vector(), "0xabc123")
        .await
        .unwrap();

    // payload = guid ‖ message
    assert_eq!(read.len(), 32 + 4);
}

/// Endpoint addresses differ in case between sources; matching must not depend on it.
#[tokio::test]
async fn matches_the_endpoint_case_insensitively() {
    let payload = hex::decode(encoded_packet_hex()).unwrap();
    let node = FakeNode::new(1_000).with_receipt(serde_json::json!({
        "logs": [log(&ENDPOINT.to_lowercase(), 900, false, encode_log_data(&payload))]
    }));

    let reader = EvmSourceReader::new(&node, ENDPOINT.to_uppercase());
    assert!(reader
        .read_payload_at(&packet_from_vector(), "0xabc123")
        .await
        .is_ok());
}

/// An unmined or reorged-out receipt is transient, not evidence of forgery.
#[tokio::test]
async fn a_missing_receipt_is_transient() {
    let node = FakeNode::new(1_000);
    let reader = EvmSourceReader::new(&node, ENDPOINT);

    let err = reader
        .read_payload_at(&packet_from_vector(), "0xabc123")
        .await
        .unwrap_err();

    assert!(err.is_transient());
}

/// Fails closed rather than hashing the packet it was handed.
#[tokio::test]
async fn the_trait_entry_point_refuses_to_fake_a_read() {
    let node = FakeNode::new(1_000);
    let reader = EvmSourceReader::new(&node, ENDPOINT);

    let err = reader
        .read_payload(&packet_from_vector())
        .await
        .unwrap_err();
    assert!(err.is_transient(), "must retry, never silently pass");
}
