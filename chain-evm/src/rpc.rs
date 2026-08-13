//! Minimal Ethereum JSON-RPC client.
//!
//! Only the three methods a DVN listener needs. Kept behind a trait so the
//! listener and reader are testable without a node — an adapter that can only be
//! exercised against a live chain is an adapter whose failure paths never get
//! tested.

use async_trait::async_trait;
use serde::Deserialize;
use std::sync::atomic::{AtomicU64, Ordering};
use verification_core::VerificationError;

#[derive(Debug)]
pub enum RpcError {
    Transport(String),
    /// The node returned a JSON-RPC error object.
    Node {
        code: i64,
        message: String,
    },
    Decode(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(m) => write!(f, "rpc transport: {m}"),
            Self::Node { code, message } => write!(f, "rpc error {code}: {message}"),
            Self::Decode(m) => write!(f, "rpc decode: {m}"),
        }
    }
}

impl From<RpcError> for VerificationError {
    /// Every RPC failure is transient.
    ///
    /// A node being unreachable, rate-limiting, or briefly inconsistent says
    /// nothing about whether a packet is genuine. Mapping these to a permanent
    /// error would let an outage look like a wave of fraudulent packets and
    /// silently drop real traffic.
    fn from(error: RpcError) -> Self {
        VerificationError::SourceUnavailable(error.to_string())
    }
}

/// A JSON-RPC transport.
#[async_trait]
pub trait JsonRpcClient: Send + Sync {
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError>;
}

/// HTTP JSON-RPC client.
pub struct HttpRpcClient {
    url: String,
    http: reqwest::Client,
    next_id: AtomicU64,
}

impl HttpRpcClient {
    pub fn new(url: impl Into<String>) -> Result<Self, RpcError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| RpcError::Transport(e.to_string()))?;

        Ok(Self {
            url: url.into(),
            http,
            next_id: AtomicU64::new(1),
        })
    }
}

#[derive(Deserialize)]
struct RpcResponse {
    result: Option<serde_json::Value>,
    error: Option<RpcErrorBody>,
}

#[derive(Deserialize)]
struct RpcErrorBody {
    code: i64,
    message: String,
}

#[async_trait]
impl JsonRpcClient for HttpRpcClient {
    async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let response = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;

        if !response.status().is_success() {
            return Err(RpcError::Transport(format!("HTTP {}", response.status())));
        }

        let parsed: RpcResponse = response
            .json()
            .await
            .map_err(|e| RpcError::Decode(e.to_string()))?;

        if let Some(error) = parsed.error {
            return Err(RpcError::Node {
                code: error.code,
                message: error.message,
            });
        }

        parsed
            .result
            .ok_or_else(|| RpcError::Decode("response had neither result nor error".into()))
    }
}

/// One log entry from `eth_getLogs`.
#[derive(Clone, Debug, Deserialize)]
pub struct Log {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    #[serde(rename = "blockNumber")]
    pub block_number: String,
    #[serde(rename = "transactionHash")]
    pub transaction_hash: String,
    #[serde(rename = "logIndex")]
    pub log_index: String,
    /// Present and true when the node considers the log reorganized away.
    #[serde(default)]
    pub removed: bool,
}

impl Log {
    pub fn block_number_u64(&self) -> Result<u64, RpcError> {
        parse_quantity(&self.block_number)
    }

    pub fn data_bytes(&self) -> Result<Vec<u8>, RpcError> {
        parse_hex(&self.data)
    }
}

/// Parses a `0x`-prefixed hex quantity.
pub fn parse_quantity(value: &str) -> Result<u64, RpcError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    u64::from_str_radix(trimmed, 16).map_err(|e| RpcError::Decode(format!("bad quantity: {e}")))
}

/// Parses `0x`-prefixed hex data, tolerating an odd-length body.
pub fn parse_hex(value: &str) -> Result<Vec<u8>, RpcError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    // Some nodes emit odd-length hex for small quantities.
    let padded;
    let body = if trimmed.len() % 2 == 1 {
        padded = format!("0{trimmed}");
        padded.as_str()
    } else {
        trimmed
    };
    hex::decode(body).map_err(|e| RpcError::Decode(format!("bad hex: {e}")))
}

pub fn to_quantity(value: u64) -> String {
    format!("0x{value:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quantities() {
        assert_eq!(parse_quantity("0x10").unwrap(), 16);
        assert_eq!(parse_quantity("0x0").unwrap(), 0);
        assert!(parse_quantity("0xzz").is_err());
    }

    #[test]
    fn parses_hex_data() {
        assert_eq!(
            parse_hex("0xdeadbeef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(parse_hex("0x").unwrap(), Vec::<u8>::new());
        assert_eq!(parse_hex("0x1").unwrap(), vec![0x01]);
    }

    #[test]
    fn formats_quantities() {
        assert_eq!(to_quantity(16), "0x10");
        assert_eq!(to_quantity(0), "0x0");
    }

    /// An outage must look transient, never like a fraudulent packet.
    #[test]
    fn rpc_errors_map_to_transient_verification_errors() {
        let err: VerificationError = RpcError::Transport("connection refused".into()).into();
        assert!(err.is_transient());

        let err: VerificationError = RpcError::Node {
            code: -32000,
            message: "busy".into(),
        }
        .into();
        assert!(err.is_transient());
    }
}
