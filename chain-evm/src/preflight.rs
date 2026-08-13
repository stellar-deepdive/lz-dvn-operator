//! Startup verification (THREAT-MODEL T-9).
//!
//! A wrong endpoint address produces a listener that matches nothing, reports
//! healthy, and verifies nothing — forever. This class has already bitten this
//! project twice: a snake-cased Soroban event topic that matched no events, and
//! `startLedger: 0` that failed only the first poll and then looked fine. Both
//! were silent.
//!
//! The cheapest defence is to check, at startup, that the thing we are about to
//! watch is actually a contract. `eth_getCode` on an EOA or an unused address
//! returns `0x`, which catches a typo, a wrong-chain address, or a copied
//! address from a different deployment — before the operator spends hours
//! reporting healthy and doing nothing.
//!
//! This cannot verify the address is *the* LayerZero endpoint; only that it is
//! *a* contract. Confirming identity still requires checking against LayerZero's
//! published deployments.

use crate::rpc::{parse_hex, JsonRpcClient};
use verification_core::VerificationError;

#[derive(Debug, PartialEq, Eq)]
pub enum PreflightError {
    /// The address holds no code — an EOA, a typo, or a wrong-chain address.
    NotAContract { address: String },
    /// Could not reach the node to check.
    Unreachable { reason: String },
}

impl std::fmt::Display for PreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAContract { address } => write!(
                f,
                "{address} has no contract code. A wrong endpoint address yields a listener that \
                 matches nothing and reports healthy forever (THREAT-MODEL T-9). Verify it against \
                 LayerZero's published deployments for this chain."
            ),
            Self::Unreachable { reason } => {
                write!(f, "could not verify endpoint address: {reason}")
            }
        }
    }
}

/// Confirms an address holds contract code.
///
/// Returns the code size, which is useful in logs: a proxy is small, the real
/// endpoint is not, and a suspiciously tiny contract is worth a second look.
pub async fn verify_contract_exists<C: JsonRpcClient>(
    client: &C,
    address: &str,
) -> Result<usize, PreflightError> {
    let result = client
        .call("eth_getCode", serde_json::json!([address, "latest"]))
        .await
        .map_err(|e| PreflightError::Unreachable {
            reason: e.to_string(),
        })?;

    let code_hex = result.as_str().ok_or_else(|| PreflightError::Unreachable {
        reason: "getCode did not return a string".into(),
    })?;

    let code = parse_hex(code_hex).map_err(|e| PreflightError::Unreachable {
        reason: e.to_string(),
    })?;

    if code.is_empty() {
        return Err(PreflightError::NotAContract {
            address: address.to_string(),
        });
    }

    Ok(code.len())
}

impl From<PreflightError> for VerificationError {
    fn from(error: PreflightError) -> Self {
        VerificationError::MalformedPacket(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::RpcError;
    use async_trait::async_trait;

    struct FakeCode(&'static str);

    #[async_trait]
    impl JsonRpcClient for FakeCode {
        async fn call(
            &self,
            method: &str,
            _params: serde_json::Value,
        ) -> Result<serde_json::Value, RpcError> {
            assert_eq!(method, "eth_getCode");
            Ok(serde_json::json!(self.0))
        }
    }

    struct DeadNode;

    #[async_trait]
    impl JsonRpcClient for DeadNode {
        async fn call(
            &self,
            _method: &str,
            _params: serde_json::Value,
        ) -> Result<serde_json::Value, RpcError> {
            Err(RpcError::Transport("connection refused".into()))
        }
    }

    const ADDRESS: &str = "0x1a44076050125825900e736c501f859c50fE728c";

    #[tokio::test]
    async fn accepts_an_address_with_code() {
        let size = verify_contract_exists(&FakeCode("0x60806040"), ADDRESS)
            .await
            .unwrap();
        assert_eq!(size, 4);
    }

    /// The whole point: a typo or wrong-chain address is caught at startup.
    #[tokio::test]
    async fn rejects_an_address_with_no_code() {
        let err = verify_contract_exists(&FakeCode("0x"), ADDRESS)
            .await
            .unwrap_err();

        assert_eq!(
            err,
            PreflightError::NotAContract {
                address: ADDRESS.into()
            }
        );
        assert!(err.to_string().contains("reports healthy forever"));
    }

    /// An unreachable node must be distinguishable from a bad address —
    /// one is a transient outage, the other is a permanent misconfiguration.
    #[tokio::test]
    async fn distinguishes_an_unreachable_node_from_a_bad_address() {
        let err = verify_contract_exists(&DeadNode, ADDRESS)
            .await
            .unwrap_err();
        assert!(matches!(err, PreflightError::Unreachable { .. }));
    }
}
