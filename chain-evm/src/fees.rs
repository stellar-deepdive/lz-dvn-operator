//! Gas and fee management for EVM chains (THREAT-MODEL T-8).
//!
//! The operator pillar that is pure operations and still takes a DVN completely
//! offline when neglected. An empty gas balance fails *every* attestation while
//! application logs stay clean and the process reports healthy — a total outage
//! that looks like a quiet pathway.
//!
//! So the balance is not merely readable; it is classified against a threshold
//! and surfaced as an actionable state. A number in a dashboard nobody reads is
//! not monitoring.

use crate::rpc::JsonRpcClient;
use async_trait::async_trait;
use verification_core::VerificationError;
use workers::chain::FeeManager;

/// One wei-denominated balance check against a configured floor.
pub struct EvmFeeManager<C: JsonRpcClient> {
    client: C,
    /// Address that pays for attestation submissions.
    address: String,
    /// Balance below which an operator should be paged, in wei.
    threshold_wei: u128,
}

impl<C: JsonRpcClient> EvmFeeManager<C> {
    pub fn new(client: C, address: impl Into<String>, threshold_wei: u128) -> Self {
        Self {
            client,
            address: address.into(),
            threshold_wei,
        }
    }
}

/// Parses a `0x`-prefixed hex quantity that may exceed `u64`.
///
/// Balances are `uint256`. `parse_quantity` tops out at `u64`, which is only
/// ~18.4 ETH in wei — a funded mainnet account overflows it. Truncating there
/// would report a rich account as poor and page the operator at 3am for nothing,
/// or worse, wrap to a small value and hide a real shortfall.
fn parse_u128_quantity(value: &str) -> Result<u128, VerificationError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(trimmed, 16)
        .map_err(|e| VerificationError::SourceUnavailable(format!("bad balance quantity: {e}")))
}

#[async_trait]
impl<C: JsonRpcClient> FeeManager for EvmFeeManager<C> {
    async fn gas_balance(&self) -> Result<u128, VerificationError> {
        let result = self
            .client
            .call(
                "eth_getBalance",
                serde_json::json!([self.address, "latest"]),
            )
            .await?;

        let quantity = result
            .as_str()
            .ok_or_else(|| VerificationError::SourceUnavailable("balance not a string".into()))?;

        parse_u128_quantity(quantity)
    }

    fn low_balance_threshold(&self) -> u128 {
        self.threshold_wei
    }

    async fn quote_fee(
        &self,
        _dst_eid: u32,
        _confirmations: u64,
    ) -> Result<u128, VerificationError> {
        // DstConfig lives on the DVN contract, which is not built and whose ABI
        // is unconfirmed. Returning a plausible number here would be a fabricated
        // price quote — worse than an honest refusal, because callers would
        // budget against it.
        Err(VerificationError::SourceUnavailable(
            "quote_fee requires the DVN contract's DstConfig; contract not deployed".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::RpcError;
    use workers::chain::{check_gas, GasStatus};

    struct FakeBalance(&'static str);

    #[async_trait]
    impl JsonRpcClient for FakeBalance {
        async fn call(
            &self,
            method: &str,
            _params: serde_json::Value,
        ) -> Result<serde_json::Value, RpcError> {
            assert_eq!(method, "eth_getBalance");
            Ok(serde_json::json!(self.0))
        }
    }

    const ADDRESS: &str = "0x1a44076050125825900e736c501f859c50fE728c";
    /// 0.1 ETH.
    const THRESHOLD: u128 = 100_000_000_000_000_000;

    fn manager(balance_hex: &'static str) -> EvmFeeManager<FakeBalance> {
        EvmFeeManager::new(FakeBalance(balance_hex), ADDRESS, THRESHOLD)
    }

    #[tokio::test]
    async fn reads_a_balance() {
        // 1 ETH
        let m = manager("0xde0b6b3a7640000");
        assert_eq!(m.gas_balance().await.unwrap(), 1_000_000_000_000_000_000);
    }

    /// A funded mainnet account exceeds u64 wei; truncating misreports it.
    #[tokio::test]
    async fn handles_balances_beyond_u64() {
        // 100 ETH — well past u64::MAX wei (~18.4 ETH).
        let m = manager("0x56bc75e2d63100000");
        let balance = m.gas_balance().await.unwrap();

        assert_eq!(balance, 100_000_000_000_000_000_000);
        assert!(balance > u64::MAX as u128);
    }

    #[tokio::test]
    async fn classifies_a_healthy_balance() {
        // 1 ETH against a 0.1 ETH floor.
        let status = check_gas(&manager("0xde0b6b3a7640000")).await.unwrap();
        assert!(matches!(status, GasStatus::Ok { .. }));
        assert!(!status.is_actionable());
    }

    #[tokio::test]
    async fn classifies_a_low_balance_as_actionable() {
        // 0.01 ETH — under the floor.
        let status = check_gas(&manager("0x2386f26fc10000")).await.unwrap();
        assert!(matches!(status, GasStatus::Low { .. }));
        assert!(status.is_actionable());
    }

    /// Empty means every attestation is already failing.
    #[tokio::test]
    async fn classifies_an_empty_balance() {
        let status = check_gas(&manager("0x0")).await.unwrap();
        assert_eq!(status, GasStatus::Empty);
        assert!(status.is_actionable());
    }

    /// A fabricated quote would be budgeted against; refuse instead.
    #[tokio::test]
    async fn refuses_to_invent_a_fee_quote() {
        assert!(manager("0x0").quote_fee(30_101, 15).await.is_err());
    }

    #[test]
    fn parses_oversized_and_empty_quantities() {
        assert_eq!(parse_u128_quantity("0x").unwrap(), 0);
        assert_eq!(parse_u128_quantity("0xff").unwrap(), 255);
        assert!(parse_u128_quantity("0xnothex").is_err());
    }
}
