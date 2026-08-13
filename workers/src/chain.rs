//! Per-chain adapters: where packets come from, and where attestations go.
//!
//! A DVN operator runs these for every supported chain. Keeping them behind
//! traits is what makes "add a chain" a bounded task rather than a change to the
//! verification mechanism — adding Stellar should touch an adapter, never the
//! security decision.
//!
//! `../../stellar-lz-dvn/verifier-adapter` is a working implementation of both
//! halves for one chain, in TypeScript. These traits are the shape that
//! generalizes it.

use async_trait::async_trait;
use verification_core::{Attestation, Packet, VerificationError};

/// Where the listener resumed from, so a supervisor can persist progress.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Cursor {
    pub value: Option<String>,
    pub latest_block: u64,
}

/// A source of outbound packets on one chain.
#[async_trait]
pub trait ChainListener: Send + Sync {
    /// Endpoint id this listener watches.
    fn src_eid(&self) -> u32;

    /// Fetches the next batch of packets and advances the cursor.
    ///
    /// Returns an empty batch when nothing is pending — that is a normal quiet
    /// pathway, not an error, and must not trip the caller's backoff.
    async fn poll(&self) -> Result<Vec<Packet>, VerificationError>;

    fn cursor(&self) -> Cursor;
}

/// Submits attestations to a destination chain's message library.
#[async_trait]
pub trait ChainSubmitter: Send + Sync {
    /// Endpoint id this submitter writes to.
    fn dst_eid(&self) -> u32;

    /// Submits an attestation, returning the transaction hash.
    async fn submit(
        &self,
        packet: &Packet,
        attestation: &Attestation,
    ) -> Result<String, VerificationError>;

    /// Whether this attestation already landed on chain.
    ///
    /// Consulted before re-submitting after a crash or an ambiguous timeout.
    /// Without it, a submitter that dies between broadcast and confirmation
    /// pays gas twice for the same attestation on every restart.
    async fn already_submitted(&self, packet: &Packet) -> Result<bool, VerificationError>;
}

/// Fee and gas management for one chain.
///
/// The pillar that is pure operations and still takes a DVN offline when
/// neglected: a submitter with an empty gas balance fails every attestation
/// while looking perfectly healthy in application logs.
#[async_trait]
pub trait FeeManager: Send + Sync {
    /// Native-token balance of the submitting account, in atomic units.
    async fn gas_balance(&self) -> Result<u128, VerificationError>;

    /// Balance below which the operator should be paged.
    fn low_balance_threshold(&self) -> u128;

    /// Fee quoted for a verification job, from `DstConfig`.
    async fn quote_fee(&self, dst_eid: u32, confirmations: u64) -> Result<u128, VerificationError>;
}

/// Whether a chain's gas balance needs attention.
pub async fn check_gas(manager: &dyn FeeManager) -> Result<GasStatus, VerificationError> {
    let balance = manager.gas_balance().await?;
    let threshold = manager.low_balance_threshold();

    Ok(if balance == 0 {
        GasStatus::Empty
    } else if balance < threshold {
        GasStatus::Low { balance, threshold }
    } else {
        GasStatus::Ok { balance }
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GasStatus {
    Ok {
        balance: u128,
    },
    Low {
        balance: u128,
        threshold: u128,
    },
    /// Every attestation on this chain is now failing.
    Empty,
}

impl GasStatus {
    /// Whether an operator should be paged now rather than at the next review.
    pub fn is_actionable(&self) -> bool {
        matches!(self, Self::Low { .. } | Self::Empty)
    }
}
