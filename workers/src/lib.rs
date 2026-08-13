//! Off-chain workers for a LayerZero V2 DVN operator.
//!
//! Pillars 2, 4, and 5 of the five an operator runs continuously: event
//! monitoring, transaction submission, and gas/fee management. Pillar 3 —
//! verification — lives in `verification-core` and is called from here,
//! unchanged.
//!
//! - `chain.rs`     — per-chain listener / submitter / fee-manager traits
//! - `pipeline.rs`  — listen → verify → submit, with the retry policy
//! - `telemetry.rs` — attested / failures / rejected, latency percentiles

pub mod chain;
pub mod pipeline;
pub mod telemetry;

pub use chain::{check_gas, ChainListener, ChainSubmitter, Cursor, FeeManager, GasStatus};
pub use pipeline::{packet_id, Outcome, Pipeline, RetryPolicy, RunReport};
pub use telemetry::{Snapshot, Telemetry};
