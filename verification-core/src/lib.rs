//! Verification core for a LayerZero V2 DVN operator.
//!
//! The mechanism is the operator's differentiator; everything else in this repo
//! carries its output to chain.
//!
//! - `core.rs`     — the `VerificationCore` trait every mechanism implements
//! - `recompute.rs`— independent payload-hash derivation from source-chain state
//! - `signers/`    — signer set, signature verification, quorum counting
//! - `multisig.rs` — the first mechanism, wiring the two together

pub mod core;
pub mod multisig;
pub mod recompute;
pub mod signers;
pub mod types;

pub use core::{PayloadRecompute, VerificationCore};
pub use recompute::{ChainRecompute, SourceChainReader};
pub use signers::{AttestationSigner, LocalSigner, SignerResponse};
pub use types::{Attestation, Packet, Proof, VerificationError};
