//! EVM chain adapter for a LayerZero V2 DVN operator.
//!
//! Speaks JSON-RPC directly rather than depending on a large EVM framework:
//! the surface needed is `eth_getLogs`, `eth_blockNumber`, and
//! `eth_getTransactionReceipt`, and every dependency is license and
//! supply-chain surface for a service handling other people's value.
//!
//! - `packet.rs`   — LayerZero packet v1 decoding (cross-checked against Soroban vectors)
//! - `abi.rs`      — minimal ABI decoding for `PacketSent`
//! - `rpc.rs`      — JSON-RPC client
//! - `listener.rs` — `ChainListener` over `eth_getLogs`
//! - `reader.rs`   — `SourceChainReader` that re-reads from the chain
//! - `fees.rs`     — gas balance monitoring (T-8)
//! - `preflight.rs`— startup address verification (T-9)

pub mod abi;
pub mod fees;
pub mod listener;
pub mod packet;
pub mod preflight;
pub mod reader;
pub mod rpc;

pub use abi::{decode_packet_sent, PacketSent, PACKET_SENT_TOPIC0};
pub use fees::EvmFeeManager;
pub use listener::{EvmListener, EvmListenerConfig};
pub use packet::decode_packet;
pub use preflight::{verify_contract_exists, PreflightError};
pub use reader::EvmSourceReader;
pub use rpc::{JsonRpcClient, RpcError};
