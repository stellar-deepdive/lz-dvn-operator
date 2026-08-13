//! Prints EVM event topic hashes an operator needs for log filtering.
//!
//! Derived rather than copied. A mistyped topic0 is a listener that matches
//! nothing and reports itself healthy forever — the same silent failure the
//! Stellar adapter hit when the event topic turned out to be snake_cased.
//!
//! ```text
//! cargo run --example topics
//! ```

use verification_core::recompute::keccak256;

const SIGNATURES: &[&str] = &[
    "PacketSent(bytes,bytes,address)",
    "DVNFeePaid(address[],address[],uint256[])",
    "PayloadVerified(address,bytes,uint256,bytes32)",
    "ExecutorFeePaid(address,uint256)",
];

fn main() {
    for signature in SIGNATURES {
        println!(
            "{:<50} 0x{}",
            signature,
            hex::encode(keccak256(signature.as_bytes()))
        );
    }
}
