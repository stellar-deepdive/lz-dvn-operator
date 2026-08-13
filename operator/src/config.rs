//! Operator configuration, from the environment.
//!
//! Environment rather than a config file so secrets never land on disk beside
//! the binary. Signing keys are read once at startup and moved into the signer
//! set; nothing writes them back out.

use serde::Deserialize;
use std::env;

#[derive(Clone, Debug, Deserialize)]
pub struct ChainConfig {
    /// LayerZero endpoint id for this chain.
    #[serde(rename = "srcEid")]
    pub src_eid: u32,
    #[serde(rename = "rpcUrl")]
    pub rpc_url: String,
    /// RPC used for the *independent* re-read during verification.
    ///
    /// Must differ from `rpc_url`. Reading back from the same provider that
    /// supplied the packet is not independent verification: one malicious or
    /// buggy provider answers both sides and the comparison always passes.
    /// See security/THREAT-MODEL.md T-1.
    #[serde(default, rename = "readerRpcUrl")]
    pub reader_rpc_url: Option<String>,
    /// LayerZero EndpointV2 address.
    ///
    /// Not verified by this repo. Confirm it against LayerZero's published
    /// deployments — a wrong address is a listener that matches nothing and
    /// reports itself perfectly healthy.
    pub endpoint: String,
    /// Blocks to stay behind the head before treating a log as final.
    #[serde(default = "default_confirmations")]
    pub confirmations: u64,
    #[serde(default = "default_block_range", rename = "maxBlockRange")]
    pub max_block_range: u64,
    /// Block to start from. Omit to begin at the current safe head.
    #[serde(default, rename = "startBlock")]
    pub start_block: Option<u64>,
    /// Address that pays for attestation submissions on this chain.
    #[serde(default, rename = "gasAccount")]
    pub gas_account: Option<String>,
    /// Balance in wei below which the operator should be paged.
    #[serde(default = "default_gas_floor", rename = "gasFloorWei")]
    pub gas_floor_wei: u128,
}

fn default_gas_floor() -> u128 {
    // 0.05 ETH — enough for a meaningful number of submissions on most chains.
    50_000_000_000_000_000
}

fn default_confirmations() -> u64 {
    15
}

fn default_block_range() -> u64 {
    2_000
}

/// A signer reached over the network.
#[derive(Clone, Debug, Deserialize)]
pub struct RemoteSignerConfig {
    pub url: String,
    /// Compressed secp256k1 public key this endpoint must answer with, hex.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// Bearer token for this signer node. Required — the node refuses
    /// unauthenticated requests (THREAT-MODEL T-2).
    pub token: String,
}

pub struct Config {
    pub chains: Vec<ChainConfig>,
    /// True when the operator is knowingly running with degraded verification.
    pub shared_rpc_acknowledged: bool,
    /// Remote signers. Preferred over local keys in production.
    pub remote_signers: Vec<RemoteSignerConfig>,
    /// 32-byte secp256k1 signing keys.
    pub signer_keys: Vec<[u8; 32]>,
    pub quorum: u32,
    /// Destination endpoint ids this operator serves.
    pub dst_eids: Vec<u32>,
    pub metrics_port: u16,
    /// When true, verify but never submit. Default true.
    pub dry_run: bool,
    pub poll_interval_secs: u64,
    /// How long to wait for a signer before giving up on it.
    pub quorum_deadline_secs: u64,
    /// Seconds without a packet after which a pathway is reported stale.
    pub stale_after_secs: u64,
    /// Skip startup contract verification. Development only.
    pub skip_preflight: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let chains_raw = require("DVN_CHAINS")?;
        let chains: Vec<ChainConfig> = serde_json::from_str(&chains_raw)
            .map_err(|e| format!("DVN_CHAINS is not valid JSON: {e}"))?;
        if chains.is_empty() {
            return Err("DVN_CHAINS must list at least one chain".into());
        }

        // Fail closed on a shared RPC. The escape hatch exists for local
        // development and is deliberately awkward to set by accident, because
        // enabling it silently removes the verification property this whole
        // crate is built around.
        let allow_shared = env::var("DVN_ALLOW_SHARED_RPC")
            .map(|v| v == "i-understand-verification-is-degraded")
            .unwrap_or(false);

        for chain in &chains {
            let reader = chain.reader_rpc_url.as_deref().unwrap_or(&chain.rpc_url);
            if reader == chain.rpc_url && !allow_shared {
                return Err(format!(
                    "chain {}: readerRpcUrl must differ from rpcUrl. Re-reading from the same \
                     provider is not independent verification (THREAT-MODEL T-1). Set a second \
                     provider, or set DVN_ALLOW_SHARED_RPC=i-understand-verification-is-degraded \
                     for local development only.",
                    chain.src_eid
                ));
            }
        }

        // Remote signers are the production path; local keys are the
        // single-host fallback. At least one source must be configured.
        let remote_signers: Vec<RemoteSignerConfig> = match env::var("DVN_REMOTE_SIGNERS") {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("DVN_REMOTE_SIGNERS is not valid JSON: {e}"))?,
            Err(_) => Vec::new(),
        };

        let signer_keys = match env::var("DVN_SIGNER_KEYS") {
            Ok(raw) => parse_keys(&raw)?,
            Err(_) if !remote_signers.is_empty() => Vec::new(),
            Err(_) => return Err("set DVN_SIGNER_KEYS or DVN_REMOTE_SIGNERS".into()),
        };
        let quorum: u32 = require("DVN_QUORUM")?
            .parse()
            .map_err(|e| format!("DVN_QUORUM must be a number: {e}"))?;

        let dst_eids = require("DVN_DST_EIDS")?
            .split(',')
            .map(|s| {
                s.trim()
                    .parse::<u32>()
                    .map_err(|e| format!("bad DVN_DST_EIDS: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Dry run defaults to ON. Submitting attestations spends real gas and
        // makes on-chain claims; that must be an explicit decision, never the
        // consequence of forgetting to set a variable.
        let dry_run = env::var("DVN_DRY_RUN")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);

        Ok(Self {
            chains,
            shared_rpc_acknowledged: allow_shared,
            remote_signers,
            signer_keys,
            quorum,
            dst_eids,
            metrics_port: optional_num("DVN_METRICS_PORT", 9100)?,
            dry_run,
            poll_interval_secs: optional_num("DVN_POLL_INTERVAL_SECS", 5)?,
            quorum_deadline_secs: optional_num("DVN_QUORUM_DEADLINE_SECS", 10)?,
            stale_after_secs: optional_num("DVN_STALE_AFTER_SECS", 3600)?,
            skip_preflight: env::var("DVN_SKIP_PREFLIGHT")
                .map(|v| v == "true")
                .unwrap_or(false),
        })
    }
}

fn require(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("missing required env var {name}"))
}

fn optional_num<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(value) => value.parse().map_err(|e| format!("{name}: {e}")),
        Err(_) => Ok(default),
    }
}

fn parse_keys(raw: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = Vec::new();
    for (index, part) in raw.split(',').enumerate() {
        let trimmed = part.trim().trim_start_matches("0x");
        let bytes = hex::decode(trimmed).map_err(|e| format!("signer key {index}: {e}"))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("signer key {index} must be 32 bytes"))?;
        keys.push(key);
    }

    if keys.is_empty() {
        return Err("DVN_SIGNER_KEYS is empty".into());
    }
    Ok(keys)
}
