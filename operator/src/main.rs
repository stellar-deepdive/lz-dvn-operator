//! `dvn-operator` — the runnable DVN.
//!
//! Composes what the library crates provide:
//!
//! ```text
//! chain-evm listener  →  workers pipeline  →  verification-core multisig
//!                                          →  chain-evm source reader (re-read)
//!                                          →  submitter (dry-run by default)
//! ```
//!
//! Defaults to **dry run**: it verifies real traffic and submits nothing.
//! Submitting spends gas and makes on-chain claims, so it must be an explicit
//! choice rather than the result of a forgotten variable.
//!
//! ```bash
//! DVN_CHAINS='[{"srcEid":30101,"rpcUrl":"https://...","endpoint":"0x1a44..."}]' \
//! DVN_SIGNER_KEYS=<32-byte hex,...> DVN_QUORUM=2 DVN_DST_EIDS=30316 \
//!   cargo run -p dvn-operator
//! ```

mod config;
mod dryrun;
mod metrics;
mod router;

use chain_evm::rpc::HttpRpcClient;
use chain_evm::{
    verify_contract_exists, EvmFeeManager, EvmListener, EvmListenerConfig, EvmSourceReader,
};
use config::Config;
use dryrun::DryRunSubmitter;
use router::ChainRouter;
use signer_remote::RemoteSigner;
use std::sync::Arc;
use std::time::Duration;
use verification_core::multisig::MultisigCore;
use verification_core::signers::{AttestationSigner, LocalSigner};
use workers::chain::{check_gas, ChainListener};
use workers::{Pipeline, RetryPolicy, RunReport};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("\n❌ {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;

    println!("=== dvn-operator ===");
    println!(
        "mode      : {}",
        if config.dry_run {
            "DRY RUN — verifies, submits nothing"
        } else {
            "LIVE"
        }
    );

    if !config.dry_run {
        // The submitter does not exist yet, so "live" cannot mean what it
        // sounds like. Failing loudly beats silently behaving as a dry run
        // while the operator believes it is attesting.
        return Err(
            "DVN_DRY_RUN=false requested, but no ChainSubmitter is implemented: the on-chain \
             DVN contract is not built and its ABI is unconfirmed. Refusing to pretend."
                .into(),
        );
    }

    // --- signer set ---------------------------------------------------------
    let mut signers: Vec<Box<dyn AttestationSigner>> = Vec::new();
    let deadline = std::time::Duration::from_secs(config.quorum_deadline_secs);

    // Remote signers first: they are the production path. Local keys are a
    // single-host fallback and are reported separately so the difference is
    // never invisible in a log.
    for remote in &config.remote_signers {
        let key_bytes = hex::decode(remote.public_key.trim_start_matches("0x"))
            .map_err(|e| format!("remote signer {}: bad public key: {e}", remote.url))?;
        let public_key: [u8; 33] = key_bytes
            .try_into()
            .map_err(|_| format!("remote signer {}: public key must be 33 bytes", remote.url))?;

        signers.push(Box::new(
            RemoteSigner::new(
                remote.url.clone(),
                public_key,
                deadline,
                Some(remote.token.clone()),
            )
            .map_err(|e| e.to_string())?,
        ));
    }

    for key in &config.signer_keys {
        signers.push(Box::new(
            LocalSigner::from_bytes(key).map_err(|e| e.to_string())?,
        ));
    }

    let signer_set: Vec<[u8; 33]> = signers.iter().map(|s| s.public_key()).collect();
    println!(
        "signers   : {} remote + {} local, quorum {}",
        config.remote_signers.len(),
        config.signer_keys.len(),
        config.quorum
    );
    if !config.signer_keys.is_empty() {
        println!(
            "            ⚠ {} local key(s) in process memory — single-host only.",
            config.signer_keys.len()
        );
    }

    // --- source chains ------------------------------------------------------
    let mut router = ChainRouter::new();
    let mut listeners = Vec::new();
    let mut fee_managers: Vec<(u32, EvmFeeManager<HttpRpcClient>)> = Vec::new();

    for chain in &config.chains {
        // Distinct provider for the independent re-read (THREAT-MODEL T-1).
        let reader_url = chain.reader_rpc_url.as_deref().unwrap_or(&chain.rpc_url);
        let reader_client = HttpRpcClient::new(reader_url).map_err(|e| e.to_string())?;
        router.insert(
            chain.src_eid,
            EvmSourceReader::new(reader_client, &chain.endpoint),
        );

        let listener_client = HttpRpcClient::new(&chain.rpc_url).map_err(|e| e.to_string())?;
        listeners.push(EvmListener::new(
            EvmListenerConfig {
                src_eid: chain.src_eid,
                endpoint_address: chain.endpoint.clone(),
                confirmations: chain.confirmations,
                max_block_range: chain.max_block_range,
                start_block: chain.start_block,
            },
            listener_client,
        ));

        println!(
            "chain     : eid {} listen {} (confirmations {})",
            chain.src_eid, chain.rpc_url, chain.confirmations
        );
        println!("            verify {reader_url}");

        // T-9: a wrong endpoint matches nothing and reports healthy forever.
        if config.skip_preflight {
            println!("            ⚠ preflight skipped — endpoint address unverified");
        } else {
            let probe = HttpRpcClient::new(&chain.rpc_url).map_err(|e| e.to_string())?;
            match verify_contract_exists(&probe, &chain.endpoint).await {
                Ok(size) => println!("            endpoint OK ({size} bytes of code)"),
                Err(error) => return Err(error.to_string()),
            }
        }

        // T-8: an empty gas balance fails every attestation silently.
        if let Some(account) = &chain.gas_account {
            let fee_client = HttpRpcClient::new(&chain.rpc_url).map_err(|e| e.to_string())?;
            fee_managers.push((
                chain.src_eid,
                EvmFeeManager::new(fee_client, account.clone(), chain.gas_floor_wei),
            ));
        } else {
            println!("            ⚠ no gasAccount — gas exhaustion undetected (T-8)");
        }
    }

    // --- verification core --------------------------------------------------
    let core = MultisigCore {
        signers: signer_set,
        quorum: config.quorum,
        confirmations: config
            .chains
            .iter()
            .map(|c| (c.src_eid, c.confirmations))
            .collect(),
        default_confirmations: 20,
        recompute: router,
        transport: signers,
        quorum_deadline: std::time::Duration::from_secs(config.quorum_deadline_secs),
    };
    core.validate()?;
    println!(
        "mechanism : {}",
        verification_core::VerificationCore::mechanism(&core)
    );

    // --- pipeline -----------------------------------------------------------
    let submitters: Vec<Arc<DryRunSubmitter>> = config
        .dst_eids
        .iter()
        .map(|eid| Arc::new(DryRunSubmitter::new(*eid)))
        .collect();
    println!(
        "serving   : dst eids {}",
        config
            .dst_eids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );

    let pipeline = Arc::new(Pipeline::new(
        Arc::new(core),
        submitters
            .iter()
            .map(|s| s.clone() as Arc<dyn workers::ChainSubmitter>)
            .collect(),
        RetryPolicy::default(),
    ));

    // --- telemetry ----------------------------------------------------------
    let metrics = metrics::serve(config.metrics_port, pipeline.clone())
        .await
        .map_err(|e| format!("metrics server: {e}"))?;
    println!("metrics   : http://0.0.0.0:{}/metrics", config.metrics_port);
    if config.shared_rpc_acknowledged {
        println!(
            "\n⚠  DEGRADED: reader and listener share an RPC. Verification reduces to trusting \
             that provider (THREAT-MODEL T-1). Development only — never mainnet."
        );
    }
    println!("\nwatching...\n");

    // --- main loop ----------------------------------------------------------
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    let interval = Duration::from_secs(config.poll_interval_secs);
    let mut last_packet: Option<std::time::Instant> = None;

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("\nshutting down");
                break;
            }
            _ = tokio::time::sleep(interval) => {
                // Gas on the same cadence as polling: an empty balance is a
                // total outage that no other signal reveals (T-8).
                for (eid, fees) in &fee_managers {
                    match check_gas(fees).await {
                        Ok(status) if status.is_actionable() => {
                            eprintln!("[eid {eid}] GAS {status:?} — attestations will fail");
                        }
                        Ok(_) => {}
                        Err(error) => eprintln!("[eid {eid}] gas check failed: {error}"),
                    }
                }

                // A pathway silent for a long time is either genuinely quiet or
                // silently broken. Saying so is what makes it investigable (T-9).
                if let Some(elapsed) = last_packet.map(|t| t.elapsed()) {
                    if elapsed.as_secs() > config.stale_after_secs {
                        eprintln!(
                            "[stale] no packets for {}s — check endpoint addresses and RPC health",
                            elapsed.as_secs()
                        );
                    }
                }

                for listener in &listeners {
                    match listener.poll().await {
                        Ok(packets) if packets.is_empty() => {}
                        Ok(packets) => {
                            last_packet = Some(std::time::Instant::now());
                            println!("[eid {}] {} packet(s)", listener.src_eid(), packets.len());
                            let outcomes = pipeline.process_batch(&packets).await;
                            let report = RunReport::tally(&outcomes);
                            println!(
                                "  attested {} rejected {} exhausted {} skipped {}",
                                report.attested, report.rejected, report.exhausted, report.skipped
                            );
                        }
                        Err(error) => {
                            // Transient by construction; the loop keeps going.
                            eprintln!("[eid {}] poll failed: {error}", listener.src_eid());
                        }
                    }
                }
            }
        }
    }

    metrics.abort();

    let snapshot = pipeline.telemetry().snapshot();
    println!(
        "final: attested {} failures {} rejected {} (would-submit {})",
        snapshot.attested,
        snapshot.failures,
        snapshot.rejected,
        submitters.iter().map(|s| s.count()).sum::<usize>(),
    );

    for submitter in &submitters {
        for record in submitter.recorded() {
            println!(
                "  would-submit {}->{} nonce={} hash={}",
                record.src_eid, record.dst_eid, record.nonce, record.payload_hash
            );
        }
    }

    Ok(())
}
