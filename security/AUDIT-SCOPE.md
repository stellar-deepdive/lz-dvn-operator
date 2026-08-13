# Audit scope (Stage A3)

A3 requires a third-party audit of the contracts and the critical off-chain
paths, funded by the operator, complete and remediated **before** mainnet.

This memo scopes it. An unscoped audit of "the DVN" wastes budget on code that
cannot cause loss; the point is to spend the engagement on the paths where a bug
produces a false attestation.

## In scope — tier 1 (a bug here forges or blocks attestations)

| Area | Files | What to examine |
|---|---|---|
| Quorum counting | `verification-core/src/signers/mod.rs` | `tally` dedup, membership, signature verification; `collect_quorum` early-exit and deadline. Can any path count one signer twice, count a non-member, or accept an unverified signature? |
| Payload recomputation | `verification-core/src/recompute.rs`, `operator/src/router.rs` | Is the re-read genuinely independent? (See T-1 — it currently is not.) Can any input make the comparison pass without a real chain read? |
| Multisig policy | `verification-core/src/multisig.rs` | `validate` thresholds; confirmation policy; can `verify_packet` ever return `Ok` without a satisfied quorum over the recomputed hash? |
| Remote signer trust | `signer-remote/src/lib.rs` | Client-side verification of the returned signature and pinned key; **the missing server-side authentication (T-2)**. |
| Packet and log decoding | `chain-evm/src/packet.rs`, `chain-evm/src/abi.rs` | Bounds, overflow, panics on adversarial log data. Note an `offset + 32` overflow was already found and fixed here. |
| Source authenticity | `chain-evm/src/reader.rs` | Endpoint-address filtering; can a spoofed emitter satisfy a read? |

## In scope — tier 2 (a bug here causes outage or loss of funds, not false attestation)

| Area | Files | What to examine |
|---|---|---|
| Retry policy | `workers/src/pipeline.rs` | Transient vs permanent classification; can a permanent failure be retried forever, or a transient one dropped? |
| Double submission | `workers/src/pipeline.rs` | `already_submitted` and dedup under crash and restart |
| Listener progress | `chain-evm/src/listener.rs` | Confirmation depth, cursor advancement, `removed` handling; can packets be silently skipped? |
| Config handling | `operator/src/config.rs` | Key parsing, refusal to start in unsafe configurations |

## Explicitly out of scope

- `verification-core/examples/topics.rs` — a derivation utility, no runtime role.
- Telemetry formatting (`workers/src/telemetry.rs`) beyond its bounded buffer.
- The dry-run submitter (`operator/src/dryrun.rs`) — it deliberately does nothing.

## Not yet auditable

These must exist before the audit, or a second engagement is required:

- **The on-chain DVN contract.** Not built (no `solc`/Foundry available here).
  It is the highest-value audit target that does not yet exist — it holds the
  on-chain signature verification.
- **`ChainSubmitter`.** No implementation; the path from attestation to chain is
  unaudited because it is unwritten.
- **`FeeManager`.** Trait only.

Auditing the off-chain half first is still worthwhile — the quorum and
recomputation logic will not change when the contract lands — but the engagement
should be planned as **two phases**, not one, and the budget split accordingly.

## Pre-audit checklist

- [ ] T-1 closed: reader RPC distinct from listener RPC, enforced at startup
- [ ] T-2 closed: signer endpoint authenticated, refuses to start without a credential
- [ ] `cargo test` green, `cargo clippy --all-targets` clean (currently 86 tests, 0 warnings)
- [ ] Threat model reviewed with the auditor and disagreements recorded
- [ ] Endpoint addresses verified against LayerZero's published deployments
- [ ] Key management documented: where keys live, who can reach them, rotation plan

## Questions to put to the auditor

1. Is quorum > N/2 sufficient here, or does our failure model need > 2N/3?
2. Is per-chain confirmation depth defensible against each chain's actual
   finality, or should it be derived rather than configured?
3. Does client-side signature verification in `RemoteSigner` plus `tally`
   re-verification constitute adequate defence in depth, or is one redundant in
   a way that invites removing the wrong one?
4. What is the minimum acceptable key-management posture for mainnet given
   `LocalSigner` exists and is easy to misuse?
