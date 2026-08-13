# DVN threat model

Scope: this repository as built. Every claim below points at real code, and
every gap is marked with what would close it. Nothing here has been audited.

A DVN is a verifier other people's value flows through. The failure that matters
is not "it crashes" — that is visible. It is **attesting to something untrue
while looking healthy**, because applications count our attestation toward their
security threshold and an on-chain signature cannot be withdrawn.

## Assets

| Asset | Why it matters |
|---|---|
| Signer private keys | Possession of M of them forges any attestation |
| The attestation decision | A false attestation can authorize a fraudulent cross-chain message |
| Gas-paying accounts | Drained or empty, every attestation fails |
| Listener cursor | Skipping packets is a silent liveness failure |

## Trust boundaries

```
source chain ──RPC──> listener ──> verification core ──> submitter ──> dest chain
                       ▲                  ▲
                       │                  └── signer nodes (network)
                       └── RPC provider (see T-1)
```

---

## T-1 · The "independent" re-read is not independent — **CLOSED**

**The defect (found while writing this document).** `recompute.rs` exists so a
verifier establishes truth from the source chain rather than re-hashing what it
was handed. But `operator/src/main.rs` built the listener's client and the
reader's client from the **same `chain.rpc_url`**.

Two separate `HttpRpcClient` objects created the appearance of independence
without the substance. One malicious, compromised, or simply buggy provider
answered both sides, so the comparison in `ChainRouter::recompute_payload_hash`
compared a lie against the same lie and passed. The entire verification property
reduced to **"we trust the RPC provider."**

**Closed.** `ChainConfig` now carries `readerRpcUrl`, and the operator **refuses
to start** when it equals `rpcUrl`. A development escape hatch exists
(`DVN_ALLOW_SHARED_RPC=i-understand-verification-is-degraded`) and prints a
DEGRADED banner on every startup.

**Operational cost, measured.** The independent read uses
`eth_getTransactionReceipt` against historical blocks, which free providers gate:
publicnode returns *"Archive requests require a personal token"*, and several
others are unreliable. So a second provider is not a config tweak — **independent
verification requires a second archive-capable RPC, which is a paid dependency**
and belongs in the operating-cost model.

Remaining hardening: require agreement from two independent readers before
attesting, rather than one.

## T-2 · Unauthenticated signing oracle — **CLOSED**

**The defect.** `handle_sign` took a signer and a body, with **no credential and
no check**. `RemoteSigner` could send a bearer token; nothing validated it.

Anyone who could reach a signer node would get a signature over any digest they
submitted — not "weak auth", but a signing oracle for that signer's key. It was
unexploitable only because no signer binary existed, so the handler was
unreachable outside tests. That accident was the only control.

**Closed.** `handle_sign` now takes a required credential and compares it in
constant time; the token is a *parameter*, not an option, so an unauthenticated
node cannot be built by forgetting a flag. The new `dvn-signer` binary refuses to
start without `DVN_SIGNER_TOKEN` and rejects tokens under 32 characters.
Verified live: an unauthenticated request gets `401 unauthorized`.

Remaining: plaintext HTTP makes the token replayable on-path — run behind mTLS or
on a private network. No rate limiting yet.

## T-3 · Signer key compromise — **PARTIALLY MITIGATED**

Compromising M signers forges attestations. Mitigations in place:

- **Quorum must exceed N/2** (`MultisigCore::validate`), so two disjoint groups
  cannot each reach quorum and attest to conflicting payloads.
- **Each signer counts once** (`signers::tally` dedup). Without it a single
  compromised signer replays its signature M times and reaches any quorum alone —
  the arithmetic looks right while the threshold is 1-of-N.
- **Only configured keys count**, and signatures are verified before counting.
- **`RemoteSigner` pins the expected public key** and verifies the returned
  signature against the digest it requested, so a compromised node cannot
  substitute a signature over different data.

Residual: `LocalSigner` holds keys in process memory. An operator running only
local signers has an M-of-N that is **1-of-1 in practice** — one process
compromise yields every key. `signer-remote` is the fix and is built; using it is
a deployment choice this repo cannot enforce.

## T-4 · No key rotation — **OPEN, MEDIUM**

The signer set is static configuration read once at startup. There is no
rotation path, no revocation, and no way to retire a suspected-compromised key
without a full restart with edited config — during which the pathway is down.

*Closes it:* a signed rotation record, an on-chain signer set as the source of
truth, and overlap windows so rotation does not require an outage.

## T-5 · Reorgs — **MITIGATED, residual**

The listener never reads to the chain head; it trails `confirmations` blocks
(`EvmListener::safe_head`), and logs flagged `removed` are skipped. Attesting to
a packet from an orphaned block would mean signing for a message that never
happened.

Residual: a reorg deeper than the configured depth. Nothing tracks block hashes,
so a deep reorg is not *detected*, only made unlikely. Confirmation depth is
per-chain config and is not validated against that chain's actual finality.

## T-6 · Double submission and wasted gas — **MITIGATED**

`Pipeline::process` checks `already_submitted` before spending gas and dedupes
within a run. A submitter dying between broadcast and confirmation would
otherwise pay again on every restart. Untested against a real submitter, since
none exists.

## T-7 · Malformed input and DoS — **MITIGATED**

Log data is attacker-influenced: any contract can emit an event with our topic.

- `abi.rs` validates every offset and length, rejects absurd lengths, and uses
  `checked_add` throughout. An earlier `offset + 32` overflowed on a crafted
  offset and panicked — found by the "never panics on arbitrary input" test.
  A panic in the listener is a liveness failure for the entire pathway.
- `EvmSourceReader` accepts logs **only from the configured endpoint address**,
  so a spoofed emitter cannot mint packets that pass verification.
- Telemetry uses a bounded ring buffer; a long-running process cannot leak.

## T-8 · Gas exhaustion — **CLOSED**

`FeeManager` is a trait with **no implementation**. Nothing monitors gas
balances. An empty balance fails every attestation while application logs stay
clean — a silent, total outage.

**Closed.** `EvmFeeManager` implements `FeeManager` over `eth_getBalance`, and
the operator checks every chain's balance on each poll, logging any actionable
`GasStatus`. Configure `gasAccount` per chain; without one the operator says so
at startup rather than monitoring nothing quietly.

Balances are parsed as `u128`, not `u64`. `u64` wei tops out near 18.4 ETH, so a
funded mainnet account would wrap — reporting a rich account as poor, or hiding a
real shortfall.

`quote_fee` deliberately **refuses** rather than returning a plausible number:
`DstConfig` lives on the unbuilt DVN contract, and a fabricated quote would be
budgeted against.

## T-9 · Misconfiguration as silent no-op — **PARTIALLY CLOSED**

A wrong `endpoint` address yields a listener that matches nothing, reports
healthy, and verifies nothing forever. The same class already bit us twice:
a snake-cased Soroban event topic, and `startLedger: 0` failing only the first
poll. Both looked healthy while doing nothing.

This repo does **not** verify endpoint addresses against LayerZero's published
deployments.

**Mostly closed.** `verify_contract_exists` runs at startup: `eth_getCode` on the
configured endpoint, refusing to start when the address holds no code. Verified
against Base mainnet — an EOA is rejected, the real endpoint reports 24,005 bytes.
The operator also warns when a pathway has seen no packets for
`DVN_STALE_AFTER_SECS`.

Residual: this proves the address is *a* contract, not *the* LayerZero endpoint.
Confirming identity still requires checking against LayerZero's published
deployments, which this repo does not do.

## T-10 · Transient failure treated as rejection — **MITIGATED**

`VerificationError::is_transient` separates them and `pipeline.rs` branches on
it. Treating an RPC timeout as rejection silently drops real messages; retrying a
genuine source mismatch forever wedges the pathway. Both are quiet failures,
which is why the distinction lives in the type rather than in a comment.

---

## Summary

| ID | Threat | Status |
|---|---|---|
| T-1 | Reader shares the listener's RPC | **CLOSED** (needs a paid archive RPC) |
| T-2 | Unauthenticated signing oracle | **CLOSED** (plaintext transport remains) |
| T-3 | Signer compromise | Partial (local keys are 1-of-1) |
| T-4 | No key rotation | **OPEN — MEDIUM** |
| T-5 | Reorgs | Mitigated, deep reorgs undetected |
| T-6 | Double submission | Mitigated, untested live |
| T-7 | Malformed input / DoS | Mitigated |
| T-8 | Gas exhaustion | **CLOSED** |
| T-9 | Misconfiguration as silent no-op | **PARTIAL** (contract-exists only) |
| T-10 | Transient vs permanent | Mitigated |

T-1, T-2 and T-8 are closed; T-9 is partially closed. **T-4 (key rotation) is the
last fully open item** — the signer set is static config, so retiring a suspected
key means editing config and restarting, with the pathway down meanwhile.
