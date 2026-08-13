# lz-dvn-operator — Path 2 scaffold

Skeleton for operating a LayerZero V2 DVN in your own right, so you can apply to
the Stellar DVN RFP as **lead applicant** rather than as a partner.

## Read this before anything else

**Path 2 cannot be finished by writing code.**

The RFP's first gate is a demonstrated, on-chain-verifiable production DVN on at
least one mainnet pathway. That is a *duration*, not a deliverable. Every phase
below is buildable on a schedule except the last one, which is simply time spent
operating live infrastructure that other people's value flows through.

This scaffold therefore does what a scaffold can: it fixes the architecture,
implements the parts that are decidable now, and is explicit about where the
unavoidable waiting begins.

Choose Path 2 only if you want to run a DVN as a business regardless of this
grant. If the goal is an SCF grant on Stellar soon, `../stellar-x402` (Path 3,
no track-record gate) gets you there far faster.

## What is built here

| Component | State |
|---|---|
| `verification-core/` mechanism trait + types | **Built** (async), 26 tests passing |
| `recompute.rs` independent source-chain hash derivation | **Built and tested** |
| `signers/` secp256k1 signing, verification, quorum counting | **Built and tested** |
| `multisig.rs` config validation + confirmation policy | **Built and tested** |
| `multisig.rs` end-to-end `verify_packet` | **Working** — produces real attestations |
| `workers/` pipeline, retry policy, telemetry, gas checks | **Built**, 18 tests passing |
| `chain-evm/` decode, listener, reader, fees, preflight | **Built**, 43 tests passing |
| `operator/` runnable binary (config, router, dry-run, metrics) | **Built** — verified a real mainnet packet |
| `chain-evm/` submitter | **Not built** — blocked on the DVN contract ABI |
| `signer-remote/` remote signers + `dvn-signer` node | **Built**, 13 tests passing |
| `contracts/evm/` Solidity DVN | **Blocked** — no `solc`/Foundry on this machine |
| `contracts/stellar/` | **Already exists** — see `../stellar-lz-dvn` |
| `security/` threat model, audit scope, runbook | **Written** — 2 open HIGH findings |
| `ops/`, `deploy/` | Empty |

**Verified live on Base mainnet.** The operator detected a real `PacketSent`
(nonce 6294, eid 30184 → 30401), re-read the payload from the source chain,
matched the hash, and produced a 2-of-2 multisig attestation over payload hash
`526f4af0…`. That hash was independently reproduced by a separate keccak
implementation. Nothing was submitted — dry run is the default.

A1 and the off-chain half of A2 are complete: `verify_packet` recomputes the
payload hash from source-chain state and produces a real multisig attestation,
and `workers/` carries it to chain with a retry policy, deduplication, and
telemetry. What remains is adapters — a `SourceChainReader`/`ChainListener`/
`ChainSubmitter` per chain family and a remote `AttestationSigner`
(HSM/KMS/peer) — all behind traits, all testable.

## Eight decisions the scaffold encodes

**Quorum must exceed half the signer set.** `validate()` rejects 2-of-4. Two
disjoint groups could each reach quorum and attest to conflicting payloads for
the same packet — the precise failure a threshold exists to prevent. Tested.

**Transient and permanent failures are different.** `VerificationError::is_transient()`
separates them. Treating an RPC timeout as a rejection silently drops real
messages; retrying a genuine source mismatch forever wedges the pipeline. Both
are quiet failures, which is why the distinction is in the type rather than in a
comment.

**The payload hash is re-derived, never trusted.** A delivered packet is a
*claim*. Hashing that claim and signing the result verifies nothing — it asserts
the claim is self-consistent, which it is even when forged. `recompute.rs`
re-reads the payload from the source chain and rejects on mismatch. Tested with
an honest chain, a contradicting chain, and an unreachable one.

**Each signer counts at most once.** `signers::tally` deduplicates by public key
before counting. Without it, one compromised signer replays its signature M times
and reaches any quorum alone — the code looks correct while the threshold is
effectively 1-of-N. Also enforced: signatures are verified before counting, and
keys outside the configured set never count.

**Transient failures retry; permanent ones never do.** `pipeline.rs` branches on
`is_transient()`. Retrying a packet the source chain contradicts burns the retry
budget forever and starves real traffic behind it; dropping an RPC timeout
silently loses real messages while dashboards stay green. Backoff is exponential
and **capped** — uncapped doubling reaches hours, leaving a recovered pathway
dark long after the outage ended.

**An attestation is never paid for twice.** The pipeline checks
`already_submitted` before spending gas and dedupes in-run. A submitter that dies
between broadcast and confirmation would otherwise pay again on every restart.

**The listener never reads to the chain head.** `chain-evm` stops
`confirmations` blocks behind it. A log at the head can be reorganized away, and
a DVN that attested to a packet from an orphaned block has signed for a message
that never happened — that signature is on chain and cannot be withdrawn.
Trailing the head costs latency and buys correctness.

**Only the canonical endpoint's logs count.** Any contract can emit a log with
the `PacketSent` topic. `EvmSourceReader` filters on the endpoint address, so a
spoofed emitter cannot mint packets that pass verification. Tested.

**Quorum collection is concurrent, deadline-bounded, and exits early.** A
sequential loop costs N × latency once signers are remote, and one hung node
blocks the pathway indefinitely — the exact failure M-of-N exists to tolerate.
Signers are dispatched together, each bounded by a deadline, and collection
returns the moment quorum is met rather than waiting for stragglers. Tested: a
node hanging on a 30s timeout does not delay a quorum satisfied in milliseconds.

**A remote signer's response is verified before it counts.** The transport is
untrusted, so `RemoteSigner` checks the returned signature against both the
pinned public key and the digest it actually requested. Otherwise the security
boundary moves from "M signers agree" to "whoever can answer on this port".
Tested against a peer answering with the wrong key and one signing a different
payload.

## Both HIGH findings closed

[security/THREAT-MODEL.md](security/THREAT-MODEL.md) documents ten threats.
The two HIGH ones are now closed:

**T-1 — independent verification is now actually independent.** The operator
refuses to start when the reader's RPC equals the listener's, because re-reading
from the same provider means one bad provider answers both sides and the
comparison always passes. Measured cost: free providers gate historical receipts
(*"Archive requests require a personal token"*), so **a second archive-capable
RPC is a paid dependency**, not a config tweak.

**T-2 — the signer node authenticates.** The credential is a required parameter
of `handle_sign`, not an option, so an unauthenticated node cannot be built by
forgetting a flag. `dvn-signer` refuses to start without a token. Verified live:
unauthenticated requests get `401`.

**Startup refuses a misconfigured endpoint.** `eth_getCode` runs before the
listener starts, because a wrong address matches nothing and reports healthy
forever. Verified on Base mainnet: an EOA is rejected, the real endpoint reports
24,005 bytes of code.

**Gas exhaustion is detected.** `EvmFeeManager` checks each chain's balance every
poll. An empty balance fails every attestation while application logs stay clean.

## Mechanism choice

| Mechanism | Burden | Positioning |
|---|---|---|
| Multisig (scaffolded) | Lowest — mirrors the reference DVN | Common; edge is reliability, not novelty |
| TEE | Medium-high | Underrepresented — strong diversity signal |
| ZK | Highest | Strongest diversity signal, heaviest R&D |
| K-of-N consensus | High | Robustness story, operationally demanding |

The awarded set explicitly aims for a mix, so a well-run TEE verifier may place
better than another multisig. `VerificationCore` is a trait so this stays
reversible — swap `multisig.rs` for `tee.rs` without touching workers or contracts.

## Stage A → Stage B

```
A0  mechanism + funding decided          decidable now
A1  verification core                    ← BUILT (26 tests)
A2  contracts + workers                  ← workers + EVM listener BUILT; contracts blocked
A3  third-party audit                    funded by you, before mainnet
A4  mainnet launch + directory listing
A5  accumulate track record              ← time, not code. The gate.

then Stage B: extend to Stellar = ../stellar-lz-dvn, already built
```

Stage B is the interesting part of the relationship between these repos: the
entire Path 1 deliverable is one folder inside this one. `contracts/stellar/`
does not need writing — `../stellar-lz-dvn` is a working Soroban DVN with a live
testnet deployment and 72 tests.

## Costs you carry before any grant revenue

Audits per chain surface; always-on nodes, RPC, and gas across every supported
chain; 24/7 on-call. Confirm funding through A5 before starting — relying on the
grant to reach eligibility is circular, since eligibility is what the grant
requires.

## Layout

```
security/            threat model, audit scope (A3), incident runbook
verification-core/   the mechanism — trait, recompute, signers, multisig
signer-remote/       remote signers (client + node handler)
workers/             listen → verify → submit, retry policy, telemetry, gas
chain-evm/           EVM adapter — packet/ABI decode, listener, source reader
operator/            the runnable binary — config, chain router, metrics
contracts/evm/       empty (blocked: no solc/Foundry here)
contracts/stellar/   see ../stellar-lz-dvn (already built)
```

## Run

```bash
cargo test                          # 100 tests
cargo run -p verification-core --example topics   # EVM event topic hashes

# Dry run against a real chain (verifies, submits nothing):
DVN_CHAINS='[{"srcEid":30184,"rpcUrl":"https://mainnet.base.org","endpoint":"0x1a44076050125825900e736c501f859c50fE728c"}]' \
DVN_SIGNER_KEYS=<32-byte-hex,32-byte-hex> DVN_QUORUM=2 DVN_DST_EIDS=30401 \
  cargo run -p dvn-operator          # metrics on :9100
cargo clippy --all-targets
```

## Scope

A working verification core, not a production DVN. Not audited, not deployed, no
mainnet history. `LocalSigner` holds a key in process memory and is for tests and
single-node use only — production keys belong in an HSM or KMS behind
`AttestationSigner` — `signer-remote` now provides exactly that, and
`DVN_REMOTE_SIGNERS` is the production path. The EVM adapter is tested against a scripted node, never a
live chain, and the EndpointV2 address is configuration this repo does not
confirm — it must be checked against LayerZero's published deployments before
use. No `ChainSubmitter` exists, so nothing here has ever submitted an attestation —
`DVN_DRY_RUN=false` refuses to start rather than silently behaving as a dry run.
The EndpointV2 address used above is not verified by this repo; confirm it
against LayerZero's published deployments.
