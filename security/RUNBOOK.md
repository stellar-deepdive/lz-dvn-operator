# Incident runbook

For the on-call operator. Each entry: how it shows up, what it means, what to do.

**The governing rule.** A DVN failing *loudly* is an availability problem —
recoverable, and the pathway's other DVNs still protect users. A DVN attesting
*wrongly* is a security problem, and the signature is already on chain. When in
doubt, **stop attesting**. Never restore throughput by relaxing verification.

## Signals

| Source | What it tells you |
|---|---|
| `GET /metrics` | `dvn_attested`, `dvn_failures`, `dvn_rejected`, `dvn_error_rate`, latency quantiles |
| `GET /health` | Liveness plus counters |
| stdout | Per-poll batch outcomes, per-packet decisions |

Read `dvn_rejected` carefully: **a rejection is correct behaviour**, not an
error. It means the verifier refused something it should refuse. Telemetry keeps
it out of `error_rate` deliberately. A rising rejection count is a signal about
*the network*, not about us — investigate, do not "fix" it.

---

## 1 · Attestations stopped, no errors

**Looks like:** `dvn_attested` flat, `dvn_failures` 0, no log output, `/health` fine.

The dangerous one — everything reports healthy while nothing happens.

1. Is the pathway actually quiet? Check an explorer for recent packets.
2. Check the endpoint address against LayerZero's published deployments. A wrong
   address matches nothing and looks perfectly healthy (T-9).
3. Check the listener cursor in logs. If it is not advancing, the RPC is
   returning empty ranges or erroring silently.
4. Confirm confirmation depth is not larger than the chain's block production
   over your observation window.

**Do not** restart hoping it clears. A fresh listener anchors at the current safe
head and skips everything in between, converting a visible stall into permanent
silent data loss.

## 2 · Quorum not met

**Looks like:** `quorum not met: N of M` in logs, `dvn_failures` climbing.

1. Which signers responded? Each is reached independently; a single node being
   down is survivable by design.
2. Check each signer node's own health and reachability.
3. If a signer answers with an **unexpected public key**, treat it as
   §5 (suspected compromise), not as a config nit. That mismatch means either
   misconfiguration or someone else answering on that address.

Raising `DVN_QUORUM` downward to restore throughput is **not** a remedy. It
lowers the security threshold, which is the thing being protected.

## 3 · RPC outage

**Looks like:** `source unavailable: rpc transport: ...`, `poll failed`, retries.

Handled by design: RPC errors are transient, retried with capped exponential
backoff, and the loop survives. Publicnode returns **403 on `eth_getLogs`**, and
several free providers gate or block it — a provider change can look like an
outage.

1. Confirm the provider still serves `eth_getLogs` for your range size.
2. Reduce `maxBlockRange` if the provider caps it.
3. Failover to a secondary provider.

If the outage is prolonged, the cursor stays put and the operator resumes from
where it stopped — provided the process is not restarted (see §1).

## 4 · Gas low or empty

**Looks like:** submissions failing; with no `FeeManager` implemented, **nothing
currently alerts on this** (T-8). Until it exists, monitor balances externally.

An empty balance fails every attestation while application logs look clean.

1. Top up the submitting account.
2. Check whether spend rate changed — repeated resubmission of the same
   attestation indicates a dedup or confirmation-tracking bug, not just traffic.

## 5 · Suspected signer key compromise

Treat as **security**, not availability.

1. **Stop the operator.** Not attesting is safe; attesting with a compromised
   key is not.
2. Remove the suspect key from the signer set and restart with a quorum the
   remaining signers can satisfy. Note there is no rotation path (T-4), so this
   is a config edit and a restart, and the pathway is down meanwhile.
3. Enumerate attestations made in the exposure window from `dvn_attested` and
   on-chain records; assume every one is suspect.
4. Notify LayerZero and any application relying on this DVN. An attestation
   cannot be withdrawn; downstream parties need to know the window.
5. Only then investigate root cause.

## 6 · Source mismatch rejections

**Looks like:** `source chain disagrees with packet`, `dvn_rejected` climbing.

The verifier is working: it refused a packet the source chain does not confirm.

1. A few may be reorg artifacts near the confirmation boundary — check whether
   they cluster at recent blocks.
2. A sustained rate means either a listener bug, an RPC serving inconsistent
   data, or someone genuinely feeding forged packets.
3. **Because reader and listener currently share one RPC (T-1), a lying provider
   would produce *no* mismatches at all.** A sudden drop to zero rejections
   alongside unusual traffic deserves as much suspicion as a spike.

## 7 · Deep reorg

Confirmation depth makes this unlikely, not impossible, and nothing detects it
(T-5 residual — no block-hash tracking).

1. Identify attestations made for blocks now orphaned.
2. Treat as a correctness incident: those signatures assert messages that no
   longer exist on the canonical chain.
3. Raise confirmation depth for that chain before resuming.

---

## Escalation

| Condition | Action |
|---|---|
| Suspected key compromise | Stop immediately; notify LayerZero and dependents |
| Wrong attestation confirmed on chain | Stop; notify; preserve logs before restart |
| Sustained mismatch rejections | Stop attesting on that pathway; investigate the RPC |
| Availability only (RPC, gas, one signer) | Fix in place; the design tolerates it |

## Before restarting anything

Preserve the logs and the current cursor value. A restart re-anchors the listener
to the safe head, and the evidence of what happened lives in the process you are
about to kill.
