//! The attestation pipeline: listen → verify → submit.
//!
//! This is where `VerificationError::is_transient()` stops being a type
//! distinction and becomes behaviour. Getting the policy backwards is quiet in
//! both directions, which is why it lives here in one place rather than being
//! re-decided at each call site:
//!
//! - Retrying a **permanent** failure wedges the pipeline. A packet the source
//!   chain contradicts will never verify; retrying it forever burns the retry
//!   budget and starves real traffic behind it.
//! - Dropping a **transient** failure silently loses real messages. An RPC
//!   timeout means "ask again", not "this packet is fraudulent", and treating it
//!   as rejection means the pathway quietly under-delivers while every dashboard
//!   stays green.

use crate::chain::{ChainSubmitter, Cursor};
use crate::telemetry::Telemetry;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use verification_core::{Packet, VerificationCore};

/// Retry policy for transient failures.
#[derive(Clone, Debug)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
        }
    }
}

impl RetryPolicy {
    /// Exponential backoff, capped.
    ///
    /// The cap matters: uncapped doubling reaches hours after a dozen attempts,
    /// so a pathway that recovers would stay dark long after the outage ended.
    pub fn delay_for(&self, attempt: u32) -> Duration {
        let exponent = attempt.saturating_sub(1).min(16);
        let scaled = self.base_delay.saturating_mul(1u32 << exponent);
        scaled.min(self.max_delay)
    }
}

/// What happened to one packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Attested {
        tx_hash: String,
        attempts: u32,
    },
    /// Already on chain; nothing to do.
    AlreadySubmitted,
    /// Permanently rejected. Not retried.
    Rejected {
        reason: String,
    },
    /// Still failing transiently after `max_attempts`. Eligible for a later run.
    Exhausted {
        reason: String,
        attempts: u32,
    },
    /// Not served by this operator.
    Skipped {
        reason: String,
    },
}

/// A stable identity for deduplication.
pub fn packet_id(packet: &Packet) -> String {
    format!(
        "{}->{}#{}:{}",
        packet.src_eid,
        packet.dst_eid,
        packet.nonce,
        hex::encode(&packet.guid[..8])
    )
}

pub struct Pipeline {
    core: Arc<dyn VerificationCore>,
    submitters: Vec<Arc<dyn ChainSubmitter>>,
    policy: RetryPolicy,
    telemetry: Telemetry,
    /// Packets attested this run, so a re-delivered packet is not paid for twice.
    seen: tokio::sync::Mutex<HashSet<String>>,
}

impl Pipeline {
    pub fn new(
        core: Arc<dyn VerificationCore>,
        submitters: Vec<Arc<dyn ChainSubmitter>>,
        policy: RetryPolicy,
    ) -> Self {
        Self {
            core,
            submitters,
            policy,
            telemetry: Telemetry::new(),
            seen: tokio::sync::Mutex::new(HashSet::new()),
        }
    }

    pub fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    fn submitter_for(&self, dst_eid: u32) -> Option<&Arc<dyn ChainSubmitter>> {
        self.submitters.iter().find(|s| s.dst_eid() == dst_eid)
    }

    /// Runs one packet through verify → submit, applying the retry policy.
    pub async fn process(&self, packet: &Packet) -> Outcome {
        let id = packet_id(packet);

        let Some(submitter) = self.submitter_for(packet.dst_eid) else {
            return Outcome::Skipped {
                reason: format!("no submitter for dst_eid {}", packet.dst_eid),
            };
        };

        if self.seen.lock().await.contains(&id) {
            return Outcome::Skipped {
                reason: "already attested this run".into(),
            };
        }

        // Checked before spending any gas: a crash between broadcast and
        // confirmation must not cause a paid duplicate on restart.
        match submitter.already_submitted(packet).await {
            Ok(true) => return Outcome::AlreadySubmitted,
            Ok(false) => {}
            // If we cannot tell, proceed. A duplicate submission is wasteful;
            // skipping a real packet because a status query failed is worse.
            Err(_) => {}
        }

        let started = std::time::Instant::now();
        let mut attempt = 0u32;
        let mut last_reason;

        loop {
            attempt += 1;

            let result = match self.core.verify_packet(packet).await {
                Ok(attestation) => submitter
                    .submit(packet, &attestation)
                    .await
                    .map(|tx| (tx, attestation)),
                Err(err) => Err(err),
            };

            match result {
                Ok((tx_hash, _)) => {
                    self.seen.lock().await.insert(id);
                    self.telemetry.record_success(started.elapsed());
                    return Outcome::Attested {
                        tx_hash,
                        attempts: attempt,
                    };
                }
                Err(err) => {
                    last_reason = err.to_string();

                    if !err.is_transient() {
                        // Permanent: retrying cannot change the answer.
                        self.telemetry.record_rejected(&last_reason);
                        return Outcome::Rejected {
                            reason: last_reason,
                        };
                    }

                    if attempt >= self.policy.max_attempts {
                        self.telemetry.record_failure(&last_reason);
                        return Outcome::Exhausted {
                            reason: last_reason,
                            attempts: attempt,
                        };
                    }

                    tokio::time::sleep(self.policy.delay_for(attempt)).await;
                }
            }
        }
    }

    /// Processes a batch, continuing past individual failures.
    ///
    /// One bad packet must never stall a pathway — every other message in flight
    /// depends on this loop making progress.
    pub async fn process_batch(&self, packets: &[Packet]) -> Vec<(String, Outcome)> {
        let mut results = Vec::with_capacity(packets.len());
        for packet in packets {
            results.push((packet_id(packet), self.process(packet).await));
        }
        results
    }
}

/// Progress report for a supervisor to persist.
#[derive(Clone, Debug, Default)]
pub struct RunReport {
    pub cursor: Cursor,
    pub attested: usize,
    pub rejected: usize,
    pub exhausted: usize,
    pub skipped: usize,
}

impl RunReport {
    pub fn tally(outcomes: &[(String, Outcome)]) -> Self {
        let mut report = Self::default();
        for (_, outcome) in outcomes {
            match outcome {
                Outcome::Attested { .. } | Outcome::AlreadySubmitted => report.attested += 1,
                Outcome::Rejected { .. } => report.rejected += 1,
                Outcome::Exhausted { .. } => report.exhausted += 1,
                Outcome::Skipped { .. } => report.skipped += 1,
            }
        }
        report
    }
}
