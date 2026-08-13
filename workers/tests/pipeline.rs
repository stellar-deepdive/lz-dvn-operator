//! Pipeline behaviour under failure.
//!
//! The retry policy is the whole point of this crate, and both ways of getting
//! it wrong are silent: retrying a permanent failure wedges the pathway,
//! dropping a transient one loses real messages while dashboards stay green.
//! These tests pin the distinction.
//!
//! Time is virtual (`tokio::time::pause`), so backoff is exercised without the
//! suite actually sleeping through it.

use async_trait::async_trait;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use verification_core::types::Proof;
use verification_core::{Attestation, Packet, VerificationCore, VerificationError};
use workers::chain::{check_gas, ChainSubmitter, FeeManager, GasStatus};
use workers::{Outcome, Pipeline, RetryPolicy, RunReport};

fn packet(dst_eid: u32, nonce: u64) -> Packet {
    Packet {
        version: 1,
        nonce,
        src_eid: 30_101,
        sender: [0x11; 32],
        dst_eid,
        receiver: [0x22; 32],
        guid: [nonce as u8; 32],
        message: b"payload".to_vec(),
        header: vec![0u8; 81],
        observed_confirmations: 20,
        source_tx: Some("0xtest".into()),
    }
}

fn attestation() -> Attestation {
    Attestation {
        payload_hash: [0xaa; 32],
        confirmations: 15,
        proof: Proof::Multisig {
            signatures: vec![vec![1, 2, 3]],
            quorum: 2,
        },
    }
}

/// A core that always verifies.
struct AlwaysVerifies;
#[async_trait]
impl VerificationCore for AlwaysVerifies {
    fn mechanism(&self) -> &'static str {
        "test"
    }
    async fn verify_packet(&self, _p: &Packet) -> Result<Attestation, VerificationError> {
        Ok(attestation())
    }
    fn required_confirmations(&self, _e: u32) -> u64 {
        15
    }
}

/// A core that fails transiently `fail_times`, then succeeds.
struct FlakyCore {
    calls: AtomicU32,
    fail_times: u32,
}
#[async_trait]
impl VerificationCore for FlakyCore {
    fn mechanism(&self) -> &'static str {
        "flaky"
    }
    async fn verify_packet(&self, _p: &Packet) -> Result<Attestation, VerificationError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n < self.fail_times {
            Err(VerificationError::SourceUnavailable("rpc timeout".into()))
        } else {
            Ok(attestation())
        }
    }
    fn required_confirmations(&self, _e: u32) -> u64 {
        15
    }
}

/// A core that permanently rejects — the source chain contradicts the packet.
struct TamperedCore {
    calls: Arc<AtomicU32>,
}
#[async_trait]
impl VerificationCore for TamperedCore {
    fn mechanism(&self) -> &'static str {
        "tampered"
    }
    async fn verify_packet(&self, _p: &Packet) -> Result<Attestation, VerificationError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(VerificationError::SourceMismatch {
            expected: [1; 32],
            actual: [2; 32],
        })
    }
    fn required_confirmations(&self, _e: u32) -> u64 {
        15
    }
}

struct OkSubmitter {
    dst_eid: u32,
    submissions: Arc<AtomicU32>,
    already: bool,
}
#[async_trait]
impl ChainSubmitter for OkSubmitter {
    fn dst_eid(&self) -> u32 {
        self.dst_eid
    }
    async fn submit(&self, _p: &Packet, _a: &Attestation) -> Result<String, VerificationError> {
        let n = self.submissions.fetch_add(1, Ordering::SeqCst);
        Ok(format!("0xtx{n}"))
    }
    async fn already_submitted(&self, _p: &Packet) -> Result<bool, VerificationError> {
        Ok(self.already)
    }
}

fn submitter(dst_eid: u32) -> (Arc<OkSubmitter>, Arc<AtomicU32>) {
    let count = Arc::new(AtomicU32::new(0));
    let s = Arc::new(OkSubmitter {
        dst_eid,
        submissions: count.clone(),
        already: false,
    });
    (s, count)
}

fn fast_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(100),
    }
}

#[tokio::test]
async fn attests_a_valid_packet() {
    let (sub, count) = submitter(30_316);
    let pipeline = Pipeline::new(Arc::new(AlwaysVerifies), vec![sub], fast_policy());

    let outcome = pipeline.process(&packet(30_316, 1)).await;

    assert!(matches!(outcome, Outcome::Attested { attempts: 1, .. }));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(pipeline.telemetry().snapshot().attested, 1);
}

/// A transient failure must be retried, not dropped.
#[tokio::test(start_paused = true)]
async fn retries_a_transient_failure_until_it_succeeds() {
    let core = Arc::new(FlakyCore {
        calls: AtomicU32::new(0),
        fail_times: 2,
    });
    let (sub, count) = submitter(30_316);
    let pipeline = Pipeline::new(core, vec![sub], fast_policy());

    let outcome = pipeline.process(&packet(30_316, 1)).await;

    match outcome {
        Outcome::Attested { attempts, .. } => assert_eq!(attempts, 3),
        other => panic!("expected Attested, got {other:?}"),
    }
    assert_eq!(count.load(Ordering::SeqCst), 1, "submitted exactly once");
}

/// A permanent failure must NOT be retried — retrying it wedges the pathway.
#[tokio::test]
async fn never_retries_a_permanent_rejection() {
    let calls = Arc::new(AtomicU32::new(0));
    let core = Arc::new(TamperedCore {
        calls: calls.clone(),
    });
    let (sub, count) = submitter(30_316);
    let pipeline = Pipeline::new(core, vec![sub], fast_policy());

    let outcome = pipeline.process(&packet(30_316, 1)).await;

    assert!(matches!(outcome, Outcome::Rejected { .. }));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a tampered packet is asked once"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0, "nothing is submitted");
}

#[tokio::test(start_paused = true)]
async fn gives_up_after_the_retry_budget() {
    let core = Arc::new(FlakyCore {
        calls: AtomicU32::new(0),
        fail_times: 999,
    });
    let (sub, _) = submitter(30_316);
    let pipeline = Pipeline::new(core, vec![sub], fast_policy());

    match pipeline.process(&packet(30_316, 1)).await {
        Outcome::Exhausted { attempts, .. } => assert_eq!(attempts, 3),
        other => panic!("expected Exhausted, got {other:?}"),
    }
    assert_eq!(pipeline.telemetry().snapshot().failures, 1);
}

/// A rejection is correct behaviour and must not inflate the error rate.
#[tokio::test]
async fn a_rejection_does_not_count_as_an_error() {
    let core = Arc::new(TamperedCore {
        calls: Arc::new(AtomicU32::new(0)),
    });
    let (sub, _) = submitter(30_316);
    let pipeline = Pipeline::new(core, vec![sub], fast_policy());

    pipeline.process(&packet(30_316, 1)).await;

    let snapshot = pipeline.telemetry().snapshot();
    assert_eq!(snapshot.rejected, 1);
    assert_eq!(snapshot.failures, 0);
    assert_eq!(snapshot.error_rate, 0.0);
}

#[tokio::test]
async fn does_not_pay_twice_for_the_same_packet() {
    let (sub, count) = submitter(30_316);
    let pipeline = Pipeline::new(Arc::new(AlwaysVerifies), vec![sub], fast_policy());
    let pkt = packet(30_316, 7);

    assert!(matches!(
        pipeline.process(&pkt).await,
        Outcome::Attested { .. }
    ));
    assert!(matches!(
        pipeline.process(&pkt).await,
        Outcome::Skipped { .. }
    ));
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// A crash between broadcast and confirmation must not cause a paid duplicate.
#[tokio::test]
async fn skips_a_packet_already_on_chain() {
    let count = Arc::new(AtomicU32::new(0));
    let sub = Arc::new(OkSubmitter {
        dst_eid: 30_316,
        submissions: count.clone(),
        already: true,
    });
    let pipeline = Pipeline::new(Arc::new(AlwaysVerifies), vec![sub], fast_policy());

    assert_eq!(
        pipeline.process(&packet(30_316, 1)).await,
        Outcome::AlreadySubmitted
    );
    assert_eq!(count.load(Ordering::SeqCst), 0, "no gas spent");
}

#[tokio::test]
async fn skips_a_pathway_it_does_not_serve() {
    let (sub, count) = submitter(30_316);
    let pipeline = Pipeline::new(Arc::new(AlwaysVerifies), vec![sub], fast_policy());

    assert!(matches!(
        pipeline.process(&packet(99_999, 1)).await,
        Outcome::Skipped { .. }
    ));
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

/// One bad packet must not stall the batch behind it.
#[tokio::test]
async fn a_bad_packet_does_not_stall_the_batch() {
    let calls = Arc::new(AtomicU32::new(0));
    let (sub, count) = submitter(30_316);

    // Rejects everything; the batch must still run to completion.
    let pipeline = Pipeline::new(Arc::new(TamperedCore { calls }), vec![sub], fast_policy());
    let batch = vec![packet(30_316, 1), packet(30_316, 2), packet(30_316, 3)];

    let outcomes = pipeline.process_batch(&batch).await;
    let report = RunReport::tally(&outcomes);

    assert_eq!(outcomes.len(), 3, "every packet was processed");
    assert_eq!(report.rejected, 3);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn backoff_grows_then_caps() {
    let policy = RetryPolicy {
        max_attempts: 10,
        base_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(30),
    };

    assert_eq!(policy.delay_for(1), Duration::from_secs(2));
    assert_eq!(policy.delay_for(2), Duration::from_secs(4));
    assert_eq!(policy.delay_for(3), Duration::from_secs(8));
    // Capped, so a recovered pathway does not stay dark for hours.
    assert_eq!(policy.delay_for(9), Duration::from_secs(30));
    assert_eq!(policy.delay_for(64), Duration::from_secs(30));
}

// ---- fee management --------------------------------------------------------

struct Balance(u128);
#[async_trait]
impl FeeManager for Balance {
    async fn gas_balance(&self) -> Result<u128, VerificationError> {
        Ok(self.0)
    }
    fn low_balance_threshold(&self) -> u128 {
        1_000
    }
    async fn quote_fee(&self, _dst: u32, _c: u64) -> Result<u128, VerificationError> {
        Ok(42)
    }
}

#[tokio::test]
async fn gas_status_distinguishes_low_from_empty() {
    assert_eq!(
        check_gas(&Balance(5_000)).await.unwrap(),
        GasStatus::Ok { balance: 5_000 }
    );
    assert!(matches!(
        check_gas(&Balance(10)).await.unwrap(),
        GasStatus::Low { .. }
    ));
    assert_eq!(check_gas(&Balance(0)).await.unwrap(), GasStatus::Empty);
}

/// An empty balance fails every attestation while application logs look fine.
#[tokio::test]
async fn low_and_empty_balances_are_actionable() {
    assert!(!check_gas(&Balance(5_000)).await.unwrap().is_actionable());
    assert!(check_gas(&Balance(10)).await.unwrap().is_actionable());
    assert!(check_gas(&Balance(0)).await.unwrap().is_actionable());
}
