//! Operational telemetry.
//!
//! The RFP wants a public metrics story, and reviewers prefer third-party data
//! over self-reported numbers. This produces the self-reported half honestly:
//! real percentiles over a bounded window, not averages relabelled as
//! percentiles.
//!
//! A rejection is **not** an error. A verifier that correctly refuses a tampered
//! packet is working; counting that as a failure would make a correctly-behaving
//! DVN look unhealthy in its own metrics, and would push an operator to "fix"
//! the one thing that was right.

use std::sync::Mutex;
use std::time::Duration;

const WINDOW: usize = 1_000;

#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    pub attested: u64,
    /// Transient failures that exhausted the retry budget.
    pub failures: u64,
    /// Packets permanently rejected — a healthy signal, not an error.
    pub rejected: u64,
    pub error_rate: f64,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub p99_ms: Option<u64>,
    pub samples: usize,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
struct Inner {
    attested: u64,
    failures: u64,
    rejected: u64,
    latencies: Vec<u64>,
    next: usize,
    last_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct Telemetry {
    inner: Mutex<Inner>,
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_success(&self, elapsed: Duration) {
        let mut inner = self.inner.lock().expect("telemetry poisoned");
        inner.attested += 1;

        let ms = elapsed.as_millis() as u64;
        // Fixed-size ring: an unbounded vec leaks in a process meant to run
        // indefinitely, and all-time percentiles stop reflecting current health.
        if inner.latencies.len() < WINDOW {
            inner.latencies.push(ms);
        } else {
            let slot = inner.next;
            inner.latencies[slot] = ms;
            inner.next = (slot + 1) % WINDOW;
        }
    }

    pub fn record_failure(&self, reason: &str) {
        let mut inner = self.inner.lock().expect("telemetry poisoned");
        inner.failures += 1;
        inner.last_error = Some(reason.to_string());
    }

    pub fn record_rejected(&self, reason: &str) {
        let mut inner = self.inner.lock().expect("telemetry poisoned");
        inner.rejected += 1;
        inner.last_error = Some(reason.to_string());
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.inner.lock().expect("telemetry poisoned");
        let attempted = inner.attested + inner.failures;

        Snapshot {
            attested: inner.attested,
            failures: inner.failures,
            rejected: inner.rejected,
            error_rate: if attempted == 0 {
                0.0
            } else {
                inner.failures as f64 / attempted as f64
            },
            p50_ms: percentile(&inner.latencies, 50),
            p95_ms: percentile(&inner.latencies, 95),
            p99_ms: percentile(&inner.latencies, 99),
            samples: inner.latencies.len(),
            last_error: inner.last_error.clone(),
        }
    }

    /// Prometheus text exposition.
    pub fn to_prometheus(&self, prefix: &str) -> String {
        let s = self.snapshot();
        let mut out = String::new();

        out.push_str(&format!("# TYPE {prefix}_attested counter\n"));
        out.push_str(&format!("{prefix}_attested {}\n", s.attested));
        out.push_str(&format!("# TYPE {prefix}_failures counter\n"));
        out.push_str(&format!("{prefix}_failures {}\n", s.failures));
        out.push_str(&format!("# TYPE {prefix}_rejected counter\n"));
        out.push_str(&format!("{prefix}_rejected {}\n", s.rejected));
        out.push_str(&format!("# TYPE {prefix}_error_rate gauge\n"));
        out.push_str(&format!("{prefix}_error_rate {}\n", s.error_rate));

        for (quantile, value) in [("0.5", s.p50_ms), ("0.95", s.p95_ms), ("0.99", s.p99_ms)] {
            if let Some(ms) = value {
                out.push_str(&format!(
                    "{prefix}_attestation_latency_ms{{quantile=\"{quantile}\"}} {ms}\n"
                ));
            }
        }

        out
    }
}

/// Nearest-rank percentile.
///
/// Chosen over interpolation so a reported p95 is a latency that actually
/// happened, not the average of two that did.
fn percentile(values: &[u64], p: usize) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();

    let rank = (p * sorted.len()).div_ceil(100);
    Some(sorted[rank.saturating_sub(1).min(sorted.len() - 1)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_nearest_rank_percentiles() {
        let t = Telemetry::new();
        for i in 1..=100 {
            t.record_success(Duration::from_millis(i));
        }

        let s = t.snapshot();
        assert_eq!(s.p50_ms, Some(50));
        assert_eq!(s.p95_ms, Some(95));
        assert_eq!(s.p99_ms, Some(99));
        assert_eq!(s.samples, 100);
    }

    #[test]
    fn has_no_percentiles_before_any_sample() {
        let s = Telemetry::new().snapshot();
        assert_eq!(s.p50_ms, None);
        assert_eq!(s.error_rate, 0.0);
    }

    /// A correctly-rejecting verifier must not look unhealthy.
    #[test]
    fn rejections_do_not_count_as_errors() {
        let t = Telemetry::new();
        t.record_success(Duration::from_millis(10));
        t.record_rejected("source mismatch");

        let s = t.snapshot();
        assert_eq!(s.rejected, 1);
        assert_eq!(s.failures, 0);
        assert_eq!(s.error_rate, 0.0);
    }

    #[test]
    fn error_rate_is_failures_over_attempts() {
        let t = Telemetry::new();
        t.record_success(Duration::from_millis(1));
        t.record_success(Duration::from_millis(1));
        t.record_failure("rpc down");

        let s = t.snapshot();
        assert!((s.error_rate - 1.0 / 3.0).abs() < f64::EPSILON);
        assert_eq!(s.last_error.as_deref(), Some("rpc down"));
    }

    /// Bounded so a long-running process cannot leak.
    #[test]
    fn bounds_the_latency_window() {
        let t = Telemetry::new();
        for i in 0..(WINDOW + 500) {
            t.record_success(Duration::from_millis(i as u64));
        }
        assert_eq!(t.snapshot().samples, WINDOW);
    }

    #[test]
    fn exposes_prometheus_metrics() {
        let t = Telemetry::new();
        t.record_success(Duration::from_millis(42));

        let text = t.to_prometheus("dvn");
        assert!(text.contains("dvn_attested 1"));
        assert!(text.contains("dvn_attestation_latency_ms{quantile=\"0.95\"} 42"));
    }
}
