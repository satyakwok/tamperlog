//! Time-bounded, circuit-broken anchoring (feature `anchorer`).
//!
//! Anchoring must never block the audit log itself. Every sink write runs on a
//! blocking thread under a deadline (`reliakit-timeout`), and each sink has its
//! own circuit breaker (`reliakit-circuit`). After repeated failures the
//! breaker opens and the sink is skipped until its cooldown passes, so a dead
//! sink costs nothing. Breaker state is reported by [`Anchorer::health`].

use crate::anchor::{Anchor, AnchorSink};
use crate::verify::Verdict;
use reliakit_circuit::{CircuitBreaker, State};
use reliakit_health::{Criticality, Health, HealthReport};
use reliakit_timeout::Timeout;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Settings for an [`Anchorer`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct AnchorerConfig {
    /// Time budget for one sink write, in milliseconds.
    pub write_budget_ms: u64,
    /// Consecutive failures that open a sink's circuit.
    pub failure_threshold: u32,
    /// How long an open circuit stays open before a trial write, in milliseconds.
    pub cooldown_ms: u64,
}

impl Default for AnchorerConfig {
    fn default() -> Self {
        AnchorerConfig {
            write_budget_ms: 2_000,
            failure_threshold: 3,
            cooldown_ms: 30_000,
        }
    }
}

impl AnchorerConfig {
    /// The defaults: 2 s per write, open after 3 failures, 30 s cooldown.
    ///
    /// ```
    /// use tamperlog::anchorer::AnchorerConfig;
    ///
    /// let cfg = AnchorerConfig::new().with_write_budget_ms(500).with_failure_threshold(5);
    /// assert_eq!(cfg.write_budget_ms, 500);
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the time budget for one sink write, in milliseconds.
    pub fn with_write_budget_ms(mut self, ms: u64) -> Self {
        self.write_budget_ms = ms;
        self
    }

    /// Set how many consecutive failures open a sink's circuit.
    pub fn with_failure_threshold(mut self, n: u32) -> Self {
        self.failure_threshold = n;
        self
    }

    /// Set how long an open circuit waits before a trial write, in milliseconds.
    pub fn with_cooldown_ms(mut self, ms: u64) -> Self {
        self.cooldown_ms = ms;
        self
    }
}

/// What happened when one sink was asked to store an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SinkOutcome {
    /// Written and durable.
    Written,
    /// The write returned an error.
    Failed(String),
    /// The write did not finish within the budget.
    TimedOut,
    /// The circuit is open; the sink was not called.
    Skipped,
    /// An earlier write to this sink timed out and has not returned yet; the
    /// sink was not called again.
    Busy,
}

/// Per-sink outcome of [`Anchorer::anchor`].
#[derive(Debug, Clone)]
pub struct AnchorReport {
    /// The anchor that was offered to every sink.
    pub anchor: Anchor,
    /// `(sink name, outcome)` in sink order.
    pub outcomes: Vec<(String, SinkOutcome)>,
}

impl AnchorReport {
    /// Number of sinks that durably stored the anchor.
    pub fn written(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, o)| *o == SinkOutcome::Written)
            .count()
    }
}

struct Slot {
    sink: Arc<dyn AnchorSink>,
    breaker: Mutex<CircuitBreaker>,
    /// Set while a write runs on a blocking thread. A timed-out write keeps
    /// running; while it does, the sink is not called again, so a hung sink
    /// holds at most one thread.
    busy: Arc<AtomicBool>,
}

/// Fans an anchor out to every configured sink.
pub struct Anchorer {
    slots: Vec<Slot>,
    timeout: Timeout,
    epoch: Instant,
}

impl std::fmt::Debug for Anchorer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Anchorer")
            .field(
                "sinks",
                &self.slots.iter().map(|s| s.sink.name()).collect::<Vec<_>>(),
            )
            .field("write_budget_ms", &self.timeout.budget())
            .finish()
    }
}

impl Anchorer {
    /// Build an anchorer over `sinks`.
    pub fn new(sinks: Vec<Arc<dyn AnchorSink>>, cfg: AnchorerConfig) -> Self {
        let slots = sinks
            .into_iter()
            .map(|sink| Slot {
                sink,
                breaker: Mutex::new(CircuitBreaker::new(cfg.failure_threshold, cfg.cooldown_ms)),
                busy: Arc::new(AtomicBool::new(false)),
            })
            .collect();
        Anchorer {
            slots,
            timeout: Timeout::new(cfg.write_budget_ms),
            epoch: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Offer `anchor` to every sink. Never fails: problems are reported per
    /// sink and feed the circuit breakers.
    pub async fn anchor(&self, anchor: Anchor) -> AnchorReport {
        let mut outcomes = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let name = slot.sink.name().to_string();
            if slot.busy.load(Ordering::Acquire) {
                outcomes.push((name, SinkOutcome::Busy));
                continue;
            }
            let now = self.now_ms();
            let allowed = lock(&slot.breaker).allow(now);
            if !allowed {
                outcomes.push((name, SinkOutcome::Skipped));
                continue;
            }
            let deadline = self.timeout.start(now);
            let sink = Arc::clone(&slot.sink);
            let a = anchor.clone();
            let busy = Arc::clone(&slot.busy);
            busy.store(true, Ordering::Release);
            let task = tokio::task::spawn_blocking(move || {
                let r = sink.write(&a);
                busy.store(false, Ordering::Release);
                r
            });
            let budget = Duration::from_millis(deadline.remaining(self.now_ms()));
            let outcome = match tokio::time::timeout(budget, task).await {
                Ok(Ok(Ok(()))) => SinkOutcome::Written,
                Ok(Ok(Err(e))) => SinkOutcome::Failed(e.to_string()),
                Ok(Err(join)) => SinkOutcome::Failed(format!("sink task failed: {join}")),
                Err(_) => SinkOutcome::TimedOut,
            };
            {
                let mut b = lock(&slot.breaker);
                if outcome == SinkOutcome::Written {
                    b.on_success();
                } else {
                    b.on_failure(self.now_ms());
                }
            }
            outcomes.push((name, outcome));
        }
        AnchorReport { anchor, outcomes }
    }

    /// Circuit state of each sink, by name.
    pub fn sink_states(&self) -> Vec<(String, State)> {
        self.slots
            .iter()
            .map(|s| (s.sink.name().to_string(), lock(&s.breaker).state()))
            .collect()
    }

    /// Health report: the chain verdict (critical, if given) and one optional
    /// component per sink. An open circuit makes the report degraded, not
    /// unhealthy, because appends keep working without anchors.
    pub fn health(&self, verdict: Option<&Verdict>) -> HealthReport {
        let mut report = HealthReport::new();
        if let Some(v) = verdict {
            report = report
                .critical("chain", verdict_health(v))
                .detail(v.to_string());
        }
        for (name, state) in self.sink_states() {
            let status = match state {
                State::Closed => Health::Healthy,
                State::HalfOpen | State::Open => Health::Degraded,
            };
            report.push(format!("anchor:{name}"), status, Criticality::Optional);
        }
        report
    }
}

/// Map a verdict to a health status: only `Ok` is healthy.
pub fn verdict_health(v: &Verdict) -> Health {
    match v {
        Verdict::Ok { .. } => Health::Healthy,
        // Unverifiable rows are not healthy: they may hide an edited epoch.
        Verdict::KeyEpochUnknown { .. } => Health::Unhealthy,
        Verdict::Broken { .. } | Verdict::TruncatedSinceAnchor { .. } => Health::Unhealthy,
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    struct Failing;
    impl AnchorSink for Failing {
        fn name(&self) -> &str {
            "failing"
        }
        fn write(&self, _: &Anchor) -> Result<(), Error> {
            Err(Error::Io(std::io::Error::other("disk gone")))
        }
    }

    struct Slow;
    impl AnchorSink for Slow {
        fn name(&self) -> &str {
            "slow"
        }
        fn write(&self, _: &Anchor) -> Result<(), Error> {
            std::thread::sleep(Duration::from_millis(300));
            Ok(())
        }
    }

    fn anchor() -> Anchor {
        Anchor {
            v: 1,
            chain_id: "c".into(),
            row_id: 1,
            event_hash: "a".repeat(64),
            key_epoch: 0,
            anchored_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    #[tokio::test]
    async fn failing_sink_opens_circuit_and_is_skipped() {
        let a = Anchorer::new(
            vec![Arc::new(Failing)],
            AnchorerConfig {
                write_budget_ms: 500,
                failure_threshold: 2,
                cooldown_ms: 60_000,
            },
        );
        assert!(matches!(
            a.anchor(anchor()).await.outcomes[0].1,
            SinkOutcome::Failed(_)
        ));
        assert!(matches!(
            a.anchor(anchor()).await.outcomes[0].1,
            SinkOutcome::Failed(_)
        ));
        assert_eq!(a.anchor(anchor()).await.outcomes[0].1, SinkOutcome::Skipped);
        assert_eq!(a.sink_states()[0].1, State::Open);
        let h = a.health(Some(&Verdict::Ok {
            checked: 1,
            last_hash: None,
        }));
        assert_eq!(h.overall(), Health::Degraded);
    }

    #[tokio::test]
    async fn hung_sink_is_not_called_again_while_busy() {
        let a = Anchorer::new(
            vec![Arc::new(Slow)],
            AnchorerConfig::new()
                .with_write_budget_ms(20)
                .with_failure_threshold(100),
        );
        assert_eq!(
            a.anchor(anchor()).await.outcomes[0].1,
            SinkOutcome::TimedOut
        );
        assert_eq!(a.anchor(anchor()).await.outcomes[0].1, SinkOutcome::Busy);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            a.anchor(anchor()).await.outcomes[0].1,
            SinkOutcome::TimedOut
        );
    }

    #[tokio::test]
    async fn slow_sink_times_out() {
        let a = Anchorer::new(
            vec![Arc::new(Slow)],
            AnchorerConfig {
                write_budget_ms: 50,
                ..AnchorerConfig::default()
            },
        );
        let r = a.anchor(anchor()).await;
        assert_eq!(r.outcomes[0].1, SinkOutcome::TimedOut);
        assert_eq!(r.written(), 0);
    }

    #[test]
    fn broken_chain_is_unhealthy() {
        let a = Anchorer::new(vec![], AnchorerConfig::default());
        let v = Verdict::KeyEpochUnknown {
            row_id: 1,
            epoch: 2,
        };
        assert_eq!(a.health(Some(&v)).overall(), Health::Unhealthy);
        let v = Verdict::TruncatedSinceAnchor { anchor: anchor() };
        assert_eq!(a.health(Some(&v)).overall(), Health::Unhealthy);
    }
}
