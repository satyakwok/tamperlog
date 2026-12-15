//! Time-bounded, circuit-broken anchoring (feature `postgres`).
//!
//! Anchoring must never block the audit log itself. Every sink write runs on a
//! blocking thread under a deadline (`reliakit-timeout`), and each sink has its
//! own circuit breaker (`reliakit-circuit`). After repeated failures the
//! breaker opens and the sink is skipped until its cooldown passes, so a dead
//! sink costs nothing. Breaker state shows up in `PgStore::health`.

use crate::anchor::{Anchor, AnchorSink};
use crate::health::HealthStatus;
use crate::verify::Verdict;
use reliakit_circuit::{CircuitBreaker, State};
use reliakit_health::{Criticality, HealthReport};
use reliakit_timeout::Timeout;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Settings for an [`Anchorer`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnchorerConfig {
    /// Time budget for one sink write.
    pub(crate) write_timeout: Duration,
    /// Consecutive failures that open a sink's circuit.
    pub(crate) failure_threshold: u32,
    /// How long an open circuit stays open before a trial write.
    pub(crate) cooldown: Duration,
}

impl Default for AnchorerConfig {
    fn default() -> Self {
        AnchorerConfig {
            write_timeout: Duration::from_secs(2),
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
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

/// What each sink did with one anchor, from `PgStore::anchor`.
#[derive(Debug, Clone)]
pub struct AnchorReport {
    pub(crate) anchor: Anchor,
    pub(crate) outcomes: Vec<(String, SinkOutcome)>,
}

impl AnchorReport {
    /// The anchor that was offered to every sink.
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    /// `(sink name, outcome)` in sink order.
    pub fn outcomes(&self) -> impl Iterator<Item = (&str, &SinkOutcome)> {
        self.outcomes.iter().map(|(n, o)| (n.as_str(), o))
    }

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
pub(crate) struct Anchorer {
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
            .field("write_timeout_ms", &self.timeout.budget())
            .finish()
    }
}

impl Anchorer {
    /// Build an anchorer over `sinks`.
    pub(crate) fn new(sinks: Vec<Arc<dyn AnchorSink>>, cfg: AnchorerConfig) -> Self {
        let slots = sinks
            .into_iter()
            .map(|sink| Slot {
                sink,
                breaker: Mutex::new(CircuitBreaker::new(cfg.failure_threshold, ms(cfg.cooldown))),
                busy: Arc::new(AtomicBool::new(false)),
            })
            .collect();
        Anchorer {
            slots,
            timeout: Timeout::new(ms(cfg.write_timeout)),
            epoch: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Offer `anchor` to every sink. Never fails: problems are reported per
    /// sink and feed the circuit breakers.
    pub(crate) async fn anchor(&self, anchor: Anchor) -> AnchorReport {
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
    pub(crate) fn sink_states(&self) -> Vec<(String, State)> {
        self.slots
            .iter()
            .map(|s| (s.sink.name().to_string(), lock(&s.breaker).state()))
            .collect()
    }

    /// Add one optional component per sink. An open circuit is degraded, not
    /// unhealthy, because appends keep working without anchors.
    pub(crate) fn add_health(&self, mut report: HealthReport) -> HealthReport {
        for (name, state) in self.sink_states() {
            let status = match state {
                State::Closed => HealthStatus::Healthy,
                State::HalfOpen | State::Open => HealthStatus::Degraded,
            }
            .to_inner();
            report.push(format!("anchor:{name}"), status, Criticality::Optional);
        }
        report
    }
}

/// Map a verdict to a health status: only `Ok` is healthy. Unverifiable
/// rows (`KeyEpochUnknown`) are unhealthy too: they may hide an edited epoch.
pub(crate) fn verdict_health(v: &Verdict) -> HealthStatus {
    if v.is_ok() {
        HealthStatus::Healthy
    } else {
        HealthStatus::Unhealthy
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
            Err(std::io::Error::other("disk gone").into())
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
        crate::anchor::tests::anchor("c", 1, &"a".repeat(64), 0)
    }

    fn cfg(timeout_ms: u64, threshold: u32) -> AnchorerConfig {
        AnchorerConfig {
            write_timeout: Duration::from_millis(timeout_ms),
            failure_threshold: threshold,
            cooldown: Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn failing_sink_opens_circuit_and_is_skipped() {
        let a = Anchorer::new(vec![Arc::new(Failing)], cfg(500, 2));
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
        let h = crate::health::HealthReport::new(a.add_health(HealthReport::new()));
        assert_eq!(h.status(), HealthStatus::Degraded);
        assert_eq!(h.components().next().unwrap().name(), "anchor:failing");
    }

    #[tokio::test]
    async fn hung_sink_is_not_called_again_while_busy() {
        let a = Anchorer::new(vec![Arc::new(Slow)], cfg(20, 100));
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
        let a = Anchorer::new(vec![Arc::new(Slow)], cfg(50, 3));
        let r = a.anchor(anchor()).await;
        assert_eq!(r.outcomes[0].1, SinkOutcome::TimedOut);
        assert_eq!(r.written(), 0);
    }

    #[test]
    fn only_ok_is_healthy() {
        let v = Verdict::KeyEpochUnknown {
            row_id: 1,
            epoch: 2,
        };
        assert_eq!(verdict_health(&v), HealthStatus::Unhealthy);
        let v = Verdict::TruncatedSinceAnchor { anchor: anchor() };
        assert_eq!(verdict_health(&v), HealthStatus::Unhealthy);
        let v = Verdict::Ok {
            checked: 0,
            last_hash: None,
        };
        assert_eq!(verdict_health(&v), HealthStatus::Healthy);
    }
}
