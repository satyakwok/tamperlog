//! Health reports (feature `postgres`).

use std::fmt;

/// Health of one component or of the whole report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HealthStatus {
    /// Working.
    Healthy,
    /// Working with reduced guarantees (for example an anchor sink is down).
    Degraded,
    /// Not working, or the chain did not verify.
    Unhealthy,
}

impl HealthStatus {
    fn from_inner(h: reliakit_health::Health) -> Self {
        match h {
            reliakit_health::Health::Healthy => HealthStatus::Healthy,
            reliakit_health::Health::Degraded => HealthStatus::Degraded,
            _ => HealthStatus::Unhealthy,
        }
    }

    pub(crate) fn to_inner(self) -> reliakit_health::Health {
        match self {
            HealthStatus::Healthy => reliakit_health::Health::Healthy,
            HealthStatus::Degraded => reliakit_health::Health::Degraded,
            HealthStatus::Unhealthy => reliakit_health::Health::Unhealthy,
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HealthStatus::Healthy => "healthy",
            HealthStatus::Degraded => "degraded",
            HealthStatus::Unhealthy => "unhealthy",
        })
    }
}

/// Chain and anchor-sink health, from `PgStore::health`.
///
/// The `chain` component is critical: a chain that does not verify makes the
/// report unhealthy. Each anchor sink (`anchor:<name>`) is optional: an open
/// circuit makes the report degraded, because appends keep working.
#[derive(Debug, Clone)]
pub struct HealthReport {
    inner: reliakit_health::HealthReport,
}

impl HealthReport {
    pub(crate) fn new(inner: reliakit_health::HealthReport) -> Self {
        HealthReport { inner }
    }

    /// Overall status.
    pub fn status(&self) -> HealthStatus {
        HealthStatus::from_inner(self.inner.overall())
    }

    /// Every component, in report order.
    pub fn components(&self) -> impl Iterator<Item = HealthComponent<'_>> {
        self.inner.components().iter().map(|c| HealthComponent {
            name: &c.name,
            status: HealthStatus::from_inner(c.status),
            critical: c.criticality == reliakit_health::Criticality::Critical,
            detail: c.detail.as_deref(),
        })
    }
}

/// One entry of a [`HealthReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthComponent<'a> {
    name: &'a str,
    status: HealthStatus,
    critical: bool,
    detail: Option<&'a str>,
}

impl<'a> HealthComponent<'a> {
    /// Component name: `chain` or `anchor:<sink name>`.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Its status.
    pub fn status(&self) -> HealthStatus {
        self.status
    }

    /// True if this component being unhealthy makes the report unhealthy.
    pub fn is_critical(&self) -> bool {
        self.critical
    }

    /// Human-readable detail (not stable), if any.
    pub fn detail(&self) -> Option<&'a str> {
        self.detail
    }
}
