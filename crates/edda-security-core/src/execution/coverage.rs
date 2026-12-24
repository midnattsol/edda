use super::*;

/// Honest security coverage tier reported by hosts, adapters, and runtime backends.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCoverage {
    #[default]
    Unknown,
    Unsupported,
    Unavailable,
    Degraded,
    Observed,
    Cooperative,
    Enforced,
}

impl ExecutionCoverage {
    pub const fn strength_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Unsupported => 1,
            Self::Unavailable => 2,
            Self::Degraded => 3,
            Self::Observed => 4,
            Self::Cooperative => 5,
            Self::Enforced => 6,
        }
    }

    pub const fn satisfies(self, minimum: Self) -> bool {
        self.strength_rank() >= minimum.strength_rank()
    }

    pub const fn is_downgrade(from: Self, to: Self) -> bool {
        to.strength_rank() < from.strength_rank()
    }

    pub const fn can_block_pre_exec(self) -> bool {
        matches!(self, Self::Enforced | Self::Cooperative)
    }

    pub const fn is_os_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Degraded => "degraded",
            Self::Observed => "observed",
            Self::Cooperative => "cooperative",
            Self::Enforced => "enforced",
        }
    }
}

impl fmt::Display for ExecutionCoverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Six security mediation domains tracked per `ExecutionSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageDomain {
    CommandExec,
    ToolCall,
    FileSystem,
    Network,
    ProcessTree,
    CredentialAccess,
}

impl CoverageDomain {
    pub const ALL: [Self; 6] = [
        Self::CommandExec,
        Self::ToolCall,
        Self::FileSystem,
        Self::Network,
        Self::ProcessTree,
        Self::CredentialAccess,
    ];
}

/// Recorded transition when a domain's `ExecutionCoverage` changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageTransition {
    pub domain: CoverageDomain,
    pub previous: ExecutionCoverage,
    pub current: ExecutionCoverage,
    pub is_downgrade: bool,
    pub reason: String,
}

/// Coverage change event emitted by `CoverageRegistry` on state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageChangeEvent {
    pub session_id: ExecutionSessionId,
    pub transition: CoverageTransition,
}

/// Per-session coverage matrix across all six mediation domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionCoverageSnapshot {
    pub domains: BTreeMap<CoverageDomain, ExecutionCoverage>,
}

impl SessionCoverageSnapshot {
    pub fn with_uniform(coverage: ExecutionCoverage) -> Self {
        let mut domains = BTreeMap::new();
        for d in CoverageDomain::ALL {
            domains.insert(d, coverage);
        }
        Self { domains }
    }

    pub fn get(&self, domain: CoverageDomain) -> ExecutionCoverage {
        self.domains
            .get(&domain)
            .copied()
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    /// Updates coverage for `domain`, returning `Some(CoverageTransition)` when the tier changes.
    pub fn update(
        &mut self,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageTransition> {
        let previous = self.get(domain);
        self.domains.insert(domain, new_coverage);
        if previous == new_coverage {
            return None;
        }
        Some(CoverageTransition {
            domain,
            previous,
            current: new_coverage,
            is_downgrade: ExecutionCoverage::is_downgrade(previous, new_coverage),
            reason: reason.into(),
        })
    }

    pub fn minimum_coverage(&self) -> ExecutionCoverage {
        CoverageDomain::ALL
            .into_iter()
            .map(|d| self.get(d))
            .min_by_key(|c| c.strength_rank())
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn satisfies_minimum(
        &self,
        minimum: ExecutionCoverage,
        domain: Option<CoverageDomain>,
    ) -> bool {
        match domain {
            Some(d) => self.get(d).satisfies(minimum),
            None => self.minimum_coverage().satisfies(minimum),
        }
    }

    /// Aggregates honest multi-domain coverage posture across standard OS and cooperative
    /// domains (`CommandExec`, `ProcessTree`, `FileSystem`, `Network`, `CredentialAccess` as OS;
    /// `ToolCall` as cooperative), ensuring `Degraded > Unavailable > Unsupported > Unknown`
    /// never gets masked by an active adapter alone.
    pub fn aggregate_coverage_headline(&self) -> CoveragePostureBreakdown {
        const OS_DOMAINS: [CoverageDomain; 5] = [
            CoverageDomain::CommandExec,
            CoverageDomain::ProcessTree,
            CoverageDomain::FileSystem,
            CoverageDomain::Network,
            CoverageDomain::CredentialAccess,
        ];
        const COOP_DOMAINS: [CoverageDomain; 1] = [CoverageDomain::ToolCall];
        self.aggregate_coverage_headline_for(&OS_DOMAINS, &COOP_DOMAINS)
    }

    /// Aggregates honest multi-domain coverage posture over explicit `os_domains` and
    /// `cooperative_domains` while populating per-tier buckets across all six domains.
    pub fn aggregate_coverage_headline_for(
        &self,
        os_domains: &[CoverageDomain],
        cooperative_domains: &[CoverageDomain],
    ) -> CoveragePostureBreakdown {
        let mut os_enforced_domains = Vec::new();
        let mut cooperative_found = Vec::new();
        let mut observed_domains = Vec::new();
        let mut degraded_domains = Vec::new();
        let mut unavailable_domains = Vec::new();
        let mut unsupported_domains = Vec::new();
        let mut unknown_domains = Vec::new();

        for d in CoverageDomain::ALL {
            match self.get(d) {
                ExecutionCoverage::Enforced => os_enforced_domains.push(d),
                ExecutionCoverage::Cooperative => cooperative_found.push(d),
                ExecutionCoverage::Observed => observed_domains.push(d),
                ExecutionCoverage::Degraded => degraded_domains.push(d),
                ExecutionCoverage::Unavailable => unavailable_domains.push(d),
                ExecutionCoverage::Unsupported => unsupported_domains.push(d),
                ExecutionCoverage::Unknown => unknown_domains.push(d),
            }
        }

        let mut applicable: Vec<CoverageDomain> =
            Vec::with_capacity(os_domains.len().saturating_add(cooperative_domains.len()));
        for &d in os_domains.iter().chain(cooperative_domains.iter()) {
            if !applicable.contains(&d) {
                applicable.push(d);
            }
        }

        let has_adapter_masking_risk = cooperative_domains
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Cooperative)
            && os_domains.iter().any(|&d| {
                matches!(
                    self.get(d),
                    ExecutionCoverage::Degraded
                        | ExecutionCoverage::Unavailable
                        | ExecutionCoverage::Unsupported
                        | ExecutionCoverage::Unknown
                )
            });

        let headline = if applicable.is_empty() {
            ExecutionCoverage::Unknown
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Degraded)
        {
            ExecutionCoverage::Degraded
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unavailable)
        {
            ExecutionCoverage::Unavailable
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unsupported)
        {
            ExecutionCoverage::Unsupported
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unknown)
        {
            ExecutionCoverage::Unknown
        } else if !os_domains.is_empty()
            && os_domains
                .iter()
                .all(|&d| self.get(d) == ExecutionCoverage::Enforced)
        {
            ExecutionCoverage::Enforced
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Cooperative)
        {
            ExecutionCoverage::Cooperative
        } else {
            ExecutionCoverage::Observed
        };

        CoveragePostureBreakdown {
            headline,
            os_enforced_domains,
            cooperative_domains: cooperative_found,
            observed_domains,
            degraded_domains,
            unavailable_domains,
            unsupported_domains,
            unknown_domains,
            has_adapter_masking_risk,
        }
    }
}

/// Honest multi-domain `ExecutionCoverage` aggregation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoveragePostureBreakdown {
    pub headline: ExecutionCoverage,
    pub os_enforced_domains: Vec<CoverageDomain>,
    pub cooperative_domains: Vec<CoverageDomain>,
    pub observed_domains: Vec<CoverageDomain>,
    pub degraded_domains: Vec<CoverageDomain>,
    pub unavailable_domains: Vec<CoverageDomain>,
    pub unsupported_domains: Vec<CoverageDomain>,
    pub unknown_domains: Vec<CoverageDomain>,
    /// True when at least one cooperative domain is active while an OS domain is degraded/unavailable/unsupported/unknown.
    pub has_adapter_masking_risk: bool,
}

/// Convenience helper computing [`CoveragePostureBreakdown`] across all standard domains.
pub fn aggregate_coverage_headline(snapshot: &SessionCoverageSnapshot) -> CoveragePostureBreakdown {
    snapshot.aggregate_coverage_headline()
}

/// Thread-safe registry tracking session coverage snapshots and downgrade events.
#[derive(Debug, Default)]
pub struct CoverageRegistry {
    inner: Mutex<CoverageRegistryState>,
}

#[derive(Debug, Default)]
struct CoverageRegistryState {
    sessions: BTreeMap<ExecutionSessionId, SessionCoverageSnapshot>,
    recent_events: Vec<CoverageChangeEvent>,
}

impl CoverageRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self, session_id: &ExecutionSessionId) -> SessionCoverageSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.get(session_id).cloned().unwrap_or_default()
    }

    pub fn set_session_snapshot(
        &self,
        session_id: ExecutionSessionId,
        snapshot: SessionCoverageSnapshot,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.insert(session_id, snapshot);
    }

    pub fn update_domain(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageChangeEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.sessions.entry(session_id.clone()).or_default();
        let transition = entry.update(domain, new_coverage, reason)?;
        let event = CoverageChangeEvent {
            session_id: session_id.clone(),
            transition,
        };
        const MAX_RECENT_EVENTS: usize = 256;
        if guard.recent_events.len() >= MAX_RECENT_EVENTS {
            guard.recent_events.remove(0);
        }
        guard.recent_events.push(event.clone());
        Some(event)
    }

    pub fn drain_events(&self) -> Vec<CoverageChangeEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.recent_events)
    }

    pub fn remove_session(&self, session_id: &ExecutionSessionId) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.remove(session_id);
    }
}
