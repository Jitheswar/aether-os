use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aether_kernel::KernelError;

#[derive(Debug)]
enum BreakerState {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen { probe_in_flight: bool },
}

pub(crate) struct CircuitBreaker {
    state: Mutex<BreakerState>,
    failure_threshold: u32,
    cooldown: Duration,
    label: &'static str,
}

impl CircuitBreaker {
    pub(crate) fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self::with_label(failure_threshold, cooldown, "OpenAI")
    }

    pub(crate) fn with_label(
        failure_threshold: u32,
        cooldown: Duration,
        label: &'static str,
    ) -> Self {
        Self {
            state: Mutex::new(BreakerState::Closed {
                consecutive_failures: 0,
            }),
            failure_threshold: failure_threshold.max(1),
            cooldown,
            label,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        let Ok(st) = self.state.lock() else {
            return false;
        };
        matches!(&*st, BreakerState::Open { opened_at } if opened_at.elapsed() < self.cooldown)
            || matches!(
                &*st,
                BreakerState::HalfOpen {
                    probe_in_flight: true
                }
            )
    }

    pub(crate) fn allow_request(self: &Arc<Self>) -> Result<Option<ProbeGuard>, KernelError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| KernelError::InferenceFailed("circuit breaker poisoned".into()))?;
        match &*st {
            BreakerState::Closed { .. } => Ok(None),
            BreakerState::Open { opened_at } => {
                if opened_at.elapsed() >= self.cooldown {
                    *st = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(Some(ProbeGuard {
                        breaker: Arc::clone(self),
                        resolved: false,
                    }))
                } else {
                    Err(KernelError::InferenceUnavailable(format!(
                        "{} circuit breaker is open",
                        self.label
                    )))
                }
            }
            BreakerState::HalfOpen { probe_in_flight } => {
                if *probe_in_flight {
                    Err(KernelError::InferenceUnavailable(format!(
                        "{} circuit breaker half-open probe already in flight",
                        self.label
                    )))
                } else {
                    *st = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(Some(ProbeGuard {
                        breaker: Arc::clone(self),
                        resolved: false,
                    }))
                }
            }
        }
    }

    pub(crate) fn record_success(&self) {
        if let Ok(mut st) = self.state.lock() {
            *st = BreakerState::Closed {
                consecutive_failures: 0,
            };
        }
    }

    pub(crate) fn record_upstream_failure(&self) {
        if let Ok(mut st) = self.state.lock() {
            match *st {
                BreakerState::Closed {
                    consecutive_failures,
                } => {
                    let next = consecutive_failures.saturating_add(1);
                    if next >= self.failure_threshold {
                        *st = BreakerState::Open {
                            opened_at: Instant::now(),
                        };
                    } else {
                        *st = BreakerState::Closed {
                            consecutive_failures: next,
                        };
                    }
                }
                BreakerState::HalfOpen { .. } | BreakerState::Open { .. } => {
                    *st = BreakerState::Open {
                        opened_at: Instant::now(),
                    };
                }
            }
        }
    }

    /// Immediately transitions the breaker to `Open` regardless of `failure_threshold`
    /// (used for `CliFailureClass::AuthExpired` to avoid repeated dead-auth spawns).
    pub(crate) fn trip_immediately(&self) {
        if let Ok(mut st) = self.state.lock() {
            *st = BreakerState::Open {
                opened_at: Instant::now(),
            };
        }
    }

    fn reset_aborted_probe(&self) {
        if let Ok(mut st) = self.state.lock() {
            if matches!(*st, BreakerState::HalfOpen { .. }) {
                *st = BreakerState::Open {
                    opened_at: Instant::now(),
                };
            }
        }
    }
}

/// RAII guard ensuring a cancelled or dropped HalfOpen probe resets cleanly to `Open`.
pub(crate) struct ProbeGuard {
    breaker: Arc<CircuitBreaker>,
    resolved: bool,
}

impl ProbeGuard {
    pub(crate) fn succeed(mut self) {
        self.resolved = true;
        self.breaker.record_success();
    }

    pub(crate) fn fail(mut self) {
        self.resolved = true;
        self.breaker.record_upstream_failure();
    }

    pub(crate) fn fail_immediately(mut self) {
        self.resolved = true;
        self.breaker.trip_immediately();
    }

    pub(crate) fn neutral(mut self) {
        // E.g. 4xx client error on a probe means upstream IS reachable.
        self.resolved = true;
        self.breaker.record_success();
    }
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if !self.resolved {
            self.breaker.reset_aborted_probe();
        }
    }
}
