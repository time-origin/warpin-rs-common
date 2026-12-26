use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Physical hard limits for a single execution turn or loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_steps: u32,
    pub max_duration: Duration,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_steps: 64,
            max_duration: Duration::from_secs(600),
        }
    }
}

/// Hard-fuse trip reason; once tripped, the guard remains permanently tripped.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BudgetTripReason {
    #[error("physical step budget exceeded ({steps}/{max_steps})")]
    MaxStepsExceeded { steps: u32, max_steps: u32 },
    #[error("physical duration budget exceeded ({elapsed:?}/{max_duration:?})")]
    MaxDurationExceeded {
        elapsed: Duration,
        max_duration: Duration,
    },
}

/// Non-bypassable physical circuit breaker for steps and elapsed wall-clock duration.
#[derive(Clone, Debug)]
pub struct BudgetGuard {
    limits: BudgetLimits,
    started_at: Instant,
    steps: u32,
    tripped: Option<BudgetTripReason>,
}

impl BudgetGuard {
    pub fn new(limits: BudgetLimits) -> Self {
        Self::with_start_time(limits, Instant::now())
    }

    pub fn with_start_time(limits: BudgetLimits, started_at: Instant) -> Self {
        Self {
            limits,
            started_at,
            steps: 0,
            tripped: None,
        }
    }

    pub fn check(&mut self) -> Result<(), BudgetTripReason> {
        self.check_at(Instant::now())
    }

    pub fn check_at(&mut self, now: Instant) -> Result<(), BudgetTripReason> {
        if let Some(reason) = &self.tripped {
            return Err(reason.clone());
        }
        let elapsed = now.saturating_duration_since(self.started_at);
        if elapsed > self.limits.max_duration {
            let reason = BudgetTripReason::MaxDurationExceeded {
                elapsed,
                max_duration: self.limits.max_duration,
            };
            self.tripped = Some(reason.clone());
            return Err(reason);
        }
        if self.steps > self.limits.max_steps {
            let reason = BudgetTripReason::MaxStepsExceeded {
                steps: self.steps,
                max_steps: self.limits.max_steps,
            };
            self.tripped = Some(reason.clone());
            return Err(reason);
        }
        Ok(())
    }

    pub fn record_step(&mut self) -> Result<u32, BudgetTripReason> {
        self.record_step_at(Instant::now())
    }

    pub fn record_step_at(&mut self, now: Instant) -> Result<u32, BudgetTripReason> {
        self.check_at(now)?;
        let next_steps = self.steps.saturating_add(1);
        self.steps = next_steps;
        if next_steps > self.limits.max_steps {
            let reason = BudgetTripReason::MaxStepsExceeded {
                steps: next_steps,
                max_steps: self.limits.max_steps,
            };
            self.tripped = Some(reason.clone());
            return Err(reason);
        }
        Ok(next_steps)
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.is_some()
    }

    pub fn trip_reason(&self) -> Option<&BudgetTripReason> {
        self.tripped.as_ref()
    }

    pub fn steps(&self) -> u32 {
        self.steps
    }

    pub fn limits(&self) -> BudgetLimits {
        self.limits
    }

    pub fn remaining_steps(&self) -> u32 {
        self.limits.max_steps.saturating_sub(self.steps)
    }
}
