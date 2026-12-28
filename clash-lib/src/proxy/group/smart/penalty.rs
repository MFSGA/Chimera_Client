//! Adapted from clash-rs smart/penalty.rs. Elapsed time comes from the
//! existing connection timestamp, so reads can decay a copy without writes.

use std::time::Duration;

/// An unbounded outage could reach infinity, which never decays.
const MAX_PENALTY: f64 = 100_000.0;

/// Tracks and manages the penalty score for a proxy
///
/// The penalty system uses exponential growth for failures and exponential
/// decay over time to allow recovery. Higher penalty values indicate worse
/// performance and lower selection priority.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProxyPenalty {
    /// Current penalty value (higher = worse performance)
    value: f64,
}

impl ProxyPenalty {
    /// Create a new ProxyPenalty with initial score 0
    ///
    /// # Returns
    /// A new penalty tracker with zero penalty
    #[inline]
    pub fn new() -> Self {
        Self { value: 0.0 }
    }

    /// Get the current penalty value
    ///
    /// # Returns
    /// Current penalty score
    #[inline]
    pub fn value(&self) -> f64 {
        self.value
    }

    pub(super) fn from_saved(value: f64) -> Option<Self> {
        (0.0..=MAX_PENALTY)
            .contains(&value)
            .then_some(Self { value })
    }

    /// Increase penalty exponentially after a failure
    ///
    /// Penalty grows more severely with consecutive failures to quickly
    /// identify and deprioritize problematic proxies. Uses exponential
    /// growth: penalty = (penalty + 1) * 2
    #[inline]
    pub fn add_penalty(&mut self) {
        self.value = ((self.value + 1.0) * 2.0).min(MAX_PENALTY);
    }

    /// Decay penalty over time when not used
    ///
    /// Uses exponential decay based on elapsed time to allow proxies
    /// to recover from temporary issues. The half-life is approximately
    /// 10 seconds, meaning penalty is halved every 10 seconds.
    #[inline]
    pub fn decay(&mut self, elapsed: Duration) {
        let elapsed_secs = elapsed.as_secs_f64();
        // Keep even an out-of-range value recoverable.
        self.value = self.value.min(MAX_PENALTY);
        // Reset to zero if penalty becomes negligible or too old
        if self.value < 0.01 || elapsed_secs > 300.0 {
            // 5-minute timeout
            self.value = 0.0;
        } else if elapsed_secs > 0.0 {
            // Exponential decay with half-life of 10 seconds
            self.value *= 0.5f64.powf(elapsed_secs / 10.0);
        }
    }

    /// Reduce penalty significantly after a success
    ///
    /// Quick recovery mechanism to allow retrying previously failed
    /// proxies. Reduces penalty by 80% to rapidly restore confidence
    /// in recovering proxies.
    #[inline]
    pub fn reward(&mut self) {
        self.value *= 0.2; // 80% reduction
    }
}

impl Default for ProxyPenalty {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_penalty_creation() {
        let penalty = ProxyPenalty::new();
        assert_eq!(penalty.value(), 0.0);
    }

    #[test]
    fn test_penalty_growth() {
        let mut penalty = ProxyPenalty::new();

        penalty.add_penalty();
        assert_eq!(penalty.value(), 2.0); // (0 + 1) * 2

        penalty.add_penalty();
        assert_eq!(penalty.value(), 6.0); // (2 + 1) * 2

        penalty.add_penalty();
        assert_eq!(penalty.value(), 14.0); // (6 + 1) * 2
    }

    #[test]
    fn penalty_recovers_after_a_long_outage() {
        let mut penalty = ProxyPenalty::new();
        for _ in 0..2000 {
            penalty.add_penalty();
        }
        assert_eq!(penalty.value(), MAX_PENALTY);

        // Simulate an out-of-range value.
        penalty.value = f64::INFINITY;
        penalty.decay(Duration::from_secs(240));
        assert!(penalty.value() < 0.1);
    }

    #[test]
    fn test_penalty_reward() {
        let mut penalty: ProxyPenalty = ProxyPenalty::new();
        penalty.add_penalty(); // value = 2.0
        penalty.add_penalty(); // value = 6.0

        penalty.reward();
        assert!((penalty.value() - 1.2).abs() < 1e-6); // 6.0 * 0.2

        penalty.reward();
        assert!((penalty.value() - 0.24).abs() < 1e-6); // 1.2 * 0.2
    }

    #[test]
    fn short_intervals_still_accumulate_a_half_life() {
        let mut penalty = ProxyPenalty::new();
        penalty.add_penalty();
        for _ in 0..20 {
            penalty.decay(Duration::from_millis(500));
        }
        assert!((penalty.value() - 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_penalty_decay() {
        let mut penalty = ProxyPenalty::new();
        penalty.add_penalty(); // value = 2.0

        penalty.decay(Duration::from_secs(10));

        // After 10 seconds (one half-life), penalty should be ~1.0
        assert!((penalty.value() - 1.0).abs() < 0.1);
    }
}
