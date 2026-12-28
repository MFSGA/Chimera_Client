//! Adapted from clash-rs smart/stats.rs. The caller owns the monotonic
//! clock and per-member lifetime. No site keys or persistence are needed.

use arrayvec::ArrayVec;

/// Keep both windows inline using the existing millisecond resolution.
/// Only the regression and stability calculations need floating point.
#[derive(Clone, Debug)]
pub(super) struct SiteStats {
    pub(super) delay_history: ArrayVec<u16, MAX_HISTORY_SIZE>,
    pub(super) success_history: ArrayVec<bool, MAX_HISTORY_SIZE>,
}

const MAX_HISTORY_SIZE: usize = 10;

impl SiteStats {
    /// Create a new SiteStats instance
    pub fn new() -> Self {
        Self {
            delay_history: ArrayVec::new(),
            success_history: ArrayVec::new(),
        }
    }

    /// Calculate the success rate over recent attempts.
    pub fn success_rate(&self) -> f64 {
        if self.success_history.is_empty() {
            return 1.0; // Optimistic default for new sites with no history
        }
        let success_count = self.success_history.iter().filter(|&&x| x).count();
        (success_count as f64) / (self.success_history.len() as f64)
    }

    /// Add a dial outcome. Failed dials contribute no latency.
    pub fn add_result(&mut self, delay: u16, success: bool) {
        // Update delay history (only for successful connections)
        if success {
            if self.delay_history.is_full() {
                self.delay_history.remove(0);
            }
            self.delay_history.push(delay);
        }

        // Update success history
        if self.success_history.is_full() {
            self.success_history.remove(0);
        }
        self.success_history.push(success);
    }

    /// Trim a single slow spike while preserving the order of all other
    /// samples for regression. Restore it for subsequent sliding windows.
    pub fn connection_score(&mut self) -> Option<f64> {
        if self.delay_history.len() < 4 {
            return None;
        }
        let first = self.delay_history[0];
        if self.delay_history.iter().all(|&ms| ms == first) {
            return Some(f64::from(first));
        }
        let (index, _) = self
            .delay_history
            .iter()
            .enumerate()
            .max_by_key(|&(_, &ms)| ms)?;
        let peak = self.delay_history.remove(index);
        let trend_multiplier = match self.get_trend() {
            1 => 0.9,
            -1 => 1.1,
            _ => 1.0,
        };
        let mean = self.get_delay_score();
        let score = mean * trend_multiplier + self.latency_stability(mean) * 0.5;
        self.delay_history.insert(index, peak);
        Some(score)
    }

    // Failure rate gates ProxyPenalty separately. Counting it here as
    // well would keep a recovered member slow after the penalty expires.
    fn get_delay_score(&self) -> f64 {
        self.delay_history
            .iter()
            .map(|&ms| f64::from(ms))
            .sum::<f64>()
            / self.delay_history.len() as f64
    }

    /// Get recent performance trend
    /// Calculate trend using linear regression for more accurate prediction
    fn get_trend(&self) -> i8 {
        if self.delay_history.len() < 3 {
            return 0; // Not enough data
        }

        // Calculate linear regression slope for delay history
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;
        let n = self.delay_history.len() as f64;

        for (i, &y) in self.delay_history.iter().enumerate() {
            let x = i as f64;
            let y = f64::from(y);
            sum_x += x;
            sum_y += y;
            sum_xy += x * y;
            sum_x2 += x * x;
        }

        let slope = (n * sum_xy - sum_x * sum_y) / (n * sum_x2 - sum_x * sum_x);

        // Determine trend based on slope
        if slope < -0.5 {
            1 // Improving: significant negative slope
        } else if slope > 0.5 {
            -1 // Degrading: significant positive slope
        } else {
            0 // Stable
        }
    }

    /// Calculate standard deviation of latency for stability metric
    fn latency_stability(&self, mean: f64) -> f64 {
        let variance = self
            .delay_history
            .iter()
            .map(|&d| (f64::from(d) - mean).powi(2))
            .sum::<f64>()
            / self.delay_history.len() as f64;

        variance.sqrt()
    }
}

impl Default for SiteStats {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_windows_stay_bounded_and_scoring_preserves_order() {
        let mut stats = SiteStats::new();
        for n in 1..=40 {
            stats.add_result(n, n % 2 == 0);
            let history = stats.delay_history.clone();
            assert_eq!(stats.connection_score().is_some(), n >= 8);
            assert_eq!(stats.delay_history, history);
            assert!(stats.success_history.len() <= MAX_HISTORY_SIZE);
        }
        assert_eq!(
            stats.delay_history.as_slice(),
            [22, 24, 26, 28, 30, 32, 34, 36, 38, 40]
        );
        assert_eq!(stats.success_rate(), 0.5);
        assert_eq!(stats.success_history.len(), MAX_HISTORY_SIZE);
        assert_eq!(stats.get_trend(), -1);
    }

    #[test]
    fn test_site_stats_success_rate() {
        let mut stats = SiteStats::new();

        stats.add_result(100, true);
        stats.add_result(150, true);
        stats.add_result(200, false);

        assert_eq!(stats.success_rate(), 2.0 / 3.0);
        assert!(stats.get_delay_score() > 0.0);
    }

    #[test]
    fn test_site_stats_delay_score() {
        let mut stats = SiteStats::new();

        stats.add_result(100, true);
        stats.add_result(200, true);
        stats.add_result(300, false); // Should not affect delay average

        // Delay score should be calculated from successful connections only
        let score = stats.get_delay_score();
        assert_eq!(score, 150.0);
    }

    #[test]
    fn test_site_stats_trend() {
        let mut stats = SiteStats::new();

        // Add older failures (not added to delay history)
        stats.add_result(100, false);
        stats.add_result(100, false);

        // Add recent successes with decreasing delays
        stats.add_result(150, true); // high delay
        stats.add_result(120, true); // medium delay
        stats.add_result(100, true); // low delay

        assert_eq!(stats.get_trend(), 1); // Improving
    }
}
