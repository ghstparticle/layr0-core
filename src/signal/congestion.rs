use std::sync::atomic::{AtomicU64, Ordering};

use crate::types::SignalByte;

/// Lightweight congestion monitor that tracks packet success/failure rates
/// and maps pool utilization to a `SignalByte` for inline congestion signaling.
pub struct CongestionMonitor {
    /// Total packets processed (successes + failures).
    total_packets: AtomicU64,
    /// Packets that failed decryption (proxy for loss).
    failed_packets: AtomicU64,
    /// Whether signal byte is enabled (false = always send zeros).
    enabled: bool,
}

impl CongestionMonitor {
    pub fn new(enabled: bool) -> Self {
        Self {
            total_packets: AtomicU64::new(0),
            failed_packets: AtomicU64::new(0),
            enabled,
        }
    }

    /// Record a successfully processed packet.
    pub fn record_success(&self) {
        self.total_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a failed packet (e.g. decryption failure).
    pub fn record_failure(&self) {
        self.total_packets.fetch_add(1, Ordering::Relaxed);
        self.failed_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Produce a `SignalByte` encoding current congestion state.
    ///
    /// - `pool_utilization`: fraction of buffer pool in use (0.0 to 1.0).
    /// - `queue_depth`: 0=<25%, 1=<50%, 2=<75%, 3=>=75%
    /// - `loss_rate`: 0=<0.1%, 1=<1%, 2=<5%, 3=>=5%
    /// - `rtt_class`: always 0 (not measured in this module; left for transport layer)
    pub fn current_signal(&self, pool_utilization: f32) -> SignalByte {
        if !self.enabled {
            return SignalByte::default();
        }

        let queue_depth = if pool_utilization < 0.25 {
            0
        } else if pool_utilization < 0.50 {
            1
        } else if pool_utilization < 0.75 {
            2
        } else {
            3
        };

        let total = self.total_packets.load(Ordering::Relaxed);
        let failed = self.failed_packets.load(Ordering::Relaxed);

        let loss_rate = if total == 0 {
            0
        } else {
            let rate = failed as f64 / total as f64;
            if rate < 0.001 {
                0
            } else if rate < 0.01 {
                1
            } else if rate < 0.05 {
                2
            } else {
                3
            }
        };

        SignalByte {
            queue_depth,
            loss_rate,
            rtt_class: 0,
            cookie_present: false,
        }
    }

    /// Reset all counters to zero.
    pub fn reset(&self) {
        self.total_packets.store(0, Ordering::Relaxed);
        self.failed_packets.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_enabled_produces_signals() {
        let monitor = CongestionMonitor::new(true);
        assert!(monitor.enabled);
        // With no packets and low utilization, should produce all zeros.
        let sig = monitor.current_signal(0.0);
        assert_eq!(sig.queue_depth, 0);
        assert_eq!(sig.loss_rate, 0);
        assert_eq!(sig.rtt_class, 0);
    }

    #[test]
    fn new_disabled_always_returns_default() {
        let monitor = CongestionMonitor::new(false);
        // Even with high utilization, disabled monitor returns zeros.
        monitor.record_failure();
        monitor.record_failure();
        let sig = monitor.current_signal(0.99);
        assert_eq!(sig.encode(), 0);
    }

    #[test]
    fn record_success_increments_total() {
        let monitor = CongestionMonitor::new(true);
        monitor.record_success();
        monitor.record_success();
        monitor.record_success();
        assert_eq!(monitor.total_packets.load(Ordering::Relaxed), 3);
        assert_eq!(monitor.failed_packets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn record_failure_increments_both() {
        let monitor = CongestionMonitor::new(true);
        monitor.record_failure();
        assert_eq!(monitor.total_packets.load(Ordering::Relaxed), 1);
        assert_eq!(monitor.failed_packets.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn queue_depth_tiers() {
        let monitor = CongestionMonitor::new(true);

        assert_eq!(monitor.current_signal(0.0).queue_depth, 0);
        assert_eq!(monitor.current_signal(0.10).queue_depth, 0);
        assert_eq!(monitor.current_signal(0.24).queue_depth, 0);

        assert_eq!(monitor.current_signal(0.25).queue_depth, 1);
        assert_eq!(monitor.current_signal(0.49).queue_depth, 1);

        assert_eq!(monitor.current_signal(0.50).queue_depth, 2);
        assert_eq!(monitor.current_signal(0.74).queue_depth, 2);

        assert_eq!(monitor.current_signal(0.75).queue_depth, 3);
        assert_eq!(monitor.current_signal(1.0).queue_depth, 3);
    }

    #[test]
    fn loss_rate_tiers() {
        let monitor = CongestionMonitor::new(true);

        // No packets => loss_rate 0
        assert_eq!(monitor.current_signal(0.0).loss_rate, 0);

        // 0 failures out of 10000 => 0%
        for _ in 0..10_000 {
            monitor.record_success();
        }
        assert_eq!(monitor.current_signal(0.0).loss_rate, 0);

        // Add 5 failures => 5/10005 ~ 0.05% => tier 0 (<0.1%)
        for _ in 0..5 {
            monitor.record_failure();
        }
        assert_eq!(monitor.current_signal(0.0).loss_rate, 0);

        monitor.reset();

        // 0.5% loss: 995 success + 5 failure = 5/1000 => tier 1 (>=0.1%, <1%)
        for _ in 0..995 {
            monitor.record_success();
        }
        for _ in 0..5 {
            monitor.record_failure();
        }
        assert_eq!(monitor.current_signal(0.0).loss_rate, 1);

        monitor.reset();

        // 3% loss: 97 success + 3 failure = 3/100 => tier 2 (>=1%, <5%)
        for _ in 0..97 {
            monitor.record_success();
        }
        for _ in 0..3 {
            monitor.record_failure();
        }
        assert_eq!(monitor.current_signal(0.0).loss_rate, 2);

        monitor.reset();

        // 10% loss: 90 success + 10 failure = 10/100 => tier 3 (>=5%)
        for _ in 0..90 {
            monitor.record_success();
        }
        for _ in 0..10 {
            monitor.record_failure();
        }
        assert_eq!(monitor.current_signal(0.0).loss_rate, 3);
    }

    #[test]
    fn reset_clears_counters() {
        let monitor = CongestionMonitor::new(true);
        for _ in 0..100 {
            monitor.record_success();
        }
        for _ in 0..10 {
            monitor.record_failure();
        }
        monitor.reset();
        assert_eq!(monitor.total_packets.load(Ordering::Relaxed), 0);
        assert_eq!(monitor.failed_packets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn disabled_monitor_with_varied_inputs() {
        let monitor = CongestionMonitor::new(false);
        for _ in 0..1000 {
            monitor.record_success();
        }
        for _ in 0..500 {
            monitor.record_failure();
        }
        // Disabled always returns default regardless of state
        for util in [0.0_f32, 0.25, 0.5, 0.75, 1.0] {
            let sig = monitor.current_signal(util);
            assert_eq!(sig.queue_depth, 0);
            assert_eq!(sig.loss_rate, 0);
            assert_eq!(sig.rtt_class, 0);
        }
    }
}
