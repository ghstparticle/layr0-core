use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::types::Counter;

/// Minimum interval between endpoint migrations (anti-thrash).
const MIGRATION_COOLDOWN: Duration = Duration::from_secs(1);

/// IPv6 minimum MTU — safe floor for any Internet path.
pub const MIN_MTU: u16 = 1280;
/// Stop probing when floor/ceiling are within this many bytes.
pub const PROBE_GRANULARITY: u16 = 16;
/// Re-probe every 10 minutes (path may have changed).
pub const REPROBE_INTERVAL: Duration = Duration::from_secs(600);
/// Probe considered lost after 5 seconds.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Tracks the current UDP endpoint for a peer and handles migration
/// when we observe valid packets from a new source address.
pub struct EndpointTracker {
    current: SocketAddr,
    last_migration: Instant,
    highest_counter: Counter,
    /// Discovered path MTU for this peer (outer UDP packet size).
    effective_mtu: u16,
    /// Floor of the binary search (largest size that worked).
    mtu_floor: u16,
    /// Ceiling of the binary search (smallest size that failed or hasn't been tried).
    mtu_ceiling: u16,
    /// When the last successful probe was received (for periodic re-probing).
    last_probe_success: Instant,
    /// True while a probe is in flight.
    probe_in_flight: bool,
    /// The size of the in-flight probe (to correlate response).
    probe_size: u16,
    /// Counter value used for the in-flight probe.
    probe_counter: Counter,
}

impl EndpointTracker {
    pub fn new(initial: SocketAddr, default_mtu: u16) -> Self {
        Self {
            current: initial,
            last_migration: Instant::now(),
            highest_counter: Counter(0),
            effective_mtu: default_mtu,
            mtu_floor: MIN_MTU,
            mtu_ceiling: default_mtu,
            last_probe_success: Instant::now(),
            probe_in_flight: false,
            probe_size: 0,
            probe_counter: Counter(0),
        }
    }

    pub fn current(&self) -> SocketAddr {
        self.current
    }

    /// Return the discovered path MTU (outer UDP packet size).
    pub fn effective_mtu(&self) -> u16 {
        self.effective_mtu
    }

    /// Binary search: return the next probe size, or None if converged.
    pub fn next_probe_size(&self) -> Option<u16> {
        if self.mtu_ceiling.saturating_sub(self.mtu_floor) <= PROBE_GRANULARITY {
            return None;
        }
        Some(self.mtu_floor + (self.mtu_ceiling - self.mtu_floor) / 2)
    }

    /// Mark a probe as in-flight with the given counter.
    pub fn probe_sent(&mut self, counter: Counter, size: u16) {
        self.probe_in_flight = true;
        self.probe_counter = counter;
        self.probe_size = size;
    }

    /// Called when a packet with counter >= probe_counter is received.
    /// If a probe is in-flight, this implicitly ACKs it.
    pub fn probe_acked(&mut self, received_counter: Counter) {
        if !self.probe_in_flight {
            return;
        }
        if received_counter >= self.probe_counter {
            self.mtu_floor = self.probe_size;
            self.effective_mtu = self.probe_size;
            self.probe_in_flight = false;
            self.last_probe_success = Instant::now();
        }
    }

    /// Called when a probe times out (no response within PROBE_TIMEOUT).
    pub fn probe_timeout(&mut self) {
        if self.probe_in_flight {
            self.mtu_ceiling = self.probe_size;
            self.probe_in_flight = false;
        }
    }

    /// True if we should re-probe (converged but 10 minutes have passed).
    pub fn should_reprobe(&self) -> bool {
        self.next_probe_size().is_none() && self.last_probe_success.elapsed() >= REPROBE_INTERVAL
    }

    /// Handle EMSGSIZE from the local kernel: the attempted size is too large.
    pub fn handle_emsgsize(&mut self, attempted_size: u16) {
        self.mtu_ceiling = self.mtu_ceiling.min(attempted_size.saturating_sub(1));
        self.effective_mtu = self.effective_mtu.min(self.mtu_ceiling);
        self.probe_in_flight = false;
    }

    /// True if a probe is in-flight.
    pub fn is_probe_in_flight(&self) -> bool {
        self.probe_in_flight
    }

    /// Reset the probing ceiling so binary search restarts from current floor
    /// up to `new_ceiling`. Used when re-probing after the reprobe interval.
    pub fn start_reprobe(&mut self, new_ceiling: u16) {
        self.mtu_ceiling = new_ceiling;
        self.probe_in_flight = false;
    }

    /// Returns true if we should migrate to `new_addr` based on:
    /// 1. Address is different from current
    /// 2. Counter is strictly greater than highest seen
    /// 3. At least 1 second since last migration
    pub fn should_migrate(&self, new_addr: SocketAddr, counter: Counter) -> bool {
        if new_addr == self.current {
            return false;
        }
        if counter <= self.highest_counter {
            return false;
        }
        self.last_migration.elapsed() >= MIGRATION_COOLDOWN
    }

    /// Perform the migration: update address, counter, and timestamp.
    /// Also resets probing since the path has changed.
    pub fn migrate(&mut self, new_addr: SocketAddr, counter: Counter) {
        self.current = new_addr;
        self.highest_counter = counter;
        self.last_migration = Instant::now();
        self.reset_probing(self.mtu_ceiling.max(self.effective_mtu));
    }

    /// Reset probing state (e.g., after endpoint migration — path changed).
    fn reset_probing(&mut self, new_default: u16) {
        self.mtu_ceiling = new_default;
        self.mtu_floor = MIN_MTU;
        self.effective_mtu = new_default;
        self.probe_in_flight = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    const TEST_MTU: u16 = 1420;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port))
    }

    fn addr2(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), port))
    }

    #[test]
    fn should_migrate_true_for_valid_migration() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        // Backdate last_migration so cooldown has passed
        tracker.last_migration = Instant::now() - Duration::from_secs(2);

        assert!(tracker.should_migrate(addr2(2000), Counter(1)));
    }

    #[test]
    fn should_migrate_false_for_same_addr() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        tracker.last_migration = Instant::now() - Duration::from_secs(2);

        // Same address -> no migration
        assert!(!tracker.should_migrate(addr(1000), Counter(1)));
    }

    #[test]
    fn should_migrate_false_for_low_counter() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        tracker.last_migration = Instant::now() - Duration::from_secs(2);
        tracker.highest_counter = Counter(10);

        // Counter not strictly greater -> no migration
        assert!(!tracker.should_migrate(addr2(2000), Counter(10)));
        assert!(!tracker.should_migrate(addr2(2000), Counter(5)));
    }

    #[test]
    fn should_migrate_false_for_rate_limit() {
        let tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        // last_migration is Instant::now(), cooldown hasn't passed

        assert!(!tracker.should_migrate(addr2(2000), Counter(1)));
    }

    #[test]
    fn migrate_updates_state() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        tracker.last_migration = Instant::now() - Duration::from_secs(2);

        tracker.migrate(addr2(2000), Counter(5));

        assert_eq!(tracker.current(), addr2(2000));
        assert_eq!(tracker.highest_counter, Counter(5));
        // last_migration was just updated, so cooldown should block immediate re-migration
        assert!(!tracker.should_migrate(addr(3000), Counter(6)));
    }

    // --- PMTU probing tests ---

    #[test]
    fn initial_mtu_state() {
        let tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        assert_eq!(tracker.effective_mtu(), TEST_MTU);
        // Binary search starts: floor=1280, ceiling=1420
        // next = (1280 + 1420) / 2 = 1350
        assert_eq!(tracker.next_probe_size(), Some(1350));
    }

    #[test]
    fn probe_ack_raises_floor() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        let probe_size = tracker.next_probe_size().unwrap(); // 1350
        tracker.probe_sent(Counter(1), probe_size);
        assert!(tracker.is_probe_in_flight());

        // ACK with counter >= probe counter
        tracker.probe_acked(Counter(1));
        assert!(!tracker.is_probe_in_flight());
        assert_eq!(tracker.effective_mtu(), probe_size);
        assert_eq!(tracker.mtu_floor, probe_size);
    }

    #[test]
    fn probe_timeout_lowers_ceiling() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        let probe_size = tracker.next_probe_size().unwrap(); // 1350
        tracker.probe_sent(Counter(1), probe_size);

        tracker.probe_timeout();
        assert!(!tracker.is_probe_in_flight());
        assert_eq!(tracker.mtu_ceiling, probe_size);
        // effective_mtu stays at original since ceiling hasn't gone below it
    }

    #[test]
    fn binary_search_converges() {
        let mut tracker = EndpointTracker::new(addr(1000), 1500);
        // Simulate: actual path MTU is ~1400

        // Round 1: probe (1280+1500)/2 = 1390 -> ACK
        let p1 = tracker.next_probe_size().unwrap();
        assert_eq!(p1, 1390);
        tracker.probe_sent(Counter(1), p1);
        tracker.probe_acked(Counter(1));
        // floor=1390, ceiling=1500

        // Round 2: probe (1390+1500)/2 = 1445 -> timeout (too big)
        let p2 = tracker.next_probe_size().unwrap();
        assert_eq!(p2, 1445);
        tracker.probe_sent(Counter(2), p2);
        tracker.probe_timeout();
        // floor=1390, ceiling=1445

        // Round 3: probe (1390+1445)/2 = 1417 -> timeout
        let p3 = tracker.next_probe_size().unwrap();
        assert_eq!(p3, 1417);
        tracker.probe_sent(Counter(3), p3);
        tracker.probe_timeout();
        // floor=1390, ceiling=1417

        // Round 4: probe (1390+1417)/2 = 1403 -> ACK
        let p4 = tracker.next_probe_size().unwrap();
        assert_eq!(p4, 1403);
        tracker.probe_sent(Counter(4), p4);
        tracker.probe_acked(Counter(4));
        // floor=1403, ceiling=1417, diff=14 < 16 -> converged

        assert!(tracker.next_probe_size().is_none());
        assert_eq!(tracker.effective_mtu(), 1403);
    }

    #[test]
    fn emsgsize_shrinks_mtu() {
        let mut tracker = EndpointTracker::new(addr(1000), 1500);
        tracker.handle_emsgsize(1400);
        assert_eq!(tracker.mtu_ceiling, 1399);
        assert_eq!(tracker.effective_mtu(), 1399);
    }

    #[test]
    fn migrate_resets_probing() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        // Do some probing
        let p = tracker.next_probe_size().unwrap();
        tracker.probe_sent(Counter(1), p);
        tracker.probe_acked(Counter(1));

        // Migrate to new address
        tracker.last_migration = Instant::now() - Duration::from_secs(2);
        tracker.migrate(addr2(2000), Counter(10));

        // Probing should be reset
        assert!(!tracker.is_probe_in_flight());
        assert_eq!(tracker.mtu_floor, MIN_MTU);
    }

    #[test]
    fn probe_acked_ignores_old_counter() {
        let mut tracker = EndpointTracker::new(addr(1000), TEST_MTU);
        let probe_size = tracker.next_probe_size().unwrap();
        tracker.probe_sent(Counter(10), probe_size);

        // Counter 5 < probe counter 10 -> should not ACK
        tracker.probe_acked(Counter(5));
        assert!(tracker.is_probe_in_flight());
    }
}
