use crate::types::{Counter, KeyPhase};

/// Sliding-window replay protection (2048 packets wide).
///
/// Each window is bound to a specific `KeyPhase`. A counter is accepted if:
/// - It is within or ahead of the window and has not been seen before.
/// - It is not beyond the 2^60 rekey threshold.
///
/// Counters behind the window are rejected as too old.
pub struct ReplayWindow {
    key_phase: KeyPhase,
    bitmap: [u64; 32], // 2048 bits
    last_counter: Counter,
    /// Whether any counter has been accepted yet.
    initialized: bool,
}

/// Maximum counter value before forced rekey (2^60).
const COUNTER_REKEY_LIMIT: u64 = 1u64 << 60;

/// Window size in bits.
const WINDOW_SIZE: u64 = 2048;

impl ReplayWindow {
    pub fn new(key_phase: KeyPhase) -> Self {
        Self {
            key_phase,
            bitmap: [0u64; 32],
            last_counter: Counter(0),
            initialized: false,
        }
    }

    /// Returns true if the counter is accepted (not a replay), false otherwise.
    pub fn check_and_update(&mut self, counter: Counter) -> bool {
        let val = counter.0;

        // Force rekey: reject counters at or beyond 2^60.
        if val >= COUNTER_REKEY_LIMIT {
            return false;
        }

        if !self.initialized {
            // First packet ever — accept it and initialize.
            self.initialized = true;
            self.last_counter = counter;
            self.set_bit(0);
            return true;
        }

        let last = self.last_counter.0;

        if val > last {
            // Counter is ahead of the window — shift forward.
            let shift = val - last;
            if shift >= WINDOW_SIZE {
                // Entire window is invalidated; reset bitmap.
                self.bitmap = [0u64; 32];
            } else {
                self.shift_bitmap_forward(shift);
            }
            self.last_counter = counter;
            self.set_bit(0);
            true
        } else if last - val >= WINDOW_SIZE {
            // Counter is before the window — too old.
            false
        } else {
            // Counter is within the window.
            let diff = last - val;
            if self.get_bit(diff) {
                false // duplicate
            } else {
                self.set_bit(diff);
                true
            }
        }
    }

    pub fn key_phase(&self) -> KeyPhase {
        self.key_phase
    }

    /// Shift the bitmap forward by `shift` positions. Bit 0 (the current
    /// last_counter position) moves to bit `shift`. Vacated low bits are
    /// cleared.
    ///
    /// The bitmap is laid out as: bit index `d` is stored in
    /// `bitmap[d / 64]` at bit position `d % 64`. Bit 0 = last_counter,
    /// bit 1 = last_counter - 1, etc.
    fn shift_bitmap_forward(&mut self, shift: u64) {
        debug_assert!(shift < WINDOW_SIZE);

        // Fast path for sub-word shifts (1..63 bits) — avoids index arithmetic.
        // shift=1 is the most common case (sequential packets), but small
        // out-of-order gaps (2-10) also hit this path.
        if shift > 0 && shift < 64 {
            let bit_shift = shift as u32;
            let inv_shift = 64 - bit_shift;
            let mut carry = 0u64;
            for word in &mut self.bitmap {
                let new_carry = *word >> inv_shift;
                *word = (*word << bit_shift) | carry;
                carry = new_carry;
            }
            return;
        }

        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;

        // Process from high words to low to avoid overwriting source data.
        if bit_shift == 0 {
            // Pure word-granularity shift.
            for i in (0..32usize).rev() {
                self.bitmap[i] = if i >= word_shift {
                    self.bitmap[i - word_shift]
                } else {
                    0
                };
            }
        } else {
            for i in (0..32usize).rev() {
                let src_hi = if i >= word_shift {
                    self.bitmap[i - word_shift]
                } else {
                    0
                };
                let src_lo = if i > word_shift {
                    self.bitmap[i - word_shift - 1]
                } else {
                    0
                };
                self.bitmap[i] = (src_hi << bit_shift) | (src_lo >> (64 - bit_shift));
            }
        }
    }

    /// Set bit at position `pos` (0 = last_counter, 1 = last_counter-1, ...).
    #[inline]
    fn set_bit(&mut self, pos: u64) {
        let word = (pos / 64) as usize;
        let bit = (pos % 64) as u32;
        self.bitmap[word] |= 1u64 << bit;
    }

    /// Get bit at position `pos`.
    #[inline]
    fn get_bit(&self, pos: u64) -> bool {
        let word = (pos / 64) as usize;
        let bit = (pos % 64) as u32;
        (self.bitmap[word] >> bit) & 1 == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_counters_accepted() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        for i in 0..100 {
            assert!(
                w.check_and_update(Counter(i)),
                "counter {i} should be accepted"
            );
        }
    }

    #[test]
    fn duplicate_counter_rejected() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        assert!(w.check_and_update(Counter(42)));
        assert!(
            !w.check_and_update(Counter(42)),
            "duplicate should be rejected"
        );
    }

    #[test]
    fn counter_before_window_rejected() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        // Advance window far ahead.
        assert!(w.check_and_update(Counter(0)));
        assert!(w.check_and_update(Counter(3000)));
        // Counter 0 is now way behind the window.
        assert!(
            !w.check_and_update(Counter(0)),
            "too-old counter should be rejected"
        );
    }

    #[test]
    fn counter_ahead_of_window_accepted() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        assert!(w.check_and_update(Counter(0)));
        // Jump far ahead.
        assert!(
            w.check_and_update(Counter(5000)),
            "ahead-of-window counter should be accepted"
        );
        assert_eq!(w.last_counter, Counter(5000));
    }

    #[test]
    fn out_of_order_within_window_accepted() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        assert!(w.check_and_update(Counter(100)));
        // Go back within the window.
        assert!(
            w.check_and_update(Counter(50)),
            "within-window out-of-order should be accepted"
        );
        assert!(w.check_and_update(Counter(99)));
        assert!(w.check_and_update(Counter(1)));
        // Duplicates still rejected.
        assert!(!w.check_and_update(Counter(50)));
        assert!(!w.check_and_update(Counter(100)));
    }

    #[test]
    fn window_boundary_edge_cases() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        // Set last_counter to 2047 (fills window [0, 2047]).
        assert!(w.check_and_update(Counter(2047)));
        // Counter 0 is at exactly the left edge of the window (diff = 2047 < 2048).
        assert!(
            w.check_and_update(Counter(0)),
            "left edge of window should be accepted"
        );
        // Now advance by 1.
        assert!(w.check_and_update(Counter(2048)));
        // Counter 0 is now diff = 2048 which is >= WINDOW_SIZE => too old.
        assert!(
            !w.check_and_update(Counter(0)),
            "just-outside window should be rejected"
        );
    }

    #[test]
    fn counter_at_rekey_limit_rejected() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        assert!(
            !w.check_and_update(Counter(1u64 << 60)),
            "counter at 2^60 should be rejected"
        );
        assert!(
            !w.check_and_update(Counter((1u64 << 60) + 1)),
            "counter above 2^60 should be rejected"
        );
    }

    #[test]
    fn fill_2048_then_replay_first_rejected() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        for i in 0..2048 {
            assert!(
                w.check_and_update(Counter(i)),
                "counter {i} should be accepted"
            );
        }
        // Window is now [0, 2047]. Replay counter 0 — it's been seen.
        assert!(
            !w.check_and_update(Counter(0)),
            "replay of first counter should be rejected"
        );
        // Accept 2048 to push the window to [1, 2048].
        assert!(w.check_and_update(Counter(2048)));
        // Now counter 0 is too old (diff = 2048 >= WINDOW_SIZE).
        assert!(
            !w.check_and_update(Counter(0)),
            "counter 0 should now be too old"
        );
    }

    #[test]
    fn key_phase_accessor() {
        let w = ReplayWindow::new(KeyPhase(7));
        assert_eq!(w.key_phase(), KeyPhase(7));
    }

    #[test]
    fn large_gap_resets_window() {
        let mut w = ReplayWindow::new(KeyPhase(0));
        assert!(w.check_and_update(Counter(0)));
        // Jump by more than WINDOW_SIZE.
        assert!(w.check_and_update(Counter(10_000)));
        // Old counter is far behind.
        assert!(!w.check_and_update(Counter(0)));
        // Counter just inside the new window.
        assert!(w.check_and_update(Counter(10_000 - 2047)));
        // Counter just outside the new window.
        assert!(!w.check_and_update(Counter(10_000 - 2048)));
    }
}
