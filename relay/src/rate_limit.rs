//! Bounded per-DID sliding-window rate limiters and concurrent in-flight poll guards.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;

use crate::error::RelayError;

/// Sliding window duration in seconds.
const WINDOW_SECS: u64 = 60;

/// Maximum distinct DIDs tracked simultaneously to prevent unbounded memory growth.
const MAX_TRACKED_DIDS: usize = 10_000;

struct Inner {
    max_per_window: usize,
    buckets: HashMap<String, VecDeque<u64>>,
}

/// Thread-safe bounded per-DID sliding-window rate limiter (used for sends and reads/ACKs).
#[derive(Clone)]
pub struct SenderRateLimiter {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for SenderRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderRateLimiter").finish_non_exhaustive()
    }
}

impl SenderRateLimiter {
    pub fn new(max_per_minute: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                max_per_window: max_per_minute,
                buckets: HashMap::new(),
            })),
        }
    }

    /// Check whether `did` is within its per-minute quota at `now_unix_secs`,
    /// recording the event if allowed or returning [`RelayError::TooManyRequests`].
    pub fn check_and_record(&self, did: &str, now_unix_secs: u64) -> Result<(), RelayError> {
        let mut guard = self.inner.lock();
        let max_per_window = guard.max_per_window;
        let cutoff = now_unix_secs.saturating_sub(WINDOW_SECS);

        // If the table is full and this is a new DID, prune stale buckets first.
        if !guard.buckets.contains_key(did) && guard.buckets.len() >= MAX_TRACKED_DIDS {
            guard.buckets.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts <= cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            // If still at cap, evict the DID with the oldest most-recent event.
            if guard.buckets.len() >= MAX_TRACKED_DIDS {
                if let Some(oldest) = guard
                    .buckets
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    guard.buckets.remove(&oldest);
                }
            }
        }

        let bucket = guard.buckets.entry(did.to_string()).or_default();
        while bucket.front().is_some_and(|&ts| ts <= cutoff) {
            bucket.pop_front();
        }
        if bucket.len() >= max_per_window {
            return Err(RelayError::TooManyRequests);
        }
        bucket.push_back(now_unix_secs);
        Ok(())
    }
}

/// Bounds concurrent in-flight `GET /v2/messages` polls per authenticated DID (R2-P1-B).
#[derive(Clone)]
pub struct ConcurrentPollLimiter {
    max_per_did: usize,
    active: Arc<Mutex<HashMap<String, usize>>>,
}

impl std::fmt::Debug for ConcurrentPollLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConcurrentPollLimiter")
            .field("max_per_did", &self.max_per_did)
            .finish_non_exhaustive()
    }
}

/// RAII permit held for the entire lifetime of a `GET /v2/messages` response stream.
pub struct PollPermit {
    did: String,
    active: Arc<Mutex<HashMap<String, usize>>>,
}

impl Drop for PollPermit {
    fn drop(&mut self) {
        let mut guard = self.active.lock();
        if let Some(count) = guard.get_mut(&self.did) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.did);
            }
        }
    }
}

impl ConcurrentPollLimiter {
    pub fn new(max_per_did: usize) -> Self {
        Self {
            max_per_did,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Try to acquire an in-flight poll slot for `did`, returning [`RelayError::TooManyRequests`]
    /// if `max_per_did` polls are already active.
    pub fn try_acquire(&self, did: &str) -> Result<PollPermit, RelayError> {
        let mut guard = self.active.lock();
        let entry = guard.entry(did.to_string()).or_insert(0);
        if *entry >= self.max_per_did {
            return Err(RelayError::TooManyRequests);
        }
        *entry += 1;
        Ok(PollPermit {
            did: did.to_string(),
            active: Arc::clone(&self.active),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_limits_and_recovers_after_60s() {
        let limiter = SenderRateLimiter::new(3);
        let did = "did:webvh:alice:example.com";

        limiter.check_and_record(did, 1_000).unwrap();
        limiter.check_and_record(did, 1_010).unwrap();
        limiter.check_and_record(did, 1_020).unwrap();
        assert!(matches!(
            limiter.check_and_record(did, 1_030),
            Err(RelayError::TooManyRequests)
        ));

        // Independent DID is unaffected.
        limiter
            .check_and_record("did:webvh:bob:example.com", 1_030)
            .unwrap();

        // At t = 1_061, the first event (t = 1_000) falls outside the 60s window.
        limiter.check_and_record(did, 1_061).unwrap();
        assert!(matches!(
            limiter.check_and_record(did, 1_061),
            Err(RelayError::TooManyRequests)
        ));
    }

    #[test]
    fn concurrent_poll_limiter_enforces_cap_and_releases_on_drop() {
        let limiter = ConcurrentPollLimiter::new(2);
        let did = "did:webvh:bob:example.com";
        let p1 = limiter.try_acquire(did).unwrap();
        let p2 = limiter.try_acquire(did).unwrap();
        assert!(matches!(
            limiter.try_acquire(did),
            Err(RelayError::TooManyRequests)
        ));
        drop(p1);
        let _p3 = limiter.try_acquire(did).unwrap();
        drop(p2);
    }
}
