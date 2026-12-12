use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::error::{ProofNetError, Result};
use crate::types::ReceiverIndex;

const MAX_ALLOC_RETRIES: usize = 10;
const COOLING_DURATION_SECS: u64 = 30;

/// Concurrent receiver-index lookup table using DashMap for O(1) access.
///
/// Generic over `T` so it can hold any session-like value without depending
/// on a concrete session type.
pub struct IndexTable<T: Send + Sync> {
    map: DashMap<ReceiverIndex, Arc<T>>,
    cooling: DashMap<ReceiverIndex, Instant>,
    cleanup_epoch: Instant,
    last_cleanup_second: AtomicU64,
}

impl<T: Send + Sync> IndexTable<T> {
    /// Create an empty index table.
    pub fn new() -> Self {
        Self {
            map: DashMap::new(),
            cooling: DashMap::new(),
            cleanup_epoch: Instant::now(),
            last_cleanup_second: AtomicU64::new(u64::MAX),
        }
    }

    /// Allocate a random receiver index that is not currently in use or cooling.
    /// Retries up to 10 times on collision. Returns `IndexCollision` if all retries fail.
    pub fn allocate(&self) -> Result<ReceiverIndex> {
        self.allocate_with(Instant::now(), ReceiverIndex::random)
    }

    fn allocate_with(
        &self,
        now: Instant,
        mut candidate: impl FnMut() -> ReceiverIndex,
    ) -> Result<ReceiverIndex> {
        // Some consumers never call SessionManager::tick. Reclaim retired
        // indices on allocation too, without an O(n) sweep on every rebuild.
        let second = now.saturating_duration_since(self.cleanup_epoch).as_secs();
        let previous = self.last_cleanup_second.load(Ordering::Relaxed);
        if (previous == u64::MAX || second > previous)
            && self
                .last_cleanup_second
                .compare_exchange(previous, second, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            // No active-map guard is held while retaining cooling entries.
            self.cleanup_cooling_at(now);
        }
        for _ in 0..MAX_ALLOC_RETRIES {
            let idx = candidate();
            if !self.map.contains_key(&idx) && !self.cooling.contains_key(&idx) {
                return Ok(idx);
            }
        }
        Err(ProofNetError::IndexCollision(0))
    }

    /// Insert a value at the given index. Returns an error if the index is already occupied.
    pub fn insert(&self, index: ReceiverIndex, value: Arc<T>) -> Result<()> {
        if self.map.contains_key(&index) {
            return Err(ProofNetError::IndexCollision(index.0));
        }
        self.map.insert(index, value);
        Ok(())
    }

    /// Look up the value associated with a receiver index.
    pub fn lookup(&self, index: ReceiverIndex) -> Option<Arc<T>> {
        self.map.get(&index).map(|v| Arc::clone(v.value()))
    }

    /// Remove an index from the active table and move it to the cooling set.
    pub fn remove(&self, index: ReceiverIndex) {
        self.map.remove(&index);
        self.cooling.insert(index, Instant::now());
    }

    /// Remove cooling entries older than 30 seconds.
    pub fn cleanup_cooling(&self) {
        self.cleanup_cooling_at(Instant::now());
    }

    fn cleanup_cooling_at(&self, now: Instant) {
        let cutoff = std::time::Duration::from_secs(COOLING_DURATION_SECS);
        self.cooling
            .retain(|_, instant| now.saturating_duration_since(*instant) < cutoff);
    }

    #[cfg(test)]
    pub(crate) fn cooling_len_for_test(&self) -> usize {
        self.cooling.len()
    }

    #[cfg(test)]
    pub(crate) fn age_cooling_for_test(&self, age: std::time::Duration) {
        let retired_at = Instant::now() - age;
        for mut entry in self.cooling.iter_mut() {
            *entry.value_mut() = retired_at;
        }
        // Make the next real allocation run maintenance without sleeping.
        self.last_cleanup_second.store(u64::MAX, Ordering::Relaxed);
    }

    /// Iterate over all active entries as (ReceiverIndex, Arc<T>) pairs.
    pub fn iter(&self) -> impl Iterator<Item = (ReceiverIndex, Arc<T>)> + '_ {
        self.map
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
    }
}

impl<T: Send + Sync> Default for IndexTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_returns_nonzero() {
        let table: IndexTable<u32> = IndexTable::new();
        let idx = table.allocate().unwrap();
        assert_ne!(idx.0, 0, "allocated index should never be zero (reserved)");
    }

    #[test]
    fn insert_and_lookup_roundtrip() {
        let table: IndexTable<String> = IndexTable::new();
        let idx = ReceiverIndex(42);
        let value = Arc::new("hello".to_string());
        table.insert(idx, value.clone()).unwrap();

        let found = table.lookup(idx).unwrap();
        assert_eq!(*found, "hello");
    }

    #[test]
    fn lookup_missing_returns_none() {
        let table: IndexTable<u32> = IndexTable::new();
        assert!(table.lookup(ReceiverIndex(999)).is_none());
    }

    #[test]
    fn remove_makes_lookup_return_none_and_adds_to_cooling() {
        let table: IndexTable<u32> = IndexTable::new();
        let idx = ReceiverIndex(100);
        table.insert(idx, Arc::new(42)).unwrap();

        table.remove(idx);
        assert!(
            table.lookup(idx).is_none(),
            "lookup should return None after remove"
        );
        assert!(
            table.cooling.contains_key(&idx),
            "index should be in cooling set"
        );
    }

    #[test]
    fn cleanup_cooling_removes_old_entries() {
        let table: IndexTable<u32> = IndexTable::new();
        let idx = ReceiverIndex(200);

        // Insert a cooling entry with a timestamp far in the past
        table
            .cooling
            .insert(idx, Instant::now() - std::time::Duration::from_secs(60));

        table.cleanup_cooling();
        assert!(
            !table.cooling.contains_key(&idx),
            "cooling entry older than 30s should be removed"
        );
    }

    #[test]
    fn cleanup_cooling_keeps_recent_entries() {
        let table: IndexTable<u32> = IndexTable::new();
        let idx = ReceiverIndex(300);

        table.cooling.insert(idx, Instant::now());
        table.cleanup_cooling();
        assert!(
            table.cooling.contains_key(&idx),
            "recent cooling entry should be kept"
        );
    }

    #[test]
    fn allocate_avoids_existing_entries() {
        let table: IndexTable<u32> = IndexTable::new();
        // Pre-insert a few entries
        for i in 1..=5 {
            table.insert(ReceiverIndex(i), Arc::new(i)).unwrap();
        }
        // Allocate should not return any of those indices
        let idx = table.allocate().unwrap();
        assert!(
            !(1..=5).contains(&idx.0),
            "allocated index should not collide with existing entries"
        );
    }

    #[test]
    fn iter_returns_all_entries() {
        let table: IndexTable<u32> = IndexTable::new();
        table.insert(ReceiverIndex(10), Arc::new(100)).unwrap();
        table.insert(ReceiverIndex(20), Arc::new(200)).unwrap();
        table.insert(ReceiverIndex(30), Arc::new(300)).unwrap();

        let mut entries: Vec<(ReceiverIndex, Arc<u32>)> = table.iter().collect();
        entries.sort_by_key(|(idx, _)| idx.0);

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, ReceiverIndex(10));
        assert_eq!(*entries[0].1, 100);
        assert_eq!(entries[1].0, ReceiverIndex(20));
        assert_eq!(*entries[1].1, 200);
        assert_eq!(entries[2].0, ReceiverIndex(30));
        assert_eq!(*entries[2].1, 300);
    }

    #[test]
    fn insert_duplicate_returns_error() {
        let table: IndexTable<u32> = IndexTable::new();
        let idx = ReceiverIndex(500);
        table.insert(idx, Arc::new(1)).unwrap();

        let err = table.insert(idx, Arc::new(2)).unwrap_err();
        match err {
            ProofNetError::IndexCollision(v) => assert_eq!(v, 500),
            other => panic!("expected IndexCollision, got: {other:?}"),
        }
    }
    #[test]
    fn allocation_preserves_thirty_second_cooling_boundary() {
        let table: IndexTable<u32> = IndexTable::new();
        let retired_at = table.cleanup_epoch;
        let index = ReceiverIndex(700);
        table.cooling.insert(index, retired_at);

        let before = retired_at + std::time::Duration::from_millis(29_999);
        assert!(table.allocate_with(before, || index).is_err());
        assert!(table.cooling.contains_key(&index));

        let deadline = retired_at + std::time::Duration::from_secs(30);
        assert_eq!(table.allocate_with(deadline, || index).unwrap(), index);
        assert!(!table.cooling.contains_key(&index));
    }

    #[test]
    fn allocation_sweeps_at_most_once_per_second() {
        let table: IndexTable<u32> = IndexTable::new();
        let now = table.cleanup_epoch;
        let expired = now - std::time::Duration::from_secs(31);
        table.cooling.insert(ReceiverIndex(710), expired);
        table.allocate_with(now, || ReceiverIndex(711)).unwrap();
        assert!(table.cooling.is_empty());

        table.cooling.insert(ReceiverIndex(712), expired);
        table
            .allocate_with(now + std::time::Duration::from_millis(999), || {
                ReceiverIndex(713)
            })
            .unwrap();
        assert!(table.cooling.contains_key(&ReceiverIndex(712)));
        table
            .allocate_with(now + std::time::Duration::from_secs(1), || {
                ReceiverIndex(714)
            })
            .unwrap();
        assert!(table.cooling.is_empty());
    }

    #[test]
    fn cooling_cleanup_preserves_active_and_freshly_retired_indices() {
        let table: IndexTable<u32> = IndexTable::new();
        let now = table.cleanup_epoch;
        let active = ReceiverIndex(720);
        table.insert(active, Arc::new(42)).unwrap();
        table.cooling.insert(ReceiverIndex(721), now);
        // A refreshed retirement must get its own full cooling interval.
        table
            .cooling
            .insert(ReceiverIndex(722), now + std::time::Duration::from_secs(29));
        table.cleanup_cooling_at(now + std::time::Duration::from_secs(30));
        assert!(!table.cooling.contains_key(&ReceiverIndex(721)));
        assert!(table.cooling.contains_key(&ReceiverIndex(722)));
        assert_eq!(*table.lookup(active).unwrap(), 42);
    }
}
