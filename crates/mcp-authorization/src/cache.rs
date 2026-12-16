//! Caching shaped tool lists.
//!
//! A caller's shaped tool list depends only on *which of the registry's
//! capabilities* they hold — not on who they are. So two callers with the same
//! decisions can share one materialization. The key is that decision vector
//! (one bit per capability the registry ever checks, in sorted order) plus a
//! fingerprint of the tool definitions, so a store shared between registries
//! (or deploys) can never serve one registry's tools for another.
//!
//! A registry cannot change while it is serving (the server's builder freezes
//! it, and any mutation resets the index), so entries never go stale and need
//! no TTL. Bound the number of entries instead: there is one per distinct
//! permission set actually seen.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use rmcp::model::Tool;

/// Identifies one shaped tool list: the registry it came from and the
/// capability decisions that shaped it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ToolListKey {
    /// A stable fingerprint of the registry's tool definitions and gates.
    pub registry: u64,
    /// One bit per capability the registry checks (sorted by name): whether
    /// the caller holds it.
    pub decisions: Box<[u64]>,
}

impl ToolListKey {
    /// A string form, e.g. for an external store.
    pub fn to_hex(&self) -> String {
        let mut out = format!("{:016x}", self.registry);
        for word in self.decisions.iter() {
            out.push_str(&format!("-{word:016x}"));
        }
        out
    }
}

/// Storage for shaped tool lists.
///
/// Implement it to share materializations across processes (e.g. Redis —
/// `Tool` is `Serialize`), but note that shaping is microseconds in-process, so
/// a remote round trip rarely pays. A store that fails should behave as a miss.
pub trait ToolListCache: Send + Sync {
    fn get(&self, key: &ToolListKey) -> Option<Arc<[Tool]>>;
    fn insert(&self, key: ToolListKey, tools: Arc<[Tool]>);
}

/// No caching: every request shapes its tool list.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoToolListCache;

impl ToolListCache for NoToolListCache {
    fn get(&self, _: &ToolListKey) -> Option<Arc<[Tool]>> {
        None
    }
    fn insert(&self, _: ToolListKey, _: Arc<[Tool]>) {}
}

/// A process-local cache holding at most `capacity` tool lists, evicting the
/// oldest entry first. The default for every registry, with capacity
/// [`MemoryToolListCache::DEFAULT_CAPACITY`].
#[derive(Debug)]
pub struct MemoryToolListCache {
    capacity: usize,
    entries: Mutex<Entries>,
}

#[derive(Debug, Default)]
struct Entries {
    map: HashMap<ToolListKey, Arc<[Tool]>>,
    order: VecDeque<ToolListKey>,
}

impl MemoryToolListCache {
    /// Distinct permission sets are usually few (one per role).
    pub const DEFAULT_CAPACITY: usize = 64;

    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
        }
    }

    /// The number of cached tool lists.
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // The entries are always consistent between operations, so a panic
        // elsewhere while holding the lock leaves nothing to repair.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Default for MemoryToolListCache {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAPACITY)
    }
}

impl ToolListCache for MemoryToolListCache {
    fn get(&self, key: &ToolListKey) -> Option<Arc<[Tool]>> {
        self.lock().map.get(key).cloned()
    }

    fn insert(&self, key: ToolListKey, tools: Arc<[Tool]>) {
        if self.capacity == 0 {
            return;
        }
        let mut entries = self.lock();
        if entries.map.insert(key.clone(), tools).is_none() {
            entries.order.push_back(key);
            while entries.order.len() > self.capacity {
                if let Some(oldest) = entries.order.pop_front() {
                    entries.map.remove(&oldest);
                }
            }
        }
    }
}

impl<C: ToolListCache + ?Sized> ToolListCache for Arc<C> {
    fn get(&self, key: &ToolListKey) -> Option<Arc<[Tool]>> {
        (**self).get(key)
    }
    fn insert(&self, key: ToolListKey, tools: Arc<[Tool]>) {
        (**self).insert(key, tools)
    }
}

/// FNV-1a: stable across processes and Rust versions, unlike `DefaultHasher`,
/// so fingerprints can key a shared store.
pub(crate) fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

pub(crate) const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
