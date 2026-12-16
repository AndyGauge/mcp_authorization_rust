//! `tools/list` caching keyed by capability decisions.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use mcp_authorization::{
    AuthContext, AuthSchema, AuthToolRegistry, MemoryToolListCache, NoToolListCache, ToolListCache,
    ToolListKey,
};
use rmcp::model::Tool;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct In {
    id: String,
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Out {
    id: String,
}

fn registry() -> AuthToolRegistry {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<In, Out>("a", "A");
    reg.register_typed::<In, Out>("b", "B");
    reg.set_authorization("b", "manage").unwrap();
    reg
}

#[test]
fn same_decisions_share_one_materialization() {
    let reg = registry();
    // Different people, different irrelevant capabilities, same decisions.
    let alice = AuthContext::new(["manage", "billing"]);
    let bob = AuthContext::new(["manage", "unrelated"]);
    assert_eq!(reg.cache_key(&alice), reg.cache_key(&bob));
    assert!(Arc::ptr_eq(
        &reg.materialized(&alice),
        &reg.materialized(&bob)
    ));

    let admin = AuthContext::new(["manage", "admin"]);
    assert_ne!(reg.cache_key(&alice), reg.cache_key(&admin));
    let admin_tools = reg.materialized(&admin);
    assert!(admin_tools[0].input_schema["properties"]
        .get("secret")
        .is_some());
    assert!(reg.materialized(&alice)[0].input_schema["properties"]
        .get("secret")
        .is_none());
}

#[test]
fn fingerprint_is_stable_and_tracks_definitions() {
    let auth = AuthContext::empty();
    assert_eq!(registry().cache_key(&auth), registry().cache_key(&auth));

    let mut changed = registry();
    let before = changed.cache_key(&auth);
    changed.set_authorization("a", "manage").unwrap();
    assert_ne!(changed.cache_key(&auth).registry, before.registry);
    // The mutation is visible: no stale list is served.
    assert_eq!(changed.materialize(&auth).len(), 0);
}

#[test]
fn caching_can_be_disabled() {
    let mut reg = registry();
    reg.set_cache(NoToolListCache);
    let auth = AuthContext::empty();
    assert!(!Arc::ptr_eq(
        &reg.materialized(&auth),
        &reg.materialized(&auth)
    ));
}

#[test]
fn memory_cache_is_bounded() {
    let cache = Arc::new(MemoryToolListCache::new(2));
    let mut reg = registry();
    reg.set_cache(cache.clone());
    for caps in [
        vec![],
        vec!["admin"],
        vec!["manage"],
        vec!["admin", "manage"],
    ] {
        reg.materialized(&AuthContext::new(caps));
    }
    assert_eq!(cache.len(), 2);
}

/// A user-supplied store (e.g. Redis) plugs in through the trait.
#[derive(Default)]
struct Counting {
    inner: MemoryToolListCache,
    hits: AtomicUsize,
    inserts: AtomicUsize,
}

impl ToolListCache for Counting {
    fn get(&self, key: &ToolListKey) -> Option<Arc<[Tool]>> {
        let hit = self.inner.get(key);
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }
    fn insert(&self, key: ToolListKey, tools: Arc<[Tool]>) {
        assert_eq!(key.to_hex().len(), 16 + 17 * key.decisions.len());
        self.inserts.fetch_add(1, Ordering::Relaxed);
        self.inner.insert(key, tools)
    }
}

#[test]
fn custom_cache() {
    let cache = Arc::new(Counting::default());
    let mut reg = registry();
    reg.set_cache(cache.clone());
    for _ in 0..3 {
        reg.materialize(&AuthContext::new(["manage"]));
    }
    assert_eq!(cache.inserts.load(Ordering::Relaxed), 1);
    assert_eq!(cache.hits.load(Ordering::Relaxed), 2);
}
