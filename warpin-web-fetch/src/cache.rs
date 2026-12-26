use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

use crate::ExtractedPage;

#[derive(Clone, Copy, Debug)]
pub struct CacheConfig {
    pub capacity: usize,
    pub ttl: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 256,
            ttl: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TenantCacheKey {
    tenant_id: String,
    url: String,
}

struct CachedEntry {
    page: ExtractedPage,
    expires_at: Instant,
}

/// Thread-safe, strictly tenant-scoped LRU cache for fetched web pages.
pub struct TenantFetchCache {
    ttl: Duration,
    inner: Mutex<LruCache<TenantCacheKey, CachedEntry>>,
}

impl TenantFetchCache {
    pub fn new(config: CacheConfig) -> Self {
        let cap = NonZeroUsize::new(config.capacity.max(1)).expect("non-zero capacity");
        Self {
            ttl: config.ttl,
            inner: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn get(&self, tenant_id: &str, url: &str) -> Option<ExtractedPage> {
        let key = TenantCacheKey {
            tenant_id: tenant_id.to_owned(),
            url: url.to_owned(),
        };
        let mut guard = self.inner.lock().ok()?;
        let now = Instant::now();
        if let Some(entry) = guard.get(&key) {
            if entry.expires_at > now {
                let mut page = entry.page.clone();
                page.from_cache = true;
                return Some(page);
            }
            guard.pop(&key);
        }
        None
    }

    pub fn put(&self, tenant_id: &str, url: &str, page: ExtractedPage) {
        if self.ttl.is_zero() {
            return;
        }
        let key = TenantCacheKey {
            tenant_id: tenant_id.to_owned(),
            url: url.to_owned(),
        };
        if let Ok(mut guard) = self.inner.lock() {
            guard.put(
                key,
                CachedEntry {
                    page,
                    expires_at: Instant::now() + self.ttl,
                },
            );
        }
    }
}
