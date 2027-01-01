use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteState {
    Active,
    Deploying,
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub state: RouteState,
    pub socket_path: PathBuf,
}

/// Lock-free routing table shared between `nisse-runtime` and the HTTP reverse proxy.
#[derive(Clone, Default)]
pub struct RoutingTable {
    inner: Arc<ArcSwap<HashMap<String, RouteEntry>>>,
}

impl RoutingTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, slug: &str) -> Option<RouteEntry> {
        self.inner.load().get(slug).cloned()
    }

    pub fn set_route(&self, slug: &str, entry: RouteEntry) {
        let mut next = (**self.inner.load()).clone();
        next.insert(slug.to_string(), entry);
        self.inner.store(Arc::new(next));
    }

    pub fn remove_route(&self, slug: &str) {
        let mut next = (**self.inner.load()).clone();
        next.remove(slug);
        self.inner.store(Arc::new(next));
    }

    pub fn active_count(&self) -> usize {
        self.inner
            .load()
            .values()
            .filter(|e| e.state == RouteState::Active)
            .count()
    }
}

#[derive(Default)]
struct AppCounters {
    req_count: AtomicU64,
    req_errors: AtomicU64,
}

/// Lock-free request & error counters incremented by the proxy and drained periodically.
#[derive(Clone, Default)]
pub struct MetricsRegistry {
    counters: Arc<Mutex<HashMap<String, Arc<AppCounters>>>>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn get_or_create(&self, slug: &str) -> Arc<AppCounters> {
        let mut map = self.counters.lock().unwrap();
        map.entry(slug.to_string())
            .or_insert_with(|| Arc::new(AppCounters::default()))
            .clone()
    }

    pub fn record_request(&self, slug: &str, is_error: bool) {
        let c = self.get_or_create(slug);
        c.req_count.fetch_add(1, Ordering::Relaxed);
        if is_error {
            c.req_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Reads cumulative counters for `slug`.
    pub fn snapshot(&self, slug: &str) -> (u64, u64) {
        let map = self.counters.lock().unwrap();
        if let Some(c) = map.get(slug) {
            (
                c.req_count.load(Ordering::Relaxed),
                c.req_errors.load(Ordering::Relaxed),
            )
        } else {
            (0, 0)
        }
    }
}
